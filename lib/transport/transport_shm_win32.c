/**
 * @file transport_shm_win32.c
 * @brief Windows (Win32) lock-free 1:N Multi-Slot Shared Memory (SHM) IPC
 *        implementation of the x3t transport API.
 *
 * Uses Win32 pagefile-backed file mappings (`CreateFileMappingA` / `OpenFileMappingA` /
 * `MapViewOfFile`) combined with a v2 multi-slot hub control block, cache-line-isolated
 * per-client SPSC lock-free rings, a single shared C2S server wakeup event, and per-slot
 * S2C/space auto-reset kernel events with Dekker wakeup barriers and bounded liveness
 * wait slices for high-throughput, crash-resilient inter-process communication.
 */

#if defined(_WIN32)

#ifndef _CRT_SECURE_NO_WARNINGS
  #define _CRT_SECURE_NO_WARNINGS
#endif
#if !defined(WIN32_LEAN_AND_MEAN)
  #define WIN32_LEAN_AND_MEAN
#endif

#include <winsock2.h>
#include <windows.h>
#include <aclapi.h>
#include <sddl.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <stdint.h>
#include <stddef.h>
#include <stdbool.h>
#include <limits.h>
#include <assert.h>

#if defined(_MSC_VER)
  #pragma comment(lib, "advapi32.lib")
#endif

#include "transport.h"
#include "transport_shm.h"
#include "transport_shm_internal.h"
#include "x3t_mempool.h"
#include "sockdrvcommon.h"

/* ========================================================================== */
/* Internal Constants & Sizing Helpers                                        */
/* ========================================================================== */

/** @brief Minimum valid configured payload MTU in bytes (0-byte payloads remain valid). */
#define X3T_SHM_MIN_PAYLOAD         (1u)

/** @brief Memory budget cap for auto-allocated internal RX pool when MTU > default. */
#define X3T_SHM_RX_POOL_BUDGET      (64u * 1024u * 1024u)

/** @brief Maximum wait in milliseconds for a server transitioning out of INIT state. */
#define X3T_SHM_INIT_WAIT_MS        (100ull)

/** @brief Maximum kernel wait slice in milliseconds for periodic peer liveness checks. */
#define X3T_SHM_WAIT_SLICE_MS       (50u)

/** @brief Finite cap (ms) on server blocking TX wait when timeout_ms == infinite (M-14). */
#define X3T_SHM_SERVER_MAX_TX_WAIT_MS (5000u)

/** @brief Finite wait (ms) for server initialization mutex (prevents squatting hang). */
#define X3T_SHM_INIT_MUTEX_WAIT_MS  (5000u)

/** @brief Buffer length for Win32 Local\ kernel object names. */
#define X3T_SHM_OBJ_NAME_BUF_LEN    (X3T_SHM_MAX_NAME_LEN + 48u)

/** @brief Internal transient client_attached value while a claiming client resets a slot. */
#define X3T_SHM_SLOT_INITIALIZING   (2u)

X3T_SHM_STATIC_ASSERT(X3T_SHM_HARD_MAX_CLIENTS <= 64u, shm_win32_max_clients_u64_mask);

/**
 * @brief Compute internal RX memory pool chunk count with 32-bit/64-bit budget safety.
 */
static inline size_t x3t_shm_rx_pool_chunk_count(uint32_t max_payload_size, uint32_t max_batch_size) {
    size_t count = (size_t)max_batch_size * 4u;
    if (max_payload_size > X3T_SHM_DEFAULT_MTU) {
        size_t budget_chunks = (size_t)X3T_SHM_RX_POOL_BUDGET / (size_t)max_payload_size;
        budget_chunks = X3T_MAX(budget_chunks, (size_t)4u);
        count = X3T_MIN(count, budget_chunks);
    }
    return count;
}

/* ========================================================================== */
/* Driver State Structures                                                    */
/* ========================================================================== */

/**
 * @struct x3t_shm_win32_slot_events
 * @brief Per-slot Win32 kernel wakeup handles held by the server in a compact heap array.
 */
typedef struct x3t_shm_win32_slot_events {
    HANDLE ev_s2c_data;  /**< Signaled by server when S2C data is written to this slot. */
    HANDLE ev_s2c_space; /**< Signaled by client when S2C space is freed in this slot. */
    HANDLE ev_c2s_space; /**< Signaled by server when C2S space is freed in this slot. */
} x3t_shm_win32_slot_events_t;

/**
 * @struct x3t_shm_win32_sec
 * @brief Owner-only Win32 SECURITY_ATTRIBUTES + cached current user SID for ACL & owner checks.
 */
typedef struct x3t_shm_win32_sec {
    SECURITY_ATTRIBUTES  sa;
    PSECURITY_DESCRIPTOR p_sd;
    void*                token_user_buf;
    PSID                 user_sid;
} x3t_shm_win32_sec_t;

/**
 * @struct x3t_shm_transport
 * @brief Internal state structure for Windows Multi-Slot SHM IPC transport driver.
 *
 * Kept strictly <= 1024 bytes (and <= 2048 bytes) so static embedded buffers
 * always fit; per-slot server state and event handles are heap-allocated on open.
 */
typedef struct x3t_shm_transport {
    x3t_transport_t              base;                               /**< Base transport struct (offset 0). */
    char                         channel_name[X3T_SHM_MAX_NAME_LEN]; /**< Validated SHM channel name. */
    uint32_t                     ring_size;                          /**< Configured/active ring size (pow2). */
    uint32_t                     spin_count;                         /**< Busy-wait spin iterations before OS wait. */
    uint32_t                     max_clients;                        /**< Active/configured hub client slot limit. */
    uint32_t                     configured_max_clients;             /**< Configured server slot limit across close. */
    uint32_t                     cached_max_clients;                 /**< Validated max_clients cached at open (1..64). */
    uint32_t                     my_pid;                             /**< Cached current OS process ID. */
    uint32_t                     cached_server_pid;                  /**< Validated server PID cached at open. */
    uint32_t                     generation;                         /**< Observed channel generation counter. */
    uint32_t                     slot_idx;                           /**< Client's claimed 0-based slot index. */
    uint32_t                     slot_gen;                           /**< Client's claimed slot generation counter. */
    uint32_t                     rr_cursor;                          /**< Server fair round-robin receive cursor. */
    uint32_t                     server_slot_evs_count;              /**< Number of entries in server_slot_evs. */
    uint32_t                     server_slots_count;                 /**< Number of entries in server_slots. */
    uint64_t                     my_start_time;                      /**< Cached creation timestamp of current process. */
    uint64_t                     cached_server_start_time;           /**< Validated server creation timestamp. */
    uint64_t                     cached_ring_capacity;               /**< Validated ring_capacity cached at open. */
    uint64_t                     cached_rings_data_offset;           /**< Validated rings_data_offset cached at open. */
    uint64_t                     cached_total_size;                  /**< Validated total SHM size cached at open. */
    uint64_t                     client_c2s_head;                    /**< Client-owned private C2S producer cursor. */
    uint64_t                     client_s2c_tail;                    /**< Client-owned private S2C consumer cursor. */
    x3t_endpoint_t               one_dst;                            /**< Configured USE_ONE_DESTINATION endpoint. */
    HANDLE                       h_map;                              /**< Win32 file-mapping object handle. */
    void*                        view;                               /**< Mapped view base pointer. */
    x3t_shm_ctrl_t*              ctrl;                               /**< Control header at view offset 0. */
    uint8_t*                     cached_rings_base;                  /**< Precomputed view + cached_rings_data_offset. */
    HANDLE                       ev_c2s_any_data;                    /**< Shared event: any client -> server data. */
    x3t_shm_win32_slot_events_t* server_slot_evs;                    /**< Server-only heap array of per-slot events. */
    x3t_shm_server_slot_state_t* server_slots;                       /**< Server-only heap array of private slot state. */
    HANDLE                       ev_s2c_data;                        /**< Client-only S2C data wakeup handle. */
    HANDLE                       ev_s2c_space;                       /**< Client-only S2C space wakeup handle. */
    HANDLE                       ev_c2s_space;                       /**< Client-only C2S space wakeup handle. */
    x3t_shm_slot_t*              client_slot;                        /**< Client-only pointer to owned slot in ctrl. */
    uint8_t*                     client_s2c_data;                    /**< Client-only precomputed S2C ring data ptr. */
    uint8_t*                     client_c2s_data;                    /**< Client-only precomputed C2S ring data ptr. */
} x3t_shm_transport_t;

X3T_SHM_STATIC_ASSERT(offsetof(x3t_shm_transport_t, base) == 0u, shm_win32_base_offset_zero);
X3T_SHM_STATIC_ASSERT(sizeof(x3t_shm_transport_t) <= 1024u, shm_win32_transport_size_le_1024);
X3T_SHM_STATIC_ASSERT(sizeof(x3t_shm_transport_t) <= 2048u, shm_win32_transport_size_le_2048);

static inline x3t_shm_transport_t* x3t_shm_cast(x3t_transport_t* t) {
    assert(t && t->ops == &x3t_transport_shm_ops && "Transport must be SHM instance");
    return (x3t_shm_transport_t*)t;
}

static inline const x3t_shm_transport_t* x3t_shm_cast_const(const x3t_transport_t* t) {
    assert(t && t->ops == &x3t_transport_shm_ops && "Transport must be SHM instance");
    return (const x3t_shm_transport_t*)t;
}

/* Forward declaration for destroy -> close */
static x3t_result_t x3t_shm_close(x3t_transport_t* t);

/* ========================================================================== */
/* Win32 Security, PID Liveness, View & Object Helpers                        */
/* ========================================================================== */

static void x3t_shm_win32_sec_cleanup(x3t_shm_win32_sec_t* sec) {
    if (!sec)
        return;
    if (sec->p_sd) {
        LocalFree(sec->p_sd);
        sec->p_sd = NULL;
    }
    if (sec->token_user_buf) {
        free(sec->token_user_buf);
        sec->token_user_buf = NULL;
    }
    sec->user_sid = NULL;
    memset(&sec->sa, 0, sizeof(sec->sa));
}

/**
 * @brief Build an owner-only SECURITY_ATTRIBUTES granting access exclusively to the
 *        current process user SID (H-23).
 */
static bool x3t_shm_win32_sec_init(x3t_shm_win32_sec_t* sec) {
    assert(sec && "sec must not be NULL");
    memset(sec, 0, sizeof(*sec));

    HANDLE h_tok = NULL;
    if (!OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &h_tok))
        return false;

    DWORD needed = 0u;
    (void)GetTokenInformation(h_tok, TokenUser, NULL, 0u, &needed);
    if (needed == 0u) {
        CloseHandle(h_tok);
        return false;
    }

    void* buf = malloc((size_t)needed);
    if (!buf) {
        CloseHandle(h_tok);
        return false;
    }
    if (!GetTokenInformation(h_tok, TokenUser, buf, needed, &needed)) {
        free(buf);
        CloseHandle(h_tok);
        return false;
    }
    CloseHandle(h_tok);

    TOKEN_USER* tu = (TOKEN_USER*)buf;
    if (!tu->User.Sid || !IsValidSid(tu->User.Sid)) {
        free(buf);
        return false;
    }

    LPSTR sid_str = NULL;
    if (!ConvertSidToStringSidA(tu->User.Sid, &sid_str) || !sid_str) {
        free(buf);
        return false;
    }

    /* Set explicit owner = current user SID and protected DACL granting GA only to user SID */
    char sddl[320];
    int n = snprintf(sddl, sizeof(sddl), "O:%sD:P(A;;GA;;;%s)", sid_str, sid_str);
    LocalFree(sid_str);
    if (n <= 0 || (size_t)n >= sizeof(sddl)) {
        free(buf);
        return false;
    }

    PSECURITY_DESCRIPTOR p_sd = NULL;
    if (!ConvertStringSecurityDescriptorToSecurityDescriptorA(sddl, SDDL_REVISION_1, &p_sd, NULL) || !p_sd) {
        free(buf);
        return false;
    }

    sec->sa.nLength              = (DWORD)sizeof(SECURITY_ATTRIBUTES);
    sec->sa.lpSecurityDescriptor = p_sd;
    sec->sa.bInheritHandle       = FALSE;
    sec->p_sd                    = p_sd;
    sec->token_user_buf          = buf;
    sec->user_sid                = tu->User.Sid;
    return true;
}

static bool x3t_shm_win32_verify_object_owner(HANDLE obj, PSID expected_sid) {
    if (!obj || !expected_sid)
        return false;
    PSID owner_sid = NULL;
    PSECURITY_DESCRIPTOR p_sd = NULL;
    DWORD rc = GetSecurityInfo(
        obj, SE_KERNEL_OBJECT, OWNER_SECURITY_INFORMATION,
        &owner_sid, NULL, NULL, NULL, &p_sd
    );
    if (rc != ERROR_SUCCESS || !owner_sid || !p_sd) {
        if (p_sd)
            LocalFree(p_sd);
        return false;
    }
    BOOL same = EqualSid(owner_sid, expected_sid);
    LocalFree(p_sd);
    return (same != FALSE);
}

static bool x3t_shm_win32_verify_view_size(const void* view, size_t min_size) {
    if (!view || min_size == 0u)
        return false;
    MEMORY_BASIC_INFORMATION mbi;
    memset(&mbi, 0, sizeof(mbi));
    if (VirtualQuery(view, &mbi, sizeof(mbi)) == 0u)
        return false;
    return (mbi.RegionSize >= (SIZE_T)min_size);
}

static uint64_t x3t_shm_win32_get_proc_start_time(HANDLE h_proc) {
    FILETIME ft_create;
    FILETIME ft_exit;
    FILETIME ft_kernel;
    FILETIME ft_user;
    if (!GetProcessTimes(h_proc, &ft_create, &ft_exit, &ft_kernel, &ft_user))
        return 0ull;
    return ((uint64_t)ft_create.dwHighDateTime << 32) | (uint64_t)ft_create.dwLowDateTime;
}

static uint64_t x3t_shm_win32_get_my_start_time(void) {
    return x3t_shm_win32_get_proc_start_time(GetCurrentProcess());
}

static bool x3t_shm_win32_pid_is_other_user(uint32_t pid) {
    if (pid == 0u || pid > (uint32_t)INT32_MAX)
        return true;
    if (pid == (uint32_t)GetCurrentProcessId())
        return false;
    HANDLE h_proc = OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, FALSE, (DWORD)pid);
    if (!h_proc)
        return (GetLastError() == ERROR_ACCESS_DENIED);
    CloseHandle(h_proc);
    return false;
}

/**
 * @brief Check whether a same-user Win32 PID is alive and matches @p expected_start_time (M-11).
 */
static bool x3t_shm_is_pid_alive_with_start(uint32_t pid, uint64_t expected_start_time) {
    if (pid == 0u || pid > (uint32_t)INT32_MAX)
        return false;
    if (pid == (uint32_t)GetCurrentProcessId()) {
        if (expected_start_time != 0ull) {
            uint64_t my_st = x3t_shm_win32_get_my_start_time();
            if (my_st != 0ull && my_st != expected_start_time)
                return false;
        }
        return true;
    }

    /* Do NOT treat ERROR_ACCESS_DENIED as alive: blocks PID 4 / cross-user squatting (M-11) */
    HANDLE h_proc = OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, FALSE, (DWORD)pid);
    if (!h_proc)
        return false;

    DWORD exit_code = 0u;
    BOOL ok = GetExitCodeProcess(h_proc, &exit_code);
    bool alive = (ok != FALSE && exit_code == STILL_ACTIVE);
    if (alive && expected_start_time != 0ull) {
        uint64_t actual_start = x3t_shm_win32_get_proc_start_time(h_proc);
        if (actual_start != 0ull && actual_start != expected_start_time)
            alive = false;
    }
    CloseHandle(h_proc);
    return alive;
}

/**
 * @brief Safely close a Win32 HANDLE if non-NULL and clear the pointer.
 */
static inline void x3t_shm_close_handle(HANDLE* ph) {
    assert(ph && "handle pointer must not be NULL");
    if (*ph != NULL) {
        CloseHandle(*ph);
        *ph = NULL;
    }
}

/**
 * @brief Destroy a server-owned per-slot event handle table.
 */
static void x3t_shm_free_slot_events(x3t_shm_win32_slot_events_t* evs, uint32_t count) {
    if (!evs)
        return;
    for (uint32_t i = 0u; i < count; i++) {
        x3t_shm_close_handle(&evs[i].ev_s2c_data);
        x3t_shm_close_handle(&evs[i].ev_s2c_space);
        x3t_shm_close_handle(&evs[i].ev_c2s_space);
    }
    free(evs);
}

static bool x3t_shm_format_init_mutex_name(const char* channel_name,
                                           char out[X3T_SHM_OBJ_NAME_BUF_LEN]) {
    int n = snprintf(out, X3T_SHM_OBJ_NAME_BUF_LEN, "Local\\x3t_shm_init_%s", channel_name);
    return (n > 0 && (size_t)n < X3T_SHM_OBJ_NAME_BUF_LEN);
}

static bool x3t_shm_format_map_and_c2s_names(const char* channel_name,
                                             char map_name[X3T_SHM_OBJ_NAME_BUF_LEN],
                                             char c2s_any_name[X3T_SHM_OBJ_NAME_BUF_LEN]) {
    int n0 = snprintf(map_name, X3T_SHM_OBJ_NAME_BUF_LEN, "Local\\x3t_shm_%s", channel_name);
    int n1 = snprintf(c2s_any_name, X3T_SHM_OBJ_NAME_BUF_LEN, "Local\\x3t_shm_%s_c2s_d", channel_name);
    return (n0 > 0 && (size_t)n0 < X3T_SHM_OBJ_NAME_BUF_LEN) &&
           (n1 > 0 && (size_t)n1 < X3T_SHM_OBJ_NAME_BUF_LEN);
}

static bool x3t_shm_format_slot_event_names(const char* channel_name,
                                            uint32_t slot_idx,
                                            char ev_s2c_d[X3T_SHM_OBJ_NAME_BUF_LEN],
                                            char ev_s2c_s[X3T_SHM_OBJ_NAME_BUF_LEN],
                                            char ev_c2s_s[X3T_SHM_OBJ_NAME_BUF_LEN]) {
    int n0 = snprintf(ev_s2c_d, X3T_SHM_OBJ_NAME_BUF_LEN, "Local\\x3t_shm_%s_s%u_d", channel_name, (unsigned)slot_idx);
    int n1 = snprintf(ev_s2c_s, X3T_SHM_OBJ_NAME_BUF_LEN, "Local\\x3t_shm_%s_s%u_ss", channel_name, (unsigned)slot_idx);
    int n2 = snprintf(ev_c2s_s, X3T_SHM_OBJ_NAME_BUF_LEN, "Local\\x3t_shm_%s_s%u_cs", channel_name, (unsigned)slot_idx);
    return (n0 > 0 && (size_t)n0 < X3T_SHM_OBJ_NAME_BUF_LEN) &&
           (n1 > 0 && (size_t)n1 < X3T_SHM_OBJ_NAME_BUF_LEN) &&
           (n2 > 0 && (size_t)n2 < X3T_SHM_OBJ_NAME_BUF_LEN);
}

/**
 * @brief Check whether the client's observed generation and slot ownership are still valid.
 */
static inline bool x3t_shm_client_gen_valid(const x3t_shm_transport_t* shm) {
    assert(shm && shm->ctrl && shm->client_slot);
    return (x3t_shm_atomic_load_u32_acq(&shm->ctrl->generation) == shm->generation) &&
           (x3t_shm_atomic_load_u32_acq(&shm->client_slot->slot_gen) == shm->slot_gen);
}

/**
 * @brief Check whether the channel is open and READY for the client (fast atomic check).
 */
static inline bool x3t_shm_client_channel_ready_fast(const x3t_shm_transport_t* shm) {
    assert(shm && shm->ctrl && shm->client_slot);
    return x3t_shm_client_gen_valid(shm) &&
           (x3t_shm_atomic_load_u32_acq(&shm->ctrl->state) == X3T_SHM_STATE_READY) &&
           (x3t_shm_atomic_load_u32_acq(&shm->ctrl->server_attached) != 0u) &&
           (x3t_shm_atomic_load_u32_acq(&shm->ctrl->server_pid) == shm->cached_server_pid) &&
           (x3t_shm_atomic_load_u32_acq(&shm->client_slot->client_attached) == 1u);
}

/**
 * @brief Full client-side peer liveness check including OS PID & start-time probe.
 */
static bool x3t_shm_client_is_peer_alive(const x3t_shm_transport_t* shm) {
    if (!shm->ctrl || !shm->client_slot)
        return false;
    if (!x3t_shm_client_channel_ready_fast(shm))
        return false;
    return x3t_shm_is_pid_alive_with_start(shm->cached_server_pid, shm->cached_server_start_time);
}

/**
 * @brief Check whether the server's channel header is still valid and READY.
 */
static inline bool x3t_shm_server_channel_ready(const x3t_shm_transport_t* shm) {
    assert(shm && shm->ctrl);
    return (x3t_shm_atomic_load_u32_acq(&shm->ctrl->state) == X3T_SHM_STATE_READY) &&
           (x3t_shm_atomic_load_u32_acq(&shm->ctrl->generation) == shm->generation);
}

/**
 * @brief Isolate and evict a single corrupted/misbehaving server client slot without
 *        affecting any other healthy clients on the 1:N hub (H-18 / H-21).
 */
static void x3t_shm_server_evict_slot(x3t_shm_transport_t* shm, uint32_t idx) {
    assert(shm && shm->ctrl && shm->server_slots);
    if (idx >= shm->cached_max_clients || idx >= shm->server_slots_count)
        return;

    x3t_shm_slot_t*              slot = &shm->ctrl->slots[idx];
    x3t_shm_server_slot_state_t* st   = &shm->server_slots[idx];

    uint32_t ev_gen = x3t_shm_atomic_fetch_add_u32(&slot->slot_gen, 1u) + 1u;
    if (ev_gen == 0u)
        ev_gen = x3t_shm_atomic_fetch_add_u32(&slot->slot_gen, 1u) + 1u;

    x3t_shm_atomic_store_u32_rel(&slot->client_attached, 0u);
    x3t_shm_atomic_store_u32_rel(&slot->client_pid, 0u);
    x3t_shm_atomic_store_u32_rel(&slot->last_client_pid, 0u);
    x3t_shm_atomic_store_u64_rel(&slot->client_start_time, 0ull);
    x3t_shm_atomic_store_u64_rel(&slot->c2s.head, 0ull);
    x3t_shm_atomic_store_u64_rel(&slot->c2s.tail, 0ull);
    x3t_shm_atomic_store_u32_rel(&slot->c2s.consumer_waiting, 0u);
    x3t_shm_atomic_store_u32_rel(&slot->c2s.producer_waiting, 0u);
    x3t_shm_atomic_store_u64_rel(&slot->s2c.head, 0ull);
    x3t_shm_atomic_store_u64_rel(&slot->s2c.tail, 0ull);
    x3t_shm_atomic_store_u32_rel(&slot->s2c.consumer_waiting, 0u);
    x3t_shm_atomic_store_u32_rel(&slot->s2c.producer_waiting, 0u);
    x3t_shm_fence_seq_cst();

    if (shm->server_slot_evs && idx < shm->server_slot_evs_count) {
        if (shm->server_slot_evs[idx].ev_s2c_data)
            SetEvent(shm->server_slot_evs[idx].ev_s2c_data);
        if (shm->server_slot_evs[idx].ev_c2s_space)
            SetEvent(shm->server_slot_evs[idx].ev_c2s_space);
    }

    st->observed_slot_gen = ev_gen;
    st->observed_pid      = 0u;
    st->observed_start_ts = 0ull;
    st->s2c_head          = 0ull;
    st->c2s_tail          = 0ull;
    st->has_session       = false;
    st->evicted           = true;

    if (shm->cached_max_clients > 0u)
        shm->rr_cursor = (idx + 1u) % shm->cached_max_clients;
}

/**
 * @brief Synchronize private per-slot server state with shared slot generation and PID.
 */
static int x3t_shm_server_sync_slot(x3t_shm_transport_t* shm, uint32_t idx, bool require_attached) {
    assert(shm && shm->ctrl && shm->server_slots);
    if (idx >= shm->cached_max_clients || idx >= shm->server_slots_count)
        return 0;

    x3t_shm_slot_t*              slot    = &shm->ctrl->slots[idx];
    x3t_shm_server_slot_state_t* st      = &shm->server_slots[idx];
    uint32_t                     att     = x3t_shm_atomic_load_u32_acq(&slot->client_attached);
    uint32_t                     cur_gen = x3t_shm_atomic_load_u32_acq(&slot->slot_gen);

    if (cur_gen == 0u || att == X3T_SHM_SLOT_INITIALIZING)
        return 0;
    if (att != 0u && att != 1u)
        return X3T_ERR_IO;
    if (st->evicted && cur_gen == st->observed_slot_gen)
        return 0;

    if (!st->has_session || cur_gen != st->observed_slot_gen) {
        if (att == 0u && require_attached)
            return 0;

        uint32_t cpid = (att == 1u)
                          ? x3t_shm_atomic_load_u32_acq(&slot->client_pid)
                          : x3t_shm_atomic_load_u32_acq(&slot->last_client_pid);
        uint64_t cstart = x3t_shm_atomic_load_u64_acq(&slot->client_start_time);

        /* Handle concurrent graceful close (client cleared client_attached then client_pid) */
        if (att == 1u && cpid == 0u) {
            uint32_t att2 = x3t_shm_atomic_load_u32_acq(&slot->client_attached);
            uint32_t gen2 = x3t_shm_atomic_load_u32_acq(&slot->slot_gen);
            if (att2 == 0u && gen2 == cur_gen) {
                att = 0u;
                if (require_attached)
                    return 0;
                cpid = x3t_shm_atomic_load_u32_acq(&slot->last_client_pid);
            }
        }

        if (cpid == 0u) {
            if (att == 1u)
                return X3T_ERR_IO;
            return 0;
        }
        if (cpid > (uint32_t)INT32_MAX)
            return X3T_ERR_IO;
        if (att == 1u) {
            if (!x3t_shm_is_pid_alive_with_start(cpid, cstart)) {
                /* If client gracefully detached and exited mid-check, allow RX drain */
                if (require_attached ||
                    x3t_shm_atomic_load_u32_acq(&slot->client_attached) != 0u ||
                    x3t_shm_atomic_load_u32_acq(&slot->slot_gen) != cur_gen ||
                    x3t_shm_win32_pid_is_other_user(cpid))
                    return 0;
            }
        } else if (x3t_shm_win32_pid_is_other_user(cpid))
            return X3T_ERR_IO;

        st->observed_slot_gen = cur_gen;
        st->observed_pid      = cpid;
        st->observed_start_ts = cstart;
        st->s2c_head          = 0ull;
        st->c2s_tail          = 0ull;
        st->has_session       = true;
        st->evicted           = false;
    } else if (att == 1u) {
        uint32_t cpid = x3t_shm_atomic_load_u32_acq(&slot->client_pid);
        if (cpid != st->observed_pid) {
            /* Graceful client close clears client_attached then client_pid; do not misclassify as tamper */
            if (cpid == 0u &&
                x3t_shm_atomic_load_u32_acq(&slot->client_attached) == 0u &&
                x3t_shm_atomic_load_u32_acq(&slot->slot_gen) == cur_gen) {
                if (require_attached)
                    return 0;
            } else
                return X3T_ERR_IO;
        }
    } else if (require_attached)
        return 0;

    return 1;
}

/**
 * @brief Count currently attached & alive clients on a server hub.
 */
static uint32_t x3t_shm_server_count_live_clients(const x3t_shm_transport_t* shm,
                                                  uint32_t* out_first_idx,
                                                  uint32_t* out_first_pid) {
    if (!shm->ctrl || !x3t_shm_server_channel_ready(shm))
        return 0u;
    uint32_t n_slots = shm->cached_max_clients;
    if (n_slots == 0u || n_slots > X3T_SHM_HARD_MAX_CLIENTS)
        return 0u;

    uint32_t count = 0u;
    for (uint32_t s = 0u; s < n_slots; s++) {
        x3t_shm_slot_t* slot = &shm->ctrl->slots[s];
        uint32_t cur_gen = x3t_shm_atomic_load_u32_acq(&slot->slot_gen);
        if (shm->server_slots && s < shm->server_slots_count &&
            shm->server_slots[s].evicted && cur_gen == shm->server_slots[s].observed_slot_gen)
            continue;
        if (x3t_shm_atomic_load_u32_acq(&slot->client_attached) == 1u) {
            uint32_t cpid   = x3t_shm_atomic_load_u32_acq(&slot->client_pid);
            uint64_t cstart = x3t_shm_atomic_load_u64_acq(&slot->client_start_time);
            if (shm->server_slots && s < shm->server_slots_count &&
                shm->server_slots[s].has_session && cur_gen == shm->server_slots[s].observed_slot_gen) {
                if (cpid != shm->server_slots[s].observed_pid)
                    continue;
                cstart = shm->server_slots[s].observed_start_ts;
            }
            if (x3t_shm_is_pid_alive_with_start(cpid, cstart)) {
                if (count == 0u) {
                    if (out_first_idx)
                        *out_first_idx = s;
                    if (out_first_pid)
                        *out_first_pid = cpid;
                }
                count++;
            }
        }
    }
    return count;
}

/**
 * @brief Check whether any client slot on the server has unread C2S data.
 */
static bool x3t_shm_server_any_c2s_data(const x3t_shm_transport_t* shm) {
    assert(shm && shm->ctrl);
    uint32_t n_slots = shm->cached_max_clients;
    if (n_slots == 0u || n_slots > X3T_SHM_HARD_MAX_CLIENTS || !shm->server_slots)
        return false;
    for (uint32_t s = 0u; s < n_slots; s++) {
        x3t_shm_slot_t* slot = &shm->ctrl->slots[s];
        const x3t_shm_server_slot_state_t* st = &shm->server_slots[s];
        uint32_t att     = x3t_shm_atomic_load_u32_acq(&slot->client_attached);
        uint32_t cur_gen = x3t_shm_atomic_load_u32_acq(&slot->slot_gen);
        if (cur_gen == 0u || att == X3T_SHM_SLOT_INITIALIZING)
            continue;
        if (st->evicted && cur_gen == st->observed_slot_gen)
            continue;
        if (!st->has_session && att == 0u &&
            x3t_shm_atomic_load_u32_acq(&slot->last_client_pid) == 0u)
            continue;
        uint64_t expected_tail = (st->has_session && cur_gen == st->observed_slot_gen)
                                   ? st->c2s_tail
                                   : 0ull;
        if (x3t_shm_ring_has_data_local(&slot->c2s, expected_tail))
            return true;
    }
    return false;
}

/**
 * @brief Flush batched per-slot SetEvent notifications on server.
 */
static void x3t_shm_server_flush_s2c_data_events(const x3t_shm_transport_t* shm, uint64_t mask) {
    if (!mask || !shm->server_slot_evs)
        return;
    uint32_t n_slots = X3T_MIN(shm->server_slot_evs_count, shm->cached_max_clients);
    n_slots = X3T_MIN(n_slots, (uint32_t)X3T_SHM_HARD_MAX_CLIENTS);
    for (uint32_t s = 0u; s < n_slots; s++) {
        if ((mask & (1ull << s)) != 0ull && shm->server_slot_evs[s].ev_s2c_data)
            SetEvent(shm->server_slot_evs[s].ev_s2c_data);
    }
}

static void x3t_shm_server_flush_c2s_space_events(const x3t_shm_transport_t* shm, uint64_t mask) {
    if (!mask || !shm->server_slot_evs)
        return;
    uint32_t n_slots = X3T_MIN(shm->server_slot_evs_count, shm->cached_max_clients);
    n_slots = X3T_MIN(n_slots, (uint32_t)X3T_SHM_HARD_MAX_CLIENTS);
    for (uint32_t s = 0u; s < n_slots; s++) {
        if ((mask & (1ull << s)) != 0ull && shm->server_slot_evs[s].ev_c2s_space)
            SetEvent(shm->server_slot_evs[s].ev_c2s_space);
    }
}

/* ========================================================================== */
/* Capabilities Query                                                         */
/* ========================================================================== */

static void x3t_shm_get_caps(const x3t_transport_t* t, x3t_transport_caps_t* out_caps) {
    assert(t && "t was NULL!");
    assert(out_caps && "out_caps was NULL!");

    out_caps->max_payload_size = t->max_payload_size;
    out_caps->max_batch_size   = t->max_batch_size;
    out_caps->flags            = X3T_CAP_MULTI_CLIENT |
                                 X3T_CAP_RELIABLE     |
                                 X3T_CAP_ORDERED      |
                                 X3T_CAP_IPC_LOCAL;
}

/* ========================================================================== */
/* Lifecycle Management                                                       */
/* ========================================================================== */

static x3t_result_t x3t_shm_init_internal(x3t_shm_transport_t* shm, const void* config, bool is_static) {
    assert(shm && "shm must not be NULL");

    shm->base.ops              = &x3t_transport_shm_ops;
    shm->base.flags            = 0;
    shm->base.max_payload_size = X3T_SHM_DEFAULT_MTU;
    shm->base.max_batch_size   = X3T_SHM_DEFAULT_BATCH;
    shm->base.timeout_ms       = (uint32_t)-1;
    shm->base.rx_pool          = NULL;
    shm->base.owns_rx_pool     = false;
    shm->base.is_static        = is_static;

    shm->channel_name[0]          = '\0';
    shm->ring_size                = X3T_SHM_DEFAULT_RING_SIZE;
    shm->spin_count               = X3T_SHM_DEFAULT_SPIN_COUNT;
    shm->max_clients              = X3T_SHM_DEFAULT_MAX_CLIENTS;
    shm->configured_max_clients   = X3T_SHM_DEFAULT_MAX_CLIENTS;
    shm->cached_max_clients       = 0u;
    shm->my_pid                   = (uint32_t)GetCurrentProcessId();
    shm->cached_server_pid        = 0u;
    shm->generation               = 0u;
    shm->slot_idx                 = 0u;
    shm->slot_gen                 = 0u;
    shm->rr_cursor                = 0u;
    shm->server_slot_evs_count    = 0u;
    shm->server_slots_count       = 0u;
    shm->my_start_time            = 0ull;
    shm->cached_server_start_time = 0ull;
    shm->cached_ring_capacity     = 0ull;
    shm->cached_rings_data_offset = 0ull;
    shm->cached_total_size        = 0ull;
    shm->client_c2s_head          = 0ull;
    shm->client_s2c_tail          = 0ull;
    memset(&shm->one_dst, 0, sizeof(shm->one_dst));
    shm->h_map                    = NULL;
    shm->view                     = NULL;
    shm->ctrl                     = NULL;
    shm->cached_rings_base        = NULL;
    shm->ev_c2s_any_data          = NULL;
    shm->server_slot_evs          = NULL;
    shm->server_slots             = NULL;
    shm->ev_s2c_data              = NULL;
    shm->ev_s2c_space             = NULL;
    shm->ev_c2s_space             = NULL;
    shm->client_slot              = NULL;
    shm->client_s2c_data          = NULL;
    shm->client_c2s_data          = NULL;

    if (config) {
        const x3t_shm_config_t* cfg = (const x3t_shm_config_t*)config;

        if (cfg->channel_name != NULL) {
            if (!x3t_shm_validate_channel_name(cfg->channel_name))
                return X3T_ERR_INVALID_ARG;
            size_t len = strlen(cfg->channel_name);
            assert(len < X3T_SHM_MAX_NAME_LEN && "validated channel_name exceeds buffer");
            memcpy(shm->channel_name, cfg->channel_name, len + 1u);
        }

        if (cfg->is_server)
            shm->base.flags |= X3T_SHM_FLAG_IS_SERVER;
        if (cfg->non_blocking)
            shm->base.flags |= X3T_SHM_FLAG_NONBLOCK;
        if (cfg->ring_size > 0u)
            shm->ring_size = x3t_shm_round_up_pow2_u32(cfg->ring_size);
        if (cfg->initial_mtu > 0u)
            shm->base.max_payload_size = X3T_MIN(cfg->initial_mtu, X3T_SHM_MAX_PAYLOAD);
        if (cfg->use_spin_count)
            shm->spin_count = cfg->spin_count;
        else if (cfg->spin_count > 0u)
            shm->spin_count = cfg->spin_count;
        if (cfg->max_clients > 0u) {
            uint32_t clamped = x3t_shm_clamp_max_clients(cfg->max_clients);
            shm->max_clients            = clamped;
            shm->configured_max_clients = clamped;
        }
    }

    /* FIXME: init_static currently allocates internal rx_pool on the heap; refactor to pure zero-heap static storage later. */
    shm->base.rx_pool = x3t_mempool_create(
        shm->base.max_payload_size,
        x3t_shm_rx_pool_chunk_count(shm->base.max_payload_size, shm->base.max_batch_size),
        X3T_MEMPOOL_CACHE_ALIGNED
    );
    if (!shm->base.rx_pool)
        return X3T_ERR_NO_MEM;
    shm->base.owns_rx_pool = true;

    return X3T_OK;
}

static x3t_result_t x3t_shm_create(x3t_transport_t** out_transport, const void* config) {
    if (!out_transport)
        return X3T_ERR_INVALID_ARG;

    x3t_shm_transport_t* shm = (x3t_shm_transport_t*)calloc(1, sizeof(x3t_shm_transport_t));
    if (!shm)
        return X3T_ERR_NO_MEM;

    x3t_result_t res = x3t_shm_init_internal(shm, config, false);
    if (res != X3T_OK) {
        if (shm->base.owns_rx_pool && shm->base.rx_pool) {
            x3t_mempool_destroy(shm->base.rx_pool);
            shm->base.rx_pool      = NULL;
            shm->base.owns_rx_pool = false;
        }
        free(shm);
        return res;
    }

    *out_transport = &shm->base;
    return X3T_OK;
}

static x3t_result_t x3t_shm_init_static(x3t_transport_t* storage, size_t storage_size, const void* config) {
    if (!storage)
        return X3T_ERR_INVALID_ARG;
    if (storage_size < sizeof(x3t_shm_transport_t))
        return X3T_ERR_NO_MEM;

    memset(storage, 0, sizeof(x3t_shm_transport_t));
    x3t_shm_transport_t* shm = (x3t_shm_transport_t*)storage;

    /* FIXME: init_static currently allocates internal rx_pool on the heap; refactor to pure zero-heap static storage later. */
    x3t_result_t res = x3t_shm_init_internal(shm, config, true);
    if (res != X3T_OK) {
        if (shm->base.owns_rx_pool && shm->base.rx_pool) {
            x3t_mempool_destroy(shm->base.rx_pool);
            shm->base.rx_pool      = NULL;
            shm->base.owns_rx_pool = false;
        }
        memset(storage, 0, sizeof(x3t_shm_transport_t));
        return res;
    }

    return X3T_OK;
}

static void x3t_shm_destroy(x3t_transport_t* t) {
    if (!t)
        return;
    x3t_shm_transport_t* shm = x3t_shm_cast(t);

    if (t->flags & X3T_SHM_FLAG_OPEN)
        (void)x3t_shm_close(t);
    if (shm->server_slot_evs) {
        x3t_shm_free_slot_events(shm->server_slot_evs, shm->server_slot_evs_count);
        shm->server_slot_evs       = NULL;
        shm->server_slot_evs_count = 0u;
    }
    if (shm->server_slots) {
        free(shm->server_slots);
        shm->server_slots       = NULL;
        shm->server_slots_count = 0u;
    }
    if (t->owns_rx_pool && t->rx_pool) {
        x3t_mempool_destroy(t->rx_pool);
        t->rx_pool      = NULL;
        t->owns_rx_pool = false;
    }

    bool was_static = t->is_static;
    if (!was_static)
        free(shm);
}

/* ========================================================================== */
/* Open / Close Channel Operations                                            */
/* ========================================================================== */

static x3t_result_t x3t_shm_open_server(x3t_transport_t* t,
                                        x3t_shm_transport_t* shm,
                                        const char map_name[X3T_SHM_OBJ_NAME_BUF_LEN],
                                        const char c2s_any_name[X3T_SHM_OBJ_NAME_BUF_LEN]) {
    assert(t && shm && "t and shm must not be NULL");

    /* Ensure ring capacity holds at least one maximum-MTU framed record */
    uint64_t min_rec = x3t_shm_record_size(t->max_payload_size);
    if (min_rec > (uint64_t)X3T_SHM_MAX_RING_SIZE)
        return X3T_ERR_INVALID_ARG;
    uint32_t eff_ring = x3t_shm_round_up_pow2_u32(shm->ring_size);
    if ((uint64_t)eff_ring < min_rec) {
        eff_ring = x3t_shm_round_up_pow2_u32((uint32_t)min_rec);
        if ((uint64_t)eff_ring < min_rec)
            return X3T_ERR_INVALID_ARG;
    }
    shm->ring_size   = eff_ring;
    shm->max_clients = x3t_shm_clamp_max_clients(shm->configured_max_clients);

    uint64_t rings_off  = 0u;
    uint64_t total_size = 0u;
    if (!x3t_shm_calc_layout_multi((uint64_t)shm->ring_size, shm->max_clients, &rings_off, &total_size))
        return X3T_ERR_NO_MEM;

    /* Build owner-only SECURITY_ATTRIBUTES for all kernel objects (H-23) */
    x3t_shm_win32_sec_t sec;
    if (!x3t_shm_win32_sec_init(&sec))
        return X3T_ERR_IO;

    /* Serialize concurrent server open / crash reclamation via owner-only named mutex */
    char init_mtx_name[X3T_SHM_OBJ_NAME_BUF_LEN];
    if (!x3t_shm_format_init_mutex_name(shm->channel_name, init_mtx_name)) {
        x3t_shm_win32_sec_cleanup(&sec);
        return X3T_ERR_INVALID_ARG;
    }

    SetLastError(0);
    HANDLE h_init_mtx = CreateMutexA(&sec.sa, FALSE, init_mtx_name);
    DWORD mtx_err = GetLastError();
    if (!h_init_mtx) {
        x3t_shm_win32_sec_cleanup(&sec);
        return X3T_ERR_IO;
    }
    if (mtx_err == ERROR_ALREADY_EXISTS &&
        !x3t_shm_win32_verify_object_owner(h_init_mtx, sec.user_sid)) {
        CloseHandle(h_init_mtx);
        x3t_shm_win32_sec_cleanup(&sec);
        return X3T_ERR_IO;
    }

    DWORD mtx_wr = WaitForSingleObject(h_init_mtx, X3T_SHM_INIT_MUTEX_WAIT_MS);
    if (mtx_wr != WAIT_OBJECT_0 && mtx_wr != WAIT_ABANDONED) {
        CloseHandle(h_init_mtx);
        x3t_shm_win32_sec_cleanup(&sec);
        return X3T_ERR_IO;
    }

    x3t_result_t                 res            = X3T_ERR_IO;
    HANDLE                       h_map          = NULL;
    void*                        view           = NULL;
    x3t_shm_ctrl_t*              ctrl           = NULL;
    HANDLE                       ev_c2s_any     = NULL;
    x3t_shm_win32_slot_events_t* slot_evs       = NULL;
    x3t_shm_server_slot_state_t* server_slots   = NULL;
    bool                         marked_init    = false;
    bool                         reclaimed      = false;
    uint32_t                     old_max_slots  = 0u;
    uint32_t                     next_gen       = 1u;

    SetLastError(0);
    h_map = CreateFileMappingA(
        INVALID_HANDLE_VALUE,
        &sec.sa,
        PAGE_READWRITE,
        (DWORD)(total_size >> 32),
        (DWORD)(total_size & 0xFFFFFFFFu),
        map_name
    );
    DWORD map_err = GetLastError();
    if (!h_map) {
        res = X3T_ERR_IO;
        goto cleanup;
    }

    if (map_err == ERROR_ALREADY_EXISTS) {
        /* Reject foreign-owned or undersized or non-x3t mappings (H-23) */
        if (!x3t_shm_win32_verify_object_owner(h_map, sec.user_sid)) {
            res = X3T_ERR_IO;
            goto cleanup;
        }
        void* probe = MapViewOfFile(h_map, FILE_MAP_READ, 0, 0, sizeof(x3t_shm_ctrl_t));
        if (!probe) {
            res = X3T_ERR_IO;
            goto cleanup;
        }
        if (!x3t_shm_win32_verify_view_size(probe, sizeof(x3t_shm_ctrl_t))) {
            UnmapViewOfFile(probe);
            res = X3T_ERR_IO;
            goto cleanup;
        }
        const x3t_shm_ctrl_t* existing = (const x3t_shm_ctrl_t*)probe;

        if (existing->magic != X3T_SHM_CTRL_MAGIC ||
            existing->version != X3T_SHM_CTRL_VERSION) {
            UnmapViewOfFile(probe);
            res = X3T_ERR_IO;
            goto cleanup;
        }

        uint32_t srv_att   = x3t_shm_atomic_load_u32_acq((volatile uint32_t*)&existing->server_attached);
        uint32_t srv_pid   = x3t_shm_atomic_load_u32_acq((volatile uint32_t*)&existing->server_pid);
        uint32_t srv_state = x3t_shm_atomic_load_u32_acq((volatile uint32_t*)&existing->state);
        uint64_t srv_start = x3t_shm_atomic_load_u64_acq((volatile uint64_t*)&existing->server_start_time);
        if ((srv_att == 1u || srv_state == X3T_SHM_STATE_INIT) &&
            srv_pid != 0u &&
            x3t_shm_is_pid_alive_with_start(srv_pid, srv_start)) {
            UnmapViewOfFile(probe);
            res = X3T_ERR_IO;
            goto cleanup;
        }

        /* Verify existing mapping is large enough for the requested geometry */
        if (existing->total_shm_size < total_size) {
            UnmapViewOfFile(probe);
            res = X3T_ERR_IO;
            goto cleanup;
        }
        if (existing->max_clients >= 1u &&
            existing->max_clients <= X3T_SHM_HARD_MAX_CLIENTS)
            old_max_slots = existing->max_clients;
        next_gen = x3t_shm_atomic_load_u32_acq((volatile uint32_t*)&existing->generation) + 1u;
        if (next_gen == 0u)
            next_gen = 1u;
        reclaimed = true;
        UnmapViewOfFile(probe);
    }

    view = MapViewOfFile(h_map, FILE_MAP_ALL_ACCESS, 0, 0, (SIZE_T)total_size);
    if (!view || !x3t_shm_win32_verify_view_size(view, (size_t)total_size)) {
        res = X3T_ERR_IO;
        goto cleanup;
    }
    ctrl = (x3t_shm_ctrl_t*)view;

    /* Allocate private per-slot state and kernel event table BEFORE publishing state */
    server_slots = (x3t_shm_server_slot_state_t*)calloc(
        shm->max_clients, sizeof(x3t_shm_server_slot_state_t)
    );
    if (!server_slots) {
        res = X3T_ERR_NO_MEM;
        goto cleanup;
    }

    slot_evs = (x3t_shm_win32_slot_events_t*)calloc(shm->max_clients, sizeof(x3t_shm_win32_slot_events_t));
    if (!slot_evs) {
        res = X3T_ERR_NO_MEM;
        goto cleanup;
    }

    SetLastError(0);
    ev_c2s_any = CreateEventA(&sec.sa, FALSE, FALSE, c2s_any_name);
    if (!ev_c2s_any ||
        (GetLastError() == ERROR_ALREADY_EXISTS &&
         !x3t_shm_win32_verify_object_owner(ev_c2s_any, sec.user_sid))) {
        res = X3T_ERR_IO;
        goto cleanup;
    }

    for (uint32_t s = 0u; s < shm->max_clients; s++) {
        char ev_s2c_d_name[X3T_SHM_OBJ_NAME_BUF_LEN];
        char ev_s2c_s_name[X3T_SHM_OBJ_NAME_BUF_LEN];
        char ev_c2s_s_name[X3T_SHM_OBJ_NAME_BUF_LEN];
        if (!x3t_shm_format_slot_event_names(shm->channel_name, s,
                                             ev_s2c_d_name, ev_s2c_s_name, ev_c2s_s_name)) {
            res = X3T_ERR_INVALID_ARG;
            goto cleanup;
        }
        SetLastError(0);
        slot_evs[s].ev_s2c_data = CreateEventA(&sec.sa, FALSE, FALSE, ev_s2c_d_name);
        if (!slot_evs[s].ev_s2c_data ||
            (GetLastError() == ERROR_ALREADY_EXISTS &&
             !x3t_shm_win32_verify_object_owner(slot_evs[s].ev_s2c_data, sec.user_sid))) {
            res = X3T_ERR_IO;
            goto cleanup;
        }
        SetLastError(0);
        slot_evs[s].ev_s2c_space = CreateEventA(&sec.sa, FALSE, FALSE, ev_s2c_s_name);
        if (!slot_evs[s].ev_s2c_space ||
            (GetLastError() == ERROR_ALREADY_EXISTS &&
             !x3t_shm_win32_verify_object_owner(slot_evs[s].ev_s2c_space, sec.user_sid))) {
            res = X3T_ERR_IO;
            goto cleanup;
        }
        SetLastError(0);
        slot_evs[s].ev_c2s_space = CreateEventA(&sec.sa, FALSE, FALSE, ev_c2s_s_name);
        if (!slot_evs[s].ev_c2s_space ||
            (GetLastError() == ERROR_ALREADY_EXISTS &&
             !x3t_shm_win32_verify_object_owner(slot_evs[s].ev_c2s_space, sec.user_sid))) {
            res = X3T_ERR_IO;
            goto cleanup;
        }
    }

    /* Transition control block to INIT and bump ctrl generation + every slot_gen (H-23) */
    x3t_shm_atomic_store_u32_rel(&ctrl->state, X3T_SHM_STATE_INIT);
    marked_init = true;
    x3t_shm_atomic_store_u32_rel(&ctrl->generation, next_gen);
    x3t_shm_fence_seq_cst();

    memset(ctrl->pad0, 0, sizeof(ctrl->pad0));
    memset(ctrl->pad1, 0, sizeof(ctrl->pad1));
    for (uint32_t s = 0u; s < X3T_SHM_HARD_MAX_CLIENTS; s++) {
        x3t_shm_slot_t* sl = &ctrl->slots[s];
        uint32_t next_sgen = 0u;
        if (reclaimed) {
            next_sgen = x3t_shm_atomic_load_u32_acq(&sl->slot_gen) + 1u;
            if (next_sgen == 0u)
                next_sgen = 1u;
        }
        x3t_shm_atomic_store_u32_rel(&sl->client_attached, 0u);
        x3t_shm_atomic_store_u32_rel(&sl->client_pid, 0u);
        x3t_shm_atomic_store_u32_rel(&sl->last_client_pid, 0u);
        x3t_shm_atomic_store_u64_rel(&sl->client_start_time, 0ull);
        x3t_shm_atomic_store_u32_rel(&sl->slot_gen, next_sgen);
        x3t_shm_atomic_store_u64_rel(&sl->s2c.head, 0ull);
        x3t_shm_atomic_store_u64_rel(&sl->s2c.tail, 0ull);
        x3t_shm_atomic_store_u32_rel(&sl->s2c.consumer_waiting, 0u);
        x3t_shm_atomic_store_u32_rel(&sl->s2c.producer_waiting, 0u);
        x3t_shm_atomic_store_u64_rel(&sl->c2s.head, 0ull);
        x3t_shm_atomic_store_u64_rel(&sl->c2s.tail, 0ull);
        x3t_shm_atomic_store_u32_rel(&sl->c2s.consumer_waiting, 0u);
        x3t_shm_atomic_store_u32_rel(&sl->c2s.producer_waiting, 0u);
        memset(sl->pad_hdr, 0, sizeof(sl->pad_hdr));
    }

    ctrl->magic             = X3T_SHM_CTRL_MAGIC;
    ctrl->version           = X3T_SHM_CTRL_VERSION;
    ctrl->max_payload_size  = t->max_payload_size;
    ctrl->ring_capacity     = (uint64_t)shm->ring_size;
    ctrl->max_clients       = shm->max_clients;
    ctrl->reserved0         = 0u;
    ctrl->rings_data_offset = rings_off;
    ctrl->total_shm_size    = total_size;

    x3t_shm_atomic_store_u32_rel(&ctrl->server_pid, shm->my_pid);
    x3t_shm_atomic_store_u64_rel(&ctrl->server_start_time, shm->my_start_time);
    x3t_shm_atomic_store_u32_rel(&ctrl->server_attached, 1u);
    x3t_shm_atomic_store_u32_rel(&ctrl->server_waiting, 0u);
    x3t_shm_atomic_store_u32_rel(&ctrl->generation, next_gen);

    /* Publish READY after all geometry and events are live; do NOT ResetEvent on reclaim */
    x3t_shm_fence_seq_cst();
    x3t_shm_atomic_store_u32_rel(&ctrl->state, X3T_SHM_STATE_READY);

    if (reclaimed) {
        /* Wake any stale old-generation clients so they immediately observe gen != shm->generation */
        for (uint32_t s = 0u; s < shm->max_clients; s++) {
            SetEvent(slot_evs[s].ev_s2c_data);
            SetEvent(slot_evs[s].ev_c2s_space);
        }
        for (uint32_t s = shm->max_clients; s < old_max_slots; s++) {
            char ev_s2c_d_name[X3T_SHM_OBJ_NAME_BUF_LEN];
            char ev_s2c_s_name[X3T_SHM_OBJ_NAME_BUF_LEN];
            char ev_c2s_s_name[X3T_SHM_OBJ_NAME_BUF_LEN];
            if (x3t_shm_format_slot_event_names(shm->channel_name, s,
                                                ev_s2c_d_name, ev_s2c_s_name, ev_c2s_s_name)) {
                HANDLE h_d = OpenEventA(EVENT_MODIFY_STATE | READ_CONTROL, FALSE, ev_s2c_d_name);
                if (h_d) {
                    if (x3t_shm_win32_verify_object_owner(h_d, sec.user_sid))
                        SetEvent(h_d);
                    CloseHandle(h_d);
                }
                HANDLE h_cs = OpenEventA(EVENT_MODIFY_STATE | READ_CONTROL, FALSE, ev_c2s_s_name);
                if (h_cs) {
                    if (x3t_shm_win32_verify_object_owner(h_cs, sec.user_sid))
                        SetEvent(h_cs);
                    CloseHandle(h_cs);
                }
            }
        }
    }

    /* Cache validated geometry and precomputed ring pointers privately (C-08) */
    uint8_t* rings_base = (uint8_t*)view + (size_t)rings_off;
    for (uint32_t s = 0u; s < shm->max_clients; s++) {
        server_slots[s].s2c_data          = x3t_shm_slot_s2c_data_cached(
            rings_base, (uint64_t)shm->ring_size, shm->max_clients, s
        );
        server_slots[s].c2s_data          = x3t_shm_slot_c2s_data_cached(
            rings_base, (uint64_t)shm->ring_size, shm->max_clients, s
        );
        server_slots[s].observed_slot_gen = x3t_shm_atomic_load_u32_acq(&ctrl->slots[s].slot_gen);
    }

    shm->h_map                    = h_map;
    shm->view                     = view;
    shm->ctrl                     = ctrl;
    shm->cached_ring_capacity     = (uint64_t)shm->ring_size;
    shm->cached_rings_data_offset = rings_off;
    shm->cached_total_size        = total_size;
    shm->cached_max_clients       = shm->max_clients;
    shm->cached_server_pid        = shm->my_pid;
    shm->cached_server_start_time = shm->my_start_time;
    shm->cached_rings_base        = rings_base;
    shm->ev_c2s_any_data          = ev_c2s_any;
    shm->server_slot_evs          = slot_evs;
    shm->server_slot_evs_count    = shm->max_clients;
    shm->server_slots             = server_slots;
    shm->server_slots_count       = shm->max_clients;
    shm->generation               = next_gen;
    shm->rr_cursor                = 0u;
    t->flags                     |= X3T_SHM_FLAG_OPEN;

    ReleaseMutex(h_init_mtx);
    CloseHandle(h_init_mtx);
    x3t_shm_win32_sec_cleanup(&sec);
    return X3T_OK;

cleanup:
    if (marked_init && ctrl) {
        x3t_shm_atomic_store_u32_rel(&ctrl->server_attached, 0u);
        x3t_shm_atomic_store_u32_rel(&ctrl->state, X3T_SHM_STATE_CLOSED);
        x3t_shm_fence_seq_cst();
    }
    x3t_shm_free_slot_events(slot_evs, shm->max_clients);
    free(server_slots);
    x3t_shm_close_handle(&ev_c2s_any);
    if (view)
        UnmapViewOfFile(view);
    x3t_shm_close_handle(&h_map);
    ReleaseMutex(h_init_mtx);
    CloseHandle(h_init_mtx);
    x3t_shm_win32_sec_cleanup(&sec);
    return res;
}

static x3t_result_t x3t_shm_open_client(x3t_transport_t* t,
                                        x3t_shm_transport_t* shm,
                                        const char map_name[X3T_SHM_OBJ_NAME_BUF_LEN],
                                        const char c2s_any_name[X3T_SHM_OBJ_NAME_BUF_LEN]) {
    assert(t && shm && "t and shm must not be NULL");

    x3t_shm_win32_sec_t sec;
    if (!x3t_shm_win32_sec_init(&sec))
        return X3T_ERR_IO;

    HANDLE h_map = OpenFileMappingA(FILE_MAP_ALL_ACCESS, FALSE, map_name);
    if (!h_map) {
        x3t_shm_win32_sec_cleanup(&sec);
        return X3T_ERR_NOT_READY;
    }
    if (!x3t_shm_win32_verify_object_owner(h_map, sec.user_sid)) {
        CloseHandle(h_map);
        x3t_shm_win32_sec_cleanup(&sec);
        return X3T_ERR_IO;
    }

    /* Step 1: Map control header READ-ONLY first to safely validate geometry (H-23) */
    void* hdr_view = MapViewOfFile(h_map, FILE_MAP_READ, 0, 0, sizeof(x3t_shm_ctrl_t));
    if (!hdr_view || !x3t_shm_win32_verify_view_size(hdr_view, sizeof(x3t_shm_ctrl_t))) {
        if (hdr_view)
            UnmapViewOfFile(hdr_view);
        CloseHandle(h_map);
        x3t_shm_win32_sec_cleanup(&sec);
        return X3T_ERR_IO;
    }

    x3t_shm_ctrl_t* hdr = (x3t_shm_ctrl_t*)hdr_view;

    /* Wait briefly if server is still transitioning out of INIT */
    uint32_t state = x3t_shm_atomic_load_u32_acq(&hdr->state);
    if (state == X3T_SHM_STATE_INIT) {
        ULONGLONG start_ms = GetTickCount64();
        uint32_t spins = 0u;
        while (state == X3T_SHM_STATE_INIT) {
            if (spins < 500u) {
                x3t_shm_cpu_relax();
                spins++;
            } else {
                if ((GetTickCount64() - start_ms) >= X3T_SHM_INIT_WAIT_MS)
                    break;
                Sleep(1);
            }
            state = x3t_shm_atomic_load_u32_acq(&hdr->state);
        }
    }

    if (state != X3T_SHM_STATE_READY) {
        UnmapViewOfFile(hdr_view);
        CloseHandle(h_map);
        x3t_shm_win32_sec_cleanup(&sec);
        return X3T_ERR_NOT_READY;
    }

    uint32_t magic       = hdr->magic;
    uint32_t version     = hdr->version;
    uint32_t srv_mtu     = hdr->max_payload_size;
    uint64_t ring_cap    = hdr->ring_capacity;
    uint32_t max_clients = hdr->max_clients;
    uint64_t rings_off   = hdr->rings_data_offset;
    uint64_t total_size  = hdr->total_shm_size;
    uint32_t gen         = x3t_shm_atomic_load_u32_acq(&hdr->generation);
    uint32_t srv_pid     = x3t_shm_atomic_load_u32_acq(&hdr->server_pid);
    uint64_t srv_start   = x3t_shm_atomic_load_u64_acq(&hdr->server_start_time);

    UnmapViewOfFile(hdr_view);

    /* Validate exact multi-slot hub geometry ONCE before full view map (C-08) */
    uint64_t exp_rings_off = 0u;
    uint64_t exp_total     = 0u;
    bool geom_ok = (magic == X3T_SHM_CTRL_MAGIC) &&
                   (version == X3T_SHM_CTRL_VERSION) &&
                   (srv_mtu >= X3T_SHM_MIN_PAYLOAD && srv_mtu <= X3T_SHM_MAX_PAYLOAD) &&
                   x3t_shm_calc_layout_multi(ring_cap, max_clients, &exp_rings_off, &exp_total) &&
                   (rings_off == exp_rings_off) &&
                   (total_size == exp_total);
    if (!geom_ok) {
        CloseHandle(h_map);
        x3t_shm_win32_sec_cleanup(&sec);
        return X3T_ERR_IO;
    }

    /* Validate custom caller-owned RX pool chunk size against server MTU */
    if (!t->owns_rx_pool && t->rx_pool && x3t_mempool_chunk_size(t->rx_pool) < (size_t)srv_mtu) {
        CloseHandle(h_map);
        x3t_shm_win32_sec_cleanup(&sec);
        return X3T_ERR_INVALID_ARG;
    }

    /* Atomically prepare resized owned RX pool if chunk size differs from server MTU */
    x3t_mempool_t* replacement_pool = NULL;
    if (t->owns_rx_pool && (!t->rx_pool || x3t_mempool_chunk_size(t->rx_pool) != (size_t)srv_mtu)) {
        replacement_pool = x3t_mempool_create(
            srv_mtu,
            x3t_shm_rx_pool_chunk_count(srv_mtu, t->max_batch_size),
            X3T_MEMPOOL_CACHE_ALIGNED
        );
        if (!replacement_pool) {
            CloseHandle(h_map);
            x3t_shm_win32_sec_cleanup(&sec);
            return X3T_ERR_NO_MEM;
        }
    }

    /* Step 2: Map the full shared-memory region and verify view size via VirtualQuery */
    void* view = MapViewOfFile(h_map, FILE_MAP_ALL_ACCESS, 0, 0, (SIZE_T)total_size);
    if (!view || !x3t_shm_win32_verify_view_size(view, (size_t)total_size)) {
        if (view)
            UnmapViewOfFile(view);
        if (replacement_pool)
            x3t_mempool_destroy(replacement_pool);
        CloseHandle(h_map);
        x3t_shm_win32_sec_cleanup(&sec);
        return X3T_ERR_IO;
    }

    x3t_shm_ctrl_t* ctrl = (x3t_shm_ctrl_t*)view;
    if (x3t_shm_atomic_load_u32_acq(&ctrl->state) != X3T_SHM_STATE_READY ||
        x3t_shm_atomic_load_u32_acq(&ctrl->generation) != gen ||
        x3t_shm_atomic_load_u32_acq(&ctrl->server_attached) == 0u ||
        x3t_shm_atomic_load_u32_acq(&ctrl->server_pid) != srv_pid ||
        x3t_shm_atomic_load_u64_acq(&ctrl->server_start_time) != srv_start ||
        !x3t_shm_is_pid_alive_with_start(srv_pid, srv_start)) {
        if (replacement_pool)
            x3t_mempool_destroy(replacement_pool);
        UnmapViewOfFile(view);
        CloseHandle(h_map);
        x3t_shm_win32_sec_cleanup(&sec);
        return X3T_ERR_NOT_READY;
    }

    /* Step 3: Open shared C2S wakeup event and verify owner SID */
    HANDLE ev_c2s_any = OpenEventA(EVENT_MODIFY_STATE | SYNCHRONIZE | READ_CONTROL, FALSE, c2s_any_name);
    if (!ev_c2s_any || !x3t_shm_win32_verify_object_owner(ev_c2s_any, sec.user_sid)) {
        if (ev_c2s_any)
            CloseHandle(ev_c2s_any);
        if (replacement_pool)
            x3t_mempool_destroy(replacement_pool);
        UnmapViewOfFile(view);
        CloseHandle(h_map);
        x3t_shm_win32_sec_cleanup(&sec);
        return X3T_ERR_NOT_READY;
    }

    /* Step 4: Scan slots 0..max_clients-1 and atomically claim a free or dead-PID slot */
    bool     claimed       = false;
    uint32_t claimed_idx   = 0u;
    uint32_t transit_spins = 0u;

    for (;;) {
        bool saw_transit = false;

        /* Pass 0 prefers free slots with empty C2S rings; Pass 1 claims any free/dead slot */
        for (uint32_t pass = 0u; pass < 2u && !claimed; pass++) {
            for (uint32_t idx = 0u; idx < max_clients; idx++) {
                x3t_shm_slot_t* slot = &ctrl->slots[idx];
                uint32_t cur_pid = x3t_shm_atomic_load_u32_acq(&slot->client_pid);

                if (cur_pid == 0u) {
                    if (pass == 0u && x3t_shm_ring_has_data_raw(&slot->c2s))
                        continue;
                    if (x3t_shm_atomic_cas_u32(&slot->client_pid, 0u, shm->my_pid)) {
                        claimed     = true;
                        claimed_idx = idx;
                        break;
                    }
                    saw_transit = true;
                    continue;
                }

                uint64_t cur_start = x3t_shm_atomic_load_u64_acq(&slot->client_start_time);
                if (pass == 1u && !x3t_shm_is_pid_alive_with_start(cur_pid, cur_start)) {
                    if (x3t_shm_atomic_cas_u32(&slot->client_pid, cur_pid, shm->my_pid)) {
                        claimed     = true;
                        claimed_idx = idx;
                        break;
                    }
                    saw_transit = true;
                    continue;
                }

                if (x3t_shm_atomic_load_u32_acq(&slot->client_attached) != 1u)
                    saw_transit = true;
            }
        }

        if (claimed)
            break;
        if (x3t_shm_atomic_load_u32_acq(&ctrl->state) != X3T_SHM_STATE_READY ||
            x3t_shm_atomic_load_u32_acq(&ctrl->generation) != gen)
            break;
        if (!saw_transit || transit_spins >= 2000u)
            break;
        if (transit_spins < 200u)
            x3t_shm_cpu_relax();
        else
            Sleep(0);
        transit_spins++;
    }

    if (!claimed) {
        if (replacement_pool)
            x3t_mempool_destroy(replacement_pool);
        CloseHandle(ev_c2s_any);
        UnmapViewOfFile(view);
        CloseHandle(h_map);
        x3t_shm_win32_sec_cleanup(&sec);
        return X3T_ERR_IO;
    }

    /* Step 5: Reset stale slot state & bump slot_gen BEFORE opening events / publishing attached */
    x3t_shm_slot_t* slot = &ctrl->slots[claimed_idx];
    x3t_shm_atomic_store_u32_rel(&slot->client_attached, X3T_SHM_SLOT_INITIALIZING);
    uint32_t new_slot_gen = x3t_shm_atomic_fetch_add_u32(&slot->slot_gen, 1u) + 1u;
    if (new_slot_gen == 0u)
        new_slot_gen = x3t_shm_atomic_fetch_add_u32(&slot->slot_gen, 1u) + 1u;
    x3t_shm_fence_seq_cst();

    x3t_shm_atomic_store_u32_rel(&slot->last_client_pid, shm->my_pid);
    x3t_shm_atomic_store_u64_rel(&slot->client_start_time, shm->my_start_time);
    x3t_shm_atomic_store_u64_rel(&slot->s2c.head, 0ull);
    x3t_shm_atomic_store_u64_rel(&slot->s2c.tail, 0ull);
    x3t_shm_atomic_store_u32_rel(&slot->s2c.consumer_waiting, 0u);
    x3t_shm_atomic_store_u32_rel(&slot->s2c.producer_waiting, 0u);
    x3t_shm_atomic_store_u64_rel(&slot->c2s.head, 0ull);
    x3t_shm_atomic_store_u64_rel(&slot->c2s.tail, 0ull);
    x3t_shm_atomic_store_u32_rel(&slot->c2s.consumer_waiting, 0u);
    x3t_shm_atomic_store_u32_rel(&slot->c2s.producer_waiting, 0u);

    /* Open per-slot named events and verify owner SID */
    char ev_s2c_d_name[X3T_SHM_OBJ_NAME_BUF_LEN];
    char ev_s2c_s_name[X3T_SHM_OBJ_NAME_BUF_LEN];
    char ev_c2s_s_name[X3T_SHM_OBJ_NAME_BUF_LEN];
    HANDLE ev_s2c_d = NULL;
    HANDLE ev_s2c_s = NULL;
    HANDLE ev_c2s_s = NULL;

    if (x3t_shm_format_slot_event_names(shm->channel_name, claimed_idx,
                                        ev_s2c_d_name, ev_s2c_s_name, ev_c2s_s_name)) {
        ev_s2c_d = OpenEventA(EVENT_MODIFY_STATE | SYNCHRONIZE | READ_CONTROL, FALSE, ev_s2c_d_name);
        ev_s2c_s = OpenEventA(EVENT_MODIFY_STATE | SYNCHRONIZE | READ_CONTROL, FALSE, ev_s2c_s_name);
        ev_c2s_s = OpenEventA(EVENT_MODIFY_STATE | SYNCHRONIZE | READ_CONTROL, FALSE, ev_c2s_s_name);
    }

    if (!ev_s2c_d || !ev_s2c_s || !ev_c2s_s ||
        !x3t_shm_win32_verify_object_owner(ev_s2c_d, sec.user_sid) ||
        !x3t_shm_win32_verify_object_owner(ev_s2c_s, sec.user_sid) ||
        !x3t_shm_win32_verify_object_owner(ev_c2s_s, sec.user_sid)) {
        if (x3t_shm_atomic_load_u32_acq(&ctrl->generation) == gen &&
            x3t_shm_atomic_load_u32_acq(&slot->slot_gen) == new_slot_gen) {
            x3t_shm_atomic_store_u32_rel(&slot->client_attached, 0u);
            (void)x3t_shm_atomic_cas_u32(&slot->client_pid, shm->my_pid, 0u);
        }
        x3t_shm_close_handle(&ev_s2c_d);
        x3t_shm_close_handle(&ev_s2c_s);
        x3t_shm_close_handle(&ev_c2s_s);
        CloseHandle(ev_c2s_any);
        if (replacement_pool)
            x3t_mempool_destroy(replacement_pool);
        UnmapViewOfFile(view);
        CloseHandle(h_map);
        x3t_shm_win32_sec_cleanup(&sec);
        return X3T_ERR_NOT_READY;
    }

    x3t_shm_fence_seq_cst();
    x3t_shm_atomic_store_u32_rel(&slot->client_attached, 1u);
    x3t_shm_fence_seq_cst();

    /* Verify server did not close or rotate generation while we initialized our slot */
    if (x3t_shm_atomic_load_u32_acq(&ctrl->state) != X3T_SHM_STATE_READY ||
        x3t_shm_atomic_load_u32_acq(&ctrl->generation) != gen ||
        x3t_shm_atomic_load_u32_acq(&ctrl->server_attached) == 0u) {
        if (x3t_shm_atomic_load_u32_acq(&ctrl->generation) == gen &&
            x3t_shm_atomic_load_u32_acq(&slot->slot_gen) == new_slot_gen) {
            x3t_shm_atomic_store_u32_rel(&slot->client_attached, 0u);
            (void)x3t_shm_atomic_cas_u32(&slot->client_pid, shm->my_pid, 0u);
        }
        x3t_shm_close_handle(&ev_s2c_d);
        x3t_shm_close_handle(&ev_s2c_s);
        x3t_shm_close_handle(&ev_c2s_s);
        CloseHandle(ev_c2s_any);
        if (replacement_pool)
            x3t_mempool_destroy(replacement_pool);
        UnmapViewOfFile(view);
        CloseHandle(h_map);
        x3t_shm_win32_sec_cleanup(&sec);
        return X3T_ERR_NOT_READY;
    }

    /* Commit synchronized MTU, cached geometry, private cursors, and replacement RX pool */
    if (replacement_pool) {
        if (t->owns_rx_pool && t->rx_pool)
            x3t_mempool_destroy(t->rx_pool);
        t->rx_pool = replacement_pool;
    }
    uint8_t* rings_base           = (uint8_t*)view + (size_t)rings_off;
    t->max_payload_size           = srv_mtu;
    shm->ring_size                = (uint32_t)ring_cap;
    shm->max_clients              = max_clients;
    shm->cached_ring_capacity     = ring_cap;
    shm->cached_rings_data_offset = rings_off;
    shm->cached_total_size        = total_size;
    shm->cached_max_clients       = max_clients;
    shm->cached_server_pid        = srv_pid;
    shm->cached_server_start_time = srv_start;
    shm->cached_rings_base        = rings_base;
    shm->h_map                    = h_map;
    shm->view                     = view;
    shm->ctrl                     = ctrl;
    shm->ev_c2s_any_data          = ev_c2s_any;
    shm->ev_s2c_data              = ev_s2c_d;
    shm->ev_s2c_space             = ev_s2c_s;
    shm->ev_c2s_space             = ev_c2s_s;
    shm->client_slot              = slot;
    shm->client_s2c_data          = x3t_shm_slot_s2c_data_cached(rings_base, ring_cap, max_clients, claimed_idx);
    shm->client_c2s_data          = x3t_shm_slot_c2s_data_cached(rings_base, ring_cap, max_clients, claimed_idx);
    shm->client_c2s_head          = 0ull;
    shm->client_s2c_tail          = 0ull;
    shm->slot_idx                 = claimed_idx;
    shm->slot_gen                 = new_slot_gen;
    shm->generation               = gen;

    t->flags |= X3T_SHM_FLAG_OPEN;
    x3t_shm_win32_sec_cleanup(&sec);
    return X3T_OK;
}

static x3t_result_t x3t_shm_open(x3t_transport_t* t) {
    if (!t)
        return X3T_ERR_INVALID_ARG;
    x3t_shm_transport_t* shm = x3t_shm_cast(t);

    if (t->flags & X3T_SHM_FLAG_OPEN)
        return X3T_OK;
    if (shm->channel_name[0] == '\0' || !x3t_shm_validate_channel_name(shm->channel_name))
        return X3T_ERR_INVALID_ARG;

    char map_name[X3T_SHM_OBJ_NAME_BUF_LEN];
    char c2s_any_name[X3T_SHM_OBJ_NAME_BUF_LEN];
    if (!x3t_shm_format_map_and_c2s_names(shm->channel_name, map_name, c2s_any_name))
        return X3T_ERR_INVALID_ARG;

    shm->my_pid        = (uint32_t)GetCurrentProcessId();
    shm->my_start_time = x3t_shm_win32_get_my_start_time();
    if (shm->my_pid == 0u || shm->my_pid > (uint32_t)INT32_MAX)
        return X3T_ERR_IO;

    if (t->flags & X3T_SHM_FLAG_IS_SERVER)
        return x3t_shm_open_server(t, shm, map_name, c2s_any_name);
    return x3t_shm_open_client(t, shm, map_name, c2s_any_name);
}

static x3t_result_t x3t_shm_close(x3t_transport_t* t) {
    if (!t)
        return X3T_ERR_INVALID_ARG;
    x3t_shm_transport_t* shm = x3t_shm_cast(t);

    if (!(t->flags & X3T_SHM_FLAG_OPEN))
        return X3T_OK;

    if (shm->ctrl) {
        if (t->flags & X3T_SHM_FLAG_IS_SERVER) {
            x3t_shm_atomic_store_u32_rel(&shm->ctrl->server_attached, 0u);
            x3t_shm_atomic_store_u32_rel(&shm->ctrl->state, X3T_SHM_STATE_CLOSED);
            x3t_shm_fence_seq_cst();
            if (shm->server_slot_evs) {
                uint32_t n_slots = X3T_MIN(shm->server_slot_evs_count, shm->cached_max_clients);
                n_slots = X3T_MIN(n_slots, (uint32_t)X3T_SHM_HARD_MAX_CLIENTS);
                for (uint32_t s = 0u; s < n_slots; s++) {
                    if (shm->server_slot_evs[s].ev_s2c_data)
                        SetEvent(shm->server_slot_evs[s].ev_s2c_data);
                    if (shm->server_slot_evs[s].ev_c2s_space)
                        SetEvent(shm->server_slot_evs[s].ev_c2s_space);
                }
            }
        } else if (shm->client_slot) {
            if (x3t_shm_atomic_load_u32_acq(&shm->ctrl->generation) == shm->generation &&
                x3t_shm_atomic_load_u32_acq(&shm->client_slot->slot_gen) == shm->slot_gen &&
                x3t_shm_atomic_load_u32_acq(&shm->client_slot->client_pid) == shm->my_pid) {
                x3t_shm_atomic_store_u32_rel(&shm->client_slot->client_attached, 0u);
                (void)x3t_shm_atomic_cas_u32(&shm->client_slot->client_pid, shm->my_pid, 0u);
                x3t_shm_fence_seq_cst();
                if (shm->ev_c2s_any_data)
                    SetEvent(shm->ev_c2s_any_data);
                if (shm->ev_s2c_space)
                    SetEvent(shm->ev_s2c_space);
            }
        }
    }

    if (shm->view) {
        UnmapViewOfFile(shm->view);
        shm->view = NULL;
    }
    shm->ctrl                     = NULL;
    shm->cached_rings_base        = NULL;
    shm->cached_ring_capacity     = 0ull;
    shm->cached_rings_data_offset = 0ull;
    shm->cached_total_size        = 0ull;
    shm->cached_max_clients       = 0u;
    shm->cached_server_pid        = 0u;
    shm->cached_server_start_time = 0ull;
    shm->client_slot              = NULL;
    shm->client_s2c_data          = NULL;
    shm->client_c2s_data          = NULL;
    shm->client_c2s_head          = 0ull;
    shm->client_s2c_tail          = 0ull;

    x3t_shm_close_handle(&shm->h_map);
    x3t_shm_close_handle(&shm->ev_c2s_any_data);
    x3t_shm_close_handle(&shm->ev_s2c_data);
    x3t_shm_close_handle(&shm->ev_s2c_space);
    x3t_shm_close_handle(&shm->ev_c2s_space);

    if (shm->server_slot_evs) {
        x3t_shm_free_slot_events(shm->server_slot_evs, shm->server_slot_evs_count);
        shm->server_slot_evs       = NULL;
        shm->server_slot_evs_count = 0u;
    }
    if (shm->server_slots) {
        free(shm->server_slots);
        shm->server_slots       = NULL;
        shm->server_slots_count = 0u;
    }

    shm->generation  = 0u;
    shm->slot_idx    = 0u;
    shm->slot_gen    = 0u;
    shm->rr_cursor   = 0u;
    shm->max_clients = shm->configured_max_clients;
    t->flags        &= ~X3T_SHM_FLAG_OPEN;
    return X3T_OK;
}

/* ========================================================================== */
/* Dekker-Protected Sliced Blocking Wait Helpers                              */
/* ========================================================================== */

/**
 * @brief Wait for space in a client's C2S ring or server's target slot S2C ring.
 *
 * Spins ONCE before entering kernel wait, enforces caller deadline during spin,
 * and caps every kernel wait call to 50 ms slices to detect peer disconnect/crash.
 */
static x3t_result_t x3t_shm_wait_tx_space(x3t_shm_transport_t* shm,
                                          uint32_t slot_idx,
                                          uint32_t target_slot_gen,
                                          uint32_t target_pid,
                                          uint64_t target_start_ts,
                                          uint64_t rec_size,
                                          uint32_t timeout_ms) {
    assert(shm && shm->ctrl);
    const bool     is_server = (shm->base.flags & X3T_SHM_FLAG_IS_SERVER) != 0;
    const uint64_t cap       = shm->cached_ring_capacity;

    if (is_server &&
        (slot_idx >= shm->cached_max_clients ||
         slot_idx >= shm->server_slot_evs_count ||
         !shm->server_slots || !shm->server_slot_evs))
        return X3T_ERR_IO;

    /* M-14: bound server 1:N blocking TX wait when timeout_ms == infinite */
    uint32_t eff_timeout_ms = timeout_ms;
    if (is_server && eff_timeout_ms == (uint32_t)-1)
        eff_timeout_ms = X3T_SHM_SERVER_MAX_TX_WAIT_MS;
    const bool is_infinite = (eff_timeout_ms == (uint32_t)-1);

    x3t_shm_slot_t*      slot       = is_server ? &shm->ctrl->slots[slot_idx] : shm->client_slot;
    x3t_shm_ring_ctrl_t* tx_ring    = is_server ? &slot->s2c : &slot->c2s;
    HANDLE               ev_wait    = is_server ? shm->server_slot_evs[slot_idx].ev_s2c_space
                                                : shm->ev_c2s_space;
    uint64_t             local_head = is_server ? shm->server_slots[slot_idx].s2c_head
                                                : shm->client_c2s_head;

    /* Initial liveness & space check */
    if (is_server) {
        if (!x3t_shm_server_channel_ready(shm) ||
            x3t_shm_atomic_load_u32_acq(&slot->client_attached) != 1u ||
            x3t_shm_atomic_load_u32_acq(&slot->slot_gen) != target_slot_gen ||
            x3t_shm_atomic_load_u32_acq(&slot->client_pid) != target_pid ||
            !x3t_shm_is_pid_alive_with_start(target_pid, target_start_ts))
            return X3T_ERR_NOT_READY;
    } else if (!x3t_shm_client_is_peer_alive(shm))
        return X3T_ERR_NOT_READY;

    int sp = x3t_shm_ring_check_space(tx_ring, local_head, cap, rec_size);
    if (sp > 0)
        return X3T_OK;
    if (sp < 0)
        return (x3t_result_t)sp;
    if (eff_timeout_ms == 0u)
        return X3T_ERR_WOULD_BLOCK;

    const ULONGLONG start_ms = is_infinite ? 0ull : GetTickCount64();

    /* Phase 1: Spin ONCE before entering kernel wait loop */
    for (uint32_t s = 0u; s < shm->spin_count; s++) {
        x3t_shm_cpu_relax();
        if (is_server) {
            if (!x3t_shm_server_channel_ready(shm) ||
                x3t_shm_atomic_load_u32_acq(&slot->client_attached) != 1u ||
                x3t_shm_atomic_load_u32_acq(&slot->slot_gen) != target_slot_gen ||
                x3t_shm_atomic_load_u32_acq(&slot->client_pid) != target_pid)
                return X3T_ERR_NOT_READY;
        } else if (!x3t_shm_client_channel_ready_fast(shm))
            return X3T_ERR_NOT_READY;

        sp = x3t_shm_ring_check_space(tx_ring, local_head, cap, rec_size);
        if (sp > 0)
            return X3T_OK;
        if (sp < 0)
            return (x3t_result_t)sp;
        if (!is_infinite && ((s & 255u) == 255u)) {
            if ((GetTickCount64() - start_ms) >= (ULONGLONG)eff_timeout_ms)
                return X3T_ERR_WOULD_BLOCK;
        }
    }

    /* Phase 2: Dekker-protected kernel wait loop with 50 ms liveness slices */
    for (;;) {
        if (is_server) {
            if (!x3t_shm_server_channel_ready(shm) ||
                x3t_shm_atomic_load_u32_acq(&slot->client_attached) != 1u ||
                x3t_shm_atomic_load_u32_acq(&slot->slot_gen) != target_slot_gen ||
                x3t_shm_atomic_load_u32_acq(&slot->client_pid) != target_pid ||
                !x3t_shm_is_pid_alive_with_start(target_pid, target_start_ts))
                return X3T_ERR_NOT_READY;
        } else if (!x3t_shm_client_is_peer_alive(shm))
            return X3T_ERR_NOT_READY;

        sp = x3t_shm_ring_check_space(tx_ring, local_head, cap, rec_size);
        if (sp > 0)
            return X3T_OK;
        if (sp < 0)
            return (x3t_result_t)sp;

        DWORD wait_ms = X3T_SHM_WAIT_SLICE_MS;
        if (!is_infinite) {
            ULONGLONG elapsed = GetTickCount64() - start_ms;
            if (elapsed >= (ULONGLONG)eff_timeout_ms)
                return X3T_ERR_WOULD_BLOCK;
            ULONGLONG rem = (ULONGLONG)eff_timeout_ms - elapsed;
            wait_ms = (DWORD)X3T_MIN(rem, (ULONGLONG)X3T_SHM_WAIT_SLICE_MS);
        }

        x3t_shm_atomic_store_u32_rel(&tx_ring->producer_waiting, 1u);
        x3t_shm_fence_seq_cst();

        if (is_server) {
            if (!x3t_shm_server_channel_ready(shm) ||
                x3t_shm_atomic_load_u32_acq(&slot->client_attached) != 1u ||
                x3t_shm_atomic_load_u32_acq(&slot->slot_gen) != target_slot_gen ||
                x3t_shm_atomic_load_u32_acq(&slot->client_pid) != target_pid) {
                x3t_shm_atomic_store_u32_rel(&tx_ring->producer_waiting, 0u);
                return X3T_ERR_NOT_READY;
            }
        } else if (!x3t_shm_client_channel_ready_fast(shm)) {
            x3t_shm_atomic_store_u32_rel(&tx_ring->producer_waiting, 0u);
            return X3T_ERR_NOT_READY;
        }

        sp = x3t_shm_ring_check_space(tx_ring, local_head, cap, rec_size);
        if (sp != 0) {
            x3t_shm_atomic_store_u32_rel(&tx_ring->producer_waiting, 0u);
            return (sp > 0) ? X3T_OK : (x3t_result_t)sp;
        }

        DWORD wr = WaitForSingleObject(ev_wait, wait_ms);
        x3t_shm_atomic_store_u32_rel(&tx_ring->producer_waiting, 0u);

        if (wr != WAIT_OBJECT_0 && wr != WAIT_TIMEOUT)
            return X3T_ERR_IO;
    }
}

/**
 * @brief Wait for incoming RX data (or client-side EOF / peer death).
 *
 * Returns X3T_OK when data is ready or (on client) when server closed/died/rotated;
 * returns X3T_ERR_WOULD_BLOCK on timeout; returns X3T_ERR_NOT_READY if server channel closed.
 */
static x3t_result_t x3t_shm_wait_rx_data(x3t_shm_transport_t* shm, uint32_t timeout_ms) {
    assert(shm && shm->ctrl);
    const bool is_server   = (shm->base.flags & X3T_SHM_FLAG_IS_SERVER) != 0;
    const bool is_infinite = (timeout_ms == (uint32_t)-1);

    /* Fast initial readiness / EOF check */
    if (is_server) {
        if (!x3t_shm_server_channel_ready(shm))
            return X3T_ERR_NOT_READY;
        if (x3t_shm_server_any_c2s_data(shm))
            return X3T_OK;
    } else {
        if (!x3t_shm_client_gen_valid(shm))
            return X3T_OK;
        if (x3t_shm_ring_has_data_local(&shm->client_slot->s2c, shm->client_s2c_tail))
            return X3T_OK;
        if (!x3t_shm_client_is_peer_alive(shm))
            return X3T_OK;
    }

    if (timeout_ms == 0u)
        return X3T_ERR_WOULD_BLOCK;

    const ULONGLONG start_ms = is_infinite ? 0ull : GetTickCount64();

    /* Phase 1: Spin ONCE before entering kernel wait loop */
    for (uint32_t s = 0u; s < shm->spin_count; s++) {
        x3t_shm_cpu_relax();
        if (is_server) {
            if (!x3t_shm_server_channel_ready(shm))
                return X3T_ERR_NOT_READY;
            if (x3t_shm_server_any_c2s_data(shm))
                return X3T_OK;
        } else {
            if (!x3t_shm_client_gen_valid(shm) ||
                x3t_shm_ring_has_data_local(&shm->client_slot->s2c, shm->client_s2c_tail) ||
                !x3t_shm_client_channel_ready_fast(shm))
                return X3T_OK;
        }
        if (!is_infinite && ((s & 255u) == 255u)) {
            if ((GetTickCount64() - start_ms) >= (ULONGLONG)timeout_ms)
                return X3T_ERR_WOULD_BLOCK;
        }
    }

    volatile uint32_t* wait_flag = is_server
                                     ? &shm->ctrl->server_waiting
                                     : &shm->client_slot->s2c.consumer_waiting;
    HANDLE             ev_wait   = is_server
                                     ? shm->ev_c2s_any_data
                                     : shm->ev_s2c_data;

    /* Phase 2: Dekker-protected kernel wait loop with 50 ms liveness slices */
    for (;;) {
        if (is_server) {
            if (!x3t_shm_server_channel_ready(shm))
                return X3T_ERR_NOT_READY;
            if (x3t_shm_server_any_c2s_data(shm))
                return X3T_OK;
        } else {
            if (!x3t_shm_client_gen_valid(shm) ||
                x3t_shm_ring_has_data_local(&shm->client_slot->s2c, shm->client_s2c_tail) ||
                !x3t_shm_client_is_peer_alive(shm))
                return X3T_OK;
        }

        DWORD wait_ms = X3T_SHM_WAIT_SLICE_MS;
        if (!is_infinite) {
            ULONGLONG elapsed = GetTickCount64() - start_ms;
            if (elapsed >= (ULONGLONG)timeout_ms)
                return X3T_ERR_WOULD_BLOCK;
            ULONGLONG rem = (ULONGLONG)timeout_ms - elapsed;
            wait_ms = (DWORD)X3T_MIN(rem, (ULONGLONG)X3T_SHM_WAIT_SLICE_MS);
        }

        x3t_shm_atomic_store_u32_rel(wait_flag, 1u);
        x3t_shm_fence_seq_cst();

        if (is_server) {
            if (!x3t_shm_server_channel_ready(shm)) {
                x3t_shm_atomic_store_u32_rel(wait_flag, 0u);
                return X3T_ERR_NOT_READY;
            }
            if (x3t_shm_server_any_c2s_data(shm)) {
                x3t_shm_atomic_store_u32_rel(wait_flag, 0u);
                return X3T_OK;
            }
        } else {
            if (!x3t_shm_client_gen_valid(shm) ||
                x3t_shm_ring_has_data_local(&shm->client_slot->s2c, shm->client_s2c_tail) ||
                !x3t_shm_client_channel_ready_fast(shm)) {
                x3t_shm_atomic_store_u32_rel(wait_flag, 0u);
                return X3T_OK;
            }
        }

        DWORD wr = WaitForSingleObject(ev_wait, wait_ms);
        x3t_shm_atomic_store_u32_rel(wait_flag, 0u);

        if (wr != WAIT_OBJECT_0 && wr != WAIT_TIMEOUT)
            return X3T_ERR_IO;
    }
}

/* ========================================================================== */
/* Lock-Free Multi-Slot Batch Send / Receive / Poll                           */
/* ========================================================================== */

/**
 * @brief Resolve destination client slot for a server TX message.
 */
static x3t_result_t x3t_shm_server_resolve_dst(x3t_shm_transport_t* shm,
                                               const x3t_endpoint_t* msg_dst,
                                               uint64_t* verified_alive_mask,
                                               uint32_t* out_slot_idx,
                                               uint32_t* out_slot_gen,
                                               uint32_t* out_target_pid,
                                               uint64_t* out_target_start_ts) {
    assert(shm && shm->ctrl && msg_dst && verified_alive_mask);
    const x3t_transport_t* t       = &shm->base;
    const uint32_t         n_slots = shm->cached_max_clients;

    if (n_slots == 0u || n_slots > X3T_SHM_HARD_MAX_CLIENTS || !shm->server_slots)
        return X3T_ERR_NOT_READY;

    x3t_endpoint_t eff_dst = *msg_dst;
    if (eff_dst.type == X3T_EP_NONE) {
        if (t->flags & X3T_SHM_FLAG_ONE_DEST)
            eff_dst = shm->one_dst;
        else {
            uint32_t found_idx = 0u;
            uint32_t found_cnt = 0u;
            for (uint32_t s = 0u; s < n_slots; s++) {
                x3t_shm_slot_t* slot = &shm->ctrl->slots[s];
                uint32_t cur_gen = x3t_shm_atomic_load_u32_acq(&slot->slot_gen);
                if (shm->server_slots[s].evicted && cur_gen == shm->server_slots[s].observed_slot_gen)
                    continue;
                if (x3t_shm_atomic_load_u32_acq(&slot->client_attached) == 1u) {
                    found_idx = s;
                    found_cnt++;
                }
            }
            if (found_cnt == 0u)
                return X3T_ERR_NOT_READY;
            if (found_cnt == 1u) {
                int sres = x3t_shm_server_sync_slot(shm, found_idx, true);
                if (sres < 0) {
                    x3t_shm_server_evict_slot(shm, found_idx);
                    return X3T_ERR_NOT_READY;
                }
                if (sres == 0)
                    return X3T_ERR_NOT_READY;
                x3t_shm_server_slot_state_t* st = &shm->server_slots[found_idx];
                if ((*verified_alive_mask & (1ull << found_idx)) == 0ull) {
                    if (!x3t_shm_is_pid_alive_with_start(st->observed_pid, st->observed_start_ts))
                        return X3T_ERR_NOT_READY;
                    *verified_alive_mask |= (1ull << found_idx);
                }
                *out_slot_idx        = found_idx;
                *out_slot_gen        = st->observed_slot_gen;
                *out_target_pid      = st->observed_pid;
                *out_target_start_ts = st->observed_start_ts;
                return X3T_OK;
            }

            /* Multiple attached slots: re-count filtering dead PIDs */
            uint32_t live_idx = 0u;
            uint32_t live_pid = 0u;
            uint32_t live_cnt = x3t_shm_server_count_live_clients(shm, &live_idx, &live_pid);
            if (live_cnt == 0u)
                return X3T_ERR_NOT_READY;
            if (live_cnt > 1u)
                return X3T_ERR_INVALID_ARG;
            int sres = x3t_shm_server_sync_slot(shm, live_idx, true);
            if (sres < 0) {
                x3t_shm_server_evict_slot(shm, live_idx);
                return X3T_ERR_NOT_READY;
            }
            if (sres == 0)
                return X3T_ERR_NOT_READY;
            x3t_shm_server_slot_state_t* st = &shm->server_slots[live_idx];
            *verified_alive_mask |= (1ull << live_idx);
            *out_slot_idx         = live_idx;
            *out_slot_gen         = st->observed_slot_gen;
            *out_target_pid       = st->observed_pid;
            *out_target_start_ts  = st->observed_start_ts;
            return X3T_OK;
        }
    }

    if (eff_dst.type != X3T_EP_SHM)
        return X3T_ERR_UNSUPPORTED;

    uint32_t slot_id = eff_dst.addr.shm.slot_id;
    if (slot_id < 1u || slot_id > n_slots)
        return X3T_ERR_NOT_READY;

    uint32_t idx = slot_id - 1u;
    int sres = x3t_shm_server_sync_slot(shm, idx, true);
    if (sres < 0) {
        x3t_shm_server_evict_slot(shm, idx);
        return X3T_ERR_NOT_READY;
    }
    if (sres == 0)
        return X3T_ERR_NOT_READY;

    x3t_shm_server_slot_state_t* st = &shm->server_slots[idx];
    if (eff_dst.addr.shm.pid != 0u && st->observed_pid != eff_dst.addr.shm.pid)
        return X3T_ERR_NOT_READY;
    if ((*verified_alive_mask & (1ull << idx)) == 0ull) {
        if (!x3t_shm_is_pid_alive_with_start(st->observed_pid, st->observed_start_ts))
            return X3T_ERR_NOT_READY;
        *verified_alive_mask |= (1ull << idx);
    }

    *out_slot_idx        = idx;
    *out_slot_gen        = st->observed_slot_gen;
    *out_target_pid      = st->observed_pid;
    *out_target_start_ts = st->observed_start_ts;
    return X3T_OK;
}

static int x3t_shm_send_batch(x3t_transport_t* t, const x3t_tx_msg_t* msgs, size_t count) {
    assert(t && "t was NULL!");
    assert((count == 0u || msgs != NULL) && "msgs must not be NULL when count > 0");
    x3t_shm_transport_t* shm = x3t_shm_cast(t);

    if (!(t->flags & X3T_SHM_FLAG_OPEN) || !shm->ctrl)
        return X3T_ERR_NOT_READY;
    if (count == 0u)
        return 0;

    const bool     is_server = (t->flags & X3T_SHM_FLAG_IS_SERVER) != 0;
    const bool     nonblock  = (t->flags & X3T_SHM_FLAG_NONBLOCK) != 0;
    const uint64_t cap       = shm->cached_ring_capacity;

    int      sent_count          = 0;
    uint64_t notify_mask         = 0ull;
    bool     notify_server_any   = false;
    uint64_t verified_alive_mask = 0ull;

    for (size_t i = 0u; i < count && sent_count < INT_MAX; i++) {
        uint32_t payload_len = 0u;
        if (x3t_shm_calc_msg_len(&msgs[i], t->max_payload_size, &payload_len) != X3T_OK) {
            if (is_server)
                x3t_shm_server_flush_s2c_data_events(shm, notify_mask);
            else if (notify_server_any && shm->ev_c2s_any_data)
                SetEvent(shm->ev_c2s_any_data);
            return sent_count > 0 ? sent_count : X3T_ERR_INVALID_ARG;
        }

        uint64_t rec_size = x3t_shm_record_size(payload_len);
        if (rec_size > cap) {
            if (is_server)
                x3t_shm_server_flush_s2c_data_events(shm, notify_mask);
            else if (notify_server_any && shm->ev_c2s_any_data)
                SetEvent(shm->ev_c2s_any_data);
            return sent_count > 0 ? sent_count : X3T_ERR_INVALID_ARG;
        }

        if (is_server) {
            if (!x3t_shm_server_channel_ready(shm)) {
                x3t_shm_server_flush_s2c_data_events(shm, notify_mask);
                return sent_count > 0 ? sent_count : X3T_ERR_NOT_READY;
            }

            uint32_t target_idx      = 0u;
            uint32_t target_slot_gen = 0u;
            uint32_t target_pid      = 0u;
            uint64_t target_start_ts = 0ull;
            x3t_result_t dres = x3t_shm_server_resolve_dst(
                shm, &msgs[i].dst, &verified_alive_mask,
                &target_idx, &target_slot_gen, &target_pid, &target_start_ts
            );
            if (dres != X3T_OK) {
                x3t_shm_server_flush_s2c_data_events(shm, notify_mask);
                return sent_count > 0 ? sent_count : (int)dres;
            }

            x3t_shm_slot_t*              slot  = &shm->ctrl->slots[target_idx];
            x3t_shm_server_slot_state_t* st    = &shm->server_slots[target_idx];
            x3t_shm_write_guard_t        guard = {
                &slot->client_attached,
                &slot->slot_gen,
                &slot->client_pid,
                target_slot_gen,
                target_pid
            };

            for (;;) {
                if (!x3t_shm_server_channel_ready(shm) || st->evicted) {
                    x3t_shm_server_flush_s2c_data_events(shm, notify_mask);
                    return sent_count > 0 ? sent_count : X3T_ERR_NOT_READY;
                }

                bool notify_consumer = false;
                int wrc = x3t_shm_ring_write_msg(&slot->s2c, st->s2c_data, cap,
                                                 &st->s2c_head,
                                                 msgs[i].iov, msgs[i].iov_count,
                                                 payload_len, shm->my_pid, msgs[i].flags,
                                                 &guard, &notify_consumer);
                if (wrc == 1) {
                    if (notify_consumer)
                        notify_mask |= (1ull << target_idx);
                    sent_count++;
                    break;
                }
                if (wrc < 0) {
                    if (wrc == X3T_ERR_IO)
                        x3t_shm_server_evict_slot(shm, target_idx);
                    x3t_shm_server_flush_s2c_data_events(shm, notify_mask);
                    return sent_count > 0 ? sent_count : wrc;
                }

                /* Ring full: never block after partial batch progress */
                if (sent_count > 0) {
                    x3t_shm_server_flush_s2c_data_events(shm, notify_mask);
                    return sent_count;
                }
                if (nonblock)
                    return X3T_ERR_WOULD_BLOCK;

                x3t_result_t wres = x3t_shm_wait_tx_space(
                    shm, target_idx, target_slot_gen, target_pid, target_start_ts, rec_size, t->timeout_ms
                );
                if (wres != X3T_OK) {
                    if (wres == X3T_ERR_IO)
                        x3t_shm_server_evict_slot(shm, target_idx);
                    return (int)wres;
                }
            }
        } else {
            /* Client mode: validate optional dst and write to our slot's C2S ring */
            if (!x3t_shm_client_channel_ready_fast(shm)) {
                if (notify_server_any && shm->ev_c2s_any_data)
                    SetEvent(shm->ev_c2s_any_data);
                return sent_count > 0 ? sent_count : X3T_ERR_NOT_READY;
            }
            if (msgs[i].dst.type != X3T_EP_NONE) {
                if (msgs[i].dst.type != X3T_EP_SHM) {
                    if (notify_server_any && shm->ev_c2s_any_data)
                        SetEvent(shm->ev_c2s_any_data);
                    return sent_count > 0 ? sent_count : X3T_ERR_UNSUPPORTED;
                }
                if (msgs[i].dst.addr.shm.slot_id != 0u ||
                    (msgs[i].dst.addr.shm.pid != 0u &&
                     msgs[i].dst.addr.shm.pid != shm->cached_server_pid)) {
                    if (notify_server_any && shm->ev_c2s_any_data)
                        SetEvent(shm->ev_c2s_any_data);
                    return sent_count > 0 ? sent_count : X3T_ERR_NOT_READY;
                }
            }

            x3t_shm_write_guard_t guard = {
                &shm->client_slot->client_attached,
                &shm->client_slot->slot_gen,
                &shm->client_slot->client_pid,
                shm->slot_gen,
                shm->my_pid
            };

            for (;;) {
                if (!x3t_shm_client_channel_ready_fast(shm)) {
                    if (notify_server_any && shm->ev_c2s_any_data)
                        SetEvent(shm->ev_c2s_any_data);
                    return sent_count > 0 ? sent_count : X3T_ERR_NOT_READY;
                }

                bool notify_server = false;
                int wrc = x3t_shm_ring_write_msg_with_waiter(&shm->client_slot->c2s,
                                                             shm->client_c2s_data,
                                                             cap,
                                                             &shm->client_c2s_head,
                                                             msgs[i].iov,
                                                             msgs[i].iov_count,
                                                             payload_len,
                                                             shm->my_pid,
                                                             msgs[i].flags,
                                                             &shm->ctrl->server_waiting,
                                                             &guard,
                                                             &notify_server);
                if (wrc == 1) {
                    if (notify_server)
                        notify_server_any = true;
                    sent_count++;
                    break;
                }
                if (wrc < 0) {
                    if (notify_server_any && shm->ev_c2s_any_data)
                        SetEvent(shm->ev_c2s_any_data);
                    return sent_count > 0 ? sent_count : wrc;
                }

                if (sent_count > 0) {
                    if (notify_server_any && shm->ev_c2s_any_data)
                        SetEvent(shm->ev_c2s_any_data);
                    return sent_count;
                }
                if (!x3t_shm_client_is_peer_alive(shm))
                    return X3T_ERR_NOT_READY;
                if (nonblock)
                    return X3T_ERR_WOULD_BLOCK;

                x3t_result_t wres = x3t_shm_wait_tx_space(
                    shm, shm->slot_idx, shm->slot_gen, 0u, 0ull, rec_size, t->timeout_ms
                );
                if (wres != X3T_OK)
                    return (int)wres;
            }
        }
    }

    if (is_server)
        x3t_shm_server_flush_s2c_data_events(shm, notify_mask);
    else if (notify_server_any && shm->ev_c2s_any_data)
        SetEvent(shm->ev_c2s_any_data);
    return sent_count;
}

static int x3t_shm_recv_batch(x3t_transport_t* t, x3t_rx_msg_t* msgs, size_t max_count) {
    assert(t && "t was NULL!");
    assert((max_count == 0u || msgs != NULL) && "msgs must not be NULL when max_count > 0");
    x3t_shm_transport_t* shm = x3t_shm_cast(t);

    if (!(t->flags & X3T_SHM_FLAG_OPEN) || !shm->ctrl)
        return X3T_ERR_NOT_READY;
    if (max_count == 0u)
        return 0;

    const bool     is_server = (t->flags & X3T_SHM_FLAG_IS_SERVER) != 0;
    const bool     nonblock  = (t->flags & X3T_SHM_FLAG_NONBLOCK) != 0;
    const uint64_t cap       = shm->cached_ring_capacity;

    if (!is_server) {
        /* Client mode: check generation & slot_gen BEFORE touching the ring (fixes stale aliasing) */
        int  recv_count  = 0;
        bool need_notify = false;
        x3t_shm_read_guard_t rguard = {
            &shm->ctrl->generation,
            &shm->client_slot->slot_gen,
            shm->generation,
            shm->slot_gen
        };

        while ((size_t)recv_count < max_count && recv_count < INT_MAX) {
            if (!x3t_shm_client_gen_valid(shm)) {
                if (need_notify && shm->ev_s2c_space)
                    SetEvent(shm->ev_s2c_space);
                return recv_count > 0 ? recv_count : X3T_ERR_NOT_READY;
            }

            bool notify_producer = false;
            int rc = x3t_shm_ring_read_msg(&shm->client_slot->s2c,
                                           shm->client_s2c_data,
                                           cap,
                                           &shm->client_s2c_tail,
                                           t->max_payload_size,
                                           t->rx_pool,
                                           &msgs[recv_count],
                                           shm->cached_server_pid,
                                           0u,
                                           &rguard,
                                           &notify_producer);
            if (rc == 1) {
                if (notify_producer)
                    need_notify = true;
                recv_count++;
                continue;
            }
            if (rc < 0) {
                if (need_notify && shm->ev_s2c_space)
                    SetEvent(shm->ev_s2c_space);
                return recv_count > 0 ? recv_count : rc;
            }

            /* Ring empty (rc == 0) */
            if (recv_count > 0)
                break;
            if (!x3t_shm_client_is_peer_alive(shm))
                return X3T_ERR_NOT_READY;
            if (nonblock)
                return X3T_ERR_WOULD_BLOCK;

            x3t_result_t wres = x3t_shm_wait_rx_data(shm, t->timeout_ms);
            if (wres != X3T_OK)
                return (int)wres;
        }

        if (need_notify && shm->ev_s2c_space)
            SetEvent(shm->ev_s2c_space);
        return recv_count;
    }

    /* Server mode: fair round-robin receive across cached client slots 0..cached_max_clients-1 */
    const uint32_t n_slots = shm->cached_max_clients;
    if (n_slots == 0u || n_slots > X3T_SHM_HARD_MAX_CLIENTS || !shm->server_slots)
        return X3T_ERR_NOT_READY;

    int      recv_count  = 0;
    uint64_t notify_mask = 0ull;

    while ((size_t)recv_count < max_count && recv_count < INT_MAX) {
        if (!x3t_shm_server_channel_ready(shm)) {
            x3t_shm_server_flush_c2s_space_events(shm, notify_mask);
            return recv_count > 0 ? recv_count : X3T_ERR_NOT_READY;
        }

        bool got_any = false;
        uint32_t start = shm->rr_cursor % n_slots;

        for (uint32_t step = 0u;
             step < n_slots && (size_t)recv_count < max_count && recv_count < INT_MAX;
             step++) {
            uint32_t idx = (start + step) % n_slots;
            int sres = x3t_shm_server_sync_slot(shm, idx, false);
            if (sres < 0) {
                x3t_shm_server_evict_slot(shm, idx);
                continue;
            }
            if (sres == 0)
                continue;

            x3t_shm_slot_t*              slot = &shm->ctrl->slots[idx];
            x3t_shm_server_slot_state_t* st   = &shm->server_slots[idx];

            if (!x3t_shm_ring_has_data_local(&slot->c2s, st->c2s_tail))
                continue;

            x3t_shm_read_guard_t rguard = {
                &shm->ctrl->generation,
                &slot->slot_gen,
                shm->generation,
                st->observed_slot_gen
            };
            bool notify_producer = false;
            int rc = x3t_shm_ring_read_msg(&slot->c2s,
                                           st->c2s_data,
                                           cap,
                                           &st->c2s_tail,
                                           t->max_payload_size,
                                           t->rx_pool,
                                           &msgs[recv_count],
                                           st->observed_pid,
                                           idx + 1u,
                                           &rguard,
                                           &notify_producer);
            if (rc == 1) {
                if (notify_producer)
                    notify_mask |= (1ull << idx);
                recv_count++;
                got_any = true;
                shm->rr_cursor = (idx + 1u) % n_slots;
            } else if (rc == X3T_ERR_IO)
                /* H-18 / H-21: evict ONLY the corrupted slot and continue draining healthy peers */
                x3t_shm_server_evict_slot(shm, idx);
            else if (rc == X3T_ERR_NOT_READY)
                /* Slot generation rotated mid-read; skip and resync on next pass */
                continue;
            else if (rc < 0) {
                x3t_shm_server_flush_c2s_space_events(shm, notify_mask);
                return recv_count > 0 ? recv_count : rc;
            }
        }

        if (got_any)
            continue;

        /* All healthy C2S rings empty */
        if (recv_count > 0)
            break;
        if (nonblock)
            return X3T_ERR_WOULD_BLOCK;

        x3t_result_t wres = x3t_shm_wait_rx_data(shm, t->timeout_ms);
        if (wres != X3T_OK)
            return (int)wres;
    }

    x3t_shm_server_flush_c2s_space_events(shm, notify_mask);
    return recv_count;
}

static x3t_result_t x3t_shm_poll(x3t_transport_t* t, uint32_t timeout_ms) {
    if (!t)
        return X3T_ERR_INVALID_ARG;
    x3t_shm_transport_t* shm = x3t_shm_cast(t);

    if (!(t->flags & X3T_SHM_FLAG_OPEN) || !shm->ctrl)
        return X3T_ERR_NOT_READY;

    return x3t_shm_wait_rx_data(shm, timeout_ms);
}

/* ========================================================================== */
/* Options Management                                                         */
/* ========================================================================== */

static x3t_result_t x3t_shm_set_opt(x3t_transport_t* t, uint32_t opt, void* optval, size_t optlen) {
    if (!t || !optval)
        return X3T_ERR_INVALID_ARG;
    x3t_shm_transport_t* shm = x3t_shm_cast(t);

    switch (opt) {
        case X3T_OPT_MAX_PAYLOAD_SIZE: {
            if (optlen < sizeof(uint32_t))
                return X3T_ERR_INVALID_ARG;
            if (t->flags & X3T_SHM_FLAG_OPEN)
                return X3T_ERR_NOT_READY;

            uint32_t requested = *(uint32_t*)optval;
            uint32_t effective = X3T_CLAMP(requested, X3T_SHM_MIN_PAYLOAD, X3T_SHM_MAX_PAYLOAD);
            bool     clamped   = (effective != requested);

            /* Validate caller-owned custom pool can accommodate the new MTU */
            if (!t->owns_rx_pool && t->rx_pool &&
                x3t_mempool_chunk_size(t->rx_pool) < (size_t)effective)
                return X3T_ERR_INVALID_ARG;

            /* Atomic reallocation: allocate new pool BEFORE destroying active pool */
            if (t->owns_rx_pool && (!t->rx_pool || t->max_payload_size != effective)) {
                x3t_mempool_t* new_pool = x3t_mempool_create(
                    effective,
                    x3t_shm_rx_pool_chunk_count(effective, t->max_batch_size),
                    X3T_MEMPOOL_CACHE_ALIGNED
                );
                if (!new_pool)
                    return X3T_ERR_NO_MEM;
                if (t->rx_pool)
                    x3t_mempool_destroy(t->rx_pool);
                t->rx_pool = new_pool;
            }

            t->max_payload_size = effective;
            if (clamped) {
                *(uint32_t*)optval = effective;
                return X3T_OK_CLAMPED;
            }
            return X3T_OK;
        }

        case X3T_OPT_RCVBUF_SIZE:
        case X3T_OPT_SNDBUF_SIZE:
        case X3T_OPT_SHM_RING_SIZE: {
            if (optlen < sizeof(uint32_t))
                return X3T_ERR_INVALID_ARG;
            if (t->flags & X3T_SHM_FLAG_OPEN)
                return X3T_ERR_NOT_READY;
            uint32_t requested = *(uint32_t*)optval;
            uint32_t rounded   = x3t_shm_round_up_pow2_u32(requested);
            shm->ring_size     = rounded;
            if (rounded != requested) {
                *(uint32_t*)optval = rounded;
                return X3T_OK_CLAMPED;
            }
            return X3T_OK;
        }

        case X3T_OPT_NONBLOCKING: {
            if (optlen < sizeof(uint32_t))
                return X3T_ERR_INVALID_ARG;
            if (*(uint32_t*)optval != 0u)
                t->flags |= X3T_SHM_FLAG_NONBLOCK;
            else
                t->flags &= ~X3T_SHM_FLAG_NONBLOCK;
            return X3T_OK;
        }

        case X3T_OPT_TIMEOUT_MS: {
            if (optlen < sizeof(uint32_t))
                return X3T_ERR_INVALID_ARG;
            t->timeout_ms = *(uint32_t*)optval;
            return X3T_OK;
        }

        case X3T_OPT_MEMPOOL: {
            if (optlen < sizeof(void*))
                return X3T_ERR_INVALID_ARG;
            if (t->flags & X3T_SHM_FLAG_OPEN)
                return X3T_ERR_NOT_READY;
            x3t_mempool_t* custom_pool = *(x3t_mempool_t**)optval;
            if (custom_pool) {
                if (x3t_mempool_chunk_size(custom_pool) < (size_t)t->max_payload_size)
                    return X3T_ERR_INVALID_ARG;
                if (t->owns_rx_pool && t->rx_pool)
                    x3t_mempool_destroy(t->rx_pool);
                t->rx_pool      = custom_pool;
                t->owns_rx_pool = false;
            } else {
                x3t_mempool_t* new_pool = x3t_mempool_create(
                    t->max_payload_size,
                    x3t_shm_rx_pool_chunk_count(t->max_payload_size, t->max_batch_size),
                    X3T_MEMPOOL_CACHE_ALIGNED
                );
                if (!new_pool)
                    return X3T_ERR_NO_MEM;
                if (t->owns_rx_pool && t->rx_pool)
                    x3t_mempool_destroy(t->rx_pool);
                t->rx_pool      = new_pool;
                t->owns_rx_pool = true;
            }
            return X3T_OK;
        }

        case X3T_OPT_BROADCAST:
            return X3T_ERR_UNSUPPORTED;

        case X3T_OPT_USE_ONE_DESTINATION: {
            if (optlen >= sizeof(x3t_endpoint_t)) {
                const x3t_endpoint_t* ep = (const x3t_endpoint_t*)optval;
                if (ep->type == X3T_EP_NONE) {
                    memset(&shm->one_dst, 0, sizeof(shm->one_dst));
                    t->flags &= ~X3T_SHM_FLAG_ONE_DEST;
                    return X3T_OK;
                }
                if (ep->type != X3T_EP_SHM)
                    return X3T_ERR_UNSUPPORTED;
                x3t_endpoint_set_shm(&shm->one_dst, ep->addr.shm.pid, ep->addr.shm.slot_id);
                t->flags |= X3T_SHM_FLAG_ONE_DEST;
                return X3T_OK;
            }
            if (optlen == sizeof(uint32_t)) {
                uint32_t val = *(uint32_t*)optval;
                if (val != 0u)
                    return X3T_ERR_INVALID_ARG;
                memset(&shm->one_dst, 0, sizeof(shm->one_dst));
                t->flags &= ~X3T_SHM_FLAG_ONE_DEST;
                return X3T_OK;
            }
            return X3T_ERR_INVALID_ARG;
        }

        case X3T_OPT_SHM_CHANNEL_NAME: {
            if (optlen == 0u)
                return X3T_ERR_INVALID_ARG;
            if (t->flags & X3T_SHM_FLAG_OPEN)
                return X3T_ERR_NOT_READY;

            const char* name_in = (const char*)optval;
            size_t max_scan = X3T_MIN(optlen, (size_t)X3T_SHM_MAX_NAME_LEN);
            size_t len = 0u;
            while (len < max_scan && name_in[len] != '\0')
                len++;
            if (len == 0u || len >= (size_t)X3T_SHM_MAX_NAME_LEN)
                return X3T_ERR_INVALID_ARG;

            char tmp[X3T_SHM_MAX_NAME_LEN];
            memcpy(tmp, name_in, len);
            tmp[len] = '\0';
            if (!x3t_shm_validate_channel_name(tmp))
                return X3T_ERR_INVALID_ARG;

            memcpy(shm->channel_name, tmp, len + 1u);
            return X3T_OK;
        }

        case X3T_OPT_SHM_IS_SERVER: {
            if (optlen < sizeof(uint32_t))
                return X3T_ERR_INVALID_ARG;
            if (t->flags & X3T_SHM_FLAG_OPEN)
                return X3T_ERR_NOT_READY;
            if (*(uint32_t*)optval != 0u)
                t->flags |= X3T_SHM_FLAG_IS_SERVER;
            else
                t->flags &= ~X3T_SHM_FLAG_IS_SERVER;
            return X3T_OK;
        }

        case X3T_OPT_SHM_SPIN_COUNT: {
            if (optlen < sizeof(uint32_t))
                return X3T_ERR_INVALID_ARG;
            shm->spin_count = *(uint32_t*)optval;
            return X3T_OK;
        }

        case X3T_OPT_SHM_MAX_CLIENTS: {
            if (optlen < sizeof(uint32_t))
                return X3T_ERR_INVALID_ARG;
            if (t->flags & X3T_SHM_FLAG_OPEN)
                return X3T_ERR_NOT_READY;
            uint32_t requested          = *(uint32_t*)optval;
            uint32_t effective          = x3t_shm_clamp_max_clients(requested);
            shm->max_clients            = effective;
            shm->configured_max_clients = effective;
            if (effective != requested) {
                *(uint32_t*)optval = effective;
                return X3T_OK_CLAMPED;
            }
            return X3T_OK;
        }

        case X3T_OPT_SHM_PEER_CONNECTED:
        case X3T_OPT_SHM_CLIENT_COUNT:
            return X3T_ERR_UNSUPPORTED;

        default:
            return X3T_ERR_UNSUPPORTED;
    }
}

static x3t_result_t x3t_shm_get_opt(const x3t_transport_t* t, uint32_t opt, void* optval, size_t* optlen) {
    if (!t || !optval || !optlen)
        return X3T_ERR_INVALID_ARG;
    const x3t_shm_transport_t* shm = x3t_shm_cast_const(t);

    switch (opt) {
        case X3T_OPT_MAX_PAYLOAD_SIZE: {
            if (*optlen < sizeof(uint32_t))
                return X3T_ERR_INVALID_ARG;
            *(uint32_t*)optval = t->max_payload_size;
            *optlen            = sizeof(uint32_t);
            return X3T_OK;
        }

        case X3T_OPT_RCVBUF_SIZE:
        case X3T_OPT_SNDBUF_SIZE:
        case X3T_OPT_SHM_RING_SIZE: {
            if (*optlen < sizeof(uint32_t))
                return X3T_ERR_INVALID_ARG;
            *(uint32_t*)optval = shm->ring_size;
            *optlen            = sizeof(uint32_t);
            return X3T_OK;
        }

        case X3T_OPT_NONBLOCKING: {
            if (*optlen < sizeof(uint32_t))
                return X3T_ERR_INVALID_ARG;
            *(uint32_t*)optval = (t->flags & X3T_SHM_FLAG_NONBLOCK) ? 1u : 0u;
            *optlen            = sizeof(uint32_t);
            return X3T_OK;
        }

        case X3T_OPT_TIMEOUT_MS: {
            if (*optlen < sizeof(uint32_t))
                return X3T_ERR_INVALID_ARG;
            *(uint32_t*)optval = t->timeout_ms;
            *optlen            = sizeof(uint32_t);
            return X3T_OK;
        }

        case X3T_OPT_MEMPOOL: {
            if (*optlen < sizeof(void*))
                return X3T_ERR_INVALID_ARG;
            *(x3t_mempool_t**)optval = t->rx_pool;
            *optlen                  = sizeof(void*);
            return X3T_OK;
        }

        case X3T_OPT_BROADCAST:
            return X3T_ERR_UNSUPPORTED;

        case X3T_OPT_USE_ONE_DESTINATION: {
            if (*optlen >= sizeof(x3t_endpoint_t)) {
                x3t_endpoint_t ep;
                memset(&ep, 0, sizeof(ep));
                *optlen = sizeof(x3t_endpoint_t);

                if (t->flags & X3T_SHM_FLAG_ONE_DEST) {
                    *(x3t_endpoint_t*)optval = shm->one_dst;
                    return X3T_OK;
                }
                if ((t->flags & X3T_SHM_FLAG_OPEN) && shm->ctrl) {
                    if (t->flags & X3T_SHM_FLAG_IS_SERVER) {
                        uint32_t first_idx = 0u;
                        uint32_t first_pid = 0u;
                        if (x3t_shm_server_count_live_clients(shm, &first_idx, &first_pid) == 1u) {
                            x3t_endpoint_set_shm(&ep, first_pid, first_idx + 1u);
                            *(x3t_endpoint_t*)optval = ep;
                            return X3T_OK;
                        }
                    } else if (x3t_shm_client_is_peer_alive(shm)) {
                        x3t_endpoint_set_shm(&ep, shm->cached_server_pid, 0u);
                        *(x3t_endpoint_t*)optval = ep;
                        return X3T_OK;
                    }
                }
                *(x3t_endpoint_t*)optval = ep;
                return X3T_ERR_NOT_READY;
            }
            if (*optlen >= sizeof(uint32_t)) {
                *(uint32_t*)optval = (t->flags & X3T_SHM_FLAG_ONE_DEST) ? 1u : 0u;
                *optlen            = sizeof(uint32_t);
                return X3T_OK;
            }
            return X3T_ERR_INVALID_ARG;
        }

        case X3T_OPT_SHM_CHANNEL_NAME: {
            size_t needed = strlen(shm->channel_name) + 1u;
            if (*optlen < needed) {
                *optlen = needed;
                return X3T_ERR_NO_MEM;
            }
            memcpy(optval, shm->channel_name, needed);
            *optlen = needed;
            return X3T_OK;
        }

        case X3T_OPT_SHM_IS_SERVER: {
            if (*optlen < sizeof(uint32_t))
                return X3T_ERR_INVALID_ARG;
            *(uint32_t*)optval = (t->flags & X3T_SHM_FLAG_IS_SERVER) ? 1u : 0u;
            *optlen            = sizeof(uint32_t);
            return X3T_OK;
        }

        case X3T_OPT_SHM_SPIN_COUNT: {
            if (*optlen < sizeof(uint32_t))
                return X3T_ERR_INVALID_ARG;
            *(uint32_t*)optval = shm->spin_count;
            *optlen            = sizeof(uint32_t);
            return X3T_OK;
        }

        case X3T_OPT_SHM_MAX_CLIENTS: {
            if (*optlen < sizeof(uint32_t))
                return X3T_ERR_INVALID_ARG;
            *(uint32_t*)optval = shm->max_clients;
            *optlen            = sizeof(uint32_t);
            return X3T_OK;
        }

        case X3T_OPT_SHM_CLIENT_COUNT: {
            if (*optlen < sizeof(uint32_t))
                return X3T_ERR_INVALID_ARG;
            uint32_t count = 0u;
            if ((t->flags & X3T_SHM_FLAG_OPEN) && shm->ctrl) {
                if (t->flags & X3T_SHM_FLAG_IS_SERVER)
                    count = x3t_shm_server_count_live_clients(shm, NULL, NULL);
                else
                    count = x3t_shm_client_is_peer_alive(shm) ? 1u : 0u;
            }
            *(uint32_t*)optval = count;
            *optlen            = sizeof(uint32_t);
            return X3T_OK;
        }

        case X3T_OPT_SHM_PEER_CONNECTED: {
            if (*optlen < sizeof(uint32_t))
                return X3T_ERR_INVALID_ARG;
            uint32_t connected = 0u;
            if ((t->flags & X3T_SHM_FLAG_OPEN) && shm->ctrl) {
                if (t->flags & X3T_SHM_FLAG_IS_SERVER)
                    connected = (x3t_shm_server_count_live_clients(shm, NULL, NULL) > 0u) ? 1u : 0u;
                else
                    connected = x3t_shm_client_is_peer_alive(shm) ? 1u : 0u;
            }
            *(uint32_t*)optval = connected;
            *optlen            = sizeof(uint32_t);
            return X3T_OK;
        }

        default:
            return X3T_ERR_UNSUPPORTED;
    }
}

/* ========================================================================== */
/* Exported Driver Operations Table (VTable)                                  */
/* ========================================================================== */

const x3t_transport_ops_t x3t_transport_shm_ops = {
    .name          = "shm",
    .storage_size  = sizeof(x3t_shm_transport_t),
    .create        = x3t_shm_create,
    .init_static   = x3t_shm_init_static,
    .destroy       = x3t_shm_destroy,
    .open          = x3t_shm_open,
    .close         = x3t_shm_close,
    .send_batch    = x3t_shm_send_batch,
    .recv_batch    = x3t_shm_recv_batch,
    .release_batch = x3t_sockdrv_release_batch,
    .get_caps      = x3t_shm_get_caps,
    .set_opt       = x3t_shm_set_opt,
    .get_opt       = x3t_shm_get_opt,
    .poll          = x3t_shm_poll
};

#endif /* defined(_WIN32) */

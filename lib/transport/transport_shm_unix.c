/**
 * @file transport_shm_unix.c
 * @brief POSIX / Linux lock-free 1:N Multi-Slot Shared Memory (SHM) IPC
 *        implementation of the x3t transport API.
 *
 * Implements a v2 multi-slot lock-free SHM hub backed by POSIX shared memory
 * (`shm_open` / `mmap`) with per-client bidirectional SPSC rings, a single shared
 * C2S server wakeup condvar, per-slot S2C/space process-shared robust mutexes and
 * monotonic condition variables (`PTHREAD_PROCESS_SHARED`, `PTHREAD_MUTEX_ROBUST`,
 * `CLOCK_MONOTONIC`), Dekker wakeup barriers, and 50 ms liveness wait slices for
 * zero-syscall hot paths and crash-resilient blocking I/O.
 */

#if !defined(_WIN32)

#ifndef _GNU_SOURCE
  #define _GNU_SOURCE
#endif
#ifndef _POSIX_C_SOURCE
  #define _POSIX_C_SOURCE 200809L
#endif

#include <sys/types.h>
#include <sys/mman.h>
#include <sys/stat.h>
#include <fcntl.h>
#include <unistd.h>
#include <signal.h>
#include <pthread.h>
#include <sched.h>
#include <time.h>
#include <errno.h>
#include <stdio.h>
#include <stdlib.h>
#include <stdint.h>
#include <stddef.h>
#include <stdbool.h>
#include <string.h>
#include <limits.h>
#include <assert.h>

#include "transport.h"
#include "transport_shm.h"
#include "transport_shm_internal.h"
#include "x3t_mempool.h"
#include "sockdrvcommon.h"

/* ========================================================================== */
/* Internal Constants & Clock Configuration                                   */
/* ========================================================================== */

/** @brief Minimum valid configured payload MTU in bytes (0-byte payloads remain valid). */
#define X3T_SHM_MIN_PAYLOAD         (1u)

/** @brief 64 MB budget cap for default internal RX pool when MTU > default. */
#define X3T_SHM_RX_POOL_BUDGET      (64u * 1024u * 1024u)

/** @brief Max 1 ms waits for concurrent server initialization during EEXIST probe. */
#define X3T_SHM_SERVER_PROBE_MS     (50u)

/** @brief Max wait in milliseconds for client waiting on server INIT -> READY. */
#define X3T_SHM_INIT_WAIT_MS        (100u)

/** @brief Maximum kernel wait slice in milliseconds for periodic peer liveness checks. */
#define X3T_SHM_WAIT_SLICE_MS          (50u)

/** @brief Bounded timeout in ms for acquiring a SHM mutex during wakeup broadcast. */
#define X3T_SHM_MUTEX_SIGNAL_TIMEOUT_MS (10u)

/** @brief Bounded timeout in ms for acquiring a SHM mutex before condvar sleep. */
#define X3T_SHM_MUTEX_LOCK_TIMEOUT_MS   (50u)

/** @brief Bounded timeout in ms for acquiring advisory F_WRLCK during stale SHM probe. */
#define X3T_SHM_FLOCK_TIMEOUT_MS        (200u)

/** @brief Finite cap (ms) on server blocking TX wait when timeout_ms == infinite (M-14). */
#define X3T_SHM_SERVER_MAX_TX_WAIT_MS   (5000u)

/** @brief Internal transient client_attached value while a claiming client resets a slot. */
#define X3T_SHM_SLOT_INITIALIZING       (2u)

#if defined(__APPLE__)
  /** @brief macOS PSHMNAMLEN limit (31 bytes including NUL -> max 30 chars). */
  #define X3T_SHM_POSIX_PATH_MAX_LEN    (30u)
#else
  #define X3T_SHM_POSIX_PATH_MAX_LEN    ((X3T_SHM_MAX_NAME_LEN + 16u) - 1u)
#endif

#if defined(CLOCK_MONOTONIC) && !defined(__APPLE__)
  #define X3T_SHM_COND_CLOCK        CLOCK_MONOTONIC
  #define X3T_SHM_USE_MONOTONIC_CV  1
#else
  #define X3T_SHM_COND_CLOCK        CLOCK_REALTIME
  #define X3T_SHM_USE_MONOTONIC_CV  0
#endif

X3T_SHM_STATIC_ASSERT(X3T_SHM_HARD_MAX_CLIENTS <= 64u, shm_unix_max_clients_u64_mask);

/** @brief Process-local mutex serializing concurrent same-process server open/reclaim calls. */
static pthread_mutex_t g_shm_posix_open_mtx = PTHREAD_MUTEX_INITIALIZER;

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
/* POSIX SHM Driver Instance Structure                                        */
/* ========================================================================== */

/**
 * @struct x3t_shm_transport
 * @brief Internal state structure for POSIX Multi-Slot SHM IPC transport driver.
 *
 * Kept strictly <= 1024 bytes (and <= 2048 bytes) so static embedded buffers
 * always fit; per-slot server state is heap-allocated on open and freed on close.
 */
typedef struct x3t_shm_transport {
    x3t_transport_t              base;                                /**< Base transport struct (offset 0). */
    char                         channel_name[X3T_SHM_MAX_NAME_LEN];  /**< Validated SHM channel name. */
    char                         shm_path[X3T_SHM_MAX_NAME_LEN + 16]; /**< POSIX SHM object path ("/x3t_shm_<name>"). */
    uint32_t                     ring_size;                           /**< Configured/active ring size (pow2). */
    uint32_t                     spin_count;                          /**< Busy-wait spin iterations before OS sleep. */
    uint32_t                     max_clients;                         /**< Active/configured hub client slot limit. */
    uint32_t                     configured_max_clients;              /**< Configured server slot limit across close. */
    uint32_t                     cached_max_clients;                  /**< Validated max_clients cached at open (1..64). */
    uint32_t                     my_pid;                              /**< Cached OS process identifier. */
    uint32_t                     cached_server_pid;                   /**< Validated server PID cached at open. */
    uint32_t                     generation;                          /**< Channel generation observed at open. */
    uint32_t                     slot_idx;                            /**< Client's claimed 0-based slot index. */
    uint32_t                     slot_gen;                            /**< Client's claimed slot generation counter. */
    uint32_t                     rr_cursor;                           /**< Server fair round-robin receive cursor. */
    uint32_t                     server_slots_count;                  /**< Entry count of heap-allocated server_slots. */
    uint64_t                     my_start_time;                       /**< Cached start timestamp of current process. */
    uint64_t                     cached_server_start_time;            /**< Validated server process start timestamp. */
    uint64_t                     cached_ring_capacity;                /**< Validated ring_capacity cached at open. */
    uint64_t                     cached_rings_data_offset;            /**< Validated rings_data_offset cached at open. */
    uint64_t                     cached_total_size;                   /**< Validated total SHM size cached at open. */
    uint64_t                     client_c2s_head;                     /**< Client-owned private C2S producer cursor. */
    uint64_t                     client_s2c_tail;                     /**< Client-owned private S2C consumer cursor. */
    x3t_endpoint_t               one_dst;                             /**< Configured USE_ONE_DESTINATION endpoint. */
    int                          shm_fd;                              /**< Open POSIX SHM file descriptor (-1 if closed). */
    void*                        map_base;                            /**< Base address of mmap'd shared region. */
    size_t                       map_size;                            /**< Total byte length of mmap'd region. */
    x3t_shm_ctrl_t*              ctrl;                                /**< Shared control block at offset 0. */
    uint8_t*                     cached_rings_base;                   /**< Precomputed map_base + cached_rings_data_offset. */
    x3t_shm_server_slot_state_t* server_slots;                        /**< Server-only heap array of private per-slot state. */
    x3t_shm_slot_t*              client_slot;                         /**< Client-only pointer to owned slot in ctrl. */
    uint8_t*                     client_s2c_data;                     /**< Client-only precomputed S2C ring data pointer. */
    uint8_t*                     client_c2s_data;                     /**< Client-only precomputed C2S ring data pointer. */
    bool                         owns_unlink;                         /**< True if this handle must shm_unlink on close. */
} x3t_shm_transport_t;

X3T_SHM_STATIC_ASSERT(offsetof(x3t_shm_transport_t, base) == 0u, shm_unix_base_offset_0);
X3T_SHM_STATIC_ASSERT(sizeof(x3t_shm_transport_t) <= 1024u, shm_unix_transport_size_le_1024);
X3T_SHM_STATIC_ASSERT(sizeof(x3t_shm_transport_t) <= 2048u, shm_unix_transport_size_le_2048);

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
/* Robust Process-Shared Synchronization, PID Liveness & Clock Helpers        */
/* ========================================================================== */

static bool x3t_shm_posix_set_cloexec(int fd) {
    int flags = fcntl(fd, F_GETFD);
    if (flags < 0)
        return false;
    return (fcntl(fd, F_SETFD, flags | FD_CLOEXEC) == 0);
}

#if defined(__linux__)
/**
 * @brief Inspect /proc/<pid>/stat to check zombie/dead state and parse process starttime (field 22).
 * @return true if /proc/<pid>/stat was read and parsed, false if missing/unreadable.
 */
static bool x3t_shm_linux_read_proc_stat(uint32_t pid,
                                         bool* out_is_zombie,
                                         uint64_t* out_start_time,
                                         bool* out_not_found) {
    if (out_is_zombie)
        *out_is_zombie = false;
    if (out_start_time)
        *out_start_time = 0ull;
    if (out_not_found)
        *out_not_found = false;

    char path[64];
    int n = snprintf(path, sizeof(path), "/proc/%lu/stat", (unsigned long)pid);
    if (n <= 0 || (size_t)n >= sizeof(path))
        return false;

#if defined(O_CLOEXEC)
    int fd = open(path, O_RDONLY | O_CLOEXEC);
#else
    int fd = open(path, O_RDONLY);
    if (fd >= 0)
        (void)x3t_shm_posix_set_cloexec(fd);
#endif
    if (fd < 0) {
        if (out_not_found)
            *out_not_found = (errno == ENOENT);
        return false;
    }

    char buf[1024];
    ssize_t rd = read(fd, buf, sizeof(buf) - 1u);
    close(fd);
    if (rd <= 0)
        return false;
    buf[(size_t)rd] = '\0';

    char* rparen = strrchr(buf, ')');
    if (!rparen || rparen[1] != ' ' || rparen[2] == '\0')
        return false;

    if (out_is_zombie)
        *out_is_zombie = (rparen[2] == 'Z' || rparen[2] == 'X');

    if (out_start_time) {
        /* Field 3 (state) is token 0 after ") "; field 22 (starttime) is token 19. */
        const char* p = rparen + 2;
        uint32_t tok = 0u;
        while (*p != '\0' && tok < 19u) {
            while (*p != '\0' && *p != ' ')
                p++;
            while (*p == ' ')
                p++;
            tok++;
        }
        if (tok == 19u && *p >= '0' && *p <= '9') {
            char* endp = NULL;
            unsigned long long st_val = strtoull(p, &endp, 10);
            if (endp && endp != p && (*endp == ' ' || *endp == '\n' || *endp == '\0'))
                *out_start_time = (uint64_t)st_val;
        }
    }
    return true;
}
#endif

static uint64_t x3t_shm_get_my_start_time(void) {
#if defined(__linux__)
    uint64_t st_val = 0ull;
    (void)x3t_shm_linux_read_proc_stat((uint32_t)getpid(), NULL, &st_val, NULL);
    return st_val;
#else
    return 0ull;
#endif
}

static bool x3t_shm_pid_is_other_user(uint32_t pid) {
    if (pid == 0u || pid > (uint32_t)INT32_MAX)
        return true;
    if (pid == (uint32_t)getpid())
        return false;
    return (kill((pid_t)pid, 0) != 0 && errno == EPERM);
}

static bool x3t_shm_pid_is_alive_with_start(uint32_t pid, uint64_t expected_start_time) {
    if (pid == 0u || pid > (uint32_t)INT32_MAX)
        return false;
    if (pid == (uint32_t)getpid()) {
        if (expected_start_time != 0ull) {
            uint64_t my_st = x3t_shm_get_my_start_time();
            if (my_st != 0ull && my_st != expected_start_time)
                return false;
        }
        return true;
    }

    /* Do NOT treat EPERM as alive: prevents PID 1 / other-user squatting (M-11). */
    if (kill((pid_t)pid, 0) != 0)
        return false;

#if defined(__linux__)
    bool is_zombie = false;
    bool not_found = false;
    uint64_t actual_start = 0ull;
    if (x3t_shm_linux_read_proc_stat(pid, &is_zombie, &actual_start, &not_found)) {
        if (is_zombie)
            return false;
        if (expected_start_time != 0ull && actual_start != 0ull &&
            actual_start != expected_start_time)
            return false;
    } else if (not_found)
        return false;
#else
    (void)expected_start_time;
#endif
    return true;
}

static void x3t_shm_sleep_ms(uint32_t ms) {
    struct timespec req;
    req.tv_sec  = (time_t)(ms / 1000u);
    req.tv_nsec = (long)((ms % 1000u) * 1000000u);
    while (nanosleep(&req, &req) == -1 && errno == EINTR)
        ;
}

static int x3t_shm_clock_deadline(clockid_t clk, uint32_t timeout_ms, struct timespec* out_ts) {
    assert(out_ts && "out_ts must not be NULL");
    if (clock_gettime(clk, out_ts) != 0)
        return -1;
    uint64_t add_sec    = (uint64_t)(timeout_ms / 1000u);
    uint64_t add_nsec   = (uint64_t)(timeout_ms % 1000u) * 1000000ull;
    uint64_t total_nsec = (uint64_t)out_ts->tv_nsec + add_nsec;
    out_ts->tv_sec     += (time_t)(add_sec + (total_nsec / 1000000000ull));
    out_ts->tv_nsec     = (long)(total_nsec % 1000000000ull);
    return 0;
}

static int x3t_shm_monotonic_deadline(uint32_t timeout_ms, struct timespec* out_ts) {
    return x3t_shm_clock_deadline(X3T_SHM_COND_CLOCK, timeout_ms, out_ts);
}

static bool x3t_shm_deadline_expired(const struct timespec* deadline) {
    assert(deadline && "deadline must not be NULL");
    struct timespec now;
    if (clock_gettime(X3T_SHM_COND_CLOCK, &now) != 0)
        return true;
    if (now.tv_sec > deadline->tv_sec)
        return true;
    if (now.tv_sec == deadline->tv_sec && now.tv_nsec >= deadline->tv_nsec)
        return true;
    return false;
}

static uint32_t x3t_shm_remaining_ms(const struct timespec* deadline, uint32_t cap_ms) {
    assert(deadline && "deadline must not be NULL");
    struct timespec now;
    if (clock_gettime(X3T_SHM_COND_CLOCK, &now) != 0)
        return 0u;
    if (now.tv_sec > deadline->tv_sec ||
        (now.tv_sec == deadline->tv_sec && now.tv_nsec >= deadline->tv_nsec))
        return 0u;
    int64_t dsec  = (int64_t)deadline->tv_sec - (int64_t)now.tv_sec;
    int64_t dnsec = (int64_t)deadline->tv_nsec - (int64_t)now.tv_nsec;
    if (dnsec < 0) {
        dsec  -= 1;
        dnsec += 1000000000ll;
    }
    if (dsec < 0)
        return 0u;
    if ((uint64_t)dsec >= ((uint64_t)cap_ms / 1000ull) + 2ull)
        return cap_ms;
    uint64_t rem = (uint64_t)dsec * 1000ull + (uint64_t)(dnsec / 1000000ll);
    if (rem == 0ull && dnsec > 0)
        rem = 1ull;
    return (uint32_t)X3T_MIN(rem, (uint64_t)cap_ms);
}

static int x3t_shm_compute_slice_deadline(bool is_infinite,
                                          const struct timespec* caller_deadline,
                                          struct timespec* out_slice) {
    assert(out_slice && "out_slice must not be NULL");
    if (x3t_shm_monotonic_deadline(X3T_SHM_WAIT_SLICE_MS, out_slice) != 0)
        return -1;
    if (!is_infinite) {
        assert(caller_deadline && "caller_deadline must not be NULL");
        if (caller_deadline->tv_sec < out_slice->tv_sec ||
            (caller_deadline->tv_sec == out_slice->tv_sec &&
             caller_deadline->tv_nsec < out_slice->tv_nsec))
            *out_slice = *caller_deadline;
    }
    return 0;
}

static bool x3t_shm_posix_lock_fd_timed(int fd, short lock_type, uint32_t timeout_ms) {
    struct flock fl;
    memset(&fl, 0, sizeof(fl));
    fl.l_type   = lock_type;
    fl.l_whence = SEEK_SET;
    fl.l_start  = 0;
    fl.l_len    = 1;

    struct timespec deadline;
    bool has_deadline = (x3t_shm_monotonic_deadline(timeout_ms, &deadline) == 0);
    for (;;) {
        if (fcntl(fd, F_SETLK, &fl) == 0)
            return true;
        if (errno != EACCES && errno != EAGAIN && errno != EINTR)
            return false;
        if (!has_deadline || x3t_shm_deadline_expired(&deadline))
            return false;
        x3t_shm_sleep_ms(1u);
    }
}

static int x3t_shm_posix_event_init(x3t_shm_posix_event_t* ev) {
    assert(ev && "ev must not be NULL");

    pthread_mutexattr_t mattr;
    if (pthread_mutexattr_init(&mattr) != 0)
        return -1;
    if (pthread_mutexattr_setpshared(&mattr, PTHREAD_PROCESS_SHARED) != 0) {
        pthread_mutexattr_destroy(&mattr);
        return -1;
    }
#if defined(PTHREAD_MUTEX_ROBUST)
    if (pthread_mutexattr_setrobust(&mattr, PTHREAD_MUTEX_ROBUST) != 0) {
        pthread_mutexattr_destroy(&mattr);
        return -1;
    }
#endif
    int rc = pthread_mutex_init(&ev->mtx, &mattr);
    pthread_mutexattr_destroy(&mattr);
    if (rc != 0)
        return -1;

    pthread_condattr_t cattr;
    if (pthread_condattr_init(&cattr) != 0) {
        (void)pthread_mutex_destroy(&ev->mtx);
        return -1;
    }
    if (pthread_condattr_setpshared(&cattr, PTHREAD_PROCESS_SHARED) != 0) {
        pthread_condattr_destroy(&cattr);
        (void)pthread_mutex_destroy(&ev->mtx);
        return -1;
    }
#if X3T_SHM_USE_MONOTONIC_CV
    if (pthread_condattr_setclock(&cattr, CLOCK_MONOTONIC) != 0) {
        pthread_condattr_destroy(&cattr);
        (void)pthread_mutex_destroy(&ev->mtx);
        return -1;
    }
#endif
    rc = pthread_cond_init(&ev->cv, &cattr);
    pthread_condattr_destroy(&cattr);
    if (rc != 0) {
        (void)pthread_mutex_destroy(&ev->mtx);
        return -1;
    }

    return 0;
}

static void x3t_shm_posix_event_destroy(x3t_shm_posix_event_t* ev) {
    assert(ev && "ev must not be NULL");
    (void)pthread_cond_destroy(&ev->cv);
    (void)pthread_mutex_destroy(&ev->mtx);
}

/**
 * @brief Acquire a process-shared SHM mutex with a strict finite timeout (never hangs forever).
 */
static int x3t_shm_posix_mutex_timedlock(pthread_mutex_t* mtx, uint32_t timeout_ms) {
    assert(mtx && "mtx must not be NULL");
    int rc = pthread_mutex_trylock(mtx);
#if defined(PTHREAD_MUTEX_ROBUST) && defined(EOWNERDEAD)
    if (rc == EOWNERDEAD) {
        (void)pthread_mutex_consistent(mtx);
        return 0;
    }
#endif
    if (rc == 0 || rc != EBUSY || timeout_ms == 0u)
        return (rc == EBUSY) ? ETIMEDOUT : rc;

#if !defined(__APPLE__)
    /* POSIX pthread_mutex_timedlock strictly expects a CLOCK_REALTIME absolute timespec. */
    struct timespec abs_ts;
    if (x3t_shm_clock_deadline(CLOCK_REALTIME, timeout_ms, &abs_ts) != 0)
        return ETIMEDOUT;
    rc = pthread_mutex_timedlock(mtx, &abs_ts);
#if defined(PTHREAD_MUTEX_ROBUST) && defined(EOWNERDEAD)
    if (rc == EOWNERDEAD) {
        (void)pthread_mutex_consistent(mtx);
        return 0;
    }
#endif
    return rc;
#else
    struct timespec deadline;
    if (x3t_shm_monotonic_deadline(timeout_ms, &deadline) != 0)
        return ETIMEDOUT;
    for (uint32_t spins = 0u; spins < 100u; spins++) {
        x3t_shm_cpu_relax();
        rc = pthread_mutex_trylock(mtx);
        if (rc == 0)
            return 0;
        if (rc != EBUSY)
            return rc;
    }
    while (!x3t_shm_deadline_expired(&deadline)) {
        x3t_shm_sleep_ms(1u);
        rc = pthread_mutex_trylock(mtx);
        if (rc == 0)
            return 0;
        if (rc != EBUSY)
            return rc;
    }
    return ETIMEDOUT;
#endif
}

static void x3t_shm_posix_signal(x3t_shm_posix_event_t* ev) {
    assert(ev && "ev must not be NULL");
    if (x3t_shm_posix_mutex_timedlock(&ev->mtx, X3T_SHM_MUTEX_SIGNAL_TIMEOUT_MS) == 0) {
        (void)pthread_cond_broadcast(&ev->cv);
        (void)pthread_mutex_unlock(&ev->mtx);
    }
}

/* ========================================================================== */
/* Generation, Slot Synchronization, Eviction & Peer Liveness Helpers         */
/* ========================================================================== */

static inline bool x3t_shm_client_gen_valid(const x3t_shm_transport_t* shm) {
    assert(shm && shm->ctrl && shm->client_slot);
    return (x3t_shm_atomic_load_u32_acq(&shm->ctrl->generation) == shm->generation) &&
           (x3t_shm_atomic_load_u32_acq(&shm->client_slot->slot_gen) == shm->slot_gen);
}

static inline bool x3t_shm_client_channel_ready_fast(const x3t_shm_transport_t* shm) {
    assert(shm && shm->ctrl && shm->client_slot);
    return x3t_shm_client_gen_valid(shm) &&
           (x3t_shm_atomic_load_u32_acq(&shm->ctrl->state) == X3T_SHM_STATE_READY) &&
           (x3t_shm_atomic_load_u32_acq(&shm->ctrl->server_attached) != 0u) &&
           (x3t_shm_atomic_load_u32_acq(&shm->ctrl->server_pid) == shm->cached_server_pid) &&
           (x3t_shm_atomic_load_u32_acq(&shm->client_slot->client_attached) == 1u);
}

static bool x3t_shm_client_is_peer_alive(const x3t_shm_transport_t* shm) {
    if (!shm->ctrl || !shm->client_slot)
        return false;
    if (!x3t_shm_client_channel_ready_fast(shm))
        return false;
    return x3t_shm_pid_is_alive_with_start(shm->cached_server_pid, shm->cached_server_start_time);
}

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

    x3t_shm_posix_signal(&slot->s2c_data);
    x3t_shm_posix_signal(&slot->c2s_space);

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
 * @return
 * - `1` if the slot has a valid session ready for I/O,
 * - `0` if the slot is idle, initializing, or already evicted at the current generation,
 * - #X3T_ERR_IO if slot metadata is corrupted/tampered (caller should evict the slot).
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
            if (!x3t_shm_pid_is_alive_with_start(cpid, cstart)) {
                /* If client gracefully detached and exited mid-check, allow RX drain */
                if (require_attached ||
                    x3t_shm_atomic_load_u32_acq(&slot->client_attached) != 0u ||
                    x3t_shm_atomic_load_u32_acq(&slot->slot_gen) != cur_gen ||
                    x3t_shm_pid_is_other_user(cpid))
                    return 0;
            }
        } else if (x3t_shm_pid_is_other_user(cpid))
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
            if (x3t_shm_pid_is_alive_with_start(cpid, cstart)) {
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

static void x3t_shm_server_flush_s2c_data_events(const x3t_shm_transport_t* shm, uint64_t mask) {
    if (!mask || !shm->ctrl)
        return;
    uint32_t n_slots = shm->cached_max_clients;
    if (n_slots > X3T_SHM_HARD_MAX_CLIENTS)
        n_slots = X3T_SHM_HARD_MAX_CLIENTS;
    for (uint32_t s = 0u; s < n_slots; s++) {
        if ((mask & (1ull << s)) != 0ull)
            x3t_shm_posix_signal(&shm->ctrl->slots[s].s2c_data);
    }
}

static void x3t_shm_server_flush_c2s_space_events(const x3t_shm_transport_t* shm, uint64_t mask) {
    if (!mask || !shm->ctrl)
        return;
    uint32_t n_slots = shm->cached_max_clients;
    if (n_slots > X3T_SHM_HARD_MAX_CLIENTS)
        n_slots = X3T_SHM_HARD_MAX_CLIENTS;
    for (uint32_t s = 0u; s < n_slots; s++) {
        if ((mask & (1ull << s)) != 0ull)
            x3t_shm_posix_signal(&shm->ctrl->slots[s].c2s_space);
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
/* Dekker-Protected Sliced Blocking Wait Helpers                              */
/* ========================================================================== */

static x3t_result_t x3t_shm_wait_rx_data(x3t_shm_transport_t* shm, uint32_t timeout_ms) {
    assert(shm && shm->ctrl && "SHM must be open");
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

    struct timespec caller_deadline;
    memset(&caller_deadline, 0, sizeof(caller_deadline));
    if (!is_infinite) {
        if (x3t_shm_monotonic_deadline(timeout_ms, &caller_deadline) != 0)
            return X3T_ERR_IO;
    }

    /* Phase 1: Spin ONCE before entering condvar wait loop */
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
            if (x3t_shm_deadline_expired(&caller_deadline))
                return X3T_ERR_WOULD_BLOCK;
        }
    }

    x3t_shm_posix_event_t* ev_wait   = is_server
                                         ? &shm->ctrl->c2s_any_data
                                         : &shm->client_slot->s2c_data;
    volatile uint32_t*     wait_flag = is_server
                                         ? &shm->ctrl->server_waiting
                                         : &shm->client_slot->s2c.consumer_waiting;

    /* Phase 2: Bounded timed lock + Dekker-protected condvar sleep in 50 ms liveness slices */
    for (;;) {
        uint32_t lock_ms = is_infinite
                             ? X3T_SHM_MUTEX_LOCK_TIMEOUT_MS
                             : x3t_shm_remaining_ms(&caller_deadline, X3T_SHM_MUTEX_LOCK_TIMEOUT_MS);
        int lrc = x3t_shm_posix_mutex_timedlock(&ev_wait->mtx, lock_ms);
        if (lrc == 0)
            break;

        if (is_server) {
            if (!x3t_shm_server_channel_ready(shm))
                return X3T_ERR_NOT_READY;
            if (x3t_shm_server_any_c2s_data(shm))
                return X3T_OK;
            if (!is_infinite && x3t_shm_deadline_expired(&caller_deadline))
                return X3T_ERR_WOULD_BLOCK;
            if (lrc == ETIMEDOUT) {
                /* Peer stalled holding shared c2s_any_data mutex: poll without hanging server */
                x3t_shm_sleep_ms(1u);
                continue;
            }
            return X3T_ERR_IO;
        } else {
            if (!x3t_shm_client_gen_valid(shm) ||
                x3t_shm_ring_has_data_local(&shm->client_slot->s2c, shm->client_s2c_tail) ||
                !x3t_shm_client_is_peer_alive(shm))
                return X3T_OK;
            if (!is_infinite && x3t_shm_deadline_expired(&caller_deadline))
                return X3T_ERR_WOULD_BLOCK;
            return X3T_ERR_IO;
        }
    }

    x3t_shm_atomic_store_u32_rel(wait_flag, 1u);
    x3t_shm_fence_seq_cst();

    x3t_result_t result = X3T_OK;
    for (;;) {
        if (is_server) {
            if (!x3t_shm_server_channel_ready(shm)) {
                result = X3T_ERR_NOT_READY;
                break;
            }
            if (x3t_shm_server_any_c2s_data(shm)) {
                result = X3T_OK;
                break;
            }
        } else {
            if (!x3t_shm_client_gen_valid(shm) ||
                x3t_shm_ring_has_data_local(&shm->client_slot->s2c, shm->client_s2c_tail) ||
                !x3t_shm_client_is_peer_alive(shm)) {
                result = X3T_OK;
                break;
            }
        }

        if (!is_infinite && x3t_shm_deadline_expired(&caller_deadline)) {
            result = X3T_ERR_WOULD_BLOCK;
            break;
        }

        struct timespec slice_deadline;
        if (x3t_shm_compute_slice_deadline(is_infinite, &caller_deadline, &slice_deadline) != 0) {
            result = X3T_ERR_IO;
            break;
        }

        int wrc = pthread_cond_timedwait(&ev_wait->cv, &ev_wait->mtx, &slice_deadline);
#if defined(PTHREAD_MUTEX_ROBUST) && defined(EOWNERDEAD)
        if (wrc == EOWNERDEAD) {
            (void)pthread_mutex_consistent(&ev_wait->mtx);
            wrc = 0;
        }
#endif
        if (wrc == ETIMEDOUT || wrc == 0 || wrc == EINTR)
            continue;
#if defined(ENOTRECOVERABLE)
        if (wrc == ENOTRECOVERABLE) {
            x3t_shm_atomic_store_u32_rel(wait_flag, 0u);
            return X3T_ERR_IO;
        }
#endif
        result = X3T_ERR_IO;
        break;
    }

    x3t_shm_atomic_store_u32_rel(wait_flag, 0u);
    (void)pthread_mutex_unlock(&ev_wait->mtx);
    return result;
}

static x3t_result_t x3t_shm_wait_tx_space(x3t_shm_transport_t* shm,
                                          uint32_t slot_idx,
                                          uint32_t target_slot_gen,
                                          uint32_t target_pid,
                                          uint64_t target_start_ts,
                                          uint64_t rec_size,
                                          uint32_t timeout_ms) {
    assert(shm && shm->ctrl && "SHM must be open");
    const bool     is_server = (shm->base.flags & X3T_SHM_FLAG_IS_SERVER) != 0;
    const uint64_t cap       = shm->cached_ring_capacity;

    if (is_server && (slot_idx >= shm->cached_max_clients || !shm->server_slots))
        return X3T_ERR_IO;

    /* M-14: bound server 1:N blocking TX wait when timeout_ms == infinite */
    uint32_t eff_timeout_ms = timeout_ms;
    if (is_server && eff_timeout_ms == (uint32_t)-1)
        eff_timeout_ms = X3T_SHM_SERVER_MAX_TX_WAIT_MS;
    const bool is_infinite = (eff_timeout_ms == (uint32_t)-1);

    x3t_shm_slot_t*        slot       = is_server ? &shm->ctrl->slots[slot_idx] : shm->client_slot;
    x3t_shm_ring_ctrl_t*   tx_ring    = is_server ? &slot->s2c : &slot->c2s;
    x3t_shm_posix_event_t* ev_wait    = is_server ? &slot->s2c_space : &slot->c2s_space;
    uint64_t               local_head = is_server ? shm->server_slots[slot_idx].s2c_head
                                                  : shm->client_c2s_head;

    /* Initial liveness & space check */
    if (is_server) {
        if (!x3t_shm_server_channel_ready(shm) ||
            x3t_shm_atomic_load_u32_acq(&slot->client_attached) != 1u ||
            x3t_shm_atomic_load_u32_acq(&slot->slot_gen) != target_slot_gen ||
            x3t_shm_atomic_load_u32_acq(&slot->client_pid) != target_pid ||
            !x3t_shm_pid_is_alive_with_start(target_pid, target_start_ts))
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

    struct timespec caller_deadline;
    memset(&caller_deadline, 0, sizeof(caller_deadline));
    if (!is_infinite) {
        if (x3t_shm_monotonic_deadline(eff_timeout_ms, &caller_deadline) != 0)
            return X3T_ERR_IO;
    }

    /* Phase 1: Spin ONCE before entering condvar wait loop */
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
            if (x3t_shm_deadline_expired(&caller_deadline))
                return X3T_ERR_WOULD_BLOCK;
        }
    }

    /* Phase 2: Bounded timed lock + Dekker-protected condvar sleep in 50 ms liveness slices */
    uint32_t lock_ms = is_infinite
                         ? X3T_SHM_MUTEX_LOCK_TIMEOUT_MS
                         : x3t_shm_remaining_ms(&caller_deadline, X3T_SHM_MUTEX_LOCK_TIMEOUT_MS);
    int lrc = x3t_shm_posix_mutex_timedlock(&ev_wait->mtx, lock_ms);
    if (lrc != 0) {
        if (!is_infinite && x3t_shm_deadline_expired(&caller_deadline))
            return X3T_ERR_WOULD_BLOCK;
        return X3T_ERR_IO;
    }

    x3t_shm_atomic_store_u32_rel(&tx_ring->producer_waiting, 1u);
    x3t_shm_fence_seq_cst();

    x3t_result_t result = X3T_OK;
    for (;;) {
        if (is_server) {
            if (!x3t_shm_server_channel_ready(shm) ||
                x3t_shm_atomic_load_u32_acq(&slot->client_attached) != 1u ||
                x3t_shm_atomic_load_u32_acq(&slot->slot_gen) != target_slot_gen ||
                x3t_shm_atomic_load_u32_acq(&slot->client_pid) != target_pid ||
                !x3t_shm_pid_is_alive_with_start(target_pid, target_start_ts)) {
                result = X3T_ERR_NOT_READY;
                break;
            }
        } else if (!x3t_shm_client_is_peer_alive(shm)) {
            result = X3T_ERR_NOT_READY;
            break;
        }

        sp = x3t_shm_ring_check_space(tx_ring, local_head, cap, rec_size);
        if (sp > 0) {
            result = X3T_OK;
            break;
        }
        if (sp < 0) {
            result = (x3t_result_t)sp;
            break;
        }

        if (!is_infinite && x3t_shm_deadline_expired(&caller_deadline)) {
            result = X3T_ERR_WOULD_BLOCK;
            break;
        }

        struct timespec slice_deadline;
        if (x3t_shm_compute_slice_deadline(is_infinite, &caller_deadline, &slice_deadline) != 0) {
            result = X3T_ERR_IO;
            break;
        }

        int wrc = pthread_cond_timedwait(&ev_wait->cv, &ev_wait->mtx, &slice_deadline);
#if defined(PTHREAD_MUTEX_ROBUST) && defined(EOWNERDEAD)
        if (wrc == EOWNERDEAD) {
            (void)pthread_mutex_consistent(&ev_wait->mtx);
            wrc = 0;
        }
#endif
        if (wrc == ETIMEDOUT || wrc == 0 || wrc == EINTR)
            continue;
#if defined(ENOTRECOVERABLE)
        if (wrc == ENOTRECOVERABLE) {
            x3t_shm_atomic_store_u32_rel(&tx_ring->producer_waiting, 0u);
            return X3T_ERR_IO;
        }
#endif
        result = X3T_ERR_IO;
        break;
    }

    x3t_shm_atomic_store_u32_rel(&tx_ring->producer_waiting, 0u);
    (void)pthread_mutex_unlock(&ev_wait->mtx);
    return result;
}

/* ========================================================================== */
/* Lifecycle Management (Create / Init Static / Destroy)                      */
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
    shm->shm_path[0]              = '\0';
    shm->ring_size                = X3T_SHM_DEFAULT_RING_SIZE;
    shm->spin_count               = X3T_SHM_DEFAULT_SPIN_COUNT;
    shm->max_clients              = X3T_SHM_DEFAULT_MAX_CLIENTS;
    shm->configured_max_clients   = X3T_SHM_DEFAULT_MAX_CLIENTS;
    shm->cached_max_clients       = 0u;
    shm->my_pid                   = (uint32_t)getpid();
    shm->cached_server_pid        = 0u;
    shm->generation               = 0u;
    shm->slot_idx                 = 0u;
    shm->slot_gen                 = 0u;
    shm->rr_cursor                = 0u;
    shm->server_slots_count       = 0u;
    shm->my_start_time            = 0ull;
    shm->cached_server_start_time = 0ull;
    shm->cached_ring_capacity     = 0ull;
    shm->cached_rings_data_offset = 0ull;
    shm->cached_total_size        = 0ull;
    shm->client_c2s_head          = 0ull;
    shm->client_s2c_tail          = 0ull;
    memset(&shm->one_dst, 0, sizeof(shm->one_dst));
    shm->shm_fd                   = -1;
    shm->map_base                 = NULL;
    shm->map_size                 = 0u;
    shm->ctrl                     = NULL;
    shm->cached_rings_base        = NULL;
    shm->server_slots             = NULL;
    shm->client_slot              = NULL;
    shm->client_s2c_data          = NULL;
    shm->client_c2s_data          = NULL;
    shm->owns_unlink              = false;

    if (config) {
        const x3t_shm_config_t* cfg = (const x3t_shm_config_t*)config;

        if (cfg->channel_name != NULL) {
            if (!x3t_shm_validate_channel_name(cfg->channel_name))
                return X3T_ERR_INVALID_ARG;
            size_t len = strlen(cfg->channel_name);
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

    x3t_shm_transport_t* shm = (x3t_shm_transport_t*)calloc(1u, sizeof(x3t_shm_transport_t));
    if (!shm)
        return X3T_ERR_NO_MEM;

    x3t_result_t rc = x3t_shm_init_internal(shm, config, false);
    if (rc != X3T_OK) {
        if (shm->base.owns_rx_pool && shm->base.rx_pool) {
            x3t_mempool_destroy(shm->base.rx_pool);
            shm->base.rx_pool      = NULL;
            shm->base.owns_rx_pool = false;
        }
        free(shm);
        return rc;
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
    x3t_result_t rc = x3t_shm_init_internal(shm, config, true);
    if (rc != X3T_OK) {
        if (shm->base.owns_rx_pool && shm->base.rx_pool) {
            x3t_mempool_destroy(shm->base.rx_pool);
            shm->base.rx_pool      = NULL;
            shm->base.owns_rx_pool = false;
        }
        memset(storage, 0, sizeof(x3t_shm_transport_t));
        return rc;
    }

    return X3T_OK;
}

static void x3t_shm_destroy(x3t_transport_t* t) {
    if (!t)
        return;
    x3t_shm_transport_t* shm = x3t_shm_cast(t);

    if (t->flags & X3T_SHM_FLAG_OPEN)
        (void)x3t_shm_close(t);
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
    if (!t->is_static)
        free(shm);
}

/* ========================================================================== */
/* Channel Open & Close                                                       */
/* ========================================================================== */

static void x3t_shm_posix_destroy_slot_events(x3t_shm_ctrl_t* ctrl,
                                              uint32_t full_slots,
                                              uint32_t partial_stage) {
    if (partial_stage >= 2u)
        x3t_shm_posix_event_destroy(&ctrl->slots[full_slots].s2c_space);
    if (partial_stage >= 1u)
        x3t_shm_posix_event_destroy(&ctrl->slots[full_slots].s2c_data);
    for (uint32_t s = 0u; s < full_slots; s++) {
        x3t_shm_posix_event_destroy(&ctrl->slots[s].c2s_space);
        x3t_shm_posix_event_destroy(&ctrl->slots[s].s2c_space);
        x3t_shm_posix_event_destroy(&ctrl->slots[s].s2c_data);
    }
    x3t_shm_posix_event_destroy(&ctrl->c2s_any_data);
}

static x3t_result_t x3t_shm_open_server(x3t_shm_transport_t* shm) {
    assert(shm && "shm must not be NULL");
    x3t_transport_t* t = &shm->base;

    /* Ensure ring capacity fits at least one maximum-MTU framed record */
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

    /* L-04: verify total_size fits in signed off_t before ftruncate() */
    uint64_t max_off = (sizeof(off_t) >= 8u) ? (uint64_t)INT64_MAX : (uint64_t)INT32_MAX;
    if (total_size > max_off)
        return X3T_ERR_NO_MEM;

    x3t_shm_server_slot_state_t* server_slots = (x3t_shm_server_slot_state_t*)calloc(
        shm->max_clients, sizeof(x3t_shm_server_slot_state_t)
    );
    if (!server_slots)
        return X3T_ERR_NO_MEM;

    (void)pthread_mutex_lock(&g_shm_posix_open_mtx);

    int fd = -1;
    for (uint32_t attempt = 0u; attempt < 4u; attempt++) {
        fd = shm_open(shm->shm_path, O_CREAT | O_EXCL | O_RDWR, 0600);
        if (fd >= 0) {
            (void)x3t_shm_posix_set_cloexec(fd);
            break;
        }
        if (errno != EEXIST) {
            (void)pthread_mutex_unlock(&g_shm_posix_open_mtx);
            free(server_slots);
            return X3T_ERR_IO;
        }

        /* Inspect existing SHM object under advisory F_WRLCK BEFORE live_server check (H-23) */
        int existing_fd = shm_open(shm->shm_path, O_RDWR, 0600);
        if (existing_fd < 0) {
            if (errno == ENOENT)
                continue;
            (void)pthread_mutex_unlock(&g_shm_posix_open_mtx);
            free(server_slots);
            return X3T_ERR_IO;
        }
        (void)x3t_shm_posix_set_cloexec(existing_fd);

        if (!x3t_shm_posix_lock_fd_timed(existing_fd, F_WRLCK, X3T_SHM_FLOCK_TIMEOUT_MS)) {
            close(existing_fd);
            (void)pthread_mutex_unlock(&g_shm_posix_open_mtx);
            free(server_slots);
            return X3T_ERR_IO;
        }

        struct stat st;
        memset(&st, 0, sizeof(st));
        if (fstat(existing_fd, &st) != 0 ||
            st.st_uid != geteuid() ||
            (st.st_mode & 0077) != 0) {
            close(existing_fd);
            (void)pthread_mutex_unlock(&g_shm_posix_open_mtx);
            free(server_slots);
            return X3T_ERR_IO;
        }

        /* Verify path still refers to the locked inode before inspecting/unlinking */
        bool same_inode = false;
        int check_fd = shm_open(shm->shm_path, O_RDONLY, 0);
        if (check_fd < 0) {
            int err = errno;
            close(existing_fd);
            if (err == ENOENT)
                continue;
            (void)pthread_mutex_unlock(&g_shm_posix_open_mtx);
            free(server_slots);
            return X3T_ERR_IO;
        }
        (void)x3t_shm_posix_set_cloexec(check_fd);
        struct stat st_cur;
        memset(&st_cur, 0, sizeof(st_cur));
        if (fstat(check_fd, &st_cur) == 0 &&
            st_cur.st_dev == st.st_dev &&
            st_cur.st_ino == st.st_ino)
            same_inode = true;
        close(check_fd);

        if (!same_inode) {
            close(existing_fd);
            continue;
        }

        /* Wait up to 50 ms if another server just created the inode before ftruncate */
        bool sized_ok = false;
        for (uint32_t retry = 0u; retry < X3T_SHM_SERVER_PROBE_MS; retry++) {
            if (fstat(existing_fd, &st) == 0 &&
                st.st_size >= 0 &&
                (uint64_t)st.st_size >= (uint64_t)sizeof(x3t_shm_ctrl_t)) {
                sized_ok = true;
                break;
            }
            x3t_shm_sleep_ms(1u);
        }

        bool live_server = false;
        if (sized_ok) {
            void* hdr_map = mmap(NULL, sizeof(x3t_shm_ctrl_t), PROT_READ, MAP_SHARED, existing_fd, 0);
            if (hdr_map != MAP_FAILED) {
                x3t_shm_ctrl_t* existing_ctrl = (x3t_shm_ctrl_t*)hdr_map;

                for (uint32_t retry = 0u; retry < X3T_SHM_SERVER_PROBE_MS; retry++) {
                    uint32_t ex_state = x3t_shm_atomic_load_u32_acq(&existing_ctrl->state);
                    if (existing_ctrl->magic != 0u && ex_state != X3T_SHM_STATE_INIT)
                        break;
                    x3t_shm_sleep_ms(1u);
                }

                if (existing_ctrl->magic == X3T_SHM_CTRL_MAGIC) {
                    uint32_t srv_att   = x3t_shm_atomic_load_u32_acq(&existing_ctrl->server_attached);
                    uint32_t srv_pid   = x3t_shm_atomic_load_u32_acq(&existing_ctrl->server_pid);
                    uint32_t srv_state = x3t_shm_atomic_load_u32_acq(&existing_ctrl->state);
                    /* Immutable once initialized; avoid 64-bit atomic RMW on PROT_READ mapping */
                    uint64_t srv_start = existing_ctrl->server_start_time;
                    if ((srv_att == 1u || srv_state == X3T_SHM_STATE_INIT) &&
                        srv_pid != 0u &&
                        x3t_shm_pid_is_alive_with_start(srv_pid, srv_start))
                        live_server = true;
                } else if (existing_ctrl->magic != 0u)
                    live_server = true;
                (void)munmap(hdr_map, sizeof(x3t_shm_ctrl_t));
            }
        }

        if (live_server) {
            close(existing_fd);
            (void)pthread_mutex_unlock(&g_shm_posix_open_mtx);
            free(server_slots);
            return X3T_ERR_IO;
        }

        /* Verified stale while holding F_WRLCK on the exact current inode */
        (void)shm_unlink(shm->shm_path);
        close(existing_fd);
    }

    if (fd < 0) {
        (void)pthread_mutex_unlock(&g_shm_posix_open_mtx);
        free(server_slots);
        return X3T_ERR_IO;
    }

    if (ftruncate(fd, (off_t)total_size) != 0) {
        close(fd);
        (void)shm_unlink(shm->shm_path);
        (void)pthread_mutex_unlock(&g_shm_posix_open_mtx);
        free(server_slots);
        return X3T_ERR_IO;
    }

    void* map = mmap(NULL, (size_t)total_size, PROT_READ | PROT_WRITE, MAP_SHARED, fd, 0);
    if (map == MAP_FAILED) {
        close(fd);
        (void)shm_unlink(shm->shm_path);
        (void)pthread_mutex_unlock(&g_shm_posix_open_mtx);
        free(server_slots);
        return X3T_ERR_IO;
    }

    /* Zero control block; newly ftruncate'd ring pages are OS-zeroed */
    x3t_shm_ctrl_t* ctrl = (x3t_shm_ctrl_t*)map;
    memset(ctrl, 0, sizeof(x3t_shm_ctrl_t));

    if (x3t_shm_posix_event_init(&ctrl->c2s_any_data) != 0) {
        (void)munmap(map, (size_t)total_size);
        close(fd);
        (void)shm_unlink(shm->shm_path);
        (void)pthread_mutex_unlock(&g_shm_posix_open_mtx);
        free(server_slots);
        return X3T_ERR_IO;
    }

    for (uint32_t s = 0u; s < shm->max_clients; s++) {
        if (x3t_shm_posix_event_init(&ctrl->slots[s].s2c_data) != 0) {
            x3t_shm_posix_destroy_slot_events(ctrl, s, 0u);
            (void)munmap(map, (size_t)total_size);
            close(fd);
            (void)shm_unlink(shm->shm_path);
            (void)pthread_mutex_unlock(&g_shm_posix_open_mtx);
            free(server_slots);
            return X3T_ERR_IO;
        }
        if (x3t_shm_posix_event_init(&ctrl->slots[s].s2c_space) != 0) {
            x3t_shm_posix_destroy_slot_events(ctrl, s, 1u);
            (void)munmap(map, (size_t)total_size);
            close(fd);
            (void)shm_unlink(shm->shm_path);
            (void)pthread_mutex_unlock(&g_shm_posix_open_mtx);
            free(server_slots);
            return X3T_ERR_IO;
        }
        if (x3t_shm_posix_event_init(&ctrl->slots[s].c2s_space) != 0) {
            x3t_shm_posix_destroy_slot_events(ctrl, s, 2u);
            (void)munmap(map, (size_t)total_size);
            close(fd);
            (void)shm_unlink(shm->shm_path);
            (void)pthread_mutex_unlock(&g_shm_posix_open_mtx);
            free(server_slots);
            return X3T_ERR_IO;
        }
    }

    /* Populate immutable geometry fields before publishing READY */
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
    uint32_t gen = x3t_shm_atomic_fetch_add_u32(&ctrl->generation, 1u) + 1u;
    if (gen == 0u)
        gen = x3t_shm_atomic_fetch_add_u32(&ctrl->generation, 1u) + 1u;
    shm->generation = gen;

    /* Release-publish READY so attaching clients observe all initialized fields & primitives */
    x3t_shm_fence_seq_cst();
    x3t_shm_atomic_store_u32_rel(&ctrl->state, X3T_SHM_STATE_READY);

    /* Cache validated immutable geometry and precomputed ring pointers privately (C-08) */
    uint8_t* rings_base = (uint8_t*)map + (size_t)rings_off;
    for (uint32_t s = 0u; s < shm->max_clients; s++) {
        server_slots[s].s2c_data = x3t_shm_slot_s2c_data_cached(
            rings_base, (uint64_t)shm->ring_size, shm->max_clients, s
        );
        server_slots[s].c2s_data = x3t_shm_slot_c2s_data_cached(
            rings_base, (uint64_t)shm->ring_size, shm->max_clients, s
        );
    }

    shm->shm_fd                   = fd;
    shm->map_base                 = map;
    shm->map_size                 = (size_t)total_size;
    shm->ctrl                     = ctrl;
    shm->cached_ring_capacity     = (uint64_t)shm->ring_size;
    shm->cached_rings_data_offset = rings_off;
    shm->cached_total_size        = total_size;
    shm->cached_max_clients       = shm->max_clients;
    shm->cached_server_pid        = shm->my_pid;
    shm->cached_server_start_time = shm->my_start_time;
    shm->cached_rings_base        = rings_base;
    shm->server_slots             = server_slots;
    shm->server_slots_count       = shm->max_clients;
    shm->rr_cursor                = 0u;
    shm->owns_unlink              = true;
    t->flags                     |= X3T_SHM_FLAG_OPEN;

    (void)pthread_mutex_unlock(&g_shm_posix_open_mtx);
    return X3T_OK;
}

static x3t_result_t x3t_shm_open_client(x3t_shm_transport_t* shm) {
    assert(shm && "shm must not be NULL");
    x3t_transport_t* t = &shm->base;

    int fd = shm_open(shm->shm_path, O_RDWR, 0600);
    if (fd < 0)
        return X3T_ERR_NOT_READY;
    (void)x3t_shm_posix_set_cloexec(fd);

    /* Verify owner UID and strict mode (0600 / no group or other bits) before mapping */
    struct stat st;
    memset(&st, 0, sizeof(st));
    if (fstat(fd, &st) != 0 || st.st_uid != geteuid() || (st.st_mode & 0077) != 0) {
        close(fd);
        return X3T_ERR_IO;
    }

    /* Wait briefly if server just executed shm_open before ftruncate */
    bool sized_ok = false;
    for (uint32_t spins = 0u; spins < 500u; spins++) {
        if (fstat(fd, &st) == 0 &&
            st.st_size >= 0 &&
            (uint64_t)st.st_size >= (uint64_t)sizeof(x3t_shm_ctrl_t)) {
            sized_ok = true;
            break;
        }
        x3t_shm_cpu_relax();
    }
    if (!sized_ok) {
        for (uint32_t retry = 0u; retry < X3T_SHM_INIT_WAIT_MS; retry++) {
            if (fstat(fd, &st) == 0 &&
                st.st_size >= 0 &&
                (uint64_t)st.st_size >= (uint64_t)sizeof(x3t_shm_ctrl_t)) {
                sized_ok = true;
                break;
            }
            x3t_shm_sleep_ms(1u);
        }
    }
    if (!sized_ok) {
        close(fd);
        return X3T_ERR_NOT_READY;
    }

    /* Map header read-only during untrusted geometry inspection (H-23) */
    void* hdr_map = mmap(NULL, sizeof(x3t_shm_ctrl_t), PROT_READ, MAP_SHARED, fd, 0);
    if (hdr_map == MAP_FAILED) {
        close(fd);
        return X3T_ERR_IO;
    }
    x3t_shm_ctrl_t* hdr = (x3t_shm_ctrl_t*)hdr_map;

    /* Wait briefly if server is still finishing initialization */
    uint32_t state = x3t_shm_atomic_load_u32_acq(&hdr->state);
    if (state == X3T_SHM_STATE_INIT) {
        for (uint32_t spins = 0u; state == X3T_SHM_STATE_INIT && spins < 500u; spins++) {
            x3t_shm_cpu_relax();
            state = x3t_shm_atomic_load_u32_acq(&hdr->state);
        }
        for (uint32_t retry = 0u; state == X3T_SHM_STATE_INIT && retry < X3T_SHM_INIT_WAIT_MS; retry++) {
            x3t_shm_sleep_ms(1u);
            state = x3t_shm_atomic_load_u32_acq(&hdr->state);
        }
    }

    if (state != X3T_SHM_STATE_READY) {
        (void)munmap(hdr_map, sizeof(x3t_shm_ctrl_t));
        close(fd);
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
    /* Immutable while state == READY; avoid 64-bit atomic RMW on PROT_READ mapping */
    uint64_t srv_start   = hdr->server_start_time;

    (void)munmap(hdr_map, sizeof(x3t_shm_ctrl_t));

    /* Validate exact multi-slot hub geometry ONCE before full mmap (C-08) */
    uint64_t exp_rings_off = 0u;
    uint64_t exp_total     = 0u;
    bool geom_ok = (magic == X3T_SHM_CTRL_MAGIC) &&
                   (version == X3T_SHM_CTRL_VERSION) &&
                   (srv_mtu >= X3T_SHM_MIN_PAYLOAD && srv_mtu <= X3T_SHM_MAX_PAYLOAD) &&
                   x3t_shm_calc_layout_multi(ring_cap, max_clients, &exp_rings_off, &exp_total) &&
                   (rings_off == exp_rings_off) &&
                   (total_size == exp_total) &&
                   (fstat(fd, &st) == 0 && st.st_size >= 0 && total_size <= (uint64_t)st.st_size);
    if (!geom_ok) {
        close(fd);
        return X3T_ERR_IO;
    }

    /* Validate caller-supplied custom RX pool chunk size against server MTU */
    if (!t->owns_rx_pool && t->rx_pool && x3t_mempool_chunk_size(t->rx_pool) < (size_t)srv_mtu) {
        close(fd);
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
            close(fd);
            return X3T_ERR_NO_MEM;
        }
    }

    void* map = mmap(NULL, (size_t)total_size, PROT_READ | PROT_WRITE, MAP_SHARED, fd, 0);
    if (map == MAP_FAILED) {
        if (replacement_pool)
            x3t_mempool_destroy(replacement_pool);
        close(fd);
        return X3T_ERR_IO;
    }

    /* Re-verify backing file size after mmap to fail cleanly on concurrent shrink (H-18) */
    if (fstat(fd, &st) != 0 || st.st_size < 0 || (uint64_t)st.st_size < total_size) {
        if (replacement_pool)
            x3t_mempool_destroy(replacement_pool);
        (void)munmap(map, (size_t)total_size);
        close(fd);
        return X3T_ERR_IO;
    }

    x3t_shm_ctrl_t* ctrl = (x3t_shm_ctrl_t*)map;

    if (x3t_shm_atomic_load_u32_acq(&ctrl->state) != X3T_SHM_STATE_READY ||
        x3t_shm_atomic_load_u32_acq(&ctrl->generation) != gen ||
        x3t_shm_atomic_load_u32_acq(&ctrl->server_attached) == 0u ||
        x3t_shm_atomic_load_u32_acq(&ctrl->server_pid) != srv_pid ||
        x3t_shm_atomic_load_u64_acq(&ctrl->server_start_time) != srv_start ||
        !x3t_shm_pid_is_alive_with_start(srv_pid, srv_start)) {
        if (replacement_pool)
            x3t_mempool_destroy(replacement_pool);
        (void)munmap(map, (size_t)total_size);
        close(fd);
        return X3T_ERR_NOT_READY;
    }

    /* Scan slots 0..max_clients-1 and atomically claim a free or dead-PID slot */
    bool     claimed       = false;
    uint32_t claimed_idx   = 0u;
    uint32_t transit_spins = 0u;

    for (;;) {
        bool saw_transit = false;

        /* Pass 0 prefers free slots with empty C2S rings; Pass 1 claims any free/dead slot */
        for (uint32_t pass = 0u; pass < 2u && !claimed; pass++) {
            for (uint32_t idx = 0u; idx < max_clients; idx++) {
                x3t_shm_slot_t* slot = &ctrl->slots[idx];
                uint32_t old_pid = x3t_shm_atomic_load_u32_acq(&slot->client_pid);

                if (old_pid == 0u) {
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

                uint64_t old_start = x3t_shm_atomic_load_u64_acq(&slot->client_start_time);
                if (pass == 1u && !x3t_shm_pid_is_alive_with_start(old_pid, old_start)) {
                    if (x3t_shm_atomic_cas_u32(&slot->client_pid, old_pid, shm->my_pid)) {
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
            sched_yield();
        transit_spins++;
    }

    if (!claimed) {
        if (replacement_pool)
            x3t_mempool_destroy(replacement_pool);
        (void)munmap(map, (size_t)total_size);
        close(fd);
        return X3T_ERR_IO;
    }

    /* Reset stale slot rings & waiter flags and bump slot_gen BEFORE publishing attached */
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

    x3t_shm_fence_seq_cst();
    x3t_shm_atomic_store_u32_rel(&slot->client_attached, 1u);
    x3t_shm_fence_seq_cst();

    /* Re-verify server did not close or rotate generation while initializing slot */
    if (x3t_shm_atomic_load_u32_acq(&ctrl->state) != X3T_SHM_STATE_READY ||
        x3t_shm_atomic_load_u32_acq(&ctrl->generation) != gen ||
        x3t_shm_atomic_load_u32_acq(&ctrl->server_attached) == 0u) {
        if (x3t_shm_atomic_load_u32_acq(&ctrl->generation) == gen &&
            x3t_shm_atomic_load_u32_acq(&slot->slot_gen) == new_slot_gen) {
            x3t_shm_atomic_store_u32_rel(&slot->client_attached, 0u);
            (void)x3t_shm_atomic_cas_u32(&slot->client_pid, shm->my_pid, 0u);
        }
        if (replacement_pool)
            x3t_mempool_destroy(replacement_pool);
        (void)munmap(map, (size_t)total_size);
        close(fd);
        return X3T_ERR_NOT_READY;
    }

    /* Commit synchronized MTU, cached geometry, private cursors, and replacement RX pool */
    if (replacement_pool) {
        if (t->owns_rx_pool && t->rx_pool)
            x3t_mempool_destroy(t->rx_pool);
        t->rx_pool = replacement_pool;
    }
    uint8_t* rings_base           = (uint8_t*)map + (size_t)rings_off;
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
    shm->shm_fd                   = fd;
    shm->map_base                 = map;
    shm->map_size                 = (size_t)total_size;
    shm->ctrl                     = ctrl;
    shm->client_slot              = slot;
    shm->client_s2c_data          = x3t_shm_slot_s2c_data_cached(rings_base, ring_cap, max_clients, claimed_idx);
    shm->client_c2s_data          = x3t_shm_slot_c2s_data_cached(rings_base, ring_cap, max_clients, claimed_idx);
    shm->client_c2s_head          = 0ull;
    shm->client_s2c_tail          = 0ull;
    shm->slot_idx                 = claimed_idx;
    shm->slot_gen                 = new_slot_gen;
    shm->generation               = gen;
    shm->owns_unlink              = false;
    t->flags                     |= X3T_SHM_FLAG_OPEN;

    return X3T_OK;
}

static x3t_result_t x3t_shm_open(x3t_transport_t* t) {
    if (!t)
        return X3T_ERR_INVALID_ARG;
    x3t_shm_transport_t* shm = x3t_shm_cast(t);

    if (t->flags & X3T_SHM_FLAG_OPEN)
        return X3T_OK;
    if (!x3t_shm_validate_channel_name(shm->channel_name))
        return X3T_ERR_INVALID_ARG;

    int written = snprintf(shm->shm_path, sizeof(shm->shm_path), "/x3t_shm_%s", shm->channel_name);
    if (written < 0 ||
        (size_t)written >= sizeof(shm->shm_path) ||
        (size_t)written > X3T_SHM_POSIX_PATH_MAX_LEN)
        return X3T_ERR_INVALID_ARG;

    shm->my_pid        = (uint32_t)getpid();
    shm->my_start_time = x3t_shm_get_my_start_time();
    if (shm->my_pid == 0u || shm->my_pid > (uint32_t)INT32_MAX)
        return X3T_ERR_IO;

    if (t->flags & X3T_SHM_FLAG_IS_SERVER)
        return x3t_shm_open_server(shm);
    return x3t_shm_open_client(shm);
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
            uint32_t n_slots = shm->cached_max_clients;
            if (n_slots > X3T_SHM_HARD_MAX_CLIENTS)
                n_slots = X3T_SHM_HARD_MAX_CLIENTS;
            for (uint32_t s = 0u; s < n_slots; s++) {
                x3t_shm_posix_signal(&shm->ctrl->slots[s].s2c_data);
                x3t_shm_posix_signal(&shm->ctrl->slots[s].c2s_space);
            }
        } else if (shm->client_slot) {
            if (x3t_shm_atomic_load_u32_acq(&shm->ctrl->generation) == shm->generation &&
                x3t_shm_atomic_load_u32_acq(&shm->client_slot->slot_gen) == shm->slot_gen &&
                x3t_shm_atomic_load_u32_acq(&shm->client_slot->client_pid) == shm->my_pid) {
                x3t_shm_atomic_store_u32_rel(&shm->client_slot->client_attached, 0u);
                (void)x3t_shm_atomic_cas_u32(&shm->client_slot->client_pid, shm->my_pid, 0u);
                x3t_shm_fence_seq_cst();
                x3t_shm_posix_signal(&shm->ctrl->c2s_any_data);
                x3t_shm_posix_signal(&shm->client_slot->s2c_space);
            }
        }
    }

    if (shm->map_base && shm->map_size > 0u)
        (void)munmap(shm->map_base, shm->map_size);
    if (shm->shm_fd >= 0)
        close(shm->shm_fd);
    if (shm->owns_unlink && shm->shm_path[0] != '\0')
        (void)shm_unlink(shm->shm_path);
    if (shm->server_slots) {
        free(shm->server_slots);
        shm->server_slots       = NULL;
        shm->server_slots_count = 0u;
    }

    shm->shm_fd                   = -1;
    shm->map_base                 = NULL;
    shm->map_size                 = 0u;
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
    shm->generation               = 0u;
    shm->slot_idx                 = 0u;
    shm->slot_gen                 = 0u;
    shm->rr_cursor                = 0u;
    shm->max_clients              = shm->configured_max_clients;
    shm->owns_unlink              = false;
    t->flags                     &= ~X3T_SHM_FLAG_OPEN;

    return X3T_OK;
}

/* ========================================================================== */
/* Lock-Free Multi-Slot Batch Send / Recv / Poll                              */
/* ========================================================================== */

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
                    if (!x3t_shm_pid_is_alive_with_start(st->observed_pid, st->observed_start_ts))
                        return X3T_ERR_NOT_READY;
                    *verified_alive_mask |= (1ull << found_idx);
                }
                *out_slot_idx        = found_idx;
                *out_slot_gen        = st->observed_slot_gen;
                *out_target_pid      = st->observed_pid;
                *out_target_start_ts = st->observed_start_ts;
                return X3T_OK;
            }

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
        if (!x3t_shm_pid_is_alive_with_start(st->observed_pid, st->observed_start_ts))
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
    assert((count == 0u || msgs != NULL) && "msgs was NULL!");

    if (!(t->flags & X3T_SHM_FLAG_OPEN))
        return X3T_ERR_NOT_READY;
    if (count == 0u)
        return 0;

    x3t_shm_transport_t* shm = x3t_shm_cast(t);
    if (!shm->ctrl)
        return X3T_ERR_NOT_READY;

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
            else if (notify_server_any)
                x3t_shm_posix_signal(&shm->ctrl->c2s_any_data);
            return sent_count > 0 ? sent_count : X3T_ERR_INVALID_ARG;
        }

        uint64_t rec_size = x3t_shm_record_size(payload_len);
        if (rec_size > cap) {
            if (is_server)
                x3t_shm_server_flush_s2c_data_events(shm, notify_mask);
            else if (notify_server_any)
                x3t_shm_posix_signal(&shm->ctrl->c2s_any_data);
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
            if (!x3t_shm_client_channel_ready_fast(shm)) {
                if (notify_server_any)
                    x3t_shm_posix_signal(&shm->ctrl->c2s_any_data);
                return sent_count > 0 ? sent_count : X3T_ERR_NOT_READY;
            }
            if (msgs[i].dst.type != X3T_EP_NONE) {
                if (msgs[i].dst.type != X3T_EP_SHM) {
                    if (notify_server_any)
                        x3t_shm_posix_signal(&shm->ctrl->c2s_any_data);
                    return sent_count > 0 ? sent_count : X3T_ERR_UNSUPPORTED;
                }
                if (msgs[i].dst.addr.shm.slot_id != 0u ||
                    (msgs[i].dst.addr.shm.pid != 0u &&
                     msgs[i].dst.addr.shm.pid != shm->cached_server_pid)) {
                    if (notify_server_any)
                        x3t_shm_posix_signal(&shm->ctrl->c2s_any_data);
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
                    if (notify_server_any)
                        x3t_shm_posix_signal(&shm->ctrl->c2s_any_data);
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
                    if (notify_server_any)
                        x3t_shm_posix_signal(&shm->ctrl->c2s_any_data);
                    return sent_count > 0 ? sent_count : wrc;
                }

                if (sent_count > 0) {
                    if (notify_server_any)
                        x3t_shm_posix_signal(&shm->ctrl->c2s_any_data);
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
    else if (notify_server_any)
        x3t_shm_posix_signal(&shm->ctrl->c2s_any_data);
    return sent_count;
}

static int x3t_shm_recv_batch(x3t_transport_t* t, x3t_rx_msg_t* msgs, size_t max_count) {
    assert(t && "t was NULL!");
    assert((max_count == 0u || msgs != NULL) && "msgs was NULL!");

    if (!(t->flags & X3T_SHM_FLAG_OPEN))
        return X3T_ERR_NOT_READY;
    if (max_count == 0u)
        return 0;

    x3t_shm_transport_t* shm = x3t_shm_cast(t);
    if (!shm->ctrl)
        return X3T_ERR_NOT_READY;

    const bool     is_server = (t->flags & X3T_SHM_FLAG_IS_SERVER) != 0;
    const bool     nonblock  = (t->flags & X3T_SHM_FLAG_NONBLOCK) != 0;
    const uint64_t cap       = shm->cached_ring_capacity;

    if (!is_server) {
        int  recv_count  = 0;
        bool need_notify = false;
        x3t_shm_read_guard_t rguard = {
            &shm->ctrl->generation,
            &shm->client_slot->slot_gen,
            shm->generation,
            shm->slot_gen
        };

        while ((size_t)recv_count < max_count && recv_count < INT_MAX) {
            /* Check generation & slot_gen BEFORE touching S2C ring */
            if (!x3t_shm_client_gen_valid(shm)) {
                if (need_notify)
                    x3t_shm_posix_signal(&shm->client_slot->s2c_space);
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
                if (need_notify)
                    x3t_shm_posix_signal(&shm->client_slot->s2c_space);
                return recv_count > 0 ? recv_count : rc;
            }

            /* Ring empty */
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

        if (need_notify)
            x3t_shm_posix_signal(&shm->client_slot->s2c_space);
        return recv_count;
    }

    /* Server mode: fair round-robin receive across all cached client slots 0..cached_max_clients-1 */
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
/* Options Management (set_opt / get_opt)                                     */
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

            /* Atomic reallocation: allocate new pool BEFORE destroying old pool */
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
            uint32_t effective = x3t_shm_round_up_pow2_u32(requested);
            shm->ring_size     = effective;
            if (effective != requested) {
                *(uint32_t*)optval = effective;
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
            const char* name = (const char*)optval;
            size_t max_scan  = X3T_MIN(optlen, (size_t)X3T_SHM_MAX_NAME_LEN);
            size_t len = 0u;
            while (len < max_scan && name[len] != '\0')
                len++;
            if (len == 0u || len >= (size_t)X3T_SHM_MAX_NAME_LEN)
                return X3T_ERR_INVALID_ARG;
            char tmp[X3T_SHM_MAX_NAME_LEN];
            memcpy(tmp, name, len);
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
/* Transport Driver VTable Registration                                       */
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

#endif /* !defined(_WIN32) */

/**
 * @file transport_shm_internal.h
 * @brief Internal cross-platform lock-free Shared Memory (SHM) IPC wire layout,
 *        portable atomic operations, and SPSC ring I/O helpers.
 *
 * This header is shared identically by both the Windows (Win32) and POSIX (Unix)
 * SHM transport drivers. All binary control-block fields use fixed-width integer
 * types with explicit cache-line padding. On Windows, 32-bit and 64-bit processes
 * share an identical layout; on POSIX, embedded `pthread_mutex_t`/`pthread_cond_t`
 * primitives require matching process word-size ABI.
 */

#ifndef X3T_TRANSPORT_SHM_INTERNAL_H
#define X3T_TRANSPORT_SHM_INTERNAL_H

#include <stdint.h>
#include <stddef.h>
#include <stdbool.h>
#include <stdlib.h>
#include <string.h>
#include <assert.h>

#include "transport.h"
#include "transport_shm.h"
#include "x3t_mempool.h"

#if defined(_WIN32)
  #if !defined(WIN32_LEAN_AND_MEAN)
    #define WIN32_LEAN_AND_MEAN
  #endif
  #include <windows.h>
  #if defined(_MSC_VER)
    #include <intrin.h>
  #endif
#else
  #include <pthread.h>
  #include <sched.h>
#endif

_X3T_BEGIN_EXTERN_C()

/* ========================================================================== */
/* Portable Static Assertion & Alignment Macros                               */
/* ========================================================================== */

#if defined(__cplusplus)
  #define X3T_SHM_STATIC_ASSERT(cond, name) static_assert((cond), #name)
#elif defined(__STDC_VERSION__) && (__STDC_VERSION__ >= 201112L)
  #define X3T_SHM_STATIC_ASSERT(cond, name) _Static_assert((cond), #name)
#else
  #define X3T_SHM_STATIC_ASSERT(cond, name) \
      typedef char x3t_shm_static_assert_##name[(cond) ? 1 : -1]
#endif

#if defined(__cplusplus)
  #define X3T_SHM_ALIGNAS(n) alignas(n)
#elif defined(__STDC_VERSION__) && (__STDC_VERSION__ >= 201112L)
  #define X3T_SHM_ALIGNAS(n) _Alignas(n)
#elif defined(_MSC_VER)
  #define X3T_SHM_ALIGNAS(n) __declspec(align(n))
#elif defined(__GNUC__) || defined(__clang__)
  #define X3T_SHM_ALIGNAS(n) __attribute__((aligned(n)))
#else
  #define X3T_SHM_ALIGNAS(n)
#endif

/* ========================================================================== */
/* Portable Atomic Operations & CPU Relax                                     */
/* ========================================================================== */

#if defined(_MSC_VER)

/**
 * @brief Atomically load a 32-bit unsigned integer with acquire semantics.
 */
static inline uint32_t x3t_shm_atomic_load_u32_acq(volatile uint32_t* p) {
    assert(p && "atomic pointer must not be NULL");
#if defined(_M_X64) || defined(_M_IX86)
    uint32_t v = *p;
    _ReadWriteBarrier();
    return v;
#elif defined(_M_ARM64)
    uint32_t v = (uint32_t)__iso_volatile_load32((const volatile __int32*)p);
    __dmb(_ARM64_BARRIER_ISH);
    return v;
#else
    return (uint32_t)InterlockedCompareExchange((volatile LONG*)p, 0, 0);
#endif
}

/**
 * @brief Atomically load a 32-bit unsigned integer with relaxed semantics.
 */
static inline uint32_t x3t_shm_atomic_load_u32_rlx(volatile uint32_t* p) {
    assert(p && "atomic pointer must not be NULL");
#if defined(_M_X64) || defined(_M_IX86)
    return *p;
#elif defined(_M_ARM64)
    return (uint32_t)__iso_volatile_load32((const volatile __int32*)p);
#else
    return (uint32_t)InterlockedCompareExchange((volatile LONG*)p, 0, 0);
#endif
}

/**
 * @brief Atomically store a 32-bit unsigned integer with release semantics.
 */
static inline void x3t_shm_atomic_store_u32_rel(volatile uint32_t* p, uint32_t v) {
    assert(p && "atomic pointer must not be NULL");
#if defined(_M_X64) || defined(_M_IX86)
    _ReadWriteBarrier();
    *p = v;
#else
    (void)InterlockedExchange((volatile LONG*)p, (LONG)v);
#endif
}

/**
 * @brief Atomically compare-and-swap a 32-bit unsigned integer.
 * @return true if *p equaled expected and was replaced with desired, false otherwise.
 */
static inline bool x3t_shm_atomic_cas_u32(volatile uint32_t* p, uint32_t expected, uint32_t desired) {
    assert(p && "atomic pointer must not be NULL");
    return (uint32_t)InterlockedCompareExchange((volatile LONG*)p, (LONG)desired, (LONG)expected) == expected;
}

/**
 * @brief Atomically add delta to a 32-bit unsigned integer, returning the previous value.
 */
static inline uint32_t x3t_shm_atomic_fetch_add_u32(volatile uint32_t* p, uint32_t delta) {
    assert(p && "atomic pointer must not be NULL");
    return (uint32_t)InterlockedExchangeAdd((volatile LONG*)p, (LONG)delta);
}

/**
 * @brief Atomically load a 64-bit unsigned integer with acquire semantics (x86, x64, ARM64 safe).
 */
static inline uint64_t x3t_shm_atomic_load_u64_acq(volatile uint64_t* p) {
    assert(p && "atomic pointer must not be NULL");
#if defined(_M_X64)
    uint64_t v = *p;
    _ReadWriteBarrier();
    return v;
#elif defined(_M_IX86)
    /* 32-bit x86: true read-only 64-bit atomic load (movq), safe on FILE_MAP_READ views */
    uint64_t v = (uint64_t)__iso_volatile_load64((const volatile __int64*)p);
    _ReadWriteBarrier();
    return v;
#elif defined(_M_ARM64)
    uint64_t v = (uint64_t)__iso_volatile_load64((const volatile __int64*)p);
    __dmb(_ARM64_BARRIER_ISH);
    return v;
#else
    return (uint64_t)InterlockedCompareExchange64((volatile LONG64*)p, 0, 0);
#endif
}

/**
 * @brief Atomically load a 64-bit unsigned integer with relaxed semantics (x86, x64, ARM64 safe).
 */
static inline uint64_t x3t_shm_atomic_load_u64_rlx(volatile uint64_t* p) {
    assert(p && "atomic pointer must not be NULL");
#if defined(_M_X64)
    return *p;
#elif defined(_M_IX86) || defined(_M_ARM64)
    return (uint64_t)__iso_volatile_load64((const volatile __int64*)p);
#else
    return (uint64_t)InterlockedCompareExchange64((volatile LONG64*)p, 0, 0);
#endif
}

/**
 * @brief Atomically store a 64-bit unsigned integer with release semantics (x86, x64, ARM64 safe).
 */
static inline void x3t_shm_atomic_store_u64_rel(volatile uint64_t* p, uint64_t v) {
    assert(p && "atomic pointer must not be NULL");
#if defined(_M_X64)
    _ReadWriteBarrier();
    *p = v;
#else
    (void)InterlockedExchange64((volatile LONG64*)p, (LONG64)v);
#endif
}

/**
 * @brief Full sequentially-consistent memory fence (Dekker wakeup barrier).
 */
static inline void x3t_shm_fence_seq_cst(void) {
    MemoryBarrier();
}

/**
 * @brief Hint to the CPU that the caller is spinning in a busy-wait loop.
 */
static inline void x3t_shm_cpu_relax(void) {
    YieldProcessor();
}

#else /* GCC / Clang */

/**
 * @brief Atomically load a 32-bit unsigned integer with acquire semantics.
 */
static inline uint32_t x3t_shm_atomic_load_u32_acq(volatile uint32_t* p) {
    assert(p && "atomic pointer must not be NULL");
    return __atomic_load_n(p, __ATOMIC_ACQUIRE);
}

/**
 * @brief Atomically load a 32-bit unsigned integer with relaxed semantics.
 */
static inline uint32_t x3t_shm_atomic_load_u32_rlx(volatile uint32_t* p) {
    assert(p && "atomic pointer must not be NULL");
    return __atomic_load_n(p, __ATOMIC_RELAXED);
}

/**
 * @brief Atomically store a 32-bit unsigned integer with release semantics.
 */
static inline void x3t_shm_atomic_store_u32_rel(volatile uint32_t* p, uint32_t v) {
    assert(p && "atomic pointer must not be NULL");
    __atomic_store_n(p, v, __ATOMIC_RELEASE);
}

/**
 * @brief Atomically compare-and-swap a 32-bit unsigned integer.
 * @return true if *p equaled expected and was replaced with desired, false otherwise.
 */
static inline bool x3t_shm_atomic_cas_u32(volatile uint32_t* p, uint32_t expected, uint32_t desired) {
    assert(p && "atomic pointer must not be NULL");
    return __atomic_compare_exchange_n(p, &expected, desired, false,
                                       __ATOMIC_ACQ_REL, __ATOMIC_ACQUIRE);
}

/**
 * @brief Atomically add delta to a 32-bit unsigned integer, returning the previous value.
 */
static inline uint32_t x3t_shm_atomic_fetch_add_u32(volatile uint32_t* p, uint32_t delta) {
    assert(p && "atomic pointer must not be NULL");
    return __atomic_fetch_add(p, delta, __ATOMIC_SEQ_CST);
}

/**
 * @brief Atomically load a 64-bit unsigned integer with acquire semantics.
 */
static inline uint64_t x3t_shm_atomic_load_u64_acq(volatile uint64_t* p) {
    assert(p && "atomic pointer must not be NULL");
    return __atomic_load_n(p, __ATOMIC_ACQUIRE);
}

/**
 * @brief Atomically load a 64-bit unsigned integer with relaxed semantics.
 */
static inline uint64_t x3t_shm_atomic_load_u64_rlx(volatile uint64_t* p) {
    assert(p && "atomic pointer must not be NULL");
    return __atomic_load_n(p, __ATOMIC_RELAXED);
}

/**
 * @brief Atomically store a 64-bit unsigned integer with release semantics.
 */
static inline void x3t_shm_atomic_store_u64_rel(volatile uint64_t* p, uint64_t v) {
    assert(p && "atomic pointer must not be NULL");
    __atomic_store_n(p, v, __ATOMIC_RELEASE);
}

/**
 * @brief Full sequentially-consistent memory fence (Dekker wakeup barrier).
 */
static inline void x3t_shm_fence_seq_cst(void) {
    __atomic_thread_fence(__ATOMIC_SEQ_CST);
}

/**
 * @brief Hint to the CPU that the caller is spinning in a busy-wait loop.
 */
static inline void x3t_shm_cpu_relax(void) {
#if defined(__x86_64__) || defined(__i386__)
    __asm__ __volatile__("pause" ::: "memory");
#elif defined(__aarch64__)
    __asm__ __volatile__("yield" ::: "memory");
#elif defined(_WIN32)
    SwitchToThread();
#else
    sched_yield();
#endif
}

#endif /* _MSC_VER */

/* ========================================================================== */
/* Shared-Memory Binary Wire Layout                                           */
/* ========================================================================== */

/** @brief Control block magic identifier ('X','3','T','S'). */
#define X3T_SHM_CTRL_MAGIC    (0x58335453u)

/** @brief Control block binary layout version (v2 = 1:N multi-slot hub). */
#define X3T_SHM_CTRL_VERSION  (2u)

/** @brief Per-message framing magic identifier ('X','3','T','M'). */
#define X3T_SHM_MSG_MAGIC     (0x5833544Du)

/**
 * @enum x3t_shm_state
 * @brief Lifecycle state stored in #x3t_shm_ctrl_t::state.
 */
typedef enum x3t_shm_state {
    X3T_SHM_STATE_INIT   = 0u, /**< Segment created, server initialization in progress. */
    X3T_SHM_STATE_READY  = 1u, /**< Segment initialized and ready for bidirectional I/O. */
    X3T_SHM_STATE_CLOSED = 2u  /**< Channel closed by owner; peers must wake and abort I/O. */
} x3t_shm_state_t;

/**
 * @enum x3t_shm_driver_flag
 * @brief Internal bit flags stored in #x3t_transport_t::flags by SHM drivers.
 */
enum {
    X3T_SHM_FLAG_OPEN        = (1 << 0), /**< SHM segment is open and mapped. */
    X3T_SHM_FLAG_IS_SERVER   = (1 << 1), /**< Instance is creator/server (TX=S2C, RX=C2S). */
    X3T_SHM_FLAG_NONBLOCK    = (1 << 2), /**< Non-blocking I/O mode active. */
    X3T_SHM_FLAG_HAS_TIMEOUT = (1 << 3), /**< Explicit I/O timeout configured via set_opt. */
    X3T_SHM_FLAG_ONE_DEST    = (1 << 4)  /**< Single-destination default peer mode active. */
};

/**
 * @struct x3t_shm_ring_ctrl
 * @brief Cache-line-isolated SPSC ring control block (128 bytes = 2 cache lines).
 *
 * Dekker-style wakeup protocol (zero lost wakeups):
 * - Producer after publishing `head`: `store_u64_rel(&head, new_head)` ->
 *   `fence_seq_cst()` -> `load_u32_acq(&consumer_waiting)` (or `&ctrl->server_waiting`
 *   when writing to a client-to-server ring). Signal OS waiter if non-zero.
 * - Consumer before sleeping: `store_u32_rel(&waiting_flag, 1)` ->
 *   `fence_seq_cst()` -> recheck `head == tail` and `state == READY`.
 * - Symmetric protocol applies to `tail` and `producer_waiting`.
 */
typedef struct x3t_shm_ring_ctrl {
    /* Cache line 0 (64 bytes): Producer-owned cursor */
    volatile uint64_t head;             /**< Monotonic byte write cursor (bytes written). */
    uint8_t           pad_prod[56];     /**< Padding to 64-byte cache line boundary. */

    /* Cache line 1 (64 bytes): Consumer-owned cursor & sleeper flags */
    volatile uint64_t tail;             /**< Monotonic byte read cursor (bytes consumed). */
    volatile uint32_t consumer_waiting; /**< Non-zero while consumer is preparing/asleep for data. */
    volatile uint32_t producer_waiting; /**< Non-zero while producer is preparing/asleep for space. */
    uint8_t           pad_cons[48];     /**< Padding to 64-byte cache line boundary. */
} x3t_shm_ring_ctrl_t;

X3T_SHM_STATIC_ASSERT(sizeof(x3t_shm_ring_ctrl_t) == 128u, shm_ring_ctrl_size_128);
X3T_SHM_STATIC_ASSERT(offsetof(x3t_shm_ring_ctrl_t, tail) == 64u, shm_ring_ctrl_tail_cl1);

#if !defined(_WIN32)
/**
 * @struct x3t_shm_posix_event
 * @brief Cache-line-aligned process-shared mutex + condition variable pair for POSIX SHM.
 */
typedef struct x3t_shm_posix_event {
    X3T_SHM_ALIGNAS(64) pthread_mutex_t mtx; /**< Process-shared mutex (PTHREAD_PROCESS_SHARED). */
    pthread_cond_t                      cv;  /**< Process-shared condvar (PTHREAD_PROCESS_SHARED). */
} x3t_shm_posix_event_t;

X3T_SHM_STATIC_ASSERT((sizeof(x3t_shm_posix_event_t) % 64u) == 0u, shm_posix_event_aligned_64);
#endif /* !defined(_WIN32) */

/**
 * @struct x3t_shm_slot
 * @brief Per-client slot inside #x3t_shm_ctrl_t (64-byte aligned, zero false sharing).
 *
 * Slot index `s` (`0 .. ctrl->max_clients - 1`) maps to public 1-based endpoint
 * `slot_id = s + 1u` so client 1 gets `slot_id == 1` while the server uses `slot_id == 0`.
 *
 * Each slot owns dedicated bidirectional SPSC rings:
 * - `s2c`: Server -> Client ring (consumer wakeup via `s2c.consumer_waiting` / `s2c_data`)
 * - `c2s`: Client -> Server ring (consumer wakeup via `ctrl->server_waiting` / `ctrl->c2s_any_data`)
 */
typedef struct x3t_shm_slot {
    /* Cache line 0 (64 bytes): Client attachment metadata & generation */
    volatile uint32_t   client_pid;        /**< OS PID of attached client (0 if slot is free). */
    volatile uint32_t   client_attached;   /**< 1 if slot is claimed by an active client, 0 if free. */
    volatile uint32_t   slot_gen;          /**< Monotonic counter bumped on every attach/reclaim. */
    volatile uint32_t   last_client_pid;   /**< Last attached client PID for graceful post-close drain. */
    volatile uint64_t   client_start_time; /**< OS process creation/start timestamp (0 if unavailable). */
    uint32_t            pad_hdr[10];       /**< Padding to 64-byte cache line boundary. */

    /* Cache lines 1..4 (256 bytes): Dedicated bidirectional lock-free SPSC rings */
    x3t_shm_ring_ctrl_t s2c;               /**< Server -> Client ring control block (128B). */
    x3t_shm_ring_ctrl_t c2s;               /**< Client -> Server ring control block (128B). */

#if !defined(_WIN32)
    /* Per-slot POSIX process-shared synchronization primitives (each 64-byte aligned) */
    x3t_shm_posix_event_t s2c_data;        /**< Server -> Client data-available wakeup. */
    x3t_shm_posix_event_t s2c_space;       /**< Client -> Server space-available wakeup. */
    x3t_shm_posix_event_t c2s_space;       /**< Server -> Client space-available wakeup. */
#endif
} x3t_shm_slot_t;

X3T_SHM_STATIC_ASSERT(offsetof(x3t_shm_slot_t, client_start_time) == 16u, shm_slot_start_time_offset_16);
X3T_SHM_STATIC_ASSERT(offsetof(x3t_shm_slot_t, s2c) == 64u, shm_slot_s2c_offset_64);
X3T_SHM_STATIC_ASSERT(offsetof(x3t_shm_slot_t, c2s) == 192u, shm_slot_c2s_offset_192);
X3T_SHM_STATIC_ASSERT((sizeof(x3t_shm_slot_t) % 64u) == 0u, shm_slot_size_aligned_64);
#if defined(_WIN32)
X3T_SHM_STATIC_ASSERT(sizeof(x3t_shm_slot_t) == 320u, shm_slot_win32_size_320);
#endif

/**
 * @struct x3t_shm_ctrl
 * @brief Multi-slot shared-memory hub control header at byte offset 0 of the mapped region.
 *
 * Uses strictly fixed-width fields with explicit cache-line padding. On Windows,
 * named kernel events are used for wakeup so no OS sync structs are embedded here
 * and 32-bit/64-bit processes share an identical layout. On POSIX, a single shared
 * `c2s_any_data` condvar wakes the server regardless of which client slot
 * (`0 .. max_clients - 1`) produced incoming data.
 */
typedef struct x3t_shm_ctrl {
    /* Cache line 0 (64 bytes): Immutable channel geometry & lifecycle state */
    uint32_t          magic;             /**< Must equal X3T_SHM_CTRL_MAGIC. */
    uint32_t          version;           /**< Must equal X3T_SHM_CTRL_VERSION (2). */
    volatile uint32_t state;             /**< Lifecycle state (#x3t_shm_state_t). */
    uint32_t          max_payload_size;  /**< Negotiated maximum payload size in bytes. */
    uint64_t          ring_capacity;     /**< Per-direction ring capacity in bytes (power of 2). */
    uint32_t          max_clients;       /**< Active client slots (1 .. X3T_SHM_HARD_MAX_CLIENTS). */
    uint32_t          reserved0;         /**< Reserved for alignment / future use (0). */
    uint64_t          rings_data_offset; /**< Byte offset of ring data region (64B aligned). */
    uint64_t          total_shm_size;    /**< Total byte size of the shared-memory mapping. */
    uint8_t           pad0[16];          /**< Padding to 64-byte cache line boundary. */

    /* Cache line 1 (64 bytes): Server attachment metadata & shared server waiter flag */
    volatile uint32_t server_pid;        /**< OS PID of the server process. */
    volatile uint32_t server_attached;   /**< 1 if server is attached, 0 otherwise. */
    volatile uint32_t generation;        /**< Monotonic server/channel generation counter. */
    volatile uint32_t server_waiting;    /**< Non-zero while server is preparing/asleep for any C2S data. */
    volatile uint64_t server_start_time; /**< OS server process creation/start timestamp (0 if unavailable). */
    uint8_t           pad1[40];          /**< Padding to 64-byte cache line boundary. */

    /* Client slot table (indices 0 .. max_clients - 1 active; 64B aligned per slot) */
    x3t_shm_slot_t    slots[X3T_SHM_HARD_MAX_CLIENTS];

#if !defined(_WIN32)
    /* Single shared server-side wakeup primitive for all client C2S rings */
    x3t_shm_posix_event_t c2s_any_data;  /**< Any Client -> Server data-available wakeup. */
#endif
} x3t_shm_ctrl_t;

X3T_SHM_STATIC_ASSERT(offsetof(x3t_shm_ctrl_t, server_pid) == 64u, shm_ctrl_cl1_offset_64);
X3T_SHM_STATIC_ASSERT(offsetof(x3t_shm_ctrl_t, server_start_time) == 80u, shm_ctrl_srv_start_offset_80);
X3T_SHM_STATIC_ASSERT(offsetof(x3t_shm_ctrl_t, slots) == 128u, shm_ctrl_slots_offset_128);
X3T_SHM_STATIC_ASSERT((sizeof(x3t_shm_ctrl_t) % 64u) == 0u, shm_ctrl_size_aligned_64);
#if defined(_WIN32)
X3T_SHM_STATIC_ASSERT(sizeof(x3t_shm_ctrl_t) == (128u + (X3T_SHM_HARD_MAX_CLIENTS * 320u)),
                      shm_ctrl_win32_size_exact);
#else
X3T_SHM_STATIC_ASSERT((offsetof(x3t_shm_ctrl_t, c2s_any_data) % 64u) == 0u,
                      shm_ctrl_posix_c2s_any_aligned_64);
#endif

/**
 * @struct x3t_shm_msg_hdr
 * @brief 16-byte record header prepended to every message inside a SHM ring.
 *
 * Because every record occupies a 16-byte aligned slot (`x3t_shm_record_size`)
 * inside a power-of-2 ring whose capacity is a multiple of 16, this header is
 * guaranteed to never split across the ring wrap-around boundary.
 */
typedef struct x3t_shm_msg_hdr {
    uint32_t magic;       /**< Must equal X3T_SHM_MSG_MAGIC. */
    uint32_t payload_len; /**< Exact payload length in bytes (0 .. max_payload_size). */
    uint32_t sender_pid;  /**< OS process identifier of the transmitting process. */
    uint32_t flags;       /**< Transmission flags copied from #x3t_tx_msg_t::flags. */
} x3t_shm_msg_hdr_t;

X3T_SHM_STATIC_ASSERT(sizeof(x3t_shm_msg_hdr_t) == 16u, shm_msg_hdr_size_16);

/* ========================================================================== */
/* Alignment, Sizing & Validation Helpers                                     */
/* ========================================================================== */

/**
 * @brief Round @p val up to the next multiple of power-of-2 @p align.
 */
static inline uint64_t x3t_shm_align_up(uint64_t val, uint64_t align) {
    assert(align > 0u && ((align & (align - 1u)) == 0u) && "align must be a power of 2");
    return (val + (align - 1u)) & ~(align - 1u);
}

/**
 * @brief Clamp a requested SHM hub client slot limit to `[1, X3T_SHM_HARD_MAX_CLIENTS]`.
 */
static inline uint32_t x3t_shm_clamp_max_clients(uint32_t v) {
    return X3T_CLAMP(v, 1u, X3T_SHM_HARD_MAX_CLIENTS);
}

/**
 * @brief Compute 64-byte-aligned ring data offset and total SHM size for a multi-slot hub.
 *
 * Validates that @p max_clients is in `[1, X3T_SHM_HARD_MAX_CLIENTS]`, that @p ring_cap
 * is a power of two within `[X3T_SHM_MIN_RING_SIZE, X3T_SHM_MAX_RING_SIZE]`, and that
 * all byte-size calculations fit without 64-bit or `size_t` overflow.
 *
 * Slot `s` (`0 .. max_clients - 1`, public 1-based `slot_id = s + 1`):
 * - `s2c_data(s) = base + rings_data_offset + (uint64_t)s * 2ull * ring_cap`
 * - `c2s_data(s) = base + rings_data_offset + ((uint64_t)s * 2ull + 1ull) * ring_cap`
 *
 * @param[in]  ring_cap       Per-direction ring capacity in bytes (power of 2).
 * @param[in]  max_clients    Active client slot count (`1 .. X3T_SHM_HARD_MAX_CLIENTS`).
 * @param[out] out_rings_off  Receives 64-byte-aligned ring data start offset (optional).
 * @param[out] out_total_size Receives total shared-memory mapping byte size (optional).
 * @return true if valid and overflow-free, false otherwise.
 */
static inline bool x3t_shm_calc_layout_multi(uint64_t ring_cap,
                                             uint32_t max_clients,
                                             uint64_t* out_rings_off,
                                             uint64_t* out_total_size) {
    if (max_clients < 1u || max_clients > X3T_SHM_HARD_MAX_CLIENTS)
        return false;
    if (ring_cap < (uint64_t)X3T_SHM_MIN_RING_SIZE ||
        ring_cap > (uint64_t)X3T_SHM_MAX_RING_SIZE ||
        ring_cap < (uint64_t)sizeof(x3t_shm_msg_hdr_t) ||
        (ring_cap & (ring_cap - 1u)) != 0u)
        return false;

    uint64_t rings_off = x3t_shm_align_up((uint64_t)sizeof(x3t_shm_ctrl_t), 64u);
    uint64_t per_slot = ring_cap * 2ull;
    if (per_slot / 2ull != ring_cap)
        return false;
    if ((uint64_t)max_clients > (UINT64_MAX - rings_off) / per_slot)
        return false;
    uint64_t total = rings_off + (uint64_t)max_clients * per_slot;
#if SIZE_MAX < UINT64_MAX
    if (total > (uint64_t)SIZE_MAX)
        return false;
#endif

    if (out_rings_off)
        *out_rings_off  = rings_off;
    if (out_total_size)
        *out_total_size = total;
    return true;
}

/**
 * @brief Return byte offset of slot @p slot_idx's Server->Client ring data region.
 */
static inline uint64_t x3t_shm_slot_s2c_offset(uint64_t rings_data_offset,
                                               uint64_t ring_cap,
                                               uint32_t slot_idx) {
    return rings_data_offset + (uint64_t)slot_idx * 2ull * ring_cap;
}

/**
 * @brief Return byte offset of slot @p slot_idx's Client->Server ring data region.
 */
static inline uint64_t x3t_shm_slot_c2s_offset(uint64_t rings_data_offset,
                                               uint64_t ring_cap,
                                               uint32_t slot_idx) {
    return rings_data_offset + ((uint64_t)slot_idx * 2ull + 1ull) * ring_cap;
}

/**
 * @brief Return base pointer to slot @p slot_idx's Server->Client ring data buffer
 *        using caller-cached validated geometry (never reads peer-writable ctrl fields).
 */
static inline uint8_t* x3t_shm_slot_s2c_data_cached(uint8_t* rings_base,
                                                    uint64_t ring_cap,
                                                    uint32_t max_clients,
                                                    uint32_t slot_idx) {
    assert(rings_base && "rings_base must not be NULL");
    assert(slot_idx < max_clients && "slot_idx out of range");
    (void)max_clients;
    return rings_base + (size_t)((uint64_t)slot_idx * 2ull * ring_cap);
}

/**
 * @brief Return base pointer to slot @p slot_idx's Client->Server ring data buffer
 *        using caller-cached validated geometry (never reads peer-writable ctrl fields).
 */
static inline uint8_t* x3t_shm_slot_c2s_data_cached(uint8_t* rings_base,
                                                    uint64_t ring_cap,
                                                    uint32_t max_clients,
                                                    uint32_t slot_idx) {
    assert(rings_base && "rings_base must not be NULL");
    assert(slot_idx < max_clients && "slot_idx out of range");
    (void)max_clients;
    return rings_base + (size_t)(((uint64_t)slot_idx * 2ull + 1ull) * ring_cap);
}

/**
 * @struct x3t_shm_server_slot_state
 * @brief Private per-slot server state kept outside shared memory (heap-allocated on open).
 *
 * Isolates server-owned producer/consumer cursors, validated peer PID/start timestamp,
 * precomputed ring pointers, and corruption eviction state from peer-writable SHM.
 */
typedef struct x3t_shm_server_slot_state {
    uint64_t s2c_head;          /**< Server-owned private producer cursor for S2C ring. */
    uint64_t c2s_tail;          /**< Server-owned private consumer cursor for C2S ring. */
    uint64_t observed_start_ts; /**< Validated client process creation/start timestamp. */
    uint8_t* s2c_data;          /**< Precomputed S2C ring data base pointer. */
    uint8_t* c2s_data;          /**< Precomputed C2S ring data base pointer. */
    uint32_t observed_slot_gen; /**< Last slot_gen synchronized with this private state. */
    uint32_t observed_pid;      /**< Validated client PID bound to observed_slot_gen. */
    bool     has_session;       /**< True if observed_slot_gen has an active/draining session. */
    bool     evicted;           /**< True if observed_slot_gen was evicted due to corruption. */
} x3t_shm_server_slot_state_t;

/**
 * @brief Compute the 16-byte-aligned total ring record size for a given payload length.
 *
 * Guarantees that every message starts at a 16-byte boundary inside a power-of-2
 * ring, so the 16-byte #x3t_shm_msg_hdr_t never wraps across the ring end.
 */
static inline uint64_t x3t_shm_record_size(uint32_t payload_len) {
    return ((uint64_t)sizeof(x3t_shm_msg_hdr_t) + (uint64_t)payload_len + 15ull) & ~15ull;
}

/**
 * @brief Round @p v up to the nearest power of two, clamped to
 *        `[X3T_SHM_MIN_RING_SIZE, X3T_SHM_MAX_RING_SIZE]`.
 */
static inline uint32_t x3t_shm_round_up_pow2_u32(uint32_t v) {
    if (v <= X3T_SHM_MIN_RING_SIZE)
        return X3T_SHM_MIN_RING_SIZE;
    if (v >= X3T_SHM_MAX_RING_SIZE)
        return X3T_SHM_MAX_RING_SIZE;
    v--;
    v |= v >> 1;
    v |= v >> 2;
    v |= v >> 4;
    v |= v >> 8;
    v |= v >> 16;
    v++;
    return v;
}

/**
 * @brief Validate a SHM channel name string.
 *
 * Permits non-empty strings of length `1 .. X3T_SHM_MAX_NAME_LEN - 1` containing
 * only `[A-Za-z0-9_.-]`. Rejects NULL, empty strings, path separators (`/` and `\`),
 * parent directory sequences (`..`), standalone `.`, and control/whitespace characters.
 *
 * @param[in] name Null-terminated channel name to validate.
 * @return true if valid, false otherwise.
 */
static inline bool x3t_shm_validate_channel_name(const char* name) {
    if (!name || name[0] == '\0')
        return false;

    size_t len = 0u;
    char prev = '\0';
    for (; name[len] != '\0'; len++) {
        if (len >= (size_t)(X3T_SHM_MAX_NAME_LEN - 1u))
            return false;
        unsigned char c = (unsigned char)name[len];
        bool ok = (c >= 'A' && c <= 'Z') ||
                  (c >= 'a' && c <= 'z') ||
                  (c >= '0' && c <= '9') ||
                  c == '_' || c == '-' || c == '.';
        if (!ok)
            return false;
        if (c == '.' && prev == '.')
            return false;
        prev = (char)c;
    }

    if (len == 1u && name[0] == '.')
        return false;
    return true;
}

/**
 * @brief Validate scatter-gather buffers of a TX message and compute total byte length.
 * @param[in]  msg              Outgoing message descriptor.
 * @param[in]  max_payload_size Maximum permitted payload size in bytes.
 * @param[out] out_len          Receives total payload byte length on success.
 * @return X3T_OK on success, or X3T_ERR_INVALID_ARG if malformed or exceeding MTU.
 */
static inline x3t_result_t x3t_shm_calc_msg_len(const x3t_tx_msg_t* msg,
                                                uint32_t max_payload_size,
                                                uint32_t* out_len) {
    assert(msg && "msg must not be NULL");
    assert(out_len && "out_len must not be NULL");

    if (msg->iov_count > 0u && !msg->iov)
        return X3T_ERR_INVALID_ARG;

    uint64_t total = 0u;
    for (size_t i = 0u; i < msg->iov_count; i++) {
        size_t seg_len = msg->iov[i].iov_len;
        if (seg_len > 0u && !msg->iov[i].iov_base)
            return X3T_ERR_INVALID_ARG;
        if (seg_len > (size_t)max_payload_size)
            return X3T_ERR_INVALID_ARG;
        total += (uint64_t)seg_len;
        if (total > (uint64_t)max_payload_size)
            return X3T_ERR_INVALID_ARG;
    }

    *out_len = (uint32_t)total;
    return X3T_OK;
}

/* ========================================================================== */
/* Shared Lock-Free SPSC Ring I/O Inline Helpers                              */
/* ========================================================================== */

/**
 * @struct x3t_shm_write_guard
 * @brief Optional atomic ownership guard verified before and after ring payload copy
 *        (prior to publishing `head`) to prevent cross-client leaks on slot reclaim.
 */
typedef struct x3t_shm_write_guard {
    volatile uint32_t* attached;     /**< Pointer to slot->client_attached (must equal 1). */
    volatile uint32_t* slot_gen;     /**< Pointer to slot->slot_gen (must equal expected_gen). */
    volatile uint32_t* client_pid;   /**< Pointer to slot->client_pid (must equal expected_pid). */
    uint32_t           expected_gen; /**< Expected slot generation counter. */
    uint32_t           expected_pid; /**< Expected attached client PID. */
} x3t_shm_write_guard_t;

/**
 * @struct x3t_shm_read_guard
 * @brief Optional atomic generation guard verified prior to publishing `tail`.
 */
typedef struct x3t_shm_read_guard {
    volatile uint32_t* ctrl_gen;          /**< Optional pointer to ctrl->generation. */
    volatile uint32_t* slot_gen;          /**< Optional pointer to slot->slot_gen. */
    uint32_t           expected_ctrl_gen; /**< Expected channel generation. */
    uint32_t           expected_slot_gen; /**< Expected slot generation. */
} x3t_shm_read_guard_t;

static inline bool x3t_shm_write_guard_ok(const x3t_shm_write_guard_t* guard) {
    if (!guard)
        return true;
    return (x3t_shm_atomic_load_u32_acq(guard->attached) == 1u) &&
           (x3t_shm_atomic_load_u32_acq(guard->slot_gen) == guard->expected_gen) &&
           (x3t_shm_atomic_load_u32_acq(guard->client_pid) == guard->expected_pid);
}

static inline bool x3t_shm_read_guard_ok(const x3t_shm_read_guard_t* guard) {
    if (!guard)
        return true;
    if (guard->ctrl_gen &&
        x3t_shm_atomic_load_u32_acq(guard->ctrl_gen) != guard->expected_ctrl_gen)
        return false;
    if (guard->slot_gen &&
        x3t_shm_atomic_load_u32_acq(guard->slot_gen) != guard->expected_slot_gen)
        return false;
    return true;
}

/**
 * @brief Heuristic check whether an unowned free slot ring still holds unread bytes.
 */
static inline bool x3t_shm_ring_has_data_raw(x3t_shm_ring_ctrl_t* rc) {
    assert(rc && "ring control block must not be NULL");
    uint64_t tail = x3t_shm_atomic_load_u64_acq(&rc->tail);
    uint64_t head = x3t_shm_atomic_load_u64_acq(&rc->head);
    return head != tail;
}

/**
 * @brief Check whether unread bytes exist using the consumer's private local tail cursor.
 */
static inline bool x3t_shm_ring_has_data_local(x3t_shm_ring_ctrl_t* rc, uint64_t local_tail) {
    assert(rc && "ring control block must not be NULL");
    uint64_t head = x3t_shm_atomic_load_u64_acq(&rc->head);
    return head != local_tail;
}

/**
 * @brief Validate ring cursors and check room for a record of @p rec_size bytes
 *        using the producer's private local head cursor.
 *
 * @return
 * - `1` if sufficient free space is available,
 * - `0` if cursors are valid but insufficient space exists,
 * - #X3T_ERR_IO if geometry, local head alignment, or peer tail is corrupted.
 */
static inline int x3t_shm_ring_check_space(x3t_shm_ring_ctrl_t* rc,
                                           uint64_t local_head,
                                           uint64_t cap,
                                           uint64_t rec_size) {
    assert(rc && "ring control block must not be NULL");
    if (cap < (uint64_t)sizeof(x3t_shm_msg_hdr_t) ||
        (cap & (cap - 1u)) != 0u ||
        (local_head & 15ull) != 0ull)
        return X3T_ERR_IO;

    uint64_t tail = x3t_shm_atomic_load_u64_acq(&rc->tail);
    if ((tail & 15ull) != 0ull)
        return X3T_ERR_IO;

    uint64_t used = local_head - tail;
    if (used > cap)
        return X3T_ERR_IO;
    return ((cap - used) >= rec_size) ? 1 : 0;
}

/**
 * @brief Write a single scatter-gather message into a lock-free SPSC SHM ring,
 *        using a process-private local producer cursor and runtime bounds validation.
 *
 * Never trusts peer-writable `rc->head`; validates `cap`, 16-byte alignment, header
 * wrap bounds, and peer-written `rc->tail` at runtime (safe in Release builds).
 * Optionally verifies @p guard before copying and again before publishing `rc->head`
 * to prevent cross-client data leaks across slot reclamation.
 *
 * @param[in,out] rc                        Ring control block.
 * @param[in,out] data                      Precomputed base pointer of the ring data region.
 * @param[in]     cap                       Cached validated ring capacity in bytes (power of 2).
 * @param[in,out] local_head                Process-private producer head cursor.
 * @param[in]     iov                       Scatter-gather buffer array (may be NULL if iov_count == 0).
 * @param[in]     iov_count                 Number of iovec segments.
 * @param[in]     payload_len               Exact total payload length across @p iov in bytes.
 * @param[in]     sender_pid                OS PID of the transmitting process.
 * @param[in]     flags                     Message transmission flags.
 * @param[in]     external_consumer_waiting Optional shared consumer waiter flag (NULL = use rc->consumer_waiting).
 * @param[in]     guard                     Optional slot-ownership write guard (may be NULL).
 * @param[out]    out_notify_consumer       Set to true if consumer is sleeping and must be signaled (optional).
 * @return
 * - `1` if the message was written and published,
 * - `0` if insufficient ring space,
 * - #X3T_ERR_NOT_READY if @p guard failed (slot detached or reclaimed),
 * - #X3T_ERR_INVALID_ARG if record exceeds ring capacity,
 * - #X3T_ERR_IO if geometry, alignment, or peer `tail` cursor is corrupt.
 */
static inline int x3t_shm_ring_write_msg_with_waiter(x3t_shm_ring_ctrl_t* rc,
                                                     uint8_t* data,
                                                     uint64_t cap,
                                                     uint64_t* local_head,
                                                     const x3t_iovec_t* iov,
                                                     size_t iov_count,
                                                     uint32_t payload_len,
                                                     uint32_t sender_pid,
                                                     uint32_t flags,
                                                     volatile uint32_t* external_consumer_waiting,
                                                     const x3t_shm_write_guard_t* guard,
                                                     bool* out_notify_consumer) {
    assert(rc && "ring control block must not be NULL");
    assert(data && "ring data buffer must not be NULL");
    assert(local_head && "local_head must not be NULL");
    assert((iov_count == 0u || iov != NULL) && "iov must not be NULL when iov_count > 0");

    if (out_notify_consumer)
        *out_notify_consumer = false;

    if (cap < (uint64_t)sizeof(x3t_shm_msg_hdr_t) || (cap & (cap - 1u)) != 0u)
        return X3T_ERR_IO;

    uint64_t head = *local_head;
    if ((head & 15ull) != 0ull)
        return X3T_ERR_IO;

    uint64_t mask = cap - 1u;
    uint64_t hdr_pos = head & mask;
    if (hdr_pos > (cap - (uint64_t)sizeof(x3t_shm_msg_hdr_t)))
        return X3T_ERR_IO;

    uint64_t rec_size = x3t_shm_record_size(payload_len);
    if (rec_size > cap)
        return X3T_ERR_INVALID_ARG;

    if (!x3t_shm_write_guard_ok(guard))
        return X3T_ERR_NOT_READY;

    uint64_t tail = x3t_shm_atomic_load_u64_acq(&rc->tail);
    if ((tail & 15ull) != 0ull)
        return X3T_ERR_IO;

    uint64_t used = head - tail;
    if (used > cap)
        return X3T_ERR_IO;
    if ((cap - used) < rec_size)
        return 0;

    x3t_shm_msg_hdr_t hdr;
    hdr.magic       = X3T_SHM_MSG_MAGIC;
    hdr.payload_len = payload_len;
    hdr.sender_pid  = sender_pid;
    hdr.flags       = flags;
    memcpy(data + hdr_pos, &hdr, sizeof(hdr));

    if (payload_len > 0u) {
        uint64_t dst_pos = (head + (uint64_t)sizeof(x3t_shm_msg_hdr_t)) & mask;
        uint32_t remaining = payload_len;

        for (size_t i = 0u; i < iov_count && remaining > 0u; i++) {
            size_t seg_len = iov[i].iov_len;
            if (seg_len == 0u)
                continue;
            assert(iov[i].iov_base != NULL && "non-empty iov_base must not be NULL");
            seg_len = X3T_MIN(seg_len, (size_t)remaining);

            const uint8_t* src = (const uint8_t*)iov[i].iov_base;
            size_t first = (size_t)(cap - dst_pos);
            if (first >= seg_len) {
                memcpy(data + dst_pos, src, seg_len);
                dst_pos = (dst_pos + (uint64_t)seg_len) & mask;
            } else {
                memcpy(data + dst_pos, src, first);
                memcpy(data, src + first, seg_len - first);
                dst_pos = (uint64_t)(seg_len - first);
            }
            remaining -= (uint32_t)seg_len;
        }
        assert(remaining == 0u && "iov total length must equal payload_len");
    }

    if (guard) {
        x3t_shm_fence_seq_cst();
        if (!x3t_shm_write_guard_ok(guard))
            return X3T_ERR_NOT_READY;
    }

    uint64_t new_head = head + rec_size;
    *local_head = new_head;
    x3t_shm_atomic_store_u64_rel(&rc->head, new_head);
    x3t_shm_fence_seq_cst();

    if (out_notify_consumer) {
        volatile uint32_t* wait_flag = external_consumer_waiting
                                           ? external_consumer_waiting
                                           : &rc->consumer_waiting;
        *out_notify_consumer = (x3t_shm_atomic_load_u32_acq(wait_flag) != 0u);
    }
    return 1;
}

/**
 * @brief Write a single scatter-gather message into a lock-free SPSC SHM ring.
 *
 * Convenience wrapper over #x3t_shm_ring_write_msg_with_waiter using `rc->consumer_waiting`.
 */
static inline int x3t_shm_ring_write_msg(x3t_shm_ring_ctrl_t* rc,
                                         uint8_t* data,
                                         uint64_t cap,
                                         uint64_t* local_head,
                                         const x3t_iovec_t* iov,
                                         size_t iov_count,
                                         uint32_t payload_len,
                                         uint32_t sender_pid,
                                         uint32_t flags,
                                         const x3t_shm_write_guard_t* guard,
                                         bool* out_notify_consumer) {
    return x3t_shm_ring_write_msg_with_waiter(rc, data, cap, local_head,
                                              iov, iov_count, payload_len,
                                              sender_pid, flags, NULL, guard,
                                              out_notify_consumer);
}

/**
 * @brief Read a single message from a lock-free SPSC SHM ring into a loaned buffer,
 *        using a process-private local consumer cursor and validated sender PID.
 *
 * Never trusts peer-writable `rc->tail` or `hdr.sender_pid`: validates `hdr.sender_pid`
 * against @p expected_sender_pid and populates `out_msg->src` strictly from
 * @p expected_sender_pid. Allocates the receive buffer BEFORE advancing `tail`.
 *
 * @param[in,out] rc                  Ring control block.
 * @param[in]     data                Precomputed base pointer of the ring data region.
 * @param[in]     cap                 Cached validated ring capacity in bytes (power of 2).
 * @param[in,out] local_tail          Process-private consumer tail cursor.
 * @param[in]     max_payload_size    Maximum accepted payload byte length.
 * @param[in,out] rx_pool             Optional memory pool for RX buffers (NULL = malloc).
 * @param[out]    out_msg             Populated received message descriptor on return 1.
 * @param[in]     expected_sender_pid Validated peer PID expected in `hdr.sender_pid`.
 * @param[in]     peer_slot_id        Slot ID to record in `out_msg->src`.
 * @param[in]     guard               Optional generation guard checked before publishing `tail`.
 * @param[out]    out_notify_producer Set to true if producer is sleeping and must be signaled (optional).
 * @return
 * - `1` on success (message read and `tail` advanced),
 * - `0` if the ring is empty,
 * - #X3T_ERR_NOT_READY if @p guard failed (generation changed mid-read),
 * - #X3T_ERR_NO_MEM if buffer allocation failed (`tail` NOT advanced),
 * - #X3T_ERR_IO if framing magic, sender PID, payload length, alignment, or cursors are corrupt.
 */
static inline int x3t_shm_ring_read_msg(x3t_shm_ring_ctrl_t* rc,
                                        const uint8_t* data,
                                        uint64_t cap,
                                        uint64_t* local_tail,
                                        uint32_t max_payload_size,
                                        x3t_mempool_t* rx_pool,
                                        x3t_rx_msg_t* out_msg,
                                        uint32_t expected_sender_pid,
                                        uint32_t peer_slot_id,
                                        const x3t_shm_read_guard_t* guard,
                                        bool* out_notify_producer) {
    assert(rc && "ring control block must not be NULL");
    assert(data && "ring data buffer must not be NULL");
    assert(local_tail && "local_tail must not be NULL");
    assert(out_msg && "out_msg must not be NULL");

    if (out_notify_producer)
        *out_notify_producer = false;

    if (cap < (uint64_t)sizeof(x3t_shm_msg_hdr_t) || (cap & (cap - 1u)) != 0u)
        return X3T_ERR_IO;
    if (expected_sender_pid == 0u || expected_sender_pid > (uint32_t)INT32_MAX)
        return X3T_ERR_IO;

    uint64_t tail = *local_tail;
    if ((tail & 15ull) != 0ull)
        return X3T_ERR_IO;

    if (!x3t_shm_read_guard_ok(guard))
        return X3T_ERR_NOT_READY;

    uint64_t head = x3t_shm_atomic_load_u64_acq(&rc->head);
    if (head == tail)
        return 0;
    if ((head & 15ull) != 0ull)
        return X3T_ERR_IO;

    uint64_t avail = head - tail;
    if (avail > cap || avail < (uint64_t)sizeof(x3t_shm_msg_hdr_t))
        return X3T_ERR_IO;

    uint64_t mask = cap - 1u;
    uint64_t hdr_pos = tail & mask;
    if (hdr_pos > (cap - (uint64_t)sizeof(x3t_shm_msg_hdr_t)))
        return X3T_ERR_IO;

    x3t_shm_msg_hdr_t hdr;
    memcpy(&hdr, data + hdr_pos, sizeof(hdr));

    if (hdr.magic != X3T_SHM_MSG_MAGIC ||
        hdr.payload_len > max_payload_size ||
        hdr.sender_pid != expected_sender_pid)
        return X3T_ERR_IO;

    uint64_t rec_size = x3t_shm_record_size(hdr.payload_len);
    if (rec_size > avail || rec_size > cap)
        return X3T_ERR_IO;

    /* Allocate receive buffer BEFORE advancing tail so OOM never corrupts the ring */
    void* buf = NULL;
    if (rx_pool) {
        if ((size_t)hdr.payload_len > x3t_mempool_chunk_size(rx_pool))
            return X3T_ERR_NO_MEM;
        buf = x3t_mempool_alloc(rx_pool);
    } else
        buf = malloc(X3T_MAX((size_t)hdr.payload_len, (size_t)1u));
    if (!buf)
        return X3T_ERR_NO_MEM;

    if (hdr.payload_len > 0u) {
        uint64_t src_pos = (tail + (uint64_t)sizeof(x3t_shm_msg_hdr_t)) & mask;
        size_t first = (size_t)(cap - src_pos);
        if (first >= (size_t)hdr.payload_len)
            memcpy(buf, data + src_pos, (size_t)hdr.payload_len);
        else {
            memcpy(buf, data + src_pos, first);
            memcpy((uint8_t*)buf + first, data, (size_t)hdr.payload_len - first);
        }
    }

    if (guard) {
        x3t_shm_fence_seq_cst();
        if (!x3t_shm_read_guard_ok(guard)) {
            if (rx_pool)
                x3t_mempool_free(rx_pool, buf);
            else
                free(buf);
            return X3T_ERR_NOT_READY;
        }
    }

    memset(&out_msg->src, 0, sizeof(out_msg->src));
    x3t_endpoint_set_shm(&out_msg->src, expected_sender_pid, peer_slot_id);
    out_msg->payload     = buf;
    out_msg->len         = (size_t)hdr.payload_len;
    out_msg->driver_priv = buf;

    uint64_t new_tail = tail + rec_size;
    *local_tail = new_tail;
    x3t_shm_atomic_store_u64_rel(&rc->tail, new_tail);
    x3t_shm_fence_seq_cst();

    if (out_notify_producer)
        *out_notify_producer = (x3t_shm_atomic_load_u32_acq(&rc->producer_waiting) != 0u);
    return 1;
}

_X3T_END_EXTERN_C()

#endif /* X3T_TRANSPORT_SHM_INTERNAL_H */

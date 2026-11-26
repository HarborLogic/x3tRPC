/**
 * @file x3tRPC.c
 * @brief High-Performance, Hardened Remote Procedure Call (RPC) Framework Implementation.
 */

#ifndef _CRT_SECURE_NO_WARNINGS
#  define _CRT_SECURE_NO_WARNINGS
#endif

#include "x3tRPC.h"
#include "x3t_crypto.h"
#include "x3t_byteswap.h"

#include <stdio.h>
#include <stdlib.h>
#include <stddef.h>
#include <string.h>
#include <limits.h>
#include <assert.h>

#if defined(_WIN32)
#  ifndef WIN32_LEAN_AND_MEAN
#    define WIN32_LEAN_AND_MEAN
#  endif
#  include <winsock2.h>
#  include <ws2tcpip.h>
#  include <windows.h>
#  if defined(_MSC_VER)
#    include <bcrypt.h>
#    pragma comment(lib, "bcrypt.lib")
#  endif
#else
#  include <time.h>
#  include <unistd.h>
#  include <fcntl.h>
#  include <errno.h>
#  include <pthread.h>
#  include <arpa/inet.h>
#endif

/* ========================================================================== */
/* Portable Atomics (C11 / MSVC Interlocked / C++17 fallback)                 */
/* ========================================================================== */

#if defined(__cplusplus)
#  include <atomic>
#  define X3TRPC_ATOMIC_BOOL           std::atomic<bool>
#  define X3TRPC_ATOMIC_U32            std::atomic<uint32_t>
#  define X3TRPC_ATOMIC_LOAD_B(a)      ((a).load(std::memory_order_acquire))
#  define X3TRPC_ATOMIC_STORE_B(a, v)  ((a).store((v), std::memory_order_release))
#  define X3TRPC_ATOMIC_LOAD_U32(a)    ((a).load(std::memory_order_acquire))
#  define X3TRPC_ATOMIC_STORE_U32(a,v) ((a).store((v), std::memory_order_release))
#elif defined(_MSC_VER) && (!defined(__STDC_VERSION__) || __STDC_VERSION__ < 201112L || defined(__STDC_NO_ATOMICS__))
#  define X3TRPC_ATOMIC_BOOL           volatile LONG
#  define X3TRPC_ATOMIC_U32            volatile LONG
#  define X3TRPC_ATOMIC_LOAD_B(a)      (InterlockedCompareExchange((volatile LONG*)&(a), 0, 0) != 0)
#  define X3TRPC_ATOMIC_STORE_B(a, v)  ((void)InterlockedExchange((volatile LONG*)&(a), (v) ? 1L : 0L))
#  define X3TRPC_ATOMIC_LOAD_U32(a)    ((uint32_t)InterlockedCompareExchange((volatile LONG*)&(a), 0, 0))
#  define X3TRPC_ATOMIC_STORE_U32(a,v) ((void)InterlockedExchange((volatile LONG*)&(a), (LONG)(v)))
#else
#  include <stdatomic.h>
#  define X3TRPC_ATOMIC_BOOL           _Atomic bool
#  define X3TRPC_ATOMIC_U32            _Atomic uint32_t
#  define X3TRPC_ATOMIC_LOAD_B(a)      atomic_load_explicit((_Atomic bool*)&(a), memory_order_acquire)
#  define X3TRPC_ATOMIC_STORE_B(a, v)  atomic_store_explicit(&(a), (v), memory_order_release)
#  define X3TRPC_ATOMIC_LOAD_U32(a)    atomic_load_explicit((_Atomic uint32_t*)&(a), memory_order_acquire)
#  define X3TRPC_ATOMIC_STORE_U32(a,v) atomic_store_explicit(&(a), (v), memory_order_release)
#endif

#if defined(__cplusplus)
static_assert(X3TRPC_MAX_SESSIONS <= 4095u, "X3TRPC_MAX_SESSIONS must fit in 12-bit slot index");
#elif defined(__STDC_VERSION__) && (__STDC_VERSION__ >= 201112L)
_Static_assert(X3TRPC_MAX_SESSIONS <= 4095u, "X3TRPC_MAX_SESSIONS must fit in 12-bit slot index");
#endif

/* ========================================================================== */
/* Security Utilities: Constant-Time Compare, Memory Scrub, OS CSPRNG         */
/* ========================================================================== */

static size_t x3trpc_strnlen(const char* s, size_t max_len) {
    size_t n = 0;
    if (!s)
        return 0;
    while (n < max_len && s[n] != '\0')
        n++;
    return n;
}

static void x3trpc_secure_zero(void* ptr, size_t len) {
    if (!ptr || len == 0)
        return;
    volatile uint8_t* p = (volatile uint8_t*)ptr;
    for (size_t i = 0; i < len; ++i)
        p[i] = 0;
}

/* Length-independent constant-time string equality check up to X3TRPC_MAX_AUTH_SECRET_LEN */
static bool x3trpc_secure_streq(const char* a, const char* b) {
    if (!a || !b)
        return (a == b);

    size_t la = x3trpc_strnlen(a, X3TRPC_MAX_AUTH_SECRET_LEN);
    size_t lb = x3trpc_strnlen(b, X3TRPC_MAX_AUTH_SECRET_LEN);

    uint8_t buf_a[X3TRPC_MAX_AUTH_SECRET_LEN];
    uint8_t buf_b[X3TRPC_MAX_AUTH_SECRET_LEN];
    memset(buf_a, 0, sizeof(buf_a));
    memset(buf_b, 0, sizeof(buf_b));

    size_t copy_a = X3T_MIN(la, (size_t)(X3TRPC_MAX_AUTH_SECRET_LEN - 1u));
    size_t copy_b = X3T_MIN(lb, (size_t)(X3TRPC_MAX_AUTH_SECRET_LEN - 1u));
    if (copy_a > 0)
        memcpy(buf_a, a, copy_a);
    if (copy_b > 0)
        memcpy(buf_b, b, copy_b);

    volatile uint8_t diff = 0;
    if (la != lb || la >= X3TRPC_MAX_AUTH_SECRET_LEN || lb >= X3TRPC_MAX_AUTH_SECRET_LEN)
        diff |= 1u;

    for (size_t i = 0; i < X3TRPC_MAX_AUTH_SECRET_LEN; ++i)
        diff |= (uint8_t)(buf_a[i] ^ buf_b[i]);

    x3trpc_secure_zero(buf_a, sizeof(buf_a));
    x3trpc_secure_zero(buf_b, sizeof(buf_b));
    return (diff == 0);
}

static x3trpc_result_t x3trpc_copy_auth_secret(char dst[X3TRPC_MAX_AUTH_SECRET_LEN],
                                               bool* out_has_secret,
                                               const char* src,
                                               size_t optlen,
                                               bool reject_empty) {
    if (!src) {
        x3trpc_secure_zero(dst, X3TRPC_MAX_AUTH_SECRET_LEN);
        if (out_has_secret)
            *out_has_secret = false;
        return X3TRPC_OK;
    }

    size_t bound = (optlen == 0) ? (size_t)X3TRPC_MAX_AUTH_SECRET_LEN : optlen;
    size_t len = x3trpc_strnlen(src, bound);
    if (len >= X3TRPC_MAX_AUTH_SECRET_LEN)
        return X3TRPC_ERR_INVALID_ARG;
    if (reject_empty && len == 0)
        return X3TRPC_ERR_INVALID_ARG;

    x3trpc_secure_zero(dst, X3TRPC_MAX_AUTH_SECRET_LEN);
    if (len > 0)
        memcpy(dst, src, len);
    dst[len] = '\0';
    if (out_has_secret)
        *out_has_secret = true;
    return X3TRPC_OK;
}

static uint64_t x3trpc_csprng_u64(void) {
    uint64_t out = 0;
    bool ok = false;

#if defined(_WIN32)
#  if defined(_MSC_VER)
    if (BCryptGenRandom(NULL, (PUCHAR)&out, (ULONG)sizeof(out), BCRYPT_USE_SYSTEM_PREFERRED_RNG) == 0)
        ok = true;
#  else
    typedef LONG (WINAPI *x3trpc_bcrypt_fn)(void*, unsigned char*, unsigned long, unsigned long);
    HMODULE hmod = LoadLibraryA("bcrypt.dll");
    if (hmod) {
        x3trpc_bcrypt_fn fn = (x3trpc_bcrypt_fn)(void*)GetProcAddress(hmod, "BCryptGenRandom");
        if (fn && fn(NULL, (unsigned char*)&out, (unsigned long)sizeof(out), 0x00000002UL) == 0)
            ok = true;
        FreeLibrary(hmod);
    }
#  endif
#else
    int flags = O_RDONLY;
#  if defined(O_CLOEXEC)
    flags |= O_CLOEXEC;
#  endif
    int fd = open("/dev/urandom", flags);
    if (fd >= 0) {
        uint8_t* dst = (uint8_t*)&out;
        size_t got = 0;
        while (got < sizeof(out)) {
            ssize_t r = read(fd, dst + got, sizeof(out) - got);
            if (r > 0)
                got += (size_t)r;
            else if (r < 0 && errno == EINTR)
                continue;
            else
                break;
        }
        close(fd);
        if (got == sizeof(out))
            ok = true;
    }
#endif

    if (!ok) {
        /* Fallback entropy mixer if OS CSPRNG is temporarily unavailable */
        static X3TRPC_ATOMIC_U32 s_fallback_seq = 0;
        uint32_t seq = X3TRPC_ATOMIC_LOAD_U32(s_fallback_seq) + 1u;
        X3TRPC_ATOMIC_STORE_U32(s_fallback_seq, seq);
        uint64_t z = x3t_time_us() ^ (x3t_thread_get_current_id() * 0x9E3779B97F4A7C15ULL) ^ ((uint64_t)seq << 32u);
        z = (z ^ (z >> 30u)) * 0xBF58476D1CE4E5B9ULL;
        z = (z ^ (z >> 27u)) * 0x94D049BB133111EBULL;
        out = z ^ (z >> 31u);
    }
    return out;
}

static void x3trpc_sanitize_crypto_hooks(x3trpc_crypto_hooks_t* hooks) {
    if (!hooks)
        return;
    hooks->headroom_bytes = X3T_MIN(hooks->headroom_bytes, (uint32_t)X3TRPC_MAX_CRYPTO_HEADROOM_BYTES);
    hooks->tailroom_bytes = X3T_MIN(hooks->tailroom_bytes, (uint32_t)X3TRPC_MAX_CRYPTO_TAILROOM_BYTES);
}

/* ========================================================================== */
/* Rolling Rate Tracker (1-Second Moving Interval for Telemetry & Stats)      */
/* Caller must hold the owning mutex (rate_mutex or session_mutex).           */
/* ========================================================================== */

typedef struct x3trpc_rate_tracker {
    uint64_t window_start_ms;
    uint64_t cur_rx_bytes;
    uint64_t cur_tx_bytes;
    uint64_t cur_corrupted_frags;
    uint64_t cur_unacked_frags;
    uint64_t cur_reliable_chans_sum;
    uint64_t cur_reliable_chans_samples;
    uint64_t rx_bytes_per_sec;
    uint64_t tx_bytes_per_sec;
    uint32_t corrupted_frags_per_sec;
    uint32_t unacked_frags_per_sec;
    uint32_t active_reliable_channels_per_sec;
    uint64_t total_rx_bytes;
    uint64_t total_tx_bytes;
    uint32_t total_corrupted_frags;
} x3trpc_rate_tracker_t;

static uint64_t x3trpc_scale_rate_u64(uint64_t count, uint64_t elapsed_ms) {
    if (elapsed_ms == 0 || count == 0)
        return 0;
    if (count <= UINT64_MAX / 1000ULL)
        return (count * 1000ULL) / elapsed_ms;
    return (count / elapsed_ms) * 1000ULL;
}

static uint32_t x3trpc_scale_rate_u32(uint64_t count, uint64_t elapsed_ms) {
    uint64_t r = x3trpc_scale_rate_u64(count, elapsed_ms);
    return (r > (uint64_t)UINT32_MAX) ? UINT32_MAX : (uint32_t)r;
}

static uint32_t x3trpc_avg_channels_u32(uint64_t sum, uint64_t samples) {
    if (samples == 0 || sum == 0)
        return 0;
    uint64_t avg = (sum + (samples / 2ULL)) / samples;
    if (avg == 0)
        avg = 1;
    return (avg > (uint64_t)UINT32_MAX) ? UINT32_MAX : (uint32_t)avg;
}

static void x3trpc_rate_tracker_sample(x3trpc_rate_tracker_t* rt, uint64_t now_ms) {
    if (rt->window_start_ms == 0) {
        rt->window_start_ms = now_ms;
        return;
    }
    if (now_ms <= rt->window_start_ms)
        return;
    uint64_t elapsed = now_ms - rt->window_start_ms;
    if (elapsed >= 1000ULL) {
        rt->rx_bytes_per_sec                 = x3trpc_scale_rate_u64(rt->cur_rx_bytes, elapsed);
        rt->tx_bytes_per_sec                 = x3trpc_scale_rate_u64(rt->cur_tx_bytes, elapsed);
        rt->corrupted_frags_per_sec          = x3trpc_scale_rate_u32(rt->cur_corrupted_frags, elapsed);
        rt->unacked_frags_per_sec            = x3trpc_scale_rate_u32(rt->cur_unacked_frags, elapsed);
        rt->active_reliable_channels_per_sec = x3trpc_avg_channels_u32(rt->cur_reliable_chans_sum,
                                                                       rt->cur_reliable_chans_samples);
        rt->cur_rx_bytes                     = 0;
        rt->cur_tx_bytes                     = 0;
        rt->cur_corrupted_frags              = 0;
        rt->cur_unacked_frags                = 0;
        rt->cur_reliable_chans_sum           = 0;
        rt->cur_reliable_chans_samples       = 0;
        rt->window_start_ms                  = now_ms;
    }
}

static void x3trpc_rate_tracker_add_rx(x3trpc_rate_tracker_t* rt, size_t bytes, uint64_t now_ms) {
    x3trpc_rate_tracker_sample(rt, now_ms);
    rt->cur_rx_bytes += bytes;
    rt->total_rx_bytes += bytes;
}

static void x3trpc_rate_tracker_add_tx(x3trpc_rate_tracker_t* rt, size_t bytes, uint64_t now_ms) {
    x3trpc_rate_tracker_sample(rt, now_ms);
    rt->cur_tx_bytes += bytes;
    rt->total_tx_bytes += bytes;
}

static void x3trpc_rate_tracker_add_corrupted(x3trpc_rate_tracker_t* rt, uint64_t now_ms) {
    x3trpc_rate_tracker_sample(rt, now_ms);
    rt->cur_corrupted_frags++;
    if (rt->total_corrupted_frags < UINT32_MAX)
        rt->total_corrupted_frags++;
}

static void x3trpc_rate_tracker_add_unacked(x3trpc_rate_tracker_t* rt, uint32_t frags, uint64_t now_ms) {
    x3trpc_rate_tracker_sample(rt, now_ms);
    rt->cur_unacked_frags += frags;
}

static void x3trpc_rate_tracker_sample_channels(x3trpc_rate_tracker_t* rt, uint32_t active_channels, uint64_t now_ms) {
    x3trpc_rate_tracker_sample(rt, now_ms);
    rt->cur_reliable_chans_sum += active_channels;
    rt->cur_reliable_chans_samples++;
}

static void x3trpc_rate_tracker_get(x3trpc_rate_tracker_t* rt, uint64_t now_ms,
                                    uint64_t* out_rx_rate, uint64_t* out_tx_rate,
                                    uint32_t* out_corrupted_rate,
                                    uint32_t* out_unacked_rate,
                                    uint32_t* out_channels_rate,
                                    uint64_t* out_total_rx, uint64_t* out_total_tx,
                                    uint32_t* out_total_corrupted) {
    uint64_t ws = rt->window_start_ms;
    if (ws > 0 && now_ms >= ws && (now_ms - ws) >= 2000ULL) {
        rt->rx_bytes_per_sec                 = 0;
        rt->tx_bytes_per_sec                 = 0;
        rt->corrupted_frags_per_sec          = 0;
        rt->unacked_frags_per_sec            = 0;
        rt->active_reliable_channels_per_sec = 0;
        rt->cur_rx_bytes                     = 0;
        rt->cur_tx_bytes                     = 0;
        rt->cur_corrupted_frags              = 0;
        rt->cur_unacked_frags                = 0;
        rt->cur_reliable_chans_sum           = 0;
        rt->cur_reliable_chans_samples       = 0;
        rt->window_start_ms                  = now_ms;
        ws = now_ms;
    } else
        x3trpc_rate_tracker_sample(rt, now_ms);

    ws = rt->window_start_ms;
    uint64_t rx_rate      = rt->rx_bytes_per_sec;
    uint64_t tx_rate      = rt->tx_bytes_per_sec;
    uint32_t drop_rate    = rt->corrupted_frags_per_sec;
    uint32_t unacked_rate = rt->unacked_frags_per_sec;
    uint32_t chan_rate    = rt->active_reliable_channels_per_sec;

    if (ws > 0 && now_ms > ws) {
        uint64_t el = now_ms - ws;
        if (rx_rate == 0 && rt->cur_rx_bytes > 0)
            rx_rate = x3trpc_scale_rate_u64(rt->cur_rx_bytes, el);
        if (tx_rate == 0 && rt->cur_tx_bytes > 0)
            tx_rate = x3trpc_scale_rate_u64(rt->cur_tx_bytes, el);
        if (drop_rate == 0 && rt->cur_corrupted_frags > 0)
            drop_rate = x3trpc_scale_rate_u32(rt->cur_corrupted_frags, el);
        if (unacked_rate == 0 && rt->cur_unacked_frags > 0)
            unacked_rate = x3trpc_scale_rate_u32(rt->cur_unacked_frags, el);
        if (chan_rate == 0 && rt->cur_reliable_chans_samples > 0)
            chan_rate = x3trpc_avg_channels_u32(rt->cur_reliable_chans_sum,
                                                rt->cur_reliable_chans_samples);
    }

    if (out_rx_rate)
        *out_rx_rate = rx_rate;
    if (out_tx_rate)
        *out_tx_rate = tx_rate;
    if (out_corrupted_rate)
        *out_corrupted_rate = drop_rate;
    if (out_unacked_rate)
        *out_unacked_rate = unacked_rate;
    if (out_channels_rate)
        *out_channels_rate = chan_rate;
    if (out_total_rx)
        *out_total_rx = rt->total_rx_bytes;
    if (out_total_tx)
        *out_total_tx = rt->total_tx_bytes;
    if (out_total_corrupted)
        *out_total_corrupted = rt->total_corrupted_frags;
}

/* ========================================================================== */
/* Wire Codec: Header & Arguments Serialization / Deserialization             */
/* ========================================================================== */

typedef union x3trpc_align_max {
#if defined(__cplusplus)
    std::max_align_t m;
#elif defined(__STDC_VERSION__) && (__STDC_VERSION__ >= 201112L) && !defined(_MSC_VER)
    max_align_t      m;
#else
    long double      ld;
    double           d;
    uint64_t         u64;
    void*            p;
#endif
} x3trpc_align_max_t;

typedef union x3trpc_aligned_buf4k {
    x3trpc_align_max_t align;
    uint8_t            bytes[4096];
} x3trpc_aligned_buf4k_t;

typedef union x3trpc_aligned_buf64 {
    x3trpc_align_max_t align;
    uint8_t            bytes[64];
} x3trpc_aligned_buf64_t;

typedef struct x3trpc_align_probe {
    char               c;
    x3trpc_align_max_t m;
} x3trpc_align_probe_t;

static size_t x3trpc_arg_natural_align(uint32_t elem_size) {
    if (elem_size <= 1u)
        return 1u;
    size_t max_align = offsetof(x3trpc_align_probe_t, m);
    size_t low_bit = (size_t)(elem_size & (0u - elem_size));
    return X3T_MIN(low_bit, max_align);
}

static void x3trpc_encode_hdr(void* dst, const x3trpc_wire_hdr_t* src) {
    assert(dst && src && "Pointers must not be NULL");
    x3t_bb_t bb;
    bb_init(&bb, (char*)dst, sizeof(x3trpc_wire_hdr_t));
    bb_write_u32(&bb, src->magic);
    bb_write_u16(&bb, src->version);
    bb_write_u8(&bb, src->msg_type);
    bb_write_u8(&bb, src->flags);
    bb_write_u64(&bb, src->session_id);
    bb_write_u32(&bb, src->call_id);
    bb_write_u32(&bb, src->proc_id);
    bb_write_u32(&bb, src->catalog_version);
    bb_write_u32(&bb, src->payload_len);
}

static void x3trpc_decode_hdr(x3trpc_wire_hdr_t* dst, const void* src) {
    assert(dst && src && "Pointers must not be NULL");
    x3t_bb_t bb;
    bb_init(&bb, (char*)src, sizeof(x3trpc_wire_hdr_t));
    dst->magic           = bb_read_u32(&bb);
    dst->version         = bb_read_u16(&bb);
    dst->msg_type        = bb_read_u8(&bb);
    dst->flags           = bb_read_u8(&bb);
    dst->session_id      = bb_read_u64(&bb);
    dst->call_id         = bb_read_u32(&bb);
    dst->proc_id         = bb_read_u32(&bb);
    dst->catalog_version = bb_read_u32(&bb);
    dst->payload_len     = bb_read_u32(&bb);
}

static void x3trpc_encode_frag_hdr(void* dst, const x3trpc_frag_hdr_t* src) {
    assert(dst && src && "Pointers must not be NULL");
    x3t_bb_t bb;
    bb_init(&bb, (char*)dst, sizeof(x3trpc_frag_hdr_t));
    bb_write_u32(&bb, src->frag_idx);
    bb_write_u32(&bb, src->frag_count);
    bb_write_u32(&bb, src->total_len);
    bb_write_u32(&bb, src->frag_offset);
}

static void x3trpc_decode_frag_hdr(x3trpc_frag_hdr_t* dst, const void* src) {
    assert(dst && src && "Pointers must not be NULL");
    x3t_bb_t bb;
    bb_init(&bb, (char*)src, sizeof(x3trpc_frag_hdr_t));
    dst->frag_idx    = bb_read_u32(&bb);
    dst->frag_count  = bb_read_u32(&bb);
    dst->total_len   = bb_read_u32(&bb);
    dst->frag_offset = bb_read_u32(&bb);
}

static bool x3trpc_calc_args_size(const x3trpc_arg_t* args, size_t arg_count,
                                  bool is_request, size_t* out_size) {
    if (!out_size)
        return false;
    if (arg_count > X3TRPC_MAX_ARGS)
        return false;
    if (arg_count > 0 && !args)
        return false;

    size_t sz = sizeof(uint16_t);
    for (size_t i = 0; i < arg_count; ++i) {
        bool eligible = is_request ? ((args[i].flags & X3TRPC_ARG_IN) != 0)
                                   : ((args[i].flags & X3TRPC_ARG_OUT) != 0);
        if (!eligible)
            continue;
        if (args[i].elem_size == 0 && args[i].count > 0)
            return false;
        if (args[i].elem_size > 0 && (size_t)args[i].count > SIZE_MAX / (size_t)args[i].elem_size)
            return false;
        size_t byte_len = (size_t)args[i].elem_size * (size_t)args[i].count;
        if (byte_len > 0 && !args[i].data)
            return false;
        size_t hdr_len = sizeof(uint16_t) * 2u + sizeof(uint32_t) * 2u;
        if (byte_len > SIZE_MAX - hdr_len)
            return false;
        size_t entry_len = hdr_len + byte_len;
        if (entry_len > SIZE_MAX - sz)
            return false;
        sz += entry_len;
    }
    *out_size = sz;
    return true;
}

static inline uint32_t x3trpc_get_transport_mtu(x3t_transport_t* t) {
    uint32_t mtu = 1400u;
    size_t optlen = sizeof(mtu);
    if (!t || x3t_transport_get_opt(t, X3T_OPT_MAX_PAYLOAD_SIZE, &mtu, &optlen) != X3T_OK || mtu == 0)
        mtu = 1400u;
    return mtu;
}

/*
 * Serializes arguments into caller-supplied buffer using x3t_bytebuf.
 * Wire format:
 *   [uint16_t arg_count]
 *   For each arg:
 *     [uint16_t arg_idx][uint16_t type][uint32_t elem_size][uint32_t count][raw bytes: elem_size * count]
 */
static int x3trpc_serialize_args(uint8_t* dst, size_t dst_cap,
                                 const x3trpc_arg_t* args, size_t arg_count,
                                 bool is_request) {
    if (!dst || dst_cap < sizeof(uint16_t))
        return -1;
    if (arg_count > X3TRPC_MAX_ARGS)
        return -1;
    if (arg_count > 0 && !args)
        return -1;

    x3t_bb_t bb;
    bb_init(&bb, (char*)dst, dst_cap);

    uint16_t count_to_write = 0;
    for (size_t i = 0; i < arg_count; ++i) {
        if (is_request) {
            if ((args[i].flags & X3TRPC_ARG_IN) != 0)
                count_to_write++;
        } else if ((args[i].flags & X3TRPC_ARG_OUT) != 0)
            count_to_write++;
    }

    bb_write_u16(&bb, count_to_write);
    if (bb_has_error(&bb))
        return -1;

    for (size_t i = 0; i < arg_count; ++i) {
        bool eligible = is_request ? ((args[i].flags & X3TRPC_ARG_IN) != 0)
                                   : ((args[i].flags & X3TRPC_ARG_OUT) != 0);
        if (!eligible)
            continue;

        if (args[i].elem_size == 0 && args[i].count > 0)
            return -1;
        if (args[i].elem_size > 0 && (size_t)args[i].count > SIZE_MAX / (size_t)args[i].elem_size)
            return -1;

        const size_t byte_len = (size_t)args[i].elem_size * (size_t)args[i].count;
        if (byte_len > 0 && !args[i].data)
            return -1;

        bb_write_u16(&bb, (uint16_t)i);
        bb_write_u16(&bb, args[i].type);
        bb_write_u32(&bb, args[i].elem_size);
        bb_write_u32(&bb, args[i].count);
        if (byte_len > 0)
            bb_write_bytes(&bb, args[i].data, byte_len);
        if (bb_has_error(&bb))
            return -1;
    }

    size_t written = bb_get_length(&bb);
    if (written > (size_t)INT_MAX)
        return -1;
    return (int)written;
}

/*
 * Deserializes arguments from wire payload with strict type, direction, bounds,
 * overflow, duplicate-index, and string NUL-termination verification.
 *
 * When pack_contiguous == false:
 * - Never overwrites caller type, elem_size, or capacity.
 * - Never overwrites caller data pointer unless allow_zero_copy_in is true AND
 *   the target slot is pure-IN (not OUT/INOUT) with data == NULL (server RX only).
 */
static int x3trpc_deserialize_args(const uint8_t* src, size_t src_len,
                                   x3trpc_arg_t* out_args, size_t max_out_args,
                                   size_t* out_count, uint32_t* out_seen_mask,
                                   bool pack_contiguous, uint16_t expected_dir,
                                   bool allow_zero_copy_in) {
    if (!src || src_len < sizeof(uint16_t))
        return -1;
    if (max_out_args > 0 && !out_args)
        return -1;

    x3t_bb_t bb;
    bb_init(&bb, (char*)src, src_len);

    const uint16_t count = bb_read_u16(&bb);
    if (bb_has_error(&bb))
        return -1;

    if (count > max_out_args || count > X3TRPC_MAX_ARGS)
        return -1;

    uint32_t seen_mask = 0;
    size_t written = 0;
    for (uint16_t i = 0; i < count; ++i) {
        const uint16_t arg_idx   = bb_read_u16(&bb);
        const uint16_t arg_type  = bb_read_u16(&bb);
        const uint32_t elem_size = bb_read_u32(&bb);
        const uint32_t elem_cnt  = bb_read_u32(&bb);
        if (bb_has_error(&bb))
            return -1;

        if (arg_type > X3TRPC_TYPE_STRUCT)
            return -1;
        if (elem_size == 0 && elem_cnt > 0)
            return -1;
        if (elem_size > 0 && (size_t)elem_cnt > SIZE_MAX / (size_t)elem_size)
            return -1;

        const size_t byte_len = (size_t)elem_size * (size_t)elem_cnt;
        if (byte_len > bb_remaining(&bb))
            return -1;

        const void* data_ptr = NULL;
        if (byte_len > 0) {
            data_ptr = bb_read_direct(&bb, byte_len);
            if (!data_ptr)
                return -1;
        }

        if (arg_type == X3TRPC_TYPE_STRING) {
            if (elem_size != 1u)
                return -1;
            if (elem_cnt > 0 && memchr(data_ptr, '\0', byte_len) == NULL)
                return -1;
        }

        if (pack_contiguous) {
            if (written >= max_out_args)
                return -1;
            out_args[written].type      = arg_type;
            out_args[written].flags     = expected_dir;
            out_args[written].elem_size = elem_size;
            out_args[written].count     = elem_cnt;
            out_args[written].capacity  = elem_cnt;
            out_args[written].data      = (void*)data_ptr;
            written++;
        } else {
            size_t target_idx = (size_t)arg_idx;
            if (target_idx >= max_out_args || target_idx >= X3TRPC_MAX_ARGS)
                return -1;
            if ((seen_mask & (1u << target_idx)) != 0)
                return -1;
            seen_mask |= (1u << target_idx);

            x3trpc_arg_t* dst = &out_args[target_idx];
            if ((dst->flags & expected_dir) == 0)
                return -1;
            if (arg_type != dst->type || elem_size != dst->elem_size)
                return -1;
            if (elem_cnt > dst->capacity)
                return -1;
            if (dst->elem_size > 0 && (size_t)dst->capacity > SIZE_MAX / (size_t)dst->elem_size)
                return -1;
            size_t cap_bytes = (size_t)dst->elem_size * (size_t)dst->capacity;
            if (byte_len > cap_bytes)
                return -1;

            if (dst->data) {
                if (byte_len > 0)
                    memcpy(dst->data, data_ptr, byte_len);
                else if (arg_type == X3TRPC_TYPE_STRING && dst->capacity > 0)
                    ((char*)dst->data)[0] = '\0';
            } else if (allow_zero_copy_in && (dst->flags & X3TRPC_ARG_OUT) == 0)
                dst->data = (void*)data_ptr;
            else if (byte_len > 0)
                return -1;

            dst->count = elem_cnt;
            written++;
        }
    }

    if (bb_has_error(&bb) || bb_remaining(&bb) != 0)
        return -1;
    if (out_seen_mask)
        *out_seen_mask = seen_mask;
    if (out_count)
        *out_count = written;
    return 0;
}

/* ========================================================================== */
/* Unified TX Geometry, Crypto/Monitor Pipeline & Transport Send              */
/* ========================================================================== */

typedef struct x3trpc_tx_geom {
    size_t headroom;
    size_t tailroom;
    size_t crc_len;
    size_t max_single_payload;
    size_t frag_chunk_cap;
    bool   valid;
} x3trpc_tx_geom_t;

static bool x3trpc_calc_tx_geom(uint32_t mtu,
                                const x3trpc_crypto_hooks_t* crypto,
                                bool enable_checksum,
                                x3trpc_tx_geom_t* out) {
    assert(out && "out must not be NULL");
    memset(out, 0, sizeof(*out));
    out->headroom = crypto ? X3T_MIN((size_t)crypto->headroom_bytes, (size_t)X3TRPC_MAX_CRYPTO_HEADROOM_BYTES) : 0u;
    out->tailroom = crypto ? X3T_MIN((size_t)crypto->tailroom_bytes, (size_t)X3TRPC_MAX_CRYPTO_TAILROOM_BYTES) : 0u;
    out->crc_len  = enable_checksum ? sizeof(uint32_t) : 0u;

    size_t single_overhead = out->headroom + out->tailroom + sizeof(x3trpc_wire_hdr_t) + out->crc_len;
    size_t frag_overhead   = single_overhead + sizeof(x3trpc_frag_hdr_t);

    if ((size_t)mtu <= frag_overhead) {
        out->valid = false;
        return false;
    }

    out->max_single_payload = (size_t)mtu - single_overhead;
    out->frag_chunk_cap     = (size_t)mtu - frag_overhead;
    out->valid              = true;
    return true;
}

/* Fail-closed TX crypto + monitor hook pipeline */
static x3trpc_result_t x3trpc_apply_tx_crypto_and_monitor(uint8_t* slab_base,
                                                          size_t headroom,
                                                          size_t plain_len,
                                                          size_t tailroom,
                                                          uint64_t session_id,
                                                          const x3t_endpoint_t* dst,
                                                          const x3trpc_crypto_hooks_t* crypto,
                                                          const x3trpc_monitor_hook_t* monitor,
                                                          size_t* out_tx_off,
                                                          size_t* out_tx_len) {
    size_t total_cap = headroom + plain_len + tailroom;
    size_t tx_off = headroom;
    size_t tx_len = plain_len;

    if (crypto && crypto->encrypt_tx) {
        size_t out_off = 0;
        size_t out_len = 0;
        int32_t crc = crypto->encrypt_tx(slab_base, headroom, plain_len, tailroom,
                                         session_id, dst, &out_off, &out_len, crypto->userptr);
        if (crc != 0)
            return X3TRPC_ERR_IO;
        if (out_off > total_cap || out_len == 0 || out_len > total_cap - out_off)
            return X3TRPC_ERR_IO;
        tx_off = out_off;
        tx_len = out_len;
    }

    if (monitor && monitor->on_tx)
        monitor->on_tx(slab_base + tx_off, tx_len, dst, monitor->userptr);

    *out_tx_off = tx_off;
    *out_tx_len = tx_len;
    return X3TRPC_OK;
}

static x3trpc_result_t x3trpc_transport_send_all(x3t_transport_t* transport,
                                                 const x3t_tx_msg_t* msgs,
                                                 size_t count,
                                                 size_t* out_msgs_sent,
                                                 size_t* out_bytes_sent) {
    size_t sent_total = 0;
    size_t bytes_total = 0;
    uint32_t retries = 0;

    while (sent_total < count) {
        int rc = x3t_transport_send_batch(transport, msgs + sent_total, count - sent_total);
        if (rc > 0) {
            size_t step = X3T_MIN((size_t)rc, count - sent_total);
            for (size_t i = 0; i < step; ++i) {
                const x3t_tx_msg_t* m = &msgs[sent_total + i];
                for (size_t v = 0; v < m->iov_count; ++v)
                    bytes_total += m->iov[v].iov_len;
            }
            sent_total += step;
            retries = 0;
        } else if (rc == X3T_ERR_WOULD_BLOCK || rc == 0) {
            if (++retries > 64u)
                break;
            if (retries < 16u)
                x3t_thread_yield();
            else
                x3t_thread_sleep_ms(1u);
        } else
            break;
    }

    if (out_msgs_sent)
        *out_msgs_sent = sent_total;
    if (out_bytes_sent)
        *out_bytes_sent = bytes_total;
    return (sent_total == count) ? X3TRPC_OK : X3TRPC_ERR_IO;
}

/* ========================================================================== */
/* Fragmentation Reassembly Engine                                            */
/* ========================================================================== */

#define X3TRPC_SERVER_MEMPOOL_CHUNK    4096u
#define X3TRPC_SERVER_MEMPOOL_COUNT    256u
#define X3TRPC_WORKER_QUEUE_CAP        128u
#define X3TRPC_MAX_BAN_ENTRIES         256u
#define X3TRPC_REPLY_CACHE_SIZE        128u
#define X3TRPC_REPLY_CACHE_TTL_MS      5000u
#define X3TRPC_MAX_SESSIONS_PER_IP     128u

#define X3TRPC_MAX_REASSEMBLY_ENTRIES  64u
#define X3TRPC_MAX_REASSEMBLY_PER_PEER 8u
#define X3TRPC_MAX_REASSEMBLY_BYTES    (32u * 1024u * 1024u)
#define X3TRPC_REASSEMBLY_TIMEOUT_MS   5000u
#define X3TRPC_MAX_FRAGMENTS_PER_MSG   2048u
#define X3TRPC_FRAG_BITMAP_WORDS       (X3TRPC_MAX_FRAGMENTS_PER_MSG / 32u)

typedef struct x3trpc_frag_range {
    uint32_t offset;
    uint32_t len;
} x3trpc_frag_range_t;

typedef struct x3trpc_reassembly_entry {
    x3t_endpoint_t       peer;
    uint64_t             session_id;
    uint32_t             call_id;
    uint16_t             version;
    uint8_t              msg_type;
    uint8_t              flags;
    uint32_t             proc_id;
    uint32_t             catalog_version;
    uint32_t             total_len;
    uint32_t             frag_count;
    uint32_t             frags_received;
    uint32_t             bytes_received;
    uint64_t             created_at_ms;
    size_t               alloc_bytes;
    uint8_t*             buffer;
    x3trpc_frag_range_t* ranges;
    uint32_t             bitmap[X3TRPC_FRAG_BITMAP_WORDS];
    bool                 active;
} x3trpc_reassembly_entry_t;

typedef struct x3trpc_reassembly_table {
    x3t_mutex_t               lock;
    size_t                    total_allocated_bytes;
    x3trpc_reassembly_entry_t entries[X3TRPC_MAX_REASSEMBLY_ENTRIES];
} x3trpc_reassembly_table_t;

static void x3trpc_reassembly_free_entry_locked(x3trpc_reassembly_table_t* tbl,
                                                x3trpc_reassembly_entry_t* e,
                                                bool keep_buffer) {
    if (!keep_buffer && e->buffer)
        free(e->buffer);
    e->buffer = NULL;
    if (e->ranges) {
        free(e->ranges);
        e->ranges = NULL;
    }
    if (tbl->total_allocated_bytes >= e->alloc_bytes)
        tbl->total_allocated_bytes -= e->alloc_bytes;
    else
        tbl->total_allocated_bytes = 0;
    e->alloc_bytes = 0;
    e->active = false;
}

static void x3trpc_reassembly_init(x3trpc_reassembly_table_t* tbl) {
    assert(tbl && "tbl must not be NULL");
    memset(tbl, 0, sizeof(*tbl));
    x3t_mutex_init(&tbl->lock);
}

static void x3trpc_reassembly_reset(x3trpc_reassembly_table_t* tbl) {
    if (!tbl)
        return;
    x3t_mutex_lock(&tbl->lock);
    for (size_t i = 0; i < X3TRPC_MAX_REASSEMBLY_ENTRIES; ++i) {
        if (tbl->entries[i].active)
            x3trpc_reassembly_free_entry_locked(tbl, &tbl->entries[i], false);
    }
    tbl->total_allocated_bytes = 0;
    x3t_mutex_unlock(&tbl->lock);
}

static void x3trpc_reassembly_cleanup(x3trpc_reassembly_table_t* tbl) {
    if (!tbl)
        return;
    x3trpc_reassembly_reset(tbl);
    x3t_mutex_destroy(&tbl->lock);
}

static uint32_t x3trpc_reassembly_purge_expired_locked(x3trpc_reassembly_table_t* tbl,
                                                       uint64_t now_ms,
                                                       uint32_t timeout_ms) {
    uint32_t expired_missing = 0;
    for (size_t i = 0; i < X3TRPC_MAX_REASSEMBLY_ENTRIES; ++i) {
        if (tbl->entries[i].active) {
            if (now_ms >= tbl->entries[i].created_at_ms &&
                (now_ms - tbl->entries[i].created_at_ms) > timeout_ms) {
                if (tbl->entries[i].frag_count > tbl->entries[i].frags_received)
                    expired_missing += (tbl->entries[i].frag_count - tbl->entries[i].frags_received);
                x3trpc_reassembly_free_entry_locked(tbl, &tbl->entries[i], false);
            }
        }
    }
    return expired_missing;
}

static uint32_t x3trpc_reassembly_purge(x3trpc_reassembly_table_t* tbl, uint64_t now_ms) {
    if (!tbl)
        return 0;
    x3t_mutex_lock(&tbl->lock);
    uint32_t expired = x3trpc_reassembly_purge_expired_locked(tbl, now_ms, X3TRPC_REASSEMBLY_TIMEOUT_MS);
    x3t_mutex_unlock(&tbl->lock);
    return expired;
}

static uint32_t x3trpc_reassembly_count_pending(x3trpc_reassembly_table_t* tbl,
                                                const x3t_endpoint_t* peer,
                                                uint64_t now_ms) {
    if (!tbl)
        return 0;
    uint32_t pending = 0;
    x3t_mutex_lock(&tbl->lock);
    x3trpc_reassembly_purge_expired_locked(tbl, now_ms, X3TRPC_REASSEMBLY_TIMEOUT_MS);
    for (size_t i = 0; i < X3TRPC_MAX_REASSEMBLY_ENTRIES; ++i) {
        if (tbl->entries[i].active) {
            if (!peer || x3t_endpoint_equal(&tbl->entries[i].peer, peer)) {
                if (tbl->entries[i].frag_count > tbl->entries[i].frags_received)
                    pending += (tbl->entries[i].frag_count - tbl->entries[i].frags_received);
            }
        }
    }
    x3t_mutex_unlock(&tbl->lock);
    return pending;
}

static int x3trpc_reassembly_process_fragment(x3trpc_reassembly_table_t* tbl,
                                              const x3t_endpoint_t* peer,
                                              const x3trpc_wire_hdr_t* hdr,
                                              const uint8_t* frag_payload,
                                              size_t frag_payload_len,
                                              uint64_t now_ms,
                                              uint8_t** out_assembled_buf,
                                              uint32_t* out_total_len,
                                              x3trpc_wire_hdr_t* out_hdr) {
    assert(tbl && peer && hdr && frag_payload && out_assembled_buf && out_total_len && out_hdr);
    if (frag_payload_len < sizeof(x3trpc_frag_hdr_t))
        return -1;

    x3trpc_frag_hdr_t f_hdr;
    x3trpc_decode_frag_hdr(&f_hdr, (const x3trpc_frag_hdr_t*)frag_payload);

    if (f_hdr.frag_count == 0 || f_hdr.frag_count > X3TRPC_MAX_FRAGMENTS_PER_MSG ||
        f_hdr.frag_idx >= f_hdr.frag_count ||
        f_hdr.total_len > (16u * 1024u * 1024u))
        return -1;

    size_t chunk_len = frag_payload_len - sizeof(x3trpc_frag_hdr_t);
    if (f_hdr.total_len > 0 && chunk_len == 0)
        return -1;
    if (f_hdr.total_len == 0 && f_hdr.frag_count > 1u)
        return -1;
    if (f_hdr.frag_offset > f_hdr.total_len || chunk_len > (size_t)(f_hdr.total_len - f_hdr.frag_offset))
        return -1;

    const uint8_t* chunk_data = frag_payload + sizeof(x3trpc_frag_hdr_t);

    x3t_mutex_lock(&tbl->lock);
    x3trpc_reassembly_purge_expired_locked(tbl, now_ms, X3TRPC_REASSEMBLY_TIMEOUT_MS);

    x3trpc_reassembly_entry_t* entry = NULL;
    size_t free_slot = (size_t)-1;
    size_t peer_slots = 0;

    for (size_t i = 0; i < X3TRPC_MAX_REASSEMBLY_ENTRIES; ++i) {
        if (tbl->entries[i].active) {
            bool same_peer = x3t_endpoint_equal(&tbl->entries[i].peer, peer);
            if (same_peer)
                peer_slots++;
            if (same_peer &&
                tbl->entries[i].call_id == hdr->call_id &&
                tbl->entries[i].session_id == hdr->session_id &&
                tbl->entries[i].msg_type == hdr->msg_type) {
                entry = &tbl->entries[i];
                break;
            }
        } else if (free_slot == (size_t)-1)
            free_slot = i;
    }

    if (entry) {
        /* Validate fragment matches existing slot metadata and allocated bounds */
        if (f_hdr.total_len != entry->total_len ||
            f_hdr.frag_count != entry->frag_count ||
            hdr->proc_id != entry->proc_id ||
            hdr->version != entry->version ||
            hdr->catalog_version != entry->catalog_version ||
            f_hdr.frag_idx >= entry->frag_count ||
            f_hdr.frag_offset > entry->total_len ||
            chunk_len > (size_t)(entry->total_len - f_hdr.frag_offset)) {
            x3t_mutex_unlock(&tbl->lock);
            return -1;
        }
    } else {
        if (free_slot == (size_t)-1 || peer_slots >= X3TRPC_MAX_REASSEMBLY_PER_PEER) {
            x3t_mutex_unlock(&tbl->lock);
            return -1;
        }

        size_t buf_bytes = (f_hdr.total_len > 0) ? (size_t)f_hdr.total_len : 1u;
        size_t rng_bytes = (size_t)f_hdr.frag_count * sizeof(x3trpc_frag_range_t);
        size_t alloc_bytes = buf_bytes + rng_bytes;
        if (alloc_bytes > X3TRPC_MAX_REASSEMBLY_BYTES ||
            alloc_bytes > X3TRPC_MAX_REASSEMBLY_BYTES - tbl->total_allocated_bytes) {
            x3t_mutex_unlock(&tbl->lock);
            return -1;
        }

        uint8_t* buf = (uint8_t*)calloc(1u, buf_bytes);
        x3trpc_frag_range_t* ranges = (x3trpc_frag_range_t*)calloc(f_hdr.frag_count, sizeof(x3trpc_frag_range_t));
        if (!buf || !ranges) {
            if (buf)
                free(buf);
            if (ranges)
                free(ranges);
            x3t_mutex_unlock(&tbl->lock);
            return -1;
        }

        entry = &tbl->entries[free_slot];
        memset(entry, 0, sizeof(*entry));
        entry->peer            = *peer;
        entry->session_id      = hdr->session_id;
        entry->call_id         = hdr->call_id;
        entry->version         = hdr->version;
        entry->msg_type        = hdr->msg_type;
        entry->flags           = (uint8_t)(hdr->flags & ~(X3TRPC_WIRE_FLAG_FRAG | X3TRPC_WIRE_FLAG_CHECKSUM));
        entry->proc_id         = hdr->proc_id;
        entry->catalog_version = hdr->catalog_version;
        entry->total_len       = f_hdr.total_len;
        entry->frag_count      = f_hdr.frag_count;
        entry->frags_received  = 0;
        entry->bytes_received  = 0;
        entry->created_at_ms   = now_ms;
        entry->alloc_bytes     = alloc_bytes;
        entry->buffer          = buf;
        entry->ranges          = ranges;
        entry->active          = true;
        tbl->total_allocated_bytes += alloc_bytes;
    }

    uint32_t word_idx = f_hdr.frag_idx / 32u;
    uint32_t bit_mask = 1u << (f_hdr.frag_idx % 32u);
    if ((entry->bitmap[word_idx] & bit_mask) != 0) {
        /* Duplicate fragment, already processed */
        x3t_mutex_unlock(&tbl->lock);
        return 0;
    }

    /* Reject overlapping fragments to guarantee exact disjoint byte coverage */
    uint32_t new_start = f_hdr.frag_offset;
    uint32_t new_end   = f_hdr.frag_offset + (uint32_t)chunk_len;
    for (uint32_t r = 0; r < entry->frags_received; ++r) {
        uint32_t ex_start = entry->ranges[r].offset;
        uint32_t ex_end   = ex_start + entry->ranges[r].len;
        if (new_start < ex_end && ex_start < new_end) {
            x3t_mutex_unlock(&tbl->lock);
            return -1;
        }
    }

    if (chunk_len > (size_t)(entry->total_len - entry->bytes_received)) {
        x3t_mutex_unlock(&tbl->lock);
        return -1;
    }

    entry->bitmap[word_idx] |= bit_mask;
    entry->ranges[entry->frags_received].offset = new_start;
    entry->ranges[entry->frags_received].len    = (uint32_t)chunk_len;
    if (chunk_len > 0)
        memcpy(entry->buffer + new_start, chunk_data, chunk_len);
    entry->bytes_received += (uint32_t)chunk_len;
    entry->frags_received++;

    if (entry->frags_received == entry->frag_count) {
        if (entry->bytes_received != entry->total_len) {
            /* Missing gap in coverage: discard corrupted message */
            x3trpc_reassembly_free_entry_locked(tbl, entry, false);
            x3t_mutex_unlock(&tbl->lock);
            return -1;
        }

        /* Message complete: reconstruct header from entry (frag-0 metadata) */
        *out_assembled_buf = entry->buffer;
        *out_total_len     = entry->total_len;

        out_hdr->magic           = X3TRPC_WIRE_MAGIC;
        out_hdr->version         = entry->version;
        out_hdr->msg_type        = entry->msg_type;
        out_hdr->flags           = entry->flags;
        out_hdr->session_id      = entry->session_id;
        out_hdr->call_id         = entry->call_id;
        out_hdr->proc_id         = entry->proc_id;
        out_hdr->catalog_version = entry->catalog_version;
        out_hdr->payload_len     = entry->total_len;

        x3trpc_reassembly_free_entry_locked(tbl, entry, true);
        x3t_mutex_unlock(&tbl->lock);
        return 1;
    }

    x3t_mutex_unlock(&tbl->lock);
    return 0;
}

/* ========================================================================== */
/* Unified Frame Builder & Fragmented Message Sender                          */
/* ========================================================================== */

static x3trpc_result_t x3trpc_build_msg_frames(const x3t_endpoint_t* dst,
                                               const x3trpc_wire_hdr_t* base_hdr,
                                               const uint8_t* payload,
                                               uint32_t payload_len,
                                               uint32_t mtu,
                                               bool enable_checksum,
                                               const x3trpc_crypto_hooks_t* crypto,
                                               const x3trpc_monitor_hook_t* monitor,
                                               uint8_t** out_raw_buf,
                                               size_t* out_raw_len,
                                               uint16_t* out_frag_count,
                                               uint32_t* inline_frag_lens,
                                               uint32_t* inline_frag_offsets,
                                               size_t inline_cap,
                                               uint32_t** out_frag_lens,
                                               uint32_t** out_frag_offsets) {
    assert(dst && base_hdr && out_raw_buf && out_raw_len && out_frag_count && out_frag_lens && out_frag_offsets);

    x3trpc_tx_geom_t geom;
    if (!x3trpc_calc_tx_geom(mtu, crypto, enable_checksum, &geom))
        return X3TRPC_ERR_INVALID_ARG;

    bool fragmented = ((size_t)payload_len > geom.max_single_payload);
    uint32_t frag_count = 1u;
    if (fragmented) {
        size_t fc = (payload_len == 0u) ? 1u : (((size_t)payload_len - 1u) / geom.frag_chunk_cap + 1u);
        if (fc > X3TRPC_MAX_FRAGMENTS_PER_MSG)
            return X3TRPC_ERR_OVERFLOW;
        frag_count = (uint32_t)fc;
    }

    size_t per_frag_plain_max = sizeof(x3trpc_wire_hdr_t) +
                                (fragmented ? (sizeof(x3trpc_frag_hdr_t) + geom.frag_chunk_cap) : (size_t)payload_len) +
                                geom.crc_len;
    size_t alloc_per_frag = geom.headroom + per_frag_plain_max + geom.tailroom;
    if (frag_count > 0 && alloc_per_frag > SIZE_MAX / (size_t)frag_count)
        return X3TRPC_ERR_OVERFLOW;
    size_t total_alloc = (size_t)frag_count * alloc_per_frag;

    uint8_t* raw_storage = (uint8_t*)malloc(total_alloc);
    if (!raw_storage)
        return X3TRPC_ERR_NO_MEM;

    uint32_t* frag_lens = inline_frag_lens;
    uint32_t* frag_offsets = inline_frag_offsets;
    bool dyn_meta = false;

    if (!frag_lens || !frag_offsets || (size_t)frag_count > inline_cap) {
        frag_lens = (uint32_t*)malloc((size_t)frag_count * sizeof(uint32_t));
        frag_offsets = (uint32_t*)malloc((size_t)frag_count * sizeof(uint32_t));
        if (!frag_lens || !frag_offsets) {
            if (frag_lens)
                free(frag_lens);
            if (frag_offsets)
                free(frag_offsets);
            free(raw_storage);
            return X3TRPC_ERR_NO_MEM;
        }
        dyn_meta = true;
    }

    for (uint32_t f = 0; f < frag_count; ++f) {
        uint8_t* frag_raw = raw_storage + (size_t)f * alloc_per_frag;
        uint8_t* p = frag_raw + geom.headroom;

        x3trpc_wire_hdr_t w_hdr = *base_hdr;
        w_hdr.flags &= (uint8_t)(0xFFu & ~(uint32_t)(X3TRPC_WIRE_FLAG_FRAG | X3TRPC_WIRE_FLAG_CHECKSUM));
        if (enable_checksum)
            w_hdr.flags |= X3TRPC_WIRE_FLAG_CHECKSUM;
        if (crypto && crypto->encrypt_tx)
            w_hdr.flags |= X3TRPC_WIRE_FLAG_CRYPTO;

        size_t plain_len = 0;
        if (!fragmented) {
            w_hdr.payload_len = payload_len + (uint32_t)geom.crc_len;
            x3trpc_encode_hdr((x3trpc_wire_hdr_t*)p, &w_hdr);
            if (payload_len > 0 && payload)
                memcpy(p + sizeof(x3trpc_wire_hdr_t), payload, payload_len);
            plain_len = sizeof(x3trpc_wire_hdr_t) + (size_t)payload_len;
        } else {
            uint32_t offset = f * (uint32_t)geom.frag_chunk_cap;
            uint32_t remain = payload_len - offset;
            uint32_t chunk_len = X3T_MIN(remain, (uint32_t)geom.frag_chunk_cap);

            x3trpc_frag_hdr_t f_hdr;
            f_hdr.frag_idx    = f;
            f_hdr.frag_count  = frag_count;
            f_hdr.total_len   = payload_len;
            f_hdr.frag_offset = offset;

            w_hdr.flags |= X3TRPC_WIRE_FLAG_FRAG;
            w_hdr.payload_len = (uint32_t)(sizeof(x3trpc_frag_hdr_t) + chunk_len + geom.crc_len);

            x3trpc_encode_hdr((x3trpc_wire_hdr_t*)p, &w_hdr);
            x3trpc_encode_frag_hdr((x3trpc_frag_hdr_t*)(p + sizeof(x3trpc_wire_hdr_t)), &f_hdr);
            if (chunk_len > 0 && payload)
                memcpy(p + sizeof(x3trpc_wire_hdr_t) + sizeof(x3trpc_frag_hdr_t), payload + offset, chunk_len);
            plain_len = sizeof(x3trpc_wire_hdr_t) + sizeof(x3trpc_frag_hdr_t) + (size_t)chunk_len;
        }

        if (enable_checksum) {
            x3t_packet_append_crc32c(p, plain_len);
            plain_len += sizeof(uint32_t);
        }

        size_t tx_off = 0;
        size_t tx_len = 0;
        x3trpc_result_t crc = x3trpc_apply_tx_crypto_and_monitor(frag_raw, geom.headroom, plain_len,
                                                                 geom.tailroom, w_hdr.session_id, dst,
                                                                 crypto, monitor, &tx_off, &tx_len);
        if (crc != X3TRPC_OK || tx_len > (size_t)mtu) {
            if (dyn_meta) {
                free(frag_lens);
                free(frag_offsets);
            }
            free(raw_storage);
            return (crc != X3TRPC_OK) ? crc : X3TRPC_ERR_OVERFLOW;
        }

        size_t abs_off = (size_t)f * alloc_per_frag + tx_off;
        if (abs_off > (size_t)UINT32_MAX || tx_len > (size_t)UINT32_MAX) {
            if (dyn_meta) {
                free(frag_lens);
                free(frag_offsets);
            }
            free(raw_storage);
            return X3TRPC_ERR_OVERFLOW;
        }
        frag_offsets[f] = (uint32_t)abs_off;
        frag_lens[f]    = (uint32_t)tx_len;
    }

    *out_raw_buf      = raw_storage;
    *out_raw_len      = total_alloc;
    *out_frag_count   = (uint16_t)frag_count;
    *out_frag_lens    = frag_lens;
    *out_frag_offsets = frag_offsets;
    return X3TRPC_OK;
}

static x3trpc_result_t x3trpc_send_prepared_frames(x3t_transport_t* transport,
                                                   const x3t_endpoint_t* dst,
                                                   const uint8_t* raw_buf,
                                                   uint16_t frag_count,
                                                   const uint32_t* frag_lens,
                                                   const uint32_t* frag_offsets,
                                                   size_t* out_bytes_sent) {
    assert(transport && dst && raw_buf && frag_lens && frag_offsets);
    x3t_iovec_t  tx_iovs[16];
    x3t_tx_msg_t tx_msgs[16];
    size_t total_bytes = 0;

    uint16_t sent = 0;
    while (sent < frag_count) {
        uint16_t batch_cnt = frag_count - sent;
        batch_cnt = X3T_MIN(batch_cnt, (uint16_t)16u);
        for (uint16_t i = 0; i < batch_cnt; ++i) {
            uint16_t idx = (uint16_t)(sent + i);
            tx_iovs[i].iov_base = raw_buf + frag_offsets[idx];
            tx_iovs[i].iov_len  = frag_lens[idx];
            tx_msgs[i].dst       = *dst;
            tx_msgs[i].iov       = &tx_iovs[i];
            tx_msgs[i].iov_count = 1;
            tx_msgs[i].flags     = 0;
        }
        size_t batch_bytes = 0;
        x3trpc_result_t rc = x3trpc_transport_send_all(transport, tx_msgs, (size_t)batch_cnt, NULL, &batch_bytes);
        total_bytes += batch_bytes;
        if (rc != X3TRPC_OK) {
            if (out_bytes_sent)
                *out_bytes_sent = total_bytes;
            return rc;
        }
        sent = (uint16_t)(sent + batch_cnt);
    }

    if (out_bytes_sent)
        *out_bytes_sent = total_bytes;
    return X3TRPC_OK;
}

static x3trpc_result_t x3trpc_send_msg_unified(x3t_transport_t* transport,
                                               const x3t_endpoint_t* dst,
                                               const x3trpc_wire_hdr_t* base_hdr,
                                               const uint8_t* payload,
                                               uint32_t payload_len,
                                               uint32_t mtu,
                                               bool enable_checksum,
                                               const x3trpc_crypto_hooks_t* crypto,
                                               const x3trpc_monitor_hook_t* monitor,
                                               size_t* out_bytes_sent) {
    uint32_t inline_lens[16];
    uint32_t inline_offs[16];
    uint8_t* raw_buf = NULL;
    size_t raw_len = 0;
    uint16_t frag_count = 0;
    uint32_t* frag_lens = NULL;
    uint32_t* frag_offs = NULL;

    x3trpc_result_t rc = x3trpc_build_msg_frames(dst, base_hdr, payload, payload_len, mtu,
                                                 enable_checksum, crypto, monitor,
                                                 &raw_buf, &raw_len, &frag_count,
                                                 inline_lens, inline_offs, X3T_COUNT(inline_lens),
                                                 &frag_lens, &frag_offs);
    if (rc != X3TRPC_OK)
        return rc;

    rc = x3trpc_send_prepared_frames(transport, dst, raw_buf, frag_count, frag_lens, frag_offs, out_bytes_sent);

    if (frag_lens && frag_lens != inline_lens)
        free(frag_lens);
    if (frag_offs && frag_offs != inline_offs)
        free(frag_offs);
    free(raw_buf);
    return rc;
}

/* ========================================================================== */
/* RPC Server Structure Layout                                                */
/* ========================================================================== */

typedef struct x3trpc_task {
    x3trpc_wire_hdr_t hdr;
    x3t_endpoint_t    peer;
    uint64_t          rx_timestamp_us;
    uint32_t          payload_len;
    uint8_t*          payload_ptr;
    uint8_t*          dyn_payload;
    uint8_t           payload_buf[X3TRPC_SERVER_MEMPOOL_CHUNK - sizeof(x3trpc_wire_hdr_t) - 128];
} x3trpc_task_t;

typedef struct x3trpc_resp_task {
    x3trpc_wire_hdr_t hdr;
    x3t_endpoint_t    peer;
    int32_t           status;
    uint32_t          payload_len;
    uint8_t*          payload_ptr;
    uint8_t*          dyn_payload;
    uint8_t           payload_buf[X3TRPC_SERVER_MEMPOOL_CHUNK - sizeof(x3trpc_wire_hdr_t) - 128];
} x3trpc_resp_task_t;

typedef struct x3trpc_worker {
    x3trpc_server_t*   server;
    uint32_t           worker_id;
    x3t_thread_t*      thread;
    x3t_mempool_t*     work_pool;
    x3t_spsc_queue_t*  hi_q;
    x3t_spsc_queue_t*  norm_q;
    x3t_spsc_queue_t*      tx_q;
    x3trpc_aligned_buf4k_t out_buffers[X3TRPC_MAX_ARGS];
    X3TRPC_ATOMIC_BOOL     running;
} x3trpc_worker_t;

typedef struct x3trpc_session {
    uint64_t              session_id;
    x3t_endpoint_t        peer;
    uint64_t              connected_at_ms;
    uint64_t              last_activity_ms;
    x3trpc_ping_info_t    ping;
    x3trpc_rate_tracker_t rate;
    bool                  rtt_initialized;
    bool                  authenticated;
    bool                  active;
} x3trpc_session_t;

typedef struct x3trpc_ban_entry {
    x3t_endpoint_t peer;
    uint32_t       fail_count;
    uint64_t       last_fail_ms;
    uint64_t       ban_until_ms;
    bool           active;
} x3trpc_ban_entry_t;

typedef struct x3trpc_reply_cache_entry {
    x3t_endpoint_t peer;
    uint64_t       session_id;
    uint32_t       proc_id;
    uint32_t       call_id;
    uint64_t       created_at_ms;
    uint32_t       wire_len;
    uint8_t        wire[X3TRPC_SERVER_MEMPOOL_CHUNK];
    bool           valid;
} x3trpc_reply_cache_entry_t;

typedef struct x3trpc_push_target {
    x3t_endpoint_t peer;
    uint64_t       session_id;
} x3trpc_push_target_t;

/*
 * Server lock hierarchy (ALWAYS acquire in this strict order):
 *   1. reg_mutex
 *   2. session_mutex
 *   3. reply_cache_mutex
 *   4. cfg_mutex
 *   5. rate_mutex
 *   6. reassembly_tbl.lock
 */
struct x3trpc_server {
    x3trpc_server_config_t cfg;
    char                   auth_secret_buf[X3TRPC_MAX_AUTH_SECRET_LEN];
    bool                   has_auth_secret;
    x3t_mutex_t            cfg_mutex;

    x3t_transport_t*       transport;
    x3t_endpoint_t         bound_ep;
    x3t_thread_t*          io_thread;
    X3TRPC_ATOMIC_BOOL     running;
    X3TRPC_ATOMIC_BOOL     stopped;

    /* Workers */
    x3trpc_worker_t*       workers;
    uint32_t               worker_count;
    uint32_t               next_worker_rr;

    /* Procedure Registry */
    x3t_mutex_t            reg_mutex;
    x3trpc_proc_desc_t     procs[X3TRPC_MAX_PROCEDURES];
    proc_argd_t            proc_args_storage[X3TRPC_MAX_PROCEDURES][X3TRPC_MAX_ARGS];
    char                   proc_names_storage[X3TRPC_MAX_PROCEDURES][X3TRPC_MAX_NAME_LEN];
    uint32_t               proc_ids[X3TRPC_MAX_PROCEDURES];
    uint32_t               proc_count;
    uint32_t               next_user_proc_id;
    uint32_t               catalog_version;
    X3TRPC_ATOMIC_U32      pending_catalog_push_ver;
    uint32_t               last_catalog_push_ver;

    /* Sessions & Ban Table */
    x3t_mutex_t            session_mutex;
    x3trpc_session_t       sessions[X3TRPC_MAX_SESSIONS];
    uint64_t               next_session_reap_ms;
    x3trpc_ban_entry_t     ban_table[X3TRPC_MAX_BAN_ENTRIES];

    /* Idempotency Reply Cache for UDP duplicate request suppression */
    x3t_mutex_t                reply_cache_mutex;
    x3trpc_reply_cache_entry_t reply_cache[X3TRPC_REPLY_CACHE_SIZE];
    uint32_t                   reply_cache_head;

    /* Reassembly Table for incoming fragmented requests */
    x3trpc_reassembly_table_t reassembly_tbl;

    /* Dedicated I/O worker scratch buffers (offloaded from thread stack) */
    uint8_t                io_tx_wire_bufs[32][X3TRPC_SERVER_MEMPOOL_CHUNK];
    uint8_t                io_resp_buf[X3TRPC_SERVER_MEMPOOL_CHUNK];
    uint8_t                io_cache_tx_buf[X3TRPC_SERVER_MEMPOOL_CHUNK];
    x3trpc_push_target_t   push_targets[X3TRPC_MAX_SESSIONS];

    /* Stats & Telemetry */
    x3trpc_server_stats_t  stats;
    x3t_mutex_t            rate_mutex;
    x3trpc_rate_tracker_t  rate;
};

/* Forward declarations */
static void x3trpc_server_io_worker(void* arg);
static void x3trpc_server_exec_worker(void* arg);

/* ========================================================================== */
/* Server Reply Cache & Session Management                                    */
/* ========================================================================== */

static void x3trpc_server_invalidate_reply_cache(x3trpc_server_t* s, uint64_t sid) {
    x3t_mutex_lock(&s->reply_cache_mutex);
    for (size_t i = 0; i < X3T_COUNT(s->reply_cache); ++i) {
        if (s->reply_cache[i].valid && (sid == 0 || s->reply_cache[i].session_id == sid)) {
            s->reply_cache[i].valid = false;
            s->reply_cache[i].wire_len = 0;
        }
    }
    x3t_mutex_unlock(&s->reply_cache_mutex);
}

static bool x3trpc_server_lookup_reply_cache(x3trpc_server_t* s,
                                             const x3t_endpoint_t* peer,
                                             uint64_t sid,
                                             uint32_t proc_id,
                                             uint32_t call_id,
                                             uint64_t now_ms,
                                             uint8_t* out_wire,
                                             size_t out_cap,
                                             size_t* out_len) {
    bool found = false;
    x3t_mutex_lock(&s->reply_cache_mutex);
    for (size_t i = 0; i < X3T_COUNT(s->reply_cache); ++i) {
        x3trpc_reply_cache_entry_t* e = &s->reply_cache[i];
        if (!e->valid)
            continue;
        if (now_ms < e->created_at_ms || (now_ms - e->created_at_ms) > X3TRPC_REPLY_CACHE_TTL_MS) {
            e->valid = false;
            e->wire_len = 0;
            continue;
        }
        if (e->session_id == sid &&
            e->proc_id == proc_id &&
            e->call_id == call_id &&
            e->wire_len > 0 &&
            e->wire_len <= out_cap &&
            x3t_endpoint_equal(&e->peer, peer)) {
            memcpy(out_wire, e->wire, e->wire_len);
            *out_len = e->wire_len;
            found = true;
            break;
        }
    }
    x3t_mutex_unlock(&s->reply_cache_mutex);
    return found;
}

static void x3trpc_server_store_reply_cache(x3trpc_server_t* s,
                                            const x3t_endpoint_t* peer,
                                            uint64_t sid,
                                            uint32_t proc_id,
                                            uint32_t call_id,
                                            const uint8_t* wire,
                                            size_t wire_len,
                                            uint64_t now_ms) {
    if (sid == 0 || call_id == 0 || proc_id == X3TRPC_SVC_AUTH ||
        !wire || wire_len == 0 || wire_len > sizeof(s->reply_cache[0].wire))
        return;

    x3t_mutex_lock(&s->reply_cache_mutex);
    size_t slot = (size_t)-1;
    for (size_t i = 0; i < X3T_COUNT(s->reply_cache); ++i) {
        x3trpc_reply_cache_entry_t* e = &s->reply_cache[i];
        if (e->valid &&
            e->session_id == sid &&
            e->proc_id == proc_id &&
            e->call_id == call_id &&
            x3t_endpoint_equal(&e->peer, peer)) {
            slot = i;
            break;
        }
    }
    if (slot == (size_t)-1)
        slot = (size_t)((s->reply_cache_head++) % (uint32_t)X3T_COUNT(s->reply_cache));

    x3trpc_reply_cache_entry_t* dst = &s->reply_cache[slot];
    dst->peer          = *peer;
    dst->session_id    = sid;
    dst->proc_id       = proc_id;
    dst->call_id       = call_id;
    dst->created_at_ms = now_ms;
    dst->wire_len      = (uint32_t)wire_len;
    memcpy(dst->wire, wire, wire_len);
    dst->valid         = true;
    x3t_mutex_unlock(&s->reply_cache_mutex);
}

static bool x3trpc_same_ip_only(const x3t_endpoint_t* a, const x3t_endpoint_t* b) {
    if (!a || !b || a->type != b->type)
        return false;
    switch (a->type) {
        case X3T_EP_IPV4:
            return (a->addr.ipv4.ip == b->addr.ipv4.ip);
        case X3T_EP_IPV6:
            return (memcmp(a->addr.ipv6.ip, b->addr.ipv6.ip, 16u) == 0);
        default:
            return x3t_endpoint_equal(a, b);
    }
}

/* O(1) Session Lookup by Direct 12-bit Slot Index + 52-bit CSPRNG Token & Peer Verification */
static x3trpc_session_t* x3trpc_server_find_session(x3trpc_server_t* s, uint64_t sid, const x3t_endpoint_t* peer) {
    if (sid == 0)
        return NULL;

    uint32_t low = (uint32_t)(sid & 0xFFFu);
    if (low == 0 || low > X3T_COUNT(s->sessions))
        return NULL;

    uint32_t slot_idx = low - 1u;
    x3trpc_session_t* sess = &s->sessions[slot_idx];
    if (!sess->active || sess->session_id != sid)
        return NULL;

    const uint64_t now = x3t_time_ms();
    if (s->cfg.session_timeout_ms > 0 && now >= sess->last_activity_ms &&
        (now - sess->last_activity_ms > s->cfg.session_timeout_ms)) {
        uint64_t expired_sid = sess->session_id;
        sess->active = false;
        sess->authenticated = false;
        if (s->stats.active_sessions > 0)
            s->stats.active_sessions--;
        x3trpc_server_invalidate_reply_cache(s, expired_sid);
        return NULL;
    }

    if (peer && !x3t_endpoint_equal(&sess->peer, peer))
        return NULL; /* Peer mismatch: session hijacking attempt */

    return sess;
}

static void x3trpc_server_reap_sessions_locked(x3trpc_server_t* s, uint64_t now_ms) {
    if (s->cfg.session_timeout_ms == 0)
        return;

    for (size_t i = 0; i < X3T_COUNT(s->sessions); ++i) {
        if (s->sessions[i].active && now_ms >= s->sessions[i].last_activity_ms &&
            (now_ms - s->sessions[i].last_activity_ms > s->cfg.session_timeout_ms)) {
            uint64_t expired_sid = s->sessions[i].session_id;
            s->sessions[i].active = false;
            s->sessions[i].authenticated = false;
            if (s->stats.active_sessions > 0)
                s->stats.active_sessions--;
            x3trpc_server_invalidate_reply_cache(s, expired_sid);
        }
    }
}

static x3trpc_session_t* x3trpc_server_alloc_session(x3trpc_server_t* s, const x3t_endpoint_t* peer) {
    const uint64_t now = x3t_time_ms();
    x3trpc_server_reap_sessions_locked(s, now);

    /* Enforce per-IP session cap to prevent single-source session table exhaustion */
    size_t same_ip_cnt = 0;
    size_t free_slot = (size_t)-1;
    for (size_t i = 0; i < X3T_COUNT(s->sessions); ++i) {
        if (s->sessions[i].active) {
            if (x3trpc_same_ip_only(&s->sessions[i].peer, peer))
                same_ip_cnt++;
        } else if (free_slot == (size_t)-1)
            free_slot = i;
    }
    if (free_slot == (size_t)-1 || same_ip_cnt >= X3TRPC_MAX_SESSIONS_PER_IP)
        return NULL;

    uint64_t rnd = x3trpc_csprng_u64();
    uint64_t high52 = rnd & 0x000FFFFFFFFFFFFFULL;
    if (high52 == 0)
        high52 = 1ULL;
    uint64_t new_sid = (high52 << 12u) | (uint64_t)(free_slot + 1u);
    if (new_sid == s->sessions[free_slot].session_id) {
        uint64_t alt = high52 ^ 1ULL;
        if (alt == 0)
            alt = 2ULL;
        new_sid = (alt << 12u) | (uint64_t)(free_slot + 1u);
    }

    x3trpc_session_t* sess = &s->sessions[free_slot];
    sess->session_id       = new_sid;
    sess->peer             = *peer;
    sess->connected_at_ms  = now;
    sess->last_activity_ms = now;
    memset(&sess->ping, 0, sizeof(sess->ping));
    sess->ping.rto_ms      = 1000u;
    memset(&sess->rate, 0, sizeof(sess->rate));
    sess->rate.window_start_ms = now;
    sess->rtt_initialized  = false;
    sess->authenticated    = false;
    sess->active           = true;
    s->stats.active_sessions++;
    return sess;
}

/* ========================================================================== */
/* Server Ban Table (TTL Expiry, LRU Eviction, IP-Only Mode, Backoff)         */
/* ========================================================================== */

static bool x3trpc_ban_peer_matches(const x3trpc_ban_policy_t* bp,
                                    const x3t_endpoint_t* a,
                                    const x3t_endpoint_t* b) {
    if (bp->ban_by_ip_only)
        return x3trpc_same_ip_only(a, b);
    return x3t_endpoint_equal(a, b);
}

static uint64_t x3trpc_ban_decay_window_ms(const x3trpc_ban_policy_t* bp) {
    if (bp->decay_window_ms > 0)
        return bp->decay_window_ms;
    uint64_t max_b = (bp->max_ban_ms > 0) ? (uint64_t)bp->max_ban_ms : 60000ULL;
    return X3T_MAX(max_b, 60000ULL);
}

static bool x3trpc_server_is_banned_locked(x3trpc_server_t* s, const x3t_endpoint_t* peer, uint64_t now) {
    const x3trpc_ban_policy_t* bp = &s->cfg.ban_policy;
    if (!bp->enabled)
        return false;

    const uint64_t decay_ms = x3trpc_ban_decay_window_ms(bp);
    for (size_t i = 0; i < X3T_COUNT(s->ban_table); ++i) {
        x3trpc_ban_entry_t* e = &s->ban_table[i];
        if (!e->active)
            continue;
        if (!x3trpc_ban_peer_matches(bp, &e->peer, peer))
            continue;

        if (e->ban_until_ms > 0) {
            if (now < e->ban_until_ms)
                return true;
            /* Ban expired: lift active ban but retain fail_count until decay window */
            e->ban_until_ms = 0;
        }
        if (now >= e->last_fail_ms && (now - e->last_fail_ms) >= decay_ms) {
            e->fail_count = 0;
            e->active = false;
        }
        return false;
    }
    return false;
}

static void x3trpc_server_clear_ban_locked(x3trpc_server_t* s, const x3t_endpoint_t* peer) {
    const x3trpc_ban_policy_t* bp = &s->cfg.ban_policy;
    for (size_t i = 0; i < X3T_COUNT(s->ban_table); ++i) {
        if (s->ban_table[i].active && x3trpc_ban_peer_matches(bp, &s->ban_table[i].peer, peer)) {
            s->ban_table[i].active = false;
            s->ban_table[i].fail_count = 0;
            s->ban_table[i].ban_until_ms = 0;
        }
    }
}

static void x3trpc_server_record_auth_fail_locked(x3trpc_server_t* s, const x3t_endpoint_t* peer, uint64_t now) {
    s->stats.total_auth_failures++;
    const x3trpc_ban_policy_t* bp = &s->cfg.ban_policy;
    if (!bp->enabled)
        return;

    const uint64_t decay_ms = x3trpc_ban_decay_window_ms(bp);
    x3trpc_ban_entry_t* target = NULL;
    size_t free_slot = (size_t)-1;
    size_t lru_unbanned = (size_t)-1;
    uint64_t lru_unbanned_ts = UINT64_MAX;
    size_t lru_any = (size_t)-1;
    uint64_t lru_any_ts = UINT64_MAX;

    for (size_t i = 0; i < X3T_COUNT(s->ban_table); ++i) {
        x3trpc_ban_entry_t* e = &s->ban_table[i];
        if (e->active) {
            if (e->ban_until_ms > 0 && now >= e->ban_until_ms)
                e->ban_until_ms = 0;
            if (e->ban_until_ms == 0 && now >= e->last_fail_ms && (now - e->last_fail_ms) >= decay_ms) {
                e->active = false;
                e->fail_count = 0;
            }
        }

        if (!e->active) {
            if (free_slot == (size_t)-1)
                free_slot = i;
            continue;
        }

        if (x3trpc_ban_peer_matches(bp, &e->peer, peer)) {
            target = e;
            break;
        }

        if (e->ban_until_ms == 0 && e->last_fail_ms < lru_unbanned_ts) {
            lru_unbanned_ts = e->last_fail_ms;
            lru_unbanned = i;
        }
        if (e->last_fail_ms < lru_any_ts) {
            lru_any_ts = e->last_fail_ms;
            lru_any = i;
        }
    }

    if (!target) {
        size_t use_slot = free_slot;
        if (use_slot == (size_t)-1)
            use_slot = (lru_unbanned != (size_t)-1) ? lru_unbanned : lru_any;
        if (use_slot == (size_t)-1)
            return;
        target = &s->ban_table[use_slot];
        target->peer         = *peer;
        target->fail_count   = 0;
        target->last_fail_ms = now;
        target->ban_until_ms = 0;
        target->active       = true;
    }

    target->fail_count++;
    target->last_fail_ms = now;
    if (target->fail_count > bp->max_free_failures) {
        uint64_t init_ban = (bp->initial_ban_ms > 0) ? (uint64_t)bp->initial_ban_ms : 1000ULL;
        uint64_t max_ban  = (bp->max_ban_ms > 0) ? (uint64_t)bp->max_ban_ms : X3T_MAX(init_ban, 60000ULL);
        uint64_t mult     = (bp->backoff_factor > 0) ? (uint64_t)bp->backoff_factor : 2ULL;
        uint32_t exp_cnt  = target->fail_count - bp->max_free_failures - 1u;

        uint64_t ban_dur = init_ban;
        for (uint32_t e = 0; e < exp_cnt && e < 32u; ++e) {
            if (ban_dur >= max_ban) {
                ban_dur = max_ban;
                break;
            }
            if (ban_dur > max_ban / mult) {
                ban_dur = max_ban;
                break;
            }
            ban_dur *= mult;
        }
        ban_dur = X3T_MIN(ban_dur, max_ban);
        target->ban_until_ms = now + ban_dur;
    }
}

/* ========================================================================== */
/* Procedure Registry & Catalog Serialization                                 */
/* ========================================================================== */

static const x3trpc_proc_desc_t* x3trpc_server_find_proc_locked(x3trpc_server_t* s, uint32_t proc_id) {
    for (size_t i = 0; i < s->proc_count; ++i) {
        if (s->proc_ids[i] == proc_id)
            return &s->procs[i];
    }
    return NULL;
}

static size_t x3trpc_calc_catalog_size_locked(const x3trpc_server_t* s) {
    size_t sz = sizeof(uint16_t);
    for (size_t i = 0; i < s->proc_count; ++i) {
        const char* name = s->procs[i].name ? s->procs[i].name : "";
        size_t nlen = x3trpc_strnlen(name, X3TRPC_MAX_NAME_LEN - 1u);
        sz += sizeof(uint32_t) * 3u + sizeof(uint16_t) + nlen + sizeof(uint16_t);
        sz += s->procs[i].arg_count * (sizeof(uint16_t) * 2u + sizeof(uint32_t) * 2u);
    }
    return sz;
}

static bool x3trpc_serialize_catalog_locked(const x3trpc_server_t* s, uint8_t* dst, size_t dst_cap, size_t* out_len) {
    x3t_bb_t bb;
    bb_init(&bb, (char*)dst, dst_cap);
    bb_write_u16(&bb, (uint16_t)s->proc_count);

    for (size_t i = 0; i < s->proc_count; ++i) {
        bb_write_u32(&bb, s->proc_ids[i]);
        bb_write_u32(&bb, s->procs[i].flags);
        bb_write_u32(&bb, s->procs[i].max_exec_time_us);
        const char* name = s->procs[i].name ? s->procs[i].name : "";
        uint16_t nlen = (uint16_t)x3trpc_strnlen(name, X3TRPC_MAX_NAME_LEN - 1u);
        bb_write_u16(&bb, nlen);
        if (nlen > 0)
            bb_write_bytes(&bb, name, nlen);
        bb_write_u16(&bb, (uint16_t)s->procs[i].arg_count);

        for (size_t a = 0; a < s->procs[i].arg_count; ++a) {
            const proc_argd_t* ad = &s->procs[i].args[a];
            bb_write_u16(&bb, ad->type);
            bb_write_u16(&bb, ad->flags);
            bb_write_u32(&bb, ad->elem_size);
            bb_write_u32(&bb, ad->count);
        }
        if (bb_has_error(&bb))
            return false;
    }

    if (bb_has_error(&bb))
        return false;
    *out_len = bb_get_length(&bb);
    return true;
}

/* Flush pending CATALOG_PUSH exclusively on the server I/O thread */
static void x3trpc_server_flush_catalog_push(x3trpc_server_t* s,
                                             const x3trpc_crypto_hooks_t* crypto,
                                             const x3trpc_monitor_hook_t* monitor,
                                             bool enable_checksum) {
    if (!X3TRPC_ATOMIC_LOAD_B(s->running) || !s->transport)
        return;

    x3t_mutex_lock(&s->reg_mutex);
    uint32_t push_ver = s->catalog_version;
    size_t cat_cap = x3trpc_calc_catalog_size_locked(s);
    uint8_t* cat_buf = (uint8_t*)malloc(cat_cap ? cat_cap : 1u);
    size_t cat_len = 0;
    bool ser_ok = false;
    if (cat_buf)
        ser_ok = x3trpc_serialize_catalog_locked(s, cat_buf, cat_cap, &cat_len);
    x3t_mutex_unlock(&s->reg_mutex);

    s->last_catalog_push_ver = push_ver;
    if (!cat_buf || !ser_ok || cat_len > (size_t)UINT32_MAX) {
        if (cat_buf)
            free(cat_buf);
        return;
    }

    /* Snapshot authenticated targets under session_mutex, then release before TX */
    size_t target_cnt = 0;
    x3t_mutex_lock(&s->session_mutex);
    for (size_t i = 0; i < X3T_COUNT(s->sessions); ++i) {
        if (s->sessions[i].active && s->sessions[i].authenticated) {
            s->push_targets[target_cnt].peer       = s->sessions[i].peer;
            s->push_targets[target_cnt].session_id = s->sessions[i].session_id;
            target_cnt++;
        }
    }
    x3t_mutex_unlock(&s->session_mutex);

    uint32_t mtu = x3trpc_get_transport_mtu(s->transport);
    uint64_t now_ms = x3t_time_ms();

    for (size_t i = 0; i < target_cnt; ++i) {
        x3trpc_wire_hdr_t push_hdr;
        memset(&push_hdr, 0, sizeof(push_hdr));
        push_hdr.magic           = X3TRPC_WIRE_MAGIC;
        push_hdr.version         = X3TRPC_WIRE_VERSION;
        push_hdr.msg_type        = X3TRPC_MSG_CATALOG_PUSH;
        push_hdr.flags           = 0;
        push_hdr.session_id      = s->push_targets[i].session_id;
        push_hdr.call_id         = push_ver;
        push_hdr.proc_id         = 0;
        push_hdr.catalog_version = push_ver;
        push_hdr.payload_len     = (uint32_t)cat_len;

        size_t sent_bytes = 0;
        x3trpc_result_t rc = x3trpc_send_msg_unified(s->transport, &s->push_targets[i].peer,
                                                     &push_hdr, cat_buf, (uint32_t)cat_len, mtu,
                                                     enable_checksum, crypto, monitor, &sent_bytes);
        if (rc == X3TRPC_OK && sent_bytes > 0) {
            x3t_mutex_lock(&s->rate_mutex);
            x3trpc_rate_tracker_add_tx(&s->rate, sent_bytes, now_ms);
            x3t_mutex_unlock(&s->rate_mutex);

            x3t_mutex_lock(&s->session_mutex);
            x3trpc_session_t* ts = x3trpc_server_find_session(s, s->push_targets[i].session_id,
                                                              &s->push_targets[i].peer);
            if (ts)
                x3trpc_rate_tracker_add_tx(&ts->rate, sent_bytes, now_ms);
            x3t_mutex_unlock(&s->session_mutex);
        }
    }

    free(cat_buf);
}

/* ========================================================================== */
/* Built-in Service Procedure Handlers                                        */
/* ========================================================================== */

static int32_t x3trpc_svc_auth_handler(x3trpc_server_t* server,
                                       const x3trpc_call_info_t* call,
                                       x3trpc_arg_t* args,
                                       size_t arg_count,
                                       void* userptr,
                                       void* ctxptr) {
    (void)userptr; (void)ctxptr;
    if (arg_count < 2 || !args[1].data ||
        args[1].elem_size != sizeof(uint64_t) || args[1].capacity < 1u)
        return X3TRPC_ERR_INVALID_ARG;

    const char* token = (args[0].data && args[0].count > 0 && args[0].elem_size == 1u)
                            ? (const char*)args[0].data : "";

    /* Copy secret snapshot safely under cfg_mutex (lock order: session_mutex -> cfg_mutex) */
    char expected_secret[X3TRPC_MAX_AUTH_SECRET_LEN];
    bool require_auth = false;

    const uint64_t now = x3t_time_ms();
    x3t_mutex_lock(&server->session_mutex);

    /* Re-verify ban inside worker to defeat queued burst bypass */
    if (x3trpc_server_is_banned_locked(server, &call->peer, now)) {
        server->stats.total_banned_drops++;
        x3t_mutex_unlock(&server->session_mutex);
        return X3TRPC_ERR_BANNED;
    }

    x3t_mutex_lock(&server->cfg_mutex);
    require_auth = server->has_auth_secret;
    memcpy(expected_secret, server->auth_secret_buf, sizeof(expected_secret));
    x3t_mutex_unlock(&server->cfg_mutex);

    bool allowed = true;
    if (require_auth) {
        if (expected_secret[0] == '\0')
            allowed = false; /* Fail-closed if secret somehow empty */
        else
            allowed = x3trpc_secure_streq(token, expected_secret);
    }
    x3trpc_secure_zero(expected_secret, sizeof(expected_secret));

    if (!allowed) {
        x3trpc_server_record_auth_fail_locked(server, &call->peer, now);
        x3t_mutex_unlock(&server->session_mutex);
        return X3TRPC_ERR_AUTH_FAILED;
    }

    x3trpc_session_t* sess = NULL;
    if (call->session_id != 0)
        sess = x3trpc_server_find_session(server, call->session_id, &call->peer);
    else {
        /* Fresh auth (session_id == 0): retire any stale session from same peer and rotate ID */
        for (size_t i = 0; i < X3T_COUNT(server->sessions); ++i) {
            if (server->sessions[i].active &&
                x3t_endpoint_equal(&server->sessions[i].peer, &call->peer)) {
                uint64_t old_sid = server->sessions[i].session_id;
                server->sessions[i].active = false;
                server->sessions[i].authenticated = false;
                if (server->stats.active_sessions > 0)
                    server->stats.active_sessions--;
                x3trpc_server_invalidate_reply_cache(server, old_sid);
            }
        }
    }

    if (!sess)
        sess = x3trpc_server_alloc_session(server, &call->peer);
    if (!sess) {
        x3t_mutex_unlock(&server->session_mutex);
        return X3TRPC_ERR_OVERFLOW;
    }

    sess->authenticated    = true;
    sess->last_activity_ms = now;
    uint64_t assigned_sid  = sess->session_id;
    x3trpc_server_clear_ban_locked(server, &call->peer);
    x3t_mutex_unlock(&server->session_mutex);

    *(uint64_t*)args[1].data = assigned_sid;
    args[1].count = 1u;
    return X3TRPC_OK;
}

static int32_t x3trpc_svc_get_catalog_handler(x3trpc_server_t* server,
                                              const x3trpc_call_info_t* call,
                                              x3trpc_arg_t* args,
                                              size_t arg_count,
                                              void* userptr,
                                              void* ctxptr) {
    (void)call; (void)userptr; (void)ctxptr;
    if (arg_count < 1 || !args[0].data || args[0].elem_size != 1u || args[0].capacity == 0)
        return X3TRPC_ERR_INVALID_ARG;

    x3t_mutex_lock(&server->reg_mutex);
    size_t cat_len = 0;
    bool ok = x3trpc_serialize_catalog_locked(server, (uint8_t*)args[0].data, (size_t)args[0].capacity, &cat_len);
    x3t_mutex_unlock(&server->reg_mutex);

    if (!ok || cat_len > (size_t)args[0].capacity)
        return X3TRPC_ERR_OVERFLOW;

    args[0].count = (uint32_t)cat_len;
    return X3TRPC_OK;
}

static int32_t x3trpc_svc_heartbeat_handler(x3trpc_server_t* server,
                                            const x3trpc_call_info_t* call,
                                            x3trpc_arg_t* args,
                                            size_t arg_count,
                                            void* userptr,
                                            void* ctxptr) {
    (void)args; (void)arg_count; (void)userptr; (void)ctxptr;
    x3t_mutex_lock(&server->session_mutex);
    x3trpc_session_t* sess = x3trpc_server_find_session(server, call->session_id, &call->peer);
    if (sess)
        sess->last_activity_ms = x3t_time_ms();
    x3t_mutex_unlock(&server->session_mutex);
    return X3TRPC_OK;
}

static int32_t x3trpc_svc_disconnect_handler(x3trpc_server_t* server,
                                             const x3trpc_call_info_t* call,
                                             x3trpc_arg_t* args,
                                             size_t arg_count,
                                             void* userptr,
                                             void* ctxptr) {
    (void)args; (void)arg_count; (void)userptr; (void)ctxptr;
    x3t_mutex_lock(&server->session_mutex);
    x3trpc_session_t* sess = x3trpc_server_find_session(server, call->session_id, &call->peer);
    if (sess) {
        uint64_t sid = sess->session_id;
        sess->active = false;
        sess->authenticated = false;
        if (server->stats.active_sessions > 0)
            server->stats.active_sessions--;
        x3trpc_server_invalidate_reply_cache(server, sid);
    }
    x3t_mutex_unlock(&server->session_mutex);
    return X3TRPC_OK;
}

/* ========================================================================== */
/* Server Lifecycle & Registration                                            */
/* ========================================================================== */

static uint64_t x3trpc_calc_reap_interval_ms(uint32_t session_timeout_ms) {
    if (session_timeout_ms == 0)
        return 1000ULL;
    uint32_t interval = session_timeout_ms / 4u;
    return (uint64_t)X3T_CLAMP(interval, 50u, 1000u);
}

x3trpc_result_t x3trpc_server_create(x3trpc_server_t** out_server,
                                     const x3trpc_server_config_t* config) {
    assert(out_server && "out_server must not be NULL (contract violation)");

    x3trpc_server_t* s = (x3trpc_server_t*)calloc(1u, sizeof(x3trpc_server_t));
    if (!s)
        return X3TRPC_ERR_NO_MEM;

    x3t_mutex_init(&s->cfg_mutex);
    x3t_mutex_init(&s->reg_mutex);
    x3t_mutex_init(&s->session_mutex);
    x3t_mutex_init(&s->reply_cache_mutex);
    x3t_mutex_init(&s->rate_mutex);
    x3trpc_reassembly_init(&s->reassembly_tbl);

    if (config) {
        s->cfg = *config;
        if (s->cfg.ban_policy.enabled) {
            if (s->cfg.ban_policy.initial_ban_ms == 0)
                s->cfg.ban_policy.initial_ban_ms = 1000u;
            if (s->cfg.ban_policy.max_ban_ms == 0)
                s->cfg.ban_policy.max_ban_ms = X3T_MAX(s->cfg.ban_policy.initial_ban_ms, 60000u);
            if (s->cfg.ban_policy.backoff_factor == 0)
                s->cfg.ban_policy.backoff_factor = 2u;
        }
    } else {
        s->cfg.heartbeat_ms                 = X3TRPC_DEFAULT_HEARTBEAT_MS;
        s->cfg.session_timeout_ms           = X3TRPC_DEFAULT_SESSION_TIMEOUT_MS;
        s->cfg.ban_policy.enabled           = true;
        s->cfg.ban_policy.max_free_failures = 3u;
        s->cfg.ban_policy.initial_ban_ms    = 1000u;
        s->cfg.ban_policy.max_ban_ms        = 3600000u;
        s->cfg.ban_policy.backoff_factor    = 2u;
        s->cfg.ban_policy.silent_drop       = true;
        s->cfg.ban_policy.decay_window_ms   = 60000u;
        s->cfg.ban_policy.ban_by_ip_only    = true;
    }

    /* Validate and copy auth secret (fail-closed on empty string "") */
    x3trpc_result_t s_rc = x3trpc_copy_auth_secret(s->auth_secret_buf, &s->has_auth_secret,
                                                   s->cfg.auth_secret, 0u, true);
    if (s_rc != X3TRPC_OK) {
        x3trpc_server_destroy(s);
        return s_rc;
    }
    s->cfg.auth_secret = s->has_auth_secret ? s->auth_secret_buf : NULL;
    x3trpc_sanitize_crypto_hooks(&s->cfg.crypto_hooks);

    if (!s->cfg.transport_ops)
        s->cfg.transport_ops = &x3t_transport_udp_ops;
    if (s->cfg.heartbeat_ms == 0)
        s->cfg.heartbeat_ms = X3TRPC_DEFAULT_HEARTBEAT_MS;
    if (s->cfg.session_timeout_ms == 0)
        s->cfg.session_timeout_ms = X3TRPC_DEFAULT_SESSION_TIMEOUT_MS;
    s->next_session_reap_ms = x3t_time_ms() + x3trpc_calc_reap_interval_ms(s->cfg.session_timeout_ms);

    if (s->cfg.worker_count == 0) {
        uint32_t cores = x3t_hardware_concurrency();
        s->cfg.worker_count = (cores > 1u) ? X3T_MIN(cores, 16u) : 2u;
    }
    s->worker_count = s->cfg.worker_count;

    s->next_user_proc_id = 1u;
    s->catalog_version   = 1u;
    s->last_catalog_push_ver = 1u;
    X3TRPC_ATOMIC_STORE_U32(s->pending_catalog_push_ver, 1u);

    s->workers = (x3trpc_worker_t*)calloc(s->worker_count, sizeof(x3trpc_worker_t));
    if (!s->workers) {
        x3trpc_server_destroy(s);
        return X3TRPC_ERR_NO_MEM;
    }

    for (uint32_t i = 0; i < s->worker_count; ++i) {
        s->workers[i].server    = s;
        s->workers[i].worker_id = i;
        s->workers[i].work_pool = x3t_mempool_create(X3TRPC_SERVER_MEMPOOL_CHUNK,
                                                     X3TRPC_SERVER_MEMPOOL_COUNT,
                                                     X3T_MEMPOOL_CACHE_ALIGNED | X3T_MEMPOOL_THREAD_SAFE);
        s->workers[i].hi_q      = x3t_spsc_queue_create(X3TRPC_WORKER_QUEUE_CAP);
        s->workers[i].norm_q    = x3t_spsc_queue_create(X3TRPC_WORKER_QUEUE_CAP);
        s->workers[i].tx_q      = x3t_spsc_queue_create(X3TRPC_WORKER_QUEUE_CAP);
        if (!s->workers[i].work_pool || !s->workers[i].hi_q ||
            !s->workers[i].norm_q || !s->workers[i].tx_q) {
            x3trpc_server_destroy(s);
            return X3TRPC_ERR_NO_MEM;
        }
    }

    /* Register built-in service procedures (ONLY X3TRPC_SVC_AUTH allows unauth!) */
    static const proc_argd_t s_auth_args[2] = {
        { X3TRPC_TYPE_STRING, X3TRPC_ARG_IN | X3TRPC_ARG_SENSITIVE, 1u, X3TRPC_MAX_AUTH_SECRET_LEN, "token" },
        { X3TRPC_TYPE_UINT64, X3TRPC_ARG_OUT, sizeof(uint64_t), 1u, "session_id" }
    };
    x3trpc_proc_desc_t auth_desc = {
        "x3trpc.auth", X3TRPC_PO_ALLOW_UNAUTH | X3TRPC_SERVICE_PROC,
        0u, s_auth_args, X3T_COUNT(s_auth_args), x3trpc_svc_auth_handler, NULL, NULL
    };
    s->procs[s->proc_count] = auth_desc;
    s->proc_ids[s->proc_count] = X3TRPC_SVC_AUTH;
    strncpy(s->proc_names_storage[s->proc_count], auth_desc.name, X3TRPC_MAX_NAME_LEN - 1u);
    s->proc_names_storage[s->proc_count][X3TRPC_MAX_NAME_LEN - 1u] = '\0';
    s->procs[s->proc_count].name = s->proc_names_storage[s->proc_count];
    memcpy(s->proc_args_storage[s->proc_count], s_auth_args, sizeof(s_auth_args));
    s->procs[s->proc_count].args = s->proc_args_storage[s->proc_count];
    s->proc_count++;

    static const proc_argd_t s_cat_args[1] = {
        { X3TRPC_TYPE_BYTES, X3TRPC_ARG_OUT, 1u, 65536u, "catalog" }
    };
    x3trpc_proc_desc_t cat_desc = {
        "x3trpc.get_catalog", X3TRPC_SERVICE_PROC,
        0u, s_cat_args, X3T_COUNT(s_cat_args), x3trpc_svc_get_catalog_handler, NULL, NULL
    };
    s->procs[s->proc_count] = cat_desc;
    s->proc_ids[s->proc_count] = X3TRPC_SVC_GET_CATALOG;
    strncpy(s->proc_names_storage[s->proc_count], cat_desc.name, X3TRPC_MAX_NAME_LEN - 1u);
    s->proc_names_storage[s->proc_count][X3TRPC_MAX_NAME_LEN - 1u] = '\0';
    s->procs[s->proc_count].name = s->proc_names_storage[s->proc_count];
    memcpy(s->proc_args_storage[s->proc_count], s_cat_args, sizeof(s_cat_args));
    s->procs[s->proc_count].args = s->proc_args_storage[s->proc_count];
    s->proc_count++;

    x3trpc_proc_desc_t hb_desc = {
        "x3trpc.heartbeat", X3TRPC_SERVICE_PROC,
        0u, NULL, 0u, x3trpc_svc_heartbeat_handler, NULL, NULL
    };
    s->procs[s->proc_count] = hb_desc;
    s->proc_ids[s->proc_count] = X3TRPC_SVC_HEARTBEAT;
    strncpy(s->proc_names_storage[s->proc_count], hb_desc.name, X3TRPC_MAX_NAME_LEN - 1u);
    s->proc_names_storage[s->proc_count][X3TRPC_MAX_NAME_LEN - 1u] = '\0';
    s->procs[s->proc_count].name = s->proc_names_storage[s->proc_count];
    s->procs[s->proc_count].args = NULL;
    s->proc_count++;

    x3trpc_proc_desc_t disc_desc = {
        "x3trpc.disconnect", X3TRPC_SERVICE_PROC | X3TRPC_PO_ONEWAY,
        0u, NULL, 0u, x3trpc_svc_disconnect_handler, NULL, NULL
    };
    s->procs[s->proc_count] = disc_desc;
    s->proc_ids[s->proc_count] = X3TRPC_SVC_DISCONNECT;
    strncpy(s->proc_names_storage[s->proc_count], disc_desc.name, X3TRPC_MAX_NAME_LEN - 1u);
    s->proc_names_storage[s->proc_count][X3TRPC_MAX_NAME_LEN - 1u] = '\0';
    s->procs[s->proc_count].name = s->proc_names_storage[s->proc_count];
    s->procs[s->proc_count].args = NULL;
    s->proc_count++;

    s->stats.registered_procedures = s->proc_count;
    s->stats.worker_count = s->worker_count;

    *out_server = s;
    return X3TRPC_OK;
}

void x3trpc_server_destroy(x3trpc_server_t* server) {
    if (!server)
        return;
    if (X3TRPC_ATOMIC_LOAD_B(server->running))
        x3trpc_server_stop(server);

    if (server->workers) {
        for (uint32_t i = 0; i < server->worker_count; ++i) {
            if (server->workers[i].work_pool)
                x3t_mempool_destroy(server->workers[i].work_pool);
            if (server->workers[i].hi_q)
                x3t_spsc_queue_destroy(server->workers[i].hi_q);
            if (server->workers[i].norm_q)
                x3t_spsc_queue_destroy(server->workers[i].norm_q);
            if (server->workers[i].tx_q)
                x3t_spsc_queue_destroy(server->workers[i].tx_q);
        }
        free(server->workers);
    }

    x3trpc_secure_zero(server->auth_secret_buf, sizeof(server->auth_secret_buf));
    x3trpc_reassembly_cleanup(&server->reassembly_tbl);
    x3t_mutex_destroy(&server->rate_mutex);
    x3t_mutex_destroy(&server->reply_cache_mutex);
    x3t_mutex_destroy(&server->session_mutex);
    x3t_mutex_destroy(&server->reg_mutex);
    x3t_mutex_destroy(&server->cfg_mutex);
    free(server);
}

x3trpc_result_t x3trpc_server_register_proc(x3trpc_server_t* server,
                                            const x3trpc_proc_desc_t* desc,
                                            uint32_t* out_proc_id) {
    assert(server && "server must not be NULL (contract violation)");
    assert(desc && "desc must not be NULL (contract violation)");
    assert(desc->name && "desc->name must not be NULL (contract violation)");
    assert(desc->callback && "desc->callback must not be NULL (contract violation)");

    if (desc->arg_count > X3T_COUNT(server->proc_args_storage[0]))
        return X3TRPC_ERR_OVERFLOW;
    if (desc->arg_count > 0 && !desc->args)
        return X3TRPC_ERR_INVALID_ARG;

    for (size_t a = 0; a < desc->arg_count; ++a) {
        if (desc->args[a].type > X3TRPC_TYPE_STRUCT)
            return X3TRPC_ERR_INVALID_ARG;
        if ((desc->flags & X3TRPC_PO_ONEWAY) != 0 && (desc->args[a].flags & X3TRPC_ARG_OUT) != 0)
            return X3TRPC_ERR_INVALID_ARG;
    }

    x3t_mutex_lock(&server->reg_mutex);
    if (server->proc_count >= X3T_COUNT(server->procs)) {
        x3t_mutex_unlock(&server->reg_mutex);
        return X3TRPC_ERR_OVERFLOW;
    }

    uint32_t pid = server->next_user_proc_id++;
    if (pid == 0 || (pid & X3TRPC_SERVICE_PROC) != 0) {
        x3t_mutex_unlock(&server->reg_mutex);
        return X3TRPC_ERR_OVERFLOW;
    }

    size_t idx = server->proc_count;
    server->procs[idx] = *desc;
    server->proc_ids[idx] = pid;

    strncpy(server->proc_names_storage[idx], desc->name, X3TRPC_MAX_NAME_LEN - 1u);
    server->proc_names_storage[idx][X3TRPC_MAX_NAME_LEN - 1u] = '\0';
    server->procs[idx].name = server->proc_names_storage[idx];

    if (desc->arg_count > 0) {
        memcpy(server->proc_args_storage[idx], desc->args, desc->arg_count * sizeof(proc_argd_t));
        server->procs[idx].args = server->proc_args_storage[idx];
    } else
        server->procs[idx].args = NULL;

    server->proc_count++;
    server->catalog_version++;
    server->stats.registered_procedures = server->proc_count;

    if (X3TRPC_ATOMIC_LOAD_B(server->running))
        X3TRPC_ATOMIC_STORE_U32(server->pending_catalog_push_ver, server->catalog_version);

    x3t_mutex_unlock(&server->reg_mutex);

    if (out_proc_id)
        *out_proc_id = pid;
    return X3TRPC_OK;
}

x3trpc_result_t x3trpc_server_unregister_proc(x3trpc_server_t* server, uint32_t proc_id) {
    assert(server && "server must not be NULL (contract violation)");
    if ((proc_id & X3TRPC_SERVICE_PROC) != 0)
        return X3TRPC_ERR_INVALID_ARG;

    x3t_mutex_lock(&server->reg_mutex);
    size_t found_idx = (size_t)-1;
    for (size_t i = 0; i < server->proc_count; ++i) {
        if (server->proc_ids[i] == proc_id) {
            found_idx = i;
            break;
        }
    }
    if (found_idx == (size_t)-1) {
        x3t_mutex_unlock(&server->reg_mutex);
        return X3TRPC_ERR_NOT_FOUND;
    }

    for (size_t i = found_idx; i + 1u < server->proc_count; ++i) {
        server->procs[i] = server->procs[i + 1u];
        server->proc_ids[i] = server->proc_ids[i + 1u];
        memcpy(server->proc_names_storage[i], server->proc_names_storage[i + 1u], X3TRPC_MAX_NAME_LEN);
        memcpy(server->proc_args_storage[i], server->proc_args_storage[i + 1u], sizeof(server->proc_args_storage[0]));
        server->procs[i].name = server->proc_names_storage[i];
        server->procs[i].args = (server->procs[i].arg_count > 0) ? server->proc_args_storage[i] : NULL;
    }
    server->proc_count--;
    server->catalog_version++;
    server->stats.registered_procedures = server->proc_count;

    if (X3TRPC_ATOMIC_LOAD_B(server->running))
        X3TRPC_ATOMIC_STORE_U32(server->pending_catalog_push_ver, server->catalog_version);
    x3t_mutex_unlock(&server->reg_mutex);

    return X3TRPC_OK;
}

x3trpc_result_t x3trpc_server_start(x3trpc_server_t* server) {
    assert(server && "server must not be NULL (contract violation)");
    if (X3TRPC_ATOMIC_LOAD_B(server->running))
        return X3TRPC_OK;

    x3t_result_t trc = x3t_transport_create(&server->transport, server->cfg.transport_ops, server->cfg.transport_config);
    if (trc != X3T_OK || !server->transport)
        return X3TRPC_ERR_IO;

    uint32_t is_srv = 1u;
    x3t_transport_set_opt(server->transport, X3T_OPT_INET_TCP_IS_SERVER, &is_srv, sizeof(uint32_t));
    x3t_transport_set_opt(server->transport, X3T_OPT_SHM_IS_SERVER, &is_srv, sizeof(uint32_t));

    /* Enforce finite TCP I/O timeout so slow peers cannot freeze server IO thread */
    if (server->cfg.transport_ops == &x3t_transport_tcp_ops) {
        uint32_t tcp_tmo = 2000u;
        x3t_transport_set_opt(server->transport, X3T_OPT_TIMEOUT_MS, &tcp_tmo, sizeof(uint32_t));
    }

    if (server->cfg.bind_port != 0)
        x3t_transport_set_opt(server->transport, X3T_OPT_INET_BIND_PORT, &server->cfg.bind_port, sizeof(uint16_t));
    if (server->cfg.bind_ip) {
        uint32_t net_ip = 0;
        if (inet_pton(AF_INET, server->cfg.bind_ip, &net_ip) == 1)
            x3t_transport_set_opt(server->transport, X3T_OPT_INET_BIND_IP, &net_ip, sizeof(uint32_t));
    }

    uint32_t nb = 1u;
    x3t_transport_set_opt(server->transport, X3T_OPT_NONBLOCKING, &nb, sizeof(uint32_t));

    trc = x3t_transport_open(server->transport);
    if (trc != X3T_OK) {
        x3t_transport_destroy(server->transport);
        server->transport = NULL;
        return X3TRPC_ERR_IO;
    }

    /* Validate effective transport MTU fits headers + crypto + CRC */
    uint32_t mtu = x3trpc_get_transport_mtu(server->transport);
    x3trpc_tx_geom_t geom;
    if (!x3trpc_calc_tx_geom(mtu, &server->cfg.crypto_hooks, server->cfg.enable_checksum, &geom)) {
        x3t_transport_close(server->transport);
        x3t_transport_destroy(server->transport);
        server->transport = NULL;
        return X3TRPC_ERR_INVALID_ARG;
    }

    uint16_t effective_port = 0;
    size_t port_len = sizeof(uint16_t);
    if (x3t_transport_get_opt(server->transport, X3T_OPT_INET_BIND_PORT, &effective_port, &port_len) == X3T_OK) {
        uint32_t effective_ip = x3t_htobe32(0x7F000001u);
        uint32_t bound_ip = 0;
        size_t ip_len = sizeof(uint32_t);
        if (x3t_transport_get_opt(server->transport, X3T_OPT_INET_BIND_IP, &bound_ip, &ip_len) == X3T_OK &&
            bound_ip != 0)
            effective_ip = bound_ip;
        x3t_endpoint_set_ipv4(&server->bound_ep, effective_ip, x3t_htobe16(effective_port));
    }

    x3t_mutex_lock(&server->reg_mutex);
    server->last_catalog_push_ver = server->catalog_version;
    X3TRPC_ATOMIC_STORE_U32(server->pending_catalog_push_ver, server->catalog_version);
    x3t_mutex_unlock(&server->reg_mutex);

    server->next_session_reap_ms = x3t_time_ms() + x3trpc_calc_reap_interval_ms(server->cfg.session_timeout_ms);
    X3TRPC_ATOMIC_STORE_B(server->running, true);
    X3TRPC_ATOMIC_STORE_B(server->stopped, false);

    uint32_t num_cores = x3t_hardware_concurrency();
    for (uint32_t i = 0; i < server->worker_count; ++i) {
        X3TRPC_ATOMIC_STORE_B(server->workers[i].running, true);
        server->workers[i].thread = x3t_thread_create(x3trpc_server_exec_worker, &server->workers[i]);
        if (!server->workers[i].thread) {
            x3trpc_server_stop(server);
            return X3TRPC_ERR_NO_MEM;
        }
        if (num_cores > 0)
            x3t_thread_set_affinity(server->workers[i].thread, i % num_cores);
    }

    server->io_thread = x3t_thread_create(x3trpc_server_io_worker, server);
    if (!server->io_thread) {
        x3trpc_server_stop(server);
        return X3TRPC_ERR_NO_MEM;
    }

    return X3TRPC_OK;
}

x3trpc_result_t x3trpc_server_stop(x3trpc_server_t* server) {
    assert(server && "server must not be NULL (contract violation)");
    if (!X3TRPC_ATOMIC_LOAD_B(server->running))
        return X3TRPC_OK;

    X3TRPC_ATOMIC_STORE_B(server->running, false);

    for (uint32_t i = 0; i < server->worker_count; ++i)
        X3TRPC_ATOMIC_STORE_B(server->workers[i].running, false);

    if (server->io_thread) {
        x3t_thread_join(server->io_thread);
        x3t_thread_destroy(server->io_thread);
        server->io_thread = NULL;
    }

    for (uint32_t i = 0; i < server->worker_count; ++i) {
        if (server->workers[i].thread) {
            x3t_thread_join(server->workers[i].thread);
            x3t_thread_destroy(server->workers[i].thread);
            server->workers[i].thread = NULL;
        }
    }

    /* Drain any queued tasks/responses to avoid memory leaks on shutdown */
    for (uint32_t i = 0; i < server->worker_count; ++i) {
        x3trpc_worker_t* w = &server->workers[i];
        void* ptr = NULL;
        while (x3t_spsc_queue_pop(w->hi_q, &ptr)) {
            x3trpc_task_t* t = (x3trpc_task_t*)ptr;
            if (t->dyn_payload)
                free(t->dyn_payload);
            x3t_mempool_free(w->work_pool, t);
        }
        while (x3t_spsc_queue_pop(w->norm_q, &ptr)) {
            x3trpc_task_t* t = (x3trpc_task_t*)ptr;
            if (t->dyn_payload)
                free(t->dyn_payload);
            x3t_mempool_free(w->work_pool, t);
        }
        while (x3t_spsc_queue_pop(w->tx_q, &ptr)) {
            x3trpc_resp_task_t* r = (x3trpc_resp_task_t*)ptr;
            if (r->dyn_payload)
                free(r->dyn_payload);
            x3t_mempool_free(w->work_pool, r);
        }
    }

    if (server->transport) {
        x3t_transport_close(server->transport);
        x3t_transport_destroy(server->transport);
        server->transport = NULL;
    }

    /* Reset runtime tables cleanly so server can be restarted */
    x3t_mutex_lock(&server->session_mutex);
    memset(server->sessions, 0, sizeof(server->sessions));
    memset(server->ban_table, 0, sizeof(server->ban_table));
    server->stats.active_sessions = 0;
    x3t_mutex_unlock(&server->session_mutex);

    x3trpc_server_invalidate_reply_cache(server, 0u);
    x3trpc_reassembly_reset(&server->reassembly_tbl);

    X3TRPC_ATOMIC_STORE_B(server->stopped, true);
    return X3TRPC_OK;
}

bool x3trpc_server_is_running(const x3trpc_server_t* server) {
    assert(server && "server must not be NULL (contract violation)");
    return X3TRPC_ATOMIC_LOAD_B(server->running);
}

x3trpc_result_t x3trpc_server_get_endpoint(x3trpc_server_t* server, x3t_endpoint_t* out_ep) {
    assert(server && "server must not be NULL (contract violation)");
    assert(out_ep && "out_ep must not be NULL (contract violation)");
    *out_ep = server->bound_ep;
    return X3TRPC_OK;
}

x3trpc_result_t x3trpc_server_set_opt(x3trpc_server_t* server, uint32_t opt, const void* optval, size_t optlen) {
    assert(server && "server must not be NULL (contract violation)");
    assert(optval && "optval must not be NULL (contract violation)");

    switch (opt) {
        case X3TRPC_OPT_HEARTBEAT_MS:
            if (optlen < sizeof(uint32_t))
                return X3TRPC_ERR_INVALID_ARG;
            x3t_mutex_lock(&server->cfg_mutex);
            server->cfg.heartbeat_ms = *(const uint32_t*)optval;
            x3t_mutex_unlock(&server->cfg_mutex);
            return X3TRPC_OK;
        case X3TRPC_OPT_SESSION_TIMEOUT_MS:
            if (optlen < sizeof(uint32_t))
                return X3TRPC_ERR_INVALID_ARG;
            x3t_mutex_lock(&server->session_mutex);
            server->cfg.session_timeout_ms = *(const uint32_t*)optval;
            server->next_session_reap_ms = x3t_time_ms() +
                                           x3trpc_calc_reap_interval_ms(server->cfg.session_timeout_ms);
            x3t_mutex_unlock(&server->session_mutex);
            return X3TRPC_OK;
        case X3TRPC_OPT_AUTH_SECRET: {
            x3t_mutex_lock(&server->cfg_mutex);
            x3trpc_result_t rc = x3trpc_copy_auth_secret(server->auth_secret_buf, &server->has_auth_secret,
                                                         (const char*)optval, optlen, true);
            if (rc == X3TRPC_OK)
                server->cfg.auth_secret = server->has_auth_secret ? server->auth_secret_buf : NULL;
            x3t_mutex_unlock(&server->cfg_mutex);
            return rc;
        }
        case X3TRPC_OPT_BAN_POLICY: {
            if (optlen < sizeof(x3trpc_ban_policy_t))
                return X3TRPC_ERR_INVALID_ARG;
            x3trpc_ban_policy_t bp = *(const x3trpc_ban_policy_t*)optval;
            if (bp.enabled) {
                if (bp.initial_ban_ms == 0)
                    bp.initial_ban_ms = 1000u;
                if (bp.max_ban_ms == 0)
                    bp.max_ban_ms = X3T_MAX(bp.initial_ban_ms, 60000u);
                if (bp.backoff_factor == 0)
                    bp.backoff_factor = 2u;
            }
            x3t_mutex_lock(&server->session_mutex);
            server->cfg.ban_policy = bp;
            x3t_mutex_unlock(&server->session_mutex);
            return X3TRPC_OK;
        }
        case X3TRPC_OPT_CRYPTO_HOOKS: {
            if (optlen < sizeof(x3trpc_crypto_hooks_t))
                return X3TRPC_ERR_INVALID_ARG;
            x3trpc_crypto_hooks_t hooks = *(const x3trpc_crypto_hooks_t*)optval;
            x3trpc_sanitize_crypto_hooks(&hooks);
            x3t_mutex_lock(&server->cfg_mutex);
            server->cfg.crypto_hooks = hooks;
            x3t_mutex_unlock(&server->cfg_mutex);
            return X3TRPC_OK;
        }
        case X3TRPC_OPT_MONITOR_HOOK:
            if (optlen < sizeof(x3trpc_monitor_hook_t))
                return X3TRPC_ERR_INVALID_ARG;
            x3t_mutex_lock(&server->cfg_mutex);
            server->cfg.monitor_hook = *(const x3trpc_monitor_hook_t*)optval;
            x3t_mutex_unlock(&server->cfg_mutex);
            return X3TRPC_OK;
        case X3TRPC_OPT_CHECKSUM:
            if (optlen < sizeof(bool))
                return X3TRPC_ERR_INVALID_ARG;
            x3t_mutex_lock(&server->cfg_mutex);
            server->cfg.enable_checksum = *(const bool*)optval;
            x3t_mutex_unlock(&server->cfg_mutex);
            return X3TRPC_OK;
        default:
            return X3TRPC_ERR_UNSUPPORTED;
    }
}

x3trpc_result_t x3trpc_server_get_opt(x3trpc_server_t* server, uint32_t opt, void* optval, size_t* optlen) {
    assert(server && "server must not be NULL (contract violation)");
    assert(optval && "optval must not be NULL (contract violation)");
    assert(optlen && "optlen must not be NULL (contract violation)");

    switch (opt) {
        case X3TRPC_OPT_HEARTBEAT_MS:
            if (*optlen < sizeof(uint32_t))
                return X3TRPC_ERR_INVALID_ARG;
            x3t_mutex_lock(&server->cfg_mutex);
            *(uint32_t*)optval = server->cfg.heartbeat_ms;
            x3t_mutex_unlock(&server->cfg_mutex);
            *optlen = sizeof(uint32_t);
            return X3TRPC_OK;
        case X3TRPC_OPT_SESSION_TIMEOUT_MS:
            if (*optlen < sizeof(uint32_t))
                return X3TRPC_ERR_INVALID_ARG;
            x3t_mutex_lock(&server->session_mutex);
            *(uint32_t*)optval = server->cfg.session_timeout_ms;
            x3t_mutex_unlock(&server->session_mutex);
            *optlen = sizeof(uint32_t);
            return X3TRPC_OK;
        case X3TRPC_OPT_BAN_POLICY:
            if (*optlen < sizeof(x3trpc_ban_policy_t))
                return X3TRPC_ERR_INVALID_ARG;
            x3t_mutex_lock(&server->session_mutex);
            *(x3trpc_ban_policy_t*)optval = server->cfg.ban_policy;
            x3t_mutex_unlock(&server->session_mutex);
            *optlen = sizeof(x3trpc_ban_policy_t);
            return X3TRPC_OK;
        case X3TRPC_OPT_CRYPTO_HOOKS:
            if (*optlen < sizeof(x3trpc_crypto_hooks_t))
                return X3TRPC_ERR_INVALID_ARG;
            x3t_mutex_lock(&server->cfg_mutex);
            *(x3trpc_crypto_hooks_t*)optval = server->cfg.crypto_hooks;
            x3t_mutex_unlock(&server->cfg_mutex);
            *optlen = sizeof(x3trpc_crypto_hooks_t);
            return X3TRPC_OK;
        case X3TRPC_OPT_MONITOR_HOOK:
            if (*optlen < sizeof(x3trpc_monitor_hook_t))
                return X3TRPC_ERR_INVALID_ARG;
            x3t_mutex_lock(&server->cfg_mutex);
            *(x3trpc_monitor_hook_t*)optval = server->cfg.monitor_hook;
            x3t_mutex_unlock(&server->cfg_mutex);
            *optlen = sizeof(x3trpc_monitor_hook_t);
            return X3TRPC_OK;
        case X3TRPC_OPT_TRANSPORT_HANDLE:
            if (*optlen < sizeof(x3t_transport_t*))
                return X3TRPC_ERR_INVALID_ARG;
            *(x3t_transport_t**)optval = server->transport;
            *optlen = sizeof(x3t_transport_t*);
            return X3TRPC_OK;
        case X3TRPC_OPT_WORKER_COUNT:
            if (*optlen < sizeof(uint32_t))
                return X3TRPC_ERR_INVALID_ARG;
            *(uint32_t*)optval = server->worker_count;
            *optlen = sizeof(uint32_t);
            return X3TRPC_OK;
        case X3TRPC_OPT_CHECKSUM:
            if (*optlen < sizeof(bool))
                return X3TRPC_ERR_INVALID_ARG;
            x3t_mutex_lock(&server->cfg_mutex);
            *(bool*)optval = server->cfg.enable_checksum;
            x3t_mutex_unlock(&server->cfg_mutex);
            *optlen = sizeof(bool);
            return X3TRPC_OK;
        default:
            return X3TRPC_ERR_UNSUPPORTED;
    }
}

x3trpc_result_t x3trpc_server_get_stats(x3trpc_server_t* server, x3trpc_server_stats_t* out_stats) {
    assert(server && "server must not be NULL (contract violation)");
    assert(out_stats && "out_stats must not be NULL (contract violation)");

    memset(out_stats, 0, sizeof(*out_stats));
    const uint64_t now_ms = x3t_time_ms();

    x3t_mutex_lock(&server->session_mutex);
    x3trpc_server_reap_sessions_locked(server, now_ms);
    *out_stats = server->stats;
    uint32_t active_auth = 0;
    for (size_t i = 0; i < X3T_COUNT(server->sessions); ++i) {
        if (server->sessions[i].active && server->sessions[i].authenticated)
            active_auth++;
    }
    x3t_mutex_unlock(&server->session_mutex);

    x3t_mutex_lock(&server->reg_mutex);
    out_stats->registered_procedures = server->proc_count;
    x3t_mutex_unlock(&server->reg_mutex);

    x3t_mutex_lock(&server->rate_mutex);
    x3trpc_rate_tracker_sample_channels(&server->rate, active_auth, now_ms);
    x3trpc_rate_tracker_get(&server->rate, now_ms,
                            &out_stats->bytes_rcvd_per_sec,
                            &out_stats->bytes_sent_per_sec,
                            &out_stats->corrupted_frags_per_sec,
                            &out_stats->unacked_frags_per_sec,
                            &out_stats->active_reliable_channels_per_sec,
                            &out_stats->total_bytes_rcvd,
                            &out_stats->total_bytes_sent,
                            &out_stats->total_corrupted_frags);
    x3t_mutex_unlock(&server->rate_mutex);

    out_stats->unacked_frags_pending    = x3trpc_reassembly_count_pending(&server->reassembly_tbl, NULL, now_ms);
    out_stats->active_reliable_channels = active_auth;
    return X3TRPC_OK;
}

size_t x3trpc_server_enum_sessions(x3trpc_server_t* server,
                                   x3trpc_session_enum_cb_t callback,
                                   void* userptr) {
    assert(server && "server must not be NULL (contract violation)");
    assert(callback && "callback must not be NULL (contract violation)");

    const uint64_t now_ms = x3t_time_ms();

    /* Collect snapshots under session_mutex, then invoke callback AFTER unlocking (prevents deadlock) */
    x3t_mutex_lock(&server->session_mutex);
    x3trpc_server_reap_sessions_locked(server, now_ms);

    size_t active_cnt = 0;
    for (size_t i = 0; i < X3T_COUNT(server->sessions); ++i) {
        if (server->sessions[i].active && server->sessions[i].authenticated)
            active_cnt++;
    }

    if (active_cnt == 0) {
        x3t_mutex_unlock(&server->session_mutex);
        return 0;
    }

    x3trpc_conn_stats_t* snaps = (x3trpc_conn_stats_t*)calloc(active_cnt, sizeof(x3trpc_conn_stats_t));
    if (!snaps) {
        x3t_mutex_unlock(&server->session_mutex);
        return 0;
    }

    size_t filled = 0;
    for (size_t i = 0; i < X3T_COUNT(server->sessions) && filled < active_cnt; ++i) {
        x3trpc_session_t* s = &server->sessions[i];
        if (!s->active || !s->authenticated)
            continue;

        x3trpc_conn_stats_t* conn = &snaps[filled++];
        conn->session_id       = s->session_id;
        conn->peer             = s->peer;
        conn->connected_at_ms  = s->connected_at_ms;
        conn->duration_ms      = (s->connected_at_ms > 0 && now_ms >= s->connected_at_ms)
                                     ? (now_ms - s->connected_at_ms) : 0;
        conn->last_activity_ms = s->last_activity_ms;
        conn->ping             = s->ping;

        x3trpc_rate_tracker_sample_channels(&s->rate, 1u, now_ms);
        x3trpc_rate_tracker_get(&s->rate, now_ms,
                                &conn->bytes_rcvd_per_sec,
                                &conn->bytes_sent_per_sec,
                                &conn->corrupted_frags_per_sec,
                                &conn->unacked_frags_per_sec,
                                &conn->active_reliable_channels_per_sec,
                                &conn->total_bytes_rcvd,
                                &conn->total_bytes_sent,
                                &conn->total_corrupted_frags);

        conn->unacked_frags_pending    = x3trpc_reassembly_count_pending(&server->reassembly_tbl, &s->peer, now_ms);
        conn->active_reliable_channels = 1u;
    }
    x3t_mutex_unlock(&server->session_mutex);

    size_t enumerated = 0;
    for (size_t i = 0; i < filled; ++i) {
        enumerated++;
        if (!callback(server, &snaps[i], userptr))
            break;
    }
    free(snaps);
    return enumerated;
}

x3trpc_result_t x3trpc_server_get_session_stats(x3trpc_server_t* server,
                                               uint64_t session_id,
                                               x3trpc_conn_stats_t* out_stats) {
    assert(server && "server must not be NULL (contract violation)");
    assert(out_stats && "out_stats must not be NULL (contract violation)");

    memset(out_stats, 0, sizeof(*out_stats));
    const uint64_t now_ms = x3t_time_ms();

    x3t_mutex_lock(&server->session_mutex);
    x3trpc_server_reap_sessions_locked(server, now_ms);
    x3trpc_session_t* s = x3trpc_server_find_session(server, session_id, NULL);
    if (!s || !s->active || !s->authenticated) {
        x3t_mutex_unlock(&server->session_mutex);
        return X3TRPC_ERR_NOT_FOUND;
    }

    out_stats->session_id       = s->session_id;
    out_stats->peer             = s->peer;
    out_stats->connected_at_ms  = s->connected_at_ms;
    out_stats->duration_ms      = (s->connected_at_ms > 0 && now_ms >= s->connected_at_ms)
                                      ? (now_ms - s->connected_at_ms) : 0;
    out_stats->last_activity_ms = s->last_activity_ms;
    out_stats->ping             = s->ping;

    x3trpc_rate_tracker_sample_channels(&s->rate, 1u, now_ms);
    x3trpc_rate_tracker_get(&s->rate, now_ms,
                            &out_stats->bytes_rcvd_per_sec,
                            &out_stats->bytes_sent_per_sec,
                            &out_stats->corrupted_frags_per_sec,
                            &out_stats->unacked_frags_per_sec,
                            &out_stats->active_reliable_channels_per_sec,
                            &out_stats->total_bytes_rcvd,
                            &out_stats->total_bytes_sent,
                            &out_stats->total_corrupted_frags);

    out_stats->unacked_frags_pending    = x3trpc_reassembly_count_pending(&server->reassembly_tbl, &s->peer, now_ms);
    out_stats->active_reliable_channels = 1u;

    x3t_mutex_unlock(&server->session_mutex);
    return X3TRPC_OK;
}

/* ========================================================================== */
/* Server Worker Thread (Execution Engine)                                    */
/* ========================================================================== */

static void x3trpc_server_exec_worker(void* arg) {
    x3trpc_worker_t* w = (x3trpc_worker_t*)arg;
    x3trpc_server_t* s = w->server;

    x3trpc_arg_t exec_args[X3TRPC_MAX_ARGS];
    proc_argd_t  cached_desc_args[X3TRPC_MAX_ARGS];
    bool         out_heap[X3TRPC_MAX_ARGS];
    uint32_t     idle_spins = 0;

    while (X3TRPC_ATOMIC_LOAD_B(w->running)) {
        void* task_ptr = NULL;
        if (!x3t_spsc_queue_pop(w->hi_q, &task_ptr)) {
            if (!x3t_spsc_queue_pop(w->norm_q, &task_ptr)) {
                if (idle_spins < 1000u) {
                    idle_spins++;
                    x3t_thread_yield();
                } else
                    x3t_thread_sleep_ms(1u);
                continue;
            }
        }
        idle_spins = 0;

        x3trpc_task_t* task = (x3trpc_task_t*)task_ptr;
        assert(task && "Task pointer must not be NULL");

        x3t_mutex_lock(&s->reg_mutex);
        const x3trpc_proc_desc_t* desc = x3trpc_server_find_proc_locked(s, task->hdr.proc_id);
        uint32_t cur_cat_ver = s->catalog_version;
        x3trpc_proc_desc_t local_desc;
        memset(&local_desc, 0, sizeof(local_desc));
        bool found_proc = (desc != NULL);
        if (found_proc) {
            local_desc = *desc;
            if (desc->arg_count > 0 && desc->args) {
                size_t copy_cnt = X3T_MIN(desc->arg_count, X3T_COUNT(cached_desc_args));
                memcpy(cached_desc_args, desc->args, copy_cnt * sizeof(proc_argd_t));
                local_desc.args = cached_desc_args;
                local_desc.arg_count = copy_cnt;
            } else {
                local_desc.args = NULL;
                local_desc.arg_count = 0;
            }
        }
        x3t_mutex_unlock(&s->reg_mutex);

        /*
         * Check session authentication and peer ownership BEFORE allocating OUT buffers,
         * deserializing untrusted payloads, or leaking whether proc_id exists.
         */
        bool allow_unauth = found_proc && ((local_desc.flags & X3TRPC_PO_ALLOW_UNAUTH) != 0);
        if (!allow_unauth) {
            x3t_mutex_lock(&s->session_mutex);
            x3trpc_session_t* sess = x3trpc_server_find_session(s, task->hdr.session_id, &task->peer);
            bool valid = (sess && sess->authenticated);
            if (valid)
                sess->last_activity_ms = x3t_time_ms();
            x3t_mutex_unlock(&s->session_mutex);

            if (!valid) {
                /* Silent drop for unauthenticated / hijacked / pre-auth unknown proc_id */
                if (task->dyn_payload) {
                    free(task->dyn_payload);
                    task->dyn_payload = NULL;
                }
                x3t_mempool_free(w->work_pool, task);
                continue;
            }
        }

        int32_t proc_rc = X3TRPC_ERR_NOT_FOUND;
        bool is_oneway = ((task->hdr.flags & X3TRPC_WIRE_FLAG_ONEWAY) != 0);
        bool silent_drop_resp = false;

        if (found_proc) {
            if ((local_desc.flags & X3TRPC_PO_ONEWAY) != 0)
                is_oneway = true;

            memset(exec_args, 0, sizeof(exec_args));
            memset(out_heap, 0, sizeof(out_heap));
            bool alloc_ok = true;
            bool has_sensitive = false;

            for (size_t a = 0; a < local_desc.arg_count; ++a) {
                exec_args[a].type      = local_desc.args[a].type;
                exec_args[a].flags     = local_desc.args[a].flags;
                exec_args[a].elem_size = local_desc.args[a].elem_size;
                exec_args[a].capacity  = local_desc.args[a].count;
                exec_args[a].count     = 0;
                if ((local_desc.args[a].flags & X3TRPC_ARG_SENSITIVE) != 0)
                    has_sensitive = true;

                if ((local_desc.args[a].flags & X3TRPC_ARG_OUT) != 0) {
                    if (exec_args[a].elem_size > 0 &&
                        (size_t)exec_args[a].capacity > SIZE_MAX / (size_t)exec_args[a].elem_size) {
                        alloc_ok = false;
                        break;
                    }
                    size_t needed = (size_t)exec_args[a].elem_size * (size_t)exec_args[a].capacity;
                    if (needed <= sizeof(w->out_buffers[a].bytes))
                        exec_args[a].data = w->out_buffers[a].bytes;
                    else {
                        exec_args[a].data = calloc(1u, needed);
                        if (!exec_args[a].data) {
                            alloc_ok = false;
                            break;
                        }
                        out_heap[a] = true;
                    }
                }
            }

            if (!alloc_ok)
                proc_rc = X3TRPC_ERR_NO_MEM;
            else {
                bool deser_ok = true;
                uint32_t seen_mask = 0;
                const uint8_t* req_payload = task->payload_ptr ? task->payload_ptr : task->payload_buf;

                if (local_desc.arg_count > 0) {
                    if (task->payload_len >= sizeof(uint16_t)) {
                        size_t parsed_cnt = 0;
                        if (x3trpc_deserialize_args(req_payload, task->payload_len,
                                                    exec_args, local_desc.arg_count,
                                                    &parsed_cnt, &seen_mask,
                                                    false, X3TRPC_ARG_IN, true) != 0)
                            deser_ok = false;
                    } else if (task->payload_len != 0)
                        deser_ok = false;

                    /* Verify all required non-optional IN arguments were supplied */
                    for (size_t a = 0; deser_ok && a < local_desc.arg_count; ++a) {
                        uint16_t fl = local_desc.args[a].flags;
                        if ((fl & X3TRPC_ARG_IN) != 0 && (fl & X3TRPC_ARG_OPTIONAL) == 0) {
                            if ((seen_mask & (1u << a)) == 0) {
                                deser_ok = false;
                                break;
                            }
                            if ((fl & X3TRPC_ARG_VARLEN) == 0 &&
                                local_desc.args[a].type != X3TRPC_TYPE_STRING &&
                                local_desc.args[a].type != X3TRPC_TYPE_BYTES &&
                                exec_args[a].count != local_desc.args[a].count) {
                                deser_ok = false;
                                break;
                            }
                        }
                    }
                    /* Ensure pure-IN typed args meet natural alignment for handlers (avoids UB on misaligned wire offsets) */
                    for (size_t a = 0; deser_ok && alloc_ok && a < local_desc.arg_count; ++a) {
                        if ((local_desc.args[a].flags & X3TRPC_ARG_OUT) != 0 ||
                            !exec_args[a].data || exec_args[a].count == 0 || exec_args[a].elem_size <= 1u)
                            continue;
                        size_t req_align = x3trpc_arg_natural_align(exec_args[a].elem_size);
                        if (((uintptr_t)exec_args[a].data % req_align) == 0)
                            continue;
                        size_t byte_len = (size_t)exec_args[a].elem_size * (size_t)exec_args[a].count;
                        if (byte_len <= sizeof(w->out_buffers[a].bytes)) {
                            memcpy(w->out_buffers[a].bytes, exec_args[a].data, byte_len);
                            exec_args[a].data = w->out_buffers[a].bytes;
                        } else {
                            void* aligned_copy = malloc(byte_len);
                            if (!aligned_copy) {
                                alloc_ok = false;
                                break;
                            }
                            memcpy(aligned_copy, exec_args[a].data, byte_len);
                            exec_args[a].data = aligned_copy;
                            out_heap[a] = true;
                        }
                    }
                }

                if (!alloc_ok)
                    proc_rc = X3TRPC_ERR_NO_MEM;
                else if (!deser_ok)
                    proc_rc = X3TRPC_ERR_INVALID_ARG;
                else {
                    x3trpc_call_info_t call_info;
                    call_info.session_id      = task->hdr.session_id;
                    call_info.call_id         = task->hdr.call_id;
                    call_info.proc_id         = task->hdr.proc_id;
                    call_info.proc_flags      = local_desc.flags;
                    call_info.rx_timestamp_us = task->rx_timestamp_us;
                    call_info.peer            = task->peer;
                    call_info.worker_ctx      = w;

                    proc_rc = local_desc.callback(s, &call_info, exec_args, local_desc.arg_count,
                                                  local_desc.userptr, local_desc.ctxptr);
                    if (proc_rc == X3TRPC_ERR_BANNED) {
                        x3t_mutex_lock(&s->session_mutex);
                        silent_drop_resp = s->cfg.ban_policy.silent_drop;
                        x3t_mutex_unlock(&s->session_mutex);
                    }
                }
            }

            if (is_oneway) {
                x3t_mutex_lock(&s->session_mutex);
                s->stats.total_oneway_calls++;
                x3t_mutex_unlock(&s->session_mutex);
            } else if (!silent_drop_resp) {
                x3trpc_resp_task_t* resp = (x3trpc_resp_task_t*)x3t_mempool_alloc(w->work_pool);
                if (resp) {
                    resp->hdr                 = task->hdr;
                    resp->hdr.msg_type        = X3TRPC_MSG_CALL_RESP;
                    resp->hdr.flags           = 0;
                    resp->hdr.catalog_version = cur_cat_ver;
                    resp->peer                = task->peer;
                    resp->status              = proc_rc;
                    resp->payload_len         = 0;
                    resp->payload_ptr         = resp->payload_buf;
                    resp->dyn_payload         = NULL;

                    if (proc_rc == X3TRPC_OK && alloc_ok) {
                        bool out_bounds_ok = true;
                        for (size_t a = 0; a < local_desc.arg_count; ++a) {
                            if ((exec_args[a].flags & X3TRPC_ARG_OUT) != 0 &&
                                exec_args[a].count > exec_args[a].capacity) {
                                out_bounds_ok = false;
                                break;
                            }
                        }
                        size_t needed_resp_sz = 0;
                        if (!out_bounds_ok)
                            resp->status = X3TRPC_ERR_OVERFLOW;
                        else if (x3trpc_calc_args_size(exec_args, local_desc.arg_count, false, &needed_resp_sz)) {
                            if (needed_resp_sz <= sizeof(resp->payload_buf)) {
                                int ser_len = x3trpc_serialize_args(resp->payload_buf, sizeof(resp->payload_buf),
                                                                    exec_args, local_desc.arg_count, false);
                                if (ser_len >= 0) {
                                    resp->payload_len = (uint32_t)ser_len;
                                    resp->payload_ptr = resp->payload_buf;
                                } else
                                    resp->status = X3TRPC_ERR_IO;
                            } else {
                                resp->dyn_payload = (uint8_t*)malloc(needed_resp_sz);
                                if (resp->dyn_payload) {
                                    int ser_len = x3trpc_serialize_args(resp->dyn_payload, needed_resp_sz,
                                                                        exec_args, local_desc.arg_count, false);
                                    if (ser_len >= 0) {
                                        resp->payload_len = (uint32_t)ser_len;
                                        resp->payload_ptr = resp->dyn_payload;
                                    } else {
                                        free(resp->dyn_payload);
                                        resp->dyn_payload = NULL;
                                        resp->status = X3TRPC_ERR_IO;
                                    }
                                } else
                                    resp->status = X3TRPC_ERR_NO_MEM;
                            }
                        } else
                            resp->status = X3TRPC_ERR_OVERFLOW;
                    }
                    resp->hdr.payload_len = resp->payload_len;

                    bool pushed = false;
                    while (X3TRPC_ATOMIC_LOAD_B(w->running)) {
                        if (x3t_spsc_queue_push(w->tx_q, resp)) {
                            pushed = true;
                            break;
                        }
                        x3t_thread_yield();
                    }
                    if (!pushed) {
                        if (resp->dyn_payload)
                            free(resp->dyn_payload);
                        x3t_mempool_free(w->work_pool, resp);
                    }
                }
            }

            /* Scrub sensitive buffers and release only heap-allocated OUT buffers */
            for (size_t a = 0; a < local_desc.arg_count; ++a) {
                if ((local_desc.args[a].flags & X3TRPC_ARG_SENSITIVE) != 0 &&
                    exec_args[a].data && exec_args[a].elem_size > 0) {
                    uint32_t zcnt = ((local_desc.args[a].flags & X3TRPC_ARG_OUT) != 0)
                                        ? exec_args[a].capacity
                                        : X3T_MIN(exec_args[a].count, exec_args[a].capacity);
                    if (zcnt > 0 && (size_t)zcnt <= SIZE_MAX / (size_t)exec_args[a].elem_size)
                        x3trpc_secure_zero(exec_args[a].data, (size_t)exec_args[a].elem_size * (size_t)zcnt);
                }
                if (out_heap[a] && exec_args[a].data) {
                    free(exec_args[a].data);
                    exec_args[a].data = NULL;
                }
            }
            if (has_sensitive && task->payload_ptr && task->payload_len > 0)
                x3trpc_secure_zero(task->payload_ptr, task->payload_len);
        } else if (!is_oneway) {
            /* Authenticated client called unknown procedure ID */
            x3trpc_resp_task_t* resp = (x3trpc_resp_task_t*)x3t_mempool_alloc(w->work_pool);
            if (resp) {
                resp->hdr                 = task->hdr;
                resp->hdr.msg_type        = X3TRPC_MSG_CALL_RESP;
                resp->hdr.flags           = 0;
                resp->hdr.catalog_version = cur_cat_ver;
                resp->peer                = task->peer;
                resp->status              = X3TRPC_ERR_NOT_FOUND;
                resp->payload_len         = 0;
                resp->hdr.payload_len     = 0;
                resp->payload_ptr         = resp->payload_buf;
                resp->dyn_payload         = NULL;

                bool pushed = false;
                while (X3TRPC_ATOMIC_LOAD_B(w->running)) {
                    if (x3t_spsc_queue_push(w->tx_q, resp)) {
                        pushed = true;
                        break;
                    }
                    x3t_thread_yield();
                }
                if (!pushed)
                    x3t_mempool_free(w->work_pool, resp);
            }
        } else {
            x3t_mutex_lock(&s->session_mutex);
            s->stats.total_oneway_calls++;
            x3t_mutex_unlock(&s->session_mutex);
        }

        if (task->dyn_payload) {
            free(task->dyn_payload);
            task->dyn_payload = NULL;
        }
        x3t_mempool_free(w->work_pool, task);
    }
}

/* ========================================================================== */
/* Server I/O Thread                                                          */
/* ========================================================================== */

typedef struct x3trpc_tx_batch_meta {
    x3t_endpoint_t peer;
    uint64_t       session_id;
    uint32_t       proc_id;
    uint32_t       call_id;
    int32_t        status;
    const uint8_t* wire_ptr;
    size_t         wire_len;
} x3trpc_tx_batch_meta_t;

static void x3trpc_server_send_simple_status(x3trpc_server_t* s,
                                             const x3trpc_wire_hdr_t* req_hdr,
                                             const x3t_endpoint_t* peer,
                                             int32_t status,
                                             const x3trpc_crypto_hooks_t* crypto,
                                             const x3trpc_monitor_hook_t* monitor,
                                             bool enable_checksum,
                                             uint64_t now_ms) {
    uint8_t status_body[4];
    x3t_bb_t sbb;
    bb_init(&sbb, (char*)status_body, sizeof(status_body));
    bb_write_int(&sbb, status);

    x3trpc_wire_hdr_t resp_hdr = *req_hdr;
    resp_hdr.msg_type    = X3TRPC_MSG_CALL_RESP;
    resp_hdr.flags       = 0;
    resp_hdr.payload_len = 4u;

    uint32_t mtu = x3trpc_get_transport_mtu(s->transport);
    size_t sent_bytes = 0;
    if (x3trpc_send_msg_unified(s->transport, peer, &resp_hdr, status_body, 4u, mtu,
                                enable_checksum, crypto, monitor, &sent_bytes) == X3TRPC_OK) {
        x3t_mutex_lock(&s->rate_mutex);
        x3trpc_rate_tracker_add_tx(&s->rate, sent_bytes, now_ms);
        x3t_mutex_unlock(&s->rate_mutex);
    }
}

static uint64_t x3trpc_server_find_sid_by_peer_locked(const x3trpc_server_t* s, const x3t_endpoint_t* peer) {
    for (size_t i = 0; i < X3T_COUNT(s->sessions); ++i) {
        if (s->sessions[i].active && s->sessions[i].authenticated &&
            x3t_endpoint_equal(&s->sessions[i].peer, peer))
            return s->sessions[i].session_id;
    }
    return 0;
}

static void x3trpc_server_io_worker(void* arg) {
    x3trpc_server_t* s = (x3trpc_server_t*)arg;
    x3t_rx_msg_t rx_batch[32];
    x3t_tx_msg_t tx_batch[32];
    x3t_iovec_t  tx_iovs[32];
    x3trpc_tx_batch_meta_t tx_meta[32];
    uint64_t next_reasm_purge_ms = x3t_time_ms() + 1000ULL;
    uint32_t io_err_streak = 0;

    while (X3TRPC_ATOMIC_LOAD_B(s->running)) {
        /* Tear-free snapshot of runtime config hooks once per loop iteration */
        x3trpc_crypto_hooks_t crypto_snap;
        x3trpc_monitor_hook_t monitor_snap;
        bool enable_checksum = false;
        x3t_mutex_lock(&s->cfg_mutex);
        crypto_snap     = s->cfg.crypto_hooks;
        monitor_snap    = s->cfg.monitor_hook;
        enable_checksum = s->cfg.enable_checksum;
        x3t_mutex_unlock(&s->cfg_mutex);

        /* Flush pending live CATALOG_PUSH strictly on this I/O thread */
        uint32_t want_push_ver = X3TRPC_ATOMIC_LOAD_U32(s->pending_catalog_push_ver);
        if (want_push_ver != s->last_catalog_push_ver)
            x3trpc_server_flush_catalog_push(s, &crypto_snap, &monitor_snap, enable_checksum);

        int rx_cnt = x3t_transport_recv_batch(s->transport, rx_batch, X3T_COUNT(rx_batch));
        if (rx_cnt > 0) {
            io_err_streak = 0;
            const uint64_t now_us = x3t_time_us();
            const uint64_t now_ms = now_us / 1000ULL;

            x3t_mutex_lock(&s->session_mutex);
            s->stats.total_requests_recvd += (uint64_t)rx_cnt;
            x3t_mutex_unlock(&s->session_mutex);

            for (int i = 0; i < rx_cnt; ++i) {
                uint8_t* wire = (uint8_t*)rx_batch[i].payload;
                size_t wire_len = rx_batch[i].len;
                if (!wire || wire_len == 0)
                    continue;

                x3t_mutex_lock(&s->rate_mutex);
                x3trpc_rate_tracker_add_rx(&s->rate, wire_len, now_ms);
                x3t_mutex_unlock(&s->rate_mutex);

                if (monitor_snap.on_rx)
                    monitor_snap.on_rx(wire, wire_len, &rx_batch[i].src, monitor_snap.userptr);

                size_t plain_offset = 0;
                size_t plain_len = wire_len;
                if (crypto_snap.decrypt_rx) {
                    uint64_t hint_sid = 0;
                    x3t_mutex_lock(&s->session_mutex);
                    hint_sid = x3trpc_server_find_sid_by_peer_locked(s, &rx_batch[i].src);
                    x3t_mutex_unlock(&s->session_mutex);

                    size_t out_off = 0;
                    size_t out_len = 0;
                    if (crypto_snap.decrypt_rx(wire, wire_len, hint_sid, &rx_batch[i].src,
                                               &out_off, &out_len, crypto_snap.userptr) != 0 ||
                        out_off > wire_len || out_len > wire_len - out_off) {
                        x3t_mutex_lock(&s->rate_mutex);
                        x3trpc_rate_tracker_add_corrupted(&s->rate, now_ms);
                        x3t_mutex_unlock(&s->rate_mutex);
                        continue;
                    }
                    plain_offset = out_off;
                    plain_len = out_len;
                }

                if (plain_len < sizeof(x3trpc_wire_hdr_t))
                    continue;
                const uint8_t* plain_ptr = wire + plain_offset;

                x3trpc_wire_hdr_t hdr;
                x3trpc_decode_hdr(&hdr, (const x3trpc_wire_hdr_t*)plain_ptr);

                if (hdr.magic != X3TRPC_WIRE_MAGIC)
                    continue;

                /* Reject checksum downgrade when server requires checksums */
                if (enable_checksum && (hdr.flags & X3TRPC_WIRE_FLAG_CHECKSUM) == 0) {
                    x3t_mutex_lock(&s->rate_mutex);
                    x3trpc_rate_tracker_add_corrupted(&s->rate, now_ms);
                    x3t_mutex_unlock(&s->rate_mutex);
                    continue;
                }

                /* Checksum integrity verification BEFORE header payload_len check */
                size_t plain_len_with_crc = plain_len;
                if ((hdr.flags & X3TRPC_WIRE_FLAG_CHECKSUM) != 0) {
                    if (plain_len < sizeof(x3trpc_wire_hdr_t) + sizeof(uint32_t) ||
                        !x3t_packet_verify_crc32c(plain_ptr, plain_len)) {
                        x3t_mutex_lock(&s->rate_mutex);
                        x3trpc_rate_tracker_add_corrupted(&s->rate, now_ms);
                        x3t_mutex_unlock(&s->rate_mutex);

                        x3t_mutex_lock(&s->session_mutex);
                        x3trpc_session_t* c_sess = x3trpc_server_find_session(s, hdr.session_id, &rx_batch[i].src);
                        if (c_sess)
                            x3trpc_rate_tracker_add_corrupted(&c_sess->rate, now_ms);
                        x3t_mutex_unlock(&s->session_mutex);
                        continue;
                    }
                    plain_len -= sizeof(uint32_t);
                }

                /* Strict wire protocol version, msg_type, and exact payload_len verification */
                if (hdr.version != X3TRPC_WIRE_VERSION)
                    continue;
                if (hdr.msg_type != X3TRPC_MSG_CALL_REQ && hdr.msg_type != X3TRPC_MSG_HEARTBEAT)
                    continue;
                if ((size_t)hdr.payload_len != plain_len_with_crc - sizeof(x3trpc_wire_hdr_t))
                    continue;

                /* Check session ownership and ban status under one lock acquisition */
                bool is_authed_session = false;
                bool is_banned = false;
                bool silent_drop_ban = true;
                x3t_mutex_lock(&s->session_mutex);
                x3trpc_session_t* req_sess = x3trpc_server_find_session(s, hdr.session_id, &rx_batch[i].src);
                if (req_sess && req_sess->authenticated) {
                    is_authed_session = true;
                    req_sess->last_activity_ms = now_ms;
                    x3trpc_rate_tracker_add_rx(&req_sess->rate, wire_len, now_ms);
                } else {
                    is_banned = x3trpc_server_is_banned_locked(s, &rx_batch[i].src, now_ms);
                    silent_drop_ban = s->cfg.ban_policy.silent_drop;
                    if (is_banned)
                        s->stats.total_banned_drops++;
                }
                x3t_mutex_unlock(&s->session_mutex);

                if (is_banned) {
                    if (!silent_drop_ban && hdr.msg_type == X3TRPC_MSG_CALL_REQ &&
                        (hdr.flags & X3TRPC_WIRE_FLAG_ONEWAY) == 0)
                        x3trpc_server_send_simple_status(s, &hdr, &rx_batch[i].src, X3TRPC_ERR_BANNED,
                                                         &crypto_snap, &monitor_snap, enable_checksum, now_ms);
                    continue;
                }

                /* Fast-path authenticated heartbeat & ping echo handling */
                if (hdr.msg_type == X3TRPC_MSG_HEARTBEAT) {
                    if (!is_authed_session || (hdr.flags & X3TRPC_WIRE_FLAG_FRAG) != 0)
                        continue;

                    size_t body_len = plain_len - sizeof(x3trpc_wire_hdr_t);
                    if (body_len > 24u)
                        continue; /* Reject oversized heartbeat bodies before pong construction */

                    uint8_t pong_body[24];
                    memset(pong_body, 0, sizeof(pong_body));
                    if (body_len > 0)
                        memcpy(pong_body, plain_ptr + sizeof(x3trpc_wire_hdr_t), body_len);

                    x3t_mutex_lock(&s->session_mutex);
                    x3trpc_session_t* sess = x3trpc_server_find_session(s, hdr.session_id, &rx_batch[i].src);
                    if (sess && sess->authenticated) {
                        if (body_len >= 16u) {
                            uint32_t c_srtt = 0;
                            uint32_t c_rtt = 0;
                            memcpy(&c_srtt, pong_body + 8u, sizeof(uint32_t));
                            memcpy(&c_rtt, pong_body + 12u, sizeof(uint32_t));
                            c_srtt = x3t_ntoh32(c_srtt);
                            c_rtt  = x3t_ntoh32(c_rtt);
                            sess->ping.rtt_ms  = c_rtt;
                            sess->ping.srtt_ms = c_srtt;
                            if (!sess->rtt_initialized || c_rtt < sess->ping.min_rtt_ms)
                                sess->ping.min_rtt_ms = c_rtt;
                            if (!sess->rtt_initialized || c_rtt > sess->ping.max_rtt_ms)
                                sess->ping.max_rtt_ms = c_rtt;
                            sess->rtt_initialized = true;
                        }
                        if (body_len >= 24u) {
                            uint32_t c_rttvar = 0;
                            uint32_t c_rto = 0;
                            memcpy(&c_rttvar, pong_body + 16u, sizeof(uint32_t));
                            memcpy(&c_rto, pong_body + 20u, sizeof(uint32_t));
                            sess->ping.rttvar_ms = x3t_ntoh32(c_rttvar);
                            sess->ping.rto_ms    = x3t_ntoh32(c_rto);
                        }
                    }
                    x3t_mutex_unlock(&s->session_mutex);

                    if ((hdr.flags & X3TRPC_WIRE_FLAG_ONEWAY) == 0) {
                        x3t_mutex_lock(&s->reg_mutex);
                        uint32_t srv_cat_ver = s->catalog_version;
                        x3t_mutex_unlock(&s->reg_mutex);

                        x3trpc_wire_hdr_t pong_hdr = hdr;
                        pong_hdr.msg_type        = X3TRPC_MSG_HEARTBEAT;
                        pong_hdr.flags           = X3TRPC_WIRE_FLAG_ONEWAY;
                        pong_hdr.catalog_version = srv_cat_ver;
                        if (enable_checksum)
                            pong_hdr.flags |= X3TRPC_WIRE_FLAG_CHECKSUM;
                        if (crypto_snap.encrypt_tx)
                            pong_hdr.flags |= X3TRPC_WIRE_FLAG_CRYPTO;
                        pong_hdr.payload_len = (uint32_t)(body_len + (enable_checksum ? sizeof(uint32_t) : 0u));

                        size_t headroom = X3T_MIN((size_t)crypto_snap.headroom_bytes, (size_t)X3TRPC_MAX_CRYPTO_HEADROOM_BYTES);
                        size_t tailroom = X3T_MIN((size_t)crypto_snap.tailroom_bytes, (size_t)X3TRPC_MAX_CRYPTO_TAILROOM_BYTES);
                        uint8_t pong_slab[X3TRPC_MAX_CRYPTO_HEADROOM_BYTES + sizeof(x3trpc_wire_hdr_t) +
                                          24u + sizeof(uint32_t) + X3TRPC_MAX_CRYPTO_TAILROOM_BYTES];
                        memset(pong_slab, 0, sizeof(pong_slab));

                        uint8_t* p_wire = pong_slab + headroom;
                        x3trpc_encode_hdr((x3trpc_wire_hdr_t*)p_wire, &pong_hdr);
                        if (body_len > 0)
                            memcpy(p_wire + sizeof(x3trpc_wire_hdr_t), pong_body, body_len);

                        size_t pong_plain_len = sizeof(x3trpc_wire_hdr_t) + body_len;
                        if (enable_checksum) {
                            x3t_packet_append_crc32c(p_wire, pong_plain_len);
                            pong_plain_len += sizeof(uint32_t);
                        }

                        size_t tx_off = 0;
                        size_t tx_len = 0;
                        if (x3trpc_apply_tx_crypto_and_monitor(pong_slab, headroom, pong_plain_len, tailroom,
                                                               pong_hdr.session_id, &rx_batch[i].src,
                                                               &crypto_snap, &monitor_snap,
                                                               &tx_off, &tx_len) == X3TRPC_OK) {
                            x3t_iovec_t p_iov = { pong_slab + tx_off, tx_len };
                            x3t_tx_msg_t p_tx = { rx_batch[i].src, &p_iov, 1u, 0u };
                            size_t sent_bytes = 0;
                            if (x3trpc_transport_send_all(s->transport, &p_tx, 1u, NULL, &sent_bytes) == X3TRPC_OK) {
                                x3t_mutex_lock(&s->rate_mutex);
                                x3trpc_rate_tracker_add_tx(&s->rate, sent_bytes, now_ms);
                                x3t_mutex_unlock(&s->rate_mutex);

                                x3t_mutex_lock(&s->session_mutex);
                                x3trpc_session_t* ts = x3trpc_server_find_session(s, hdr.session_id, &rx_batch[i].src);
                                if (ts)
                                    x3trpc_rate_tracker_add_tx(&ts->rate, sent_bytes, now_ms);
                                x3t_mutex_unlock(&s->session_mutex);
                            }
                        }
                    }
                    continue;
                }

                /* Only X3TRPC_MSG_CALL_REQ reaches here */
                x3trpc_wire_hdr_t eff_hdr = hdr;
                const uint8_t* eff_body = plain_ptr + sizeof(x3trpc_wire_hdr_t);
                size_t eff_body_len = plain_len - sizeof(x3trpc_wire_hdr_t);
                uint8_t* assembled_buf = NULL;
                bool is_assembled = false;

                if ((hdr.flags & X3TRPC_WIRE_FLAG_FRAG) != 0) {
                    /* Reject pre-auth fragmented packets to prevent unauthenticated reassembly DoS */
                    if (!is_authed_session)
                        continue;

                    uint32_t assembled_len = 0;
                    x3trpc_wire_hdr_t assembled_hdr;
                    int res = x3trpc_reassembly_process_fragment(&s->reassembly_tbl,
                                                                 &rx_batch[i].src,
                                                                 &hdr,
                                                                 eff_body,
                                                                 eff_body_len,
                                                                 now_ms,
                                                                 &assembled_buf,
                                                                 &assembled_len,
                                                                 &assembled_hdr);
                    if (res < 0) {
                        x3t_mutex_lock(&s->rate_mutex);
                        x3trpc_rate_tracker_add_corrupted(&s->rate, now_ms);
                        x3t_mutex_unlock(&s->rate_mutex);
                        continue;
                    }
                    if (res == 0)
                        continue;
                    eff_hdr      = assembled_hdr;
                    eff_body     = assembled_buf;
                    eff_body_len = assembled_len;
                    is_assembled = true;
                }

                /* Consult hardened reply_cache ONLY for authenticated CALL_REQ (never AUTH) */
                if (is_authed_session &&
                    eff_hdr.msg_type == X3TRPC_MSG_CALL_REQ &&
                    eff_hdr.proc_id != X3TRPC_SVC_AUTH &&
                    (eff_hdr.flags & X3TRPC_WIRE_FLAG_ONEWAY) == 0 &&
                    eff_hdr.call_id != 0) {
                    size_t cached_len = 0;
                    if (x3trpc_server_lookup_reply_cache(s, &rx_batch[i].src, eff_hdr.session_id,
                                                         eff_hdr.proc_id, eff_hdr.call_id, now_ms,
                                                         s->io_cache_tx_buf, sizeof(s->io_cache_tx_buf),
                                                         &cached_len)) {
                        x3t_iovec_t dup_iov = { s->io_cache_tx_buf, cached_len };
                        x3t_tx_msg_t dup_tx = { rx_batch[i].src, &dup_iov, 1u, 0u };
                        size_t sent_bytes = 0;
                        if (x3trpc_transport_send_all(s->transport, &dup_tx, 1u, NULL, &sent_bytes) == X3TRPC_OK) {
                            x3t_mutex_lock(&s->rate_mutex);
                            x3trpc_rate_tracker_add_tx(&s->rate, sent_bytes, now_ms);
                            x3t_mutex_unlock(&s->rate_mutex);

                            x3t_mutex_lock(&s->session_mutex);
                            x3trpc_session_t* ts = x3trpc_server_find_session(s, eff_hdr.session_id, &rx_batch[i].src);
                            if (ts)
                                x3trpc_rate_tracker_add_tx(&ts->rate, sent_bytes, now_ms);
                            x3t_mutex_unlock(&s->session_mutex);
                        }
                        if (is_assembled && assembled_buf)
                            free(assembled_buf);
                        continue;
                    }
                }

                uint32_t wid = (s->next_worker_rr++) % s->worker_count;
                x3trpc_worker_t* w = &s->workers[wid];
                x3trpc_task_t* task = (x3trpc_task_t*)x3t_mempool_alloc(w->work_pool);
                if (!task) {
                    if (is_assembled && assembled_buf)
                        free(assembled_buf);
                    continue;
                }

                task->hdr             = eff_hdr;
                task->peer            = rx_batch[i].src;
                task->rx_timestamp_us = now_us;
                task->payload_len     = (uint32_t)eff_body_len;
                task->payload_ptr     = task->payload_buf;
                task->dyn_payload     = NULL;

                bool payload_ok = true;
                if (is_assembled) {
                    if (eff_body_len <= sizeof(task->payload_buf)) {
                        if (eff_body_len > 0)
                            memcpy(task->payload_buf, assembled_buf, eff_body_len);
                        free(assembled_buf);
                    } else {
                        task->payload_ptr = assembled_buf;
                        task->dyn_payload = assembled_buf;
                    }
                } else if (eff_body_len <= sizeof(task->payload_buf)) {
                    if (eff_body_len > 0)
                        memcpy(task->payload_buf, eff_body, eff_body_len);
                } else {
                    task->dyn_payload = (uint8_t*)malloc(eff_body_len);
                    if (task->dyn_payload) {
                        memcpy(task->dyn_payload, eff_body, eff_body_len);
                        task->payload_ptr = task->dyn_payload;
                    } else
                        payload_ok = false;
                }

                if (!payload_ok) {
                    x3t_mempool_free(w->work_pool, task);
                    continue;
                }

                bool pushed = false;
                if ((eff_hdr.flags & X3TRPC_WIRE_FLAG_HIGHPRIOR) != 0) {
                    x3t_mutex_lock(&s->session_mutex);
                    s->stats.total_highprior_calls++;
                    x3t_mutex_unlock(&s->session_mutex);
                    pushed = x3t_spsc_queue_push(w->hi_q, task);
                } else
                    pushed = x3t_spsc_queue_push(w->norm_q, task);

                if (!pushed) {
                    if (task->dyn_payload)
                        free(task->dyn_payload);
                    x3t_mempool_free(w->work_pool, task);
                }
            }
            x3t_transport_release_batch(s->transport, rx_batch, (size_t)rx_cnt);
        } else if (rx_cnt < 0 && rx_cnt != X3T_ERR_WOULD_BLOCK) {
            /* Back off on fatal transport error (X3T_ERR_NOT_READY / X3T_ERR_IO) to prevent 100% CPU spin */
            if (io_err_streak < 10u)
                io_err_streak++;
            x3t_thread_sleep_ms(io_err_streak);
        }

        /* Collect ready worker responses and send single/fragmented frames */
        size_t tx_ready = 0;
        uint32_t mtu = x3trpc_get_transport_mtu(s->transport);
        x3trpc_tx_geom_t geom;
        bool geom_ok = x3trpc_calc_tx_geom(mtu, &crypto_snap, enable_checksum, &geom);

        for (uint32_t wid = 0; wid < s->worker_count && tx_ready < X3T_COUNT(tx_batch); ++wid) {
            x3trpc_worker_t* w = &s->workers[wid];
            void* resp_ptr = NULL;
            while (tx_ready < X3T_COUNT(tx_batch) && x3t_spsc_queue_pop(w->tx_q, &resp_ptr)) {
                x3trpc_resp_task_t* resp = (x3trpc_resp_task_t*)resp_ptr;

                if (!geom_ok || resp->payload_len > UINT32_MAX - 4u) {
                    if (resp->dyn_payload)
                        free(resp->dyn_payload);
                    x3t_mempool_free(w->work_pool, resp);
                    continue;
                }

                uint32_t total_resp_payload = 4u + resp->payload_len;
                const uint8_t* resp_payload_src = resp->payload_ptr ? resp->payload_ptr : resp->payload_buf;

                uint8_t* full_resp_payload = s->io_resp_buf;
                uint8_t* dyn_resp_buf = NULL;
                int32_t eff_status = resp->status;

                if (total_resp_payload > sizeof(s->io_resp_buf)) {
                    dyn_resp_buf = (uint8_t*)malloc(total_resp_payload);
                    if (dyn_resp_buf)
                        full_resp_payload = dyn_resp_buf;
                    else {
                        /* OOM fallback: send clean 4-byte X3TRPC_ERR_NO_MEM status, never stale bytes */
                        eff_status = X3TRPC_ERR_NO_MEM;
                        total_resp_payload = 4u;
                        resp_payload_src = NULL;
                        full_resp_payload = s->io_resp_buf;
                    }
                }

                x3t_bb_t resp_bb;
                bb_init(&resp_bb, (char*)full_resp_payload, total_resp_payload);
                bb_write_int(&resp_bb, eff_status);
                if (total_resp_payload > 4u && resp_payload_src)
                    bb_write_bytes(&resp_bb, resp_payload_src, total_resp_payload - 4u);

                size_t single_slab_needed = geom.headroom + sizeof(x3trpc_wire_hdr_t) +
                                            (size_t)total_resp_payload + geom.crc_len + geom.tailroom;

                if ((size_t)total_resp_payload <= geom.max_single_payload &&
                    single_slab_needed <= sizeof(s->io_tx_wire_bufs[0])) {
                    x3trpc_wire_hdr_t w_hdr = resp->hdr;
                    w_hdr.flags &= (uint8_t)(0xFFu & ~(uint32_t)(X3TRPC_WIRE_FLAG_FRAG | X3TRPC_WIRE_FLAG_CHECKSUM));
                    if (enable_checksum)
                        w_hdr.flags |= X3TRPC_WIRE_FLAG_CHECKSUM;
                    if (crypto_snap.encrypt_tx)
                        w_hdr.flags |= X3TRPC_WIRE_FLAG_CRYPTO;
                    w_hdr.payload_len = total_resp_payload + (uint32_t)geom.crc_len;

                    uint8_t* pbase = s->io_tx_wire_bufs[tx_ready] + geom.headroom;
                    x3trpc_encode_hdr((x3trpc_wire_hdr_t*)pbase, &w_hdr);
                    memcpy(pbase + sizeof(x3trpc_wire_hdr_t), full_resp_payload, total_resp_payload);

                    size_t plain_len = sizeof(x3trpc_wire_hdr_t) + (size_t)total_resp_payload;
                    if (enable_checksum) {
                        x3t_packet_append_crc32c(pbase, plain_len);
                        plain_len += sizeof(uint32_t);
                    }

                    size_t wire_off = 0;
                    size_t wire_len = 0;
                    if (x3trpc_apply_tx_crypto_and_monitor(s->io_tx_wire_bufs[tx_ready], geom.headroom,
                                                           plain_len, geom.tailroom, w_hdr.session_id,
                                                           &resp->peer, &crypto_snap, &monitor_snap,
                                                           &wire_off, &wire_len) == X3TRPC_OK &&
                        wire_len <= (size_t)mtu) {
                        uint8_t* final_tx = s->io_tx_wire_bufs[tx_ready] + wire_off;
                        tx_iovs[tx_ready].iov_base  = final_tx;
                        tx_iovs[tx_ready].iov_len   = wire_len;
                        tx_batch[tx_ready].dst       = resp->peer;
                        tx_batch[tx_ready].iov       = &tx_iovs[tx_ready];
                        tx_batch[tx_ready].iov_count = 1u;
                        tx_batch[tx_ready].flags     = 0u;

                        tx_meta[tx_ready].peer       = resp->peer;
                        tx_meta[tx_ready].session_id = w_hdr.session_id;
                        tx_meta[tx_ready].proc_id    = w_hdr.proc_id;
                        tx_meta[tx_ready].call_id    = w_hdr.call_id;
                        tx_meta[tx_ready].status     = eff_status;
                        tx_meta[tx_ready].wire_ptr   = final_tx;
                        tx_meta[tx_ready].wire_len   = wire_len;
                        tx_ready++;
                    }
                } else {
                    /* Send fragmented response using uninflated total_resp_payload (no +4 over-read) */
                    size_t sent_bytes = 0;
                    if (x3trpc_send_msg_unified(s->transport, &resp->peer, &resp->hdr,
                                                full_resp_payload, total_resp_payload, mtu,
                                                enable_checksum, &crypto_snap, &monitor_snap,
                                                &sent_bytes) == X3TRPC_OK) {
                        uint64_t tx_now_ms = x3t_time_ms();
                        x3t_mutex_lock(&s->session_mutex);
                        s->stats.total_responses_sent++;
                        x3trpc_session_t* tx_sess = x3trpc_server_find_session(s, resp->hdr.session_id, &resp->peer);
                        if (tx_sess)
                            x3trpc_rate_tracker_add_tx(&tx_sess->rate, sent_bytes, tx_now_ms);
                        x3t_mutex_unlock(&s->session_mutex);

                        x3t_mutex_lock(&s->rate_mutex);
                        x3trpc_rate_tracker_add_tx(&s->rate, sent_bytes, tx_now_ms);
                        x3t_mutex_unlock(&s->rate_mutex);
                    }
                }

                if (dyn_resp_buf)
                    free(dyn_resp_buf);
                if (resp->dyn_payload) {
                    free(resp->dyn_payload);
                    resp->dyn_payload = NULL;
                }
                x3t_mempool_free(w->work_pool, resp);
            }
        }

        if (tx_ready > 0) {
            size_t sent_cnt = 0;
            size_t sent_bytes_total = 0;
            x3trpc_transport_send_all(s->transport, tx_batch, tx_ready, &sent_cnt, &sent_bytes_total);
            if (sent_cnt > 0) {
                const uint64_t tx_now_ms = x3t_time_ms();
                x3t_mutex_lock(&s->session_mutex);
                s->stats.total_responses_sent += (uint64_t)sent_cnt;
                for (size_t t = 0; t < sent_cnt; ++t) {
                    x3trpc_session_t* tx_sess = x3trpc_server_find_session(s, tx_meta[t].session_id, &tx_meta[t].peer);
                    if (tx_sess)
                        x3trpc_rate_tracker_add_tx(&tx_sess->rate, tx_meta[t].wire_len, tx_now_ms);
                }
                x3t_mutex_unlock(&s->session_mutex);

                x3t_mutex_lock(&s->rate_mutex);
                x3trpc_rate_tracker_add_tx(&s->rate, sent_bytes_total, tx_now_ms);
                x3t_mutex_unlock(&s->rate_mutex);

                /* Insert into reply_cache ONLY after confirmed send and ONLY for OK non-AUTH replies */
                for (size_t t = 0; t < sent_cnt; ++t) {
                    if (tx_meta[t].status == X3TRPC_OK &&
                        tx_meta[t].session_id != 0 &&
                        tx_meta[t].call_id != 0 &&
                        tx_meta[t].proc_id != X3TRPC_SVC_AUTH) {
                        x3trpc_server_store_reply_cache(s, &tx_meta[t].peer, tx_meta[t].session_id,
                                                        tx_meta[t].proc_id, tx_meta[t].call_id,
                                                        tx_meta[t].wire_ptr, tx_meta[t].wire_len,
                                                        tx_now_ms);
                    }
                }
            }
        } else if (rx_cnt <= 0) {
            bool any_active = false;
            for (uint32_t wid = 0; wid < s->worker_count; ++wid) {
                if (x3t_spsc_queue_count(s->workers[wid].tx_q) > 0 ||
                    x3t_spsc_queue_count(s->workers[wid].norm_q) > 0 ||
                    x3t_spsc_queue_count(s->workers[wid].hi_q) > 0) {
                    any_active = true;
                    break;
                }
            }
            if (any_active)
                x3t_thread_yield();
            else {
                x3t_result_t prc = x3t_transport_poll(s->transport, 1u);
                if (prc != X3T_OK && prc != X3T_ERR_WOULD_BLOCK)
                    x3t_thread_sleep_ms(2u);
            }
        }

        const uint64_t now_ms = x3t_time_ms();
        if (now_ms >= next_reasm_purge_ms) {
            next_reasm_purge_ms = now_ms + 1000ULL;
            uint32_t expired_frags = x3trpc_reassembly_purge(&s->reassembly_tbl, now_ms);
            if (expired_frags > 0) {
                x3t_mutex_lock(&s->rate_mutex);
                x3trpc_rate_tracker_add_unacked(&s->rate, expired_frags, now_ms);
                x3t_mutex_unlock(&s->rate_mutex);
            }
        }

        x3t_mutex_lock(&s->session_mutex);
        if (s->cfg.session_timeout_ms > 0 && now_ms >= s->next_session_reap_ms) {
            s->next_session_reap_ms = now_ms + x3trpc_calc_reap_interval_ms(s->cfg.session_timeout_ms);
            x3trpc_server_reap_sessions_locked(s, now_ms);
        }
        x3t_mutex_unlock(&s->session_mutex);
    }
}

/* ========================================================================== */
/* RPC Client Implementation & Structure Layout                               */
/* ========================================================================== */

#define X3TRPC_CALL_INLINE_FRAGS 16u

typedef struct x3trpc_pending_call {
    uint32_t          call_id;
    uint32_t          proc_id;
    bool              is_async;
    bool              completed;
    int32_t           status;
    x3trpc_async_cb_t async_cb;
    void*             userptr;
    void*             ctxptr;

    x3trpc_arg_t*     sync_out_args;
    size_t            sync_out_count;
    x3t_cond_t        cond;
    x3t_mutex_t       mutex;

    uint64_t          start_time_ms;
    uint64_t          deadline_ms;
    uint64_t          next_retry_ms;
    uint32_t          retries_sent;
    uint8_t*          raw_req;
    size_t            raw_req_len;
    uint16_t          frag_count;
    uint32_t          inline_frag_lens[X3TRPC_CALL_INLINE_FRAGS];
    uint32_t          inline_frag_offsets[X3TRPC_CALL_INLINE_FRAGS];
    uint32_t*         frag_lens;
    uint32_t*         frag_offsets;
    bool              reserved;
    bool              active;
} x3trpc_pending_call_t;

typedef struct x3trpc_cancelled_cb {
    x3trpc_async_cb_t cb;
    void*             userptr;
    void*             ctxptr;
} x3trpc_cancelled_cb_t;

static void x3trpc_free_call_req(x3trpc_pending_call_t* call) {
    if (!call)
        return;
    if (call->raw_req) {
        free(call->raw_req);
        call->raw_req = NULL;
    }
    if (call->frag_lens && call->frag_lens != call->inline_frag_lens)
        free(call->frag_lens);
    call->frag_lens = NULL;
    if (call->frag_offsets && call->frag_offsets != call->inline_frag_offsets)
        free(call->frag_offsets);
    call->frag_offsets = NULL;
    call->frag_count = 0;
    call->raw_req_len = 0;
}

/*
 * Client lock hierarchy (ALWAYS acquire in this strict order):
 *   1. reconnect_mutex
 *   2. lock
 *   3. pending[i].mutex
 *   4. tx_mutex
 *   5. rate_mutex
 *   6. reassembly_tbl.lock
 */
struct x3trpc_client {
    x3trpc_client_config_t cfg;
    char                   auth_secret_buf[X3TRPC_MAX_AUTH_SECRET_LEN];
    bool                   has_auth_secret;

    x3t_transport_t*       transport;
    uint32_t               transport_refs;
    bool                   transport_closing;
    bool                   transport_is_reliable;
    x3t_cond_t             transport_idle_cond;

    x3t_endpoint_t         server_ep;
    x3t_thread_t*          io_thread;
    X3TRPC_ATOMIC_BOOL     running;
    X3TRPC_ATOMIC_BOOL     connected;
    X3TRPC_ATOMIC_U32      rto_ms_atomic;

    uint64_t               session_id;
    uint64_t               connect_gen;
    uint32_t               catalog_version;
    uint32_t               next_call_id;
    uint64_t               next_heartbeat_ms;
    bool                   catalog_resync_inflight;

    /* Adaptive RTT / RTO Estimation (Jacobson/Karn) */
    uint32_t               srtt_ms;
    uint32_t               rttvar_ms;
    uint32_t               rto_ms;
    bool                   rtt_initialized;

    /* Synchronization & Local Cached Catalog */
    x3t_mutex_t            reconnect_mutex;
    x3t_mutex_t            lock;
    x3t_mutex_t            tx_mutex;
    x3trpc_catalog_entry_t catalog[X3TRPC_MAX_PROCEDURES];
    size_t                 catalog_count;
    x3trpc_catalog_update_cb_t catalog_cb;
    void*                  catalog_cb_userptr;

    /* Reassembly Table for incoming fragmented responses and pushes */
    x3trpc_reassembly_table_t reassembly_tbl;

    /* Pending Calls */
    x3trpc_pending_call_t  pending[X3TRPC_MAX_PENDING_CALLS];

    /* Telemetry & Stats */
    uint64_t               connected_at_ms;
    uint32_t               last_rtt_ms;
    uint32_t               min_rtt_ms;
    uint32_t               max_rtt_ms;
    x3t_mutex_t            rate_mutex;
    x3trpc_rate_tracker_t  rate;
    uint64_t               total_calls_sent;
    uint64_t               total_calls_completed;
    uint64_t               total_calls_timed_out;
    uint64_t               total_reconnects;
};

/* Forward declarations */
static void x3trpc_client_io_worker(void* arg);
static int32_t x3trpc_client_call_sync_internal(x3trpc_client_t* client,
                                                uint32_t proc_id,
                                                x3trpc_arg_t* args,
                                                size_t arg_count,
                                                uint32_t timeout_ms,
                                                bool allow_reconnect);
static x3trpc_result_t x3trpc_client_connect_locked(x3trpc_client_t* client, uint32_t timeout_ms);
static x3trpc_result_t x3trpc_client_reconnect_internal(x3trpc_client_t* client,
                                                        uint64_t observed_gen,
                                                        bool check_gen,
                                                        uint32_t timeout_ms,
                                                        bool with_backoff);

static x3t_transport_t* x3trpc_client_acquire_transport(x3trpc_client_t* c) {
    x3t_mutex_lock(&c->lock);
    x3t_transport_t* t = (!c->transport_closing) ? c->transport : NULL;
    if (t)
        c->transport_refs++;
    x3t_mutex_unlock(&c->lock);
    return t;
}

static void x3trpc_client_release_transport(x3trpc_client_t* c) {
    x3t_mutex_lock(&c->lock);
    if (c->transport_refs > 0)
        c->transport_refs--;
    if (c->transport_refs == 0 && c->transport_closing)
        x3t_cond_broadcast(&c->transport_idle_cond);
    x3t_mutex_unlock(&c->lock);
}

/* Update Jacobson/Karn RTT/RTO safely in uint64_t (caller MUST hold c->lock) */
static void x3trpc_client_update_rtt_locked(x3trpc_client_t* c, uint64_t raw_sample_ms) {
    uint32_t sample_rtt = (uint32_t)X3T_MIN(raw_sample_ms, (uint64_t)60000u);
    c->last_rtt_ms = sample_rtt;

    if (!c->rtt_initialized) {
        c->min_rtt_ms      = sample_rtt;
        c->max_rtt_ms      = sample_rtt;
        c->srtt_ms         = sample_rtt;
        c->rttvar_ms       = sample_rtt / 2u;
        c->rtt_initialized = true;
    } else {
        c->min_rtt_ms = X3T_MIN(c->min_rtt_ms, sample_rtt);
        c->max_rtt_ms = X3T_MAX(c->max_rtt_ms, sample_rtt);

        int64_t err = (int64_t)sample_rtt - (int64_t)c->srtt_ms;
        int64_t new_srtt = (int64_t)c->srtt_ms + (err / 8);
        c->srtt_ms = (new_srtt > 0) ? (uint32_t)new_srtt : 0u;

        uint64_t abs_err = (err < 0) ? (uint64_t)(-err) : (uint64_t)err;
        int64_t var_delta = ((int64_t)abs_err - (int64_t)c->rttvar_ms) / 4;
        int64_t new_var = (int64_t)c->rttvar_ms + var_delta;
        c->rttvar_ms = (new_var > 0) ? (uint32_t)new_var : 0u;
    }

    uint64_t rto = (uint64_t)c->srtt_ms + 4ULL * (uint64_t)c->rttvar_ms;
    c->rto_ms = (uint32_t)X3T_CLAMP(rto, 50ULL, 5000ULL);
    X3TRPC_ATOMIC_STORE_U32(c->rto_ms_atomic, c->rto_ms);
}

/* Retransmit pre-built call frames safely (acquires transport ref and tx_mutex; caller holds call->mutex) */
static void x3trpc_retransmit_call_locked(x3trpc_client_t* client,
                                          x3trpc_pending_call_t* call,
                                          x3t_transport_t* t,
                                          const x3t_endpoint_t* dst) {
    if (!client || !call || !t || !call->raw_req || call->frag_count == 0 ||
        !call->frag_lens || !call->frag_offsets)
        return;

    size_t bytes_sent = 0;
    x3t_mutex_lock(&client->tx_mutex);
    x3trpc_send_prepared_frames(t, dst, call->raw_req, call->frag_count,
                                call->frag_lens, call->frag_offsets, &bytes_sent);
    x3t_mutex_unlock(&client->tx_mutex);

    if (bytes_sent > 0) {
        uint64_t r_now = x3t_time_ms();
        x3t_mutex_lock(&client->rate_mutex);
        x3trpc_rate_tracker_add_tx(&client->rate, bytes_sent, r_now);
        x3trpc_rate_tracker_add_unacked(&client->rate, call->frag_count, r_now);
        x3t_mutex_unlock(&client->rate_mutex);
    }
}

/* Cancel all in-flight pending calls cleanly, collecting async callbacks to fire AFTER unlocking */
static size_t x3trpc_client_cancel_pending(x3trpc_client_t* client,
                                           x3trpc_cancelled_cb_t* out_cbs,
                                           size_t max_cbs) {
    size_t cb_cnt = 0;
    x3t_mutex_lock(&client->lock);
    for (size_t i = 0; i < X3T_COUNT(client->pending); ++i) {
        x3trpc_pending_call_t* p = &client->pending[i];
        x3t_mutex_lock(&p->mutex);
        if (p->active && !p->completed) {
            p->status    = X3TRPC_ERR_DISCONNECTED;
            p->completed = true;
            if (p->is_async) {
                if (p->async_cb && out_cbs && cb_cnt < max_cbs) {
                    out_cbs[cb_cnt].cb      = p->async_cb;
                    out_cbs[cb_cnt].userptr = p->userptr;
                    out_cbs[cb_cnt].ctxptr  = p->ctxptr;
                    cb_cnt++;
                }
                x3trpc_free_call_req(p);
                p->active   = false;
                p->reserved = false;
            } else {
                p->sync_out_args  = NULL;
                p->sync_out_count = 0;
                x3t_cond_broadcast(&p->cond);
            }
        }
        x3t_mutex_unlock(&p->mutex);
    }
    x3t_mutex_unlock(&client->lock);
    return cb_cnt;
}

static void x3trpc_client_teardown_transport_locked(x3trpc_client_t* client,
                                                    x3trpc_cancelled_cb_t* out_cbs,
                                                    size_t max_cbs,
                                                    size_t* out_cb_cnt) {
    X3TRPC_ATOMIC_STORE_B(client->running, false);
    X3TRPC_ATOMIC_STORE_B(client->connected, false);

    x3t_mutex_lock(&client->lock);
    client->transport_closing = true;
    client->connected_at_ms = 0;
    client->catalog_resync_inflight = false;
    x3t_mutex_unlock(&client->lock);

    /* Wake all blocked callers and collect pending async callbacks */
    size_t cbs = x3trpc_client_cancel_pending(client, out_cbs, max_cbs);
    if (out_cb_cnt)
        *out_cb_cnt = cbs;

    /* Join I/O thread before closing transport */
    if (client->io_thread) {
        x3t_thread_join(client->io_thread);
        x3t_thread_destroy(client->io_thread);
        client->io_thread = NULL;
    }

    /* Wait until all concurrent caller threads release transport references */
    x3t_mutex_lock(&client->lock);
    while (client->transport_refs > 0)
        x3t_cond_wait(&client->transport_idle_cond, &client->lock);
    x3t_transport_t* old_t = client->transport;
    client->transport = NULL;
    client->transport_closing = false;
    client->session_id = 0;
    x3t_mutex_unlock(&client->lock);

    if (old_t) {
        x3t_transport_close(old_t);
        x3t_transport_destroy(old_t);
    }

    x3trpc_reassembly_reset(&client->reassembly_tbl);
}

x3trpc_result_t x3trpc_client_create(x3trpc_client_t** out_client,
                                     const x3trpc_client_config_t* config) {
    assert(out_client && "out_client must not be NULL (contract violation)");

    x3trpc_client_t* c = (x3trpc_client_t*)calloc(1u, sizeof(x3trpc_client_t));
    if (!c)
        return X3TRPC_ERR_NO_MEM;

    x3t_mutex_init(&c->reconnect_mutex);
    x3t_mutex_init(&c->lock);
    x3t_mutex_init(&c->tx_mutex);
    x3t_mutex_init(&c->rate_mutex);
    x3t_cond_init(&c->transport_idle_cond);
    x3trpc_reassembly_init(&c->reassembly_tbl);
    for (size_t i = 0; i < X3T_COUNT(c->pending); ++i) {
        x3t_mutex_init(&c->pending[i].mutex);
        x3t_cond_init(&c->pending[i].cond);
    }

    if (config) {
        c->cfg = *config;
        if (c->cfg.reconnect_attempts > 0 && c->cfg.reconnect_backoff_ms == 0)
            c->cfg.reconnect_backoff_ms = 500u;
    } else {
        c->cfg.default_timeout_ms   = X3TRPC_DEFAULT_CALL_TIMEOUT_MS;
        c->cfg.retry_interval_ms    = X3TRPC_DEFAULT_RETRY_INTERVAL_MS;
        c->cfg.max_retries          = X3TRPC_DEFAULT_MAX_RETRIES;
        c->cfg.heartbeat_ms         = X3TRPC_DEFAULT_HEARTBEAT_MS;
        c->cfg.reconnect_attempts   = 3u;
        c->cfg.reconnect_backoff_ms = 500u;
    }

    x3trpc_result_t s_rc = x3trpc_copy_auth_secret(c->auth_secret_buf, &c->has_auth_secret,
                                                   c->cfg.auth_secret, 0u, false);
    if (s_rc != X3TRPC_OK) {
        x3trpc_client_destroy(c);
        return s_rc;
    }
    c->cfg.auth_secret = c->has_auth_secret ? c->auth_secret_buf : NULL;
    x3trpc_sanitize_crypto_hooks(&c->cfg.crypto_hooks);

    if (!c->cfg.transport_ops)
        c->cfg.transport_ops = &x3t_transport_udp_ops;
    if (c->cfg.default_timeout_ms == 0)
        c->cfg.default_timeout_ms = X3TRPC_DEFAULT_CALL_TIMEOUT_MS;
    if (c->cfg.retry_interval_ms == 0)
        c->cfg.retry_interval_ms = X3TRPC_DEFAULT_RETRY_INTERVAL_MS;
    if (c->cfg.heartbeat_ms == 0)
        c->cfg.heartbeat_ms = X3TRPC_DEFAULT_HEARTBEAT_MS;

    c->next_call_id = 1u;
    c->rto_ms       = c->cfg.retry_interval_ms;
    X3TRPC_ATOMIC_STORE_U32(c->rto_ms_atomic, c->rto_ms);
    c->srtt_ms         = 0;
    c->rttvar_ms       = 0;
    c->rtt_initialized = false;

    *out_client = c;
    return X3TRPC_OK;
}

void x3trpc_client_destroy(x3trpc_client_t* client) {
    if (!client)
        return;
    x3trpc_client_disconnect(client);

    for (size_t i = 0; i < X3T_COUNT(client->pending); ++i) {
        x3trpc_free_call_req(&client->pending[i]);
        x3t_mutex_destroy(&client->pending[i].mutex);
        x3t_cond_destroy(&client->pending[i].cond);
    }

    x3trpc_secure_zero(client->auth_secret_buf, sizeof(client->auth_secret_buf));
    x3trpc_reassembly_cleanup(&client->reassembly_tbl);
    x3t_cond_destroy(&client->transport_idle_cond);
    x3t_mutex_destroy(&client->rate_mutex);
    x3t_mutex_destroy(&client->tx_mutex);
    x3t_mutex_destroy(&client->lock);
    x3t_mutex_destroy(&client->reconnect_mutex);
    free(client);
}

static bool x3trpc_client_update_catalog_cache(x3trpc_client_t* client,
                                               const uint8_t* payload,
                                               size_t len,
                                               uint32_t new_ver,
                                               bool is_push) {
    if (!client || !payload || len < sizeof(uint16_t))
        return false;

    x3t_bb_t bb;
    bb_init(&bb, (char*)payload, len);
    uint16_t pcount = bb_read_u16(&bb);
    if (bb_has_error(&bb) || pcount > X3T_COUNT(client->catalog))
        return false;

    x3trpc_catalog_entry_t* parsed = NULL;
    if (pcount > 0) {
        parsed = (x3trpc_catalog_entry_t*)calloc(pcount, sizeof(x3trpc_catalog_entry_t));
        if (!parsed)
            return false;
    }

    bool parse_ok = true;
    for (uint16_t i = 0; i < pcount; ++i) {
        x3trpc_catalog_entry_t* entry = &parsed[i];
        entry->proc_id          = bb_read_u32(&bb);
        entry->flags            = bb_read_u32(&bb);
        entry->max_exec_time_us = bb_read_u32(&bb);

        uint16_t nlen = bb_read_u16(&bb);
        if (bb_has_error(&bb) || nlen >= X3TRPC_MAX_NAME_LEN) {
            parse_ok = false;
            break;
        }
        if (nlen > 0 && !bb_read_bytes(&bb, entry->name, nlen)) {
            parse_ok = false;
            break;
        }
        entry->name[nlen] = '\0';

        uint16_t acount = bb_read_u16(&bb);
        if (bb_has_error(&bb) || acount > X3T_COUNT(entry->args)) {
            parse_ok = false;
            break;
        }
        entry->arg_count = acount;

        for (size_t a = 0; a < entry->arg_count; ++a) {
            entry->args[a].type      = bb_read_u16(&bb);
            entry->args[a].flags     = bb_read_u16(&bb);
            entry->args[a].elem_size = bb_read_u32(&bb);
            entry->args[a].count     = bb_read_u32(&bb);
            entry->args[a].name      = NULL;
        }
        if (bb_has_error(&bb)) {
            parse_ok = false;
            break;
        }
    }

    if (!parse_ok || bb_has_error(&bb)) {
        if (parsed)
            free(parsed);
        return false;
    }

    x3trpc_catalog_update_cb_t cb = NULL;
    void* cb_userptr = NULL;
    uint32_t notify_ver = new_ver;

    x3t_mutex_lock(&client->lock);
    if (is_push && new_ver <= client->catalog_version) {
        x3t_mutex_unlock(&client->lock);
        if (parsed)
            free(parsed);
        return false;
    }
    if (pcount > 0)
        memcpy(client->catalog, parsed, (size_t)pcount * sizeof(x3trpc_catalog_entry_t));
    client->catalog_count = pcount;
    if (new_ver > client->catalog_version)
        client->catalog_version = new_ver;
    notify_ver = client->catalog_version;
    cb         = client->catalog_cb;
    cb_userptr = client->catalog_cb_userptr;
    x3t_mutex_unlock(&client->lock);

    if (parsed)
        free(parsed);

    /* Invoke user catalog callback OUTSIDE client->lock to prevent reentrancy deadlocks */
    if (cb)
        cb(client, notify_ver, cb_userptr);
    return true;
}

static void x3trpc_client_resync_catalog_cb(x3trpc_client_t* client,
                                            int32_t rpc_status,
                                            const x3trpc_arg_t* out_args,
                                            size_t out_count,
                                            void* userptr,
                                            void* ctxptr) {
    (void)ctxptr;
    uint32_t target_ver = (uint32_t)(uintptr_t)userptr;
    x3t_mutex_lock(&client->lock);
    client->catalog_resync_inflight = false;
    x3t_mutex_unlock(&client->lock);

    if (rpc_status == X3TRPC_OK && out_count >= 1u && out_args && out_args[0].data && out_args[0].count > 0)
        x3trpc_client_update_catalog_cache(client, (const uint8_t*)out_args[0].data,
                                           out_args[0].count, target_ver, true);
}

/* Caller MUST hold client->reconnect_mutex */
static x3trpc_result_t x3trpc_client_connect_locked(x3trpc_client_t* client, uint32_t timeout_ms) {
    if (X3TRPC_ATOMIC_LOAD_B(client->connected))
        return X3TRPC_OK;

    if (timeout_ms == 0)
        timeout_ms = client->cfg.default_timeout_ms;

    x3t_endpoint_t target_ep;
    if (client->cfg.server_addr) {
        if (x3t_string_to_endpoint(&target_ep, client->cfg.server_addr) != X3T_OK)
            return X3TRPC_ERR_INVALID_ARG;
    } else if (client->cfg.transport_ops == NULL || client->cfg.transport_ops == &x3t_transport_udp_ops)
        x3t_endpoint_set_ipv4(&target_ep, x3t_htobe32(0x7F000001u), x3t_htobe16(8080u));
    else
        memset(&target_ep, 0, sizeof(target_ep));

    x3t_mutex_lock(&client->lock);
    client->server_ep = target_ep;
    bool need_transport = (client->transport == NULL);
    x3t_mutex_unlock(&client->lock);

    if (need_transport) {
        x3t_transport_t* new_t = NULL;
        x3t_result_t trc = x3t_transport_create(&new_t, client->cfg.transport_ops, client->cfg.transport_config);
        if (trc != X3T_OK || !new_t)
            return X3TRPC_ERR_IO;

        /* Finite TCP timeout to prevent blocking stalls */
        if (client->cfg.transport_ops == &x3t_transport_tcp_ops) {
            uint32_t tcp_tmo = 2000u;
            x3t_transport_set_opt(new_t, X3T_OPT_TIMEOUT_MS, &tcp_tmo, sizeof(uint32_t));
        }

        uint32_t nb = 1u;
        x3t_transport_set_opt(new_t, X3T_OPT_NONBLOCKING, &nb, sizeof(uint32_t));
        if (target_ep.type != X3T_EP_NONE)
            x3t_transport_set_opt(new_t, X3T_OPT_USE_ONE_DESTINATION, &target_ep, sizeof(x3t_endpoint_t));

        trc = x3t_transport_open(new_t);
        if (trc != X3T_OK) {
            x3t_transport_destroy(new_t);
            return X3TRPC_ERR_IO;
        }

        uint32_t mtu = x3trpc_get_transport_mtu(new_t);
        x3trpc_tx_geom_t geom;
        if (!x3trpc_calc_tx_geom(mtu, &client->cfg.crypto_hooks, client->cfg.enable_checksum, &geom)) {
            x3t_transport_close(new_t);
            x3t_transport_destroy(new_t);
            return X3TRPC_ERR_INVALID_ARG;
        }

        x3t_transport_caps_t caps;
        memset(&caps, 0, sizeof(caps));
        x3t_transport_get_caps(new_t, &caps);

        x3t_mutex_lock(&client->lock);
        client->transport             = new_t;
        client->transport_closing     = false;
        client->transport_is_reliable = ((caps.flags & X3T_CAP_RELIABLE) != 0);
        uint32_t hb_ms = client->cfg.heartbeat_ms;
        client->next_heartbeat_ms = (hb_ms > 0) ? (x3t_time_ms() + hb_ms) : UINT64_MAX;
        x3t_mutex_unlock(&client->lock);

        X3TRPC_ATOMIC_STORE_B(client->running, true);
        client->io_thread = x3t_thread_create(x3trpc_client_io_worker, client);
        if (!client->io_thread) {
            x3trpc_client_teardown_transport_locked(client, NULL, 0u, NULL);
            return X3TRPC_ERR_NO_MEM;
        }
    }

    /* Send authentication request (allow_reconnect = false) */
    char token_buf[X3TRPC_MAX_AUTH_SECRET_LEN];
    memset(token_buf, 0, sizeof(token_buf));
    x3t_mutex_lock(&client->lock);
    if (client->has_auth_secret)
        memcpy(token_buf, client->auth_secret_buf, sizeof(token_buf));
    x3t_mutex_unlock(&client->lock);

    uint64_t assigned_sid = 0;
    x3trpc_arg_t auth_args[2];
    auth_args[0] = x3trpc_arg_val(X3TRPC_TYPE_STRING, X3TRPC_ARG_IN | X3TRPC_ARG_SENSITIVE,
                                  1u, (uint32_t)(x3trpc_strnlen(token_buf, sizeof(token_buf) - 1u) + 1u), token_buf);
    auth_args[1] = x3trpc_arg_out(X3TRPC_TYPE_UINT64, sizeof(uint64_t), 1u, &assigned_sid);

    int32_t auth_rc = x3trpc_client_call_sync_internal(client, X3TRPC_SVC_AUTH, auth_args,
                                                       X3T_COUNT(auth_args), timeout_ms, false);
    x3trpc_secure_zero(token_buf, sizeof(token_buf));

    if (auth_rc != X3TRPC_OK || assigned_sid == 0) {
        X3TRPC_ATOMIC_STORE_B(client->connected, false);
        if (auth_rc == X3TRPC_ERR_AUTH_FAILED || auth_rc == X3TRPC_ERR_BANNED ||
            auth_rc == X3TRPC_ERR_TIMEOUT || auth_rc == X3TRPC_ERR_OVERFLOW)
            return (x3trpc_result_t)auth_rc;
        return (auth_rc == X3TRPC_OK) ? X3TRPC_ERR_AUTH_FAILED : X3TRPC_ERR_IO;
    }

    uint64_t now_ms = x3t_time_ms();
    x3t_mutex_lock(&client->lock);
    client->session_id      = assigned_sid;
    client->connected_at_ms = now_ms;
    client->connect_gen++;
    client->catalog_version = 0;
    x3t_mutex_unlock(&client->lock);

    x3t_mutex_lock(&client->rate_mutex);
    client->rate.window_start_ms = now_ms;
    x3t_mutex_unlock(&client->rate_mutex);

    X3TRPC_ATOMIC_STORE_B(client->connected, true);

    /* Fetch procedure catalog (allow_reconnect = false -> prevents reconnect_mutex self-deadlock) */
    const size_t cat_cap = 65536u;
    uint8_t* cat_blob = (uint8_t*)malloc(cat_cap);
    if (!cat_blob) {
        X3TRPC_ATOMIC_STORE_B(client->connected, false);
        return X3TRPC_ERR_NO_MEM;
    }

    x3trpc_arg_t cat_arg = x3trpc_arg_out(X3TRPC_TYPE_BYTES, 1u, (uint32_t)cat_cap, cat_blob);
    int32_t cat_rc = x3trpc_client_call_sync_internal(client, X3TRPC_SVC_GET_CATALOG,
                                                      &cat_arg, 1u, timeout_ms, false);
    if (cat_rc != X3TRPC_OK) {
        free(cat_blob);
        X3TRPC_ATOMIC_STORE_B(client->connected, false);
        x3t_mutex_lock(&client->lock);
        client->session_id = 0;
        x3t_mutex_unlock(&client->lock);
        return (x3trpc_result_t)cat_rc;
    }

    if (cat_arg.count > 0) {
        x3t_mutex_lock(&client->lock);
        uint32_t cur_ver = (client->catalog_version > 0) ? client->catalog_version : 1u;
        x3t_mutex_unlock(&client->lock);
        x3trpc_client_update_catalog_cache(client, cat_blob, cat_arg.count, cur_ver, false);
    }
    free(cat_blob);

    return X3TRPC_OK;
}

x3trpc_result_t x3trpc_client_connect(x3trpc_client_t* client, uint32_t timeout_ms) {
    assert(client && "client must not be NULL (contract violation)");
    x3t_mutex_lock(&client->reconnect_mutex);
    x3trpc_result_t rc = x3trpc_client_connect_locked(client, timeout_ms);
    x3t_mutex_unlock(&client->reconnect_mutex);
    return rc;
}

x3trpc_result_t x3trpc_client_disconnect(x3trpc_client_t* client) {
    assert(client && "client must not be NULL (contract violation)");

    x3trpc_cancelled_cb_t* cancelled = (x3trpc_cancelled_cb_t*)calloc(X3TRPC_MAX_PENDING_CALLS,
                                                                     sizeof(x3trpc_cancelled_cb_t));
    size_t cancelled_cnt = 0;

    x3t_mutex_lock(&client->reconnect_mutex);
    x3t_mutex_lock(&client->lock);
    bool has_live_res = (client->transport != NULL || client->io_thread != NULL);
    x3t_mutex_unlock(&client->lock);
    if (!X3TRPC_ATOMIC_LOAD_B(client->running) && !X3TRPC_ATOMIC_LOAD_B(client->connected) && !has_live_res) {
        x3t_mutex_unlock(&client->reconnect_mutex);
        if (cancelled)
            free(cancelled);
        return X3TRPC_OK;
    }

    if (X3TRPC_ATOMIC_LOAD_B(client->connected))
        x3trpc_client_call_sync_internal(client, X3TRPC_SVC_DISCONNECT, NULL, 0u, 100u, false);

    x3trpc_client_teardown_transport_locked(client, cancelled,
                                            cancelled ? X3TRPC_MAX_PENDING_CALLS : 0u,
                                            &cancelled_cnt);
    x3t_mutex_unlock(&client->reconnect_mutex);

    /* Invoke cancelled async callbacks OUTSIDE all mutexes */
    for (size_t i = 0; i < cancelled_cnt; ++i)
        cancelled[i].cb(client, X3TRPC_ERR_DISCONNECTED, NULL, 0u,
                        cancelled[i].userptr, cancelled[i].ctxptr);
    if (cancelled)
        free(cancelled);

    return X3TRPC_OK;
}

static x3trpc_result_t x3trpc_client_reconnect_internal(x3trpc_client_t* client,
                                                        uint64_t observed_gen,
                                                        bool check_gen,
                                                        uint32_t timeout_ms,
                                                        bool with_backoff) {
    x3trpc_cancelled_cb_t* cancelled = (x3trpc_cancelled_cb_t*)calloc(X3TRPC_MAX_PENDING_CALLS,
                                                                     sizeof(x3trpc_cancelled_cb_t));
    size_t cancelled_cnt = 0;

    x3t_mutex_lock(&client->reconnect_mutex);

    /* Prevent reconnect storms: if another thread already reconnected, reuse the fresh session */
    if (check_gen) {
        x3t_mutex_lock(&client->lock);
        bool already_recovered = X3TRPC_ATOMIC_LOAD_B(client->connected) &&
                                 (client->connect_gen != observed_gen);
        x3t_mutex_unlock(&client->lock);
        if (already_recovered) {
            x3t_mutex_unlock(&client->reconnect_mutex);
            if (cancelled)
                free(cancelled);
            return X3TRPC_OK;
        }
    }

    x3t_mutex_lock(&client->lock);
    uint32_t attempts = with_backoff ? client->cfg.reconnect_attempts : 1u;
    uint32_t base_backoff = (client->cfg.reconnect_backoff_ms > 0) ? client->cfg.reconnect_backoff_ms : 500u;
    x3t_mutex_unlock(&client->lock);

    if (attempts == 0)
        attempts = 1u;

    x3trpc_result_t rc = X3TRPC_ERR_IO;
    uint64_t sleep_ms = base_backoff;

    for (uint32_t att = 0; att < attempts; ++att) {
        if (with_backoff) {
            x3t_thread_sleep_ms((uint32_t)X3T_MIN(sleep_ms, 30000ULL));
            if (sleep_ms < 30000ULL)
                sleep_ms = X3T_MIN(sleep_ms * 2ULL, 30000ULL);
        }

        size_t iter_cancelled = 0;
        x3trpc_client_teardown_transport_locked(client,
                                                cancelled ? (cancelled + cancelled_cnt) : NULL,
                                                cancelled ? (X3TRPC_MAX_PENDING_CALLS - cancelled_cnt) : 0u,
                                                &iter_cancelled);
        cancelled_cnt += iter_cancelled;

        rc = x3trpc_client_connect_locked(client, timeout_ms);
        if (rc == X3TRPC_OK) {
            x3t_mutex_lock(&client->lock);
            client->total_reconnects++;
            x3t_mutex_unlock(&client->lock);
            break;
        }
    }

    x3t_mutex_unlock(&client->reconnect_mutex);

    for (size_t i = 0; i < cancelled_cnt; ++i)
        cancelled[i].cb(client, X3TRPC_ERR_DISCONNECTED, NULL, 0u,
                        cancelled[i].userptr, cancelled[i].ctxptr);
    if (cancelled)
        free(cancelled);

    return rc;
}

x3trpc_result_t x3trpc_client_reconnect(x3trpc_client_t* client, uint32_t timeout_ms) {
    assert(client && "client must not be NULL (contract violation)");
    return x3trpc_client_reconnect_internal(client, 0u, false, timeout_ms, false);
}

bool x3trpc_client_is_connected(const x3trpc_client_t* client) {
    assert(client && "client must not be NULL (contract violation)");
    return X3TRPC_ATOMIC_LOAD_B(client->connected);
}

/* ========================================================================== */
/* Client Synchronous & Asynchronous Procedure Invocation                     */
/* ========================================================================== */

static int32_t x3trpc_client_call_sync_internal(x3trpc_client_t* client,
                                                uint32_t proc_id,
                                                x3trpc_arg_t* args,
                                                size_t arg_count,
                                                uint32_t timeout_ms,
                                                bool allow_reconnect) {
    assert(client && "client must not be NULL (contract violation)");

    if (!X3TRPC_ATOMIC_LOAD_B(client->connected) && proc_id != X3TRPC_SVC_AUTH) {
        if (allow_reconnect && (proc_id & X3TRPC_SERVICE_PROC) == 0) {
            x3t_mutex_lock(&client->lock);
            uint32_t rec_att = client->cfg.reconnect_attempts;
            uint64_t obs_gen = client->connect_gen;
            x3t_mutex_unlock(&client->lock);
            if (rec_att > 0) {
                if (x3trpc_client_reconnect_internal(client, obs_gen, true, timeout_ms, true) != X3TRPC_OK)
                    return X3TRPC_ERR_NOT_READY;
            } else
                return X3TRPC_ERR_NOT_READY;
        } else
            return X3TRPC_ERR_NOT_READY;
    }

    x3t_transport_t* t = x3trpc_client_acquire_transport(client);
    if (!t)
        return X3TRPC_ERR_NOT_READY;

    /* Serialize IN/INOUT arguments before reserving slot */
    size_t needed_ser_len = 0;
    if (arg_count > 0) {
        if (!args || !x3trpc_calc_args_size(args, arg_count, true, &needed_ser_len)) {
            x3trpc_client_release_transport(client);
            return X3TRPC_ERR_INVALID_ARG;
        }
    }

    uint8_t local_payload[4096];
    uint8_t* payload_buf = local_payload;
    uint8_t* dyn_payload_buf = NULL;
    size_t payload_cap = sizeof(local_payload);
    if (needed_ser_len > sizeof(local_payload)) {
        dyn_payload_buf = (uint8_t*)malloc(needed_ser_len);
        if (!dyn_payload_buf) {
            x3trpc_client_release_transport(client);
            return X3TRPC_ERR_NO_MEM;
        }
        payload_buf = dyn_payload_buf;
        payload_cap = needed_ser_len;
    }

    int ser_len = 0;
    if (arg_count > 0) {
        ser_len = x3trpc_serialize_args(payload_buf, payload_cap, args, arg_count, true);
        if (ser_len < 0) {
            if (dyn_payload_buf)
                free(dyn_payload_buf);
            x3trpc_client_release_transport(client);
            return X3TRPC_ERR_INVALID_ARG;
        }
    }

    /* Reserve pending slot & snapshot config/catalog under client->lock */
    x3t_mutex_lock(&client->lock);
    if (timeout_ms == 0)
        timeout_ms = client->cfg.default_timeout_ms;

    uint32_t cid = client->next_call_id++;
    if (cid == 0)
        cid = client->next_call_id++;

    uint64_t sid = client->session_id;
    uint64_t obs_gen = client->connect_gen;
    uint32_t cat_ver = client->catalog_version;
    x3t_endpoint_t server_ep = client->server_ep;
    x3trpc_crypto_hooks_t crypto_snap = client->cfg.crypto_hooks;
    x3trpc_monitor_hook_t monitor_snap = client->cfg.monitor_hook;
    bool enable_checksum = client->cfg.enable_checksum;
    bool is_reliable = client->transport_is_reliable;
    uint32_t max_retries = client->cfg.max_retries;
    uint32_t init_rto = (client->rto_ms > 0) ? client->rto_ms : client->cfg.retry_interval_ms;

    uint8_t wire_flags = 0;
    for (size_t i = 0; i < client->catalog_count; ++i) {
        if (client->catalog[i].proc_id == proc_id) {
            if ((client->catalog[i].flags & X3TRPC_PO_ONEWAY) != 0)
                wire_flags |= X3TRPC_WIRE_FLAG_ONEWAY;
            if ((client->catalog[i].flags & X3TRPC_HIGHPRIOR) != 0)
                wire_flags |= X3TRPC_WIRE_FLAG_HIGHPRIOR;
            break;
        }
    }
    if (proc_id == X3TRPC_SVC_DISCONNECT)
        wire_flags |= X3TRPC_WIRE_FLAG_ONEWAY;

    bool is_oneway = ((wire_flags & X3TRPC_WIRE_FLAG_ONEWAY) != 0);
    x3trpc_pending_call_t* call = NULL;
    if (!is_oneway) {
        for (size_t i = 0; i < X3T_COUNT(client->pending); ++i) {
            if (!client->pending[i].reserved && !client->pending[i].active) {
                call = &client->pending[i];
                call->reserved = true;
                call->active   = false;
                break;
            }
        }
        if (!call) {
            x3t_mutex_unlock(&client->lock);
            if (dyn_payload_buf)
                free(dyn_payload_buf);
            x3trpc_client_release_transport(client);
            return X3TRPC_ERR_OVERFLOW;
        }
    }
    client->total_calls_sent++;
    x3t_mutex_unlock(&client->lock);

    /* Build all wire frames (single or fragmented) BEFORE publishing call->active = true */
    x3trpc_wire_hdr_t hdr;
    memset(&hdr, 0, sizeof(hdr));
    hdr.magic           = X3TRPC_WIRE_MAGIC;
    hdr.version         = X3TRPC_WIRE_VERSION;
    hdr.msg_type        = X3TRPC_MSG_CALL_REQ;
    hdr.flags           = wire_flags;
    hdr.session_id      = sid;
    hdr.call_id         = cid;
    hdr.proc_id         = proc_id;
    hdr.catalog_version = cat_ver;
    hdr.payload_len     = (uint32_t)ser_len;

    uint32_t mtu = x3trpc_get_transport_mtu(t);
    uint8_t* raw_buf = NULL;
    size_t raw_len = 0;
    uint16_t frag_count = 0;
    uint32_t* frag_lens = NULL;
    uint32_t* frag_offs = NULL;
    uint32_t oneway_inline_lens[X3TRPC_CALL_INLINE_FRAGS];
    uint32_t oneway_inline_offs[X3TRPC_CALL_INLINE_FRAGS];

    x3trpc_result_t brc = x3trpc_build_msg_frames(&server_ep, &hdr, payload_buf, (uint32_t)ser_len,
                                                  mtu, enable_checksum, &crypto_snap, &monitor_snap,
                                                  &raw_buf, &raw_len, &frag_count,
                                                  call ? call->inline_frag_lens : oneway_inline_lens,
                                                  call ? call->inline_frag_offsets : oneway_inline_offs,
                                                  X3TRPC_CALL_INLINE_FRAGS,
                                                  &frag_lens, &frag_offs);
    if (dyn_payload_buf) {
        x3trpc_secure_zero(dyn_payload_buf, needed_ser_len);
        free(dyn_payload_buf);
    } else if (ser_len > 0)
        x3trpc_secure_zero(local_payload, (size_t)ser_len);

    if (brc != X3TRPC_OK) {
        if (call) {
            x3t_mutex_lock(&client->lock);
            call->reserved = false;
            x3t_mutex_unlock(&client->lock);
        }
        x3trpc_client_release_transport(client);
        return brc;
    }

    uint64_t now_ms = x3t_time_ms();
    size_t sent_bytes = 0;
    x3trpc_result_t src = X3TRPC_OK;
    if (call) {
        /* Publish fully constructed pending call and hold call->mutex while transmitting */
        x3t_mutex_lock(&client->lock);
        if (client->transport_closing || !X3TRPC_ATOMIC_LOAD_B(client->running)) {
            call->reserved = false;
            x3t_mutex_unlock(&client->lock);
            if (frag_lens && frag_lens != call->inline_frag_lens)
                free(frag_lens);
            if (frag_offs && frag_offs != call->inline_frag_offsets)
                free(frag_offs);
            free(raw_buf);
            x3trpc_client_release_transport(client);
            return X3TRPC_ERR_DISCONNECTED;
        }
        x3t_mutex_lock(&call->mutex);
        call->call_id        = cid;
        call->proc_id        = proc_id;
        call->is_async       = false;
        call->completed      = false;
        call->status         = X3TRPC_OK;
        call->async_cb       = NULL;
        call->userptr        = NULL;
        call->ctxptr         = NULL;
        call->sync_out_args  = args;
        call->sync_out_count = arg_count;
        call->start_time_ms  = now_ms;
        call->deadline_ms    = now_ms + timeout_ms;
        call->next_retry_ms  = now_ms + init_rto;
        call->retries_sent   = 0;
        call->raw_req        = raw_buf;
        call->raw_req_len    = raw_len;
        call->frag_count     = frag_count;
        call->frag_lens      = frag_lens;
        call->frag_offsets   = frag_offs;
        call->active         = true;
        x3t_mutex_unlock(&client->lock);

        x3t_mutex_lock(&client->tx_mutex);
        src = x3trpc_send_prepared_frames(t, &server_ep, raw_buf, frag_count,
                                          frag_lens, frag_offs, &sent_bytes);
        x3t_mutex_unlock(&client->tx_mutex);
        x3t_mutex_unlock(&call->mutex);
    } else {
        x3t_mutex_lock(&client->tx_mutex);
        src = x3trpc_send_prepared_frames(t, &server_ep, raw_buf, frag_count,
                                          frag_lens, frag_offs, &sent_bytes);
        x3t_mutex_unlock(&client->tx_mutex);
    }
    x3trpc_client_release_transport(client);

    if (sent_bytes > 0) {
        x3t_mutex_lock(&client->rate_mutex);
        x3trpc_rate_tracker_add_tx(&client->rate, sent_bytes, now_ms);
        x3t_mutex_unlock(&client->rate_mutex);
    }

    if (is_oneway) {
        if (frag_lens && frag_lens != oneway_inline_lens)
            free(frag_lens);
        if (frag_offs && frag_offs != oneway_inline_offs)
            free(frag_offs);
        free(raw_buf);
        return (src == X3TRPC_OK) ? X3TRPC_OK : src;
    }

    if (src != X3TRPC_OK && is_reliable) {
        /* On reliable transports a send failure means connection is broken */
        X3TRPC_ATOMIC_STORE_B(client->connected, false);
        x3t_mutex_lock(&client->lock);
        x3t_mutex_lock(&call->mutex);
        call->completed      = true;
        call->sync_out_args  = NULL;
        call->sync_out_count = 0;
        x3trpc_free_call_req(call);
        call->active         = false;
        call->reserved       = false;
        x3t_mutex_unlock(&call->mutex);
        uint32_t rec_attempts = client->cfg.reconnect_attempts;
        x3t_mutex_unlock(&client->lock);

        if (allow_reconnect && rec_attempts > 0 && (proc_id & X3TRPC_SERVICE_PROC) == 0) {
            if (x3trpc_client_reconnect_internal(client, obs_gen, true, timeout_ms, true) == X3TRPC_OK)
                return x3trpc_client_call_sync_internal(client, proc_id, args, arg_count, timeout_ms, false);
        }
        return src;
    }

    /* Block waiting for response or timeout (strictly holding ONLY call->mutex) */
    x3t_mutex_lock(&call->mutex);
    while (!call->completed && x3t_time_ms() < call->deadline_ms && X3TRPC_ATOMIC_LOAD_B(client->running)) {
        uint64_t cur = x3t_time_ms();
        uint64_t rem = (cur < call->deadline_ms) ? (call->deadline_ms - cur) : 1ULL;
        uint32_t wait_ms = (uint32_t)X3T_MIN(rem, 50ULL);
        x3t_cond_timedwait(&call->cond, &call->mutex, wait_ms);

        cur = x3t_time_ms();
        if (!call->completed && !is_reliable &&
            cur >= call->next_retry_ms && call->retries_sent < max_retries) {
            call->retries_sent++;
            uint32_t cur_rto = X3TRPC_ATOMIC_LOAD_U32(client->rto_ms_atomic);
            if (cur_rto == 0)
                cur_rto = init_rto;
            uint32_t shift = X3T_MIN(call->retries_sent, 4u);
            uint64_t backoff = (uint64_t)cur_rto << shift;
            backoff = X3T_MIN(backoff, 5000ULL);
            call->next_retry_ms = cur + backoff;

            /* Acquire transport ref without violating lock order: unlock call->mutex briefly to ref transport */
            x3t_mutex_unlock(&call->mutex);
            x3t_transport_t* rt = x3trpc_client_acquire_transport(client);
            x3t_mutex_lock(&call->mutex);
            if (rt) {
                if (!call->completed)
                    x3trpc_retransmit_call_locked(client, call, rt, &server_ep);
                x3t_mutex_unlock(&call->mutex);
                x3trpc_client_release_transport(client);
                x3t_mutex_lock(&call->mutex);
            }
        }
    }

    /* Detach stack sync_out_args BEFORE unlocking call->mutex to prevent Stack UAR */
    int32_t final_status = call->completed ? call->status : X3TRPC_ERR_TIMEOUT;
    call->completed      = true;
    call->sync_out_args  = NULL;
    call->sync_out_count = 0;
    x3t_mutex_unlock(&call->mutex);

    /* Reclaim slot under strict lock order (client->lock -> call->mutex) */
    uint32_t unacked_on_tmo = 0;
    x3t_mutex_lock(&client->lock);
    x3t_mutex_lock(&call->mutex);
    if (final_status == X3TRPC_ERR_TIMEOUT) {
        client->total_calls_timed_out++;
        unacked_on_tmo = (call->frag_count > 0) ? call->frag_count : 1u;
    }
    x3trpc_free_call_req(call);
    call->active   = false;
    call->reserved = false;
    x3t_mutex_unlock(&call->mutex);
    uint32_t rec_attempts = client->cfg.reconnect_attempts;
    x3t_mutex_unlock(&client->lock);

    if (unacked_on_tmo > 0) {
        uint64_t t_now = x3t_time_ms();
        x3t_mutex_lock(&client->rate_mutex);
        x3trpc_rate_tracker_add_unacked(&client->rate, unacked_on_tmo, t_now);
        x3t_mutex_unlock(&client->rate_mutex);
    }

    if (final_status == X3TRPC_ERR_TIMEOUT && allow_reconnect &&
        rec_attempts > 0 && (proc_id & X3TRPC_SERVICE_PROC) == 0) {
        if (x3trpc_client_reconnect_internal(client, obs_gen, true, timeout_ms, true) == X3TRPC_OK)
            return x3trpc_client_call_sync_internal(client, proc_id, args, arg_count, timeout_ms, false);
    }

    return final_status;
}

int32_t x3trpc_client_call_sync(x3trpc_client_t* client,
                                uint32_t proc_id,
                                x3trpc_arg_t* args,
                                size_t arg_count,
                                uint32_t timeout_ms) {
    assert(client && "client must not be NULL (contract violation)");
    return x3trpc_client_call_sync_internal(client, proc_id, args, arg_count, timeout_ms, true);
}

static x3trpc_result_t x3trpc_client_call_async_internal(x3trpc_client_t* client,
                                                         uint32_t proc_id,
                                                         const x3trpc_arg_t* args,
                                                         size_t arg_count,
                                                         uint32_t timeout_ms,
                                                         x3trpc_async_cb_t callback,
                                                         void* userptr,
                                                         void* ctxptr,
                                                         bool allow_reconnect) {
    assert(client && "client must not be NULL (contract violation)");
    assert(callback && "callback must not be NULL (contract violation)");

    if (!X3TRPC_ATOMIC_LOAD_B(client->connected) && proc_id != X3TRPC_SVC_AUTH) {
        if (allow_reconnect && (proc_id & X3TRPC_SERVICE_PROC) == 0) {
            x3t_mutex_lock(&client->lock);
            uint32_t rec_att = client->cfg.reconnect_attempts;
            uint64_t obs_gen = client->connect_gen;
            x3t_mutex_unlock(&client->lock);
            if (rec_att > 0) {
                if (x3trpc_client_reconnect_internal(client, obs_gen, true, timeout_ms, true) != X3TRPC_OK)
                    return X3TRPC_ERR_NOT_READY;
            } else
                return X3TRPC_ERR_NOT_READY;
        } else
            return X3TRPC_ERR_NOT_READY;
    }

    x3t_transport_t* t = x3trpc_client_acquire_transport(client);
    if (!t)
        return X3TRPC_ERR_NOT_READY;

    size_t needed_ser_len = 0;
    if (arg_count > 0) {
        if (!args || !x3trpc_calc_args_size(args, arg_count, true, &needed_ser_len)) {
            x3trpc_client_release_transport(client);
            return X3TRPC_ERR_INVALID_ARG;
        }
    }

    uint8_t local_payload[4096];
    uint8_t* payload_buf = local_payload;
    uint8_t* dyn_payload_buf = NULL;
    size_t payload_cap = sizeof(local_payload);
    if (needed_ser_len > sizeof(local_payload)) {
        dyn_payload_buf = (uint8_t*)malloc(needed_ser_len);
        if (!dyn_payload_buf) {
            x3trpc_client_release_transport(client);
            return X3TRPC_ERR_NO_MEM;
        }
        payload_buf = dyn_payload_buf;
        payload_cap = needed_ser_len;
    }

    int ser_len = 0;
    if (arg_count > 0) {
        ser_len = x3trpc_serialize_args(payload_buf, payload_cap, args, arg_count, true);
        if (ser_len < 0) {
            if (dyn_payload_buf)
                free(dyn_payload_buf);
            x3trpc_client_release_transport(client);
            return X3TRPC_ERR_INVALID_ARG;
        }
    }

    x3t_mutex_lock(&client->lock);
    if (timeout_ms == 0)
        timeout_ms = client->cfg.default_timeout_ms;

    uint32_t cid = client->next_call_id++;
    if (cid == 0)
        cid = client->next_call_id++;

    uint64_t sid = client->session_id;
    uint32_t cat_ver = client->catalog_version;
    x3t_endpoint_t server_ep = client->server_ep;
    x3trpc_crypto_hooks_t crypto_snap = client->cfg.crypto_hooks;
    x3trpc_monitor_hook_t monitor_snap = client->cfg.monitor_hook;
    bool enable_checksum = client->cfg.enable_checksum;
    bool is_reliable = client->transport_is_reliable;
    uint32_t init_rto = (client->rto_ms > 0) ? client->rto_ms : client->cfg.retry_interval_ms;

    uint8_t wire_flags = 0;
    for (size_t i = 0; i < client->catalog_count; ++i) {
        if (client->catalog[i].proc_id == proc_id) {
            if ((client->catalog[i].flags & X3TRPC_PO_ONEWAY) != 0)
                wire_flags |= X3TRPC_WIRE_FLAG_ONEWAY;
            if ((client->catalog[i].flags & X3TRPC_HIGHPRIOR) != 0)
                wire_flags |= X3TRPC_WIRE_FLAG_HIGHPRIOR;
            break;
        }
    }
    if (proc_id == X3TRPC_SVC_DISCONNECT)
        wire_flags |= X3TRPC_WIRE_FLAG_ONEWAY;

    bool is_oneway = ((wire_flags & X3TRPC_WIRE_FLAG_ONEWAY) != 0);
    x3trpc_pending_call_t* call = NULL;
    if (!is_oneway) {
        for (size_t i = 0; i < X3T_COUNT(client->pending); ++i) {
            if (!client->pending[i].reserved && !client->pending[i].active) {
                call = &client->pending[i];
                call->reserved = true;
                call->active   = false;
                break;
            }
        }
        if (!call) {
            x3t_mutex_unlock(&client->lock);
            if (dyn_payload_buf)
                free(dyn_payload_buf);
            x3trpc_client_release_transport(client);
            return X3TRPC_ERR_OVERFLOW;
        }
    }
    client->total_calls_sent++;
    x3t_mutex_unlock(&client->lock);

    x3trpc_wire_hdr_t hdr;
    memset(&hdr, 0, sizeof(hdr));
    hdr.magic           = X3TRPC_WIRE_MAGIC;
    hdr.version         = X3TRPC_WIRE_VERSION;
    hdr.msg_type        = X3TRPC_MSG_CALL_REQ;
    hdr.flags           = wire_flags;
    hdr.session_id      = sid;
    hdr.call_id         = cid;
    hdr.proc_id         = proc_id;
    hdr.catalog_version = cat_ver;
    hdr.payload_len     = (uint32_t)ser_len;

    uint32_t mtu = x3trpc_get_transport_mtu(t);
    uint8_t* raw_buf = NULL;
    size_t raw_len = 0;
    uint16_t frag_count = 0;
    uint32_t* frag_lens = NULL;
    uint32_t* frag_offs = NULL;
    uint32_t oneway_inline_lens[X3TRPC_CALL_INLINE_FRAGS];
    uint32_t oneway_inline_offs[X3TRPC_CALL_INLINE_FRAGS];

    x3trpc_result_t brc = x3trpc_build_msg_frames(&server_ep, &hdr, payload_buf, (uint32_t)ser_len,
                                                  mtu, enable_checksum, &crypto_snap, &monitor_snap,
                                                  &raw_buf, &raw_len, &frag_count,
                                                  call ? call->inline_frag_lens : oneway_inline_lens,
                                                  call ? call->inline_frag_offsets : oneway_inline_offs,
                                                  X3TRPC_CALL_INLINE_FRAGS,
                                                  &frag_lens, &frag_offs);
    if (dyn_payload_buf) {
        x3trpc_secure_zero(dyn_payload_buf, needed_ser_len);
        free(dyn_payload_buf);
    } else if (ser_len > 0)
        x3trpc_secure_zero(local_payload, (size_t)ser_len);

    if (brc != X3TRPC_OK) {
        if (call) {
            x3t_mutex_lock(&client->lock);
            call->reserved = false;
            x3t_mutex_unlock(&client->lock);
        }
        x3trpc_client_release_transport(client);
        return brc;
    }

    uint64_t now_ms = x3t_time_ms();
    size_t sent_bytes = 0;
    x3trpc_result_t src = X3TRPC_OK;
    if (call) {
        x3t_mutex_lock(&client->lock);
        if (client->transport_closing || !X3TRPC_ATOMIC_LOAD_B(client->running)) {
            call->reserved = false;
            x3t_mutex_unlock(&client->lock);
            if (frag_lens && frag_lens != call->inline_frag_lens)
                free(frag_lens);
            if (frag_offs && frag_offs != call->inline_frag_offsets)
                free(frag_offs);
            free(raw_buf);
            x3trpc_client_release_transport(client);
            return X3TRPC_ERR_DISCONNECTED;
        }
        x3t_mutex_lock(&call->mutex);
        call->call_id        = cid;
        call->proc_id        = proc_id;
        call->is_async       = true;
        call->completed      = false;
        call->status         = X3TRPC_OK;
        call->async_cb       = callback;
        call->userptr        = userptr;
        call->ctxptr         = ctxptr;
        call->sync_out_args  = NULL;
        call->sync_out_count = 0;
        call->start_time_ms  = now_ms;
        call->deadline_ms    = now_ms + timeout_ms;
        call->next_retry_ms  = now_ms + init_rto;
        call->retries_sent   = 0;
        call->raw_req        = raw_buf;
        call->raw_req_len    = raw_len;
        call->frag_count     = frag_count;
        call->frag_lens      = frag_lens;
        call->frag_offsets   = frag_offs;
        call->active         = true;
        x3t_mutex_unlock(&client->lock);

        x3t_mutex_lock(&client->tx_mutex);
        src = x3trpc_send_prepared_frames(t, &server_ep, raw_buf, frag_count,
                                          frag_lens, frag_offs, &sent_bytes);
        x3t_mutex_unlock(&client->tx_mutex);
        x3t_mutex_unlock(&call->mutex);
    } else {
        x3t_mutex_lock(&client->tx_mutex);
        src = x3trpc_send_prepared_frames(t, &server_ep, raw_buf, frag_count,
                                          frag_lens, frag_offs, &sent_bytes);
        x3t_mutex_unlock(&client->tx_mutex);
    }
    x3trpc_client_release_transport(client);

    if (sent_bytes > 0) {
        x3t_mutex_lock(&client->rate_mutex);
        x3trpc_rate_tracker_add_tx(&client->rate, sent_bytes, now_ms);
        x3t_mutex_unlock(&client->rate_mutex);
    }

    if (is_oneway) {
        if (frag_lens && frag_lens != oneway_inline_lens)
            free(frag_lens);
        if (frag_offs && frag_offs != oneway_inline_offs)
            free(frag_offs);
        free(raw_buf);
        if (src == X3TRPC_OK)
            callback(client, X3TRPC_OK, NULL, 0u, userptr, ctxptr);
        return src;
    }

    if (src != X3TRPC_OK && is_reliable) {
        X3TRPC_ATOMIC_STORE_B(client->connected, false);
        bool reclaimed = false;
        x3t_mutex_lock(&client->lock);
        x3t_mutex_lock(&call->mutex);
        if (call->active && !call->completed) {
            call->completed = true;
            x3trpc_free_call_req(call);
            call->active    = false;
            call->reserved  = false;
            reclaimed       = true;
        }
        x3t_mutex_unlock(&call->mutex);
        x3t_mutex_unlock(&client->lock);
        if (reclaimed)
            return src;
    }

    return X3TRPC_OK;
}

x3trpc_result_t x3trpc_client_call_async(x3trpc_client_t* client,
                                         uint32_t proc_id,
                                         const x3trpc_arg_t* args,
                                         size_t arg_count,
                                         uint32_t timeout_ms,
                                         x3trpc_async_cb_t callback,
                                         void* userptr,
                                         void* ctxptr) {
    return x3trpc_client_call_async_internal(client, proc_id, args, arg_count,
                                             timeout_ms, callback, userptr, ctxptr, true);
}

/* ========================================================================== */
/* Client Catalog, Options & Stats                                            */
/* ========================================================================== */

x3trpc_result_t x3trpc_client_find_proc(x3trpc_client_t* client,
                                        const char* proc_name,
                                        uint32_t* out_proc_id) {
    assert(client && "client must not be NULL (contract violation)");
    assert(proc_name && "proc_name must not be NULL (contract violation)");
    assert(out_proc_id && "out_proc_id must not be NULL (contract violation)");

    x3t_mutex_lock(&client->lock);
    for (size_t i = 0; i < client->catalog_count; ++i) {
        if (strcmp(client->catalog[i].name, proc_name) == 0) {
            *out_proc_id = client->catalog[i].proc_id;
            x3t_mutex_unlock(&client->lock);
            return X3TRPC_OK;
        }
    }
    x3t_mutex_unlock(&client->lock);
    return X3TRPC_ERR_NOT_FOUND;
}

x3trpc_result_t x3trpc_client_get_proc_info(x3trpc_client_t* client,
                                            uint32_t proc_id,
                                            x3trpc_catalog_entry_t* out_entry) {
    assert(client && "client must not be NULL (contract violation)");
    assert(out_entry && "out_entry must not be NULL (contract violation)");

    x3t_mutex_lock(&client->lock);
    for (size_t i = 0; i < client->catalog_count; ++i) {
        if (client->catalog[i].proc_id == proc_id) {
            *out_entry = client->catalog[i];
            x3t_mutex_unlock(&client->lock);
            return X3TRPC_OK;
        }
    }
    x3t_mutex_unlock(&client->lock);
    return X3TRPC_ERR_NOT_FOUND;
}

x3trpc_result_t x3trpc_client_set_catalog_update_cb(x3trpc_client_t* client,
                                                    x3trpc_catalog_update_cb_t callback,
                                                    void* userptr) {
    assert(client && "client must not be NULL (contract violation)");

    x3t_mutex_lock(&client->lock);
    client->catalog_cb         = callback;
    client->catalog_cb_userptr = userptr;
    x3t_mutex_unlock(&client->lock);
    return X3TRPC_OK;
}

x3trpc_result_t x3trpc_client_set_opt(x3trpc_client_t* client, uint32_t opt, const void* optval, size_t optlen) {
    assert(client && "client must not be NULL (contract violation)");
    assert(optval && "optval must not be NULL (contract violation)");

    switch (opt) {
        case X3TRPC_OPT_HEARTBEAT_MS: {
            if (optlen < sizeof(uint32_t))
                return X3TRPC_ERR_INVALID_ARG;
            uint32_t hb = *(const uint32_t*)optval;
            x3t_mutex_lock(&client->lock);
            client->cfg.heartbeat_ms = hb;
            client->next_heartbeat_ms = (hb > 0) ? (x3t_time_ms() + hb) : UINT64_MAX;
            x3t_mutex_unlock(&client->lock);
            return X3TRPC_OK;
        }
        case X3TRPC_OPT_CALL_TIMEOUT_MS:
            if (optlen < sizeof(uint32_t))
                return X3TRPC_ERR_INVALID_ARG;
            x3t_mutex_lock(&client->lock);
            client->cfg.default_timeout_ms = *(const uint32_t*)optval;
            x3t_mutex_unlock(&client->lock);
            return X3TRPC_OK;
        case X3TRPC_OPT_RETRY_INTERVAL_MS:
            if (optlen < sizeof(uint32_t))
                return X3TRPC_ERR_INVALID_ARG;
            x3t_mutex_lock(&client->lock);
            client->cfg.retry_interval_ms = *(const uint32_t*)optval;
            x3t_mutex_unlock(&client->lock);
            return X3TRPC_OK;
        case X3TRPC_OPT_MAX_RETRIES:
            if (optlen < sizeof(uint32_t))
                return X3TRPC_ERR_INVALID_ARG;
            x3t_mutex_lock(&client->lock);
            client->cfg.max_retries = *(const uint32_t*)optval;
            x3t_mutex_unlock(&client->lock);
            return X3TRPC_OK;
        case X3TRPC_OPT_AUTH_SECRET: {
            x3t_mutex_lock(&client->lock);
            x3trpc_result_t rc = x3trpc_copy_auth_secret(client->auth_secret_buf, &client->has_auth_secret,
                                                         (const char*)optval, optlen, false);
            if (rc == X3TRPC_OK)
                client->cfg.auth_secret = client->has_auth_secret ? client->auth_secret_buf : NULL;
            x3t_mutex_unlock(&client->lock);
            return rc;
        }
        case X3TRPC_OPT_CRYPTO_HOOKS: {
            if (optlen < sizeof(x3trpc_crypto_hooks_t))
                return X3TRPC_ERR_INVALID_ARG;
            x3trpc_crypto_hooks_t hooks = *(const x3trpc_crypto_hooks_t*)optval;
            x3trpc_sanitize_crypto_hooks(&hooks);
            x3t_mutex_lock(&client->lock);
            client->cfg.crypto_hooks = hooks;
            x3t_mutex_unlock(&client->lock);
            return X3TRPC_OK;
        }
        case X3TRPC_OPT_MONITOR_HOOK:
            if (optlen < sizeof(x3trpc_monitor_hook_t))
                return X3TRPC_ERR_INVALID_ARG;
            x3t_mutex_lock(&client->lock);
            client->cfg.monitor_hook = *(const x3trpc_monitor_hook_t*)optval;
            x3t_mutex_unlock(&client->lock);
            return X3TRPC_OK;
        case X3TRPC_OPT_SESSION_ID:
            if (optlen < sizeof(uint64_t))
                return X3TRPC_ERR_INVALID_ARG;
            x3t_mutex_lock(&client->lock);
            client->session_id = *(const uint64_t*)optval;
            x3t_mutex_unlock(&client->lock);
            return X3TRPC_OK;
        case X3TRPC_OPT_RECONNECT_ATTEMPTS:
            if (optlen < sizeof(uint32_t))
                return X3TRPC_ERR_INVALID_ARG;
            x3t_mutex_lock(&client->lock);
            client->cfg.reconnect_attempts = *(const uint32_t*)optval;
            x3t_mutex_unlock(&client->lock);
            return X3TRPC_OK;
        case X3TRPC_OPT_RECONNECT_BACKOFF_MS:
            if (optlen < sizeof(uint32_t))
                return X3TRPC_ERR_INVALID_ARG;
            x3t_mutex_lock(&client->lock);
            client->cfg.reconnect_backoff_ms = *(const uint32_t*)optval;
            x3t_mutex_unlock(&client->lock);
            return X3TRPC_OK;
        case X3TRPC_OPT_CHECKSUM:
            if (optlen < sizeof(bool))
                return X3TRPC_ERR_INVALID_ARG;
            x3t_mutex_lock(&client->lock);
            client->cfg.enable_checksum = *(const bool*)optval;
            x3t_mutex_unlock(&client->lock);
            return X3TRPC_OK;
        default:
            return X3TRPC_ERR_UNSUPPORTED;
    }
}

x3trpc_result_t x3trpc_client_get_opt(x3trpc_client_t* client, uint32_t opt, void* optval, size_t* optlen) {
    assert(client && "client must not be NULL (contract violation)");
    assert(optval && "optval must not be NULL (contract violation)");
    assert(optlen && "optlen must not be NULL (contract violation)");

    switch (opt) {
        case X3TRPC_OPT_HEARTBEAT_MS:
            if (*optlen < sizeof(uint32_t))
                return X3TRPC_ERR_INVALID_ARG;
            x3t_mutex_lock(&client->lock);
            *(uint32_t*)optval = client->cfg.heartbeat_ms;
            x3t_mutex_unlock(&client->lock);
            *optlen = sizeof(uint32_t);
            return X3TRPC_OK;
        case X3TRPC_OPT_CALL_TIMEOUT_MS:
            if (*optlen < sizeof(uint32_t))
                return X3TRPC_ERR_INVALID_ARG;
            x3t_mutex_lock(&client->lock);
            *(uint32_t*)optval = client->cfg.default_timeout_ms;
            x3t_mutex_unlock(&client->lock);
            *optlen = sizeof(uint32_t);
            return X3TRPC_OK;
        case X3TRPC_OPT_RETRY_INTERVAL_MS:
            if (*optlen < sizeof(uint32_t))
                return X3TRPC_ERR_INVALID_ARG;
            x3t_mutex_lock(&client->lock);
            *(uint32_t*)optval = client->cfg.retry_interval_ms;
            x3t_mutex_unlock(&client->lock);
            *optlen = sizeof(uint32_t);
            return X3TRPC_OK;
        case X3TRPC_OPT_MAX_RETRIES:
            if (*optlen < sizeof(uint32_t))
                return X3TRPC_ERR_INVALID_ARG;
            x3t_mutex_lock(&client->lock);
            *(uint32_t*)optval = client->cfg.max_retries;
            x3t_mutex_unlock(&client->lock);
            *optlen = sizeof(uint32_t);
            return X3TRPC_OK;
        case X3TRPC_OPT_TRANSPORT_HANDLE:
            if (*optlen < sizeof(x3t_transport_t*))
                return X3TRPC_ERR_INVALID_ARG;
            x3t_mutex_lock(&client->lock);
            *(x3t_transport_t**)optval = client->transport;
            x3t_mutex_unlock(&client->lock);
            *optlen = sizeof(x3t_transport_t*);
            return X3TRPC_OK;
        case X3TRPC_OPT_CRYPTO_HOOKS:
            if (*optlen < sizeof(x3trpc_crypto_hooks_t))
                return X3TRPC_ERR_INVALID_ARG;
            x3t_mutex_lock(&client->lock);
            *(x3trpc_crypto_hooks_t*)optval = client->cfg.crypto_hooks;
            x3t_mutex_unlock(&client->lock);
            *optlen = sizeof(x3trpc_crypto_hooks_t);
            return X3TRPC_OK;
        case X3TRPC_OPT_MONITOR_HOOK:
            if (*optlen < sizeof(x3trpc_monitor_hook_t))
                return X3TRPC_ERR_INVALID_ARG;
            x3t_mutex_lock(&client->lock);
            *(x3trpc_monitor_hook_t*)optval = client->cfg.monitor_hook;
            x3t_mutex_unlock(&client->lock);
            *optlen = sizeof(x3trpc_monitor_hook_t);
            return X3TRPC_OK;
        case X3TRPC_OPT_SESSION_ID:
            if (*optlen < sizeof(uint64_t))
                return X3TRPC_ERR_INVALID_ARG;
            x3t_mutex_lock(&client->lock);
            *(uint64_t*)optval = client->session_id;
            x3t_mutex_unlock(&client->lock);
            *optlen = sizeof(uint64_t);
            return X3TRPC_OK;
        case X3TRPC_OPT_RECONNECT_ATTEMPTS:
            if (*optlen < sizeof(uint32_t))
                return X3TRPC_ERR_INVALID_ARG;
            x3t_mutex_lock(&client->lock);
            *(uint32_t*)optval = client->cfg.reconnect_attempts;
            x3t_mutex_unlock(&client->lock);
            *optlen = sizeof(uint32_t);
            return X3TRPC_OK;
        case X3TRPC_OPT_RECONNECT_BACKOFF_MS:
            if (*optlen < sizeof(uint32_t))
                return X3TRPC_ERR_INVALID_ARG;
            x3t_mutex_lock(&client->lock);
            *(uint32_t*)optval = client->cfg.reconnect_backoff_ms;
            x3t_mutex_unlock(&client->lock);
            *optlen = sizeof(uint32_t);
            return X3TRPC_OK;
        case X3TRPC_OPT_CHECKSUM:
            if (*optlen < sizeof(bool))
                return X3TRPC_ERR_INVALID_ARG;
            x3t_mutex_lock(&client->lock);
            *(bool*)optval = client->cfg.enable_checksum;
            x3t_mutex_unlock(&client->lock);
            *optlen = sizeof(bool);
            return X3TRPC_OK;
        default:
            return X3TRPC_ERR_UNSUPPORTED;
    }
}

x3trpc_result_t x3trpc_client_get_stats(x3trpc_client_t* client,
                                        x3trpc_client_stats_t* out_stats) {
    assert(client && "client must not be NULL (contract violation)");
    assert(out_stats && "out_stats must not be NULL (contract violation)");

    memset(out_stats, 0, sizeof(*out_stats));
    const uint64_t now_ms = x3t_time_ms();

    x3t_mutex_lock(&client->lock);
    bool is_conn = X3TRPC_ATOMIC_LOAD_B(client->connected);
    out_stats->connected       = is_conn;
    out_stats->session_id      = client->session_id;
    out_stats->server_ep       = client->server_ep;
    out_stats->connected_at_ms = client->connected_at_ms;
    out_stats->duration_ms     = (is_conn && client->connected_at_ms > 0 && now_ms >= client->connected_at_ms)
                                     ? (now_ms - client->connected_at_ms) : 0;

    out_stats->ping.rtt_ms     = client->last_rtt_ms;
    out_stats->ping.srtt_ms    = client->srtt_ms;
    out_stats->ping.rttvar_ms  = client->rttvar_ms;
    out_stats->ping.rto_ms     = (client->rto_ms > 0) ? client->rto_ms : client->cfg.retry_interval_ms;
    out_stats->ping.min_rtt_ms = client->min_rtt_ms;
    out_stats->ping.max_rtt_ms = client->max_rtt_ms;

    uint32_t unacked = 0;
    uint32_t active_calls = 0;
    for (size_t p = 0; p < X3T_COUNT(client->pending); ++p) {
        x3t_mutex_lock(&client->pending[p].mutex);
        if (client->pending[p].active && !client->pending[p].completed) {
            active_calls++;
            unacked += (client->pending[p].frag_count > 0) ? client->pending[p].frag_count : 1u;
        }
        x3t_mutex_unlock(&client->pending[p].mutex);
    }
    out_stats->unacked_frags_pending    = unacked;
    out_stats->active_reliable_channels = active_calls;

    out_stats->total_calls_sent      = client->total_calls_sent;
    out_stats->total_calls_completed = client->total_calls_completed;
    out_stats->total_calls_timed_out = client->total_calls_timed_out;
    out_stats->total_reconnects      = client->total_reconnects;
    x3t_mutex_unlock(&client->lock);

    x3t_mutex_lock(&client->rate_mutex);
    x3trpc_rate_tracker_sample_channels(&client->rate, active_calls, now_ms);
    x3trpc_rate_tracker_get(&client->rate, now_ms,
                            &out_stats->bytes_rcvd_per_sec,
                            &out_stats->bytes_sent_per_sec,
                            &out_stats->corrupted_frags_per_sec,
                            &out_stats->unacked_frags_per_sec,
                            &out_stats->active_reliable_channels_per_sec,
                            &out_stats->total_bytes_rcvd,
                            &out_stats->total_bytes_sent,
                            &out_stats->total_corrupted_frags);
    x3t_mutex_unlock(&client->rate_mutex);

    return X3TRPC_OK;
}

/* ========================================================================== */
/* Client I/O Thread                                                          */
/* ========================================================================== */

static void x3trpc_client_io_worker(void* arg) {
    x3trpc_client_t* c = (x3trpc_client_t*)arg;
    x3t_rx_msg_t rx_batch[16];
    uint64_t next_reasm_purge_ms = x3t_time_ms() + 1000ULL;
    uint32_t io_err_streak = 0;

    while (X3TRPC_ATOMIC_LOAD_B(c->running)) {
        /* Tear-free snapshot of client config for this loop iteration */
        x3t_mutex_lock(&c->lock);
        x3t_transport_t* t             = c->transport;
        x3t_endpoint_t server_ep       = c->server_ep;
        uint64_t cur_sid               = c->session_id;
        uint32_t cur_cat_ver           = c->catalog_version;
        uint32_t hb_ms                 = c->cfg.heartbeat_ms;
        uint32_t max_retries           = c->cfg.max_retries;
        uint32_t default_rto           = c->cfg.retry_interval_ms;
        bool enable_checksum           = c->cfg.enable_checksum;
        bool is_reliable               = c->transport_is_reliable;
        x3trpc_crypto_hooks_t crypto   = c->cfg.crypto_hooks;
        x3trpc_monitor_hook_t monitor  = c->cfg.monitor_hook;
        x3t_mutex_unlock(&c->lock);

        if (!t) {
            x3t_thread_sleep_ms(1u);
            continue;
        }

        int rx_cnt = x3t_transport_recv_batch(t, rx_batch, X3T_COUNT(rx_batch));
        if (rx_cnt > 0) {
            io_err_streak = 0;
            const uint64_t now_ms = x3t_time_ms();

            for (int i = 0; i < rx_cnt; ++i) {
                uint8_t* wire = (uint8_t*)rx_batch[i].payload;
                size_t wire_len = rx_batch[i].len;
                if (!wire || wire_len == 0)
                    continue;

                /* Verify peer source endpoint matches server when configured */
                if (server_ep.type != X3T_EP_NONE && !x3t_endpoint_equal(&rx_batch[i].src, &server_ep))
                    continue;

                x3t_mutex_lock(&c->rate_mutex);
                x3trpc_rate_tracker_add_rx(&c->rate, wire_len, now_ms);
                x3t_mutex_unlock(&c->rate_mutex);

                if (monitor.on_rx)
                    monitor.on_rx(wire, wire_len, &rx_batch[i].src, monitor.userptr);

                size_t plain_offset = 0;
                size_t plain_len = wire_len;
                if (crypto.decrypt_rx) {
                    size_t out_off = 0;
                    size_t out_len = 0;
                    if (crypto.decrypt_rx(wire, wire_len, cur_sid, &rx_batch[i].src,
                                          &out_off, &out_len, crypto.userptr) != 0 ||
                        out_off > wire_len || out_len > wire_len - out_off) {
                        x3t_mutex_lock(&c->rate_mutex);
                        x3trpc_rate_tracker_add_corrupted(&c->rate, now_ms);
                        x3t_mutex_unlock(&c->rate_mutex);
                        continue;
                    }
                    plain_offset = out_off;
                    plain_len = out_len;
                }

                if (plain_len < sizeof(x3trpc_wire_hdr_t))
                    continue;
                const uint8_t* plain_ptr = wire + plain_offset;

                x3trpc_wire_hdr_t hdr;
                x3trpc_decode_hdr(&hdr, (const x3trpc_wire_hdr_t*)plain_ptr);

                if (hdr.magic != X3TRPC_WIRE_MAGIC)
                    continue;

                /* Reject checksum downgrade when client requires checksums */
                if (enable_checksum && (hdr.flags & X3TRPC_WIRE_FLAG_CHECKSUM) == 0) {
                    x3t_mutex_lock(&c->rate_mutex);
                    x3trpc_rate_tracker_add_corrupted(&c->rate, now_ms);
                    x3t_mutex_unlock(&c->rate_mutex);
                    continue;
                }

                size_t plain_len_with_crc = plain_len;
                if ((hdr.flags & X3TRPC_WIRE_FLAG_CHECKSUM) != 0) {
                    if (plain_len < sizeof(x3trpc_wire_hdr_t) + sizeof(uint32_t) ||
                        !x3t_packet_verify_crc32c(plain_ptr, plain_len)) {
                        x3t_mutex_lock(&c->rate_mutex);
                        x3trpc_rate_tracker_add_corrupted(&c->rate, now_ms);
                        x3t_mutex_unlock(&c->rate_mutex);
                        continue;
                    }
                    plain_len -= sizeof(uint32_t);
                }

                /* Strict version, msg_type, and exact payload_len verification */
                if (hdr.version != X3TRPC_WIRE_VERSION)
                    continue;
                if (hdr.msg_type != X3TRPC_MSG_HEARTBEAT &&
                    hdr.msg_type != X3TRPC_MSG_CALL_RESP &&
                    hdr.msg_type != X3TRPC_MSG_CATALOG_PUSH &&
                    hdr.msg_type != X3TRPC_MSG_ERROR)
                    continue;
                if ((size_t)hdr.payload_len != plain_len_with_crc - sizeof(x3trpc_wire_hdr_t))
                    continue;

                /* Refresh latest session_id under lock for strict verification */
                x3t_mutex_lock(&c->lock);
                cur_sid     = c->session_id;
                cur_cat_ver = c->catalog_version;
                x3t_mutex_unlock(&c->lock);
                bool is_conn = X3TRPC_ATOMIC_LOAD_B(c->connected);

                if (hdr.msg_type == X3TRPC_MSG_HEARTBEAT) {
                    if (!is_conn || cur_sid == 0 || hdr.session_id != cur_sid)
                        continue;

                    size_t body_len = plain_len - sizeof(x3trpc_wire_hdr_t);
                    if (body_len >= 8u) {
                        uint64_t sent_ts = 0;
                        memcpy(&sent_ts, plain_ptr + sizeof(x3trpc_wire_hdr_t), sizeof(uint64_t));
                        sent_ts = x3t_ntoh64(sent_ts);
                        if (now_ms >= sent_ts) {
                            x3t_mutex_lock(&c->lock);
                            x3trpc_client_update_rtt_locked(c, now_ms - sent_ts);
                            x3t_mutex_unlock(&c->lock);
                        }
                    }

                    /* Trigger async catalog resync if server advertises newer catalog_version */
                    if (hdr.catalog_version > cur_cat_ver) {
                        bool trigger_resync = false;
                        x3t_mutex_lock(&c->lock);
                        if (hdr.catalog_version > c->catalog_version && !c->catalog_resync_inflight) {
                            c->catalog_resync_inflight = true;
                            trigger_resync = true;
                        }
                        x3t_mutex_unlock(&c->lock);

                        if (trigger_resync) {
                            x3trpc_result_t rrc = x3trpc_client_call_async_internal(
                                c, X3TRPC_SVC_GET_CATALOG, NULL, 0u, 2000u,
                                x3trpc_client_resync_catalog_cb,
                                (void*)(uintptr_t)hdr.catalog_version, NULL, false);
                            if (rrc != X3TRPC_OK) {
                                x3t_mutex_lock(&c->lock);
                                c->catalog_resync_inflight = false;
                                x3t_mutex_unlock(&c->lock);
                            }
                        }
                    }
                    continue;
                }

                /* Verify session_id for non-AUTH responses and catalog pushes */
                if (hdr.msg_type == X3TRPC_MSG_CATALOG_PUSH) {
                    if (!is_conn || cur_sid == 0 || hdr.session_id != cur_sid)
                        continue;
                } else if (cur_sid != 0 && hdr.proc_id != X3TRPC_SVC_AUTH && hdr.session_id != cur_sid)
                    continue;

                const uint8_t* payload = plain_ptr + sizeof(x3trpc_wire_hdr_t);
                size_t payload_len = plain_len - sizeof(x3trpc_wire_hdr_t);
                uint8_t* assembled_buf = NULL;
                uint32_t assembled_len = 0;
                x3trpc_wire_hdr_t assembled_hdr;
                bool is_dynamic_payload = false;

                if ((hdr.flags & X3TRPC_WIRE_FLAG_FRAG) != 0) {
                    int res = x3trpc_reassembly_process_fragment(&c->reassembly_tbl,
                                                                 &rx_batch[i].src,
                                                                 &hdr,
                                                                 payload,
                                                                 payload_len,
                                                                 now_ms,
                                                                 &assembled_buf,
                                                                 &assembled_len,
                                                                 &assembled_hdr);
                    if (res < 0) {
                        x3t_mutex_lock(&c->rate_mutex);
                        x3trpc_rate_tracker_add_corrupted(&c->rate, now_ms);
                        x3t_mutex_unlock(&c->rate_mutex);
                        continue;
                    }
                    if (res == 0)
                        continue;

                    hdr                = assembled_hdr;
                    payload            = assembled_buf;
                    payload_len        = assembled_len;
                    is_dynamic_payload = true;
                }

                if (hdr.msg_type == X3TRPC_MSG_CALL_RESP || hdr.msg_type == X3TRPC_MSG_ERROR) {
                    if (payload_len >= 4u) {
                        x3t_bb_t resp_bb;
                        bb_init(&resp_bb, (char*)payload, payload_len);
                        int32_t rpc_status = bb_read_int(&resp_bb);

                        /* Strict lock order: c->lock -> match->mutex */
                        x3trpc_async_cb_t fire_cb = NULL;
                        void* fire_userptr = NULL;
                        void* fire_ctxptr = NULL;
                        int32_t fire_status = rpc_status;
                        x3trpc_arg_t cb_args[X3TRPC_MAX_ARGS];
                        size_t cb_count = 0;

                        x3t_mutex_lock(&c->lock);
                        x3trpc_pending_call_t* match = NULL;
                        for (size_t p = 0; p < X3T_COUNT(c->pending); ++p) {
                            if (c->pending[p].active && c->pending[p].call_id == hdr.call_id) {
                                match = &c->pending[p];
                                break;
                            }
                        }

                        if (match) {
                            x3t_mutex_lock(&match->mutex);
                            if (match->active && !match->completed && match->call_id == hdr.call_id) {
                                /* Karn/Jacobson RTT sample for non-retransmitted calls (under c->lock) */
                                if (match->retries_sent == 0 && match->start_time_ms > 0) {
                                    uint64_t cur_ms = x3t_time_ms();
                                    if (cur_ms >= match->start_time_ms)
                                        x3trpc_client_update_rtt_locked(c, cur_ms - match->start_time_ms);
                                }

                                if (hdr.proc_id == X3TRPC_SVC_GET_CATALOG && hdr.catalog_version > c->catalog_version)
                                    c->catalog_version = hdr.catalog_version;

                                if (!match->is_async) {
                                    match->status = rpc_status;
                                    if (rpc_status == X3TRPC_OK && payload_len > 4u &&
                                        match->sync_out_args && match->sync_out_count > 0) {
                                        size_t out_c = 0;
                                        if (x3trpc_deserialize_args(payload + 4u, payload_len - 4u,
                                                                    match->sync_out_args, match->sync_out_count,
                                                                    &out_c, NULL, false, X3TRPC_ARG_OUT, false) != 0)
                                            match->status = X3TRPC_ERR_IO;
                                    }
                                    match->completed = true;
                                    if (match->status == X3TRPC_OK)
                                        c->total_calls_completed++;
                                    x3t_cond_broadcast(&match->cond);
                                } else {
                                    match->completed = true;
                                    fire_cb      = match->async_cb;
                                    fire_userptr = match->userptr;
                                    fire_ctxptr  = match->ctxptr;
                                    fire_status  = rpc_status;

                                    memset(cb_args, 0, sizeof(cb_args));
                                    cb_count = 0;
                                    if (rpc_status == X3TRPC_OK && payload_len > 4u) {
                                        if (x3trpc_deserialize_args(payload + 4u, payload_len - 4u,
                                                                    cb_args, X3T_COUNT(cb_args),
                                                                    &cb_count, NULL, true, X3TRPC_ARG_OUT, false) != 0) {
                                            fire_status = X3TRPC_ERR_IO;
                                            cb_count = 0;
                                        }
                                    }
                                    if (fire_status == X3TRPC_OK)
                                        c->total_calls_completed++;

                                    x3trpc_free_call_req(match);
                                    match->active   = false;
                                    match->reserved = false;
                                }
                            }
                            x3t_mutex_unlock(&match->mutex);
                        }
                        x3t_mutex_unlock(&c->lock);

                        /* Fire async callback OUTSIDE all locks (align typed wire slices to avoid UB) */
                        if (fire_cb) {
                            x3trpc_aligned_buf64_t async_align_bufs[X3TRPC_MAX_ARGS];
                            bool async_heap[X3TRPC_MAX_ARGS];
                            memset(async_heap, 0, sizeof(async_heap));

                            if (fire_status == X3TRPC_OK && cb_count > 0) {
                                for (size_t k = 0; k < cb_count; ++k) {
                                    if (!cb_args[k].data || cb_args[k].count == 0 || cb_args[k].elem_size <= 1u)
                                        continue;
                                    size_t req_align = x3trpc_arg_natural_align(cb_args[k].elem_size);
                                    if (((uintptr_t)cb_args[k].data % req_align) == 0)
                                        continue;
                                    size_t byte_len = (size_t)cb_args[k].elem_size * (size_t)cb_args[k].count;
                                    if (byte_len <= sizeof(async_align_bufs[k].bytes)) {
                                        memcpy(async_align_bufs[k].bytes, cb_args[k].data, byte_len);
                                        cb_args[k].data = async_align_bufs[k].bytes;
                                    } else {
                                        void* aligned_copy = malloc(byte_len);
                                        if (!aligned_copy) {
                                            fire_status = X3TRPC_ERR_NO_MEM;
                                            cb_count = 0;
                                            break;
                                        }
                                        memcpy(aligned_copy, cb_args[k].data, byte_len);
                                        cb_args[k].data = aligned_copy;
                                        async_heap[k] = true;
                                    }
                                }
                            }

                            fire_cb(c, fire_status, (cb_count > 0) ? cb_args : NULL, cb_count,
                                    fire_userptr, fire_ctxptr);

                            for (size_t k = 0; k < X3T_COUNT(async_heap); ++k) {
                                if (async_heap[k] && cb_args[k].data)
                                    free(cb_args[k].data);
                            }
                        }
                    }
                } else if (hdr.msg_type == X3TRPC_MSG_CATALOG_PUSH)
                    x3trpc_client_update_catalog_cache(c, payload, payload_len, hdr.catalog_version, true);

                if (is_dynamic_payload && assembled_buf)
                    free(assembled_buf);
            }
            x3t_transport_release_batch(t, rx_batch, (size_t)rx_cnt);
        } else if (rx_cnt < 0 && rx_cnt != X3T_ERR_WOULD_BLOCK) {
            /* Avoid 100% CPU spin on fatal transport error (e.g. closed TCP/SHM) */
            if (io_err_streak < 10u)
                io_err_streak++;
            x3t_thread_sleep_ms(io_err_streak);
            if (is_reliable && io_err_streak >= 5u)
                X3TRPC_ATOMIC_STORE_B(c->connected, false);
        }

        const uint64_t now_ms = x3t_time_ms();

        /* Periodic reassembly expiry purge */
        if (now_ms >= next_reasm_purge_ms) {
            next_reasm_purge_ms = now_ms + 1000ULL;
            uint32_t expired_frags = x3trpc_reassembly_purge(&c->reassembly_tbl, now_ms);
            if (expired_frags > 0) {
                x3t_mutex_lock(&c->rate_mutex);
                x3trpc_rate_tracker_add_unacked(&c->rate, expired_frags, now_ms);
                x3t_mutex_unlock(&c->rate_mutex);
            }
        }

        /* Heartbeat keep-alive & RTT/RTO telemetry probe through unified crypto/monitor TX */
        bool send_hb = false;
        uint32_t hb_srtt = 0;
        uint32_t hb_rtt = 0;
        uint32_t hb_rttvar = 0;
        uint32_t hb_rto = 0;
        if (X3TRPC_ATOMIC_LOAD_B(c->connected) && hb_ms > 0) {
            x3t_mutex_lock(&c->lock);
            if (c->cfg.heartbeat_ms > 0 && now_ms >= c->next_heartbeat_ms && c->session_id != 0) {
                c->next_heartbeat_ms = now_ms + c->cfg.heartbeat_ms;
                cur_sid     = c->session_id;
                cur_cat_ver = c->catalog_version;
                hb_srtt     = c->srtt_ms;
                hb_rtt      = c->last_rtt_ms;
                hb_rttvar   = c->rttvar_ms;
                hb_rto      = (c->rto_ms > 0) ? c->rto_ms : c->cfg.retry_interval_ms;
                send_hb     = true;
            }
            x3t_mutex_unlock(&c->lock);
        }

        if (send_hb) {
            x3trpc_wire_hdr_t hb_hdr;
            memset(&hb_hdr, 0, sizeof(hb_hdr));
            hb_hdr.magic           = X3TRPC_WIRE_MAGIC;
            hb_hdr.version         = X3TRPC_WIRE_VERSION;
            hb_hdr.msg_type        = X3TRPC_MSG_HEARTBEAT;
            hb_hdr.flags           = 0;
            if (enable_checksum)
                hb_hdr.flags |= X3TRPC_WIRE_FLAG_CHECKSUM;
            if (crypto.encrypt_tx)
                hb_hdr.flags |= X3TRPC_WIRE_FLAG_CRYPTO;
            hb_hdr.session_id      = cur_sid;
            hb_hdr.call_id         = 0;
            hb_hdr.proc_id         = X3TRPC_SVC_HEARTBEAT;
            hb_hdr.catalog_version = cur_cat_ver;
            hb_hdr.payload_len     = 24u + (enable_checksum ? (uint32_t)sizeof(uint32_t) : 0u);

            size_t headroom = X3T_MIN((size_t)crypto.headroom_bytes, (size_t)X3TRPC_MAX_CRYPTO_HEADROOM_BYTES);
            size_t tailroom = X3T_MIN((size_t)crypto.tailroom_bytes, (size_t)X3TRPC_MAX_CRYPTO_TAILROOM_BYTES);
            uint8_t hb_slab[X3TRPC_MAX_CRYPTO_HEADROOM_BYTES + sizeof(x3trpc_wire_hdr_t) +
                            24u + sizeof(uint32_t) + X3TRPC_MAX_CRYPTO_TAILROOM_BYTES];
            memset(hb_slab, 0, sizeof(hb_slab));

            uint8_t* hb_wire = hb_slab + headroom;
            x3trpc_encode_hdr((x3trpc_wire_hdr_t*)hb_wire, &hb_hdr);
            uint64_t ts_wire     = x3t_hton64(now_ms);
            uint32_t srtt_wire   = x3t_hton32(hb_srtt);
            uint32_t rtt_wire    = x3t_hton32(hb_rtt);
            uint32_t rttvar_wire = x3t_hton32(hb_rttvar);
            uint32_t rto_wire    = x3t_hton32(hb_rto);
            memcpy(hb_wire + sizeof(x3trpc_wire_hdr_t), &ts_wire, 8u);
            memcpy(hb_wire + sizeof(x3trpc_wire_hdr_t) + 8u, &srtt_wire, 4u);
            memcpy(hb_wire + sizeof(x3trpc_wire_hdr_t) + 12u, &rtt_wire, 4u);
            memcpy(hb_wire + sizeof(x3trpc_wire_hdr_t) + 16u, &rttvar_wire, 4u);
            memcpy(hb_wire + sizeof(x3trpc_wire_hdr_t) + 20u, &rto_wire, 4u);

            size_t hb_plain_len = sizeof(x3trpc_wire_hdr_t) + 24u;
            if (enable_checksum) {
                x3t_packet_append_crc32c(hb_wire, hb_plain_len);
                hb_plain_len += sizeof(uint32_t);
            }

            size_t tx_off = 0;
            size_t tx_len = 0;
            if (x3trpc_apply_tx_crypto_and_monitor(hb_slab, headroom, hb_plain_len, tailroom,
                                                   cur_sid, &server_ep, &crypto, &monitor,
                                                   &tx_off, &tx_len) == X3TRPC_OK) {
                x3t_iovec_t iov = { hb_slab + tx_off, tx_len };
                x3t_tx_msg_t tx = { server_ep, &iov, 1u, 0u };
                size_t sent_bytes = 0;
                x3t_mutex_lock(&c->tx_mutex);
                x3trpc_transport_send_all(t, &tx, 1u, NULL, &sent_bytes);
                x3t_mutex_unlock(&c->tx_mutex);
                if (sent_bytes > 0) {
                    x3t_mutex_lock(&c->rate_mutex);
                    x3trpc_rate_tracker_add_tx(&c->rate, sent_bytes, now_ms);
                    x3t_mutex_unlock(&c->rate_mutex);
                }
            }
        }

        /* Process async timeouts and ARQ retransmissions under strict lock order (c->lock -> pending[p].mutex) */
        x3trpc_cancelled_cb_t timed_out_cbs[32];
        size_t timed_out_cnt = 0;
        bool more_timeouts_pending = false;
        bool async_timed_out_any = false;
        uint32_t async_timed_out_frags = 0;
        uint64_t earliest_wakeup = UINT64_MAX;

        x3t_mutex_lock(&c->lock);
        if (X3TRPC_ATOMIC_LOAD_B(c->connected) && c->cfg.heartbeat_ms > 0 && c->next_heartbeat_ms < earliest_wakeup)
            earliest_wakeup = c->next_heartbeat_ms;

        for (size_t p = 0; p < X3T_COUNT(c->pending); ++p) {
            x3trpc_pending_call_t* call = &c->pending[p];
            if (!call->active)
                continue;
            x3t_mutex_lock(&call->mutex);
            if (call->active && !call->completed) {
                if (call->is_async) {
                    if (now_ms >= call->deadline_ms) {
                        if (timed_out_cnt < X3T_COUNT(timed_out_cbs)) {
                            call->completed = true;
                            c->total_calls_timed_out++;
                            async_timed_out_any = true;
                            async_timed_out_frags += (call->frag_count > 0) ? call->frag_count : 1u;
                            if (call->async_cb) {
                                timed_out_cbs[timed_out_cnt].cb      = call->async_cb;
                                timed_out_cbs[timed_out_cnt].userptr = call->userptr;
                                timed_out_cbs[timed_out_cnt].ctxptr  = call->ctxptr;
                                timed_out_cnt++;
                            }
                            x3trpc_free_call_req(call);
                            call->active   = false;
                            call->reserved = false;
                        } else
                            more_timeouts_pending = true;
                    } else if (!is_reliable && now_ms >= call->next_retry_ms && call->retries_sent < max_retries) {
                        call->retries_sent++;
                        uint32_t cur_rto = (c->rto_ms > 0) ? c->rto_ms : default_rto;
                        uint32_t shift = X3T_MIN(call->retries_sent, 4u);
                        uint64_t backoff = (uint64_t)cur_rto << shift;
                        backoff = X3T_MIN(backoff, 5000ULL);
                        call->next_retry_ms = now_ms + backoff;
                        x3trpc_retransmit_call_locked(c, call, t, &server_ep);
                    }
                }
                if (call->active && !call->completed) {
                    if (call->next_retry_ms < earliest_wakeup)
                        earliest_wakeup = call->next_retry_ms;
                    if (call->is_async && call->deadline_ms < earliest_wakeup)
                        earliest_wakeup = call->deadline_ms;
                }
            }
            x3t_mutex_unlock(&call->mutex);
        }
        uint32_t rec_att = c->cfg.reconnect_attempts;
        x3t_mutex_unlock(&c->lock);

        if (async_timed_out_frags > 0) {
            x3t_mutex_lock(&c->rate_mutex);
            x3trpc_rate_tracker_add_unacked(&c->rate, async_timed_out_frags, now_ms);
            x3t_mutex_unlock(&c->rate_mutex);
        }

        /* Mark connection stale on async timeout if auto-reconnect is enabled so next call reconnects */
        if (async_timed_out_any && rec_att > 0)
            X3TRPC_ATOMIC_STORE_B(c->connected, false);

        for (size_t k = 0; k < timed_out_cnt; ++k)
            timed_out_cbs[k].cb(c, X3TRPC_ERR_TIMEOUT, NULL, 0u,
                                timed_out_cbs[k].userptr, timed_out_cbs[k].ctxptr);

        if ((rx_cnt == 0 || rx_cnt == X3T_ERR_WOULD_BLOCK) && !more_timeouts_pending) {
            int poll_timeout = 50;
            if (earliest_wakeup != UINT64_MAX) {
                uint64_t cur = x3t_time_ms();
                if (earliest_wakeup <= cur)
                    poll_timeout = 0;
                else {
                    uint64_t diff = earliest_wakeup - cur;
                    poll_timeout = (int)X3T_MIN(diff, 50ULL);
                }
            }
            x3t_result_t prc = x3t_transport_poll(t, (uint32_t)poll_timeout);
            if (prc != X3T_OK && prc != X3T_ERR_WOULD_BLOCK)
                x3t_thread_sleep_ms(5u);
        }
    }
}

/**
 * @file sockdrvcommon.h
 * @brief Common socket driver internal definitions, TLS scratch buffers, and helpers.
 *
 * This header provides zero-allocation thread-local scratch vectors for high-throughput
 * scatter-gather transmissions and queries common to all socket transport implementations.
 */

#ifndef _X3T_SOCKDRVCOMMON_H_
#define _X3T_SOCKDRVCOMMON_H_

#include <stddef.h>
#include <stdint.h>
#include <stdbool.h>
#include <stdlib.h>
#include <string.h>
#include <assert.h>

#include "transport.h"
#include "inetsockopt.h"
#include "x3t_thread.h"

#ifdef __cplusplus
extern "C" {
#endif

/* ========================================================================== */
/* Forward Declarations of Common Socket Driver Routines                      */
/* ========================================================================== */

x3t_result_t x3t_sockdrv_query_rss_info(uint32_t bind_ip, x3t_inet_rss_info_t* out_rss);
void x3t_sockdrv_get_caps(const x3t_transport_t* t, x3t_transport_caps_t* out_caps);
void x3t_sockdrv_release_batch(x3t_transport_t* t, x3t_rx_msg_t* msgs, size_t count);

/**
 * @brief Validate scatter-gather segments of a TX message and compute total payload length.
 *
 * Rejects NULL @p msg or @p out_len, NULL @c iov when @c iov_count > 0, NULL @c iov_base
 * when @c iov_len > 0, @c size_t overflow, and totals exceeding @p max_payload_size.
 * Zero-byte messages (@c iov_count == 0 or all segments having @c iov_len == 0) succeed
 * with `*out_len = 0`.
 *
 * @param[in]  msg              Outgoing message descriptor.
 * @param[in]  max_payload_size Maximum permitted payload byte length.
 * @param[out] out_len          Receives total payload byte length on success.
 * @return X3T_OK on success, or X3T_ERR_INVALID_ARG if malformed or exceeding @p max_payload_size.
 */
static inline x3t_result_t x3t_sockdrv_calc_tx_len(const x3t_tx_msg_t* msg,
                                                   size_t max_payload_size,
                                                   size_t* out_len) {
    if (!msg || !out_len)
        return X3T_ERR_INVALID_ARG;
    if (!msg->iov && msg->iov_count > 0u)
        return X3T_ERR_INVALID_ARG;

    size_t total = 0u;
    for (size_t k = 0u; k < msg->iov_count; k++) {
        size_t seg_len = msg->iov[k].iov_len;
        if (!msg->iov[k].iov_base && seg_len > 0u)
            return X3T_ERR_INVALID_ARG;
        if (seg_len > max_payload_size || total > max_payload_size - seg_len)
            return X3T_ERR_INVALID_ARG;
        total += seg_len;
    }

    *out_len = total;
    return X3T_OK;
}

/* ========================================================================== */
/* TLS Scratch Buffer Manager for Zero-Allocation Scatter-Gather I/O         */
/* ========================================================================== */

#if defined(_WIN32)
#include <winsock2.h>
#include <windows.h>
#include <mswsock.h>
typedef WSABUF x3t_native_iov_t;
#else
#include <sys/uio.h>
#include <pthread.h>
typedef struct iovec x3t_native_iov_t;
#endif

typedef struct x3t_thread_iov_ctx {
    x3t_native_iov_t* bufs;
    size_t            capacity;
#if defined(_WIN32)
    TRANSMIT_PACKETS_ELEMENT* tp_elements;
    size_t                    tp_capacity;
#endif
} x3t_thread_iov_ctx_t;

extern X3T_THREAD_LOCAL x3t_thread_iov_ctx_t* tls_p_iov_ctx;
extern x3t_tls_key_t g_sockdrv_tls_key;

#if defined(_WIN32)
extern INIT_ONCE g_tls_init_once;
#else
extern pthread_once_t g_tls_init_once;
#endif

#if defined(_WIN32)
static inline void CALLBACK x3t_sockdrv_tls_destructor(void* val) {
#else
static inline void x3t_sockdrv_tls_destructor(void* val) {
#endif
    if (val) {
        x3t_thread_iov_ctx_t* ctx = (x3t_thread_iov_ctx_t*)val;
        if (ctx->bufs) {
            free(ctx->bufs);
            ctx->bufs = NULL;
        }
#if defined(_WIN32)
        if (ctx->tp_elements) {
            free(ctx->tp_elements);
            ctx->tp_elements = NULL;
        }
        ctx->tp_capacity = 0;
#endif
        ctx->capacity = 0;
        free(ctx);
        tls_p_iov_ctx = NULL;
    }
}

#if defined(_WIN32)
static inline BOOL CALLBACK x3t_sockdrv_init_tls_key_cb(PINIT_ONCE InitOnce, PVOID Parameter, PVOID *Context) {
    (void)InitOnce; (void)Parameter; (void)Context;
    x3t_tls_create(&g_sockdrv_tls_key, x3t_sockdrv_tls_destructor);
    return TRUE;
}

static inline void x3t_sockdrv_ensure_tls_key(void) {
    InitOnceExecuteOnce(&g_tls_init_once, x3t_sockdrv_init_tls_key_cb, NULL, NULL);
}
#else
static inline void x3t_sockdrv_init_tls_key_cb(void) {
    x3t_tls_create(&g_sockdrv_tls_key, x3t_sockdrv_tls_destructor);
}

static inline void x3t_sockdrv_ensure_tls_key(void) {
    pthread_once(&g_tls_init_once, x3t_sockdrv_init_tls_key_cb);
}
#endif

#define X3T_THREAD_IOV_INITIAL_CAPACITY 64u
#define X3T_THREAD_IOV_SHRINK_THRESHOLD 1024u
#define X3T_THREAD_IOV_MAX_CAPACITY     (1u << 20)

/**
 * @brief Retrieves a persistent per-thread scatter-gather I/O buffer of at least needed_count capacity.
 * 
 * Guarantees zero dynamic allocations on hot path (O(1) thread-local access).
 * Automatically grows on demand, shrinks back after peak spikes, and is freed by the OS upon thread termination via TLS destructor.
 * 
 * @param needed_count Number of x3t_native_iov_t elements required. Must be > 0.
 * @return Pointer to thread's scatter-gather array, or NULL on memory allocation failure.
 */
static inline x3t_native_iov_t* x3t_sockdrv_get_thread_iov(size_t needed_count) {
    assert(needed_count > 0u && "needed_count was 0 (contract violation)");
    if (needed_count == 0u || needed_count > X3T_THREAD_IOV_MAX_CAPACITY)
        return NULL;

    x3t_thread_iov_ctx_t* ctx = tls_p_iov_ctx;

    /* Fast path: Thread-local buffer already allocated and capacity is sufficient */
    if (ctx && ctx->capacity >= needed_count) {
        if (ctx->capacity > X3T_THREAD_IOV_SHRINK_THRESHOLD &&
            needed_count <= X3T_THREAD_IOV_INITIAL_CAPACITY) {
            x3t_native_iov_t* shrunk = (x3t_native_iov_t*)realloc(
                ctx->bufs, X3T_THREAD_IOV_INITIAL_CAPACITY * sizeof(x3t_native_iov_t));
            if (shrunk) {
                ctx->bufs     = shrunk;
                ctx->capacity = X3T_THREAD_IOV_INITIAL_CAPACITY;
            }
        }
        return ctx->bufs;
    }

    /* Slow path: first time initialization in this thread */
    if (!ctx) {
        x3t_sockdrv_ensure_tls_key();

        ctx = (x3t_thread_iov_ctx_t*)calloc(1, sizeof(x3t_thread_iov_ctx_t));
        if (!ctx)
            return NULL;

        size_t init_cap = X3T_MAX(needed_count, (size_t)X3T_THREAD_IOV_INITIAL_CAPACITY);

        if (init_cap > SIZE_MAX / sizeof(x3t_native_iov_t)) {
            free(ctx);
            return NULL;
        }

        ctx->bufs = (x3t_native_iov_t*)malloc(init_cap * sizeof(x3t_native_iov_t));
        if (!ctx->bufs) {
            free(ctx);
            return NULL;
        }
        ctx->capacity = init_cap;

        if (g_sockdrv_tls_key != X3T_TLS_INVALID_KEY)
            x3t_tls_set(g_sockdrv_tls_key, ctx);

        tls_p_iov_ctx = ctx;
        return ctx->bufs;
    }

    /* Slow path: capacity growth needed */
    size_t new_cap = ctx->capacity;
    if (new_cap <= SIZE_MAX / 2u)
        new_cap *= 2u;
    else
        new_cap = SIZE_MAX;
    new_cap = X3T_MAX(new_cap, needed_count);
    new_cap = X3T_MIN(new_cap, (size_t)X3T_THREAD_IOV_MAX_CAPACITY);
    if (new_cap > SIZE_MAX / sizeof(x3t_native_iov_t))
        return NULL;

    x3t_native_iov_t* new_bufs = (x3t_native_iov_t*)realloc(ctx->bufs, new_cap * sizeof(x3t_native_iov_t));
    if (!new_bufs)
        return NULL;

    ctx->bufs     = new_bufs;
    ctx->capacity = new_cap;
    return ctx->bufs;
}

#if defined(_WIN32)
/**
 * @brief Retrieves a persistent per-thread TRANSMIT_PACKETS_ELEMENT array for kernel batching.
 * @param needed_count Number of elements required. Must be > 0.
 * @return Pointer to thread's TRANSMIT_PACKETS_ELEMENT array, or NULL on allocation failure.
 */
static inline TRANSMIT_PACKETS_ELEMENT* x3t_sockdrv_get_thread_tp_elements(size_t needed_count) {
    assert(needed_count > 0u && "needed_count was 0 (contract violation)");
    if (needed_count == 0u || needed_count > X3T_THREAD_IOV_MAX_CAPACITY)
        return NULL;

    x3t_thread_iov_ctx_t* ctx = tls_p_iov_ctx;

    /* Fast path: thread buffer exists and capacity is sufficient */
    if (ctx && ctx->tp_capacity >= needed_count) {
        if (ctx->tp_capacity > X3T_THREAD_IOV_SHRINK_THRESHOLD &&
            needed_count <= X3T_THREAD_IOV_INITIAL_CAPACITY) {
            TRANSMIT_PACKETS_ELEMENT* shrunk = (TRANSMIT_PACKETS_ELEMENT*)realloc(
                ctx->tp_elements, X3T_THREAD_IOV_INITIAL_CAPACITY * sizeof(TRANSMIT_PACKETS_ELEMENT));
            if (shrunk) {
                ctx->tp_elements = shrunk;
                ctx->tp_capacity = X3T_THREAD_IOV_INITIAL_CAPACITY;
            }
        }
        return ctx->tp_elements;
    }

    if (!ctx) {
        x3t_sockdrv_ensure_tls_key();

        ctx = (x3t_thread_iov_ctx_t*)calloc(1, sizeof(x3t_thread_iov_ctx_t));
        if (!ctx)
            return NULL;

        size_t init_cap = X3T_MAX(needed_count, (size_t)X3T_THREAD_IOV_INITIAL_CAPACITY);

        if (init_cap > SIZE_MAX / sizeof(TRANSMIT_PACKETS_ELEMENT)) {
            free(ctx);
            return NULL;
        }

        ctx->tp_elements = (TRANSMIT_PACKETS_ELEMENT*)malloc(init_cap * sizeof(TRANSMIT_PACKETS_ELEMENT));
        if (!ctx->tp_elements) {
            free(ctx);
            return NULL;
        }
        ctx->tp_capacity = init_cap;

        if (g_sockdrv_tls_key != X3T_TLS_INVALID_KEY)
            x3t_tls_set(g_sockdrv_tls_key, ctx);

        tls_p_iov_ctx = ctx;
        return ctx->tp_elements;
    }

    /* Slow path: capacity growth needed */
    size_t new_cap = ctx->tp_capacity ? ctx->tp_capacity : X3T_THREAD_IOV_INITIAL_CAPACITY;
    if (new_cap <= SIZE_MAX / 2u)
        new_cap *= 2u;
    else
        new_cap = SIZE_MAX;
    new_cap = X3T_MAX(new_cap, needed_count);
    new_cap = X3T_MIN(new_cap, (size_t)X3T_THREAD_IOV_MAX_CAPACITY);
    if (new_cap > SIZE_MAX / sizeof(TRANSMIT_PACKETS_ELEMENT))
        return NULL;

    TRANSMIT_PACKETS_ELEMENT* new_el = (TRANSMIT_PACKETS_ELEMENT*)realloc(ctx->tp_elements, new_cap * sizeof(TRANSMIT_PACKETS_ELEMENT));
    if (!new_el)
        return NULL;

    ctx->tp_elements = new_el;
    ctx->tp_capacity = new_cap;
    return ctx->tp_elements;
}
#endif

#ifdef __cplusplus
}
#endif

#endif /* _X3T_SOCKDRVCOMMON_H_ */

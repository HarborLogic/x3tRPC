/**
 * @file transport_tcp_win32.c
 * @brief Windows (Winsock2 TCP stream) implementation of the x3t transport API.
 *
 * Implements 1:N multi-client TCP server multiplexing (via WSAPoll), message
 * boundary detection (framing) over TCP byte streams using a lightweight 8-byte
 * control header (magic + length), per-peer stream accumulation ring buffers,
 * non-blocking partial-frame TX queuing, slow-peer idle/frame timeouts, and
 * per-IP connection limits.
 */

#if defined(_WIN32)

#ifndef _CRT_SECURE_NO_WARNINGS
#define _CRT_SECURE_NO_WARNINGS
#endif
#ifndef WIN32_LEAN_AND_MEAN
#define WIN32_LEAN_AND_MEAN
#endif
#include <windows.h>
#include <winsock2.h>
#include <ws2tcpip.h>
#include <limits.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <assert.h>

#include "transport.h"
#include "transport_tcp.h"
#include "inetsockopt.h"
#include "x3t_rb.h"
#include "x3t_mempool.h"
#include "sockdrvcommon.h"

#pragma comment(lib, "ws2_32.lib")

#define X3T_TCP_RX_POOL_BUDGET      (64u * 1024u * 1024u) /**< 64 MB budget cap for default internal RX pool */
#define X3T_TCP_MIN_INITIAL_RX_CAP  (4096u)               /**< 4 KB floor for per-peer stream ring buffer */
#define X3T_TCP_MAX_INITIAL_RX_CAP  (65536u + sizeof(x3t_tcp_frame_hdr_t)) /**< Initial cap before lazy growth */

static inline size_t x3t_tcp_rx_pool_chunk_count(uint32_t max_payload_size, uint32_t max_batch_size) {
    size_t count = (size_t)max_batch_size * 4u;
    if (max_payload_size > X3T_TCP_DEFAULT_MTU) {
        size_t budget_chunks = (size_t)X3T_TCP_RX_POOL_BUDGET / (size_t)max_payload_size;
        budget_chunks = X3T_MAX(budget_chunks, 4u);
        count = X3T_MIN(count, budget_chunks);
    }
    return count;
}

static inline size_t x3t_tcp_initial_rx_cap(uint32_t max_payload_size) {
    size_t cap = (size_t)max_payload_size + sizeof(x3t_tcp_frame_hdr_t);
    return X3T_CLAMP(cap, X3T_TCP_MIN_INITIAL_RX_CAP, X3T_TCP_MAX_INITIAL_RX_CAP);
}

/**
 * @enum x3t_driver_flag
 * @brief Internal driver state bit flags.
 */
enum {
    X3T_DRV_FLAG_OPEN       = (1 << 0), /**< Socket channel is open. */
    X3T_DRV_FLAG_NONBLOCK   = (1 << 1), /**< Non-blocking socket mode. */
    X3T_DRV_FLAG_REUSEADDR  = (1 << 2), /**< SO_REUSEADDR enabled. */
    X3T_DRV_FLAG_ONE_DEST   = (1 << 3), /**< Single destination mode enabled. */
    X3T_DRV_FLAG_IS_SERVER  = (1 << 4), /**< Operates as TCP server listener. */
    X3T_DRV_FLAG_CONNECTED  = (1 << 5), /**< Active TCP connection(s) established. */
    X3T_DRV_FLAG_NODELAY    = (1 << 6), /**< TCP_NODELAY enabled. */
    X3T_DRV_FLAG_KEEPALIVE  = (1 << 7), /**< SO_KEEPALIVE enabled. */
    X3T_DRV_FLAG_DROPPED    = (1 << 8)  /**< Client-mode connection dropped due to peer disconnect/error. */
};

/**
 * @struct x3t_tcp_tx_pending
 * @brief Buffered tail of a partially transmitted frame for non-blocking TX completion.
 */
typedef struct x3t_tcp_tx_pending {
    uint8_t* buf;      /**< Heap buffer holding remaining unsent bytes of one in-flight frame. */
    size_t   len;      /**< Total bytes stored in buf. */
    size_t   off;      /**< Number of bytes already flushed from buf. */
    uint64_t start_ms; /**< Monotonic timestamp when partial transmission began. */
} x3t_tcp_tx_pending_t;

/**
 * @struct x3t_tcp_client
 * @brief Per-client connection state managed by a TCP server transport.
 */
typedef struct x3t_tcp_client {
    SOCKET               sock;                   /**< Connected client socket handle. */
    x3t_endpoint_t       peer_ep;                /**< Remote peer IPv4 endpoint (len == 6). */
    x3t_rb_t*            rx_rb;                  /**< Per-client stream accumulation ring buffer. */
    x3t_tcp_tx_pending_t tx_pend;                /**< Pending partial-frame TX tail. */
    uint64_t             last_activity_ms;       /**< Monotonic timestamp of last RX/TX/accept activity. */
    uint64_t             partial_frame_start_ms; /**< Monotonic timestamp when incomplete RX frame began. */
    ptrdiff_t            poll_idx;               /**< Active index in pollfds (-1 when excluded). */
    bool                 partial_frame_active;   /**< True while rx_rb contains an incomplete frame. */
    bool                 has_bad_frame;          /**< Deferred invalid magic / oversized frame marker. */
} x3t_tcp_client_t;

/**
 * @struct x3t_tcp_transport
 * @brief Internal state structure for Windows TCP transport driver.
 */
typedef struct x3t_tcp_transport {
    x3t_transport_t      base;                 /**< Base transport struct (offset 0). */
    SOCKET               sock;                 /**< Listener socket (server) or peer socket (client). */
    uint32_t             bind_ip;              /**< Local bind IPv4 address (network byte order). */
    uint16_t             bind_port;            /**< Local bind port (network byte order). */
    uint16_t             configured_bind_port; /**< Configured bind port before ephemeral resolution. */
    uint32_t             backlog;              /**< Listen backlog queue depth. */
    uint32_t             rcvbuf_size;          /**< Cached SO_RCVBUF size (0 = OS default). */
    uint32_t             sndbuf_size;          /**< Cached SO_SNDBUF size (0 = OS default). */
    uint32_t             max_clients;          /**< Maximum simultaneous server clients. */
    uint32_t             idle_timeout_ms;      /**< Server per-client idle timeout in ms (0 = disabled). */
    uint32_t             frame_timeout_ms;     /**< Server partial-frame timeout in ms (0 = disabled). */
    uint32_t             max_per_ip;           /**< Server max clients per source IPv4 (0 = unlimited). */
    x3t_endpoint_t       peer_ep;              /**< Client target endpoint or server ONE_DEST target. */
    x3t_rb_t*            rx_rb;                /**< Client-mode stream accumulation ring buffer. */
    x3t_tcp_tx_pending_t tx_pend;              /**< Client-mode pending partial-frame TX tail. */
    x3t_tcp_client_t*    clients;              /**< Server-mode connected client array (lazy heap). */
    size_t               client_count;         /**< Number of currently connected server clients. */
    size_t               client_cap;           /**< Allocated capacity of clients array. */
    size_t               rr_cursor;            /**< Fair round-robin receive cursor across clients. */
    WSAPOLLFD*           pollfds;              /**< Cached WSAPoll descriptor array (lazy heap). */
    size_t               pollfds_cap;          /**< Allocated capacity of pollfds array. */
} x3t_tcp_transport_t;

#if defined(__STDC_VERSION__) && (__STDC_VERSION__ >= 201112L)
_Static_assert(sizeof(x3t_tcp_transport_t) <= 512u, "x3t_tcp_transport_t must remain compact (<= 512 bytes)");
#else
typedef char x3t_tcp_static_assert_compact[(sizeof(x3t_tcp_transport_t) <= 512u) ? 1 : -1];
#endif

static inline x3t_tcp_transport_t* x3t_tcp_cast(x3t_transport_t* t) {
    assert(t && t->ops == &x3t_transport_tcp_ops && "Transport must be TCP instance");
    return (x3t_tcp_transport_t*)t;
}

static inline const x3t_tcp_transport_t* x3t_tcp_cast_const(const x3t_transport_t* t) {
    assert(t && t->ops == &x3t_transport_tcp_ops && "Transport must be TCP instance");
    return (const x3t_tcp_transport_t*)t;
}

/* Forward declarations */
static x3t_result_t x3t_tcp_close(x3t_transport_t* t);

/* ========================================================================== */
/* Monotonic Clock & 64-bit Overflow-Safe WSAPoll Wrappers                    */
/* ========================================================================== */

static inline uint64_t x3t_tcp_monotonic_ms(void) {
    return (uint64_t)GetTickCount64();
}

static inline uint32_t x3t_tcp_remaining_ms(uint64_t deadline, bool has_deadline) {
    if (!has_deadline)
        return (uint32_t)-1;
    uint64_t now = x3t_tcp_monotonic_ms();
    if (now >= deadline)
        return 0u;
    uint64_t rem = deadline - now;
    return (uint32_t)X3T_MIN(rem, (uint64_t)0xFFFFFFFEu);
}

static inline uint32_t x3t_tcp_min_timeout(uint32_t a, uint32_t b) {
    if (a == (uint32_t)-1)
        return b;
    if (b == (uint32_t)-1)
        return a;
    return X3T_MIN(a, b);
}

/**
 * @brief Wait via WSAPoll using a 64-bit monotonic deadline and INT_MAX clamping.
 * @return > 0 if descriptors ready, 0 on timeout, -1 on WSAPoll failure.
 */
static int x3t_tcp_wsapoll_wait(WSAPOLLFD* fds, ULONG nfds, uint32_t timeout_ms) {
    assert(fds && nfds > 0u);

    if (timeout_ms == (uint32_t)-1) {
        int rc = WSAPoll(fds, nfds, -1);
        return (rc == SOCKET_ERROR) ? -1 : rc;
    }

    if (timeout_ms == 0u) {
        int rc = WSAPoll(fds, nfds, 0);
        return (rc == SOCKET_ERROR) ? -1 : rc;
    }

    uint64_t start_ms = x3t_tcp_monotonic_ms();
    for (;;) {
        uint64_t elapsed = x3t_tcp_monotonic_ms() - start_ms;
        if (elapsed >= (uint64_t)timeout_ms)
            return 0;
        uint64_t rem = (uint64_t)timeout_ms - elapsed;
        int wait_ms = (int)X3T_MIN(rem, (uint64_t)INT_MAX);

        int rc = WSAPoll(fds, nfds, wait_ms);
        if (rc == SOCKET_ERROR)
            return -1;
        if (rc > 0)
            return rc;
        /* If rem fit within a single WSAPoll call, timeout has elapsed. */
        if (rem <= (uint64_t)INT_MAX)
            return 0;
    }
}

static int x3t_tcp_wsapoll_single(SOCKET s, SHORT events, uint32_t timeout_ms, SHORT* out_revents) {
    WSAPOLLFD pfd;
    pfd.fd      = s;
    pfd.events  = events;
    pfd.revents = 0;

    int rc = x3t_tcp_wsapoll_wait(&pfd, 1u, timeout_ms);
    if (out_revents)
        *out_revents = pfd.revents;
    return rc;
}

/* ========================================================================== */
/* Socket Configuration & Non-Blocking Pending TX Helpers                     */
/* ========================================================================== */

static bool x3t_tcp_set_sock_nonblock(SOCKET s) {
    u_long nb_mode = 1u;
    return ioctlsocket(s, FIONBIO, &nb_mode) == 0;
}

static bool x3t_tcp_apply_common_sock_opts(const x3t_tcp_transport_t* tcp, SOCKET s, bool check_errors) {
    BOOL nodelay = (tcp->base.flags & X3T_DRV_FLAG_NODELAY) ? TRUE : FALSE;
    if (setsockopt(s, IPPROTO_TCP, TCP_NODELAY, (const char*)&nodelay, (int)sizeof(nodelay)) != 0 && check_errors)
        return false;

    BOOL keepalive = (tcp->base.flags & X3T_DRV_FLAG_KEEPALIVE) ? TRUE : FALSE;
    if (setsockopt(s, SOL_SOCKET, SO_KEEPALIVE, (const char*)&keepalive, (int)sizeof(keepalive)) != 0 && check_errors)
        return false;

    if (tcp->rcvbuf_size > 0u) {
        int sz = (int)tcp->rcvbuf_size;
        if (setsockopt(s, SOL_SOCKET, SO_RCVBUF, (const char*)&sz, (int)sizeof(sz)) != 0 && check_errors)
            return false;
    }
    if (tcp->sndbuf_size > 0u) {
        int sz = (int)tcp->sndbuf_size;
        if (setsockopt(s, SOL_SOCKET, SO_SNDBUF, (const char*)&sz, (int)sizeof(sz)) != 0 && check_errors)
            return false;
    }
    return true;
}

static void x3t_tcp_tx_pending_reset(x3t_tcp_tx_pending_t* pend) {
    if (!pend)
        return;
    if (pend->buf)
        free(pend->buf);
    pend->buf      = NULL;
    pend->len      = 0u;
    pend->off      = 0u;
    pend->start_ms = 0u;
}

static inline uint32_t x3t_tcp_tx_stall_timeout_ms(const x3t_tcp_transport_t* tcp) {
    uint32_t bound = (tcp->frame_timeout_ms > 0u)
                         ? tcp->frame_timeout_ms
                         : X3T_TCP_DEFAULT_FRAME_TIMEOUT_MS;
    if (tcp->base.timeout_ms != (uint32_t)-1 && tcp->base.timeout_ms > 0u)
        bound = X3T_MIN(bound, tcp->base.timeout_ms);
    return bound;
}

static inline uint32_t x3t_tcp_tx_fallback_flush_ms(const x3t_tcp_transport_t* tcp) {
    if (tcp->base.timeout_ms == 0u)
        return 0u;
    uint32_t bound = X3T_TCP_NONBLOCK_TX_FLUSH_MS;
    if (tcp->frame_timeout_ms > 0u)
        bound = X3T_MIN(bound, tcp->frame_timeout_ms);
    if (tcp->base.timeout_ms != (uint32_t)-1)
        bound = X3T_MIN(bound, tcp->base.timeout_ms);
    return bound;
}

static bool x3t_tcp_tx_pending_save_wsabuf(x3t_tcp_tx_pending_t* pend,
                                           const WSABUF* bufs,
                                           size_t wsa_index,
                                           size_t wsa_count,
                                           size_t rem_len,
                                           uint64_t now_ms) {
    assert(pend && !pend->buf && rem_len > 0u && "Invalid pending TX save state");
    uint8_t* buf = (uint8_t*)malloc(rem_len);
    if (!buf)
        return false;

    size_t dst_off = 0u;
    for (size_t k = wsa_index; k < wsa_count; k++) {
        if (bufs[k].len == 0u)
            continue;
        assert((size_t)bufs[k].len <= rem_len - dst_off);
        memcpy(buf + dst_off, bufs[k].buf, (size_t)bufs[k].len);
        dst_off += (size_t)bufs[k].len;
    }
    assert(dst_off == rem_len);

    pend->buf      = buf;
    pend->len      = rem_len;
    pend->off      = 0u;
    pend->start_ms = now_ms;
    return true;
}

static x3t_result_t x3t_tcp_tx_pending_flush(SOCKET s,
                                             x3t_tcp_tx_pending_t* pend,
                                             uint32_t stall_timeout_ms,
                                             uint64_t now_ms,
                                             bool* out_progressed) {
    if (out_progressed)
        *out_progressed = false;
    if (!pend || !pend->buf || pend->off >= pend->len) {
        if (pend && pend->buf)
            x3t_tcp_tx_pending_reset(pend);
        return X3T_OK;
    }

    while (pend->off < pend->len) {
        size_t rem = pend->len - pend->off;
        int to_send = (int)X3T_MIN(rem, (size_t)INT_MAX);
        int rc = send(s, (const char*)(pend->buf + pend->off), to_send, 0);
        if (rc > 0) {
            pend->off += (size_t)rc;
            if (out_progressed)
                *out_progressed = true;
            continue;
        }
        if (rc == 0)
            return X3T_ERR_IO;

        int err = WSAGetLastError();
        if (err == WSAEWOULDBLOCK) {
            if (stall_timeout_ms > 0u && now_ms >= pend->start_ms &&
                (now_ms - pend->start_ms) >= (uint64_t)stall_timeout_ms)
                return X3T_ERR_IO;
            return X3T_ERR_WOULD_BLOCK;
        }
        return X3T_ERR_IO;
    }

    x3t_tcp_tx_pending_reset(pend);
    return X3T_OK;
}

static x3t_result_t x3t_tcp_tx_pending_flush_blocking(SOCKET s,
                                                      x3t_tcp_tx_pending_t* pend,
                                                      uint64_t deadline,
                                                      bool has_deadline) {
    while (pend && pend->buf && pend->off < pend->len) {
        x3t_result_t fr = x3t_tcp_tx_pending_flush(s, pend, 0u, x3t_tcp_monotonic_ms(), NULL);
        if (fr == X3T_OK)
            return X3T_OK;
        if (fr != X3T_ERR_WOULD_BLOCK)
            return X3T_ERR_IO;

        uint32_t rem = x3t_tcp_remaining_ms(deadline, has_deadline);
        if (has_deadline && rem == 0u)
            return X3T_ERR_IO;
        SHORT rev = 0;
        int prc = x3t_tcp_wsapoll_single(s, POLLOUT, rem, &rev);
        if (prc <= 0 || (rev & (POLLERR | POLLHUP | POLLNVAL)))
            return X3T_ERR_IO;
    }
    return X3T_OK;
}

/* ========================================================================== */
/* Framing Inspection, Strictly Bounded Growth, & Shrink Helpers              */
/* ========================================================================== */

typedef enum x3t_tcp_rb_state {
    X3T_RB_NEED_MORE = 0,
    X3T_RB_FRAME_OK  = 1,
    X3T_RB_BAD_FRAME = 2
} x3t_tcp_rb_state_t;

static x3t_tcp_rb_state_t x3t_tcp_inspect_rb(const x3t_rb_t* rb,
                                             uint32_t max_payload_size,
                                             uint32_t* out_payload_len) {
    if (out_payload_len)
        *out_payload_len = 0u;
    if (!rb)
        return X3T_RB_NEED_MORE;
    size_t avail = x3t_rb_available_read(rb);
    if (avail < sizeof(x3t_tcp_frame_hdr_t))
        return X3T_RB_NEED_MORE;

    x3t_tcp_frame_hdr_t hdr;
    x3t_rb_peek(rb, &hdr, sizeof(hdr));
    uint32_t magic       = ntohl(hdr.magic);
    uint32_t payload_len = ntohl(hdr.len);
    if (magic != X3T_TCP_MAGIC || payload_len > max_payload_size)
        return X3T_RB_BAD_FRAME;

    if (out_payload_len)
        *out_payload_len = payload_len;
    if (avail >= sizeof(x3t_tcp_frame_hdr_t) + (size_t)payload_len)
        return X3T_RB_FRAME_OK;
    return X3T_RB_NEED_MORE;
}

static bool x3t_tcp_grow_rb(x3t_rb_t** prb, uint32_t max_payload_size) {
    assert(prb && *prb);
    x3t_rb_t* rb = *prb;

    /* Never grow before validating the 8-byte header magic and payload_len <= max_payload_size. */
    uint32_t payload_len = 0u;
    if (x3t_rb_available_read(rb) < sizeof(x3t_tcp_frame_hdr_t))
        return false;
    if (x3t_tcp_inspect_rb(rb, max_payload_size, &payload_len) != X3T_RB_NEED_MORE)
        return false;

    size_t target_cap = sizeof(x3t_tcp_frame_hdr_t) + (size_t)payload_len;
    size_t old_cap    = x3t_rb_capacity(rb);
    if (old_cap >= target_cap)
        return false;

    size_t ncap = (old_cap <= SIZE_MAX / 2u) ? (old_cap * 2u) : target_cap;
    ncap = X3T_MIN(ncap, target_cap);

    x3t_rb_t* new_rb = x3t_rb_create(ncap);
    if (!new_rb)
        return false;

    const uint8_t* p1 = NULL;
    const uint8_t* p2 = NULL;
    size_t len1 = 0u;
    size_t len2 = 0u;
    size_t total = x3t_rb_read_slices(rb, &p1, &len1, &p2, &len2);
    if (total > 0u) {
        if (len1 > 0u)
            x3t_rb_write(new_rb, p1, len1);
        if (len2 > 0u)
            x3t_rb_write(new_rb, p2, len2);
    }

    x3t_rb_destroy(rb);
    *prb = new_rb;
    return true;
}

static void x3t_tcp_maybe_shrink_rb(x3t_rb_t** prb, uint32_t max_payload_size) {
    if (!prb || !(*prb))
        return;
    x3t_rb_t* rb = *prb;
    if (x3t_rb_available_read(rb) != 0u)
        return;
    size_t base_cap = x3t_tcp_initial_rx_cap(max_payload_size);
    if (x3t_rb_capacity(rb) <= base_cap)
        return;
    x3t_rb_t* shrunk = x3t_rb_create(base_cap);
    if (shrunk) {
        x3t_rb_destroy(rb);
        *prb = shrunk;
    }
}

static int x3t_tcp_extract_one_frame(x3t_transport_t* t,
                                     x3t_rb_t** prb,
                                     const x3t_endpoint_t* src_ep,
                                     x3t_rx_msg_t* out_msg) {
    uint32_t payload_len = 0u;
    x3t_tcp_rb_state_t st = x3t_tcp_inspect_rb(*prb, t->max_payload_size, &payload_len);
    if (st == X3T_RB_NEED_MORE)
        return 0;
    if (st == X3T_RB_BAD_FRAME)
        return X3T_ERR_IO;

    void* buf = t->rx_pool ? x3t_mempool_alloc(t->rx_pool)
                           : malloc(payload_len > 0u ? (size_t)payload_len : 1u);
    if (!buf)
        return X3T_ERR_NO_MEM;

    /* Consume header only after buffer allocation succeeds. */
    x3t_rb_advance_read(*prb, sizeof(x3t_tcp_frame_hdr_t));
    if (payload_len > 0u)
        x3t_rb_read(*prb, buf, (size_t)payload_len);
    x3t_tcp_maybe_shrink_rb(prb, t->max_payload_size);

    out_msg->src         = *src_ep;
    out_msg->payload     = buf;
    out_msg->len         = (size_t)payload_len;
    out_msg->driver_priv = buf;
    return 1;
}

static int x3t_tcp_recv_into_rb(SOCKET s,
                                x3t_rb_t** prb,
                                uint32_t max_payload_size) {
    size_t contig = 0u;
    uint8_t* wptr = x3t_rb_write_ptr(*prb, &contig);
    if (!wptr || contig == 0u) {
        x3t_tcp_rb_state_t st = x3t_tcp_inspect_rb(*prb, max_payload_size, NULL);
        if (st == X3T_RB_FRAME_OK)
            return X3T_ERR_WOULD_BLOCK;
        if (st == X3T_RB_BAD_FRAME)
            return X3T_ERR_IO;
        if (!x3t_tcp_grow_rb(prb, max_payload_size))
            return X3T_ERR_NO_MEM;
        wptr = x3t_rb_write_ptr(*prb, &contig);
        if (!wptr || contig == 0u)
            return X3T_ERR_NO_MEM;
    }

    int to_recv = (int)X3T_MIN(contig, (size_t)INT_MAX);
    int rc = recv(s, (char*)wptr, to_recv, 0);
    if (rc > 0) {
        x3t_rb_commit_write(*prb, (size_t)rc);
        return 1;
    }
    if (rc == 0)
        return 0; /* Peer EOF */

    int err = WSAGetLastError();
    if (err == WSAEWOULDBLOCK)
        return X3T_ERR_WOULD_BLOCK;
    return X3T_ERR_IO;
}

/* ========================================================================== */
/* Array Management, Server Client Lifecycle, & Timeout Eviction              */
/* ========================================================================== */

static bool x3t_tcp_ensure_pollfds(x3t_tcp_transport_t* tcp, size_t needed) {
    if (tcp->pollfds_cap >= needed)
        return true;
    size_t ncap = tcp->pollfds_cap ? tcp->pollfds_cap : 16u;
    while (ncap < needed) {
        if (ncap > SIZE_MAX / 2u) {
            ncap = needed;
            break;
        }
        ncap *= 2u;
    }
    if (ncap > SIZE_MAX / sizeof(WSAPOLLFD))
        return false;
    WSAPOLLFD* nbuf = (WSAPOLLFD*)realloc(tcp->pollfds, ncap * sizeof(WSAPOLLFD));
    if (!nbuf)
        return false;
    tcp->pollfds     = nbuf;
    tcp->pollfds_cap = ncap;
    return true;
}

static bool x3t_tcp_ensure_clients_cap(x3t_tcp_transport_t* tcp, size_t needed) {
    if (tcp->client_cap >= needed)
        return true;
    size_t max_c = (size_t)tcp->max_clients;
    if (needed > max_c)
        return false;
    size_t ncap = tcp->client_cap ? tcp->client_cap : 8u;
    while (ncap < needed) {
        if (ncap > SIZE_MAX / 2u) {
            ncap = needed;
            break;
        }
        ncap *= 2u;
    }
    ncap = X3T_MIN(ncap, max_c);
    if (ncap > SIZE_MAX / sizeof(x3t_tcp_client_t))
        return false;
    x3t_tcp_client_t* nbuf = (x3t_tcp_client_t*)realloc(tcp->clients, ncap * sizeof(x3t_tcp_client_t));
    if (!nbuf)
        return false;
    tcp->clients    = nbuf;
    tcp->client_cap = ncap;
    return true;
}

static ptrdiff_t x3t_tcp_server_find_client(const x3t_tcp_transport_t* tcp,
                                            uint32_t ip_net,
                                            uint16_t port_net) {
    for (size_t i = 0u; i < tcp->client_count; i++)
        if (tcp->clients[i].peer_ep.addr.ipv4.ip == ip_net &&
            tcp->clients[i].peer_ep.addr.ipv4.port == port_net)
            return (ptrdiff_t)i;
    return -1;
}

static size_t x3t_tcp_server_count_ip(const x3t_tcp_transport_t* tcp, uint32_t ip_net) {
    size_t n = 0u;
    for (size_t i = 0u; i < tcp->client_count; i++)
        if (tcp->clients[i].peer_ep.addr.ipv4.ip == ip_net)
            n++;
    return n;
}

static void x3t_tcp_server_drop_client(x3t_tcp_transport_t* tcp, size_t idx) {
    assert(tcp && idx < tcp->client_count);

    x3t_tcp_tx_pending_reset(&tcp->clients[idx].tx_pend);
    if (tcp->clients[idx].sock != INVALID_SOCKET) {
        closesocket(tcp->clients[idx].sock);
        tcp->clients[idx].sock = INVALID_SOCKET;
    }
    if (tcp->clients[idx].rx_rb) {
        x3t_rb_destroy(tcp->clients[idx].rx_rb);
        tcp->clients[idx].rx_rb = NULL;
    }

    size_t tail_count = tcp->client_count - idx - 1u;
    if (tail_count > 0u)
        memmove(&tcp->clients[idx], &tcp->clients[idx + 1u], tail_count * sizeof(x3t_tcp_client_t));
    tcp->client_count--;

    if (tcp->client_count == 0u) {
        tcp->rr_cursor = 0u;
        tcp->base.flags &= ~X3T_DRV_FLAG_CONNECTED;
    } else if (idx < tcp->rr_cursor)
        tcp->rr_cursor--;
    else if (tcp->rr_cursor >= tcp->client_count)
        tcp->rr_cursor = 0u;
}

static void x3t_tcp_drop_client_mode(x3t_transport_t* t) {
    assert(t && "t was NULL!");
    x3t_tcp_transport_t* tcp = x3t_tcp_cast(t);

    x3t_tcp_tx_pending_reset(&tcp->tx_pend);
    if (tcp->sock != INVALID_SOCKET) {
        closesocket(tcp->sock);
        tcp->sock = INVALID_SOCKET;
    }
    t->flags &= ~(X3T_DRV_FLAG_OPEN | X3T_DRV_FLAG_CONNECTED);
    t->flags |= X3T_DRV_FLAG_DROPPED;
    if (tcp->rx_rb) {
        if (x3t_rb_capacity(tcp->rx_rb) > x3t_tcp_initial_rx_cap(t->max_payload_size)) {
            x3t_rb_destroy(tcp->rx_rb);
            tcp->rx_rb = NULL;
        } else
            x3t_rb_reset(tcp->rx_rb);
    }
    if (tcp->configured_bind_port == 0u)
        tcp->bind_port = 0u;
}

static size_t x3t_tcp_server_evict_timeouts(x3t_transport_t* t, uint64_t now_ms) {
    x3t_tcp_transport_t* tcp = x3t_tcp_cast(t);
    if (!(t->flags & X3T_DRV_FLAG_IS_SERVER) || tcp->client_count == 0u)
        return 0u;

    uint32_t tx_stall_ms = x3t_tcp_tx_stall_timeout_ms(tcp);
    size_t evicted = 0u;
    size_t i = 0u;

    while (i < tcp->client_count) {
        x3t_tcp_client_t* c = &tcp->clients[i];
        if (c->has_bad_frame) {
            i++;
            continue;
        }

        bool evict = false;
        if (c->tx_pend.buf && tx_stall_ms > 0u && now_ms >= c->tx_pend.start_ms &&
            (now_ms - c->tx_pend.start_ms) >= (uint64_t)tx_stall_ms)
            evict = true;

        if (!evict) {
            x3t_tcp_rb_state_t rb_st = x3t_tcp_inspect_rb(c->rx_rb, t->max_payload_size, NULL);
            if (rb_st == X3T_RB_NEED_MORE) {
                size_t rb_avail = c->rx_rb ? x3t_rb_available_read(c->rx_rb) : 0u;
                if (tcp->frame_timeout_ms > 0u && c->partial_frame_active && rb_avail > 0u &&
                    now_ms >= c->partial_frame_start_ms &&
                    (now_ms - c->partial_frame_start_ms) >= (uint64_t)tcp->frame_timeout_ms)
                    evict = true;
                else if (tcp->idle_timeout_ms > 0u && now_ms >= c->last_activity_ms &&
                         (now_ms - c->last_activity_ms) >= (uint64_t)tcp->idle_timeout_ms)
                    evict = true;
            }
        }

        if (evict) {
            x3t_tcp_server_drop_client(tcp, i);
            evicted++;
        } else
            i++;
    }

    return evicted;
}

static uint32_t x3t_tcp_server_next_timeout_ms(const x3t_tcp_transport_t* tcp, uint64_t now_ms) {
    uint64_t min_rem = UINT64_MAX;
    uint32_t tx_stall_ms = x3t_tcp_tx_stall_timeout_ms(tcp);

    for (size_t i = 0u; i < tcp->client_count; i++) {
        const x3t_tcp_client_t* c = &tcp->clients[i];
        if (c->has_bad_frame)
            continue;

        if (c->tx_pend.buf && tx_stall_ms > 0u) {
            uint64_t elapsed = (now_ms >= c->tx_pend.start_ms) ? (now_ms - c->tx_pend.start_ms) : 0u;
            uint64_t rem = (elapsed >= (uint64_t)tx_stall_ms) ? 0u : ((uint64_t)tx_stall_ms - elapsed);
            min_rem = X3T_MIN(min_rem, rem);
        }

        x3t_tcp_rb_state_t rb_st = x3t_tcp_inspect_rb(c->rx_rb, tcp->base.max_payload_size, NULL);
        if (rb_st != X3T_RB_NEED_MORE)
            continue;

        size_t rb_avail = c->rx_rb ? x3t_rb_available_read(c->rx_rb) : 0u;
        if (tcp->frame_timeout_ms > 0u && c->partial_frame_active && rb_avail > 0u) {
            uint64_t elapsed = (now_ms >= c->partial_frame_start_ms) ? (now_ms - c->partial_frame_start_ms) : 0u;
            uint64_t rem = (elapsed >= (uint64_t)tcp->frame_timeout_ms) ? 0u : ((uint64_t)tcp->frame_timeout_ms - elapsed);
            min_rem = X3T_MIN(min_rem, rem);
        }

        if (tcp->idle_timeout_ms > 0u) {
            uint64_t elapsed = (now_ms >= c->last_activity_ms) ? (now_ms - c->last_activity_ms) : 0u;
            uint64_t rem = (elapsed >= (uint64_t)tcp->idle_timeout_ms) ? 0u : ((uint64_t)tcp->idle_timeout_ms - elapsed);
            min_rem = X3T_MIN(min_rem, rem);
        }
    }

    if (min_rem == UINT64_MAX)
        return (uint32_t)-1;
    return (uint32_t)X3T_MIN(min_rem, (uint64_t)0xFFFFFFFEu);
}

/**
 * @brief Non-blockingly drain all queued inbound connections up to max_clients.
 * @return Number of newly accepted clients.
 */
static size_t x3t_tcp_server_accept_drain(x3t_transport_t* t, x3t_result_t* out_fatal_err) {
    x3t_tcp_transport_t* tcp = x3t_tcp_cast(t);
    if (out_fatal_err)
        *out_fatal_err = X3T_OK;
    if (!(t->flags & X3T_DRV_FLAG_IS_SERVER) || tcp->sock == INVALID_SOCKET)
        return 0u;

    uint64_t now_ms = x3t_tcp_monotonic_ms();
    (void)x3t_tcp_server_evict_timeouts(t, now_ms);

    size_t accepted = 0u;
    size_t rejected = 0u;
    size_t max_reject = X3T_MAX((size_t)tcp->max_clients * 4u, 64u);

    while (tcp->client_count < (size_t)tcp->max_clients) {
        struct sockaddr_in caddr;
        int addrlen = (int)sizeof(caddr);
        memset(&caddr, 0, sizeof(caddr));

        SOCKET cs = accept(tcp->sock, (struct sockaddr*)&caddr, &addrlen);
        if (cs == INVALID_SOCKET) {
            int err = WSAGetLastError();
            if (err == WSAEWOULDBLOCK || err == WSAEINTR)
                break;
            if (err == WSAECONNRESET)
                continue;
            if (out_fatal_err && accepted == 0u)
                *out_fatal_err = (err == WSAENOBUFS || err == WSA_NOT_ENOUGH_MEMORY)
                                     ? X3T_ERR_NO_MEM
                                     : X3T_ERR_IO;
            break;
        }

        if (tcp->max_per_ip > 0u &&
            x3t_tcp_server_count_ip(tcp, caddr.sin_addr.s_addr) >= (size_t)tcp->max_per_ip) {
            closesocket(cs);
            rejected++;
            if (rejected >= max_reject)
                break;
            continue;
        }

        if (!x3t_tcp_ensure_clients_cap(tcp, tcp->client_count + 1u)) {
            closesocket(cs);
            if (out_fatal_err && accepted == 0u)
                *out_fatal_err = X3T_ERR_NO_MEM;
            break;
        }

        x3t_rb_t* rb = x3t_rb_create(x3t_tcp_initial_rx_cap(t->max_payload_size));
        if (!rb) {
            closesocket(cs);
            if (out_fatal_err && accepted == 0u)
                *out_fatal_err = X3T_ERR_NO_MEM;
            break;
        }

        /* Keep all accepted client sockets permanently non-blocking (FIONBIO = 1). */
        if (!x3t_tcp_set_sock_nonblock(cs)) {
            x3t_rb_destroy(rb);
            closesocket(cs);
            if (out_fatal_err && accepted == 0u)
                *out_fatal_err = X3T_ERR_IO;
            break;
        }

        (void)x3t_tcp_apply_common_sock_opts(tcp, cs, false);

        x3t_tcp_client_t* c = &tcp->clients[tcp->client_count++];
        memset(c, 0, sizeof(*c));
        c->sock                   = cs;
        c->rx_rb                  = rb;
        c->last_activity_ms       = now_ms;
        c->partial_frame_start_ms = 0u;
        c->poll_idx               = -1;
        c->partial_frame_active   = false;
        c->has_bad_frame          = false;
        x3t_endpoint_set_ipv4(&c->peer_ep, caddr.sin_addr.s_addr, caddr.sin_port);

        t->flags |= X3T_DRV_FLAG_CONNECTED;
        accepted++;
    }

    return accepted;
}

static x3t_result_t x3t_tcp_wait_connect_sock(SOCKET s, uint32_t timeout_ms) {
    SHORT revents = 0;
    int rc = x3t_tcp_wsapoll_single(s, POLLOUT, timeout_ms, &revents);
    if (rc < 0)
        return X3T_ERR_IO;
    if (rc == 0)
        return X3T_ERR_WOULD_BLOCK;
    if (revents & POLLNVAL)
        return X3T_ERR_IO;

    int so_err = 0;
    int optlen = (int)sizeof(so_err);
    if (getsockopt(s, SOL_SOCKET, SO_ERROR, (char*)&so_err, &optlen) != 0 || so_err != 0)
        return X3T_ERR_IO;
    if (revents & POLLERR)
        return X3T_ERR_IO;
    if ((revents & POLLHUP) && !(revents & POLLOUT))
        return X3T_ERR_IO;
    if (revents & POLLOUT)
        return X3T_OK;
    return X3T_ERR_IO;
}

static x3t_result_t x3t_tcp_client_complete_connect(x3t_transport_t* t, uint32_t timeout_ms) {
    x3t_tcp_transport_t* tcp = x3t_tcp_cast(t);
    if (t->flags & X3T_DRV_FLAG_CONNECTED)
        return X3T_OK;
    if (tcp->sock == INVALID_SOCKET)
        return X3T_ERR_NOT_READY;

    x3t_result_t res = x3t_tcp_wait_connect_sock(tcp->sock, timeout_ms);
    if (res == X3T_OK) {
        t->flags |= X3T_DRV_FLAG_CONNECTED;
        return X3T_OK;
    }
    if (res == X3T_ERR_WOULD_BLOCK)
        return X3T_ERR_WOULD_BLOCK;

    x3t_tcp_drop_client_mode(t);
    return X3T_ERR_IO;
}

/* ========================================================================== */
/* Capabilities & Lifecycle Management                                        */
/* ========================================================================== */

static void x3t_tcp_get_caps(const x3t_transport_t* t, x3t_transport_caps_t* out_caps) {
    assert(t && "t was NULL!");
    assert(out_caps && "out_caps was NULL!");
    x3t_sockdrv_get_caps(t, out_caps);
    out_caps->flags = X3T_CAP_MULTI_CLIENT | X3T_CAP_RELIABLE | X3T_CAP_ORDERED;
}

static x3t_result_t x3t_tcp_init_internal(x3t_tcp_transport_t* tcp, const void* config, bool is_static) {
    tcp->base.ops              = &x3t_transport_tcp_ops;
    tcp->base.flags            = 0;
    tcp->base.max_payload_size = X3T_TCP_DEFAULT_MTU;
    tcp->base.max_batch_size   = X3T_TCP_DEFAULT_BATCH;
    tcp->base.timeout_ms       = (uint32_t)-1;
    tcp->base.rx_pool          = NULL;
    tcp->base.owns_rx_pool     = false;
    tcp->base.is_static        = is_static;
    tcp->sock                  = INVALID_SOCKET;
    tcp->bind_ip               = htonl(INADDR_ANY);
    tcp->bind_port             = 0u;
    tcp->configured_bind_port  = 0u;
    tcp->backlog               = (uint32_t)SOMAXCONN;
    tcp->rcvbuf_size           = 0u;
    tcp->sndbuf_size           = 0u;
    tcp->max_clients           = X3T_TCP_DEFAULT_MAX_CLIENTS;
    tcp->idle_timeout_ms       = X3T_TCP_DEFAULT_IDLE_TIMEOUT_MS;
    tcp->frame_timeout_ms      = X3T_TCP_DEFAULT_FRAME_TIMEOUT_MS;
    tcp->max_per_ip            = X3T_TCP_DEFAULT_MAX_PER_IP;
    memset(&tcp->peer_ep, 0, sizeof(tcp->peer_ep));
    memset(&tcp->tx_pend, 0, sizeof(tcp->tx_pend));
    tcp->rx_rb                 = NULL;
    tcp->clients               = NULL;
    tcp->client_count          = 0u;
    tcp->client_cap            = 0u;
    tcp->rr_cursor             = 0u;
    tcp->pollfds               = NULL;
    tcp->pollfds_cap           = 0u;

    /* Validate and apply configuration before allocating internal buffers. */
    if (config) {
        const x3t_inet_tcp_config_t* cfg = (const x3t_inet_tcp_config_t*)config;
        if (cfg->bind_ip && cfg->bind_ip[0] != '\0') {
            struct in_addr in;
            if (inet_pton(AF_INET, cfg->bind_ip, &in) != 1)
                return X3T_ERR_INVALID_ARG;
            tcp->bind_ip = in.s_addr;
        }
        tcp->bind_port            = htons(cfg->bind_port);
        tcp->configured_bind_port = tcp->bind_port;
        if (cfg->peer_ip && cfg->peer_ip[0] != '\0') {
            struct in_addr in;
            if (inet_pton(AF_INET, cfg->peer_ip, &in) != 1)
                return X3T_ERR_INVALID_ARG;
            x3t_endpoint_set_ipv4(&tcp->peer_ep, in.s_addr, htons(cfg->peer_port));
            tcp->base.flags |= X3T_DRV_FLAG_ONE_DEST;
        }
        if (cfg->is_server)
            tcp->base.flags |= X3T_DRV_FLAG_IS_SERVER;
        if (cfg->non_blocking)
            tcp->base.flags |= X3T_DRV_FLAG_NONBLOCK;
        if (cfg->tcp_nodelay)
            tcp->base.flags |= X3T_DRV_FLAG_NODELAY;
        if (cfg->initial_mtu > 0u)
            tcp->base.max_payload_size = X3T_CLAMP(cfg->initial_mtu, X3T_TCP_MIN_PAYLOAD, X3T_TCP_MAX_PAYLOAD);
    } else
        tcp->base.flags |= X3T_DRV_FLAG_NODELAY;

    /* FIXME: init_static currently allocates internal rx_pool / rx_rb on the heap; refactor to pure zero-heap static storage later. */
    tcp->base.rx_pool = x3t_mempool_create(
        tcp->base.max_payload_size,
        x3t_tcp_rx_pool_chunk_count(tcp->base.max_payload_size, tcp->base.max_batch_size),
        X3T_MEMPOOL_CACHE_ALIGNED
    );
    if (!tcp->base.rx_pool)
        return X3T_ERR_NO_MEM;
    tcp->base.owns_rx_pool = true;

    return X3T_OK;
}

static x3t_result_t x3t_tcp_create(x3t_transport_t** out_transport, const void* config) {
    if (!out_transport)
        return X3T_ERR_INVALID_ARG;

    WSADATA wsa_data;
    if (WSAStartup(MAKEWORD(2, 2), &wsa_data) != 0)
        return X3T_ERR_IO;

    x3t_tcp_transport_t* tcp = (x3t_tcp_transport_t*)calloc(1u, sizeof(x3t_tcp_transport_t));
    if (!tcp) {
        WSACleanup();
        return X3T_ERR_NO_MEM;
    }

    x3t_result_t res = x3t_tcp_init_internal(tcp, config, false);
    if (res != X3T_OK) {
        if (tcp->rx_rb)
            x3t_rb_destroy(tcp->rx_rb);
        if (tcp->base.owns_rx_pool && tcp->base.rx_pool)
            x3t_mempool_destroy(tcp->base.rx_pool);
        free(tcp);
        WSACleanup();
        return res;
    }

    *out_transport = &tcp->base;
    return X3T_OK;
}

static x3t_result_t x3t_tcp_init_static(x3t_transport_t* storage, size_t storage_size, const void* config) {
    if (!storage)
        return X3T_ERR_INVALID_ARG;
    if (storage_size < sizeof(x3t_tcp_transport_t))
        return X3T_ERR_NO_MEM;

    WSADATA wsa_data;
    if (WSAStartup(MAKEWORD(2, 2), &wsa_data) != 0)
        return X3T_ERR_IO;

    memset(storage, 0, sizeof(x3t_tcp_transport_t));
    x3t_tcp_transport_t* tcp = (x3t_tcp_transport_t*)storage;

    /* FIXME: init_static currently allocates internal rx_pool / rx_rb on the heap; refactor to pure zero-heap static storage later. */
    x3t_result_t res = x3t_tcp_init_internal(tcp, config, true);
    if (res != X3T_OK) {
        if (tcp->rx_rb) {
            x3t_rb_destroy(tcp->rx_rb);
            tcp->rx_rb = NULL;
        }
        if (tcp->base.owns_rx_pool && tcp->base.rx_pool) {
            x3t_mempool_destroy(tcp->base.rx_pool);
            tcp->base.rx_pool = NULL;
        }
        WSACleanup();
        return res;
    }
    return X3T_OK;
}

static void x3t_tcp_destroy(x3t_transport_t* t) {
    if (!t)
        return;
    x3t_tcp_transport_t* tcp = x3t_tcp_cast(t);

    (void)x3t_tcp_close(t);
    x3t_tcp_tx_pending_reset(&tcp->tx_pend);

    if (tcp->clients) {
        free(tcp->clients);
        tcp->clients    = NULL;
        tcp->client_cap = 0u;
    }
    if (tcp->pollfds) {
        free(tcp->pollfds);
        tcp->pollfds     = NULL;
        tcp->pollfds_cap = 0u;
    }
    if (tcp->rx_rb) {
        x3t_rb_destroy(tcp->rx_rb);
        tcp->rx_rb = NULL;
    }
    if (t->owns_rx_pool && t->rx_pool) {
        x3t_mempool_destroy(t->rx_pool);
        t->rx_pool = NULL;
    }
    bool was_static = t->is_static;
    if (!was_static)
        free(tcp);
    WSACleanup();
}

static x3t_result_t x3t_tcp_open(x3t_transport_t* t) {
    if (!t)
        return X3T_ERR_INVALID_ARG;
    x3t_tcp_transport_t* tcp = x3t_tcp_cast(t);
    if (t->flags & X3T_DRV_FLAG_OPEN)
        return X3T_OK;

    bool is_server = (t->flags & X3T_DRV_FLAG_IS_SERVER) != 0;

    if (!is_server) {
        if (tcp->peer_ep.type != X3T_EP_IPV4)
            return X3T_ERR_INVALID_ARG;
        if (!tcp->rx_rb) {
            tcp->rx_rb = x3t_rb_create(x3t_tcp_initial_rx_cap(t->max_payload_size));
            if (!tcp->rx_rb)
                return X3T_ERR_NO_MEM;
        } else
            x3t_rb_reset(tcp->rx_rb);
    }

    SOCKET s = socket(AF_INET, SOCK_STREAM, IPPROTO_TCP);
    if (s == INVALID_SOCKET)
        return X3T_ERR_IO;

    if (!x3t_tcp_apply_common_sock_opts(tcp, s, true)) {
        closesocket(s);
        return X3T_ERR_IO;
    }

    if (t->flags & X3T_DRV_FLAG_REUSEADDR) {
        BOOL opt = TRUE;
        if (setsockopt(s, SOL_SOCKET, SO_REUSEADDR, (const char*)&opt, (int)sizeof(opt)) != 0) {
            closesocket(s);
            return X3T_ERR_IO;
        }
    }

    /* Keep ALL listener and client sockets permanently non-blocking (FIONBIO = 1). */
    if (!x3t_tcp_set_sock_nonblock(s)) {
        closesocket(s);
        return X3T_ERR_IO;
    }

    /* Reset ephemeral bind_port before binding. */
    if (tcp->configured_bind_port == 0u)
        tcp->bind_port = 0u;

    struct sockaddr_in addr;
    memset(&addr, 0, sizeof(addr));
    addr.sin_family      = AF_INET;
    addr.sin_addr.s_addr = tcp->bind_ip;
    addr.sin_port        = tcp->bind_port;

    if (is_server) {
        if (bind(s, (struct sockaddr*)&addr, (int)sizeof(addr)) == SOCKET_ERROR) {
            closesocket(s);
            return X3T_ERR_IO;
        }

        int listen_backlog = (int)X3T_CLAMP(tcp->backlog, 1u, (uint32_t)INT_MAX);
        if (listen(s, listen_backlog) == SOCKET_ERROR) {
            closesocket(s);
            return X3T_ERR_IO;
        }

        /* Resolve ephemeral bind_port only after listen() succeeds. */
        if (tcp->configured_bind_port == 0u) {
            int namelen = (int)sizeof(addr);
            if (getsockname(s, (struct sockaddr*)&addr, &namelen) == 0)
                tcp->bind_port = addr.sin_port;
        }

        x3t_tcp_tx_pending_reset(&tcp->tx_pend);
        tcp->sock         = s;
        tcp->client_count = 0u;
        tcp->rr_cursor    = 0u;
        t->flags &= ~(X3T_DRV_FLAG_CONNECTED | X3T_DRV_FLAG_DROPPED);
        t->flags |= X3T_DRV_FLAG_OPEN;
        return X3T_OK;
    } else {
        if ((tcp->bind_port != 0u || tcp->bind_ip != htonl(INADDR_ANY)) &&
            bind(s, (struct sockaddr*)&addr, (int)sizeof(addr)) == SOCKET_ERROR) {
            closesocket(s);
            return X3T_ERR_IO;
        }

        struct sockaddr_in raddr;
        memset(&raddr, 0, sizeof(raddr));
        raddr.sin_family      = AF_INET;
        raddr.sin_addr.s_addr = tcp->peer_ep.addr.ipv4.ip;
        raddr.sin_port        = tcp->peer_ep.addr.ipv4.port;

        bool connected_now = false;
        int rc = connect(s, (struct sockaddr*)&raddr, (int)sizeof(raddr));
        if (rc == SOCKET_ERROR) {
            int err = WSAGetLastError();
            if (err != WSAEWOULDBLOCK && err != WSAEINPROGRESS) {
                closesocket(s);
                return X3T_ERR_IO;
            }
            if (!(t->flags & X3T_DRV_FLAG_NONBLOCK) && t->timeout_ms != 0u) {
                x3t_result_t wres = x3t_tcp_wait_connect_sock(s, t->timeout_ms);
                if (wres != X3T_OK) {
                    closesocket(s);
                    return wres;
                }
                connected_now = true;
            }
        } else
            connected_now = true;

        if (tcp->configured_bind_port == 0u) {
            int namelen = (int)sizeof(addr);
            if (getsockname(s, (struct sockaddr*)&addr, &namelen) == 0)
                tcp->bind_port = addr.sin_port;
        }

        x3t_tcp_tx_pending_reset(&tcp->tx_pend);
        tcp->sock = s;
        t->flags &= ~(X3T_DRV_FLAG_CONNECTED | X3T_DRV_FLAG_DROPPED);
        t->flags |= X3T_DRV_FLAG_OPEN;
        if (connected_now)
            t->flags |= X3T_DRV_FLAG_CONNECTED;
        return X3T_OK;
    }
}

static x3t_result_t x3t_tcp_close(x3t_transport_t* t) {
    if (!t)
        return X3T_ERR_INVALID_ARG;
    x3t_tcp_transport_t* tcp = x3t_tcp_cast(t);

    for (size_t i = 0u; i < tcp->client_count; i++) {
        x3t_tcp_tx_pending_reset(&tcp->clients[i].tx_pend);
        if (tcp->clients[i].sock != INVALID_SOCKET) {
            closesocket(tcp->clients[i].sock);
            tcp->clients[i].sock = INVALID_SOCKET;
        }
        if (tcp->clients[i].rx_rb) {
            x3t_rb_destroy(tcp->clients[i].rx_rb);
            tcp->clients[i].rx_rb = NULL;
        }
    }
    tcp->client_count = 0u;
    tcp->rr_cursor    = 0u;

    x3t_tcp_tx_pending_reset(&tcp->tx_pend);
    if (tcp->sock != INVALID_SOCKET) {
        closesocket(tcp->sock);
        tcp->sock = INVALID_SOCKET;
    }

    t->flags &= ~(X3T_DRV_FLAG_OPEN | X3T_DRV_FLAG_CONNECTED | X3T_DRV_FLAG_DROPPED);

    if (tcp->rx_rb) {
        if (x3t_rb_capacity(tcp->rx_rb) > x3t_tcp_initial_rx_cap(t->max_payload_size)) {
            x3t_rb_destroy(tcp->rx_rb);
            tcp->rx_rb = NULL;
        } else
            x3t_rb_reset(tcp->rx_rb);
    }
    if (tcp->configured_bind_port == 0u)
        tcp->bind_port = 0u;
    if ((t->flags & X3T_DRV_FLAG_IS_SERVER) && !(t->flags & X3T_DRV_FLAG_ONE_DEST))
        memset(&tcp->peer_ep, 0, sizeof(tcp->peer_ep));
    return X3T_OK;
}

/* ========================================================================== */
/* Options Management (with Multi-Client Rollback Consistency)                */
/* ========================================================================== */

static x3t_result_t x3t_tcp_apply_bool_opt_all(x3t_tcp_transport_t* tcp,
                                               int level,
                                               int optname,
                                               BOOL new_val,
                                               BOOL old_val) {
    if (tcp->sock != INVALID_SOCKET &&
        setsockopt(tcp->sock, level, optname, (const char*)&new_val, (int)sizeof(new_val)) != 0)
        return X3T_ERR_IO;

    for (size_t i = 0u; i < tcp->client_count; i++) {
        if (setsockopt(tcp->clients[i].sock, level, optname,
                       (const char*)&new_val, (int)sizeof(new_val)) != 0) {
            for (size_t j = 0u; j < i; j++)
                (void)setsockopt(tcp->clients[j].sock, level, optname,
                                 (const char*)&old_val, (int)sizeof(old_val));
            if (tcp->sock != INVALID_SOCKET)
                (void)setsockopt(tcp->sock, level, optname,
                                 (const char*)&old_val, (int)sizeof(old_val));
            return X3T_ERR_IO;
        }
    }
    return X3T_OK;
}

static x3t_result_t x3t_tcp_apply_bufsize_opt_all(x3t_tcp_transport_t* tcp,
                                                  int optname,
                                                  uint32_t new_val,
                                                  uint32_t cached_old_val) {
    int old_sz = (int)cached_old_val;
    if (old_sz <= 0 && tcp->sock != INVALID_SOCKET) {
        int cur = 0;
        int len = (int)sizeof(cur);
        if (getsockopt(tcp->sock, SOL_SOCKET, optname, (char*)&cur, &len) == 0 && cur > 0)
            old_sz = cur;
    }

    int sz = (int)new_val;
    if (tcp->sock != INVALID_SOCKET &&
        setsockopt(tcp->sock, SOL_SOCKET, optname, (const char*)&sz, (int)sizeof(sz)) != 0)
        return X3T_ERR_IO;

    for (size_t i = 0u; i < tcp->client_count; i++) {
        if (setsockopt(tcp->clients[i].sock, SOL_SOCKET, optname,
                       (const char*)&sz, (int)sizeof(sz)) != 0) {
            if (old_sz > 0) {
                for (size_t j = 0u; j < i; j++)
                    (void)setsockopt(tcp->clients[j].sock, SOL_SOCKET, optname,
                                     (const char*)&old_sz, (int)sizeof(old_sz));
                if (tcp->sock != INVALID_SOCKET)
                    (void)setsockopt(tcp->sock, SOL_SOCKET, optname,
                                     (const char*)&old_sz, (int)sizeof(old_sz));
            }
            return X3T_ERR_IO;
        }
    }
    return X3T_OK;
}

static x3t_result_t x3t_tcp_set_opt(x3t_transport_t* t, uint32_t opt, void* optval, size_t optlen) {
    if (!t || !optval)
        return X3T_ERR_INVALID_ARG;
    x3t_tcp_transport_t* tcp = x3t_tcp_cast(t);

    switch (opt) {
        case X3T_OPT_MAX_PAYLOAD_SIZE: {
            if (optlen < sizeof(uint32_t))
                return X3T_ERR_INVALID_ARG;
            if (t->flags & X3T_DRV_FLAG_OPEN)
                return X3T_ERR_NOT_READY;

            uint32_t requested = *(uint32_t*)optval;
            uint32_t effective = X3T_CLAMP(requested, X3T_TCP_MIN_PAYLOAD, X3T_TCP_MAX_PAYLOAD);
            x3t_result_t res   = (effective != requested) ? X3T_OK_CLAMPED : X3T_OK;

            if (!t->owns_rx_pool && t->rx_pool) {
                if (x3t_mempool_chunk_size(t->rx_pool) < (size_t)effective)
                    return X3T_ERR_INVALID_ARG;
            } else if (t->owns_rx_pool) {
                x3t_mempool_t* new_pool = x3t_mempool_create(
                    effective,
                    x3t_tcp_rx_pool_chunk_count(effective, t->max_batch_size),
                    X3T_MEMPOOL_CACHE_ALIGNED
                );
                if (!new_pool)
                    return X3T_ERR_NO_MEM;
                if (t->rx_pool)
                    x3t_mempool_destroy(t->rx_pool);
                t->rx_pool = new_pool;
            }

            t->max_payload_size = effective;
            if (res == X3T_OK_CLAMPED)
                *(uint32_t*)optval = effective;
            return res;
        }

        case X3T_OPT_MEMPOOL: {
            if (optlen < sizeof(void*))
                return X3T_ERR_INVALID_ARG;
            if (t->flags & X3T_DRV_FLAG_OPEN)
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
                    x3t_tcp_rx_pool_chunk_count(t->max_payload_size, t->max_batch_size),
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

        case X3T_OPT_RCVBUF_SIZE: {
            if (optlen < sizeof(uint32_t))
                return X3T_ERR_INVALID_ARG;
            uint32_t val = *(uint32_t*)optval;
            if (val > (uint32_t)INT_MAX)
                return X3T_ERR_INVALID_ARG;

            if (t->flags & X3T_DRV_FLAG_OPEN) {
                x3t_result_t r = x3t_tcp_apply_bufsize_opt_all(tcp, SO_RCVBUF, val, tcp->rcvbuf_size);
                if (r != X3T_OK)
                    return r;
            }
            tcp->rcvbuf_size = val;
            return X3T_OK;
        }

        case X3T_OPT_SNDBUF_SIZE: {
            if (optlen < sizeof(uint32_t))
                return X3T_ERR_INVALID_ARG;
            uint32_t val = *(uint32_t*)optval;
            if (val > (uint32_t)INT_MAX)
                return X3T_ERR_INVALID_ARG;

            if (t->flags & X3T_DRV_FLAG_OPEN) {
                x3t_result_t r = x3t_tcp_apply_bufsize_opt_all(tcp, SO_SNDBUF, val, tcp->sndbuf_size);
                if (r != X3T_OK)
                    return r;
            }
            tcp->sndbuf_size = val;
            return X3T_OK;
        }

        case X3T_OPT_NONBLOCKING: {
            if (optlen < sizeof(uint32_t))
                return X3T_ERR_INVALID_ARG;
            /* Underlying sockets stay permanently FIONBIO=1; toggle logical blocking policy atomically. */
            if (*(uint32_t*)optval != 0u)
                t->flags |= X3T_DRV_FLAG_NONBLOCK;
            else
                t->flags &= ~X3T_DRV_FLAG_NONBLOCK;
            return X3T_OK;
        }

        case X3T_OPT_TIMEOUT_MS: {
            if (optlen < sizeof(uint32_t))
                return X3T_ERR_INVALID_ARG;
            t->timeout_ms = *(uint32_t*)optval;
            return X3T_OK;
        }

        case X3T_OPT_INET_REUSEADDR: {
            if (optlen < sizeof(uint32_t))
                return X3T_ERR_INVALID_ARG;
            BOOL b = (*(uint32_t*)optval != 0u) ? TRUE : FALSE;

            if (tcp->sock != INVALID_SOCKET &&
                setsockopt(tcp->sock, SOL_SOCKET, SO_REUSEADDR, (const char*)&b, (int)sizeof(b)) != 0)
                return X3T_ERR_IO;

            if (b)
                t->flags |= X3T_DRV_FLAG_REUSEADDR;
            else
                t->flags &= ~X3T_DRV_FLAG_REUSEADDR;
            return X3T_OK;
        }

        case X3T_OPT_INET_TCP_NODELAY: {
            if (optlen < sizeof(uint32_t))
                return X3T_ERR_INVALID_ARG;
            BOOL b = (*(uint32_t*)optval != 0u) ? TRUE : FALSE;

            if (t->flags & X3T_DRV_FLAG_OPEN) {
                BOOL old_b = (t->flags & X3T_DRV_FLAG_NODELAY) ? TRUE : FALSE;
                x3t_result_t r = x3t_tcp_apply_bool_opt_all(tcp, IPPROTO_TCP, TCP_NODELAY, b, old_b);
                if (r != X3T_OK)
                    return r;
            }

            if (b)
                t->flags |= X3T_DRV_FLAG_NODELAY;
            else
                t->flags &= ~X3T_DRV_FLAG_NODELAY;
            return X3T_OK;
        }

        case X3T_OPT_INET_TCP_KEEPALIVE: {
            if (optlen < sizeof(uint32_t))
                return X3T_ERR_INVALID_ARG;
            BOOL b = (*(uint32_t*)optval != 0u) ? TRUE : FALSE;

            if (t->flags & X3T_DRV_FLAG_OPEN) {
                BOOL old_b = (t->flags & X3T_DRV_FLAG_KEEPALIVE) ? TRUE : FALSE;
                x3t_result_t r = x3t_tcp_apply_bool_opt_all(tcp, SOL_SOCKET, SO_KEEPALIVE, b, old_b);
                if (r != X3T_OK)
                    return r;
            }

            if (b)
                t->flags |= X3T_DRV_FLAG_KEEPALIVE;
            else
                t->flags &= ~X3T_DRV_FLAG_KEEPALIVE;
            return X3T_OK;
        }

        case X3T_OPT_INET_TCP_BACKLOG: {
            if (optlen < sizeof(uint32_t))
                return X3T_ERR_INVALID_ARG;
            if (t->flags & X3T_DRV_FLAG_OPEN)
                return X3T_ERR_NOT_READY;

            uint32_t req       = *(uint32_t*)optval;
            uint32_t effective = X3T_CLAMP(req, 1u, (uint32_t)INT_MAX);
            tcp->backlog       = effective;
            if (effective != req) {
                *(uint32_t*)optval = effective;
                return X3T_OK_CLAMPED;
            }
            return X3T_OK;
        }

        case X3T_OPT_INET_TCP_IS_SERVER: {
            if (optlen < sizeof(uint32_t))
                return X3T_ERR_INVALID_ARG;
            if (t->flags & X3T_DRV_FLAG_OPEN)
                return X3T_ERR_NOT_READY;
            if (*(uint32_t*)optval != 0u)
                t->flags |= X3T_DRV_FLAG_IS_SERVER;
            else
                t->flags &= ~X3T_DRV_FLAG_IS_SERVER;
            return X3T_OK;
        }

        case X3T_OPT_INET_TCP_MAX_CLIENTS: {
            if (optlen < sizeof(uint32_t))
                return X3T_ERR_INVALID_ARG;
            if (t->flags & X3T_DRV_FLAG_OPEN)
                return X3T_ERR_NOT_READY;

            uint32_t req       = *(uint32_t*)optval;
            uint32_t effective = X3T_CLAMP(req, 1u, X3T_TCP_HARD_MAX_CLIENTS);
            tcp->max_clients   = effective;
            if (effective != req) {
                *(uint32_t*)optval = effective;
                return X3T_OK_CLAMPED;
            }
            return X3T_OK;
        }

        case X3T_OPT_INET_TCP_IDLE_TIMEOUT_MS: {
            if (optlen < sizeof(uint32_t))
                return X3T_ERR_INVALID_ARG;
            tcp->idle_timeout_ms = *(uint32_t*)optval;
            return X3T_OK;
        }

        case X3T_OPT_INET_TCP_FRAME_TIMEOUT_MS: {
            if (optlen < sizeof(uint32_t))
                return X3T_ERR_INVALID_ARG;
            tcp->frame_timeout_ms = *(uint32_t*)optval;
            return X3T_OK;
        }

        case X3T_OPT_INET_TCP_MAX_PER_IP: {
            if (optlen < sizeof(uint32_t))
                return X3T_ERR_INVALID_ARG;
            uint32_t req       = *(uint32_t*)optval;
            uint32_t effective = X3T_MIN(req, X3T_TCP_HARD_MAX_CLIENTS);
            tcp->max_per_ip    = effective;
            if (effective != req) {
                *(uint32_t*)optval = effective;
                return X3T_OK_CLAMPED;
            }
            return X3T_OK;
        }

        case X3T_OPT_INET_TCP_CLIENT_COUNT:
        case X3T_OPT_INET_SOCKET_HANDLE:
            return X3T_ERR_UNSUPPORTED;

        case X3T_OPT_INET_BIND_PORT: {
            if (optlen < sizeof(uint16_t))
                return X3T_ERR_INVALID_ARG;
            if (t->flags & X3T_DRV_FLAG_OPEN)
                return X3T_ERR_NOT_READY;
            tcp->bind_port            = htons(*(uint16_t*)optval);
            tcp->configured_bind_port = tcp->bind_port;
            return X3T_OK;
        }

        case X3T_OPT_INET_BIND_IP: {
            if (optlen < sizeof(uint32_t))
                return X3T_ERR_INVALID_ARG;
            if (t->flags & X3T_DRV_FLAG_OPEN)
                return X3T_ERR_NOT_READY;
            tcp->bind_ip = *(uint32_t*)optval;
            return X3T_OK;
        }

        case X3T_OPT_USE_ONE_DESTINATION: {
            if (!(t->flags & X3T_DRV_FLAG_IS_SERVER) && (t->flags & X3T_DRV_FLAG_OPEN))
                return X3T_ERR_NOT_READY;
            if (optlen == sizeof(uint32_t)) {
                uint32_t enable = *(uint32_t*)optval;
                if (enable == 0u) {
                    t->flags &= ~(X3T_DRV_FLAG_ONE_DEST | X3T_DRV_FLAG_DROPPED);
                    memset(&tcp->peer_ep, 0, sizeof(tcp->peer_ep));
                    return X3T_OK;
                }
                return X3T_ERR_INVALID_ARG;
            }
            if (optlen < sizeof(x3t_endpoint_t))
                return X3T_ERR_INVALID_ARG;
            const x3t_endpoint_t* ep = (const x3t_endpoint_t*)optval;
            if (ep->type == X3T_EP_NONE) {
                t->flags &= ~(X3T_DRV_FLAG_ONE_DEST | X3T_DRV_FLAG_DROPPED);
                memset(&tcp->peer_ep, 0, sizeof(tcp->peer_ep));
                return X3T_OK;
            }
            if (ep->type != X3T_EP_IPV4)
                return X3T_ERR_UNSUPPORTED;
            x3t_endpoint_set_ipv4(&tcp->peer_ep, ep->addr.ipv4.ip, ep->addr.ipv4.port);
            t->flags |= X3T_DRV_FLAG_ONE_DEST;
            t->flags &= ~X3T_DRV_FLAG_DROPPED;
            return X3T_OK;
        }

        default:
            return X3T_ERR_UNSUPPORTED;
    }
}

static x3t_result_t x3t_tcp_get_opt(const x3t_transport_t* t, uint32_t opt, void* optval, size_t* optlen) {
    if (!t || !optval || !optlen)
        return X3T_ERR_INVALID_ARG;
    const x3t_tcp_transport_t* tcp = x3t_tcp_cast_const(t);

    switch (opt) {
        case X3T_OPT_MAX_PAYLOAD_SIZE: {
            if (*optlen < sizeof(uint32_t))
                return X3T_ERR_INVALID_ARG;
            *(uint32_t*)optval = t->max_payload_size;
            *optlen = sizeof(uint32_t);
            return X3T_OK;
        }

        case X3T_OPT_RCVBUF_SIZE: {
            if (*optlen < sizeof(uint32_t))
                return X3T_ERR_INVALID_ARG;
            if (!(t->flags & X3T_DRV_FLAG_OPEN)) {
                *(uint32_t*)optval = tcp->rcvbuf_size;
                *optlen = sizeof(uint32_t);
                return X3T_OK;
            }
            if (tcp->sock == INVALID_SOCKET)
                return X3T_ERR_NOT_READY;
            int sz  = 0;
            int len = (int)sizeof(sz);
            if (getsockopt(tcp->sock, SOL_SOCKET, SO_RCVBUF, (char*)&sz, &len) != 0)
                return X3T_ERR_IO;
            *(uint32_t*)optval = (sz < 0) ? 0u : (uint32_t)sz;
            *optlen = sizeof(uint32_t);
            return X3T_OK;
        }

        case X3T_OPT_SNDBUF_SIZE: {
            if (*optlen < sizeof(uint32_t))
                return X3T_ERR_INVALID_ARG;
            if (!(t->flags & X3T_DRV_FLAG_OPEN)) {
                *(uint32_t*)optval = tcp->sndbuf_size;
                *optlen = sizeof(uint32_t);
                return X3T_OK;
            }
            if (tcp->sock == INVALID_SOCKET)
                return X3T_ERR_NOT_READY;
            int sz  = 0;
            int len = (int)sizeof(sz);
            if (getsockopt(tcp->sock, SOL_SOCKET, SO_SNDBUF, (char*)&sz, &len) != 0)
                return X3T_ERR_IO;
            *(uint32_t*)optval = (sz < 0) ? 0u : (uint32_t)sz;
            *optlen = sizeof(uint32_t);
            return X3T_OK;
        }

        case X3T_OPT_NONBLOCKING: {
            if (*optlen < sizeof(uint32_t))
                return X3T_ERR_INVALID_ARG;
            *(uint32_t*)optval = (t->flags & X3T_DRV_FLAG_NONBLOCK) ? 1u : 0u;
            *optlen = sizeof(uint32_t);
            return X3T_OK;
        }

        case X3T_OPT_TIMEOUT_MS: {
            if (*optlen < sizeof(uint32_t))
                return X3T_ERR_INVALID_ARG;
            *(uint32_t*)optval = t->timeout_ms;
            *optlen = sizeof(uint32_t);
            return X3T_OK;
        }

        case X3T_OPT_INET_REUSEADDR: {
            if (*optlen < sizeof(uint32_t))
                return X3T_ERR_INVALID_ARG;
            *(uint32_t*)optval = (t->flags & X3T_DRV_FLAG_REUSEADDR) ? 1u : 0u;
            *optlen = sizeof(uint32_t);
            return X3T_OK;
        }

        case X3T_OPT_INET_SOCKET_HANDLE: {
            if (*optlen < sizeof(uintptr_t))
                return X3T_ERR_INVALID_ARG;
            *(uintptr_t*)optval = (uintptr_t)tcp->sock;
            *optlen = sizeof(uintptr_t);
            return X3T_OK;
        }

        case X3T_OPT_INET_BIND_PORT: {
            if (*optlen < sizeof(uint16_t))
                return X3T_ERR_INVALID_ARG;
            *(uint16_t*)optval = ntohs(tcp->bind_port);
            *optlen = sizeof(uint16_t);
            return X3T_OK;
        }

        case X3T_OPT_INET_BIND_IP: {
            if (*optlen < sizeof(uint32_t))
                return X3T_ERR_INVALID_ARG;
            *(uint32_t*)optval = tcp->bind_ip;
            *optlen = sizeof(uint32_t);
            return X3T_OK;
        }

        case X3T_OPT_INET_TCP_NODELAY: {
            if (*optlen < sizeof(uint32_t))
                return X3T_ERR_INVALID_ARG;
            *(uint32_t*)optval = (t->flags & X3T_DRV_FLAG_NODELAY) ? 1u : 0u;
            *optlen = sizeof(uint32_t);
            return X3T_OK;
        }

        case X3T_OPT_INET_TCP_KEEPALIVE: {
            if (*optlen < sizeof(uint32_t))
                return X3T_ERR_INVALID_ARG;
            *(uint32_t*)optval = (t->flags & X3T_DRV_FLAG_KEEPALIVE) ? 1u : 0u;
            *optlen = sizeof(uint32_t);
            return X3T_OK;
        }

        case X3T_OPT_INET_TCP_BACKLOG: {
            if (*optlen < sizeof(uint32_t))
                return X3T_ERR_INVALID_ARG;
            *(uint32_t*)optval = tcp->backlog;
            *optlen = sizeof(uint32_t);
            return X3T_OK;
        }

        case X3T_OPT_INET_TCP_IS_SERVER: {
            if (*optlen < sizeof(uint32_t))
                return X3T_ERR_INVALID_ARG;
            *(uint32_t*)optval = (t->flags & X3T_DRV_FLAG_IS_SERVER) ? 1u : 0u;
            *optlen = sizeof(uint32_t);
            return X3T_OK;
        }

        case X3T_OPT_INET_TCP_MAX_CLIENTS: {
            if (*optlen < sizeof(uint32_t))
                return X3T_ERR_INVALID_ARG;
            *(uint32_t*)optval = tcp->max_clients;
            *optlen = sizeof(uint32_t);
            return X3T_OK;
        }

        case X3T_OPT_INET_TCP_CLIENT_COUNT: {
            if (*optlen < sizeof(uint32_t))
                return X3T_ERR_INVALID_ARG;
            if (t->flags & X3T_DRV_FLAG_IS_SERVER)
                *(uint32_t*)optval = (uint32_t)tcp->client_count;
            else
                *(uint32_t*)optval = (t->flags & X3T_DRV_FLAG_CONNECTED) ? 1u : 0u;
            *optlen = sizeof(uint32_t);
            return X3T_OK;
        }

        case X3T_OPT_INET_TCP_IDLE_TIMEOUT_MS: {
            if (*optlen < sizeof(uint32_t))
                return X3T_ERR_INVALID_ARG;
            *(uint32_t*)optval = tcp->idle_timeout_ms;
            *optlen = sizeof(uint32_t);
            return X3T_OK;
        }

        case X3T_OPT_INET_TCP_FRAME_TIMEOUT_MS: {
            if (*optlen < sizeof(uint32_t))
                return X3T_ERR_INVALID_ARG;
            *(uint32_t*)optval = tcp->frame_timeout_ms;
            *optlen = sizeof(uint32_t);
            return X3T_OK;
        }

        case X3T_OPT_INET_TCP_MAX_PER_IP: {
            if (*optlen < sizeof(uint32_t))
                return X3T_ERR_INVALID_ARG;
            *(uint32_t*)optval = tcp->max_per_ip;
            *optlen = sizeof(uint32_t);
            return X3T_OK;
        }

        case X3T_OPT_USE_ONE_DESTINATION: {
            if (*optlen >= sizeof(x3t_endpoint_t)) {
                *optlen = sizeof(x3t_endpoint_t);
                if (t->flags & X3T_DRV_FLAG_IS_SERVER) {
                    if (t->flags & X3T_DRV_FLAG_ONE_DEST) {
                        *(x3t_endpoint_t*)optval = tcp->peer_ep;
                        return X3T_OK;
                    }
                    if ((t->flags & X3T_DRV_FLAG_OPEN) && tcp->client_count == 1u) {
                        *(x3t_endpoint_t*)optval = tcp->clients[0].peer_ep;
                        return X3T_OK;
                    }
                    memset(optval, 0, sizeof(x3t_endpoint_t));
                    return X3T_ERR_NOT_READY;
                } else {
                    *(x3t_endpoint_t*)optval = tcp->peer_ep;
                    if (t->flags & X3T_DRV_FLAG_OPEN)
                        return (t->flags & X3T_DRV_FLAG_CONNECTED) ? X3T_OK : X3T_ERR_NOT_READY;
                    if (t->flags & X3T_DRV_FLAG_DROPPED)
                        return X3T_ERR_NOT_READY;
                    return (t->flags & X3T_DRV_FLAG_ONE_DEST) ? X3T_OK : X3T_ERR_NOT_READY;
                }
            } else if (*optlen >= sizeof(uint32_t)) {
                *optlen = sizeof(uint32_t);
                if (t->flags & X3T_DRV_FLAG_OPEN)
                    *(uint32_t*)optval = (t->flags & X3T_DRV_FLAG_CONNECTED) ? 1u : 0u;
                else if (t->flags & X3T_DRV_FLAG_DROPPED)
                    *(uint32_t*)optval = 0u;
                else
                    *(uint32_t*)optval = (t->flags & X3T_DRV_FLAG_ONE_DEST) ? 1u : 0u;
                return X3T_OK;
            }
            return X3T_ERR_INVALID_ARG;
        }

        case X3T_OPT_MEMPOOL: {
            if (*optlen < sizeof(void*))
                return X3T_ERR_INVALID_ARG;
            *(x3t_mempool_t**)optval = t->rx_pool;
            *optlen = sizeof(void*);
            return X3T_OK;
        }

        case X3T_OPT_INET_RSS_INFO: {
            x3t_inet_rss_info_t rss;
            x3t_result_t res = x3t_sockdrv_query_rss_info(tcp->bind_ip, &rss);
            if (res != X3T_OK)
                return res;

            if (*optlen >= sizeof(x3t_inet_rss_info_t)) {
                *(x3t_inet_rss_info_t*)optval = rss;
                *optlen = sizeof(x3t_inet_rss_info_t);
                return X3T_OK;
            } else if (*optlen >= sizeof(uint32_t)) {
                *(uint32_t*)optval = rss.rx_queue_count;
                *optlen = sizeof(uint32_t);
                return X3T_OK;
            }
            return X3T_ERR_INVALID_ARG;
        }

        default:
            return X3T_ERR_UNSUPPORTED;
    }
}

/* ========================================================================== */
/* Vectorized Scatter-Gather Batch Transmission with Framing                  */
/* ========================================================================== */

static int x3t_tcp_send_batch(x3t_transport_t* t, const x3t_tx_msg_t* msgs, size_t count) {
    assert(t && "t was NULL!");
    x3t_tcp_transport_t* tcp = x3t_tcp_cast(t);
    if (!(t->flags & X3T_DRV_FLAG_OPEN))
        return X3T_ERR_NOT_READY;
    if (!count)
        return 0;
    assert(msgs && "msgs was NULL!");

    bool is_server = (t->flags & X3T_DRV_FLAG_IS_SERVER) != 0;
    bool nonblock  = ((t->flags & X3T_DRV_FLAG_NONBLOCK) != 0) || (t->timeout_ms == 0u);

    if (!is_server) {
        if (!(t->flags & X3T_DRV_FLAG_CONNECTED)) {
            uint32_t conn_tmo = nonblock ? 0u : t->timeout_ms;
            x3t_result_t cres = x3t_tcp_client_complete_connect(t, conn_tmo);
            if (cres != X3T_OK)
                return (int)cres;
        }
        if (tcp->sock == INVALID_SOCKET)
            return X3T_ERR_NOT_READY;
    } else {
        (void)x3t_tcp_server_evict_timeouts(t, x3t_tcp_monotonic_ms());
        if (tcp->client_count == 0u) {
            x3t_result_t acc_err = X3T_OK;
            (void)x3t_tcp_server_accept_drain(t, &acc_err);
            if (acc_err != X3T_OK && tcp->client_count == 0u)
                return (int)acc_err;
        }
    }

    size_t limit = X3T_MIN(count, (size_t)INT_MAX);
    uint32_t tx_stall_ms = x3t_tcp_tx_stall_timeout_ms(tcp);
    int sent_count = 0;

    for (size_t i = 0u; i < limit; i++) {
        const x3t_tx_msg_t* msg = &msgs[i];

        size_t total_payload = 0u;
        if (x3t_sockdrv_calc_tx_len(msg, (size_t)t->max_payload_size, &total_payload) != X3T_OK)
            return (sent_count > 0) ? sent_count : X3T_ERR_INVALID_ARG;

        SOCKET target_sock = INVALID_SOCKET;
        size_t client_idx  = 0u;
        x3t_tcp_tx_pending_t* target_pend = NULL;

        if (!is_server) {
            if (!(t->flags & X3T_DRV_FLAG_OPEN) || tcp->sock == INVALID_SOCKET)
                return (sent_count > 0) ? sent_count : X3T_ERR_NOT_READY;
            target_sock = tcp->sock;
            target_pend = &tcp->tx_pend;
        } else {
            if (msg->dst.type == X3T_EP_IPV4) {
                ptrdiff_t found = x3t_tcp_server_find_client(tcp,
                                                             msg->dst.addr.ipv4.ip,
                                                             msg->dst.addr.ipv4.port);
                if (found < 0 && tcp->client_count < (size_t)tcp->max_clients) {
                    (void)x3t_tcp_server_accept_drain(t, NULL);
                    found = x3t_tcp_server_find_client(tcp,
                                                       msg->dst.addr.ipv4.ip,
                                                       msg->dst.addr.ipv4.port);
                }
                if (found < 0)
                    return (sent_count > 0) ? sent_count : X3T_ERR_NOT_READY;
                client_idx  = (size_t)found;
                target_sock = tcp->clients[client_idx].sock;
                target_pend = &tcp->clients[client_idx].tx_pend;
            } else if (msg->dst.type == X3T_EP_NONE) {
                if (t->flags & X3T_DRV_FLAG_ONE_DEST) {
                    ptrdiff_t found = x3t_tcp_server_find_client(tcp,
                                                                 tcp->peer_ep.addr.ipv4.ip,
                                                                 tcp->peer_ep.addr.ipv4.port);
                    if (found < 0 && tcp->client_count < (size_t)tcp->max_clients) {
                        (void)x3t_tcp_server_accept_drain(t, NULL);
                        found = x3t_tcp_server_find_client(tcp,
                                                           tcp->peer_ep.addr.ipv4.ip,
                                                           tcp->peer_ep.addr.ipv4.port);
                    }
                    if (found < 0)
                        return (sent_count > 0) ? sent_count : X3T_ERR_NOT_READY;
                    client_idx  = (size_t)found;
                    target_sock = tcp->clients[client_idx].sock;
                    target_pend = &tcp->clients[client_idx].tx_pend;
                } else if (tcp->client_count == 1u) {
                    client_idx  = 0u;
                    target_sock = tcp->clients[0].sock;
                    target_pend = &tcp->clients[0].tx_pend;
                } else if (tcp->client_count == 0u)
                    return (sent_count > 0)
                               ? sent_count
                               : ((t->flags & X3T_DRV_FLAG_NONBLOCK) ? X3T_ERR_WOULD_BLOCK : X3T_ERR_NOT_READY);
                else
                    return (sent_count > 0) ? sent_count : X3T_ERR_INVALID_ARG;
            } else
                return (sent_count > 0) ? sent_count : X3T_ERR_UNSUPPORTED;
        }

        /* Count only non-empty segments before TLS WSABUF allocation. */
        size_t non_empty_count = 0u;
        if (msg->iov && msg->iov_count > 0u)
            for (size_t k = 0u; k < msg->iov_count; k++)
                if (msg->iov[k].iov_len > 0u)
                    non_empty_count++;
        if (non_empty_count > (size_t)UINT32_MAX - 1u)
            return (sent_count > 0) ? sent_count : X3T_ERR_INVALID_ARG;

        uint64_t now_ms = x3t_tcp_monotonic_ms();
        bool has_frame_deadline = (!nonblock && t->timeout_ms != (uint32_t)-1);
        uint64_t frame_deadline = has_frame_deadline ? (now_ms + (uint64_t)t->timeout_ms) : 0u;

        /* Flush any previously queued partial-frame tail for this peer first. */
        if (target_pend->buf) {
            x3t_result_t fr;
            if (nonblock)
                fr = x3t_tcp_tx_pending_flush(target_sock, target_pend, tx_stall_ms, now_ms, NULL);
            else
                fr = x3t_tcp_tx_pending_flush_blocking(target_sock, target_pend, frame_deadline, has_frame_deadline);

            if (fr == X3T_ERR_WOULD_BLOCK)
                return (sent_count > 0) ? sent_count : X3T_ERR_WOULD_BLOCK;
            if (fr != X3T_OK) {
                if (is_server)
                    x3t_tcp_server_drop_client(tcp, client_idx);
                else
                    x3t_tcp_drop_client_mode(t);
                return (sent_count > 0) ? sent_count : X3T_ERR_IO;
            }
        }

        uint32_t payload_len = (uint32_t)total_payload;
        x3t_tcp_frame_hdr_t hdr;
        hdr.magic = htonl(X3T_TCP_MAGIC);
        hdr.len   = htonl(payload_len);

        size_t wsa_alloc_count = 1u + non_empty_count;
        LPWSABUF wsa_bufs = x3t_sockdrv_get_thread_iov(wsa_alloc_count);
        if (!wsa_bufs)
            return (sent_count > 0) ? sent_count : X3T_ERR_NO_MEM;

        wsa_bufs[0].buf = (CHAR*)&hdr;
        wsa_bufs[0].len = (ULONG)sizeof(hdr);

        size_t wsa_count = 1u;
        if (msg->iov && msg->iov_count > 0u) {
            for (size_t k = 0u; k < msg->iov_count; k++) {
                if (msg->iov[k].iov_len == 0u)
                    continue;
                wsa_bufs[wsa_count].buf = (CHAR*)(uintptr_t)msg->iov[k].iov_base;
                wsa_bufs[wsa_count].len = (ULONG)msg->iov[k].iov_len;
                wsa_count++;
            }
        }

        size_t total_to_send      = sizeof(hdr) + (size_t)payload_len;
        size_t total_sent_for_msg = 0u;
        size_t wsa_index          = 0u;
        bool fatal_peer_err       = false;
        bool oom_fallback_active  = false;
        uint64_t oom_fallback_deadline = 0u;

        while (total_sent_for_msg < total_to_send) {
            while (wsa_index < wsa_count && wsa_bufs[wsa_index].len == 0u)
                wsa_index++;

            DWORD bytes_sent = 0u;
            int rc = WSASend(
                target_sock,
                &wsa_bufs[wsa_index],
                (DWORD)(wsa_count - wsa_index),
                &bytes_sent,
                0,
                NULL,
                NULL
            );

            if (rc == SOCKET_ERROR) {
                int err = WSAGetLastError();
                if (err == WSAEWOULDBLOCK) {
                    if (total_sent_for_msg == 0u) {
                        if (nonblock)
                            return (sent_count > 0) ? sent_count : X3T_ERR_WOULD_BLOCK;
                        uint32_t rem = x3t_tcp_remaining_ms(frame_deadline, has_frame_deadline);
                        if (has_frame_deadline && rem == 0u)
                            return (sent_count > 0) ? sent_count : X3T_ERR_WOULD_BLOCK;
                        SHORT rev = 0;
                        int prc = x3t_tcp_wsapoll_single(target_sock, POLLOUT, rem, &rev);
                        if (prc == 0)
                            return (sent_count > 0) ? sent_count : X3T_ERR_WOULD_BLOCK;
                        if (prc < 0 || (rev & (POLLERR | POLLHUP | POLLNVAL))) {
                            fatal_peer_err = true;
                            break;
                        }
                        continue;
                    }

                    /* Partial frame already transmitted on the wire. */
                    if (nonblock) {
                        if (!oom_fallback_active) {
                            size_t rem_bytes = total_to_send - total_sent_for_msg;
                            if (x3t_tcp_tx_pending_save_wsabuf(target_pend,
                                                               wsa_bufs,
                                                               wsa_index,
                                                               wsa_count,
                                                               rem_bytes,
                                                               x3t_tcp_monotonic_ms()))
                                break; /* Remaining tail queued asynchronously; never block! */

                            /* OOM fallback: bounded short flush, NEVER infinite WSAPoll(-1). */
                            uint32_t fb_ms = x3t_tcp_tx_fallback_flush_ms(tcp);
                            if (fb_ms == 0u) {
                                fatal_peer_err = true;
                                break;
                            }
                            oom_fallback_active   = true;
                            oom_fallback_deadline = x3t_tcp_monotonic_ms() + (uint64_t)fb_ms;
                        }

                        uint32_t rem = x3t_tcp_remaining_ms(oom_fallback_deadline, true);
                        if (rem == 0u) {
                            fatal_peer_err = true;
                            break;
                        }
                        SHORT rev = 0;
                        int prc = x3t_tcp_wsapoll_single(target_sock, POLLOUT, rem, &rev);
                        if (prc <= 0 || (rev & (POLLERR | POLLHUP | POLLNVAL))) {
                            fatal_peer_err = true;
                            break;
                        }
                        continue;
                    }

                    /* Blocking mode mid-frame: wait up to cumulative frame deadline. */
                    uint32_t rem = x3t_tcp_remaining_ms(frame_deadline, has_frame_deadline);
                    if (has_frame_deadline && rem == 0u) {
                        fatal_peer_err = true;
                        break;
                    }
                    SHORT rev = 0;
                    int prc = x3t_tcp_wsapoll_single(target_sock, POLLOUT, rem, &rev);
                    if (prc <= 0 || (rev & (POLLERR | POLLHUP | POLLNVAL))) {
                        fatal_peer_err = true;
                        break;
                    }
                    continue;
                }

                /* Fatal send error (WSAECONNRESET, WSAECONNABORTED, etc.). */
                fatal_peer_err = true;
                break;
            }

            if (bytes_sent == 0u) {
                fatal_peer_err = true;
                break;
            }

            total_sent_for_msg += (size_t)bytes_sent;
            if (total_sent_for_msg < total_to_send) {
                DWORD rem = bytes_sent;
                while (wsa_index < wsa_count && rem > 0u) {
                    if (wsa_bufs[wsa_index].len <= rem) {
                        rem -= wsa_bufs[wsa_index].len;
                        wsa_bufs[wsa_index].len = 0u;
                        wsa_index++;
                    } else {
                        wsa_bufs[wsa_index].buf += rem;
                        wsa_bufs[wsa_index].len -= rem;
                        rem = 0u;
                    }
                }
            }
        }

        if (fatal_peer_err) {
            if (is_server)
                x3t_tcp_server_drop_client(tcp, client_idx);
            else
                x3t_tcp_drop_client_mode(t);
            return (sent_count > 0) ? sent_count : X3T_ERR_IO;
        }

        if (is_server)
            tcp->clients[client_idx].last_activity_ms = x3t_tcp_monotonic_ms();
        sent_count++;
    }

    return sent_count;
}

/* ========================================================================== */
/* Batch Reception with Stream Boundary Extraction & Round-Robin Fairness     */
/* ========================================================================== */

static int x3t_tcp_recv_batch_client(x3t_transport_t* t, x3t_rx_msg_t* msgs, size_t limit) {
    x3t_tcp_transport_t* tcp = x3t_tcp_cast(t);
    bool nonblock     = ((t->flags & X3T_DRV_FLAG_NONBLOCK) != 0) || (t->timeout_ms == 0u);
    bool has_deadline = (!nonblock && t->timeout_ms != (uint32_t)-1);
    uint64_t deadline = has_deadline ? (x3t_tcp_monotonic_ms() + (uint64_t)t->timeout_ms) : 0u;

    if (!(t->flags & X3T_DRV_FLAG_CONNECTED)) {
        uint32_t conn_tmo = nonblock ? 0u : x3t_tcp_remaining_ms(deadline, has_deadline);
        x3t_result_t cres = x3t_tcp_client_complete_connect(t, conn_tmo);
        if (cres != X3T_OK)
            return (int)cres;
    }
    if (tcp->sock == INVALID_SOCKET || !tcp->rx_rb)
        return X3T_ERR_NOT_READY;

    uint32_t tx_stall_ms = x3t_tcp_tx_stall_timeout_ms(tcp);
    int recv_count = 0;

    while ((size_t)recv_count < limit) {
        int ex = x3t_tcp_extract_one_frame(t, &tcp->rx_rb, &tcp->peer_ep, &msgs[recv_count]);
        if (ex == 1) {
            recv_count++;
            continue;
        }
        if (ex == X3T_ERR_NO_MEM)
            return (recv_count > 0) ? recv_count : X3T_ERR_NO_MEM;
        if (ex == X3T_ERR_IO) {
            if (recv_count > 0)
                return recv_count;
            x3t_tcp_drop_client_mode(t);
            return X3T_ERR_IO;
        }

        /* Opportunistically flush pending TX tail before polling. */
        if (tcp->tx_pend.buf) {
            x3t_result_t fr = x3t_tcp_tx_pending_flush(tcp->sock, &tcp->tx_pend, tx_stall_ms,
                                                       x3t_tcp_monotonic_ms(), NULL);
            if (fr == X3T_ERR_IO) {
                x3t_tcp_drop_client_mode(t);
                return (recv_count > 0) ? recv_count : X3T_ERR_IO;
            }
        }

        SHORT ev  = tcp->tx_pend.buf ? (SHORT)(POLLIN | POLLOUT) : (SHORT)POLLIN;
        SHORT rev = 0;

        if (recv_count > 0) {
            int prc = x3t_tcp_wsapoll_single(tcp->sock, ev, 0u, &rev);
            if (prc <= 0)
                break;
        } else if (!nonblock) {
            uint64_t now_ms = x3t_tcp_monotonic_ms();
            if (has_deadline && now_ms >= deadline)
                return X3T_ERR_WOULD_BLOCK;
            uint32_t caller_wait = x3t_tcp_remaining_ms(deadline, has_deadline);
            uint32_t wait_ms = caller_wait;
            if (tcp->tx_pend.buf && tx_stall_ms > 0u) {
                uint64_t elapsed = (now_ms >= tcp->tx_pend.start_ms) ? (now_ms - tcp->tx_pend.start_ms) : 0u;
                uint64_t rem = (elapsed >= (uint64_t)tx_stall_ms) ? 0u : ((uint64_t)tx_stall_ms - elapsed);
                uint32_t tx_wait = (uint32_t)X3T_MIN(rem, (uint64_t)0xFFFFFFFEu);
                wait_ms = x3t_tcp_min_timeout(caller_wait, tx_wait);
            }

            int prc = x3t_tcp_wsapoll_single(tcp->sock, ev, wait_ms, &rev);
            if (prc < 0) {
                x3t_tcp_drop_client_mode(t);
                return X3T_ERR_IO;
            }
            if (prc == 0) {
                if (tcp->tx_pend.buf) {
                    x3t_result_t fr = x3t_tcp_tx_pending_flush(tcp->sock, &tcp->tx_pend, tx_stall_ms,
                                                               x3t_tcp_monotonic_ms(), NULL);
                    if (fr == X3T_ERR_IO) {
                        x3t_tcp_drop_client_mode(t);
                        return X3T_ERR_IO;
                    }
                }
                if (wait_ms == caller_wait)
                    return X3T_ERR_WOULD_BLOCK;
                if (has_deadline && x3t_tcp_monotonic_ms() >= deadline)
                    return X3T_ERR_WOULD_BLOCK;
                continue;
            }
        } else {
            int prc = x3t_tcp_wsapoll_single(tcp->sock, ev, 0u, &rev);
            if (prc < 0) {
                x3t_tcp_drop_client_mode(t);
                return X3T_ERR_IO;
            }
            if (prc == 0)
                return X3T_ERR_WOULD_BLOCK;
        }

        if (rev & POLLNVAL) {
            x3t_tcp_drop_client_mode(t);
            return (recv_count > 0) ? recv_count : X3T_ERR_IO;
        }

        if ((rev & POLLOUT) && tcp->tx_pend.buf) {
            x3t_result_t fr = x3t_tcp_tx_pending_flush(tcp->sock, &tcp->tx_pend, tx_stall_ms,
                                                       x3t_tcp_monotonic_ms(), NULL);
            if (fr == X3T_ERR_IO) {
                x3t_tcp_drop_client_mode(t);
                return (recv_count > 0) ? recv_count : X3T_ERR_IO;
            }
            if (!(rev & (POLLIN | POLLERR | POLLHUP))) {
                if (recv_count > 0)
                    break;
                if (nonblock)
                    return X3T_ERR_WOULD_BLOCK;
                continue;
            }
        }

        int rrc = x3t_tcp_recv_into_rb(tcp->sock, &tcp->rx_rb, t->max_payload_size);
        if (rrc == 1)
            continue;
        if (rrc == 0) {
            x3t_tcp_drop_client_mode(t);
            return (recv_count > 0) ? recv_count : X3T_ERR_NOT_READY;
        }
        if (rrc == X3T_ERR_NO_MEM)
            return (recv_count > 0) ? recv_count : X3T_ERR_NO_MEM;
        if (rrc == X3T_ERR_WOULD_BLOCK) {
            if (recv_count > 0)
                break;
            if (nonblock)
                return X3T_ERR_WOULD_BLOCK;
            if (has_deadline && x3t_tcp_monotonic_ms() >= deadline)
                return X3T_ERR_WOULD_BLOCK;
            continue;
        }

        x3t_tcp_drop_client_mode(t);
        return (recv_count > 0) ? recv_count : X3T_ERR_IO;
    }

    return recv_count;
}

static void x3t_tcp_server_extract_rr(x3t_transport_t* t,
                                      x3t_rx_msg_t* msgs,
                                      size_t max_count,
                                      int* recv_count,
                                      bool* out_oom,
                                      bool* out_dropped_io) {
    x3t_tcp_transport_t* tcp = x3t_tcp_cast(t);

    /* Evict all deferred bad-frame peers upfront before extracting any new frames. */
    if (*recv_count == 0) {
        size_t i = 0u;
        while (i < tcp->client_count) {
            if (tcp->clients[i].has_bad_frame) {
                x3t_tcp_server_drop_client(tcp, i);
                *out_dropped_io = true;
            } else
                i++;
        }
    }

    uint64_t now_ms = x3t_tcp_monotonic_ms();

    while ((size_t)(*recv_count) < max_count && tcp->client_count > 0u) {
        bool extracted_any = false;
        size_t checked = 0u;
        size_t idx = (tcp->rr_cursor < tcp->client_count) ? tcp->rr_cursor : 0u;

        while (checked < tcp->client_count && (size_t)(*recv_count) < max_count) {
            x3t_tcp_client_t* c = &tcp->clients[idx];
            if (c->has_bad_frame) {
                idx = (idx + 1u) % tcp->client_count;
                checked++;
                continue;
            }

            int ex = x3t_tcp_extract_one_frame(t, &c->rx_rb, &c->peer_ep, &msgs[*recv_count]);
            if (ex == 1) {
                c->last_activity_ms = now_ms;
                if (x3t_rb_available_read(c->rx_rb) == 0u) {
                    c->partial_frame_active   = false;
                    c->partial_frame_start_ms = 0u;
                } else {
                    c->partial_frame_active   = true;
                    c->partial_frame_start_ms = now_ms;
                }
                (*recv_count)++;
                extracted_any = true;
                idx = (idx + 1u) % tcp->client_count;
                tcp->rr_cursor = idx;
                checked++;
            } else if (ex == X3T_ERR_NO_MEM) {
                *out_oom = true;
                tcp->rr_cursor = idx;
                return;
            } else if (ex == X3T_ERR_IO) {
                if (*recv_count > 0) {
                    c->has_bad_frame = true;
                    idx = (idx + 1u) % tcp->client_count;
                    checked++;
                } else {
                    x3t_tcp_server_drop_client(tcp, idx);
                    *out_dropped_io = true;
                    if (tcp->client_count == 0u)
                        break;
                    if (idx >= tcp->client_count)
                        idx = 0u;
                }
            } else {
                idx = (idx + 1u) % tcp->client_count;
                checked++;
            }
        }

        if (!extracted_any)
            break;
    }
}

static int x3t_tcp_recv_batch_server(x3t_transport_t* t, x3t_rx_msg_t* msgs, size_t limit) {
    x3t_tcp_transport_t* tcp = x3t_tcp_cast(t);
    bool nonblock     = ((t->flags & X3T_DRV_FLAG_NONBLOCK) != 0) || (t->timeout_ms == 0u);
    bool has_deadline = (!nonblock && t->timeout_ms != (uint32_t)-1);
    uint64_t deadline = has_deadline ? (x3t_tcp_monotonic_ms() + (uint64_t)t->timeout_ms) : 0u;
    uint32_t tx_stall_ms = x3t_tcp_tx_stall_timeout_ms(tcp);

    int recv_count  = 0;
    bool saw_eof    = false;
    bool saw_io_err = false;

    /* Evict stale clients and drain queued incoming connections non-blockingly. */
    {
        x3t_result_t acc_err = X3T_OK;
        (void)x3t_tcp_server_accept_drain(t, &acc_err);
        if (acc_err != X3T_OK && tcp->client_count == 0u)
            return (int)acc_err;
    }

    while ((size_t)recv_count < limit) {
        /* 1. Extract buffered frames fairly round-robin across clients. */
        bool oom = false;
        bool dropped_io = false;
        x3t_tcp_server_extract_rr(t, msgs, limit, &recv_count, &oom, &dropped_io);
        if (dropped_io)
            saw_io_err = true;
        if (oom)
            return (recv_count > 0) ? recv_count : X3T_ERR_NO_MEM;
        if ((size_t)recv_count >= limit)
            break;
        if (recv_count == 0 && tcp->client_count == 0u && saw_io_err)
            return X3T_ERR_IO;

        uint64_t now_ms = x3t_tcp_monotonic_ms();
        (void)x3t_tcp_server_evict_timeouts(t, now_ms);

        /* 2. Check deadline BEFORE polling. */
        uint32_t caller_wait = 0u;
        if (recv_count == 0 && !nonblock) {
            if (has_deadline && now_ms >= deadline)
                return X3T_ERR_WOULD_BLOCK;
            caller_wait = x3t_tcp_remaining_ms(deadline, has_deadline);
        }

        /* 3. Build compact WSAPoll set excluding has_bad_frame clients. */
        bool poll_listener = (tcp->client_count < (size_t)tcp->max_clients) &&
                             (tcp->sock != INVALID_SOCKET);
        size_t max_nfds = (poll_listener ? 1u : 0u) + tcp->client_count;
        if (max_nfds == 0u) {
            if (recv_count > 0)
                break;
            return X3T_ERR_NOT_READY;
        }
        if (!x3t_tcp_ensure_pollfds(tcp, max_nfds))
            return (recv_count > 0) ? recv_count : X3T_ERR_NO_MEM;

        size_t p = 0u;
        if (poll_listener) {
            tcp->pollfds[p].fd      = tcp->sock;
            tcp->pollfds[p].events  = POLLIN;
            tcp->pollfds[p].revents = 0;
            p++;
        }
        for (size_t i = 0u; i < tcp->client_count; i++) {
            if (tcp->clients[i].has_bad_frame) {
                tcp->clients[i].poll_idx = -1;
                continue;
            }
            SHORT ev = tcp->clients[i].tx_pend.buf ? (SHORT)(POLLIN | POLLOUT) : (SHORT)POLLIN;
            tcp->clients[i].poll_idx = (ptrdiff_t)p;
            tcp->pollfds[p].fd       = tcp->clients[i].sock;
            tcp->pollfds[p].events   = ev;
            tcp->pollfds[p].revents  = 0;
            p++;
        }

        if (p == 0u) {
            if (recv_count > 0)
                break;
            return X3T_ERR_WOULD_BLOCK;
        }

        uint32_t next_evict_ms = x3t_tcp_server_next_timeout_ms(tcp, now_ms);
        uint32_t wait_ms = x3t_tcp_min_timeout(caller_wait, next_evict_ms);

        int prc = x3t_tcp_wsapoll_wait(tcp->pollfds, (ULONG)p, wait_ms);
        if (prc < 0)
            return (recv_count > 0) ? recv_count : X3T_ERR_IO;
        if (prc == 0) {
            (void)x3t_tcp_server_evict_timeouts(t, x3t_tcp_monotonic_ms());
            if (recv_count > 0)
                break;
            if (nonblock)
                return X3T_ERR_WOULD_BLOCK;
            if (has_deadline && x3t_tcp_monotonic_ms() >= deadline)
                return X3T_ERR_WOULD_BLOCK;
            if (wait_ms == caller_wait)
                return X3T_ERR_WOULD_BLOCK;
            continue;
        }

        /* 4. Service ready clients in reverse order so client drops preserve lower indices. */
        now_ms = x3t_tcp_monotonic_ms();
        bool any_progress    = false;
        bool any_tx_progress = false;
        bool mem_err         = false;
        size_t orig_count    = tcp->client_count;
        for (size_t rev_i = orig_count; rev_i > 0u; rev_i--) {
            size_t i = rev_i - 1u;
            ptrdiff_t pidx = tcp->clients[i].poll_idx;
            if (pidx < 0)
                continue;

            SHORT re = tcp->pollfds[pidx].revents;
            if (!(re & (POLLIN | POLLOUT | POLLERR | POLLHUP | POLLNVAL)))
                continue;
            if (re & POLLNVAL) {
                x3t_tcp_server_drop_client(tcp, i);
                saw_io_err   = true;
                any_progress = true;
                continue;
            }

            if ((re & POLLOUT) && tcp->clients[i].tx_pend.buf) {
                bool tx_prog = false;
                x3t_result_t fr = x3t_tcp_tx_pending_flush(tcp->clients[i].sock,
                                                           &tcp->clients[i].tx_pend,
                                                           tx_stall_ms,
                                                           now_ms,
                                                           &tx_prog);
                if (fr == X3T_ERR_IO) {
                    x3t_tcp_server_drop_client(tcp, i);
                    saw_io_err   = true;
                    any_progress = true;
                    continue;
                }
                if (fr == X3T_OK || tx_prog) {
                    tcp->clients[i].last_activity_ms = now_ms;
                    any_tx_progress = true;
                }
            }

            if (!(re & (POLLIN | POLLERR | POLLHUP)))
                continue;

            int rrc = x3t_tcp_recv_into_rb(tcp->clients[i].sock,
                                           &tcp->clients[i].rx_rb,
                                           t->max_payload_size);
            if (rrc == 1) {
                tcp->clients[i].last_activity_ms = now_ms;
                if (!tcp->clients[i].partial_frame_active &&
                    x3t_rb_available_read(tcp->clients[i].rx_rb) > 0u) {
                    tcp->clients[i].partial_frame_active   = true;
                    tcp->clients[i].partial_frame_start_ms = now_ms;
                }
                any_progress = true;
            } else if (rrc == 0) {
                x3t_tcp_server_drop_client(tcp, i);
                saw_eof      = true;
                any_progress = true;
            } else if (rrc == X3T_ERR_WOULD_BLOCK) {
                /* Spurious readiness or full buffer with complete frame */
            } else if (rrc == X3T_ERR_NO_MEM)
                mem_err = true;
            else {
                x3t_tcp_server_drop_client(tcp, i);
                saw_io_err   = true;
                any_progress = true;
            }
        }

        /* 5. Unconditionally check listener errors regardless of client_count to prevent 100% CPU spin. */
        if (poll_listener && (tcp->pollfds[0].revents & (POLLERR | POLLHUP | POLLNVAL)))
            return (recv_count > 0) ? recv_count : X3T_ERR_IO;

        /* 6. Drain newly arriving connections on listener. */
        if (poll_listener && (tcp->pollfds[0].revents & POLLIN)) {
            x3t_result_t acc_err = X3T_OK;
            size_t accepted = x3t_tcp_server_accept_drain(t, &acc_err);
            if (accepted > 0u)
                any_progress = true;
            else if (acc_err != X3T_OK && recv_count == 0 && tcp->client_count == 0u)
                return (int)acc_err;
        }

        if (mem_err && !any_progress)
            return (recv_count > 0) ? recv_count : X3T_ERR_NO_MEM;

        /* 7. Propagate EOF / IO error when all clients dropped and no messages extracted. */
        if (recv_count == 0 && tcp->client_count == 0u && (saw_eof || saw_io_err))
            return saw_io_err ? X3T_ERR_IO : X3T_ERR_NOT_READY;

        if (!any_progress) {
            if (recv_count > 0)
                break;
            if (nonblock)
                return X3T_ERR_WOULD_BLOCK;
            if (has_deadline && x3t_tcp_monotonic_ms() >= deadline)
                return X3T_ERR_WOULD_BLOCK;
            (void)any_tx_progress;
        }
    }

    return recv_count;
}

static int x3t_tcp_recv_batch(x3t_transport_t* t, x3t_rx_msg_t* msgs, size_t max_count) {
    assert(t && "t was NULL!");
    (void)x3t_tcp_cast(t);
    if (!(t->flags & X3T_DRV_FLAG_OPEN))
        return X3T_ERR_NOT_READY;
    if (!max_count)
        return 0;
    assert(msgs && "msgs was NULL!");

    size_t limit = X3T_MIN(max_count, (size_t)INT_MAX);
    if (t->flags & X3T_DRV_FLAG_IS_SERVER)
        return x3t_tcp_recv_batch_server(t, msgs, limit);
    return x3t_tcp_recv_batch_client(t, msgs, limit);
}

/* ========================================================================== */
/* I/O Multiplexing (Poll)                                                    */
/* ========================================================================== */

static x3t_result_t x3t_tcp_poll(x3t_transport_t* t, uint32_t timeout_ms) {
    if (!t)
        return X3T_ERR_INVALID_ARG;
    x3t_tcp_transport_t* tcp = x3t_tcp_cast(t);
    if (!(t->flags & X3T_DRV_FLAG_OPEN))
        return X3T_ERR_NOT_READY;

    /* Client mode */
    if (!(t->flags & X3T_DRV_FLAG_IS_SERVER)) {
        if (tcp->rx_rb && x3t_tcp_inspect_rb(tcp->rx_rb, t->max_payload_size, NULL) != X3T_RB_NEED_MORE)
            return X3T_OK;
        if (!(t->flags & X3T_DRV_FLAG_CONNECTED))
            return x3t_tcp_client_complete_connect(t, timeout_ms);
        if (tcp->sock == INVALID_SOCKET)
            return X3T_ERR_NOT_READY;

        bool has_deadline = (timeout_ms != 0u && timeout_ms != (uint32_t)-1);
        uint64_t deadline = has_deadline ? (x3t_tcp_monotonic_ms() + (uint64_t)timeout_ms) : 0u;
        uint32_t tx_stall_ms = x3t_tcp_tx_stall_timeout_ms(tcp);

        for (;;) {
            uint64_t now_ms = x3t_tcp_monotonic_ms();
            if (has_deadline && now_ms >= deadline)
                return X3T_ERR_WOULD_BLOCK;

            SHORT ev = tcp->tx_pend.buf ? (SHORT)(POLLIN | POLLOUT) : (SHORT)POLLIN;
            uint32_t caller_wait = (timeout_ms == 0u) ? 0u : x3t_tcp_remaining_ms(deadline, has_deadline);
            uint32_t step_wait = caller_wait;
            if (tcp->tx_pend.buf && tx_stall_ms > 0u) {
                uint64_t elapsed = (now_ms >= tcp->tx_pend.start_ms) ? (now_ms - tcp->tx_pend.start_ms) : 0u;
                uint64_t rem = (elapsed >= (uint64_t)tx_stall_ms) ? 0u : ((uint64_t)tx_stall_ms - elapsed);
                uint32_t tx_wait = (uint32_t)X3T_MIN(rem, (uint64_t)0xFFFFFFFEu);
                step_wait = x3t_tcp_min_timeout(caller_wait, tx_wait);
            }

            SHORT revents = 0;
            int rc = x3t_tcp_wsapoll_single(tcp->sock, ev, step_wait, &revents);
            if (rc < 0)
                return X3T_ERR_IO;
            if (rc == 0) {
                if (tcp->tx_pend.buf) {
                    x3t_result_t fr = x3t_tcp_tx_pending_flush(tcp->sock, &tcp->tx_pend, tx_stall_ms,
                                                               x3t_tcp_monotonic_ms(), NULL);
                    if (fr == X3T_ERR_IO) {
                        x3t_tcp_drop_client_mode(t);
                        return X3T_ERR_IO;
                    }
                }
                if (timeout_ms == 0u || step_wait == caller_wait)
                    return X3T_ERR_WOULD_BLOCK;
                if (has_deadline && x3t_tcp_monotonic_ms() >= deadline)
                    return X3T_ERR_WOULD_BLOCK;
                continue;
            }

            if (revents & POLLNVAL)
                return X3T_ERR_IO;

            if ((revents & POLLOUT) && !(revents & (POLLERR | POLLHUP)) && tcp->tx_pend.buf) {
                x3t_result_t fr = x3t_tcp_tx_pending_flush(tcp->sock, &tcp->tx_pend, tx_stall_ms,
                                                           x3t_tcp_monotonic_ms(), NULL);
                if (fr == X3T_ERR_IO) {
                    x3t_tcp_drop_client_mode(t);
                    return X3T_ERR_IO;
                }
            }

            if (revents & (POLLIN | POLLERR | POLLHUP))
                return X3T_OK;

            if (timeout_ms == 0u)
                return X3T_ERR_WOULD_BLOCK;
        }
    }

    /* Server mode */
    if (tcp->sock == INVALID_SOCKET && tcp->client_count == 0u)
        return X3T_ERR_NOT_READY;

    (void)x3t_tcp_server_evict_timeouts(t, x3t_tcp_monotonic_ms());

    /* Step 1: check all per-client ring buffers first. */
    for (size_t i = 0u; i < tcp->client_count; i++)
        if (tcp->clients[i].has_bad_frame ||
            x3t_tcp_inspect_rb(tcp->clients[i].rx_rb, t->max_payload_size, NULL) != X3T_RB_NEED_MORE)
            return X3T_OK;

    bool has_deadline = (timeout_ms != 0u && timeout_ms != (uint32_t)-1);
    uint64_t deadline = has_deadline ? (x3t_tcp_monotonic_ms() + (uint64_t)timeout_ms) : 0u;
    uint32_t tx_stall_ms = x3t_tcp_tx_stall_timeout_ms(tcp);

    for (;;) {
        uint64_t now_ms = x3t_tcp_monotonic_ms();
        (void)x3t_tcp_server_evict_timeouts(t, now_ms);

        if (has_deadline && now_ms >= deadline)
            return X3T_ERR_WOULD_BLOCK;

        bool poll_listener = (tcp->client_count < (size_t)tcp->max_clients) &&
                             (tcp->sock != INVALID_SOCKET);
        size_t max_nfds = (poll_listener ? 1u : 0u) + tcp->client_count;
        if (max_nfds == 0u)
            return X3T_ERR_NOT_READY;
        if (!x3t_tcp_ensure_pollfds(tcp, max_nfds))
            return X3T_ERR_NO_MEM;

        size_t p = 0u;
        if (poll_listener) {
            tcp->pollfds[p].fd      = tcp->sock;
            tcp->pollfds[p].events  = POLLIN;
            tcp->pollfds[p].revents = 0;
            p++;
        }
        for (size_t i = 0u; i < tcp->client_count; i++) {
            if (tcp->clients[i].has_bad_frame) {
                tcp->clients[i].poll_idx = -1;
                continue;
            }
            SHORT ev = tcp->clients[i].tx_pend.buf ? (SHORT)(POLLIN | POLLOUT) : (SHORT)POLLIN;
            tcp->clients[i].poll_idx = (ptrdiff_t)p;
            tcp->pollfds[p].fd       = tcp->clients[i].sock;
            tcp->pollfds[p].events   = ev;
            tcp->pollfds[p].revents  = 0;
            p++;
        }

        if (p == 0u)
            return X3T_ERR_NOT_READY;

        uint32_t caller_wait = (timeout_ms == 0u) ? 0u : x3t_tcp_remaining_ms(deadline, has_deadline);
        uint32_t next_evict_ms = x3t_tcp_server_next_timeout_ms(tcp, now_ms);
        uint32_t step_wait = x3t_tcp_min_timeout(caller_wait, next_evict_ms);

        int rc = x3t_tcp_wsapoll_wait(tcp->pollfds, (ULONG)p, step_wait);
        if (rc < 0)
            return X3T_ERR_IO;
        if (rc == 0) {
            (void)x3t_tcp_server_evict_timeouts(t, x3t_tcp_monotonic_ms());
            if (timeout_ms == 0u || step_wait == caller_wait)
                return X3T_ERR_WOULD_BLOCK;
            if (has_deadline && x3t_tcp_monotonic_ms() >= deadline)
                return X3T_ERR_WOULD_BLOCK;
            continue;
        }

        now_ms = x3t_tcp_monotonic_ms();
        bool any_ready = false;
        size_t orig_count = tcp->client_count;
        for (size_t rev_i = orig_count; rev_i > 0u; rev_i--) {
            size_t i = rev_i - 1u;
            ptrdiff_t pidx = tcp->clients[i].poll_idx;
            if (pidx < 0)
                continue;
            SHORT re = tcp->pollfds[pidx].revents;
            if (re & (POLLIN | POLLERR | POLLHUP | POLLNVAL))
                any_ready = true;
            if ((re & POLLOUT) && !(re & (POLLERR | POLLHUP | POLLNVAL)) && tcp->clients[i].tx_pend.buf) {
                bool tx_prog = false;
                x3t_result_t fr = x3t_tcp_tx_pending_flush(tcp->clients[i].sock,
                                                           &tcp->clients[i].tx_pend,
                                                           tx_stall_ms,
                                                           now_ms,
                                                           &tx_prog);
                if (fr == X3T_ERR_IO) {
                    if (!(re & POLLIN))
                        x3t_tcp_server_drop_client(tcp, i);
                } else if (fr == X3T_OK || tx_prog)
                    tcp->clients[i].last_activity_ms = now_ms;
            }
        }

        if (poll_listener && (tcp->pollfds[0].revents & (POLLERR | POLLHUP | POLLNVAL)) && !any_ready)
            return X3T_ERR_IO;

        if (poll_listener && (tcp->pollfds[0].revents & POLLIN)) {
            x3t_result_t acc_err = X3T_OK;
            size_t accepted = x3t_tcp_server_accept_drain(t, &acc_err);
            if (accepted > 0u)
                any_ready = true;
            else if (acc_err != X3T_OK && !any_ready)
                return acc_err;
        }

        if (any_ready)
            return X3T_OK;

        /* Transient accept abort or TX-only flush: loop until deadline. */
        if (timeout_ms == 0u)
            return X3T_ERR_WOULD_BLOCK;
        if (has_deadline && x3t_tcp_monotonic_ms() >= deadline)
            return X3T_ERR_WOULD_BLOCK;
    }
}

/* ========================================================================== */
/* Transport Driver VTable Registration                                       */
/* ========================================================================== */

const x3t_transport_ops_t x3t_transport_tcp_ops = {
    .name          = "tcp",
    .storage_size  = sizeof(x3t_tcp_transport_t),
    .create        = x3t_tcp_create,
    .init_static   = x3t_tcp_init_static,
    .destroy       = x3t_tcp_destroy,
    .open          = x3t_tcp_open,
    .close         = x3t_tcp_close,
    .send_batch    = x3t_tcp_send_batch,
    .recv_batch    = x3t_tcp_recv_batch,
    .release_batch = x3t_sockdrv_release_batch,
    .get_caps      = x3t_tcp_get_caps,
    .set_opt       = x3t_tcp_set_opt,
    .get_opt       = x3t_tcp_get_opt,
    .poll          = x3t_tcp_poll
};

#endif /* defined(_WIN32) */

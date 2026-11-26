/**
 * @file transport_tcp_unix.c
 * @brief POSIX / Linux / Unix (BSD sockets TCP stream) implementation of the x3t transport API.
 *
 * Implements message boundary detection (framing) over TCP byte streams using
 * a lightweight 8-byte control header (magic + length), per-client stream
 * accumulation ring buffers, non-blocking partial-frame TX queuing, slow-peer
 * idle/frame timeouts, per-IP connection limits, and 1:N multi-client multiplexing.
 */

#if !defined(_WIN32)

#ifndef _GNU_SOURCE
#define _GNU_SOURCE
#endif
#include <sys/types.h>
#include <sys/socket.h>
#include <netinet/in.h>
#include <netinet/tcp.h>
#include <arpa/inet.h>
#include <poll.h>
#include <unistd.h>
#include <fcntl.h>
#include <errno.h>
#include <limits.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <assert.h>
#include <time.h>

#include "transport.h"
#include "transport_tcp.h"
#include "inetsockopt.h"
#include "x3t_rb.h"
#include "x3t_mempool.h"
#include "sockdrvcommon.h"

#define X3T_TCP_RX_POOL_BUDGET      (64u * 1024u * 1024u) /**< 64 MB budget cap for default internal RX pool */
#define X3T_TCP_MIN_INITIAL_RX_CAP  (4096u)               /**< Minimum initial ring buffer capacity per peer */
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
    X3T_DRV_FLAG_REUSEPORT  = (1 << 7), /**< SO_REUSEPORT enabled. */
    X3T_DRV_FLAG_KEEPALIVE  = (1 << 8), /**< SO_KEEPALIVE enabled. */
    X3T_DRV_FLAG_DROPPED    = (1 << 9)  /**< Client-mode connection dropped by EOF/RST/IO error. */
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
 * @brief Per-client connection state maintained by a multi-client TCP server.
 */
typedef struct x3t_tcp_client {
    int                  fd;                     /**< Accepted peer socket descriptor. */
    x3t_endpoint_t       peer_ep;                /**< Remote IPv4 endpoint (len == 6). */
    x3t_rb_t*            rx_rb;                  /**< Per-client stream accumulation ring buffer. */
    x3t_tcp_tx_pending_t tx_pend;                /**< Pending partial-frame TX tail. */
    uint64_t             last_activity_ms;       /**< Monotonic timestamp of last RX/TX/accept activity. */
    uint64_t             partial_frame_start_ms; /**< Monotonic timestamp when incomplete RX frame began. */
    ptrdiff_t            poll_idx;               /**< Active index in pollfds (-1 when excluded). */
    bool                 partial_frame_active;   /**< True while rx_rb contains an incomplete frame. */
    bool                 has_bad_frame;          /**< Deferred framing-error marker until next recv_batch. */
} x3t_tcp_client_t;

/**
 * @struct x3t_tcp_transport
 * @brief Internal state structure for Unix TCP transport driver.
 */
typedef struct x3t_tcp_transport {
    x3t_transport_t      base;                 /**< Base transport struct (offset 0). */
    int                  fd;                   /**< Listener fd (server) or connected peer fd (client). */
    uint32_t             bind_ip;              /**< Local bind IPv4 address (network byte order). */
    uint16_t             bind_port;            /**< Active local bind port (network byte order). */
    uint16_t             configured_bind_port; /**< Configured local bind port (for ephemeral reset). */
    uint32_t             backlog;              /**< Listen backlog queue depth. */
    uint32_t             max_clients;          /**< Maximum simultaneous connected clients in server mode. */
    uint32_t             rcvbuf_size;          /**< Cached SO_RCVBUF size (0 = OS default). */
    uint32_t             sndbuf_size;          /**< Cached SO_SNDBUF size (0 = OS default). */
    uint32_t             idle_timeout_ms;      /**< Server per-client idle timeout in ms (0 = disabled). */
    uint32_t             frame_timeout_ms;     /**< Server partial-frame timeout in ms (0 = disabled). */
    uint32_t             max_per_ip;           /**< Server max clients per source IPv4 (0 = unlimited). */
    x3t_endpoint_t       peer_ep;              /**< Client target or server ONE_DEST override endpoint. */
    x3t_rb_t*            rx_rb;                /**< Client-mode stream accumulation ring buffer. */
    x3t_tcp_tx_pending_t tx_pend;              /**< Client-mode pending partial-frame TX tail. */
    x3t_tcp_client_t*    clients;              /**< Lazily heap-allocated server client array. */
    size_t               client_count;         /**< Active connected server clients. */
    size_t               client_cap;           /**< Allocated capacity of clients array. */
    size_t               rr_cursor;            /**< Round-robin fairness cursor for server recv_batch. */
    struct pollfd*       pollfds;              /**< Cached pollfd array for multiplexed poll/recv. */
    size_t               pollfds_cap;          /**< Allocated capacity of pollfds array. */
} x3t_tcp_transport_t;

#if defined(__STDC_VERSION__) && (__STDC_VERSION__ >= 201112L)
_Static_assert(sizeof(x3t_tcp_transport_t) <= 512u,
               "x3t_tcp_transport_t must stay compact (<= 512 bytes) for init_static stack storage");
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
/* Monotonic Clock & 64-bit Overflow-Safe poll() Wrappers                     */
/* ========================================================================== */

static uint64_t x3t_tcp_monotonic_ms(void) {
    struct timespec ts;
    memset(&ts, 0, sizeof(ts));
    if (clock_gettime(CLOCK_MONOTONIC, &ts) != 0)
        return 0u;
    return (uint64_t)ts.tv_sec * 1000ULL + (uint64_t)(ts.tv_nsec / 1000000L);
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

static int x3t_tcp_poll_fds(struct pollfd* fds, nfds_t nfds, uint32_t timeout_ms) {
    if (timeout_ms == 0u || timeout_ms == (uint32_t)-1) {
        int tmo = (timeout_ms == (uint32_t)-1) ? -1 : 0;
        int rc;
        do {
            rc = poll(fds, nfds, tmo);
        } while (rc < 0 && errno == EINTR);
        return rc;
    }

    uint64_t start = x3t_tcp_monotonic_ms();
    uint64_t deadline = start + (uint64_t)timeout_ms;
    uint64_t rem = (uint64_t)timeout_ms;

    while (1) {
        int step = (int)X3T_MIN(rem, (uint64_t)INT_MAX);
        int rc = poll(fds, nfds, step);
        if (rc > 0)
            return rc;
        if (rc < 0 && errno != EINTR)
            return -1;
        uint64_t now = x3t_tcp_monotonic_ms();
        if (now >= deadline)
            return 0;
        rem = deadline - now;
    }
}

static int x3t_tcp_poll_single(int fd, short events, uint32_t timeout_ms, short* out_revents) {
    struct pollfd pfd;
    pfd.fd      = fd;
    pfd.events  = events;
    pfd.revents = 0;

    int rc = x3t_tcp_poll_fds(&pfd, 1, timeout_ms);
    if (out_revents)
        *out_revents = pfd.revents;
    return rc;
}

/* ========================================================================== */
/* Socket Configuration, CLOEXEC/NONBLOCK, & Pending TX Helpers               */
/* ========================================================================== */

static int x3t_tcp_set_fd_nonblock(int fd, bool enable) {
    int fl = fcntl(fd, F_GETFL, 0);
    if (fl < 0)
        return -1;
    int nfl = enable ? (fl | O_NONBLOCK) : (fl & ~O_NONBLOCK);
    if (nfl == fl)
        return 0;
    return fcntl(fd, F_SETFL, nfl);
}

static int x3t_tcp_set_fd_cloexec(int fd) {
    int fl = fcntl(fd, F_GETFD, 0);
    if (fl < 0)
        return -1;
    if (fl & FD_CLOEXEC)
        return 0;
    return fcntl(fd, F_SETFD, fl | FD_CLOEXEC);
}

static int x3t_tcp_create_socket(void) {
#if defined(SOCK_CLOEXEC) && defined(SOCK_NONBLOCK)
    int s = socket(AF_INET, SOCK_STREAM | SOCK_NONBLOCK | SOCK_CLOEXEC, 0);
    if (s >= 0)
        return s;
    if (errno != EINVAL && errno != EPROTOTYPE)
        return -1;
#endif
    int s_fb = socket(AF_INET, SOCK_STREAM, 0);
    if (s_fb < 0)
        return -1;
    if (x3t_tcp_set_fd_cloexec(s_fb) != 0 || x3t_tcp_set_fd_nonblock(s_fb, true) != 0) {
        close(s_fb);
        return -1;
    }
    return s_fb;
}

static int x3t_tcp_accept_socket(int listen_fd, struct sockaddr_in* cli_addr, socklen_t* addrlen) {
    int cs;
#if defined(__linux__) && defined(SOCK_CLOEXEC) && defined(SOCK_NONBLOCK)
    do {
        cs = accept4(listen_fd, (struct sockaddr*)cli_addr, addrlen, SOCK_NONBLOCK | SOCK_CLOEXEC);
    } while (cs < 0 && errno == EINTR);
    if (cs >= 0)
        return cs;
    if (errno != ENOSYS && errno != EINVAL)
        return -1;
#endif
    do {
        cs = accept(listen_fd, (struct sockaddr*)cli_addr, addrlen);
    } while (cs < 0 && errno == EINTR);
    if (cs < 0)
        return -1;
    if (x3t_tcp_set_fd_cloexec(cs) != 0 || x3t_tcp_set_fd_nonblock(cs, true) != 0) {
        close(cs);
        errno = EIO;
        return -1;
    }
    return cs;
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

static bool x3t_tcp_tx_pending_save_iov(x3t_tcp_tx_pending_t* pend,
                                        const struct iovec* iovs,
                                        size_t iov_off,
                                        size_t total_iovs,
                                        size_t rem_len,
                                        uint64_t now_ms) {
    assert(pend && !pend->buf && rem_len > 0u && "Invalid pending TX save state");
    uint8_t* buf = (uint8_t*)malloc(rem_len);
    if (!buf)
        return false;

    size_t dst_off = 0u;
    for (size_t k = iov_off; k < total_iovs; k++) {
        if (iovs[k].iov_len == 0u)
            continue;
        assert(iovs[k].iov_len <= rem_len - dst_off);
        memcpy(buf + dst_off, iovs[k].iov_base, iovs[k].iov_len);
        dst_off += iovs[k].iov_len;
    }
    assert(dst_off == rem_len);

    pend->buf      = buf;
    pend->len      = rem_len;
    pend->off      = 0u;
    pend->start_ms = now_ms;
    return true;
}

static x3t_result_t x3t_tcp_tx_pending_flush(int fd,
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

    int sflags = 0;
#if defined(MSG_NOSIGNAL)
    sflags |= MSG_NOSIGNAL;
#endif
#if defined(MSG_DONTWAIT)
    sflags |= MSG_DONTWAIT;
#endif

    while (pend->off < pend->len) {
        ssize_t rc;
        do {
            rc = send(fd, (const char*)(pend->buf + pend->off), pend->len - pend->off, sflags);
        } while (rc < 0 && errno == EINTR);

        if (rc > 0) {
            pend->off += (size_t)rc;
            if (out_progressed)
                *out_progressed = true;
            continue;
        }
        if (rc == 0)
            return X3T_ERR_IO;

        if (errno == EAGAIN || errno == EWOULDBLOCK) {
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

static x3t_result_t x3t_tcp_tx_pending_flush_blocking(int fd,
                                                      x3t_tcp_tx_pending_t* pend,
                                                      uint64_t deadline,
                                                      bool has_deadline) {
    while (pend && pend->buf && pend->off < pend->len) {
        x3t_result_t fr = x3t_tcp_tx_pending_flush(fd, pend, 0u, x3t_tcp_monotonic_ms(), NULL);
        if (fr == X3T_OK)
            return X3T_OK;
        if (fr != X3T_ERR_WOULD_BLOCK)
            return X3T_ERR_IO;

        uint32_t rem = x3t_tcp_remaining_ms(deadline, has_deadline);
        if (has_deadline && rem == 0u)
            return X3T_ERR_IO;
        short rev = 0;
        int prc = x3t_tcp_poll_single(fd, POLLOUT, rem, &rev);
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
    uint32_t magic = ntohl(hdr.magic);
    uint32_t payload_len = ntohl(hdr.len);
    if (magic != X3T_TCP_MAGIC || payload_len > max_payload_size)
        return X3T_RB_BAD_FRAME;

    if (out_payload_len)
        *out_payload_len = payload_len;
    if (avail >= sizeof(x3t_tcp_frame_hdr_t) + (size_t)payload_len)
        return X3T_RB_FRAME_OK;
    return X3T_RB_NEED_MORE;
}

static bool x3t_tcp_grow_rb(x3t_rb_t** rb_ptr, uint32_t max_payload_size) {
    x3t_rb_t* rb = *rb_ptr;
    if (!rb)
        return false;

    /* Never grow before validating the 8-byte header magic and payload_len <= max_payload_size */
    uint32_t payload_len = 0u;
    if (x3t_rb_available_read(rb) < sizeof(x3t_tcp_frame_hdr_t))
        return false;
    if (x3t_tcp_inspect_rb(rb, max_payload_size, &payload_len) != X3T_RB_NEED_MORE)
        return false;

    size_t target_cap = sizeof(x3t_tcp_frame_hdr_t) + (size_t)payload_len;
    size_t old_cap = x3t_rb_capacity(rb);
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
    *rb_ptr = new_rb;
    return true;
}

static void x3t_tcp_maybe_shrink_rb(x3t_rb_t** rb_ptr, uint32_t max_payload_size) {
    if (!rb_ptr || !(*rb_ptr))
        return;
    x3t_rb_t* rb = *rb_ptr;
    if (x3t_rb_available_read(rb) != 0u)
        return;
    size_t base_cap = x3t_tcp_initial_rx_cap(max_payload_size);
    if (x3t_rb_capacity(rb) <= base_cap)
        return;
    x3t_rb_t* shrunk = x3t_rb_create(base_cap);
    if (shrunk) {
        x3t_rb_destroy(rb);
        *rb_ptr = shrunk;
    }
}

static int x3t_tcp_extract_one_frame(x3t_transport_t* t,
                                     x3t_rb_t** rb_ptr,
                                     const x3t_endpoint_t* src_ep,
                                     x3t_rx_msg_t* out_msg) {
    uint32_t payload_len = 0u;
    x3t_tcp_rb_state_t st = x3t_tcp_inspect_rb(*rb_ptr, t->max_payload_size, &payload_len);
    if (st == X3T_RB_NEED_MORE)
        return 0;
    if (st == X3T_RB_BAD_FRAME)
        return X3T_ERR_IO;

    void* buf = t->rx_pool ? x3t_mempool_alloc(t->rx_pool)
                           : malloc(payload_len > 0u ? (size_t)payload_len : 1u);
    if (!buf)
        return X3T_ERR_NO_MEM;

    /* Consume header only after buffer allocation succeeds */
    x3t_rb_advance_read(*rb_ptr, sizeof(x3t_tcp_frame_hdr_t));
    if (payload_len > 0u)
        x3t_rb_read(*rb_ptr, buf, (size_t)payload_len);
    x3t_tcp_maybe_shrink_rb(rb_ptr, t->max_payload_size);

    out_msg->src         = *src_ep;
    out_msg->payload     = buf;
    out_msg->len         = (size_t)payload_len;
    out_msg->driver_priv = buf;
    return 1;
}

static int x3t_tcp_recv_into_rb(int fd,
                                x3t_rb_t** rb_ptr,
                                uint32_t max_payload_size) {
    size_t contig = 0u;
    uint8_t* wptr = x3t_rb_write_ptr(*rb_ptr, &contig);
    if (!wptr || contig == 0u) {
        x3t_tcp_rb_state_t st = x3t_tcp_inspect_rb(*rb_ptr, max_payload_size, NULL);
        if (st == X3T_RB_FRAME_OK)
            return X3T_ERR_WOULD_BLOCK;
        if (st == X3T_RB_BAD_FRAME)
            return X3T_ERR_IO;
        if (!x3t_tcp_grow_rb(rb_ptr, max_payload_size))
            return X3T_ERR_NO_MEM;
        wptr = x3t_rb_write_ptr(*rb_ptr, &contig);
        if (!wptr || contig == 0u)
            return X3T_ERR_NO_MEM;
    }

    int rflags = 0;
#if defined(MSG_DONTWAIT)
    rflags |= MSG_DONTWAIT;
#endif

    ssize_t rc;
    do {
        rc = recv(fd, (char*)wptr, contig, rflags);
    } while (rc < 0 && errno == EINTR);

    if (rc > 0) {
        x3t_rb_commit_write(*rb_ptr, (size_t)rc);
        return 1;
    }
    if (rc == 0)
        return 0; /* Peer EOF */
    if (errno == EAGAIN || errno == EWOULDBLOCK)
        return X3T_ERR_WOULD_BLOCK;
    return X3T_ERR_IO;
}

/* ========================================================================== */
/* Array Management, Server Client Lifecycle, & Timeout Eviction              */
/* ========================================================================== */

static bool x3t_tcp_ensure_pollfds(x3t_tcp_transport_t* tcp, size_t needed) {
    if (tcp->pollfds_cap >= needed)
        return true;
    size_t new_cap = tcp->pollfds_cap ? tcp->pollfds_cap : 16u;
    while (new_cap < needed) {
        if (new_cap > SIZE_MAX / 2u) {
            new_cap = needed;
            break;
        }
        new_cap *= 2u;
    }
    if (new_cap > SIZE_MAX / sizeof(struct pollfd))
        return false;
    struct pollfd* nb = (struct pollfd*)realloc(tcp->pollfds, new_cap * sizeof(struct pollfd));
    if (!nb)
        return false;
    tcp->pollfds     = nb;
    tcp->pollfds_cap = new_cap;
    return true;
}

static bool x3t_tcp_ensure_clients_cap(x3t_tcp_transport_t* tcp, size_t needed) {
    if (tcp->client_cap >= needed)
        return true;
    size_t max_c = (size_t)tcp->max_clients;
    if (needed > max_c)
        return false;
    size_t new_cap = tcp->client_cap ? tcp->client_cap : 8u;
    while (new_cap < needed) {
        if (new_cap > SIZE_MAX / 2u) {
            new_cap = needed;
            break;
        }
        new_cap *= 2u;
    }
    new_cap = X3T_MIN(new_cap, max_c);
    if (new_cap > SIZE_MAX / sizeof(x3t_tcp_client_t))
        return false;
    x3t_tcp_client_t* nc = (x3t_tcp_client_t*)realloc(tcp->clients, new_cap * sizeof(x3t_tcp_client_t));
    if (!nc)
        return false;
    tcp->clients    = nc;
    tcp->client_cap = new_cap;
    return true;
}

static void x3t_tcp_server_drop_client(x3t_tcp_transport_t* tcp, size_t idx) {
    assert(tcp && idx < tcp->client_count && "Client index out of range");

    x3t_tcp_tx_pending_reset(&tcp->clients[idx].tx_pend);
    if (tcp->clients[idx].fd >= 0) {
        close(tcp->clients[idx].fd);
        tcp->clients[idx].fd = -1;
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
    if (tcp->fd >= 0) {
        close(tcp->fd);
        tcp->fd = -1;
    }
    t->flags &= ~(X3T_DRV_FLAG_OPEN | X3T_DRV_FLAG_CONNECTED);
    t->flags |= X3T_DRV_FLAG_DROPPED;
    if (tcp->configured_bind_port == 0)
        tcp->bind_port = 0;
    if (tcp->rx_rb) {
        if (x3t_rb_capacity(tcp->rx_rb) > x3t_tcp_initial_rx_cap(t->max_payload_size)) {
            x3t_rb_destroy(tcp->rx_rb);
            tcp->rx_rb = NULL;
        } else
            x3t_rb_reset(tcp->rx_rb);
    }
}

static ssize_t x3t_tcp_server_find_client(const x3t_tcp_transport_t* tcp, const x3t_endpoint_t* ep) {
    for (size_t i = 0u; i < tcp->client_count; i++)
        if (tcp->clients[i].peer_ep.addr.ipv4.ip == ep->addr.ipv4.ip &&
            tcp->clients[i].peer_ep.addr.ipv4.port == ep->addr.ipv4.port)
            return (ssize_t)i;
    return -1;
}

static size_t x3t_tcp_server_count_ip(const x3t_tcp_transport_t* tcp, uint32_t ip_net) {
    size_t n = 0u;
    for (size_t i = 0u; i < tcp->client_count; i++)
        if (tcp->clients[i].peer_ep.addr.ipv4.ip == ip_net)
            n++;
    return n;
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

static size_t x3t_tcp_server_accept_drain(x3t_transport_t* t, x3t_result_t* out_fatal_err) {
    x3t_tcp_transport_t* tcp = x3t_tcp_cast(t);
    if (out_fatal_err)
        *out_fatal_err = X3T_OK;
    if (!(t->flags & X3T_DRV_FLAG_IS_SERVER) || tcp->fd < 0)
        return 0u;

    uint64_t now_ms = x3t_tcp_monotonic_ms();
    (void)x3t_tcp_server_evict_timeouts(t, now_ms);

    size_t accepted = 0u;
    size_t rejected = 0u;
    size_t max_reject = X3T_MAX((size_t)tcp->max_clients * 4u, 64u);

    while (tcp->client_count < (size_t)tcp->max_clients) {
        struct sockaddr_in cli_addr;
        socklen_t addrlen = sizeof(cli_addr);
        memset(&cli_addr, 0, sizeof(cli_addr));

        int cs = x3t_tcp_accept_socket(tcp->fd, &cli_addr, &addrlen);
        if (cs < 0) {
            if (errno == EAGAIN || errno == EWOULDBLOCK)
                break;
            if (errno == ECONNABORTED || errno == EPROTO)
                continue;
            if (out_fatal_err && accepted == 0u)
                *out_fatal_err = (errno == ENOMEM || errno == ENOBUFS) ? X3T_ERR_NO_MEM : X3T_ERR_IO;
            break;
        }

        if (tcp->max_per_ip > 0u &&
            x3t_tcp_server_count_ip(tcp, cli_addr.sin_addr.s_addr) >= (size_t)tcp->max_per_ip) {
            close(cs);
            rejected++;
            if (rejected >= max_reject)
                break;
            continue;
        }

        if (!x3t_tcp_ensure_clients_cap(tcp, tcp->client_count + 1u)) {
            close(cs);
            if (out_fatal_err && accepted == 0u)
                *out_fatal_err = X3T_ERR_NO_MEM;
            break;
        }

        x3t_rb_t* rb = x3t_rb_create(x3t_tcp_initial_rx_cap(t->max_payload_size));
        if (!rb) {
            close(cs);
            if (out_fatal_err && accepted == 0u)
                *out_fatal_err = X3T_ERR_NO_MEM;
            break;
        }

#if defined(SO_NOSIGPIPE)
        {
            int nosig = 1;
            (void)setsockopt(cs, SOL_SOCKET, SO_NOSIGPIPE, &nosig, sizeof(nosig));
        }
#endif
        {
            int nodelay = (t->flags & X3T_DRV_FLAG_NODELAY) ? 1 : 0;
            (void)setsockopt(cs, IPPROTO_TCP, TCP_NODELAY, &nodelay, sizeof(nodelay));
        }
        {
            int keepalive = (t->flags & X3T_DRV_FLAG_KEEPALIVE) ? 1 : 0;
            (void)setsockopt(cs, SOL_SOCKET, SO_KEEPALIVE, &keepalive, sizeof(keepalive));
        }
        if (tcp->rcvbuf_size > 0u) {
            int sz = (int)tcp->rcvbuf_size;
            (void)setsockopt(cs, SOL_SOCKET, SO_RCVBUF, &sz, sizeof(sz));
        }
        if (tcp->sndbuf_size > 0u) {
            int sz = (int)tcp->sndbuf_size;
            (void)setsockopt(cs, SOL_SOCKET, SO_SNDBUF, &sz, sizeof(sz));
        }

        x3t_tcp_client_t* c = &tcp->clients[tcp->client_count++];
        memset(c, 0, sizeof(*c));
        c->fd                     = cs;
        x3t_endpoint_set_ipv4(&c->peer_ep, cli_addr.sin_addr.s_addr, cli_addr.sin_port);
        c->rx_rb                  = rb;
        c->last_activity_ms       = now_ms;
        c->partial_frame_start_ms = 0u;
        c->poll_idx               = -1;
        c->partial_frame_active   = false;
        c->has_bad_frame          = false;

        t->flags |= X3T_DRV_FLAG_CONNECTED;
        accepted++;
    }

    return accepted;
}

static x3t_result_t x3t_tcp_wait_connect_fd(int fd, uint32_t timeout_ms) {
    short revents = 0;
    int rc = x3t_tcp_poll_single(fd, POLLOUT, timeout_ms, &revents);
    if (rc < 0)
        return X3T_ERR_IO;
    if (rc == 0)
        return X3T_ERR_WOULD_BLOCK;

    if (revents & (POLLOUT | POLLERR | POLLHUP | POLLNVAL)) {
        if (revents & POLLNVAL)
            return X3T_ERR_IO;
        int so_err = 0;
        socklen_t errlen = sizeof(so_err);
        if (getsockopt(fd, SOL_SOCKET, SO_ERROR, &so_err, &errlen) != 0 || so_err != 0)
            return X3T_ERR_IO;
        if (revents & POLLERR)
            return X3T_ERR_IO;
        if ((revents & POLLHUP) && !(revents & POLLOUT))
            return X3T_ERR_IO;
        if (revents & POLLOUT)
            return X3T_OK;
        return X3T_ERR_IO;
    }

    return X3T_ERR_WOULD_BLOCK;
}

static x3t_result_t x3t_tcp_client_complete_connect(x3t_transport_t* t, uint32_t timeout_ms) {
    x3t_tcp_transport_t* tcp = x3t_tcp_cast(t);
    if (t->flags & X3T_DRV_FLAG_CONNECTED)
        return X3T_OK;
    if (tcp->fd < 0)
        return X3T_ERR_NOT_READY;

    x3t_result_t res = x3t_tcp_wait_connect_fd(tcp->fd, timeout_ms);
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
    tcp->base.is_static        = is_static;
    tcp->fd                    = -1;
    tcp->bind_ip               = htonl(INADDR_ANY);
    tcp->bind_port             = 0u;
    tcp->configured_bind_port  = 0u;
    tcp->backlog               = (uint32_t)SOMAXCONN;
    tcp->max_clients           = X3T_TCP_DEFAULT_MAX_CLIENTS;
    tcp->rcvbuf_size           = 0u;
    tcp->sndbuf_size           = 0u;
    tcp->idle_timeout_ms       = X3T_TCP_DEFAULT_IDLE_TIMEOUT_MS;
    tcp->frame_timeout_ms      = X3T_TCP_DEFAULT_FRAME_TIMEOUT_MS;
    tcp->max_per_ip            = X3T_TCP_DEFAULT_MAX_PER_IP;
    memset(&tcp->peer_ep, 0, sizeof(tcp->peer_ep));
    memset(&tcp->tx_pend, 0, sizeof(tcp->tx_pend));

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

    x3t_tcp_transport_t* tcp = (x3t_tcp_transport_t*)calloc(1, sizeof(x3t_tcp_transport_t));
    if (!tcp)
        return X3T_ERR_NO_MEM;

    x3t_result_t rc = x3t_tcp_init_internal(tcp, config, false);
    if (rc != X3T_OK) {
        if (tcp->rx_rb)
            x3t_rb_destroy(tcp->rx_rb);
        if (tcp->base.owns_rx_pool && tcp->base.rx_pool)
            x3t_mempool_destroy(tcp->base.rx_pool);
        free(tcp);
        return rc;
    }

    *out_transport = &tcp->base;
    return X3T_OK;
}

static x3t_result_t x3t_tcp_init_static(x3t_transport_t* t, size_t storage_size, const void* config) {
    if (!t)
        return X3T_ERR_INVALID_ARG;
    if (storage_size < sizeof(x3t_tcp_transport_t))
        return X3T_ERR_NO_MEM;

    memset(t, 0, sizeof(x3t_tcp_transport_t));
    x3t_tcp_transport_t* tcp = (x3t_tcp_transport_t*)t;

    /* FIXME: init_static currently allocates internal rx_pool / rx_rb on the heap; refactor to pure zero-heap static storage later. */
    x3t_result_t rc = x3t_tcp_init_internal(tcp, config, true);
    if (rc != X3T_OK) {
        if (tcp->rx_rb) {
            x3t_rb_destroy(tcp->rx_rb);
            tcp->rx_rb = NULL;
        }
        if (tcp->base.owns_rx_pool && tcp->base.rx_pool) {
            x3t_mempool_destroy(tcp->base.rx_pool);
            tcp->base.rx_pool = NULL;
        }
        return rc;
    }
    return X3T_OK;
}

static void x3t_tcp_destroy(x3t_transport_t* t) {
    if (!t)
        return;
    x3t_tcp_transport_t* tcp = x3t_tcp_cast(t);

    if (t->flags & X3T_DRV_FLAG_OPEN)
        (void)x3t_tcp_close(t);
    x3t_tcp_tx_pending_reset(&tcp->tx_pend);
    if (tcp->clients) {
        for (size_t i = 0u; i < tcp->client_count; i++) {
            x3t_tcp_tx_pending_reset(&tcp->clients[i].tx_pend);
            if (tcp->clients[i].fd >= 0)
                close(tcp->clients[i].fd);
            if (tcp->clients[i].rx_rb)
                x3t_rb_destroy(tcp->clients[i].rx_rb);
        }
        free(tcp->clients);
        tcp->clients      = NULL;
        tcp->client_count = 0u;
        tcp->client_cap   = 0u;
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
    if (!t->is_static)
        free(tcp);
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

    if (tcp->configured_bind_port == 0)
        tcp->bind_port = 0;

    /* All sockets stay O_NONBLOCK + FD_CLOEXEC permanently; blocking waits use poll(). */
    int s = x3t_tcp_create_socket();
    if (s < 0)
        return X3T_ERR_IO;

#if defined(SO_NOSIGPIPE)
    {
        int nosig = 1;
        (void)setsockopt(s, SOL_SOCKET, SO_NOSIGPIPE, &nosig, sizeof(nosig));
    }
#endif
    {
        int nodelay = (t->flags & X3T_DRV_FLAG_NODELAY) ? 1 : 0;
        if (setsockopt(s, IPPROTO_TCP, TCP_NODELAY, &nodelay, sizeof(nodelay)) != 0) {
            close(s);
            return X3T_ERR_IO;
        }
    }
    {
        int keepalive = (t->flags & X3T_DRV_FLAG_KEEPALIVE) ? 1 : 0;
        if (setsockopt(s, SOL_SOCKET, SO_KEEPALIVE, &keepalive, sizeof(keepalive)) != 0) {
            close(s);
            return X3T_ERR_IO;
        }
    }

    if (t->flags & X3T_DRV_FLAG_REUSEADDR) {
        int raddr_opt = 1;
        if (setsockopt(s, SOL_SOCKET, SO_REUSEADDR, &raddr_opt, sizeof(raddr_opt)) != 0) {
            close(s);
            return X3T_ERR_IO;
        }
    }
#if defined(SO_REUSEPORT)
    if (t->flags & X3T_DRV_FLAG_REUSEPORT) {
        int rport_opt = 1;
        if (setsockopt(s, SOL_SOCKET, SO_REUSEPORT, &rport_opt, sizeof(rport_opt)) != 0) {
            close(s);
            return X3T_ERR_IO;
        }
    }
#endif
    if (tcp->rcvbuf_size > 0u) {
        int sz = (int)tcp->rcvbuf_size;
        if (setsockopt(s, SOL_SOCKET, SO_RCVBUF, &sz, sizeof(sz)) != 0) {
            close(s);
            return X3T_ERR_IO;
        }
    }
    if (tcp->sndbuf_size > 0u) {
        int sz = (int)tcp->sndbuf_size;
        if (setsockopt(s, SOL_SOCKET, SO_SNDBUF, &sz, sizeof(sz)) != 0) {
            close(s);
            return X3T_ERR_IO;
        }
    }

    struct sockaddr_in addr;
    memset(&addr, 0, sizeof(addr));
    addr.sin_family      = AF_INET;
    addr.sin_addr.s_addr = tcp->bind_ip;
    addr.sin_port        = tcp->bind_port;

    if (is_server) {
        if (bind(s, (struct sockaddr*)&addr, sizeof(addr)) < 0) {
            close(s);
            return X3T_ERR_IO;
        }
        int listen_backlog = (int)X3T_CLAMP(tcp->backlog, 1u, (uint32_t)INT_MAX);
        if (listen(s, listen_backlog) < 0) {
            close(s);
            return X3T_ERR_IO;
        }
        if (tcp->configured_bind_port == 0) {
            socklen_t namelen = sizeof(addr);
            if (getsockname(s, (struct sockaddr*)&addr, &namelen) == 0)
                tcp->bind_port = addr.sin_port;
        }
        x3t_tcp_tx_pending_reset(&tcp->tx_pend);
        tcp->fd           = s;
        tcp->client_count = 0u;
        tcp->rr_cursor    = 0u;
        t->flags |= X3T_DRV_FLAG_OPEN;
        t->flags &= ~(X3T_DRV_FLAG_CONNECTED | X3T_DRV_FLAG_DROPPED);
        return X3T_OK;
    } else {
        if ((tcp->bind_port != 0 || tcp->bind_ip != htonl(INADDR_ANY)) &&
            bind(s, (struct sockaddr*)&addr, sizeof(addr)) < 0) {
            close(s);
            return X3T_ERR_IO;
        }

        struct sockaddr_in raddr;
        memset(&raddr, 0, sizeof(raddr));
        raddr.sin_family      = AF_INET;
        raddr.sin_addr.s_addr = tcp->peer_ep.addr.ipv4.ip;
        raddr.sin_port        = tcp->peer_ep.addr.ipv4.port;

        bool connected_now = false;
        int rc = connect(s, (struct sockaddr*)&raddr, sizeof(raddr));
        if (rc < 0) {
            if (errno != EINPROGRESS && errno != EWOULDBLOCK && errno != EAGAIN && errno != EINTR) {
                close(s);
                return X3T_ERR_IO;
            }
            if (!(t->flags & X3T_DRV_FLAG_NONBLOCK) && t->timeout_ms != 0u) {
                x3t_result_t wres = x3t_tcp_wait_connect_fd(s, t->timeout_ms);
                if (wres != X3T_OK) {
                    close(s);
                    return wres;
                }
                connected_now = true;
            }
        } else
            connected_now = true;

        if (tcp->configured_bind_port == 0) {
            socklen_t namelen = sizeof(addr);
            if (getsockname(s, (struct sockaddr*)&addr, &namelen) == 0)
                tcp->bind_port = addr.sin_port;
        }

        x3t_tcp_tx_pending_reset(&tcp->tx_pend);
        tcp->fd = s;
        t->flags |= X3T_DRV_FLAG_OPEN;
        t->flags &= ~(X3T_DRV_FLAG_CONNECTED | X3T_DRV_FLAG_DROPPED);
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
        if (tcp->clients[i].fd >= 0) {
            close(tcp->clients[i].fd);
            tcp->clients[i].fd = -1;
        }
        if (tcp->clients[i].rx_rb) {
            x3t_rb_destroy(tcp->clients[i].rx_rb);
            tcp->clients[i].rx_rb = NULL;
        }
    }
    tcp->client_count = 0u;
    tcp->rr_cursor    = 0u;

    x3t_tcp_tx_pending_reset(&tcp->tx_pend);
    if (tcp->fd >= 0) {
        close(tcp->fd);
        tcp->fd = -1;
    }

    if (tcp->configured_bind_port == 0)
        tcp->bind_port = 0;

    if ((t->flags & X3T_DRV_FLAG_IS_SERVER) && !(t->flags & X3T_DRV_FLAG_ONE_DEST))
        memset(&tcp->peer_ep, 0, sizeof(tcp->peer_ep));

    t->flags &= ~(X3T_DRV_FLAG_OPEN | X3T_DRV_FLAG_CONNECTED | X3T_DRV_FLAG_DROPPED);
    if (tcp->rx_rb) {
        if (x3t_rb_capacity(tcp->rx_rb) > x3t_tcp_initial_rx_cap(t->max_payload_size)) {
            x3t_rb_destroy(tcp->rx_rb);
            tcp->rx_rb = NULL;
        } else
            x3t_rb_reset(tcp->rx_rb);
    }
    return X3T_OK;
}

/* ========================================================================== */
/* Options Management (with Multi-Client Rollback Consistency)                */
/* ========================================================================== */

static x3t_result_t x3t_tcp_apply_int_opt_all(x3t_tcp_transport_t* tcp,
                                              int level,
                                              int optname,
                                              int new_val,
                                              int old_val) {
    if (tcp->fd >= 0 && setsockopt(tcp->fd, level, optname, &new_val, sizeof(new_val)) != 0)
        return X3T_ERR_IO;

    for (size_t i = 0u; i < tcp->client_count; i++) {
        if (setsockopt(tcp->clients[i].fd, level, optname, &new_val, sizeof(new_val)) != 0) {
            for (size_t j = 0u; j < i; j++)
                (void)setsockopt(tcp->clients[j].fd, level, optname, &old_val, sizeof(old_val));
            if (tcp->fd >= 0)
                (void)setsockopt(tcp->fd, level, optname, &old_val, sizeof(old_val));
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
    if (old_sz <= 0 && tcp->fd >= 0) {
        int cur = 0;
        socklen_t len = sizeof(cur);
        if (getsockopt(tcp->fd, SOL_SOCKET, optname, &cur, &len) == 0 && cur > 0) {
#if defined(__linux__)
            old_sz = (cur >= 2) ? (cur / 2) : cur;
#else
            old_sz = cur;
#endif
        }
    }

    int sz = (int)new_val;
    if (tcp->fd >= 0 && setsockopt(tcp->fd, SOL_SOCKET, optname, &sz, sizeof(sz)) != 0)
        return X3T_ERR_IO;

    for (size_t i = 0u; i < tcp->client_count; i++) {
        if (setsockopt(tcp->clients[i].fd, SOL_SOCKET, optname, &sz, sizeof(sz)) != 0) {
            if (old_sz > 0) {
                for (size_t j = 0u; j < i; j++)
                    (void)setsockopt(tcp->clients[j].fd, SOL_SOCKET, optname, &old_sz, sizeof(old_sz));
                if (tcp->fd >= 0)
                    (void)setsockopt(tcp->fd, SOL_SOCKET, optname, &old_sz, sizeof(old_sz));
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
            x3t_result_t res = (effective != requested) ? X3T_OK_CLAMPED : X3T_OK;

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
            /* Underlying sockets stay permanently O_NONBLOCK; toggle logical blocking policy atomically. */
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
            bool enable = (*(uint32_t*)optval != 0u);
            if (tcp->fd >= 0) {
                int b = enable ? 1 : 0;
                if (setsockopt(tcp->fd, SOL_SOCKET, SO_REUSEADDR, &b, sizeof(b)) != 0)
                    return X3T_ERR_IO;
            }
            if (enable)
                t->flags |= X3T_DRV_FLAG_REUSEADDR;
            else
                t->flags &= ~X3T_DRV_FLAG_REUSEADDR;
            return X3T_OK;
        }

        case X3T_OPT_INET_REUSEPORT: {
#if defined(SO_REUSEPORT)
            if (optlen < sizeof(uint32_t))
                return X3T_ERR_INVALID_ARG;
            if (t->flags & X3T_DRV_FLAG_OPEN)
                return X3T_ERR_NOT_READY;
            if (*(uint32_t*)optval != 0u)
                t->flags |= X3T_DRV_FLAG_REUSEPORT;
            else
                t->flags &= ~X3T_DRV_FLAG_REUSEPORT;
            return X3T_OK;
#else
            return X3T_ERR_UNSUPPORTED;
#endif
        }

        case X3T_OPT_INET_TCP_KEEPALIVE: {
            if (optlen < sizeof(uint32_t))
                return X3T_ERR_INVALID_ARG;
            bool enable = (*(uint32_t*)optval != 0u);
            if (t->flags & X3T_DRV_FLAG_OPEN) {
                int old_b = (t->flags & X3T_DRV_FLAG_KEEPALIVE) ? 1 : 0;
                int new_b = enable ? 1 : 0;
                x3t_result_t r = x3t_tcp_apply_int_opt_all(tcp, SOL_SOCKET, SO_KEEPALIVE, new_b, old_b);
                if (r != X3T_OK)
                    return r;
            }
            if (enable)
                t->flags |= X3T_DRV_FLAG_KEEPALIVE;
            else
                t->flags &= ~X3T_DRV_FLAG_KEEPALIVE;
            return X3T_OK;
        }

        case X3T_OPT_INET_TCP_NODELAY: {
            if (optlen < sizeof(uint32_t))
                return X3T_ERR_INVALID_ARG;
            bool enable = (*(uint32_t*)optval != 0u);
            if (t->flags & X3T_DRV_FLAG_OPEN) {
                int old_b = (t->flags & X3T_DRV_FLAG_NODELAY) ? 1 : 0;
                int new_b = enable ? 1 : 0;
                x3t_result_t r = x3t_tcp_apply_int_opt_all(tcp, IPPROTO_TCP, TCP_NODELAY, new_b, old_b);
                if (r != X3T_OK)
                    return r;
            }
            if (enable)
                t->flags |= X3T_DRV_FLAG_NODELAY;
            else
                t->flags &= ~X3T_DRV_FLAG_NODELAY;
            return X3T_OK;
        }

        case X3T_OPT_INET_TCP_BACKLOG: {
            if (optlen < sizeof(uint32_t))
                return X3T_ERR_INVALID_ARG;
            if (t->flags & X3T_DRV_FLAG_OPEN)
                return X3T_ERR_NOT_READY;
            uint32_t req = *(uint32_t*)optval;
            uint32_t effective = X3T_CLAMP(req, 1u, (uint32_t)INT_MAX);
            tcp->backlog = effective;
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
            uint32_t req = *(uint32_t*)optval;
            uint32_t effective = X3T_CLAMP(req, 1u, X3T_TCP_HARD_MAX_CLIENTS);
            tcp->max_clients = effective;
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
            uint32_t req = *(uint32_t*)optval;
            uint32_t effective = X3T_MIN(req, X3T_TCP_HARD_MAX_CLIENTS);
            tcp->max_per_ip = effective;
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
                if (!enable) {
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
            if (tcp->fd < 0)
                return X3T_ERR_NOT_READY;
            int sz = 0;
            socklen_t len = sizeof(sz);
            if (getsockopt(tcp->fd, SOL_SOCKET, SO_RCVBUF, &sz, &len) != 0)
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
            if (tcp->fd < 0)
                return X3T_ERR_NOT_READY;
            int sz = 0;
            socklen_t len = sizeof(sz);
            if (getsockopt(tcp->fd, SOL_SOCKET, SO_SNDBUF, &sz, &len) != 0)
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

        case X3T_OPT_INET_SOCKET_HANDLE: {
            if (*optlen < sizeof(uintptr_t))
                return X3T_ERR_INVALID_ARG;
            *(uintptr_t*)optval = (uintptr_t)(intptr_t)tcp->fd;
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
                if (t->flags & X3T_DRV_FLAG_OPEN)
                    *(uint32_t*)optval = (t->flags & X3T_DRV_FLAG_CONNECTED) ? 1u : 0u;
                else if (t->flags & X3T_DRV_FLAG_DROPPED)
                    *(uint32_t*)optval = 0u;
                else
                    *(uint32_t*)optval = (t->flags & X3T_DRV_FLAG_ONE_DEST) ? 1u : 0u;
                *optlen = sizeof(uint32_t);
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

        case X3T_OPT_INET_REUSEPORT: {
#if defined(SO_REUSEPORT)
            if (*optlen < sizeof(uint32_t))
                return X3T_ERR_INVALID_ARG;
            *(uint32_t*)optval = (t->flags & X3T_DRV_FLAG_REUSEPORT) ? 1u : 0u;
            *optlen = sizeof(uint32_t);
            return X3T_OK;
#else
            return X3T_ERR_UNSUPPORTED;
#endif
        }

        case X3T_OPT_INET_REUSEADDR: {
            if (*optlen < sizeof(uint32_t))
                return X3T_ERR_INVALID_ARG;
            *(uint32_t*)optval = (t->flags & X3T_DRV_FLAG_REUSEADDR) ? 1u : 0u;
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

        case X3T_OPT_INET_TCP_NODELAY: {
            if (*optlen < sizeof(uint32_t))
                return X3T_ERR_INVALID_ARG;
            *(uint32_t*)optval = (t->flags & X3T_DRV_FLAG_NODELAY) ? 1u : 0u;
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
/* Endpoint-Routed Vectorized Scatter-Gather Batch Transmission               */
/* ========================================================================== */

static int x3t_tcp_send_batch(x3t_transport_t* t, const x3t_tx_msg_t* msgs, size_t count) {
    assert(t && "t was NULL!");
    if (!(t->flags & X3T_DRV_FLAG_OPEN))
        return X3T_ERR_NOT_READY;
    if (!count)
        return 0;
    assert(msgs && "msgs was NULL!");

    x3t_tcp_transport_t* tcp = x3t_tcp_cast(t);
    bool is_server = (t->flags & X3T_DRV_FLAG_IS_SERVER) != 0;
    bool nonblock  = ((t->flags & X3T_DRV_FLAG_NONBLOCK) != 0) || (t->timeout_ms == 0u);

    /* Client mode: complete pending async connect before transmitting */
    if (!is_server && !(t->flags & X3T_DRV_FLAG_CONNECTED)) {
        uint32_t conn_tmo = nonblock ? 0u : t->timeout_ms;
        x3t_result_t cr = x3t_tcp_client_complete_connect(t, conn_tmo);
        if (cr != X3T_OK)
            return (int)cr;
    }

    /* Server mode: evict stale peers and drain pending inbound connections if none accepted yet */
    if (is_server) {
        (void)x3t_tcp_server_evict_timeouts(t, x3t_tcp_monotonic_ms());
        if (tcp->client_count == 0u) {
            x3t_result_t acc_err = X3T_OK;
            (void)x3t_tcp_server_accept_drain(t, &acc_err);
            if (acc_err != X3T_OK && tcp->client_count == 0u)
                return (int)acc_err;
        }
    }

    int send_flags = 0;
#if defined(MSG_NOSIGNAL)
    send_flags |= MSG_NOSIGNAL;
#endif
#if defined(MSG_DONTWAIT)
    send_flags |= MSG_DONTWAIT;
#endif

#if defined(IOV_MAX)
    const size_t max_iov = (size_t)IOV_MAX;
#elif defined(UIO_MAXIOV)
    const size_t max_iov = (size_t)UIO_MAXIOV;
#else
    const size_t max_iov = 1024u;
#endif

    size_t limit = X3T_MIN(count, (size_t)INT_MAX);
    uint32_t tx_stall_ms = x3t_tcp_tx_stall_timeout_ms(tcp);
    int sent_count = 0;

    for (size_t i = 0u; i < limit; i++) {
        const x3t_tx_msg_t* msg = &msgs[i];

        size_t total_payload = 0u;
        if (x3t_sockdrv_calc_tx_len(msg, (size_t)t->max_payload_size, &total_payload) != X3T_OK)
            return (sent_count > 0) ? sent_count : X3T_ERR_INVALID_ARG;

        /* Resolve destination socket and pending TX buffer */
        int target_fd = -1;
        ssize_t target_client_idx = -1;
        x3t_tcp_tx_pending_t* target_pend = NULL;

        if (!is_server) {
            if (!(t->flags & X3T_DRV_FLAG_OPEN) || tcp->fd < 0)
                return (sent_count > 0) ? sent_count : X3T_ERR_NOT_READY;
            target_fd   = tcp->fd;
            target_pend = &tcp->tx_pend;
        } else {
            if (msg->dst.type == X3T_EP_IPV4) {
                target_client_idx = x3t_tcp_server_find_client(tcp, &msg->dst);
                if (target_client_idx < 0 && tcp->client_count < (size_t)tcp->max_clients) {
                    (void)x3t_tcp_server_accept_drain(t, NULL);
                    target_client_idx = x3t_tcp_server_find_client(tcp, &msg->dst);
                }
                if (target_client_idx < 0)
                    return (sent_count > 0) ? sent_count : X3T_ERR_NOT_READY;
                target_fd   = tcp->clients[target_client_idx].fd;
                target_pend = &tcp->clients[target_client_idx].tx_pend;
            } else if (msg->dst.type == X3T_EP_NONE) {
                if (t->flags & X3T_DRV_FLAG_ONE_DEST) {
                    target_client_idx = x3t_tcp_server_find_client(tcp, &tcp->peer_ep);
                    if (target_client_idx < 0 && tcp->client_count < (size_t)tcp->max_clients) {
                        (void)x3t_tcp_server_accept_drain(t, NULL);
                        target_client_idx = x3t_tcp_server_find_client(tcp, &tcp->peer_ep);
                    }
                    if (target_client_idx < 0)
                        return (sent_count > 0) ? sent_count : X3T_ERR_NOT_READY;
                    target_fd   = tcp->clients[target_client_idx].fd;
                    target_pend = &tcp->clients[target_client_idx].tx_pend;
                } else if (tcp->client_count == 1u) {
                    target_client_idx = 0;
                    target_fd         = tcp->clients[0].fd;
                    target_pend       = &tcp->clients[0].tx_pend;
                } else if (tcp->client_count == 0u)
                    return (sent_count > 0)
                               ? sent_count
                               : ((t->flags & X3T_DRV_FLAG_NONBLOCK) ? X3T_ERR_WOULD_BLOCK : X3T_ERR_NOT_READY);
                else
                    return (sent_count > 0) ? sent_count : X3T_ERR_INVALID_ARG;
            } else
                return (sent_count > 0) ? sent_count : X3T_ERR_UNSUPPORTED;
        }

        /* Count non-empty payload segments and validate against IOV_MAX before TLS alloc */
        size_t non_empty_count = 0u;
        for (size_t k = 0u; k < msg->iov_count; k++)
            if (msg->iov[k].iov_len > 0u)
                non_empty_count++;
        if (non_empty_count > max_iov - 1u || non_empty_count > (size_t)INT_MAX - 1u)
            return (sent_count > 0) ? sent_count : X3T_ERR_INVALID_ARG;

        uint64_t now_ms = x3t_tcp_monotonic_ms();
        bool has_frame_deadline = (!nonblock && t->timeout_ms != (uint32_t)-1);
        uint64_t frame_deadline = has_frame_deadline ? (now_ms + (uint64_t)t->timeout_ms) : 0u;

        /* Flush any previously queued partial-frame tail for this peer first */
        if (target_pend->buf) {
            x3t_result_t fr;
            if (nonblock)
                fr = x3t_tcp_tx_pending_flush(target_fd, target_pend, tx_stall_ms, now_ms, NULL);
            else
                fr = x3t_tcp_tx_pending_flush_blocking(target_fd, target_pend, frame_deadline, has_frame_deadline);

            if (fr == X3T_ERR_WOULD_BLOCK)
                return (sent_count > 0) ? sent_count : X3T_ERR_WOULD_BLOCK;
            if (fr != X3T_OK) {
                if (is_server)
                    x3t_tcp_server_drop_client(tcp, (size_t)target_client_idx);
                else
                    x3t_tcp_drop_client_mode(t);
                return (sent_count > 0) ? sent_count : X3T_ERR_IO;
            }
        }

        size_t total_iovs = non_empty_count + 1u;
        struct iovec* p_iov = x3t_sockdrv_get_thread_iov(total_iovs);
        if (!p_iov)
            return (sent_count > 0) ? sent_count : X3T_ERR_NO_MEM;

        x3t_tcp_frame_hdr_t hdr;
        hdr.magic = htonl(X3T_TCP_MAGIC);
        hdr.len   = htonl((uint32_t)total_payload);

        p_iov[0].iov_base = &hdr;
        p_iov[0].iov_len  = sizeof(hdr);

        size_t out_k = 1u;
        for (size_t k = 0u; k < msg->iov_count; k++) {
            if (msg->iov[k].iov_len > 0u) {
                p_iov[out_k].iov_base = (void*)(uintptr_t)msg->iov[k].iov_base;
                p_iov[out_k].iov_len  = msg->iov[k].iov_len;
                out_k++;
            }
        }

        size_t total_to_send = sizeof(hdr) + total_payload;
        size_t total_sent_for_msg = 0u;
        size_t iov_off = 0u;
        bool fatal_peer_err = false;
        bool oom_fallback_active = false;
        uint64_t oom_fallback_deadline = 0u;

        while (total_sent_for_msg < total_to_send) {
            while (iov_off < total_iovs && p_iov[iov_off].iov_len == 0u)
                iov_off++;
            size_t chunk_iovs = total_iovs - iov_off;

            struct msghdr mh;
            memset(&mh, 0, sizeof(mh));
            mh.msg_iov = &p_iov[iov_off];
#if defined(__linux__)
            mh.msg_iovlen = chunk_iovs;
#else
            mh.msg_iovlen = (int)chunk_iovs;
#endif

            ssize_t rc;
            do {
                rc = sendmsg(target_fd, &mh, send_flags);
            } while (rc < 0 && errno == EINTR);

            if (rc == 0) {
                fatal_peer_err = true;
                break;
            }

            if (rc < 0) {
                int err = errno;
                if (err == EAGAIN || err == EWOULDBLOCK) {
                    if (total_sent_for_msg == 0u) {
                        if (nonblock)
                            return (sent_count > 0) ? sent_count : X3T_ERR_WOULD_BLOCK;
                        uint32_t rem = x3t_tcp_remaining_ms(frame_deadline, has_frame_deadline);
                        if (has_frame_deadline && rem == 0u)
                            return (sent_count > 0) ? sent_count : X3T_ERR_WOULD_BLOCK;
                        short rev = 0;
                        int prc = x3t_tcp_poll_single(target_fd, POLLOUT, rem, &rev);
                        if (prc == 0)
                            return (sent_count > 0) ? sent_count : X3T_ERR_WOULD_BLOCK;
                        if (prc < 0 || (rev & (POLLERR | POLLHUP | POLLNVAL))) {
                            fatal_peer_err = true;
                            break;
                        }
                        continue;
                    }

                    /* Partial frame already on wire */
                    if (nonblock) {
                        if (!oom_fallback_active) {
                            size_t rem_bytes = total_to_send - total_sent_for_msg;
                            if (x3t_tcp_tx_pending_save_iov(target_pend,
                                                            p_iov,
                                                            iov_off,
                                                            total_iovs,
                                                            rem_bytes,
                                                            x3t_tcp_monotonic_ms()))
                                break; /* Remaining tail queued asynchronously; never block! */

                            /* OOM fallback: bounded short flush, NEVER infinite poll(-1) */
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
                        short rev = 0;
                        int prc = x3t_tcp_poll_single(target_fd, POLLOUT, rem, &rev);
                        if (prc <= 0 || (rev & (POLLERR | POLLHUP | POLLNVAL))) {
                            fatal_peer_err = true;
                            break;
                        }
                        continue;
                    }

                    /* Blocking mode mid-frame: wait up to cumulative frame deadline */
                    uint32_t rem = x3t_tcp_remaining_ms(frame_deadline, has_frame_deadline);
                    if (has_frame_deadline && rem == 0u) {
                        fatal_peer_err = true;
                        break;
                    }
                    short rev = 0;
                    int prc = x3t_tcp_poll_single(target_fd, POLLOUT, rem, &rev);
                    if (prc <= 0 || (rev & (POLLERR | POLLHUP | POLLNVAL))) {
                        fatal_peer_err = true;
                        break;
                    }
                    continue;
                }

                /* Fatal peer/socket error (EPIPE, ECONNRESET, ETIMEDOUT, etc.) */
                fatal_peer_err = true;
                break;
            }

            total_sent_for_msg += (size_t)rc;
            if (total_sent_for_msg < total_to_send) {
                size_t rem = (size_t)rc;
                while (iov_off < total_iovs && rem > 0u) {
                    if (p_iov[iov_off].iov_len <= rem) {
                        rem -= p_iov[iov_off].iov_len;
                        p_iov[iov_off].iov_len = 0u;
                        iov_off++;
                    } else {
                        p_iov[iov_off].iov_base = (char*)p_iov[iov_off].iov_base + rem;
                        p_iov[iov_off].iov_len -= rem;
                        rem = 0u;
                    }
                }
            }
        }

        if (fatal_peer_err) {
            /* Fault isolation: drop ONLY the broken client, NEVER the server listener */
            if (is_server)
                x3t_tcp_server_drop_client(tcp, (size_t)target_client_idx);
            else
                x3t_tcp_drop_client_mode(t);
            return (sent_count > 0) ? sent_count : X3T_ERR_IO;
        }

        if (is_server)
            tcp->clients[target_client_idx].last_activity_ms = x3t_tcp_monotonic_ms();
        sent_count++;
    }

    return sent_count;
}

/* ========================================================================== */
/* Batch Reception with Fair Round-Robin Stream Boundary Extraction           */
/* ========================================================================== */

static int x3t_tcp_recv_batch_client(x3t_transport_t* t, x3t_rx_msg_t* msgs, size_t max_count) {
    x3t_tcp_transport_t* tcp = x3t_tcp_cast(t);
    bool nonblock = ((t->flags & X3T_DRV_FLAG_NONBLOCK) != 0) || (t->timeout_ms == 0u);
    bool has_deadline = (!nonblock && t->timeout_ms != (uint32_t)-1);
    uint64_t deadline = has_deadline ? (x3t_tcp_monotonic_ms() + (uint64_t)t->timeout_ms) : 0u;

    if (!(t->flags & X3T_DRV_FLAG_CONNECTED)) {
        uint32_t conn_tmo = nonblock ? 0u : x3t_tcp_remaining_ms(deadline, has_deadline);
        x3t_result_t cr = x3t_tcp_client_complete_connect(t, conn_tmo);
        if (cr != X3T_OK)
            return (int)cr;
    }

    if (tcp->fd < 0 || !tcp->rx_rb)
        return X3T_ERR_NOT_READY;

    uint32_t tx_stall_ms = x3t_tcp_tx_stall_timeout_ms(tcp);
    int recv_count = 0;

    while ((size_t)recv_count < max_count) {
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

        /* Flush pending TX tail opportunistically before polling */
        if (tcp->tx_pend.buf) {
            x3t_result_t fr = x3t_tcp_tx_pending_flush(tcp->fd, &tcp->tx_pend, tx_stall_ms,
                                                       x3t_tcp_monotonic_ms(), NULL);
            if (fr == X3T_ERR_IO) {
                x3t_tcp_drop_client_mode(t);
                return (recv_count > 0) ? recv_count : X3T_ERR_IO;
            }
        }

        short ev = tcp->tx_pend.buf ? (short)(POLLIN | POLLOUT) : (short)POLLIN;
        short rev = 0;

        /* Never block once at least one frame has been extracted; check deadline BEFORE poll */
        if (recv_count > 0) {
            int prc = x3t_tcp_poll_single(tcp->fd, ev, 0u, &rev);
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

            int prc = x3t_tcp_poll_single(tcp->fd, ev, wait_ms, &rev);
            if (prc < 0) {
                x3t_tcp_drop_client_mode(t);
                return X3T_ERR_IO;
            }
            if (prc == 0) {
                if (tcp->tx_pend.buf) {
                    x3t_result_t fr = x3t_tcp_tx_pending_flush(tcp->fd, &tcp->tx_pend, tx_stall_ms,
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
            int prc = x3t_tcp_poll_single(tcp->fd, ev, 0u, &rev);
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
            x3t_result_t fr = x3t_tcp_tx_pending_flush(tcp->fd, &tcp->tx_pend, tx_stall_ms,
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

        int rrc = x3t_tcp_recv_into_rb(tcp->fd, &tcp->rx_rb, t->max_payload_size);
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

        /* Fatal socket error (ECONNRESET, EPIPE, ETIMEDOUT, etc.) */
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

    /* Drop any clients whose bad frame was deferred at the end of a prior batch */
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
                    /* Preserve already-extracted messages without leaking buffers */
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

static int x3t_tcp_recv_batch_server(x3t_transport_t* t, x3t_rx_msg_t* msgs, size_t max_count) {
    x3t_tcp_transport_t* tcp = x3t_tcp_cast(t);
    bool nonblock = ((t->flags & X3T_DRV_FLAG_NONBLOCK) != 0) || (t->timeout_ms == 0u);
    bool has_deadline = (!nonblock && t->timeout_ms != (uint32_t)-1);
    uint64_t deadline = has_deadline ? (x3t_tcp_monotonic_ms() + (uint64_t)t->timeout_ms) : 0u;
    uint32_t tx_stall_ms = x3t_tcp_tx_stall_timeout_ms(tcp);

    int recv_count = 0;
    bool saw_eof = false;
    bool saw_io_err = false;

    /* Evict timed-out clients and drain queued inbound connections non-blockingly */
    {
        x3t_result_t acc_err = X3T_OK;
        (void)x3t_tcp_server_accept_drain(t, &acc_err);
        if (acc_err != X3T_OK && tcp->client_count == 0u)
            return (int)acc_err;
    }

    while ((size_t)recv_count < max_count) {
        /* 1. Round-robin extract any buffered frames */
        bool oom = false;
        bool dropped_io = false;
        x3t_tcp_server_extract_rr(t, msgs, max_count, &recv_count, &oom, &dropped_io);
        if (dropped_io)
            saw_io_err = true;
        if (oom)
            return (recv_count > 0) ? recv_count : X3T_ERR_NO_MEM;
        if ((size_t)recv_count >= max_count)
            break;
        if (recv_count == 0 && tcp->client_count == 0u && saw_io_err)
            return X3T_ERR_IO;

        uint64_t now_ms = x3t_tcp_monotonic_ms();
        (void)x3t_tcp_server_evict_timeouts(t, now_ms);

        /* 2. Check deadline BEFORE polling (prevent post-deadline poll(0) in trickle loops) */
        uint32_t caller_wait = 0u;
        if (recv_count == 0 && !nonblock) {
            if (has_deadline && now_ms >= deadline)
                return X3T_ERR_WOULD_BLOCK;
            caller_wait = x3t_tcp_remaining_ms(deadline, has_deadline);
        }

        /* 3. Build compact poll set: listener (if capacity remains) + non-bad-frame clients */
        bool poll_listener = (tcp->client_count < (size_t)tcp->max_clients) && (tcp->fd >= 0);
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
            tcp->pollfds[p].fd      = tcp->fd;
            tcp->pollfds[p].events  = POLLIN;
            tcp->pollfds[p].revents = 0;
            p++;
        }
        for (size_t i = 0u; i < tcp->client_count; i++) {
            if (tcp->clients[i].has_bad_frame) {
                tcp->clients[i].poll_idx = -1;
                continue;
            }
            short ev = tcp->clients[i].tx_pend.buf ? (short)(POLLIN | POLLOUT) : (short)POLLIN;
            tcp->clients[i].poll_idx = (ptrdiff_t)p;
            tcp->pollfds[p].fd       = tcp->clients[i].fd;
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

        int prc = x3t_tcp_poll_fds(tcp->pollfds, (nfds_t)p, wait_ms);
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

        /* 4. Service ready clients in reverse order so client drops preserve lower indices */
        now_ms = x3t_tcp_monotonic_ms();
        bool any_progress = false;
        bool any_tx_progress = false;
        bool mem_err = false;
        size_t orig_count = tcp->client_count;
        for (size_t rev_i = orig_count; rev_i > 0u; rev_i--) {
            size_t i = rev_i - 1u;
            ptrdiff_t pidx = tcp->clients[i].poll_idx;
            if (pidx < 0)
                continue;

            short re = tcp->pollfds[pidx].revents;
            if (!(re & (POLLIN | POLLOUT | POLLERR | POLLHUP | POLLNVAL)))
                continue;
            if (re & POLLNVAL) {
                x3t_tcp_server_drop_client(tcp, i);
                saw_io_err = true;
                any_progress = true;
                continue;
            }

            if ((re & POLLOUT) && tcp->clients[i].tx_pend.buf) {
                bool tx_prog = false;
                x3t_result_t fr = x3t_tcp_tx_pending_flush(tcp->clients[i].fd,
                                                           &tcp->clients[i].tx_pend,
                                                           tx_stall_ms,
                                                           now_ms,
                                                           &tx_prog);
                if (fr == X3T_ERR_IO) {
                    x3t_tcp_server_drop_client(tcp, i);
                    saw_io_err = true;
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

            int rrc = x3t_tcp_recv_into_rb(tcp->clients[i].fd,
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
                saw_eof = true;
                any_progress = true;
            } else if (rrc == X3T_ERR_WOULD_BLOCK) {
                /* Spurious readiness or full buffer with complete frame */
            } else if (rrc == X3T_ERR_NO_MEM)
                mem_err = true;
            else {
                x3t_tcp_server_drop_client(tcp, i);
                saw_io_err = true;
                any_progress = true;
            }
        }

        /* 5. Unconditionally check listener errors regardless of client_count to avoid 100% CPU spin */
        if (poll_listener && (tcp->pollfds[0].revents & (POLLERR | POLLHUP | POLLNVAL)))
            return (recv_count > 0) ? recv_count : X3T_ERR_IO;

        /* 6. Drain newly arriving connections on listener */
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

        /* 7. If all clients dropped and no messages extracted, propagate EOF / IO error */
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
    if (!(t->flags & X3T_DRV_FLAG_OPEN))
        return X3T_ERR_NOT_READY;
    x3t_tcp_transport_t* tcp = x3t_tcp_cast(t);

    /* Client Mode */
    if (!(t->flags & X3T_DRV_FLAG_IS_SERVER)) {
        if (tcp->rx_rb && x3t_tcp_inspect_rb(tcp->rx_rb, t->max_payload_size, NULL) != X3T_RB_NEED_MORE)
            return X3T_OK;
        if (!(t->flags & X3T_DRV_FLAG_CONNECTED))
            return x3t_tcp_client_complete_connect(t, timeout_ms);
        if (tcp->fd < 0)
            return X3T_ERR_NOT_READY;

        bool has_deadline = (timeout_ms != 0u && timeout_ms != (uint32_t)-1);
        uint64_t deadline = has_deadline ? (x3t_tcp_monotonic_ms() + (uint64_t)timeout_ms) : 0u;
        uint32_t tx_stall_ms = x3t_tcp_tx_stall_timeout_ms(tcp);

        while (1) {
            uint64_t now_ms = x3t_tcp_monotonic_ms();
            if (has_deadline && now_ms >= deadline)
                return X3T_ERR_WOULD_BLOCK;

            short ev = tcp->tx_pend.buf ? (short)(POLLIN | POLLOUT) : (short)POLLIN;
            uint32_t caller_wait = (timeout_ms == 0u) ? 0u : x3t_tcp_remaining_ms(deadline, has_deadline);
            uint32_t step_wait = caller_wait;
            if (tcp->tx_pend.buf && tx_stall_ms > 0u) {
                uint64_t elapsed = (now_ms >= tcp->tx_pend.start_ms) ? (now_ms - tcp->tx_pend.start_ms) : 0u;
                uint64_t rem = (elapsed >= (uint64_t)tx_stall_ms) ? 0u : ((uint64_t)tx_stall_ms - elapsed);
                uint32_t tx_wait = (uint32_t)X3T_MIN(rem, (uint64_t)0xFFFFFFFEu);
                step_wait = x3t_tcp_min_timeout(caller_wait, tx_wait);
            }

            short revents = 0;
            int rc = x3t_tcp_poll_single(tcp->fd, ev, step_wait, &revents);
            if (rc < 0)
                return X3T_ERR_IO;
            if (rc == 0) {
                if (tcp->tx_pend.buf) {
                    x3t_result_t fr = x3t_tcp_tx_pending_flush(tcp->fd, &tcp->tx_pend, tx_stall_ms,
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
                x3t_result_t fr = x3t_tcp_tx_pending_flush(tcp->fd, &tcp->tx_pend, tx_stall_ms,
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

    /* Server Mode */
    if (tcp->fd < 0 && tcp->client_count == 0u)
        return X3T_ERR_NOT_READY;

    (void)x3t_tcp_server_evict_timeouts(t, x3t_tcp_monotonic_ms());

    /* Step 1: Check all connected clients' ring buffers for complete frame or bad header */
    for (size_t i = 0u; i < tcp->client_count; i++)
        if (tcp->clients[i].has_bad_frame ||
            x3t_tcp_inspect_rb(tcp->clients[i].rx_rb, t->max_payload_size, NULL) != X3T_RB_NEED_MORE)
            return X3T_OK;

    bool has_deadline = (timeout_ms != 0u && timeout_ms != (uint32_t)-1);
    uint64_t deadline = has_deadline ? (x3t_tcp_monotonic_ms() + (uint64_t)timeout_ms) : 0u;
    uint32_t tx_stall_ms = x3t_tcp_tx_stall_timeout_ms(tcp);

    while (1) {
        uint64_t now_ms = x3t_tcp_monotonic_ms();
        (void)x3t_tcp_server_evict_timeouts(t, now_ms);

        if (has_deadline && now_ms >= deadline)
            return X3T_ERR_WOULD_BLOCK;

        bool poll_listener = (tcp->client_count < (size_t)tcp->max_clients) && (tcp->fd >= 0);
        size_t max_nfds = (poll_listener ? 1u : 0u) + tcp->client_count;
        if (max_nfds == 0u)
            return X3T_ERR_NOT_READY;
        if (!x3t_tcp_ensure_pollfds(tcp, max_nfds))
            return X3T_ERR_NO_MEM;

        size_t p = 0u;
        if (poll_listener) {
            tcp->pollfds[p].fd      = tcp->fd;
            tcp->pollfds[p].events  = POLLIN;
            tcp->pollfds[p].revents = 0;
            p++;
        }
        for (size_t i = 0u; i < tcp->client_count; i++) {
            if (tcp->clients[i].has_bad_frame) {
                tcp->clients[i].poll_idx = -1;
                continue;
            }
            short ev = tcp->clients[i].tx_pend.buf ? (short)(POLLIN | POLLOUT) : (short)POLLIN;
            tcp->clients[i].poll_idx = (ptrdiff_t)p;
            tcp->pollfds[p].fd       = tcp->clients[i].fd;
            tcp->pollfds[p].events   = ev;
            tcp->pollfds[p].revents  = 0;
            p++;
        }

        if (p == 0u)
            return X3T_ERR_NOT_READY;

        uint32_t caller_wait = (timeout_ms == 0u) ? 0u : x3t_tcp_remaining_ms(deadline, has_deadline);
        uint32_t next_evict_ms = x3t_tcp_server_next_timeout_ms(tcp, now_ms);
        uint32_t step_wait = x3t_tcp_min_timeout(caller_wait, next_evict_ms);

        int rc = x3t_tcp_poll_fds(tcp->pollfds, (nfds_t)p, step_wait);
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
            short re = tcp->pollfds[pidx].revents;
            if (re & (POLLIN | POLLERR | POLLHUP | POLLNVAL))
                any_ready = true;
            if ((re & POLLOUT) && !(re & (POLLERR | POLLHUP | POLLNVAL)) && tcp->clients[i].tx_pend.buf) {
                bool tx_prog = false;
                x3t_result_t fr = x3t_tcp_tx_pending_flush(tcp->clients[i].fd,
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

        /* Transient accept abort or TX-only flush: loop until deadline */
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

#endif /* !defined(_WIN32) */

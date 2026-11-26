/**
 * @file transport_unix.c
 * @brief POSIX / Linux / Unix (BSD sockets UDP) implementation of the x3t transport API.
 */

#if !defined(_WIN32)

#ifndef _GNU_SOURCE
#define _GNU_SOURCE
#endif
#include <sys/types.h>
#include <sys/socket.h>
#include <netinet/in.h>
#include <arpa/inet.h>
#include <poll.h>
#include <unistd.h>
#include <fcntl.h>
#include <errno.h>
#include <time.h>
#include <limits.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <assert.h>

#include "transport.h"
#include "transport_unix.h"
#include "inetsockopt.h"
#include "x3t_mempool.h"
#include "sockdrvcommon.h"

#define X3T_UDP_MIN_PAYLOAD     1u
#define X3T_UDP_MAX_PAYLOAD     65507u  /**< 65535 - 20 (IPv4 header) - 8 (UDP header) */
#define X3T_UDP_DEFAULT_MTU     1472u   /**< 1500 (Ethernet MTU) - 20 - 8 */
#define X3T_UDP_DEFAULT_BATCH   64u

/**
 * @enum x3t_driver_flag
 * @brief Internal driver state bit flags.
 */
enum {
    X3T_DRV_FLAG_OPEN       = (1 << 0), /**< Socket channel is open. */
    X3T_DRV_FLAG_NONBLOCK   = (1 << 1), /**< Non-blocking socket mode. */
    X3T_DRV_FLAG_REUSEADDR  = (1 << 2), /**< SO_REUSEADDR enabled. */
    X3T_DRV_FLAG_ONE_DEST   = (1 << 3), /**< Single destination mode enabled. */
    X3T_DRV_FLAG_REUSEPORT  = (1 << 4), /**< SO_REUSEPORT enabled. */
    X3T_DRV_FLAG_BROADCAST  = (1 << 5)  /**< SO_BROADCAST enabled. */
};

/**
 * @struct x3t_udp_transport
 * @brief Internal state structure for Unix UDP transport driver.
 */
typedef struct x3t_udp_transport {
    x3t_transport_t base;                 /**< Base transport struct (offset 0). */
    int             fd;                   /**< POSIX socket file descriptor (-1 when closed). */
    uint32_t        bind_ip;              /**< Local bind IPv4 address (network byte order). */
    uint16_t        bind_port;            /**< Local bind port (network byte order). */
    uint16_t        configured_bind_port; /**< Configured local bind port (for ephemeral reset). */
    uint32_t        rcvbuf_size;          /**< Cached SO_RCVBUF size in bytes (0 = OS default). */
    uint32_t        sndbuf_size;          /**< Cached SO_SNDBUF size in bytes (0 = OS default). */
    x3t_endpoint_t  one_dst;              /**< Destination endpoint when X3T_DRV_FLAG_ONE_DEST is set. */
} x3t_udp_transport_t;

#if defined(__STDC_VERSION__) && (__STDC_VERSION__ >= 201112L)
_Static_assert(sizeof(x3t_udp_transport_t) <= 512u,
               "x3t_udp_transport_t must stay compact (<= 512 bytes)");
#endif

static inline x3t_udp_transport_t* x3t_udp_cast(x3t_transport_t* t) {
    assert(t && t->ops == &x3t_transport_udp_ops && "Transport must be UDP instance (contract violation)");
    return (x3t_udp_transport_t*)t;
}

static inline const x3t_udp_transport_t* x3t_udp_cast_const(const x3t_transport_t* t) {
    assert(t && t->ops == &x3t_transport_udp_ops && "Transport must be UDP instance (contract violation)");
    return (const x3t_udp_transport_t*)t;
}

/* Forward declarations */
static x3t_result_t x3t_udp_close(x3t_transport_t* t);
static x3t_result_t x3t_udp_poll(x3t_transport_t* t, uint32_t timeout_ms);
static int64_t x3t_udp_monotonic_ms(void);

/* ========================================================================== */
/* Capabilities Query                                                         */
/* ========================================================================== */

static void x3t_udp_get_caps(const x3t_transport_t* t, x3t_transport_caps_t* out_caps) {
    assert(t && "t must not be NULL (contract violation)");
    assert(out_caps && "out_caps must not be NULL (contract violation)");
    if (!t || !out_caps)
        return;
    (void)x3t_udp_cast_const(t);

    out_caps->max_payload_size = t->max_payload_size;
    out_caps->max_batch_size   = t->max_batch_size;
    out_caps->flags            = X3T_CAP_MULTI_CLIENT | X3T_CAP_BROADCAST;
}

/* ========================================================================== */
/* Lifecycle Management                                                       */
/* ========================================================================== */

static x3t_result_t x3t_udp_init_internal(x3t_udp_transport_t* u, const void* config, bool is_static) {
    u->base.ops              = &x3t_transport_udp_ops;
    u->base.flags            = 0;
    u->base.max_payload_size = X3T_UDP_DEFAULT_MTU;
    u->base.max_batch_size   = X3T_UDP_DEFAULT_BATCH;
    u->base.timeout_ms       = (uint32_t)-1;
    u->base.is_static        = is_static;
    u->fd                    = -1;
    u->bind_ip               = htonl(INADDR_ANY);
    u->bind_port             = 0;
    u->configured_bind_port  = 0;
    u->rcvbuf_size           = 0;
    u->sndbuf_size           = 0;

    if (config) {
        const x3t_inet_udp_config_t* cfg = (const x3t_inet_udp_config_t*)config;
        if (cfg->bind_ip && cfg->bind_ip[0] != '\0') {
            struct in_addr in;
            if (inet_pton(AF_INET, cfg->bind_ip, &in) != 1)
                return X3T_ERR_INVALID_ARG;
            u->bind_ip = in.s_addr;
        }
        u->bind_port = htons(cfg->bind_port);
        u->configured_bind_port = u->bind_port;
        if (cfg->initial_mtu > 0u)
            u->base.max_payload_size = X3T_MIN(cfg->initial_mtu, (uint32_t)X3T_UDP_MAX_PAYLOAD);
        if (cfg->non_blocking)
            u->base.flags |= X3T_DRV_FLAG_NONBLOCK;
    }

    /* FIXME: init_static currently allocates internal rx_pool / rx_rb on the heap; refactor to pure zero-heap static storage later. */
    u->base.rx_pool = x3t_mempool_create(u->base.max_payload_size, (size_t)u->base.max_batch_size * 4u, X3T_MEMPOOL_CACHE_ALIGNED);
    if (!u->base.rx_pool) {
        u->base.owns_rx_pool = false;
        return X3T_ERR_NO_MEM;
    }
    u->base.owns_rx_pool = true;
    return X3T_OK;
}

static x3t_result_t x3t_udp_create(x3t_transport_t** out_transport, const void* config) {
    if (!out_transport)
        return X3T_ERR_INVALID_ARG;

    x3t_udp_transport_t* u = (x3t_udp_transport_t*)calloc(1, sizeof(x3t_udp_transport_t));
    if (!u)
        return X3T_ERR_NO_MEM;

    x3t_result_t res = x3t_udp_init_internal(u, config, false);
    if (res != X3T_OK) {
        if (u->base.owns_rx_pool && u->base.rx_pool) {
            x3t_mempool_destroy(u->base.rx_pool);
            u->base.rx_pool = NULL;
        }
        free(u);
        return res;
    }

    *out_transport = &u->base;
    return X3T_OK;
}

static x3t_result_t x3t_udp_init_static(x3t_transport_t* storage, size_t storage_size, const void* config) {
    if (!storage)
        return X3T_ERR_INVALID_ARG;
    if (storage_size < sizeof(x3t_udp_transport_t))
        return X3T_ERR_NO_MEM;

    memset(storage, 0, sizeof(x3t_udp_transport_t));
    x3t_udp_transport_t* u = (x3t_udp_transport_t*)storage;

    /* FIXME: init_static currently allocates internal rx_pool / rx_rb on the heap; refactor to pure zero-heap static storage later. */
    x3t_result_t res = x3t_udp_init_internal(u, config, true);
    if (res != X3T_OK) {
        if (u->base.owns_rx_pool && u->base.rx_pool) {
            x3t_mempool_destroy(u->base.rx_pool);
            u->base.rx_pool = NULL;
        }
        return res;
    }

    return X3T_OK;
}

static void x3t_udp_destroy(x3t_transport_t* t) {
    if (!t)
        return;
    x3t_udp_transport_t* u = x3t_udp_cast(t);

    if (u->base.flags & X3T_DRV_FLAG_OPEN)
        x3t_udp_close(t);

    if (u->base.owns_rx_pool && u->base.rx_pool) {
        x3t_mempool_destroy(u->base.rx_pool);
        u->base.rx_pool = NULL;
    }

    bool was_static = u->base.is_static;
    if (!was_static)
        free(u);
}

static x3t_result_t x3t_udp_open(x3t_transport_t* t) {
    if (!t)
        return X3T_ERR_INVALID_ARG;
    x3t_udp_transport_t* u = x3t_udp_cast(t);
    if (u->base.flags & X3T_DRV_FLAG_OPEN)
        return X3T_OK;

#ifdef SOCK_CLOEXEC
    int s = socket(AF_INET, SOCK_DGRAM | SOCK_CLOEXEC, 0);
#else
    int s = socket(AF_INET, SOCK_DGRAM, 0);
#endif
    if (s < 0)
        return X3T_ERR_IO;
#ifndef SOCK_CLOEXEC
    {
        int fd_flags = fcntl(s, F_GETFD, 0);
        if (fd_flags >= 0)
            fcntl(s, F_SETFD, fd_flags | FD_CLOEXEC);
    }
#endif

    /* Prevent IP-level packet fragmentation (DF = 1) */
#if defined(IP_MTU_DISCOVER) && defined(IP_PMTUDISC_DO)
    int df = IP_PMTUDISC_DO;
    setsockopt(s, IPPROTO_IP, IP_MTU_DISCOVER, &df, sizeof(df));
#elif defined(IP_DONTFRAG)
    int df = 1;
    setsockopt(s, IPPROTO_IP, IP_DONTFRAG, &df, sizeof(df));
#endif

    if (u->base.flags & X3T_DRV_FLAG_REUSEADDR) {
        int on = 1;
        if (setsockopt(s, SOL_SOCKET, SO_REUSEADDR, &on, sizeof(on)) != 0) {
            close(s);
            return X3T_ERR_IO;
        }
    }

#if defined(SO_REUSEPORT)
    if (u->base.flags & X3T_DRV_FLAG_REUSEPORT) {
        int on = 1;
        if (setsockopt(s, SOL_SOCKET, SO_REUSEPORT, &on, sizeof(on)) != 0) {
            close(s);
            return X3T_ERR_IO;
        }
    }
#endif

    if (u->base.flags & X3T_DRV_FLAG_BROADCAST) {
        int on = 1;
        if (setsockopt(s, SOL_SOCKET, SO_BROADCAST, &on, sizeof(on)) != 0) {
            close(s);
            return X3T_ERR_IO;
        }
    }

    if (u->rcvbuf_size > 0u) {
        int sz = (int)u->rcvbuf_size;
        if (setsockopt(s, SOL_SOCKET, SO_RCVBUF, &sz, sizeof(sz)) != 0) {
            close(s);
            return X3T_ERR_IO;
        }
    }

    if (u->sndbuf_size > 0u) {
        int sz = (int)u->sndbuf_size;
        if (setsockopt(s, SOL_SOCKET, SO_SNDBUF, &sz, sizeof(sz)) != 0) {
            close(s);
            return X3T_ERR_IO;
        }
    }

    if (u->base.flags & X3T_DRV_FLAG_NONBLOCK) {
        int flags = fcntl(s, F_GETFL, 0);
        if (flags < 0 || fcntl(s, F_SETFL, flags | O_NONBLOCK) < 0) {
            close(s);
            return X3T_ERR_IO;
        }
    }

    /* If ephemeral port (0) was configured, ensure bind_port is 0 before binding */
    if (u->configured_bind_port == 0)
        u->bind_port = 0;

    struct sockaddr_in addr;
    memset(&addr, 0, sizeof(addr));
    addr.sin_family      = AF_INET;
    addr.sin_addr.s_addr = u->bind_ip;
    addr.sin_port        = u->bind_port;

    if (bind(s, (struct sockaddr*)&addr, sizeof(addr)) < 0) {
        close(s);
        return X3T_ERR_IO;
    }

    /* If ephemeral port (0) was configured, query the OS-assigned ephemeral port */
    if (u->configured_bind_port == 0) {
        socklen_t namelen = sizeof(addr);
        if (getsockname(s, (struct sockaddr*)&addr, &namelen) == 0)
            u->bind_port = addr.sin_port;
    }

    /* If one-destination mode is configured, connect socket to the peer */
    if ((u->base.flags & X3T_DRV_FLAG_ONE_DEST) && u->one_dst.type == X3T_EP_IPV4) {
        struct sockaddr_in raddr;
        memset(&raddr, 0, sizeof(raddr));
        raddr.sin_family      = AF_INET;
        raddr.sin_addr.s_addr = u->one_dst.addr.ipv4.ip;
        raddr.sin_port        = u->one_dst.addr.ipv4.port;
        if (connect(s, (struct sockaddr*)&raddr, sizeof(raddr)) < 0) {
            close(s);
            if (u->configured_bind_port == 0)
                u->bind_port = 0;
            return X3T_ERR_IO;
        }
    }

    u->fd     = s;
    u->base.flags |= X3T_DRV_FLAG_OPEN;
    return X3T_OK;
}

static x3t_result_t x3t_udp_close(x3t_transport_t* t) {
    if (!t)
        return X3T_ERR_INVALID_ARG;
    x3t_udp_transport_t* u = x3t_udp_cast(t);
    if (!(u->base.flags & X3T_DRV_FLAG_OPEN))
        return X3T_OK;

    if (u->fd >= 0) {
        close(u->fd);
        u->fd = -1;
    }
    if (u->configured_bind_port == 0)
        u->bind_port = 0;
    u->base.flags &= ~X3T_DRV_FLAG_OPEN;
    return X3T_OK;
}


/* ========================================================================== */
/* Options Management                                                         */
/* ========================================================================== */

static x3t_result_t x3t_udp_set_opt(x3t_transport_t* t, uint32_t opt, void* optval, size_t optlen) {
    if (!t || !optval)
        return X3T_ERR_INVALID_ARG;
    x3t_udp_transport_t* u = x3t_udp_cast(t);

    switch (opt) {
        case X3T_OPT_MAX_PAYLOAD_SIZE: {
            if (optlen < sizeof(uint32_t))
                return X3T_ERR_INVALID_ARG;
            if (t->flags & X3T_DRV_FLAG_OPEN)
                return X3T_ERR_NOT_READY;
            uint32_t requested = *(uint32_t*)optval;
            uint32_t clamped_mtu = requested;
            x3t_result_t res = X3T_OK;

            if (requested > X3T_UDP_MAX_PAYLOAD) {
                clamped_mtu = X3T_UDP_MAX_PAYLOAD;
                res = X3T_OK_CLAMPED;
            } else if (requested < X3T_UDP_MIN_PAYLOAD) {
                clamped_mtu = X3T_UDP_MIN_PAYLOAD;
                res = X3T_OK_CLAMPED;
            }

            if (!t->owns_rx_pool && t->rx_pool) {
                if (x3t_mempool_chunk_size(t->rx_pool) < (size_t)clamped_mtu)
                    return X3T_ERR_INVALID_ARG;
            } else if (t->owns_rx_pool) {
                if (!t->rx_pool || clamped_mtu != t->max_payload_size) {
                    x3t_mempool_t* new_pool = x3t_mempool_create(clamped_mtu, (size_t)t->max_batch_size * 4u, X3T_MEMPOOL_CACHE_ALIGNED);
                    if (!new_pool)
                        return X3T_ERR_NO_MEM;
                    if (t->rx_pool)
                        x3t_mempool_destroy(t->rx_pool);
                    t->rx_pool = new_pool;
                }
            }

            t->max_payload_size = clamped_mtu;
            if (res == X3T_OK_CLAMPED)
                *(uint32_t*)optval = clamped_mtu;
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
                if (custom_pool != t->rx_pool) {
                    if (t->owns_rx_pool && t->rx_pool)
                        x3t_mempool_destroy(t->rx_pool);
                    t->rx_pool = custom_pool;
                    t->owns_rx_pool = false;
                }
            } else {
                x3t_mempool_t* new_pool = x3t_mempool_create(t->max_payload_size, (size_t)t->max_batch_size * 4u, X3T_MEMPOOL_CACHE_ALIGNED);
                if (!new_pool)
                    return X3T_ERR_NO_MEM;
                if (t->owns_rx_pool && t->rx_pool)
                    x3t_mempool_destroy(t->rx_pool);
                t->rx_pool = new_pool;
                t->owns_rx_pool = true;
            }
            return X3T_OK;
        }

        case X3T_OPT_INET_REUSEPORT: {
#if defined(SO_REUSEPORT)
            if (optlen < sizeof(uint32_t))
                return X3T_ERR_INVALID_ARG;
            if (t->flags & X3T_DRV_FLAG_OPEN)
                return X3T_ERR_NOT_READY;
            uint32_t val = *(uint32_t*)optval;
            if (val)
                t->flags |= X3T_DRV_FLAG_REUSEPORT;
            else
                t->flags &= ~X3T_DRV_FLAG_REUSEPORT;
            return X3T_OK;
#else
            return X3T_ERR_UNSUPPORTED;
#endif
        }

        case X3T_OPT_RCVBUF_SIZE: {
            if (optlen < sizeof(uint32_t))
                return X3T_ERR_INVALID_ARG;
            uint32_t val = *(uint32_t*)optval;
            if (val > (uint32_t)INT_MAX)
                return X3T_ERR_INVALID_ARG;
            if (u->fd >= 0) {
                int sz = (int)val;
                if (setsockopt(u->fd, SOL_SOCKET, SO_RCVBUF, &sz, sizeof(sz)) != 0)
                    return X3T_ERR_IO;
            }
            u->rcvbuf_size = val;
            return X3T_OK;
        }

        case X3T_OPT_SNDBUF_SIZE: {
            if (optlen < sizeof(uint32_t))
                return X3T_ERR_INVALID_ARG;
            uint32_t val = *(uint32_t*)optval;
            if (val > (uint32_t)INT_MAX)
                return X3T_ERR_INVALID_ARG;
            if (u->fd >= 0) {
                int sz = (int)val;
                if (setsockopt(u->fd, SOL_SOCKET, SO_SNDBUF, &sz, sizeof(sz)) != 0)
                    return X3T_ERR_IO;
            }
            u->sndbuf_size = val;
            return X3T_OK;
        }

        case X3T_OPT_NONBLOCKING: {
            if (optlen < sizeof(uint32_t))
                return X3T_ERR_INVALID_ARG;
            uint32_t nb = *(uint32_t*)optval;
            if (u->fd >= 0) {
                int flags = fcntl(u->fd, F_GETFL, 0);
                if (flags < 0)
                    return X3T_ERR_IO;
                if (nb)
                    flags |= O_NONBLOCK;
                else
                    flags &= ~O_NONBLOCK;
                if (fcntl(u->fd, F_SETFL, flags) < 0)
                    return X3T_ERR_IO;
            }
            if (nb)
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

        case X3T_OPT_BROADCAST: {
            if (optlen < sizeof(uint32_t))
                return X3T_ERR_INVALID_ARG;
            uint32_t val = *(uint32_t*)optval;
            if (u->fd >= 0) {
                int on = val ? 1 : 0;
                if (setsockopt(u->fd, SOL_SOCKET, SO_BROADCAST, &on, sizeof(on)) != 0)
                    return X3T_ERR_IO;
            }
            if (val)
                t->flags |= X3T_DRV_FLAG_BROADCAST;
            else
                t->flags &= ~X3T_DRV_FLAG_BROADCAST;
            return X3T_OK;
        }

        case X3T_OPT_INET_REUSEADDR: {
            if (optlen < sizeof(uint32_t))
                return X3T_ERR_INVALID_ARG;
            uint32_t val = *(uint32_t*)optval;
            if (u->fd >= 0) {
                int on = val ? 1 : 0;
                if (setsockopt(u->fd, SOL_SOCKET, SO_REUSEADDR, &on, sizeof(on)) != 0)
                    return X3T_ERR_IO;
            }
            if (val)
                t->flags |= X3T_DRV_FLAG_REUSEADDR;
            else
                t->flags &= ~X3T_DRV_FLAG_REUSEADDR;
            return X3T_OK;
        }

        case X3T_OPT_INET_BIND_PORT: {
            if (optlen < sizeof(uint16_t))
                return X3T_ERR_INVALID_ARG;
            if (t->flags & X3T_DRV_FLAG_OPEN)
                return X3T_ERR_NOT_READY;
            u->bind_port = htons(*(uint16_t*)optval);
            u->configured_bind_port = u->bind_port;
            return X3T_OK;
        }

        case X3T_OPT_INET_BIND_IP: {
            if (optlen < sizeof(uint32_t))
                return X3T_ERR_INVALID_ARG;
            if (t->flags & X3T_DRV_FLAG_OPEN)
                return X3T_ERR_NOT_READY;
            u->bind_ip = *(uint32_t*)optval;
            return X3T_OK;
        }

        case X3T_OPT_USE_ONE_DESTINATION: {
            if (optlen == sizeof(uint32_t)) {
                uint32_t enable = *(uint32_t*)optval;
                if (!enable) {
                    if ((t->flags & X3T_DRV_FLAG_ONE_DEST) && u->fd >= 0) {
                        struct sockaddr_in unspec;
                        memset(&unspec, 0, sizeof(unspec));
                        unspec.sin_family = AF_UNSPEC;
                        connect(u->fd, (struct sockaddr*)&unspec, sizeof(unspec));
                    }
                    t->flags &= ~X3T_DRV_FLAG_ONE_DEST;
                    memset(&u->one_dst, 0, sizeof(u->one_dst));
                    return X3T_OK;
                }
                return X3T_ERR_INVALID_ARG;
            }

            if (optlen < sizeof(x3t_endpoint_t))
                return X3T_ERR_INVALID_ARG;
            const x3t_endpoint_t* ep = (const x3t_endpoint_t*)optval;

            if (ep->type == X3T_EP_NONE) {
                if ((t->flags & X3T_DRV_FLAG_ONE_DEST) && u->fd >= 0) {
                    struct sockaddr_in unspec;
                    memset(&unspec, 0, sizeof(unspec));
                    unspec.sin_family = AF_UNSPEC;
                    connect(u->fd, (struct sockaddr*)&unspec, sizeof(unspec));
                }
                t->flags &= ~X3T_DRV_FLAG_ONE_DEST;
                memset(&u->one_dst, 0, sizeof(u->one_dst));
                return X3T_OK;
            }

            if (ep->type != X3T_EP_IPV4)
                return X3T_ERR_UNSUPPORTED;

            if ((t->flags & X3T_DRV_FLAG_OPEN) && u->fd >= 0) {
                struct sockaddr_in raddr;
                memset(&raddr, 0, sizeof(raddr));
                raddr.sin_family      = AF_INET;
                raddr.sin_addr.s_addr = ep->addr.ipv4.ip;
                raddr.sin_port        = ep->addr.ipv4.port;
                if (connect(u->fd, (struct sockaddr*)&raddr, sizeof(raddr)) < 0)
                    return X3T_ERR_IO;
            }

            x3t_endpoint_set_ipv4(&u->one_dst, ep->addr.ipv4.ip, ep->addr.ipv4.port);
            t->flags |= X3T_DRV_FLAG_ONE_DEST;
            return X3T_OK;
        }

        default:
            return X3T_ERR_UNSUPPORTED;
    }
}

static x3t_result_t x3t_udp_get_opt(const x3t_transport_t* t, uint32_t opt, void* optval, size_t* optlen) {
    if (!t || !optval || !optlen)
        return X3T_ERR_INVALID_ARG;
    const x3t_udp_transport_t* u = x3t_udp_cast_const(t);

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
            if (u->fd < 0) {
                if (u->rcvbuf_size == 0u)
                    return X3T_ERR_NOT_READY;
                *(uint32_t*)optval = u->rcvbuf_size;
                *optlen = sizeof(uint32_t);
                return X3T_OK;
            }
            int sz = 0;
            socklen_t len = sizeof(sz);
            if (getsockopt(u->fd, SOL_SOCKET, SO_RCVBUF, &sz, &len) != 0)
                return X3T_ERR_IO;
            *(uint32_t*)optval = (sz > 0) ? (uint32_t)sz : 0u;
            *optlen = sizeof(uint32_t);
            return X3T_OK;
        }

        case X3T_OPT_SNDBUF_SIZE: {
            if (*optlen < sizeof(uint32_t))
                return X3T_ERR_INVALID_ARG;
            if (u->fd < 0) {
                if (u->sndbuf_size == 0u)
                    return X3T_ERR_NOT_READY;
                *(uint32_t*)optval = u->sndbuf_size;
                *optlen = sizeof(uint32_t);
                return X3T_OK;
            }
            int sz = 0;
            socklen_t len = sizeof(sz);
            if (getsockopt(u->fd, SOL_SOCKET, SO_SNDBUF, &sz, &len) != 0)
                return X3T_ERR_IO;
            *(uint32_t*)optval = (sz > 0) ? (uint32_t)sz : 0u;
            *optlen = sizeof(uint32_t);
            return X3T_OK;
        }

        case X3T_OPT_NONBLOCKING: {
            if (*optlen < sizeof(uint32_t))
                return X3T_ERR_INVALID_ARG;
            *(uint32_t*)optval = (t->flags & X3T_DRV_FLAG_NONBLOCK) ? 1 : 0;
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
            *(uintptr_t*)optval = (uintptr_t)u->fd;
            *optlen = sizeof(uintptr_t);
            return X3T_OK;
        }

        case X3T_OPT_INET_BIND_PORT: {
            if (*optlen < sizeof(uint16_t))
                return X3T_ERR_INVALID_ARG;
            *(uint16_t*)optval = ntohs(u->bind_port);
            *optlen = sizeof(uint16_t);
            return X3T_OK;
        }

        case X3T_OPT_INET_BIND_IP: {
            if (*optlen < sizeof(uint32_t))
                return X3T_ERR_INVALID_ARG;
            *(uint32_t*)optval = u->bind_ip;
            *optlen = sizeof(uint32_t);
            return X3T_OK;
        }

        case X3T_OPT_USE_ONE_DESTINATION: {
            if (*optlen >= sizeof(x3t_endpoint_t)) {
                *(x3t_endpoint_t*)optval = u->one_dst;
                *optlen = sizeof(x3t_endpoint_t);
                return (t->flags & X3T_DRV_FLAG_ONE_DEST) ? X3T_OK : X3T_ERR_NOT_READY;
            } else if (*optlen >= sizeof(uint32_t)) {
                *(uint32_t*)optval = (t->flags & X3T_DRV_FLAG_ONE_DEST) ? 1 : 0;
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

        case X3T_OPT_BROADCAST: {
            if (*optlen < sizeof(uint32_t))
                return X3T_ERR_INVALID_ARG;
            *(uint32_t*)optval = (t->flags & X3T_DRV_FLAG_BROADCAST) ? 1 : 0;
            *optlen = sizeof(uint32_t);
            return X3T_OK;
        }

        case X3T_OPT_INET_REUSEADDR: {
            if (*optlen < sizeof(uint32_t))
                return X3T_ERR_INVALID_ARG;
            *(uint32_t*)optval = (t->flags & X3T_DRV_FLAG_REUSEADDR) ? 1 : 0;
            *optlen = sizeof(uint32_t);
            return X3T_OK;
        }

        case X3T_OPT_INET_RSS_INFO: {
            x3t_inet_rss_info_t rss;
            x3t_result_t res = x3t_sockdrv_query_rss_info(u->bind_ip, &rss);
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
/* Vectorized Scatter-Gather Batch Transmission                               */
/* ========================================================================== */

static int x3t_udp_send_batch(x3t_transport_t* t, const x3t_tx_msg_t* msgs, size_t count) {
    assert(t && "t must not be NULL (contract violation)");
    if (!t)
        return X3T_ERR_INVALID_ARG;
    x3t_udp_transport_t* u = x3t_udp_cast(t);
    if (!(t->flags & X3T_DRV_FLAG_OPEN) || u->fd < 0)
        return X3T_ERR_NOT_READY;
    if (!count)
        return 0;
    assert(msgs && "msgs must not be NULL (contract violation)");
    if (!msgs)
        return X3T_ERR_INVALID_ARG;

#if defined(__linux__)
    if (count > 1u) {
        size_t batch_size = X3T_MIN(count, (size_t)X3T_UDP_DEFAULT_BATCH);
        size_t total_iov_count = 0;
        bool can_use_mmsg = true;

        for (size_t i = 0; i < batch_size; i++) {
            const x3t_tx_msg_t* msg = &msgs[i];
            size_t payload_len = 0;
            if (x3t_sockdrv_calc_tx_len(msg, t->max_payload_size, &payload_len) != X3T_OK ||
                payload_len == 0u || msg->iov_count == 0u) {
                can_use_mmsg = false;
                break;
            }
            if (!(t->flags & X3T_DRV_FLAG_ONE_DEST) && msg->dst.type != X3T_EP_IPV4) {
                can_use_mmsg = false;
                break;
            }
            for (size_t k = 0; k < msg->iov_count; k++) {
                if (msg->iov[k].iov_len == 0u) {
                    can_use_mmsg = false;
                    break;
                }
            }
            if (!can_use_mmsg)
                break;
#ifdef IOV_MAX
            if (msg->iov_count > (size_t)IOV_MAX) {
                can_use_mmsg = false;
                break;
            }
#endif
            if (msg->iov_count > (size_t)INT_MAX ||
                msg->iov_count > SIZE_MAX - total_iov_count) {
                can_use_mmsg = false;
                break;
            }
            total_iov_count += msg->iov_count;
        }

        if (can_use_mmsg && total_iov_count > 0u) {
            struct iovec* batch_iov = x3t_sockdrv_get_thread_iov(total_iov_count);
            if (batch_iov) {
                struct mmsghdr msgvec[X3T_UDP_DEFAULT_BATCH];
                struct sockaddr_in dst_addrs[X3T_UDP_DEFAULT_BATCH];
                size_t iov_offset = 0;

                for (size_t i = 0; i < batch_size; i++) {
                    const x3t_tx_msg_t* msg = &msgs[i];
                    struct iovec* cur_iov = &batch_iov[iov_offset];
                    for (size_t k = 0; k < msg->iov_count; k++) {
                        cur_iov[k].iov_base = (void*)msg->iov[k].iov_base;
                        cur_iov[k].iov_len  = msg->iov[k].iov_len;
                    }
                    iov_offset += msg->iov_count;

                    memset(&msgvec[i], 0, sizeof(msgvec[i]));
                    msgvec[i].msg_hdr.msg_iov    = cur_iov;
                    msgvec[i].msg_hdr.msg_iovlen = msg->iov_count;

                    if (t->flags & X3T_DRV_FLAG_ONE_DEST) {
                        msgvec[i].msg_hdr.msg_name    = NULL;
                        msgvec[i].msg_hdr.msg_namelen = 0;
                    } else {
                        memset(&dst_addrs[i], 0, sizeof(dst_addrs[i]));
                        dst_addrs[i].sin_family      = AF_INET;
                        dst_addrs[i].sin_addr.s_addr = msg->dst.addr.ipv4.ip;
                        dst_addrs[i].sin_port        = msg->dst.addr.ipv4.port;
                        msgvec[i].msg_hdr.msg_name    = &dst_addrs[i];
                        msgvec[i].msg_hdr.msg_namelen = sizeof(dst_addrs[i]);
                    }
                }

                int sent;
                do {
                    sent = sendmmsg(u->fd, msgvec, (unsigned int)batch_size, 0);
                } while (sent < 0 && errno == EINTR);
                if (sent > 0)
                    return sent;
                if (sent < 0 && (errno == EAGAIN || errno == EWOULDBLOCK))
                    return X3T_ERR_WOULD_BLOCK;
            }
        }
    }
#endif

    int sent_count = 0;

    for (size_t i = 0; i < count; i++) {
        if (sent_count == INT_MAX)
            break;
        const x3t_tx_msg_t* msg = &msgs[i];

        size_t payload_len = 0;
        if (x3t_sockdrv_calc_tx_len(msg, t->max_payload_size, &payload_len) != X3T_OK) {
            if (sent_count == 0)
                return X3T_ERR_INVALID_ARG;
            break;
        }

        if (!(t->flags & X3T_DRV_FLAG_ONE_DEST) && msg->dst.type != X3T_EP_IPV4) {
            if (sent_count == 0)
                return X3T_ERR_INVALID_ARG;
            break;
        }

        struct sockaddr_in dst_addr;
        struct msghdr hdr;
        memset(&hdr, 0, sizeof(hdr));

        if (payload_len > 0u) {
            size_t non_empty_iov = 0;
            for (size_t k = 0; k < msg->iov_count; k++) {
                if (msg->iov[k].iov_len > 0u)
                    non_empty_iov++;
            }
#ifdef IOV_MAX
            if (non_empty_iov > (size_t)IOV_MAX) {
                if (sent_count == 0)
                    return X3T_ERR_INVALID_ARG;
                break;
            }
#endif
            if (non_empty_iov > (size_t)INT_MAX) {
                if (sent_count == 0)
                    return X3T_ERR_INVALID_ARG;
                break;
            }
            struct iovec* p_iov = x3t_sockdrv_get_thread_iov(non_empty_iov);
            if (!p_iov) {
                if (sent_count == 0)
                    return X3T_ERR_NO_MEM;
                break;
            }

            size_t out_idx = 0;
            for (size_t k = 0; k < msg->iov_count; k++) {
                if (msg->iov[k].iov_len == 0u)
                    continue;
                p_iov[out_idx].iov_base = (void*)msg->iov[k].iov_base;
                p_iov[out_idx].iov_len  = msg->iov[k].iov_len;
                out_idx++;
            }

            hdr.msg_iov    = p_iov;
            hdr.msg_iovlen = out_idx;
        } else {
            /* Support 0-byte datagrams */
            hdr.msg_iov    = NULL;
            hdr.msg_iovlen = 0;
        }

        if (t->flags & X3T_DRV_FLAG_ONE_DEST) {
            /* Fast path: Connected UDP socket, no per-packet destination address overhead */
            hdr.msg_name       = NULL;
            hdr.msg_namelen    = 0;
        } else {
            memset(&dst_addr, 0, sizeof(dst_addr));
            dst_addr.sin_family      = AF_INET;
            dst_addr.sin_addr.s_addr = msg->dst.addr.ipv4.ip;
            dst_addr.sin_port        = msg->dst.addr.ipv4.port;
            hdr.msg_name       = &dst_addr;
            hdr.msg_namelen    = sizeof(dst_addr);
        }

        ssize_t rc;
        do {
            rc = sendmsg(u->fd, &hdr, 0);
        } while (rc < 0 && errno == EINTR);

        if (rc < 0) {
            if (errno == EAGAIN || errno == EWOULDBLOCK) {
                if (sent_count == 0)
                    return X3T_ERR_WOULD_BLOCK;
                break;
            }
            if (sent_count == 0)
                return X3T_ERR_IO;
            break;
        }

        sent_count++;
    }

    return sent_count;
}

/* ========================================================================== */
/* Batch Reception with Driver-Allocated Memory                               */
/* ========================================================================== */

#if defined(__linux__)
static int x3t_udp_recvmmsg_once(x3t_transport_t* t, x3t_udp_transport_t* u,
                                 x3t_rx_msg_t* msgs, size_t max_count,
                                 size_t rx_buf_size, int flags) {
    struct mmsghdr msgvec[X3T_UDP_DEFAULT_BATCH];
    struct sockaddr_in src_addrs[X3T_UDP_DEFAULT_BATCH];
    struct iovec iovs[X3T_UDP_DEFAULT_BATCH];
    void* bufs[X3T_UDP_DEFAULT_BATCH];
    size_t batch_size = X3T_MIN(max_count, X3T_COUNT(bufs));
    size_t allocated_count = 0;

    for (size_t i = 0; i < batch_size; i++) {
        bufs[i] = x3t_mempool_alloc(t->rx_pool);
        if (!bufs[i])
            break;
        allocated_count++;

        iovs[i].iov_base = bufs[i];
        iovs[i].iov_len  = rx_buf_size;

        memset(&msgvec[i], 0, sizeof(msgvec[i]));
        memset(&src_addrs[i], 0, sizeof(src_addrs[i]));
        msgvec[i].msg_hdr.msg_iov     = &iovs[i];
        msgvec[i].msg_hdr.msg_iovlen  = 1;
        msgvec[i].msg_hdr.msg_name    = &src_addrs[i];
        msgvec[i].msg_hdr.msg_namelen = sizeof(src_addrs[i]);
    }

    if (allocated_count == 0u)
        return X3T_ERR_NO_MEM;

    int num_recvd;
    do {
        num_recvd = recvmmsg(u->fd, msgvec, (unsigned int)allocated_count, flags, NULL);
    } while (num_recvd < 0 && errno == EINTR);

    if (num_recvd > 0) {
        for (size_t i = (size_t)num_recvd; i < allocated_count; i++)
            x3t_mempool_free(t->rx_pool, bufs[i]);

        for (int i = 0; i < num_recvd; i++) {
            x3t_rx_msg_t* rx_msg = &msgs[i];
            if (t->flags & X3T_DRV_FLAG_ONE_DEST)
                x3t_endpoint_set_ipv4(&rx_msg->src, u->one_dst.addr.ipv4.ip, u->one_dst.addr.ipv4.port);
            else
                x3t_endpoint_set_ipv4(&rx_msg->src, src_addrs[i].sin_addr.s_addr, src_addrs[i].sin_port);
            rx_msg->payload     = bufs[i];
            rx_msg->len         = (size_t)msgvec[i].msg_len;
            rx_msg->driver_priv = bufs[i];
        }
        return num_recvd;
    }

    int saved_err = errno;
    for (size_t i = 0; i < allocated_count; i++)
        x3t_mempool_free(t->rx_pool, bufs[i]);

    if (num_recvd < 0 && (saved_err == EAGAIN || saved_err == EWOULDBLOCK))
        return X3T_ERR_WOULD_BLOCK;
    if (num_recvd < 0 && saved_err == ENOSYS)
        return 0; /* Caller falls back to recvfrom */
    return X3T_ERR_IO;
}
#endif

static int x3t_udp_recv_batch(x3t_transport_t* t, x3t_rx_msg_t* msgs, size_t max_count) {
    assert(t && "t must not be NULL (contract violation)");
    if (!t)
        return X3T_ERR_INVALID_ARG;
    x3t_udp_transport_t* u = x3t_udp_cast(t);
    if (!(t->flags & X3T_DRV_FLAG_OPEN) || u->fd < 0)
        return X3T_ERR_NOT_READY;
    if (!max_count)
        return 0;
    assert(msgs && "msgs must not be NULL (contract violation)");
    if (!msgs)
        return X3T_ERR_INVALID_ARG;

    size_t rx_buf_size = t->max_payload_size;
    if (t->rx_pool && x3t_mempool_chunk_size(t->rx_pool) < rx_buf_size)
        return X3T_ERR_INVALID_ARG;

    bool is_nonblock = (t->flags & X3T_DRV_FLAG_NONBLOCK) != 0;
    bool has_finite_timeout = (!is_nonblock && t->timeout_ms != (uint32_t)-1);
    int64_t deadline_ms = 0;
    if (has_finite_timeout && t->timeout_ms > 0u)
        deadline_ms = x3t_udp_monotonic_ms() + (int64_t)t->timeout_ms;

    /* For finite blocking timeouts, poll then issue MSG_DONTWAIT reads in a deadline
     * loop so a spurious POLLIN (e.g. kernel dropping a bad UDP checksum) can never
     * hang indefinitely in a blocking recv call. */
    if (has_finite_timeout) {
        for (;;) {
            if (t->timeout_ms > 0u) {
                int64_t now_ms = x3t_udp_monotonic_ms();
                if (now_ms >= deadline_ms)
                    return X3T_ERR_WOULD_BLOCK;
                int64_t rem = deadline_ms - now_ms;
                uint32_t wait_ms = (uint32_t)X3T_MIN(rem, (int64_t)(UINT32_MAX - 1u));
                x3t_result_t pres = x3t_udp_poll(t, wait_ms);
                if (pres != X3T_OK)
                    return (int)pres;
            }

#if defined(__linux__)
            if (max_count > 1u && t->rx_pool) {
                int rrc = x3t_udp_recvmmsg_once(t, u, msgs, max_count, rx_buf_size, MSG_DONTWAIT);
                if (rrc > 0)
                    return rrc;
                if (rrc == X3T_ERR_WOULD_BLOCK) {
                    if (t->timeout_ms == 0u)
                        return X3T_ERR_WOULD_BLOCK;
                    continue;
                }
                if (rrc != 0)
                    return rrc;
            }
#endif

            void* buf = t->rx_pool ? x3t_mempool_alloc(t->rx_pool) : malloc(rx_buf_size);
            if (!buf)
                return X3T_ERR_NO_MEM;

            struct sockaddr_in src_addr;
            socklen_t addr_len = sizeof(src_addr);
            memset(&src_addr, 0, sizeof(src_addr));

            ssize_t rc;
            do {
                addr_len = sizeof(src_addr);
                rc = recvfrom(u->fd, buf, rx_buf_size, MSG_DONTWAIT,
                              (struct sockaddr*)&src_addr, &addr_len);
            } while (rc < 0 && errno == EINTR);

            if (rc < 0) {
                int saved_err = errno;
                if (t->rx_pool)
                    x3t_mempool_free(t->rx_pool, buf);
                else
                    free(buf);

                if (saved_err == EAGAIN || saved_err == EWOULDBLOCK) {
                    if (t->timeout_ms == 0u)
                        return X3T_ERR_WOULD_BLOCK;
                    continue;
                }
                return X3T_ERR_IO;
            }

            if (t->flags & X3T_DRV_FLAG_ONE_DEST)
                x3t_endpoint_set_ipv4(&msgs[0].src, u->one_dst.addr.ipv4.ip, u->one_dst.addr.ipv4.port);
            else
                x3t_endpoint_set_ipv4(&msgs[0].src, src_addr.sin_addr.s_addr, src_addr.sin_port);
            msgs[0].payload     = buf;
            msgs[0].len         = (size_t)rc;
            msgs[0].driver_priv = buf;

            /* Drain any additional ready datagrams non-blockingly */
            int recv_count = 1;
            while ((size_t)recv_count < max_count && recv_count < INT_MAX) {
                void* extra_buf = t->rx_pool ? x3t_mempool_alloc(t->rx_pool) : malloc(rx_buf_size);
                if (!extra_buf)
                    break;

                memset(&src_addr, 0, sizeof(src_addr));
                do {
                    addr_len = sizeof(src_addr);
                    rc = recvfrom(u->fd, extra_buf, rx_buf_size, MSG_DONTWAIT,
                                  (struct sockaddr*)&src_addr, &addr_len);
                } while (rc < 0 && errno == EINTR);

                if (rc < 0) {
                    if (t->rx_pool)
                        x3t_mempool_free(t->rx_pool, extra_buf);
                    else
                        free(extra_buf);
                    break;
                }

                x3t_rx_msg_t* rx_msg = &msgs[recv_count];
                if (t->flags & X3T_DRV_FLAG_ONE_DEST)
                    x3t_endpoint_set_ipv4(&rx_msg->src, u->one_dst.addr.ipv4.ip, u->one_dst.addr.ipv4.port);
                else
                    x3t_endpoint_set_ipv4(&rx_msg->src, src_addr.sin_addr.s_addr, src_addr.sin_port);
                rx_msg->payload     = extra_buf;
                rx_msg->len         = (size_t)rc;
                rx_msg->driver_priv = extra_buf;
                recv_count++;
            }
            return recv_count;
        }
    }

#if defined(__linux__)
    if (max_count > 1u && t->rx_pool) {
        int mmsg_flags = is_nonblock ? MSG_DONTWAIT : MSG_WAITFORONE;
        int rrc = x3t_udp_recvmmsg_once(t, u, msgs, max_count, rx_buf_size, mmsg_flags);
        if (rrc > 0)
            return rrc;
        if (rrc != 0)
            return rrc;
    }
#endif

    int recv_count = 0;

    while ((size_t)recv_count < max_count && recv_count < INT_MAX) {
        void* buf = t->rx_pool ? x3t_mempool_alloc(t->rx_pool) : malloc(rx_buf_size);
        if (!buf) {
            if (recv_count == 0)
                return X3T_ERR_NO_MEM;
            break;
        }

        struct sockaddr_in src_addr;
        socklen_t addr_len = sizeof(src_addr);
        memset(&src_addr, 0, sizeof(src_addr));

        int flags = (is_nonblock || recv_count > 0) ? MSG_DONTWAIT : 0;

        ssize_t rc;
        do {
            addr_len = sizeof(src_addr);
            rc = recvfrom(
                u->fd,
                buf,
                rx_buf_size,
                flags,
                (struct sockaddr*)&src_addr,
                &addr_len
            );
        } while (rc < 0 && errno == EINTR);

        if (rc < 0) {
            int saved_err = errno;
            if (t->rx_pool)
                x3t_mempool_free(t->rx_pool, buf);
            else
                free(buf);

            if (saved_err == EAGAIN || saved_err == EWOULDBLOCK) {
                if (recv_count == 0)
                    return X3T_ERR_WOULD_BLOCK;
                break;
            }
            if (recv_count == 0)
                return X3T_ERR_IO;
            break;
        }

        x3t_rx_msg_t* rx_msg = &msgs[recv_count];
        if (t->flags & X3T_DRV_FLAG_ONE_DEST)
            x3t_endpoint_set_ipv4(&rx_msg->src, u->one_dst.addr.ipv4.ip, u->one_dst.addr.ipv4.port);
        else
            x3t_endpoint_set_ipv4(&rx_msg->src, src_addr.sin_addr.s_addr, src_addr.sin_port);
        rx_msg->payload     = buf;
        rx_msg->len         = (size_t)rc;
        rx_msg->driver_priv = buf;

        recv_count++;
    }

    return recv_count;
}

/* ========================================================================== */
/* I/O Multiplexing (Poll)                                                    */
/* ========================================================================== */

static int64_t x3t_udp_monotonic_ms(void) {
    struct timespec ts;
    memset(&ts, 0, sizeof(ts));
    if (clock_gettime(CLOCK_MONOTONIC, &ts) != 0)
        return 0;
    return (int64_t)ts.tv_sec * 1000LL + (int64_t)(ts.tv_nsec / 1000000L);
}

static x3t_result_t x3t_udp_poll(x3t_transport_t* t, uint32_t timeout_ms) {
    if (!t)
        return X3T_ERR_INVALID_ARG;
    x3t_udp_transport_t* u = x3t_udp_cast(t);
    if (!(t->flags & X3T_DRV_FLAG_OPEN) || u->fd < 0)
        return X3T_ERR_NOT_READY;

    struct pollfd pfd;
    pfd.fd      = u->fd;
    pfd.events  = POLLIN;
    pfd.revents = 0;

    int rc = 0;

    if (timeout_ms == (uint32_t)-1 || timeout_ms == 0u) {
        int timeout = (timeout_ms == (uint32_t)-1) ? -1 : 0;
        do {
            pfd.revents = 0;
            rc = poll(&pfd, 1, timeout);
        } while (rc < 0 && errno == EINTR);
    } else {
        int64_t deadline_ms = x3t_udp_monotonic_ms() + (int64_t)timeout_ms;
        for (;;) {
            int64_t now_ms = x3t_udp_monotonic_ms();
            if (now_ms >= deadline_ms) {
                rc = 0;
                break;
            }
            int64_t rem_ms = deadline_ms - now_ms;
            int slice = (int)X3T_MIN(rem_ms, (int64_t)INT_MAX);
            pfd.revents = 0;
            rc = poll(&pfd, 1, slice);
            if (rc > 0)
                break;
            if (rc < 0) {
                if (errno == EINTR)
                    continue;
                break;
            }
        }
    }

    if (rc < 0)
        return X3T_ERR_IO;
    if (rc == 0)
        return X3T_ERR_WOULD_BLOCK;
    if ((pfd.revents & POLLNVAL) || ((pfd.revents & POLLERR) && !(pfd.revents & POLLIN)))
        return X3T_ERR_IO;

    return X3T_OK;
}

/* ========================================================================== */
/* Transport Driver VTable Registration                                       */
/* ========================================================================== */

const x3t_transport_ops_t x3t_transport_udp_ops = {
    .name          = "udp",
    .storage_size  = sizeof(x3t_udp_transport_t),
    .create        = x3t_udp_create,
    .init_static   = x3t_udp_init_static,
    .destroy       = x3t_udp_destroy,
    .open          = x3t_udp_open,
    .close         = x3t_udp_close,
    .send_batch    = x3t_udp_send_batch,
    .recv_batch    = x3t_udp_recv_batch,
    .release_batch = x3t_sockdrv_release_batch,
    .get_caps      = x3t_udp_get_caps,
    .set_opt       = x3t_udp_set_opt,
    .get_opt       = x3t_udp_get_opt,
    .poll          = x3t_udp_poll
};

#endif /* !defined(_WIN32) */

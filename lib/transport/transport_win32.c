/**
 * @file transport_win32.c
 * @brief Windows (Winsock2 UDP) implementation of the x3t transport API.
 */

#if defined(_WIN32)

#ifndef _CRT_SECURE_NO_WARNINGS
#  define _CRT_SECURE_NO_WARNINGS
#endif
#define WIN32_LEAN_AND_MEAN
#include <windows.h>
#include <winsock2.h>
#include <ws2tcpip.h>
#include <mswsock.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <limits.h>
#include <assert.h>

#include "transport.h"
#include "transport_win32.h"
#include "inetsockopt.h"
#include "x3t_mempool.h"
#include "sockdrvcommon.h"

#pragma comment(lib, "ws2_32.lib")

#ifndef SIO_UDP_CONNRESET
#define SIO_UDP_CONNRESET _WSAIOW(IOC_VENDOR, 12)
#endif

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
    X3T_DRV_FLAG_BROADCAST  = (1 << 4)  /**< SO_BROADCAST enabled. */
};

/**
 * @struct x3t_udp_transport
 * @brief Internal state structure for Windows UDP transport driver.
 */
typedef struct x3t_udp_transport {
    x3t_transport_t      base;                /**< Base transport struct (offset 0). */
    SOCKET               sock;                /**< Underlying Winsock UDP socket handle. */
    uint32_t             bind_ip;             /**< Local bind IPv4 address (network byte order). */
    uint16_t             bind_port;           /**< Local bind port (network byte order). */
    uint16_t             configured_bind_port;/**< Configured bind port before ephemeral resolution. */
    uint32_t             rcvbuf_size;         /**< Cached SO_RCVBUF size in bytes (0 = OS default). */
    uint32_t             sndbuf_size;         /**< Cached SO_SNDBUF size in bytes (0 = OS default). */
    x3t_endpoint_t       one_dst;             /**< Destination endpoint when X3T_DRV_FLAG_ONE_DEST is set. */
    LPFN_TRANSMITPACKETS pfn_transmit_packets;/**< TransmitPackets extension function for kernel multi-packet batch dispatch. */
    uint32_t             conn_ip;             /**< Currently connected remote IPv4 (network byte order). */
    uint16_t             conn_port;           /**< Currently connected remote port (network byte order). */
} x3t_udp_transport_t;

#if defined(__STDC_VERSION__) && (__STDC_VERSION__ >= 201112L)
_Static_assert(sizeof(x3t_udp_transport_t) <= 512u,
               "x3t_udp_transport_t must stay compact (<= 512 bytes)");
#else
typedef char x3t_udp_static_assert_compact[(sizeof(x3t_udp_transport_t) <= 512u) ? 1 : -1];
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
    u->sock                  = INVALID_SOCKET;
    u->bind_ip               = htonl(INADDR_ANY);
    u->bind_port             = 0;
    u->configured_bind_port  = 0;
    u->rcvbuf_size           = 0;
    u->sndbuf_size           = 0;
    u->pfn_transmit_packets  = NULL;
    u->conn_ip               = 0;
    u->conn_port             = 0;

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

    WSADATA wsa_data;
    if (WSAStartup(MAKEWORD(2, 2), &wsa_data) != 0)
        return X3T_ERR_IO;

    x3t_udp_transport_t* u = (x3t_udp_transport_t*)calloc(1, sizeof(x3t_udp_transport_t));
    if (!u) {
        WSACleanup();
        return X3T_ERR_NO_MEM;
    }

    x3t_result_t res = x3t_udp_init_internal(u, config, false);
    if (res != X3T_OK) {
        if (u->base.owns_rx_pool && u->base.rx_pool) {
            x3t_mempool_destroy(u->base.rx_pool);
            u->base.rx_pool = NULL;
        }
        free(u);
        WSACleanup();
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

    WSADATA wsa_data;
    if (WSAStartup(MAKEWORD(2, 2), &wsa_data) != 0)
        return X3T_ERR_IO;

    memset(storage, 0, sizeof(x3t_udp_transport_t));
    x3t_udp_transport_t* u = (x3t_udp_transport_t*)storage;

    /* FIXME: init_static currently allocates internal rx_pool / rx_rb on the heap; refactor to pure zero-heap static storage later. */
    x3t_result_t res = x3t_udp_init_internal(u, config, true);
    if (res != X3T_OK) {
        if (u->base.owns_rx_pool && u->base.rx_pool) {
            x3t_mempool_destroy(u->base.rx_pool);
            u->base.rx_pool = NULL;
        }
        WSACleanup();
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
    WSACleanup();
}

static x3t_result_t x3t_udp_open(x3t_transport_t* t) {
    if (!t)
        return X3T_ERR_INVALID_ARG;
    x3t_udp_transport_t* u = x3t_udp_cast(t);
    if (u->base.flags & X3T_DRV_FLAG_OPEN)
        return X3T_OK;

    SOCKET s = socket(AF_INET, SOCK_DGRAM, IPPROTO_UDP);
    if (s == INVALID_SOCKET)
        return X3T_ERR_IO;

    /* Disable SIO_UDP_CONNRESET so ICMP Port Unreachable does not cause WSAECONNRESET (10054) on recvfrom */
    DWORD dwBytesReturned = 0;
    BOOL bNewBehavior = FALSE;
    WSAIoctl(s, SIO_UDP_CONNRESET, &bNewBehavior, sizeof(bNewBehavior), NULL, 0, &dwBytesReturned, NULL, NULL);

    /* Prevent IP-level packet fragmentation (DF = 1) */
    DWORD df = 1;
    setsockopt(s, IPPROTO_IP, IP_DONTFRAGMENT, (const char*)&df, sizeof(df));

    if (u->base.flags & X3T_DRV_FLAG_REUSEADDR) {
        BOOL on = TRUE;
        if (setsockopt(s, SOL_SOCKET, SO_REUSEADDR, (const char*)&on, sizeof(on)) != 0) {
            closesocket(s);
            return X3T_ERR_IO;
        }
    }

    if (u->base.flags & X3T_DRV_FLAG_BROADCAST) {
        BOOL b = TRUE;
        if (setsockopt(s, SOL_SOCKET, SO_BROADCAST, (const char*)&b, sizeof(b)) != 0) {
            closesocket(s);
            return X3T_ERR_IO;
        }
    }

    if (u->rcvbuf_size > 0u) {
        int sz = (int)u->rcvbuf_size;
        if (setsockopt(s, SOL_SOCKET, SO_RCVBUF, (const char*)&sz, sizeof(sz)) != 0) {
            closesocket(s);
            return X3T_ERR_IO;
        }
    }

    if (u->sndbuf_size > 0u) {
        int sz = (int)u->sndbuf_size;
        if (setsockopt(s, SOL_SOCKET, SO_SNDBUF, (const char*)&sz, sizeof(sz)) != 0) {
            closesocket(s);
            return X3T_ERR_IO;
        }
    }

    /* Always operate underlying socket with FIONBIO=1; blocking waits and
     * timeouts are enforced via WSAPoll so spurious POLLIN wakeups (e.g.
     * kernel-dropped bad UDP checksums) can never stall recvfrom forever. */
    {
        u_long mode = 1;
        if (ioctlsocket(s, FIONBIO, &mode) != 0) {
            closesocket(s);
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

    if (bind(s, (struct sockaddr*)&addr, sizeof(addr)) == SOCKET_ERROR) {
        closesocket(s);
        return X3T_ERR_IO;
    }

    /* If ephemeral port (0) was configured, query the OS-assigned ephemeral port */
    if (u->configured_bind_port == 0) {
        int namelen = sizeof(addr);
        if (getsockname(s, (struct sockaddr*)&addr, &namelen) == 0)
            u->bind_port = addr.sin_port;
    }

    /* Query TransmitPackets extension pointer for kernel multi-packet batch dispatch */
    u->pfn_transmit_packets = NULL;
    GUID guidTransmitPackets = WSAID_TRANSMITPACKETS;
    DWORD bytesRet = 0;
    WSAIoctl(s, SIO_GET_EXTENSION_FUNCTION_POINTER,
             &guidTransmitPackets, sizeof(guidTransmitPackets),
             &u->pfn_transmit_packets, sizeof(u->pfn_transmit_packets),
             &bytesRet, NULL, NULL);

    u->conn_ip   = 0;
    u->conn_port = 0;

    /* If one-destination mode is configured, connect socket to the peer */
    if ((u->base.flags & X3T_DRV_FLAG_ONE_DEST) && u->one_dst.type == X3T_EP_IPV4) {
        struct sockaddr_in raddr;
        memset(&raddr, 0, sizeof(raddr));
        raddr.sin_family      = AF_INET;
        raddr.sin_addr.s_addr = u->one_dst.addr.ipv4.ip;
        raddr.sin_port        = u->one_dst.addr.ipv4.port;
        if (connect(s, (struct sockaddr*)&raddr, sizeof(raddr)) == SOCKET_ERROR) {
            closesocket(s);
            u->pfn_transmit_packets = NULL;
            if (u->configured_bind_port == 0)
                u->bind_port = 0;
            return X3T_ERR_IO;
        }
        u->conn_ip   = u->one_dst.addr.ipv4.ip;
        u->conn_port = u->one_dst.addr.ipv4.port;
    }

    u->sock   = s;
    u->base.flags |= X3T_DRV_FLAG_OPEN;
    return X3T_OK;
}

static x3t_result_t x3t_udp_close(x3t_transport_t* t) {
    if (!t)
        return X3T_ERR_INVALID_ARG;
    x3t_udp_transport_t* u = x3t_udp_cast(t);
    if (!(u->base.flags & X3T_DRV_FLAG_OPEN))
        return X3T_OK;

    if (u->sock != INVALID_SOCKET) {
        closesocket(u->sock);
        u->sock = INVALID_SOCKET;
    }
    u->base.flags &= ~X3T_DRV_FLAG_OPEN;
    u->pfn_transmit_packets = NULL;
    u->conn_ip   = 0;
    u->conn_port = 0;

    /* If configured with ephemeral port 0, reset bind_port to 0 so re-open gets a new ephemeral port */
    if (u->configured_bind_port == 0)
        u->bind_port = 0;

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

        case X3T_OPT_RCVBUF_SIZE: {
            if (optlen < sizeof(uint32_t))
                return X3T_ERR_INVALID_ARG;
            uint32_t val = *(uint32_t*)optval;
            if (val > (uint32_t)INT_MAX)
                return X3T_ERR_INVALID_ARG;
            if (u->sock != INVALID_SOCKET) {
                int sz = (int)val;
                if (setsockopt(u->sock, SOL_SOCKET, SO_RCVBUF, (const char*)&sz, sizeof(sz)) != 0)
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
            if (u->sock != INVALID_SOCKET) {
                int sz = (int)val;
                if (setsockopt(u->sock, SOL_SOCKET, SO_SNDBUF, (const char*)&sz, sizeof(sz)) != 0)
                    return X3T_ERR_IO;
            }
            u->sndbuf_size = val;
            return X3T_OK;
        }

        case X3T_OPT_NONBLOCKING: {
            if (optlen < sizeof(uint32_t))
                return X3T_ERR_INVALID_ARG;
            uint32_t nb = *(uint32_t*)optval;
            /* Underlying socket stays FIONBIO=1; blocking semantics are enforced via WSAPoll. */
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
            if (u->sock != INVALID_SOCKET) {
                BOOL b = val ? TRUE : FALSE;
                if (setsockopt(u->sock, SOL_SOCKET, SO_BROADCAST, (const char*)&b, sizeof(b)) != 0)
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
            if (u->sock != INVALID_SOCKET) {
                BOOL b = val ? TRUE : FALSE;
                if (setsockopt(u->sock, SOL_SOCKET, SO_REUSEADDR, (const char*)&b, sizeof(b)) != 0)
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
                    if ((t->flags & X3T_DRV_FLAG_ONE_DEST) && u->sock != INVALID_SOCKET) {
                        struct sockaddr_in unspec;
                        memset(&unspec, 0, sizeof(unspec));
                        unspec.sin_family = AF_UNSPEC;
                        connect(u->sock, (struct sockaddr*)&unspec, sizeof(unspec));
                    }
                    t->flags &= ~X3T_DRV_FLAG_ONE_DEST;
                    memset(&u->one_dst, 0, sizeof(u->one_dst));
                    u->conn_ip   = 0;
                    u->conn_port = 0;
                    return X3T_OK;
                }
                return X3T_ERR_INVALID_ARG;
            }

            if (optlen < sizeof(x3t_endpoint_t))
                return X3T_ERR_INVALID_ARG;
            const x3t_endpoint_t* ep = (const x3t_endpoint_t*)optval;

            if (ep->type == X3T_EP_NONE) {
                if ((t->flags & X3T_DRV_FLAG_ONE_DEST) && u->sock != INVALID_SOCKET) {
                    struct sockaddr_in unspec;
                    memset(&unspec, 0, sizeof(unspec));
                    unspec.sin_family = AF_UNSPEC;
                    connect(u->sock, (struct sockaddr*)&unspec, sizeof(unspec));
                }
                t->flags &= ~X3T_DRV_FLAG_ONE_DEST;
                memset(&u->one_dst, 0, sizeof(u->one_dst));
                u->conn_ip   = 0;
                u->conn_port = 0;
                return X3T_OK;
            }

            if (ep->type != X3T_EP_IPV4)
                return X3T_ERR_UNSUPPORTED;

            if ((t->flags & X3T_DRV_FLAG_OPEN) && u->sock != INVALID_SOCKET) {
                struct sockaddr_in raddr;
                memset(&raddr, 0, sizeof(raddr));
                raddr.sin_family      = AF_INET;
                raddr.sin_addr.s_addr = ep->addr.ipv4.ip;
                raddr.sin_port        = ep->addr.ipv4.port;
                if (connect(u->sock, (struct sockaddr*)&raddr, sizeof(raddr)) == SOCKET_ERROR)
                    return X3T_ERR_IO;
                u->conn_ip   = ep->addr.ipv4.ip;
                u->conn_port = ep->addr.ipv4.port;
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
            if (u->sock == INVALID_SOCKET) {
                if (u->rcvbuf_size == 0u)
                    return X3T_ERR_NOT_READY;
                *(uint32_t*)optval = u->rcvbuf_size;
                *optlen = sizeof(uint32_t);
                return X3T_OK;
            }
            int sz = 0;
            int len = sizeof(sz);
            if (getsockopt(u->sock, SOL_SOCKET, SO_RCVBUF, (char*)&sz, &len) != 0)
                return X3T_ERR_IO;
            *(uint32_t*)optval = (sz > 0) ? (uint32_t)sz : 0u;
            *optlen = sizeof(uint32_t);
            return X3T_OK;
        }

        case X3T_OPT_SNDBUF_SIZE: {
            if (*optlen < sizeof(uint32_t))
                return X3T_ERR_INVALID_ARG;
            if (u->sock == INVALID_SOCKET) {
                if (u->sndbuf_size == 0u)
                    return X3T_ERR_NOT_READY;
                *(uint32_t*)optval = u->sndbuf_size;
                *optlen = sizeof(uint32_t);
                return X3T_OK;
            }
            int sz = 0;
            int len = sizeof(sz);
            if (getsockopt(u->sock, SOL_SOCKET, SO_SNDBUF, (char*)&sz, &len) != 0)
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

        case X3T_OPT_INET_SOCKET_HANDLE: {
            if (*optlen < sizeof(uintptr_t))
                return X3T_ERR_INVALID_ARG;
            *(uintptr_t*)optval = (uintptr_t)u->sock;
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
    }

    return X3T_ERR_UNSUPPORTED;
}

/* ========================================================================== */
/* Vectorized Scatter-Gather Batch Transmission                               */
/* ========================================================================== */

static x3t_result_t x3t_udp_wait_writable(SOCKET sock, uint32_t timeout_ms) {
    WSAPOLLFD pfd;
    pfd.fd      = sock;
    pfd.events  = POLLOUT;
    pfd.revents = 0;

    int rc = 0;
    if (timeout_ms == (uint32_t)-1)
        rc = WSAPoll(&pfd, 1, -1);
    else if (timeout_ms == 0u)
        rc = WSAPoll(&pfd, 1, 0);
    else {
        ULONGLONG deadline_ms = GetTickCount64() + (ULONGLONG)timeout_ms;
        for (;;) {
            ULONGLONG now_ms = GetTickCount64();
            if (now_ms >= deadline_ms) {
                rc = 0;
                break;
            }
            ULONGLONG rem_ms = deadline_ms - now_ms;
            INT slice = (INT)X3T_MIN(rem_ms, (ULONGLONG)INT_MAX);
            pfd.revents = 0;
            rc = WSAPoll(&pfd, 1, slice);
            if (rc != 0)
                break;
        }
    }

    if (rc == SOCKET_ERROR)
        return X3T_ERR_IO;
    if (rc == 0)
        return X3T_ERR_WOULD_BLOCK;
    if ((pfd.revents & POLLNVAL) || ((pfd.revents & POLLERR) && !(pfd.revents & POLLOUT)))
        return X3T_ERR_IO;
    return X3T_OK;
}

static int x3t_udp_send_batch(x3t_transport_t* t, const x3t_tx_msg_t* msgs, size_t count) {
    assert(t && "t must not be NULL (contract violation)");
    if (!t)
        return X3T_ERR_INVALID_ARG;
    x3t_udp_transport_t* u = x3t_udp_cast(t);
    if (!(t->flags & X3T_DRV_FLAG_OPEN) || u->sock == INVALID_SOCKET)
        return X3T_ERR_NOT_READY;

    if (!count)
        return 0;

    assert(msgs && "msgs must not be NULL (contract violation)");
    if (!msgs)
        return X3T_ERR_INVALID_ARG;

    bool is_nonblock = (t->flags & X3T_DRV_FLAG_NONBLOCK) != 0;

    /* Multi-Packet Kernel Batch Dispatch via TransmitPackets (Windows equivalent of Linux sendmmsg).
     * Strictly used ONLY when single-destination mode is explicitly enabled. */
    if (count > 1u && count <= (size_t)INT_MAX && count <= X3T_UDP_DEFAULT_BATCH &&
        u->pfn_transmit_packets && (t->flags & X3T_DRV_FLAG_ONE_DEST)) {
        bool can_use_tp = true;
        size_t total_elements = 0;
        for (size_t i = 0; i < count; i++) {
            size_t payload_len = 0;
            if (x3t_sockdrv_calc_tx_len(&msgs[i], t->max_payload_size, &payload_len) != X3T_OK ||
                payload_len == 0u || msgs[i].iov_count == 0u) {
                can_use_tp = false;
                break;
            }
            for (size_t k = 0; k < msgs[i].iov_count; k++) {
                if (msgs[i].iov[k].iov_len == 0u) {
                    can_use_tp = false;
                    break;
                }
            }
            if (!can_use_tp)
                break;
            if (msgs[i].iov_count > (size_t)UINT32_MAX - total_elements) {
                can_use_tp = false;
                break;
            }
            total_elements += msgs[i].iov_count;
        }

        if (can_use_tp && total_elements > 0u) {
            TRANSMIT_PACKETS_ELEMENT* tp_elements = x3t_sockdrv_get_thread_tp_elements(total_elements);
            if (tp_elements) {
                size_t el_idx = 0;
                for (size_t i = 0; i < count; i++) {
                    const x3t_tx_msg_t* msg = &msgs[i];
                    for (size_t k = 0; k < msg->iov_count; k++) {
                        tp_elements[el_idx].pBuffer = (PVOID)msg->iov[k].iov_base;
                        tp_elements[el_idx].cLength = (ULONG)msg->iov[k].iov_len;
                        tp_elements[el_idx].dwElFlags = TP_ELEMENT_MEMORY |
                            (k == msg->iov_count - 1u ? TP_ELEMENT_EOP : 0);
                        el_idx++;
                    }
                }

                /* Submit the entire batch of packets to the kernel in ONE call.
                 * MSDN specifies nSendSize must be 0 when using TP_ELEMENT_EOP datagram boundaries. */
                BOOL ok = u->pfn_transmit_packets(
                    u->sock,
                    tp_elements,
                    (DWORD)total_elements,
                    0,
                    NULL,
                    0
                );

                if (ok)
                    return (int)count;

                int err = WSAGetLastError();
                if (err == WSAEWOULDBLOCK && is_nonblock)
                    return X3T_ERR_WOULD_BLOCK;
            }
        }
    }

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

        WSABUF zero_buf = { 0, "" };
        LPWSABUF wsa_bufs = NULL;
        DWORD buf_count = 0;

        if (payload_len == 0u) {
            /* Support 0-byte datagrams (including iov_count > 0 with all zero-length chunks) */
            wsa_bufs = &zero_buf;
            buf_count = 1;
        } else {
            size_t non_empty_iov = 0;
            for (size_t k = 0; k < msg->iov_count; k++) {
                if (msg->iov[k].iov_len > 0u)
                    non_empty_iov++;
            }
            if (non_empty_iov > (size_t)UINT32_MAX) {
                if (sent_count == 0)
                    return X3T_ERR_INVALID_ARG;
                break;
            }
            wsa_bufs = x3t_sockdrv_get_thread_iov(non_empty_iov);
            if (!wsa_bufs) {
                if (sent_count == 0)
                    return X3T_ERR_NO_MEM;
                break;
            }

            DWORD out_idx = 0;
            for (size_t k = 0; k < msg->iov_count; k++) {
                if (msg->iov[k].iov_len == 0u)
                    continue;
                wsa_bufs[out_idx].buf = (CHAR*)msg->iov[k].iov_base;
                wsa_bufs[out_idx].len = (ULONG)msg->iov[k].iov_len;
                out_idx++;
            }
            buf_count = out_idx;
        }

        bool has_tx_deadline = (!is_nonblock && t->timeout_ms != (uint32_t)-1 && t->timeout_ms > 0u);
        ULONGLONG tx_deadline = has_tx_deadline ? (GetTickCount64() + (ULONGLONG)t->timeout_ms) : 0ULL;
        bool fatal_tx_err = false;
        bool would_block_err = false;

        for (;;) {
            DWORD bytes_sent = 0;
            int rc = 0;

            if (t->flags & X3T_DRV_FLAG_ONE_DEST) {
                /* Fast path: Connected UDP socket, no per-packet destination address */
                rc = WSASend(
                    u->sock,
                    wsa_bufs,
                    buf_count,
                    &bytes_sent,
                    0,
                    NULL,
                    NULL
                );
            } else {
                struct sockaddr_in dst_addr;
                memset(&dst_addr, 0, sizeof(dst_addr));
                dst_addr.sin_family      = AF_INET;
                dst_addr.sin_addr.s_addr = msg->dst.addr.ipv4.ip;
                dst_addr.sin_port        = msg->dst.addr.ipv4.port;

                rc = WSASendTo(
                    u->sock,
                    wsa_bufs,
                    buf_count,
                    &bytes_sent,
                    0,
                    (const struct sockaddr*)&dst_addr,
                    sizeof(dst_addr),
                    NULL,
                    NULL
                );
            }

            if (rc != SOCKET_ERROR)
                break;

            int err = WSAGetLastError();
            if (err == WSAEWOULDBLOCK) {
                if (is_nonblock || t->timeout_ms == 0u) {
                    would_block_err = true;
                    break;
                }
                uint32_t wait_ms = (uint32_t)-1;
                if (has_tx_deadline) {
                    ULONGLONG now_ms = GetTickCount64();
                    if (now_ms >= tx_deadline) {
                        would_block_err = true;
                        break;
                    }
                    ULONGLONG rem = tx_deadline - now_ms;
                    wait_ms = (uint32_t)X3T_MIN(rem, (ULONGLONG)(UINT32_MAX - 1u));
                }
                x3t_result_t wres = x3t_udp_wait_writable(u->sock, wait_ms);
                if (wres == X3T_OK)
                    continue;
                if (wres == X3T_ERR_WOULD_BLOCK)
                    would_block_err = true;
                else
                    fatal_tx_err = true;
                break;
            }

            fatal_tx_err = true;
            break;
        }

        if (would_block_err) {
            if (sent_count == 0)
                return X3T_ERR_WOULD_BLOCK;
            break;
        }
        if (fatal_tx_err) {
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

static int x3t_udp_recv_batch(x3t_transport_t* t, x3t_rx_msg_t* msgs, size_t max_count) {
    assert(t && "t must not be NULL (contract violation)");
    if (!t)
        return X3T_ERR_INVALID_ARG;
    x3t_udp_transport_t* u = x3t_udp_cast(t);
    if (!(t->flags & X3T_DRV_FLAG_OPEN) || u->sock == INVALID_SOCKET)
        return X3T_ERR_NOT_READY;
    if (!max_count)
        return 0;
    assert(msgs && "msgs must not be NULL (contract violation)");
    if (!msgs)
        return X3T_ERR_INVALID_ARG;

    size_t rx_buf_size = t->max_payload_size;
    if (t->rx_pool && x3t_mempool_chunk_size(t->rx_pool) < rx_buf_size)
        return X3T_ERR_INVALID_ARG;

    int recv_count = 0;
    bool is_nonblock = (t->flags & X3T_DRV_FLAG_NONBLOCK) != 0;

    /* In blocking mode with non-zero timeout (finite or infinite), wait via WSAPoll
     * and issue non-blocking recvfrom (socket is FIONBIO=1) in a loop so a spurious
     * POLLIN wakeup (e.g. kernel-dropped bad UDP checksum) never hangs recvfrom. */
    if (!is_nonblock && t->timeout_ms != 0u) {
        bool has_deadline = (t->timeout_ms != (uint32_t)-1);
        ULONGLONG deadline_ms = has_deadline ? (GetTickCount64() + (ULONGLONG)t->timeout_ms) : 0ULL;

        for (;;) {
            uint32_t wait_ms = (uint32_t)-1;
            if (has_deadline) {
                ULONGLONG now_ms = GetTickCount64();
                if (now_ms >= deadline_ms)
                    return X3T_ERR_WOULD_BLOCK;
                ULONGLONG rem = deadline_ms - now_ms;
                wait_ms = (uint32_t)X3T_MIN(rem, (ULONGLONG)(UINT32_MAX - 1u));
            }

            x3t_result_t pres = x3t_udp_poll(t, wait_ms);
            if (pres != X3T_OK)
                return (int)pres;

            void* buf = t->rx_pool ? x3t_mempool_alloc(t->rx_pool) : malloc(rx_buf_size);
            if (!buf)
                return X3T_ERR_NO_MEM;

            struct sockaddr_in src_addr;
            int addr_len = sizeof(src_addr);
            memset(&src_addr, 0, sizeof(src_addr));

            int rc = recvfrom(
                u->sock,
                (char*)buf,
                (int)rx_buf_size,
                0,
                (struct sockaddr*)&src_addr,
                &addr_len
            );

            if (rc == SOCKET_ERROR) {
                int err = WSAGetLastError();
                if (t->rx_pool)
                    x3t_mempool_free(t->rx_pool, buf);
                else
                    free(buf);

                if (err == WSAEWOULDBLOCK)
                    continue;
                return X3T_ERR_IO;
            }

            if (t->flags & X3T_DRV_FLAG_ONE_DEST)
                x3t_endpoint_set_ipv4(&msgs[0].src, u->one_dst.addr.ipv4.ip, u->one_dst.addr.ipv4.port);
            else
                x3t_endpoint_set_ipv4(&msgs[0].src, src_addr.sin_addr.s_addr, src_addr.sin_port);
            msgs[0].payload     = buf;
            msgs[0].len         = (size_t)rc;
            msgs[0].driver_priv = buf;
            recv_count = 1;
            break;
        }
    }

    /* Non-blocking drain (first packet in nonblock/timeout=0 mode, or additional batch packets) */
    while ((size_t)recv_count < max_count && recv_count < INT_MAX) {
        void* buf = t->rx_pool ? x3t_mempool_alloc(t->rx_pool) : malloc(rx_buf_size);
        if (!buf) {
            if (recv_count == 0)
                return X3T_ERR_NO_MEM;
            break;
        }

        struct sockaddr_in src_addr;
        int addr_len = sizeof(src_addr);
        memset(&src_addr, 0, sizeof(src_addr));

        int rc = recvfrom(
            u->sock,
            (char*)buf,
            (int)rx_buf_size,
            0,
            (struct sockaddr*)&src_addr,
            &addr_len
        );

        if (rc == SOCKET_ERROR) {
            int err = WSAGetLastError();
            if (t->rx_pool)
                x3t_mempool_free(t->rx_pool, buf);
            else
                free(buf);

            if (err == WSAEWOULDBLOCK) {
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

static x3t_result_t x3t_udp_poll(x3t_transport_t* t, uint32_t timeout_ms) {
    if (!t)
        return X3T_ERR_INVALID_ARG;
    x3t_udp_transport_t* u = x3t_udp_cast(t);
    if (!(t->flags & X3T_DRV_FLAG_OPEN) || u->sock == INVALID_SOCKET)
        return X3T_ERR_NOT_READY;

    WSAPOLLFD pfd;
    pfd.fd      = u->sock;
    pfd.events  = POLLIN;
    pfd.revents = 0;

    int rc = 0;

    if (timeout_ms == (uint32_t)-1)
        rc = WSAPoll(&pfd, 1, -1);
    else if (timeout_ms == 0u)
        rc = WSAPoll(&pfd, 1, 0);
    else {
        ULONGLONG deadline_ms = GetTickCount64() + (ULONGLONG)timeout_ms;
        for (;;) {
            ULONGLONG now_ms = GetTickCount64();
            if (now_ms >= deadline_ms) {
                rc = 0;
                break;
            }
            ULONGLONG rem_ms = deadline_ms - now_ms;
            INT slice = (INT)X3T_MIN(rem_ms, (ULONGLONG)INT_MAX);
            pfd.revents = 0;
            rc = WSAPoll(&pfd, 1, slice);
            if (rc != 0)
                break;
        }
    }

    if (rc == SOCKET_ERROR)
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

#endif /* defined(_WIN32) */

/**
 * @file inetsockopt.h
 * @brief Unified Internet (IP/UDP/TCP) socket configuration options and structures.
 *
 * This header centralizes configuration constants and structures that are common
 * to all Internet socket transport implementations (both Winsock2 on Windows
 * and BSD/POSIX sockets on Unix/Linux).
 */

#ifndef _X3T_INETSOCKOPT_H_
#define _X3T_INETSOCKOPT_H_

#include "transport.h"

_X3T_BEGIN_EXTERN_C()

/* ========================================================================== */
/* Unified Internet Socket Options                                            */
/* ========================================================================== */

/**
 * @enum x3t_inetsock_opt
 * @brief Generic socket options common to all IP socket implementations (WSA & POSIX).
 */
typedef enum x3t_inetsock_opt {
    /**
     * @brief Enable/disable socket address and port reuse (SO_REUSEADDR).
     * Value type: uint32_t (1 = enabled, 0 = disabled).
     */
    X3T_OPT_INET_REUSEADDR      = X3T_OPT_DRIVER_SPECIFIC_BASE + 1,

    /**
     * @brief Local port for socket binding (must be configured before open()).
     * Value type: uint16_t (host byte order).
     */
    X3T_OPT_INET_BIND_PORT      = X3T_OPT_DRIVER_SPECIFIC_BASE + 2,

    /**
     * @brief Local IPv4 address for socket binding (must be configured before open()).
     * Value type: uint32_t (network byte order).
     */
    X3T_OPT_INET_BIND_IP        = X3T_OPT_DRIVER_SPECIFIC_BASE + 3,

    /**
     * @brief Retrieve native OS socket descriptor (SOCKET on Windows, int fd on Unix).
     * Query only (get_opt). Value type: uintptr_t.
     */
    X3T_OPT_INET_SOCKET_HANDLE  = X3T_OPT_DRIVER_SPECIFIC_BASE + 4,

    /**
     * @brief Enable/disable Nagle's algorithm (TCP_NODELAY) for low-latency transmission.
     * Value type: uint32_t (1 = enabled / delay disabled, 0 = disabled / delay enabled).
     */
    X3T_OPT_INET_TCP_NODELAY    = X3T_OPT_DRIVER_SPECIFIC_BASE + 5,

    /**
     * @brief Enable/disable TCP keep-alive probes (SO_KEEPALIVE).
     * Value type: uint32_t (1 = enabled, 0 = disabled).
     */
    X3T_OPT_INET_TCP_KEEPALIVE  = X3T_OPT_DRIVER_SPECIFIC_BASE + 6,

    /**
     * @brief Listening backlog queue depth for TCP server (configured before open()).
     * Value type: uint32_t.
     */
    X3T_OPT_INET_TCP_BACKLOG    = X3T_OPT_DRIVER_SPECIFIC_BASE + 7,

    /**
     * @brief TCP operating mode: 1 = Server (listen/accept), 0 = Client (connect).
     * Value type: uint32_t.
     */
    X3T_OPT_INET_TCP_IS_SERVER  = X3T_OPT_DRIVER_SPECIFIC_BASE + 8,

    /**
     * @brief Enable/disable SO_REUSEPORT (Linux kernel RSS hardware flow distribution).
     * Value type: uint32_t (1 = enabled, 0 = disabled).
     */
    X3T_OPT_INET_REUSEPORT      = X3T_OPT_DRIVER_SPECIFIC_BASE + 9,

    /**
     * @brief Query NIC Receive Side Scaling (RSS) hardware capabilities.
     * Query only (get_opt). Value type: x3t_inet_rss_info_t or uint32_t (queue count).
     */
    X3T_OPT_INET_RSS_INFO         = X3T_OPT_DRIVER_SPECIFIC_BASE + 10,

    /**
     * @brief Maximum simultaneous connected TCP clients in server mode (configured before open()).
     * Value type: uint32_t. Default 64, clamped to [1, 1024] (returns X3T_OK_CLAMPED if adjusted).
     */
    X3T_OPT_INET_TCP_MAX_CLIENTS  = X3T_OPT_DRIVER_SPECIFIC_BASE + 11,

    /**
     * @brief Number of currently connected remote TCP peers.
     * Query only (get_opt). Value type: uint32_t (0..max_clients in server mode, 0 or 1 in client mode).
     */
    X3T_OPT_INET_TCP_CLIENT_COUNT    = X3T_OPT_DRIVER_SPECIFIC_BASE + 12,

    /**
     * @brief Idle connection timeout in milliseconds for TCP server clients (0 = disabled).
     * Value type: uint32_t. Default 60000 ms (60 seconds).
     */
    X3T_OPT_INET_TCP_IDLE_TIMEOUT_MS = X3T_OPT_DRIVER_SPECIFIC_BASE + 13,

    /**
     * @brief Partial-frame completion timeout in milliseconds for TCP server clients (0 = disabled).
     * Mitigates slow-loris attacks where a peer drips frame bytes slowly.
     * Value type: uint32_t. Default 10000 ms (10 seconds).
     */
    X3T_OPT_INET_TCP_FRAME_TIMEOUT_MS = X3T_OPT_DRIVER_SPECIFIC_BASE + 14,

    /**
     * @brief Maximum simultaneous TCP server connections per source IPv4 address (0 = unlimited up to max_clients).
     * Value type: uint32_t. Clamped to [0, X3T_TCP_HARD_MAX_CLIENTS]. Default 0.
     */
    X3T_OPT_INET_TCP_MAX_PER_IP      = X3T_OPT_DRIVER_SPECIFIC_BASE + 15
} x3t_inetsock_opt_t;

/**
 * @struct x3t_inet_rss_info
 * @brief Hardware Receive Side Scaling (RSS) capabilities of the underlying network adapter.
 */
typedef struct x3t_inet_rss_info {
    uint32_t supported;       /**< 1 if RSS is supported and active on the interface, 0 otherwise */
    uint32_t rx_queue_count;  /**< Number of active hardware RX queues / RSS channels */
    uint32_t max_rx_queues;   /**< Maximum hardware RX queues supported by the NIC */
} x3t_inet_rss_info_t;

/* ========================================================================== */
/* Unified UDP Configuration Structure                                        */
/* ========================================================================== */

/**
 * @struct x3t_inet_udp_config
 * @brief Universal configuration structure for UDP socket transports (Windows & Unix).
 */
typedef struct x3t_inet_udp_config {
    const char* bind_ip;        /**< IPv4 string to bind to (e.g. "0.0.0.0" or "127.0.0.1", NULL = INADDR_ANY). */
    uint16_t    bind_port;      /**< Local UDP port to bind (0 = OS assigns ephemeral port). */
    uint32_t    initial_mtu;    /**< Initial payload MTU in bytes (0 = default 1472 bytes). */
    bool        non_blocking;   /**< Open socket in non-blocking mode immediately. */
} x3t_inet_udp_config_t;

/* ========================================================================== */
/* Unified TCP Configuration Structure                                        */
/* ========================================================================== */

/**
 * @struct x3t_inet_tcp_config
 * @brief Universal configuration structure for TCP stream socket transports (Windows & Unix).
 */
typedef struct x3t_inet_tcp_config {
    const char* bind_ip;        /**< Local IPv4 string to bind to (e.g. "0.0.0.0" or "127.0.0.1", NULL = INADDR_ANY). */
    uint16_t    bind_port;      /**< Local TCP port to bind / listen on (0 = ephemeral). */
    const char* peer_ip;        /**< Remote peer IPv4 string for client mode (e.g. "127.0.0.1", NULL if server). */
    uint16_t    peer_port;      /**< Remote peer TCP port for client mode. */
    bool        is_server;      /**< true = Server (listen/accept), false = Client (connect). */
    uint32_t    initial_mtu;    /**< Initial payload MTU in bytes (0 = default 65536 bytes). */
    bool        non_blocking;   /**< Open socket in non-blocking mode immediately. */
    bool        tcp_nodelay;    /**< Disable Nagle's algorithm (TCP_NODELAY) for low latency. */
} x3t_inet_tcp_config_t;

_X3T_END_EXTERN_C()

#endif /* _X3T_INETSOCKOPT_H_ */

/**
 * @file transport.h
 * @brief Unified cross-platform network and bus transport abstraction API.
 *
 * This header defines a generic, high-performance, message-oriented transport API
 * designed to operate uniformly across multiple operating systems (Windows, Linux, macOS)
 * and physical communication channels (UDP/TCP sockets, CAN, RS-232, RS-485, shared memory).
 *
 * Key features:
 * - High-speed vectorized batch transmission (Scatter-Gather / Zero-Copy TX).
 * - Driver-allocated receive buffers (Loan/Lease model for Zero-Copy RX).
 * - Extensible configuration via set_opt / get_opt with automatic MTU negotiation and clamping.
 * - Uniform endpoint addressing across IPv4, IPv6, CAN, Serial, and Shared Memory channels.
 */

#ifndef _X3T_TRANSPORT_H_
#define _X3T_TRANSPORT_H_

#include <stdint.h>
#include <stddef.h>
#include <stdbool.h>
#include <string.h>
#include <assert.h>

#ifndef X3T_COUNT
  #define X3T_COUNT(x) (sizeof(x) / sizeof((x)[0]))
#endif

#ifndef X3T_MIN
  #define X3T_MIN(a, b) (((a) < (b)) ? (a) : (b))
#endif

#ifndef X3T_MAX
  #define X3T_MAX(a, b) (((a) > (b)) ? (a) : (b))
#endif

#ifndef X3T_CLAMP
  #define X3T_CLAMP(val, min_val, max_val) \
      (((val) < (min_val)) ? (min_val) : (((val) > (max_val)) ? (max_val) : (val)))
#endif

#ifndef _X3T_BEGIN_EXTERN_C
  #ifdef __cplusplus
    #define _X3T_BEGIN_EXTERN_C() extern "C" {
    #define _X3T_END_EXTERN_C() }
  #else
    #define _X3T_BEGIN_EXTERN_C()
    #define _X3T_END_EXTERN_C()
  #endif
#endif


_X3T_BEGIN_EXTERN_C()

/* ========================================================================== */
/* Return / Status Codes                                                      */
/* ========================================================================== */

/**
 * @enum x3t_result
 * @brief Common status and error codes returned by transport operations.
 */
typedef enum x3t_result {
    /**
     * @brief The requested option was accepted, but clamped/adjusted by the driver
     * to match hardware or protocol constraints. The clamped value was written back into optval.
     */
    X3T_OK_CLAMPED       =  1,

    /** @brief Operation completed successfully. */
    X3T_OK               =  0,

    /** @brief Generic unspecified failure. */
    X3T_ERR_GENERIC      = -1,

    /** @brief Invalid argument (NULL pointer, size mismatch, or out of range). */
    X3T_ERR_INVALID_ARG  = -2,

    /** @brief Operation would block (e.g. non-blocking socket has no pending data or output buffer is full). */
    X3T_ERR_WOULD_BLOCK  = -3,

    /** @brief Memory allocation failed. */
    X3T_ERR_NO_MEM       = -4,

    /** @brief Transport instance is not opened or ready for I/O. */
    X3T_ERR_NOT_READY    = -5,

    /** @brief The requested feature or option is unsupported by this driver. */
    X3T_ERR_UNSUPPORTED  = -6,

    /** @brief Low-level I/O error occurred in the OS network stack or bus hardware. */
    X3T_ERR_IO           = -7
} x3t_result_t;

/* ========================================================================== */
/* Standard Transport Options (0x0001 - 0x0FFF)                              */
/* ========================================================================== */

/**
 * @enum x3t_standard_opt
 * @brief Universal configuration options supported across drivers.
 */
typedef enum x3t_standard_opt {
    /**
     * @brief Maximum transmission unit / payload size per packet in bytes.
     * Value type: uint32_t.
     * When set, if the requested MTU exceeds the driver or physical bus capability,
     * the driver clamps it to the maximum supported value, writes it back into optval,
     * and returns X3T_OK_CLAMPED.
     */
    X3T_OPT_MAX_PAYLOAD_SIZE     = 1,

    /** @brief System/driver receive buffer size in bytes. Value type: uint32_t. */
    X3T_OPT_RCVBUF_SIZE          = 2,

    /** @brief System/driver send buffer size in bytes. Value type: uint32_t. */
    X3T_OPT_SNDBUF_SIZE          = 3,

    /** @brief Non-blocking I/O mode: 1 = enabled, 0 = blocking. Value type: uint32_t. */
    X3T_OPT_NONBLOCKING          = 4,

    /**
     * @brief Default I/O timeout in milliseconds.
     * Value type: uint32_t. Default (uint32_t)-1 = infinite blocking;
     * 0 = immediate / non-blocking; > 0 = timed wait in milliseconds.
     */
    X3T_OPT_TIMEOUT_MS           = 5,

    /** @brief Enable/disable broadcast message transmission: 1 = enabled, 0 = disabled. Value type: uint32_t. */
    X3T_OPT_BROADCAST            = 6,

    /**
     * @brief Configure the transport to always transmit to a single fixed destination endpoint.
     *
     * In datagram-oriented network drivers (e.g. UDP), setting this option causes the driver
     * to bind/connect the socket to the target address (e.g. via connect() on POSIX or WSAConnect() on Windows).
     *
     * Benefits:
     * - The OS kernel caches the route and ARP lookup, drastically accelerating batch transmission.
     * - Fast-path send functions (such as WSASend or send/writev) are used without per-packet destination address headers.
     * - Subsequent calls to #x3t_transport_send_batch do not require @c dst to be populated in @ref x3t_tx_msg_t.
     * - The socket filters out any incoming datagrams arriving from different remote endpoints.
     *
     * Value type for set_opt:
     * - @ref x3t_endpoint_t (optlen == sizeof(x3t_endpoint_t)): Set and associate destination endpoint.
     * - uint32_t (optlen == sizeof(uint32_t), value = 0): Dissolve association / disable one-destination mode.
     *
     * Value type for get_opt:
     * - @ref x3t_endpoint_t: Retrieve the current associated destination endpoint.
     * - uint32_t: Retrieve boolean status (1 = enabled, 0 = disabled).
     */
    X3T_OPT_USE_ONE_DESTINATION  = 7,

    /**
     * @brief Custom memory pool for loaning RX message buffers in zero-allocation mode.
     * Value type: void* (pointer to x3t_mempool_t).
     */
    X3T_OPT_MEMPOOL              = 8,

    /** @brief Base offset for driver-specific options. */
    X3T_OPT_DRIVER_SPECIFIC_BASE = 0x1000
} x3t_standard_opt_t;

/* ========================================================================== */
/* Generic Endpoint Addressing                                                */
/* ========================================================================== */

/**
 * @enum x3t_endpoint_type
 * @brief Identifies the addressing family of an endpoint.
 */
typedef enum x3t_endpoint_type {
    X3T_EP_NONE = 0,    /**< Unspecified or invalid endpoint. */
    X3T_EP_IPV4,        /**< IPv4 address and port. */
    X3T_EP_IPV6,        /**< IPv6 address and port. */
    X3T_EP_CAN,         /**< CAN bus arbitration ID and bus/channel ID. */
    X3T_EP_SERIAL,      /**< Serial/RS-485 device/node address. */
    X3T_EP_SHM          /**< Shared memory IPC channel / peer ID. */
} x3t_endpoint_type_t;

/**
 * @struct x3t_endpoint
 * @brief Unified network address structure suitable for any supported bus or network.
 */
typedef struct x3t_endpoint {
    uint8_t type;       /**< Endpoint family (x3t_endpoint_type_t). */
    uint8_t len;        /**< Valid address byte length. */
    union {
        struct {
            uint32_t ip;    /**< IPv4 address in network byte order. */
            uint16_t port;  /**< Port number in network byte order. */
        } ipv4;
        struct {
            uint8_t  ip[16];/**< IPv6 address bytes. */
            uint16_t port;  /**< Port number in network byte order. */
        } ipv6;
        struct {
            uint32_t can_id;/**< Standard (11-bit) or Extended (29-bit) CAN ID. */
            uint8_t  bus_id;/**< CAN bus/channel index. */
        } can;
        struct {
            uint16_t node_id;/**< Slave or station address on serial/RS-485 bus. */
        } serial;
        struct {
            uint32_t pid;     /**< Peer process identifier (OS PID). */
            uint32_t slot_id; /**< Channel / peer slot index. */
        } shm;
        uint8_t raw[22];    /**< Raw opaque storage for custom protocol addresses. */
    } addr;
} x3t_endpoint_t;

/* ========================================================================== */
/* Endpoint Helper Functions                                                  */
/* ========================================================================== */

/**
 * @brief Initialize an endpoint with an IPv4 address and port.
 * @param[out] ep Destination endpoint structure.
 * @param[in] ip_network_order IPv4 address in network byte order.
 * @param[in] port_network_order Port in network byte order.
 */
static inline void x3t_endpoint_set_ipv4(x3t_endpoint_t* ep, uint32_t ip_network_order, uint16_t port_network_order) {
    if (!ep)
        return;
    memset(ep, 0, sizeof(*ep));
    ep->type = X3T_EP_IPV4;
    ep->len = 6;
    ep->addr.ipv4.ip = ip_network_order;
    ep->addr.ipv4.port = port_network_order;
}

/**
 * @brief Initialize an endpoint with an IPv6 address and port.
 * @param[out] ep Destination endpoint structure.
 * @param[in] ip 16-byte IPv6 address in network byte order.
 * @param[in] port_network_order Port in network byte order.
 */
static inline void x3t_endpoint_set_ipv6(x3t_endpoint_t* ep, const uint8_t ip[16], uint16_t port_network_order) {
    if (!ep || !ip)
        return;
    memset(ep, 0, sizeof(*ep));
    ep->type = X3T_EP_IPV6;
    ep->len = 18;
    memcpy(ep->addr.ipv6.ip, ip, 16);
    ep->addr.ipv6.port = port_network_order;
}

/**
 * @brief Initialize an endpoint with a CAN identifier and bus ID.
 * @param[out] ep Destination endpoint structure.
 * @param[in] can_id CAN identifier.
 * @param[in] bus_id CAN bus or channel index.
 */
static inline void x3t_endpoint_set_can(x3t_endpoint_t* ep, uint32_t can_id, uint8_t bus_id) {
    if (!ep)
        return;
    memset(ep, 0, sizeof(*ep));
    ep->type = X3T_EP_CAN;
    ep->len = 5;
    ep->addr.can.can_id = can_id;
    ep->addr.can.bus_id = bus_id;
}

/**
 * @brief Initialize an endpoint with a serial / RS-485 node ID.
 * @param[out] ep Destination endpoint structure.
 * @param[in] node_id Device address on the serial bus.
 */
static inline void x3t_endpoint_set_serial(x3t_endpoint_t* ep, uint16_t node_id) {
    if (!ep)
        return;
    memset(ep, 0, sizeof(*ep));
    ep->type = X3T_EP_SERIAL;
    ep->len = 2;
    ep->addr.serial.node_id = node_id;
}

/**
 * @brief Initialize an endpoint with a shared memory peer PID and slot ID.
 * @param[out] ep Destination endpoint structure.
 * @param[in] pid Peer process identifier.
 * @param[in] slot_id Channel or peer slot index.
 */
static inline void x3t_endpoint_set_shm(x3t_endpoint_t* ep, uint32_t pid, uint32_t slot_id) {
    if (!ep)
        return;
    memset(ep, 0, sizeof(*ep));
    ep->type = X3T_EP_SHM;
    ep->len = 8;
    ep->addr.shm.pid = pid;
    ep->addr.shm.slot_id = slot_id;
}

/**
 * @brief Compares two endpoints for logical address equality.
 *
 * Compares only active addressing fields according to endpoint family,
 * ignoring union/padding bytes.
 *
 * @param a First endpoint.
 * @param b Second endpoint.
 * @return true if endpoints represent the same address, false otherwise.
 */
static inline bool x3t_endpoint_equal(const x3t_endpoint_t* a, const x3t_endpoint_t* b) {
    if (a == b)
        return true;
    if (!a || !b)
        return false;
    if (a->type != b->type)
        return false;
    switch (a->type) {
        case X3T_EP_IPV4:
            return (a->addr.ipv4.ip == b->addr.ipv4.ip) &&
                   (a->addr.ipv4.port == b->addr.ipv4.port);
        case X3T_EP_IPV6:
            return (a->addr.ipv6.port == b->addr.ipv6.port) &&
                   (memcmp(a->addr.ipv6.ip, b->addr.ipv6.ip, 16) == 0);
        case X3T_EP_CAN:
            return (a->addr.can.can_id == b->addr.can.can_id) &&
                   (a->addr.can.bus_id == b->addr.can.bus_id);
        case X3T_EP_SERIAL:
            return (a->addr.serial.node_id == b->addr.serial.node_id);
        case X3T_EP_SHM:
            return (a->addr.shm.pid == b->addr.shm.pid) &&
                   (a->addr.shm.slot_id == b->addr.shm.slot_id);
        default:
            return false;
    }
}

/* ========================================================================== */
/* Batch I/O Structures (Scatter-Gather TX & Driver-Allocated RX)              */
/* ========================================================================== */

#ifndef _X3T_IOVEC_DEFINED_
#define _X3T_IOVEC_DEFINED_
/**
 * @struct x3t_iovec
 * @brief Scatter-gather buffer element for zero-copy transmissions.
 */
typedef struct x3t_iovec {
    const void* iov_base;   /**< Pointer to contiguous buffer segment. */
    size_t      iov_len;    /**< Length of buffer segment in bytes. */
} x3t_iovec_t;
#endif

/**
 * @struct x3t_tx_msg
 * @brief Outgoing transmission message descriptor supporting scatter-gather buffers.
 */
typedef struct x3t_tx_msg {
    x3t_endpoint_t      dst;        /**< Destination network endpoint. */
    const x3t_iovec_t*  iov;        /**< Array of buffer chunks (header + payload). */
    size_t              iov_count;  /**< Number of iovec chunks in array. */
    uint32_t            flags;      /**< Reserved transmission flags. */
} x3t_tx_msg_t;

/**
 * @struct x3t_rx_msg
 * @brief Incoming received message descriptor with driver-allocated payload.
 */
typedef struct x3t_rx_msg {
    x3t_endpoint_t  src;            /**< Source network endpoint of sender. */
    void*           payload;        /**< Pointer to continuous buffer allocated by driver. */
    size_t          len;            /**< Exact byte length of received payload. */
    void*           driver_priv;    /**< Driver-internal context token used in release_batch. */
} x3t_rx_msg_t;

/* ========================================================================== */
/* Capabilities and Limits                                                    */
/* ========================================================================== */

/**
 * @enum x3t_transport_cap_flag
 * @brief Capability bitmask flags reported in #x3t_transport_caps_t::flags.
 */
typedef enum x3t_transport_cap_flag {
    X3T_CAP_MULTI_CLIENT    = (1u << 0), /**< Server/handle supports N simultaneous remote peers via dst/src routing. */
    X3T_CAP_BROADCAST       = (1u << 1), /**< Supports broadcast transmission (X3T_OPT_BROADCAST). */
    X3T_CAP_RELIABLE        = (1u << 2), /**< Reliable lossless delivery (connection/ring guaranteed). */
    X3T_CAP_ORDERED         = (1u << 3), /**< Strictly preserves message ordering per peer. */
    X3T_CAP_IPC_LOCAL       = (1u << 4)  /**< Local host inter-process communication channel. */
} x3t_transport_cap_flag_t;

/**
 * @struct x3t_transport_caps
 * @brief Capabilities and runtime limits reported by the driver.
 */
typedef struct x3t_transport_caps {
    size_t   max_payload_size;  /**< Current effective MTU in bytes. */
    size_t   max_batch_size;    /**< Maximum packets supported in a single batch call. */
    uint32_t flags;             /**< Bitmask of #x3t_transport_cap_flag_t feature flags. */
} x3t_transport_caps_t;

/* ========================================================================== */
/* Transport Operations Table (VTable) & Base Handle                          */
/* ========================================================================== */

/* Forward declaration for memory pool */
struct x3t_mempool;
typedef struct x3t_mempool x3t_mempool_t;

typedef struct x3t_transport x3t_transport_t;

/**
 * @struct x3t_transport_ops
 * @brief Virtual method table implemented by transport drivers.
 */
typedef struct x3t_transport_ops {
    /** @brief Human-readable name of the transport driver (e.g. "udp", "tcp", "shm"). */
    const char*  name;

    /** @brief Total size in bytes of the driver-specific transport structure. */
    size_t       storage_size;

    /** @brief Allocate and initialize a dynamic transport instance. */
    x3t_result_t (*create)(x3t_transport_t** out_transport, const void* config);

    /** @brief Initialize a pre-allocated static transport instance (zero heap). */
    x3t_result_t (*init_static)(x3t_transport_t* storage, size_t storage_size, const void* config);

    /** @brief Destroy transport instance and free internal resources. */
    void         (*destroy)(x3t_transport_t* t);

    /** @brief Open the underlying communication channel. */
    x3t_result_t (*open)(x3t_transport_t* t);

    /** @brief Close the communication channel. */
    x3t_result_t (*close)(x3t_transport_t* t);

    /** @brief Transmit a batch of outgoing scatter-gather messages. */
    int          (*send_batch)(x3t_transport_t* t, const x3t_tx_msg_t* msgs, size_t count);

    /** @brief Receive a batch of incoming messages. */
    int          (*recv_batch)(x3t_transport_t* t, x3t_rx_msg_t* msgs, size_t max_count);

    /** @brief Release received message buffers back to the driver. */
    void         (*release_batch)(x3t_transport_t* t, x3t_rx_msg_t* msgs, size_t count);

    /** @brief Query driver capabilities and limits. */
    void         (*get_caps)(const x3t_transport_t* t, x3t_transport_caps_t* out_caps);

    /** @brief Set transport option. */
    x3t_result_t (*set_opt)(x3t_transport_t* t, uint32_t opt, void* optval, size_t optlen);

    /** @brief Get transport option. */
    x3t_result_t (*get_opt)(const x3t_transport_t* t, uint32_t opt, void* optval, size_t* optlen);

    /** @brief Poll socket/channel readiness. */
    x3t_result_t (*poll)(x3t_transport_t* t, uint32_t timeout_ms);
} x3t_transport_ops_t;

/**
 * @struct x3t_transport
 * @brief Base structure for all transport driver instances.
 *
 * Specific driver structures (e.g. x3t_udp_transport_t) embed this structure
 * as their first member at offset 0, enabling zero-cost polymorphism.
 */
struct x3t_transport {
    const x3t_transport_ops_t* ops;             /**< Driver operations VTable (offset 0). */
    int                        flags;           /**< Driver internal state flags. */
    uint32_t                   max_payload_size;/**< Currently configured maximum payload MTU. */
    uint32_t                   max_batch_size;  /**< Maximum batch size limit. */
    uint32_t                   timeout_ms;      /**< Default timeout in milliseconds. */
    x3t_mempool_t*             rx_pool;         /**< Memory pool for zero-allocation packet loans. */
    bool                       owns_rx_pool;    /**< True if rx_pool was created internally. */
    bool                       is_static;       /**< True if instance was statically allocated. */
};

/* ========================================================================== */
/* Driver Operations VTables (extern)                                         */
/* ========================================================================== */

/** @brief UDP datagram transport driver operations. */
extern const x3t_transport_ops_t x3t_transport_udp_ops;

/** @brief TCP stream transport driver operations. */
extern const x3t_transport_ops_t x3t_transport_tcp_ops;

/** @brief Shared memory IPC transport driver operations. */
extern const x3t_transport_ops_t x3t_transport_shm_ops;

/* ========================================================================== */
/* Public API Functions (Inline Trampolines with Design by Contract)           */
/* ========================================================================== */

/**
 * @brief Create and initialize a transport instance using a specified driver VTable.
 * @param[out] out_transport Pointer to store the newly created transport handle.
 * @param[in] ops Pointer to driver operations VTable (if NULL, defaults to x3t_transport_udp_ops).
 * @param[in] config Optional driver-specific configuration struct (or NULL for defaults).
 * @return X3T_OK on success, or negative error code on failure.
 */
static inline x3t_result_t x3t_transport_create(x3t_transport_t** out_transport,
                                               const x3t_transport_ops_t* ops,
                                               const void* config) {
    if (!out_transport)
        return X3T_ERR_INVALID_ARG;
    if (!ops)
        ops = &x3t_transport_udp_ops;
    assert(ops->create && "Driver create method must not be NULL (contract violation)");
    if (!ops->create)
        return X3T_ERR_UNSUPPORTED;
    return ops->create(out_transport, config);
}

/**
 * @brief Initialize a statically pre-allocated transport instance (zero heap allocation).
 * @param[in,out] storage Memory buffer to initialize the transport in.
 * @param[in] storage_size Byte size of storage (must be >= ops->storage_size).
 * @param[in] ops Pointer to driver operations VTable (if NULL, defaults to x3t_transport_udp_ops).
 * @param[in] config Optional driver-specific configuration struct (or NULL for defaults).
 * @return X3T_OK on success, or negative error code on failure.
 */
static inline x3t_result_t x3t_transport_init_static(x3t_transport_t* storage,
                                                    size_t storage_size,
                                                    const x3t_transport_ops_t* ops,
                                                    const void* config) {
    if (!storage)
        return X3T_ERR_INVALID_ARG;
    if (!ops)
        ops = &x3t_transport_udp_ops;
    if (storage_size < ops->storage_size)
        return X3T_ERR_NO_MEM;
    assert(ops->init_static && "Driver init_static method must not be NULL (contract violation)");
    if (!ops->init_static)
        return X3T_ERR_UNSUPPORTED;
    return ops->init_static(storage, storage_size, config);
}

/**
 * @brief Convenience helper to create a UDP transport instance.
 */
static inline x3t_result_t x3t_transport_create_udp(x3t_transport_t** out_transport, const void* config) {
    return x3t_transport_create(out_transport, &x3t_transport_udp_ops, config);
}

/**
 * @brief Convenience helper to create a TCP transport instance.
 */
static inline x3t_result_t x3t_transport_create_tcp(x3t_transport_t** out_transport, const void* config) {
    return x3t_transport_create(out_transport, &x3t_transport_tcp_ops, config);
}

/**
 * @brief Convenience helper to create a Shared Memory IPC transport instance.
 */
static inline x3t_result_t x3t_transport_create_shm(x3t_transport_t** out_transport, const void* config) {
    return x3t_transport_create(out_transport, &x3t_transport_shm_ops, config);
}

/**
 * @brief Destroy a transport instance and free all associated resources.
 * @param[in] t Transport handle to destroy.
 */
static inline void x3t_transport_destroy(x3t_transport_t* t) {
    if (!t)
        return;
    assert(t->ops && "Transport VTable must not be NULL (contract violation)");
    assert(t->ops->destroy && "destroy operation not implemented (contract violation)");
    if (!t->ops || !t->ops->destroy)
        return;
    t->ops->destroy(t);
}

/**
 * @brief Open the underlying communication channel (e.g. socket bind or connect).
 * @param[in] t Transport handle.
 * @return X3T_OK on success, or negative error code on failure.
 */
static inline x3t_result_t x3t_transport_open(x3t_transport_t* t) {
    assert(t && "Transport handle must not be NULL (contract violation)");
    if (!t || !t->ops)
        return X3T_ERR_INVALID_ARG;
    assert(t->ops->open && "open operation not implemented (contract violation)");
    if (!t->ops->open)
        return X3T_ERR_UNSUPPORTED;
    return t->ops->open(t);
}

/**
 * @brief Close the underlying communication channel.
 * @param[in] t Transport handle.
 * @return X3T_OK on success, or negative error code on failure.
 */
static inline x3t_result_t x3t_transport_close(x3t_transport_t* t) {
    assert(t && "Transport handle must not be NULL (contract violation)");
    if (!t || !t->ops)
        return X3T_ERR_INVALID_ARG;
    assert(t->ops->close && "close operation not implemented (contract violation)");
    if (!t->ops->close)
        return X3T_ERR_UNSUPPORTED;
    return t->ops->close(t);
}

/**
 * @brief Retrieve current driver capabilities, limits, and active MTU.
 * @param[in] t Transport handle.
 * @param[out] out_caps Pointer to structure receiving capability info.
 */
static inline void x3t_transport_get_caps(const x3t_transport_t* t, x3t_transport_caps_t* out_caps) {
    assert(t && "Transport handle must not be NULL (contract violation)");
    assert(out_caps && "out_caps must not be NULL (contract violation)");
    if (!t || !out_caps || !t->ops || !t->ops->get_caps)
        return;
    t->ops->get_caps(t, out_caps);
}

/**
 * @brief Set or adjust a transport configuration option.
 * @param[in] t Transport handle.
 * @param[in] opt Option identifier (from #x3t_standard_opt_t or driver-specific enum).
 * @param[in,out] optval Pointer to option value. If clamped, updated with effective value.
 * @param[in] optlen Byte size of data pointed to by @p optval.
 * @return X3T_OK if exactly applied, X3T_OK_CLAMPED if clamped, or negative error code.
 */
static inline x3t_result_t x3t_transport_set_opt(x3t_transport_t* t, uint32_t opt, void* optval, size_t optlen) {
    assert(t && "Transport handle must not be NULL (contract violation)");
    if (!t || !t->ops)
        return X3T_ERR_INVALID_ARG;
    assert(t->ops->set_opt && "set_opt operation not implemented (contract violation)");
    if (!t->ops->set_opt)
        return X3T_ERR_UNSUPPORTED;
    return t->ops->set_opt(t, opt, optval, optlen);
}

/**
 * @brief Query the current value of a transport configuration option.
 * @param[in] t Transport handle.
 * @param[in] opt Option identifier.
 * @param[out] optval Buffer to receive option value.
 * @param[in,out] optlen In: buffer size; Out: actual bytes written.
 * @return X3T_OK on success, or negative error code on failure.
 */
static inline x3t_result_t x3t_transport_get_opt(const x3t_transport_t* t, uint32_t opt, void* optval, size_t* optlen) {
    assert(t && "Transport handle must not be NULL (contract violation)");
    if (!t || !t->ops)
        return X3T_ERR_INVALID_ARG;
    assert(t->ops->get_opt && "get_opt operation not implemented (contract violation)");
    if (!t->ops->get_opt)
        return X3T_ERR_UNSUPPORTED;
    return t->ops->get_opt(t, opt, optval, optlen);
}

/**
 * @brief Rapidly submit a batch of packets to the kernel / bus hardware.
 * @param[in] t Transport handle.
 * @param[in] msgs Array of outgoing message descriptors.
 * @param[in] count Number of messages in @p msgs array.
 * @return Number of messages successfully queued/sent (>= 0), or negative error code if 0 sent.
 */
static inline int x3t_transport_send_batch(x3t_transport_t* t, const x3t_tx_msg_t* msgs, size_t count) {
    assert(t && "Transport handle must not be NULL (contract violation)");
    if (!t || !t->ops)
        return X3T_ERR_INVALID_ARG;
    assert(t->ops->send_batch && "send_batch operation not implemented (contract violation)");
    if (!t->ops->send_batch)
        return X3T_ERR_UNSUPPORTED;
    return t->ops->send_batch(t, msgs, count);
}

/**
 * @brief Rapidly retrieve a batch of incoming packets.
 * @param[in] t Transport handle.
 * @param[out] msgs Destination array to receive incoming message descriptors.
 * @param[in] max_count Maximum number of messages @p msgs can hold.
 * @return Number of messages received (>= 0), or #X3T_ERR_WOULD_BLOCK if no packets available.
 */
static inline int x3t_transport_recv_batch(x3t_transport_t* t, x3t_rx_msg_t* msgs, size_t max_count) {
    assert(t && "Transport handle must not be NULL (contract violation)");
    if (!t || !t->ops)
        return X3T_ERR_INVALID_ARG;
    assert(t->ops->recv_batch && "recv_batch operation not implemented (contract violation)");
    if (!t->ops->recv_batch)
        return X3T_ERR_UNSUPPORTED;
    return t->ops->recv_batch(t, msgs, max_count);
}

/**
 * @brief Release receive message buffers back to the driver.
 * @param[in] t Transport handle.
 * @param[in,out] msgs Array of previously received messages to release.
 * @param[in] count Number of messages to release.
 */
static inline void x3t_transport_release_batch(x3t_transport_t* t, x3t_rx_msg_t* msgs, size_t count) {
    assert(t && "Transport handle must not be NULL (contract violation)");
    if (!t || !t->ops || !t->ops->release_batch)
        return;
    t->ops->release_batch(t, msgs, count);
}

/**
 * @brief Wait / poll for readiness of incoming or outgoing I/O.
 * @param[in] t Transport handle.
 * @param[in] timeout_ms Maximum time to wait in milliseconds (0 = non-blocking, (uint32_t)-1 = infinite).
 * @return X3T_OK if packets are ready, X3T_ERR_WOULD_BLOCK on timeout, or negative error code.
 */
static inline x3t_result_t x3t_transport_poll(x3t_transport_t* t, uint32_t timeout_ms) {
    assert(t && "Transport handle must not be NULL (contract violation)");
    if (!t || !t->ops)
        return X3T_ERR_INVALID_ARG;
    assert(t->ops->poll && "poll operation not implemented (contract violation)");
    if (!t->ops->poll)
        return X3T_ERR_UNSUPPORTED;
    return t->ops->poll(t, timeout_ms);
}

/**
 * @brief Format a network endpoint into a human-readable string.
 *
 * Supported formats:
 * - IPv4: "127.0.0.1:8080"
 * - IPv6: "[::1]:8080"
 * - CAN:  "can0:0x123"
 * - Serial: "serial:42"
 * - SHM:  "shm:1234:0"
 *
 * @param[out] dst Output character buffer to receive the formatted string.
 * @param[in] dstlen Size of the output buffer in bytes.
 * @param[in] ep Pointer to endpoint structure to format.
 * @return X3T_OK on success, X3T_ERR_NO_MEM if buffer is too small, or negative error code.
 */
extern x3t_result_t x3t_endpoint_to_string(char* dst, size_t dstlen, const x3t_endpoint_t* ep);

/**
 * @brief Parse a human-readable string into a network endpoint structure.
 *
 * Supported formats:
 * - IPv4: "127.0.0.1:8080" or "127.0.0.1" (port defaults to 0)
 * - IPv6: "[::1]:8080"
 * - CAN:  "can0:0x123" or "can0:123"
 * - Serial: "serial:42"
 * - SHM:  "shm:1234:0" or "shm:1234" (slot_id defaults to 0)
 *
 * @param[out] ep Pointer to destination endpoint structure.
 * @param[in] src Input null-terminated string to parse.
 * @return X3T_OK on success, or X3T_ERR_INVALID_ARG if parsing fails.
 */
extern x3t_result_t x3t_string_to_endpoint(x3t_endpoint_t* ep, const char* src);

_X3T_END_EXTERN_C()

#endif /* _X3T_TRANSPORT_H_ */

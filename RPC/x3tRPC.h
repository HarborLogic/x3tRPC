/**
 * @file x3tRPC.h
 * @brief High-Performance, Lock-Free Remote Procedure Call (RPC) Framework.
 *
 * Built on top of the lib/x3tlib foundation library (lock-free SPSC queues, memory pools,
 * threads, ring buffers) and lib/transport virtual transport layer (UDP, TCP, SHM).
 *
 * Core Architectural Characteristics:
 * - Pluggable Transport Drivers: Defaults to UDP, fully supports TCP stream and SHM IPC.
 * - Lock-Free Multi-Threaded Server: Pinned worker thread pool with per-worker memory
 *   arenas and dual-priority wait-free SPSC queues (HIGHPRIOR vs normal).
 * - Uniform Procedure Registration: Type-safe argument descriptors (proc_argd_t),
 *   supporting IN, OUT, INOUT directions, scalar and variable-length arrays, and structs.
 * - Wire Protocol: Compact 32-byte header in little-endian byte order, monotonic call correlation,
 *   service procedures (bit 31), and live catalog synchronization (CATALOG_PUSH).
 * - Zero-Copy In-Place Crypto & Monitor Hooks: Dedicated headroom and tailroom reserved
 *   inside TX/RX pool slabs for in-place AEAD encryption without intermediate allocations.
 * - Authentication & Security: Constant-time string token auth, exponential ban backoff
 *   keyed by endpoint (IP+port), and silent drop of banned traffic.
 * - Client Engine: Thread-safe client with background I/O thread managing 1000ms heartbeats,
 *   automatic ARQ retransmissions, catalog caching, sync calls (with timeout), and async callbacks.
 */

#ifndef _X3T_RPC_H_
#define _X3T_RPC_H_

#include <stdint.h>
#include <stdbool.h>
#include <stddef.h>
#include <string.h>

#if defined(__has_include)
#  if __has_include("transport.h")
#    include "transport.h"
#    include "inetsockopt.h"
#    include "transport_tcp.h"
#    include "transport_shm.h"
#  elif __has_include("../lib/transport/transport.h")
#    include "../lib/transport/transport.h"
#    include "../lib/transport/inetsockopt.h"
#    include "../lib/transport/transport_tcp.h"
#    include "../lib/transport/transport_shm.h"
#  elif __has_include("../transport/transport.h")
#    include "../transport/transport.h"
#    include "../transport/inetsockopt.h"
#    include "../transport/transport_tcp.h"
#    include "../transport/transport_shm.h"
#  else
#    include "transport.h"
#    include "inetsockopt.h"
#    include "transport_tcp.h"
#    include "transport_shm.h"
#  endif
#else
#  include "transport.h"
#  include "inetsockopt.h"
#  include "transport_tcp.h"
#  include "transport_shm.h"
#endif

#if defined(__has_include)
#  if __has_include("x3tlib.h")
#    include "x3tlib.h"
#  elif __has_include("../lib/x3tlib/x3tlib.h")
#    include "../lib/x3tlib/x3tlib.h"
#  else
#    include "x3tlib.h"
#  endif
#else
#  include "x3tlib.h"
#endif

#if defined(__cplusplus)
extern "C" {
#endif

/* ========================================================================== */
/* Wire Protocol Constants & Limits                                           */
/* ========================================================================== */

/** @brief 4-byte wire magic number for x3tRPC protocol frames ('X','3','R','P'). */
#define X3TRPC_WIRE_MAGIC           0x58335250u

/** @brief Wire protocol major version. */
#define X3TRPC_WIRE_VERSION_MAJOR   1u

/** @brief Wire protocol minor version. */
#define X3TRPC_WIRE_VERSION_MINOR   0u

/** @brief Combined wire protocol version word. */
#define X3TRPC_WIRE_VERSION         ((X3TRPC_WIRE_VERSION_MAJOR << 8u) | X3TRPC_WIRE_VERSION_MINOR)

/** @brief Default heartbeat period in milliseconds (1 second). */
#define X3TRPC_DEFAULT_HEARTBEAT_MS 1000u

/** @brief Default session expiration timeout in milliseconds (5 seconds). */
#define X3TRPC_DEFAULT_SESSION_TIMEOUT_MS 5000u

/** @brief Default RPC call timeout in milliseconds (5 seconds). */
#define X3TRPC_DEFAULT_CALL_TIMEOUT_MS 5000u

/** @brief Default ARQ retransmission interval in milliseconds. */
#define X3TRPC_DEFAULT_RETRY_INTERVAL_MS 500u

/** @brief Default ARQ retransmission retry count. */
#define X3TRPC_DEFAULT_MAX_RETRIES  3u

/** @brief Maximum length of procedure names including trailing NUL. */
#define X3TRPC_MAX_NAME_LEN         64u

/** @brief Maximum number of arguments per procedure descriptor. */
#define X3TRPC_MAX_ARGS             32u

/** @brief Maximum length of authentication secret strings. */
#define X3TRPC_MAX_AUTH_SECRET_LEN  128u

/** @brief Maximum registered procedures per server instance. */
#define X3TRPC_MAX_PROCEDURES       512u

/** @brief Maximum active client sessions per server instance. */
#define X3TRPC_MAX_SESSIONS         1024u

/** @brief Maximum tracked pending calls per client instance. */
#define X3TRPC_MAX_PENDING_CALLS    1024u

/* ========================================================================== */
/* Wire Message Types                                                         */
/* ========================================================================== */

typedef enum x3trpc_msg_type {
    X3TRPC_MSG_CALL_REQ     = 0x01, /**< Procedure call request (client -> server). */
    X3TRPC_MSG_CALL_RESP    = 0x02, /**< Procedure call response (server -> client). */
    X3TRPC_MSG_HEARTBEAT    = 0x03, /**< Keep-alive / RTT probe / catalog sync. */
    X3TRPC_MSG_CATALOG_PUSH = 0x04, /**< Dynamic catalog update push (server -> client). */
    X3TRPC_MSG_ERROR        = 0x05  /**< System error notification (auth, ban, version). */
} x3trpc_msg_type_t;

/* ========================================================================== */
/* Wire Header Flags                                                          */
/* ========================================================================== */

#define X3TRPC_WIRE_FLAG_ONEWAY     (1u << 0) /**< One-way call: no response expected. */
#define X3TRPC_WIRE_FLAG_HIGHPRIOR  (1u << 1) /**< High-priority expedited message. */
#define X3TRPC_WIRE_FLAG_CRYPTO     (1u << 2) /**< Payload was transformed by crypto hook. */
#define X3TRPC_WIRE_FLAG_FRAG       (1u << 3) /**< Message is fragmented across packets. */
#define X3TRPC_WIRE_FLAG_CHECKSUM   (1u << 4) /**< Packet/fragment contains hardware CRC32-C trailer. */

/* ========================================================================== */
/* Wire Header Structure (Fixed 32 Bytes, Little-Endian Byte Order)           */
/* ========================================================================== */

#pragma pack(push, 1)
/**
 * @struct x3trpc_wire_hdr
 * @brief Fixed 32-byte header prepended to every x3tRPC datagram / frame.
 */
typedef struct x3trpc_wire_hdr {
    uint32_t magic;           /**< Framing magic number (X3TRPC_WIRE_MAGIC). */
    uint16_t version;         /**< Protocol version (X3TRPC_WIRE_VERSION). */
    uint8_t  msg_type;        /**< Message type (x3trpc_msg_type_t). */
    uint8_t  flags;           /**< Wire flags bitmask (X3TRPC_WIRE_FLAG_*). */
    uint64_t session_id;      /**< Client session ID (0 prior to auth). */
    uint32_t call_id;         /**< Monotonic call correlation identifier. */
    uint32_t proc_id;         /**< Procedure identifier (bit 31 = service proc). */
    uint32_t catalog_version; /**< Server catalog generation counter. */
    uint32_t payload_len;     /**< Byte length of payload following this header. */
} x3trpc_wire_hdr_t;
#pragma pack(pop)

#if defined(__cplusplus)
static_assert(sizeof(x3trpc_wire_hdr_t) == 32u, "x3trpc_wire_hdr_t must be exactly 32 bytes");
#elif defined(__STDC_VERSION__) && (__STDC_VERSION__ >= 201112L)
_Static_assert(sizeof(x3trpc_wire_hdr_t) == 32u, "x3trpc_wire_hdr_t must be exactly 32 bytes");
#endif

#pragma pack(push, 1)
/**
 * @struct x3trpc_frag_hdr
 * @brief Fixed 16-byte fragmentation sub-header following x3trpc_wire_hdr_t
 *        when X3TRPC_WIRE_FLAG_FRAG is set in wire_hdr.flags.
 */
typedef struct x3trpc_frag_hdr {
    uint32_t frag_idx;    /**< Zero-based fragment index (0, 1, ..., frag_count - 1). */
    uint32_t frag_count;  /**< Total number of fragments composing the complete message. */
    uint32_t total_len;   /**< Total byte length of the unfragmented payload. */
    uint32_t frag_offset; /**< Byte offset of this fragment slice within total payload. */
} x3trpc_frag_hdr_t;
#pragma pack(pop)

#if defined(__cplusplus)
static_assert(sizeof(x3trpc_frag_hdr_t) == 16u, "x3trpc_frag_hdr_t must be exactly 16 bytes");
#elif defined(__STDC_VERSION__) && (__STDC_VERSION__ >= 201112L)
_Static_assert(sizeof(x3trpc_frag_hdr_t) == 16u, "x3trpc_frag_hdr_t must be exactly 16 bytes");
#endif

/* ========================================================================== */
/* Status & Error Codes                                                       */
/* ========================================================================== */

typedef enum x3trpc_result {
    X3TRPC_OK                   = 0,   /**< Operation succeeded. */
    X3TRPC_ERR_INVALID_ARG      = -1,  /**< Invalid argument or NULL pointer contract. */
    X3TRPC_ERR_NO_MEM           = -2,  /**< Memory or buffer allocation failed. */
    X3TRPC_ERR_NOT_READY        = -3,  /**< RPC engine or session is not open/connected. */
    X3TRPC_ERR_TIMEOUT          = -4,  /**< Call or connection timed out. */
    X3TRPC_ERR_IO               = -5,  /**< Transport underlying socket/ring error. */
    X3TRPC_ERR_AUTH_FAILED      = -6,  /**< Authentication credentials rejected. */
    X3TRPC_ERR_VERSION_MISMATCH = -7,  /**< Incompatible protocol version. */
    X3TRPC_ERR_BANNED           = -8,  /**< Client endpoint is currently banned. */
    X3TRPC_ERR_NOT_FOUND        = -9,  /**< Procedure not found in catalog. */
    X3TRPC_ERR_DISCONNECTED     = -10, /**< Remote peer closed session or disconnected. */
    X3TRPC_ERR_OVERFLOW         = -11, /**< Queue, catalog, or buffer overflow. */
    X3TRPC_ERR_UNSUPPORTED      = -12  /**< Requested option or feature not supported. */
} x3trpc_result_t;

/* ========================================================================== */
/* Argument Data Types                                                        */
/* ========================================================================== */

typedef enum x3trpc_arg_type {
    X3TRPC_TYPE_VOID     = 0,  /**< Void return or absent parameter. */
    X3TRPC_TYPE_BOOL     = 1,  /**< 1-byte boolean (0 = false, 1 = true). */
    X3TRPC_TYPE_INT8     = 2,  /**< Signed 8-bit integer. */
    X3TRPC_TYPE_UINT8    = 3,  /**< Unsigned 8-bit integer. */
    X3TRPC_TYPE_INT16    = 4,  /**< Signed 16-bit integer. */
    X3TRPC_TYPE_UINT16   = 5,  /**< Unsigned 16-bit integer. */
    X3TRPC_TYPE_INT32    = 6,  /**< Signed 32-bit integer. */
    X3TRPC_TYPE_UINT32   = 7,  /**< Unsigned 32-bit integer. */
    X3TRPC_TYPE_INT64    = 8,  /**< Signed 64-bit integer. */
    X3TRPC_TYPE_UINT64   = 9,  /**< Unsigned 64-bit integer. */
    X3TRPC_TYPE_FLOAT32  = 10, /**< IEEE 754 32-bit single-precision float. */
    X3TRPC_TYPE_FLOAT64  = 11, /**< IEEE 754 64-bit double-precision float. */
    X3TRPC_TYPE_BYTES    = 12, /**< Raw byte array / opaque payload. */
    X3TRPC_TYPE_STRING   = 13, /**< UTF-8 string with length; NUL-terminated. */
    X3TRPC_TYPE_STRUCT   = 14  /**< Raw POD structure of fixed byte size. */
} x3trpc_arg_type_t;

/* ========================================================================== */
/* Argument Flags                                                             */
/* ========================================================================== */

#define X3TRPC_ARG_IN         (1u << 0) /**< Transmitted from caller to remote procedure. */
#define X3TRPC_ARG_OUT        (1u << 1) /**< Returned from procedure to caller (omitted in request). */
#define X3TRPC_ARG_INOUT      (X3TRPC_ARG_IN | X3TRPC_ARG_OUT) /**< Bidirectional argument. */
#define X3TRPC_ARG_VARLEN     (1u << 2) /**< Variable element count (count field = maximum cap). */
#define X3TRPC_ARG_OPTIONAL   (1u << 3) /**< Optional argument (may be omitted/null). */
#define X3TRPC_ARG_RAW_ENDIAN (1u << 4) /**< Do not perform byte order swapping. */
#define X3TRPC_ARG_SENSITIVE  (1u << 5) /**< Sensitive credential/key: zero memory after use. */
#define X3TRPC_ARG_ZERO_COPY  (1u << 6) /**< Zero-copy hint: read directly from RX buffer. */

/* ========================================================================== */
/* Argument Descriptor & Argument Value Structures                            */
/* ========================================================================== */

/**
 * @struct proc_argd
 * @brief Static descriptor describing an argument in a procedure signature.
 */
typedef struct proc_argd {
    uint16_t    type;       /**< Argument type (x3trpc_arg_type_t). */
    uint16_t    flags;      /**< Direction & behavior flags (X3TRPC_ARG_*). */
    uint32_t    elem_size;  /**< Size of one element in bytes. */
    uint32_t    count;      /**< Element count (1 = scalar, >1 = fixed array, max if VARLEN). */
    const char* name;       /**< Optional human-readable argument name. */
} proc_argd_t;

typedef proc_argd_t x3trpc_proc_argd_t;

/**
 * @struct x3trpc_arg
 * @brief Runtime container passing an argument's data, count, and buffer capacity.
 */
typedef struct x3trpc_arg {
    uint16_t type;          /**< Argument type (x3trpc_arg_type_t). */
    uint16_t flags;         /**< Argument flags (X3TRPC_ARG_*). */
    uint32_t elem_size;     /**< Size of one element in bytes. */
    uint32_t count;         /**< Current actual element count. */
    uint32_t capacity;      /**< Buffer capacity in elements (for OUT/INOUT writes). */
    void*    data;          /**< Pointer to contiguous memory buffer. */
} x3trpc_arg_t;

/* ========================================================================== */
/* Procedure Options Flags                                                    */
/* ========================================================================== */

#define X3TRPC_PO_ONEWAY       (1u << 0) /**< One-way invocation: caller never waits for response. */
#define X3TRPC_HIGHPRIOR       (1u << 1) /**< Expedited high-priority queue; bypasses normal queue. */
#define X3TRPC_PO_IDEMPOTENT   (1u << 2) /**< Safe to replay on network retransmission. */
#define X3TRPC_PO_ALLOW_UNAUTH (1u << 3) /**< Allowed before successful authentication (e.g. AUTH). */
#define X3TRPC_SERVICE_PROC    (1u << 31) /**< Bit 31: built-in server service procedure. */

/* ========================================================================== */
/* Built-in Service Procedures                                                */
/* ========================================================================== */

#define X3TRPC_SVC_AUTH        (X3TRPC_SERVICE_PROC | 1u) /**< Authenticate session with secret token. */
#define X3TRPC_SVC_GET_CATALOG (X3TRPC_SERVICE_PROC | 2u) /**< Retrieve full catalog of procedures. */
#define X3TRPC_SVC_HEARTBEAT   (X3TRPC_SERVICE_PROC | 3u) /**< Keep-alive probe & catalog version check. */
#define X3TRPC_SVC_SERVER_INFO (X3TRPC_SERVICE_PROC | 4u) /**< Query server metrics & worker stats. */
#define X3TRPC_SVC_GET_OPT     (X3TRPC_SERVICE_PROC | 5u) /**< Read remote server configuration option. */
#define X3TRPC_SVC_SET_OPT     (X3TRPC_SERVICE_PROC | 6u) /**< Write remote server configuration option. */
#define X3TRPC_SVC_DISCONNECT  (X3TRPC_SERVICE_PROC | 7u) /**< Cleanly terminate client session. */

/* ========================================================================== */
/* Callback Signatures & Descriptors                                          */
/* ========================================================================== */

typedef struct x3trpc_server x3trpc_server_t;
typedef struct x3trpc_client x3trpc_client_t;

/**
 * @struct x3trpc_call_info
 * @brief Metadata supplied to a procedure callback during execution.
 */
typedef struct x3trpc_call_info {
    uint64_t       session_id;      /**< Calling client's authenticated session ID. */
    uint32_t       call_id;         /**< Monotonic call correlation ID. */
    uint32_t       proc_id;         /**< Procedure index being executed. */
    uint32_t       proc_flags;      /**< Configured flags on the procedure. */
    uint64_t       rx_timestamp_us; /**< Monotonic receive timestamp in microseconds. */
    x3t_endpoint_t peer;            /**< Network endpoint of calling client. */
    void*          worker_ctx;      /**< Opaque per-worker arena/context pointer. */
} x3trpc_call_info_t;

/**
 * @brief Unified procedure handler callback signature.
 *
 * All registered RPC procedures use this exact signature.
 *
 * @param server Pointer to the host RPC server instance.
 * @param call Metadata regarding the current invocation.
 * @param args Array of argument values (IN arguments populated; OUT/INOUT to be written).
 * @param arg_count Number of elements in @p args array.
 * @param userptr User pointer supplied at procedure registration.
 * @param ctxptr Context pointer (used for C++ `this` pointer).
 * @return 0 on success, or non-zero application-defined error code.
 */
typedef int32_t (*x3trpc_proc_cb_t)(
    x3trpc_server_t*          server,
    const x3trpc_call_info_t* call,
    x3trpc_arg_t*             args,
    size_t                    arg_count,
    void*                     userptr,
    void*                     ctxptr
);

/**
 * @struct x3trpc_proc_desc
 * @brief Configuration structure for registering a procedure on an RPC server.
 */
typedef struct x3trpc_proc_desc {
    const char*        name;             /**< Unique procedure name (e.g. "sensor.read"). */
    uint32_t           flags;            /**< Flags bitmask (X3TRPC_PO_*). */
    uint32_t           max_exec_time_us; /**< Soft execution deadline in microseconds. */
    const proc_argd_t* args;             /**< Array of argument descriptors. */
    size_t             arg_count;        /**< Number of descriptors in @p args. */
    x3trpc_proc_cb_t   callback;         /**< Unified procedure handler. */
    void*              userptr;          /**< Arbitrary user pointer passed to callback. */
    void*              ctxptr;           /**< Context pointer passed to callback (C++ `this`). */
} x3trpc_proc_desc_t;

/**
 * @brief Client asynchronous completion callback signature.
 *
 * @param client Client instance receiving the response.
 * @param rpc_status @c X3TRPC_OK, or negative error code, or procedure return code.
 * @param out_args Array containing returned OUT and INOUT arguments (valid for duration of callback).
 * @param out_count Number of returned arguments.
 * @param userptr User pointer supplied at call invocation.
 * @param ctxptr Context pointer supplied at call invocation (C++ `this`).
 */
typedef void (*x3trpc_async_cb_t)(
    x3trpc_client_t*    client,
    int32_t             rpc_status,
    const x3trpc_arg_t* out_args,
    size_t              out_count,
    void*               userptr,
    void*               ctxptr
);

/* ========================================================================== */
/* Security, Ban Policy & Crypto Hooks                                        */
/* ========================================================================== */

/**
 * @struct x3trpc_ban_policy
 * @brief Configures protection against authentication brute force and version mismatch floods.
 */
typedef struct x3trpc_ban_policy {
    bool     enabled;           /**< true = active (default); false = disabled (in tests). */
    uint32_t max_free_failures; /**< Allowed failed auth attempts before ban (default 3). */
    uint32_t initial_ban_ms;    /**< Initial ban duration in ms (default 1000). */
    uint32_t max_ban_ms;        /**< Maximum ban duration ceiling in ms (default 3600000 = 1 hr). */
    uint32_t backoff_factor;    /**< Multiplier for successive bans (e.g. 2 for 2x exponential). */
    bool     silent_drop;       /**< true = drop banned packets silently without replying. */
    uint32_t decay_window_ms;   /**< Failure counter decay window in ms (0 = default max(60000, max_ban_ms)). */
    bool     ban_by_ip_only;    /**< true = key bans by IP address only (mitigates port hopping); false = IP+port. */
} x3trpc_ban_policy_t;

/**
 * @brief Maximum reserved headroom in packet buffers (in bytes) for cryptographic
 * metadata (e.g., AEAD Initialization Vector / Nonce).
 */
#define X3TRPC_MAX_CRYPTO_HEADROOM_BYTES 64u

/**
 * @brief Maximum reserved tailroom in packet buffers (in bytes) for cryptographic
 * authentication tags (e.g., Poly1305 / AES-GCM Auth Tag, HMAC).
 */
#define X3TRPC_MAX_CRYPTO_TAILROOM_BYTES 64u

/**
 * @struct x3trpc_crypto_hooks
 * @brief Zero-copy in-place encryption/decryption hooks.
 *
 * Utilizes pre-allocated headroom and tailroom inside memory pool slabs so that
 * AEAD encryption/decryption occurs in-place with zero heap allocations and zero copies.
 * Headroom and tailroom are clamped to X3TRPC_MAX_CRYPTO_HEADROOM_BYTES and
 * X3TRPC_MAX_CRYPTO_TAILROOM_BYTES respectively.
 */
typedef struct x3trpc_crypto_hooks {
    uint32_t headroom_bytes; /**< Bytes reserved before plain payload for IV / Nonce. Capped at X3TRPC_MAX_CRYPTO_HEADROOM_BYTES. */
    uint32_t tailroom_bytes; /**< Bytes reserved after plain payload for Auth Tag / MAC. Capped at X3TRPC_MAX_CRYPTO_TAILROOM_BYTES. */
    int32_t (*encrypt_tx)(void* slab_base, size_t headroom, size_t plain_len,
                          size_t tailroom, uint64_t session_id,
                          const x3t_endpoint_t* peer,
                          size_t* out_wire_offset, size_t* out_wire_len,
                          void* userptr);
    int32_t (*decrypt_rx)(void* rx_buf, size_t rx_len, uint64_t session_id,
                          const x3t_endpoint_t* peer,
                          size_t* out_plain_offset, size_t* out_plain_len,
                          void* userptr);
    void*    userptr;        /**< Arbitrary context pointer passed to crypto hooks. */
} x3trpc_crypto_hooks_t;

/**
 * @struct x3trpc_monitor_hook
 * @brief Read-only packet monitoring/tapping hook (0 copy overhead).
 */
typedef struct x3trpc_monitor_hook {
    void (*on_tx)(const void* data, size_t len, const x3t_endpoint_t* dst, void* userptr);
    void (*on_rx)(const void* data, size_t len, const x3t_endpoint_t* src, void* userptr);
    void* userptr;
} x3trpc_monitor_hook_t;

/* ========================================================================== */
/* Server & Client Options                                                    */
/* ========================================================================== */

typedef enum x3trpc_opt {
    X3TRPC_OPT_HEARTBEAT_MS       = 1,  /**< uint32_t: Heartbeat period in ms (0 = disable). */
    X3TRPC_OPT_SESSION_TIMEOUT_MS = 2,  /**< uint32_t: Session inactivity timeout in ms. */
    X3TRPC_OPT_CALL_TIMEOUT_MS    = 3,  /**< uint32_t: Default synchronous call timeout in ms. */
    X3TRPC_OPT_RETRY_INTERVAL_MS  = 4,  /**< uint32_t: ARQ retransmission timer in ms. */
    X3TRPC_OPT_MAX_RETRIES        = 5,  /**< uint32_t: ARQ maximum retransmission retry count. */
    X3TRPC_OPT_AUTH_SECRET        = 6,  /**< const char*: Authentication token string. */
    X3TRPC_OPT_BAN_POLICY         = 7,  /**< x3trpc_ban_policy_t: Security ban policy. */
    X3TRPC_OPT_CRYPTO_HOOKS       = 8,  /**< x3trpc_crypto_hooks_t: In-place crypto hooks. */
    X3TRPC_OPT_MONITOR_HOOK       = 9,  /**< x3trpc_monitor_hook_t: Passive traffic monitor. */
    X3TRPC_OPT_TRANSPORT_HANDLE   = 10, /**< Query-only (x3t_transport_t*): Access underlying transport. */
    X3TRPC_OPT_WORKER_COUNT       = 11, /**< uint32_t: Server worker thread pool count. */
    X3TRPC_OPT_SESSION_ID         = 12, /**< uint64_t: Client session ID assigned by server. */
    X3TRPC_OPT_RECONNECT_ATTEMPTS = 13, /**< uint32_t: Maximum auto-reconnect attempts if connection lost (0 = disabled). */
    X3TRPC_OPT_RECONNECT_BACKOFF_MS = 14, /**< uint32_t: Base backoff interval in ms between reconnect attempts. */
    X3TRPC_OPT_CHECKSUM           = 15  /**< bool: Enable hardware CRC32-C trailer on transmitted packets. */
} x3trpc_opt_t;

/* ========================================================================== */
/* Configuration Structures                                                   */
/* ========================================================================== */

/**
 * @struct x3trpc_server_config
 * @brief Initialization options for creating an RPC server instance.
 */
typedef struct x3trpc_server_config {
    const x3t_transport_ops_t* transport_ops;    /**< Driver ops (NULL = &x3t_transport_udp_ops). */
    const void*                transport_config; /**< Driver-specific config (or NULL for defaults). */
    const char*                bind_ip;          /**< Local IP to bind (e.g. "0.0.0.0", "127.0.0.1"). */
    uint16_t                   bind_port;        /**< Local port (0 = ephemeral). */
    uint32_t                   worker_count;     /**< Worker thread count (0 = auto-detect cores). */
    const char*                auth_secret;      /**< Expected auth secret (NULL = allow all). */
    x3trpc_ban_policy_t        ban_policy;       /**< Ban & brute-force protection policy. */
    x3trpc_crypto_hooks_t      crypto_hooks;     /**< In-place crypto transformation hooks. */
    x3trpc_monitor_hook_t      monitor_hook;     /**< Traffic inspection hook. */
    uint32_t                   heartbeat_ms;     /**< Heartbeat period in ms (0 = default 1000; set X3TRPC_OPT_HEARTBEAT_MS to 0 to disable). */
    uint32_t                   session_timeout_ms;/**< Session timeout in ms (default 5000). */
    bool                       enable_checksum;  /**< Enable hardware CRC32-C trailer on transmitted packets. */
} x3trpc_server_config_t;

/**
 * @struct x3trpc_client_config
 * @brief Initialization options for creating an RPC client instance.
 */
typedef struct x3trpc_client_config {
    const x3t_transport_ops_t* transport_ops;    /**< Driver ops (NULL = &x3t_transport_udp_ops). */
    const void*                transport_config; /**< Driver-specific config (or NULL for defaults). */
    const char*                server_addr;      /**< Target server endpoint string (e.g. "127.0.0.1:8080", "shm:1234:0"). */
    const char*                auth_secret;      /**< Authentication secret token string. */
    x3trpc_crypto_hooks_t      crypto_hooks;     /**< In-place crypto transformation hooks. */
    x3trpc_monitor_hook_t      monitor_hook;     /**< Traffic inspection hook. */
    uint32_t                   default_timeout_ms;/**< Default call timeout in ms (default 5000). */
    uint32_t                   retry_interval_ms;/**< ARQ retransmission interval (default 500). */
    uint32_t                   max_retries;      /**< ARQ retry limit (default 3). */
    uint32_t                   heartbeat_ms;     /**< Heartbeat period in ms (0 = default 1000; set X3TRPC_OPT_HEARTBEAT_MS to 0 to disable). */
    uint32_t                   reconnect_attempts;/**< Maximum auto-reconnect attempts if connection lost/timed out (default 3 when config == NULL; 0 = disabled). */
    uint32_t                   reconnect_backoff_ms;/**< Base backoff interval in ms between reconnect attempts (default 500). */
    bool                       enable_checksum;  /**< Enable hardware CRC32-C trailer on transmitted packets. */
} x3trpc_client_config_t;

/**
 * @struct x3trpc_catalog_entry
 * @brief Cached descriptor of a remote procedure on the client side.
 */
typedef struct x3trpc_catalog_entry {
    uint32_t     proc_id;          /**< Assigned procedure index. */
    uint32_t     flags;            /**< Procedure flags (X3TRPC_PO_*). */
    uint32_t     max_exec_time_us; /**< Soft execution deadline in microseconds. */
    char         name[X3TRPC_MAX_NAME_LEN]; /**< Unique procedure name. */
    proc_argd_t  args[X3TRPC_MAX_ARGS];     /**< Argument descriptors. */
    size_t       arg_count;        /**< Number of argument descriptors. */
} x3trpc_catalog_entry_t;

/**
 * @struct x3trpc_ping_info
 * @brief Latency and RTT metrics (Jacobson/Karn algorithm and periodic heartbeat probes).
 */
typedef struct x3trpc_ping_info {
    uint32_t rtt_ms;      /**< Most recent round-trip latency in ms. */
    uint32_t srtt_ms;     /**< Smoothed round-trip time in ms. */
    uint32_t rttvar_ms;   /**< RTT variance in ms. */
    uint32_t rto_ms;      /**< Current retransmission timeout in ms. */
    uint32_t min_rtt_ms;  /**< Minimum observed round-trip latency in ms. */
    uint32_t max_rtt_ms;  /**< Maximum observed round-trip latency in ms. */
} x3trpc_ping_info_t;

/**
 * @struct x3trpc_conn_stats
 * @brief Live telemetry and traffic statistics for an individual client connection / session.
 */
typedef struct x3trpc_conn_stats {
    uint64_t           session_id;                  /**< Unique 64-bit session ID. */
    x3t_endpoint_t     peer;                        /**< Remote peer endpoint (IP:port). */
    uint64_t           connected_at_ms;             /**< Monotonic clock timestamp (ms) when session was established. */
    uint64_t           duration_ms;                 /**< Session lifetime in ms (now - connected_at_ms). */
    uint64_t           last_activity_ms;            /**< Monotonic clock timestamp (ms) of last received packet. */
    x3trpc_ping_info_t ping;                        /**< Ping and RTT telemetry. */

    /* Throughput (average bytes per second computed over rolling 1-second window) */
    uint64_t           bytes_rcvd_per_sec;          /**< Inbound traffic from this peer in bytes/sec. */
    uint64_t           bytes_sent_per_sec;          /**< Outbound traffic to this peer in bytes/sec. */
    uint64_t           total_bytes_rcvd;            /**< Cumulative inbound bytes from this peer. */
    uint64_t           total_bytes_sent;            /**< Cumulative outbound bytes to this peer. */

    /* Reliability & ARQ metrics */
    uint32_t           corrupted_frags_per_sec;     /**< Checksum mismatch drops per second from this peer. */
    uint32_t           total_corrupted_frags;       /**< Cumulative corrupted fragments dropped. */
    uint32_t           unacked_frags_pending;       /**< Pending fragments currently in reassembly. */
    uint32_t           active_reliable_channels;    /**< Active reliable channels for this session. */
    uint32_t           unacked_frags_per_sec;       /**< Rolling 1-second rate of unacked/pending fragments. */
    uint32_t           active_reliable_channels_per_sec; /**< Rolling 1-second average active reliable channels. */
} x3trpc_conn_stats_t;

/**
 * @struct x3trpc_client_stats
 * @brief Live runtime metrics and telemetry for an RPC client instance.
 */
typedef struct x3trpc_client_stats {
    bool               connected;                   /**< Whether client is currently connected. */
    uint64_t           session_id;                  /**< Assigned session ID. */
    x3t_endpoint_t     server_ep;                   /**< Server endpoint. */
    uint64_t           connected_at_ms;             /**< Monotonic clock timestamp (ms) when connection was established. */
    uint64_t           duration_ms;                 /**< Connection lifetime in ms. */
    x3trpc_ping_info_t ping;                        /**< Client ping & RTT statistics. */

    /* Traffic rates */
    uint64_t           bytes_rcvd_per_sec;          /**< Inbound traffic rate in bytes/sec. */
    uint64_t           bytes_sent_per_sec;          /**< Outbound traffic rate in bytes/sec. */
    uint64_t           total_bytes_rcvd;            /**< Cumulative inbound bytes. */
    uint64_t           total_bytes_sent;            /**< Cumulative outbound bytes. */

    /* Reliability & ARQ metrics */
    uint32_t           corrupted_frags_per_sec;     /**< Checksum mismatch drops per second. */
    uint32_t           total_corrupted_frags;       /**< Cumulative corrupted fragments dropped. */
    uint32_t           unacked_frags_pending;       /**< In-flight fragments awaiting response/ACK. */
    uint32_t           active_reliable_channels;    /**< Active concurrent reliable RPC calls. */

    /* Call counters */
    uint64_t           total_calls_sent;            /**< Total procedure calls initiated. */
    uint64_t           total_calls_completed;       /**< Total procedure calls successfully completed. */
    uint64_t           total_calls_timed_out;       /**< Total procedure calls that timed out. */
    uint64_t           total_reconnects;            /**< Total auto-reconnections performed. */

    /* Rolling per-second reliability rates */
    uint32_t           unacked_frags_per_sec;       /**< Rolling 1-second rate of unacked fragments awaiting ACK. */
    uint32_t           active_reliable_channels_per_sec; /**< Rolling 1-second average active reliable channels. */
} x3trpc_client_stats_t;

/**
 * @struct x3trpc_server_stats
 * @brief Runtime performance metrics and queue diagnostics for an RPC server.
 */
typedef struct x3trpc_server_stats {
    uint64_t total_requests_recvd;
    uint64_t total_responses_sent;
    uint64_t total_highprior_calls;
    uint64_t total_oneway_calls;
    uint64_t total_auth_failures;
    uint64_t total_banned_drops;
    uint32_t active_sessions;
    uint32_t registered_procedures;
    uint32_t worker_count;

    /* Traffic Rates (per second) */
    uint64_t bytes_rcvd_per_sec;          /**< Global inbound traffic rate in bytes/sec. */
    uint64_t bytes_sent_per_sec;          /**< Global outbound traffic rate in bytes/sec. */
    uint64_t total_bytes_rcvd;            /**< Cumulative inbound traffic in bytes. */
    uint64_t total_bytes_sent;            /**< Cumulative outbound traffic in bytes. */

    /* Integrity & Reliability */
    uint32_t corrupted_frags_per_sec;     /**< Fragments dropped due to checksum mismatch per sec. */
    uint32_t total_corrupted_frags;       /**< Cumulative corrupted fragments dropped. */
    uint32_t unacked_frags_pending;       /**< Pending fragmented requests currently in reassembly. */
    uint32_t active_reliable_channels;    /**< Number of active reliable client session channels. */
    uint32_t unacked_frags_per_sec;       /**< Rolling 1-second rate of unacked/pending fragments. */
    uint32_t active_reliable_channels_per_sec; /**< Rolling 1-second average active reliable channels. */
} x3trpc_server_stats_t;

/* ========================================================================== */
/* RPC Server Public API                                                      */
/* ========================================================================== */

/**
 * @brief Creates a new RPC server instance.
 *
 * @param out_server [out] Receives the created server handle. Must NOT be NULL (contract violation: enforced via assert).
 * @param config [in] Optional server configuration (NULL for defaults).
 * @return X3TRPC_OK on success, or negative error code.
 */
x3trpc_result_t x3trpc_server_create(x3trpc_server_t** out_server,
                                     const x3trpc_server_config_t* config);

/**
 * @brief Destroys an RPC server instance and frees all associated resources.
 *
 * @param server [in] Server instance to destroy. Safe to call with NULL (no-op).
 */
void x3trpc_server_destroy(x3trpc_server_t* server);

/**
 * @brief Registers a remote procedure on the server.
 *
 * Can be called before or after the server is started. If called while running,
 * automatically increments @c catalog_version and broadcasts CATALOG_PUSH to all
 * active connected clients.
 *
 * @param server [in] Server instance. Must NOT be NULL (contract violation: enforced via assert).
 * @param desc [in] Procedure descriptor. Must NOT be NULL, with valid non-NULL name and callback (contract violation: enforced via assert).
 * @param out_proc_id [out] Optional pointer receiving the assigned unique procedure index (may be NULL).
 * @return X3TRPC_OK on success, or negative error code.
 */
x3trpc_result_t x3trpc_server_register_proc(x3trpc_server_t* server,
                                            const x3trpc_proc_desc_t* desc,
                                            uint32_t* out_proc_id);

/**
 * @brief Unregisters a remote procedure by its index.
 *
 * @param server [in] Server instance. Must NOT be NULL (contract violation: enforced via assert).
 * @param proc_id [in] Unique procedure identifier.
 * @return X3TRPC_OK on success, or negative error code.
 */
x3trpc_result_t x3trpc_server_unregister_proc(x3trpc_server_t* server, uint32_t proc_id);

/**
 * @brief Starts the RPC server I/O thread and pinned worker threads.
 *
 * @param server [in] Server instance to start. Must NOT be NULL (contract violation: enforced via assert).
 * @return X3TRPC_OK on success, or negative error code.
 */
x3trpc_result_t x3trpc_server_start(x3trpc_server_t* server);

/**
 * @brief Stops the RPC server, terminating worker threads and closing transport.
 *
 * @param server [in] Server instance to stop. Must NOT be NULL (contract violation: enforced via assert).
 * @return X3TRPC_OK on success, or negative error code.
 */
x3trpc_result_t x3trpc_server_stop(x3trpc_server_t* server);

/**
 * @brief Returns true if the RPC server is currently running.
 *
 * @param server [in] Server instance to query. Must NOT be NULL (contract violation: enforced via assert).
 * @return true if running, false otherwise.
 */
bool x3trpc_server_is_running(const x3trpc_server_t* server);

/**
 * @brief Queries the bound network endpoint of the server (e.g. for ephemeral port resolution).
 *
 * @param server [in] Server instance. Must NOT be NULL (contract violation: enforced via assert).
 * @param out_ep [out] Endpoint structure receiving bound address. Must NOT be NULL (contract violation: enforced via assert).
 * @return X3TRPC_OK on success, or negative error code.
 */
x3trpc_result_t x3trpc_server_get_endpoint(x3trpc_server_t* server, x3t_endpoint_t* out_ep);

/**
 * @brief Sets a runtime server configuration option.
 *
 * @param server [in] Server instance. Must NOT be NULL (contract violation: enforced via assert).
 * @param opt [in] Option code (X3TRPC_OPT_*).
 * @param optval [in] Pointer to option value. Must NOT be NULL (contract violation: enforced via assert).
 * @param optlen [in] Byte length of option value.
 * @return X3TRPC_OK on success, or negative error code.
 */
x3trpc_result_t x3trpc_server_set_opt(x3trpc_server_t* server,
                                      uint32_t opt,
                                      const void* optval,
                                      size_t optlen);

/**
 * @brief Queries a runtime server configuration option.
 *
 * @param server [in] Server instance. Must NOT be NULL (contract violation: enforced via assert).
 * @param opt [in] Option code (X3TRPC_OPT_*).
 * @param optval [out] Buffer receiving option value. Must NOT be NULL (contract violation: enforced via assert).
 * @param optlen [in,out] Pointer to option buffer length. Must NOT be NULL (contract violation: enforced via assert).
 * @return X3TRPC_OK on success, or negative error code.
 */
x3trpc_result_t x3trpc_server_get_opt(x3trpc_server_t* server,
                                      uint32_t opt,
                                      void* optval,
                                      size_t* optlen);

/**
 * @brief Queries current server runtime diagnostics and metrics.
 *
 * @param server [in] Server instance. Must NOT be NULL (contract violation: enforced via assert).
 * @param out_stats [out] Statistics structure receiving diagnostic metrics. Must NOT be NULL (contract violation: enforced via assert).
 * @return X3TRPC_OK on success, or negative error code.
 */
x3trpc_result_t x3trpc_server_get_stats(x3trpc_server_t* server, x3trpc_server_stats_t* out_stats);

/**
 * @brief Enumeration callback for inspecting active server sessions.
 *
 * @param server Pointer to server instance. Must NOT be NULL.
 * @param conn Pointer to snapshot of connection stats. Must NOT be NULL.
 * @param userptr User-provided context pointer.
 * @return true to continue enumeration, false to stop early.
 */
typedef bool (*x3trpc_session_enum_cb_t)(x3trpc_server_t* server,
                                         const x3trpc_conn_stats_t* conn,
                                         void* userptr);

/**
 * @brief Enumerates all currently active client sessions on the server.
 *
 * Calls the callback for each authenticated and active session with a snapshot
 * of its live metrics (traffic rates, ping/RTT, connected_at, duration, unacked fragments).
 *
 * @param server [in] Server instance. Must NOT be NULL (contract violation: enforced via assert).
 * @param callback [in] Callback invoked for each session. Must NOT be NULL (contract violation: enforced via assert).
 * @param userptr [in] Optional user context passed to callback.
 * @return Number of active sessions enumerated.
 */
size_t x3trpc_server_enum_sessions(x3trpc_server_t* server,
                                   x3trpc_session_enum_cb_t callback,
                                   void* userptr);

/**
 * @brief Queries live telemetry and connection stats for a specific session ID.
 *
 * @param server [in] Server instance. Must NOT be NULL (contract violation: enforced via assert).
 * @param session_id [in] Session ID to query.
 * @param out_stats [out] Pointer to connection stats structure receiving data. Must NOT be NULL (contract violation: enforced via assert).
 * @return X3TRPC_OK on success, or X3TRPC_ERR_NOT_FOUND if session not found or inactive.
 */
x3trpc_result_t x3trpc_server_get_session_stats(x3trpc_server_t* server,
                                               uint64_t session_id,
                                               x3trpc_conn_stats_t* out_stats);

/* ========================================================================== */
/* RPC Client Public API                                                      */
/* ========================================================================== */

/**
 * @brief Creates a new RPC client instance.
 *
 * @param out_client [out] Receives the created client handle. Must NOT be NULL (contract violation: enforced via assert).
 * @param config [in] Optional client configuration (NULL for defaults).
 * @return X3TRPC_OK on success, or negative error code.
 */
x3trpc_result_t x3trpc_client_create(x3trpc_client_t** out_client,
                                     const x3trpc_client_config_t* config);

/**
 * @brief Destroys an RPC client instance and frees all resources.
 *
 * @param client [in] Client instance to destroy. Safe to call with NULL (no-op).
 */
void x3trpc_client_destroy(x3trpc_client_t* client);

/**
 * @brief Connects to the server, authenticates, and synchronizes the procedure catalog.
 *
 * Spawns the client background I/O thread for heartbeats and ARQ retransmissions.
 *
 * @param client [in] Client instance. Must NOT be NULL (contract violation: enforced via assert).
 * @param timeout_ms [in] Connection timeout in milliseconds (0 = use default).
 * @return X3TRPC_OK on success, or negative error code.
 */
x3trpc_result_t x3trpc_client_connect(x3trpc_client_t* client, uint32_t timeout_ms);

/**
 * @brief Re-establishes connection to the RPC server, obtaining a fresh session ID.
 *
 * Safely tears down the active I/O worker and transport, resets the local session ID,
 * re-opens the transport (refreshing local bindings/interfaces), and authenticates
 * with the server.
 *
 * @param client [in] Client instance. Must NOT be NULL (contract violation: enforced via assert).
 * @param timeout_ms [in] Reconnection timeout in milliseconds (0 = use default).
 * @return X3TRPC_OK on success, or negative error code.
 */
x3trpc_result_t x3trpc_client_reconnect(x3trpc_client_t* client, uint32_t timeout_ms);

/**
 * @brief Cleanly terminates the client session and closes transport.
 *
 * @param client [in] Client instance. Must NOT be NULL (contract violation: enforced via assert).
 * @return X3TRPC_OK on success, or negative error code.
 */
x3trpc_result_t x3trpc_client_disconnect(x3trpc_client_t* client);

/**
 * @brief Returns true if the RPC client is currently connected.
 *
 * @param client [in] Client instance. Must NOT be NULL (contract violation: enforced via assert).
 * @return true if connected, false otherwise.
 */
bool x3trpc_client_is_connected(const x3trpc_client_t* client);

/**
 * @brief Synchronous (blocking) procedure call.
 *
 * Serializes IN and INOUT arguments, sends the request, and blocks the calling thread
 * until the server replies, a timeout occurs, or the session is lost.
 *
 * Upon return, any OUT and INOUT arguments are automatically unpacked directly into
 * the caller's pre-allocated memory buffers provided in @p args. All internal memory
 * allocated during the call is guaranteed to be freed before returning (zero leak).
 *
 * @param client [in] Client instance. Must NOT be NULL, and underlying transport must not be NULL (contract violation: enforced via assert).
 * @param proc_id [in] Procedure index to invoke.
 * @param args [in,out] Array of argument values (IN arguments provided; OUT/INOUT written back).
 * @param arg_count [in] Number of arguments.
 * @param timeout_ms [in] Maximum time to wait in ms (0 = use client default; non-zero enforces deadline).
 * @return X3TRPC_OK, negative error code, or procedure return code.
 */
int32_t x3trpc_client_call_sync(x3trpc_client_t* client,
                                uint32_t proc_id,
                                x3trpc_arg_t* args,
                                size_t arg_count,
                                uint32_t timeout_ms);

/**
 * @brief Asynchronous (non-blocking) procedure call with callback.
 *
 * Serializes IN and INOUT arguments and enqueues the request. Returns immediately
 * without waiting for the server. When the server response arrives, @p callback is
 * invoked with the results.
 *
 * @note Because execution is non-blocking, caller local variables cannot be modified
 *       directly; OUT and INOUT values are delivered exclusively inside the callback.
 *
 * @param client [in] Client instance. Must NOT be NULL, and underlying transport must not be NULL (contract violation: enforced via assert).
 * @param proc_id [in] Procedure index to invoke.
 * @param args [in] Array of argument values (IN and INOUT values).
 * @param arg_count [in] Number of arguments.
 * @param timeout_ms [in] Maximum time to wait for response before firing callback with timeout.
 * @param callback [in] Callback executed upon completion or timeout. Must NOT be NULL (contract violation: enforced via assert).
 * @param userptr [in] User pointer passed to callback.
 * @param ctxptr [in] Context pointer passed to callback (C++ `this`).
 * @return X3TRPC_OK on successful enqueue, or negative error code.
 */
x3trpc_result_t x3trpc_client_call_async(x3trpc_client_t* client,
                                         uint32_t proc_id,
                                         const x3trpc_arg_t* args,
                                         size_t arg_count,
                                         uint32_t timeout_ms,
                                         x3trpc_async_cb_t callback,
                                         void* userptr,
                                         void* ctxptr);

/**
 * @brief Looks up a procedure index by name in the locally cached client catalog.
 *
 * Performs an $O(1)$ local search without network I/O.
 *
 * @param client [in] Client instance. Must NOT be NULL (contract violation: enforced via assert).
 * @param proc_name [in] Procedure name string. Must NOT be NULL (contract violation: enforced via assert).
 * @param out_proc_id [out] Receives the procedure index if found. Must NOT be NULL (contract violation: enforced via assert).
 * @return X3TRPC_OK if found, or X3TRPC_ERR_NOT_FOUND.
 */
x3trpc_result_t x3trpc_client_find_proc(x3trpc_client_t* client,
                                        const char* proc_name,
                                        uint32_t* out_proc_id);

/**
 * @brief Retrieves a copy of a procedure descriptor from the local client catalog.
 *
 * @param client [in] Client instance. Must NOT be NULL (contract violation: enforced via assert).
 * @param proc_id [in] Procedure identifier.
 * @param out_entry [out] Receives procedure descriptor. Must NOT be NULL (contract violation: enforced via assert).
 * @return X3TRPC_OK if found, or X3TRPC_ERR_NOT_FOUND.
 */
x3trpc_result_t x3trpc_client_get_proc_info(x3trpc_client_t* client,
                                            uint32_t proc_id,
                                            x3trpc_catalog_entry_t* out_entry);

/**
 * @brief Callback invoked when the server pushes a catalog update (dynamic procedure add/remove).
 */
typedef void (*x3trpc_catalog_update_cb_t)(x3trpc_client_t* client,
                                           uint32_t new_catalog_version,
                                           void* userptr);

/**
 * @brief Sets a callback to be notified when the remote catalog is updated dynamically.
 *
 * @param client [in] Client instance. Must NOT be NULL (contract violation: enforced via assert).
 * @param callback [in] Callback function pointer.
 * @param userptr [in] User pointer passed to callback.
 * @return X3TRPC_OK on success, or negative error code.
 */
x3trpc_result_t x3trpc_client_set_catalog_update_cb(x3trpc_client_t* client,
                                                    x3trpc_catalog_update_cb_t callback,
                                                    void* userptr);

/**
 * @brief Sets a runtime client configuration option.
 *
 * @param client [in] Client instance. Must NOT be NULL (contract violation: enforced via assert).
 * @param opt [in] Option code (X3TRPC_OPT_*).
 * @param optval [in] Pointer to option value. Must NOT be NULL (contract violation: enforced via assert).
 * @param optlen [in] Byte length of option value.
 * @return X3TRPC_OK on success, or negative error code.
 */
x3trpc_result_t x3trpc_client_set_opt(x3trpc_client_t* client,
                                      uint32_t opt,
                                      const void* optval,
                                      size_t optlen);

/**
 * @brief Queries a runtime client configuration option.
 *
 * @param client [in] Client instance. Must NOT be NULL (contract violation: enforced via assert).
 * @param opt [in] Option code (X3TRPC_OPT_*).
 * @param optval [out] Buffer receiving option value. Must NOT be NULL (contract violation: enforced via assert).
 * @param optlen [in,out] Pointer to option length. Must NOT be NULL (contract violation: enforced via assert).
 * @return X3TRPC_OK on success, or negative error code.
 */
x3trpc_result_t x3trpc_client_get_opt(x3trpc_client_t* client,
                                      uint32_t opt,
                                      void* optval,
                                      size_t* optlen);

/**
 * @brief Queries live runtime metrics and connection telemetry for an RPC client.
 *
 * @param client [in] Client instance. Must NOT be NULL (contract violation: enforced via assert).
 * @param out_stats [out] Structure receiving client statistics. Must NOT be NULL (contract violation: enforced via assert).
 * @return X3TRPC_OK on success, or negative error code.
 */
x3trpc_result_t x3trpc_client_get_stats(x3trpc_client_t* client,
                                        x3trpc_client_stats_t* out_stats);

/* ========================================================================== */
/* Utility Helpers for Constructing x3trpc_arg_t                              */
/* ========================================================================== */

static inline x3trpc_arg_t x3trpc_arg_val(uint16_t type, uint16_t flags,
                                          uint32_t elem_size, uint32_t count,
                                          void* data) {
    x3trpc_arg_t a;
    a.type = type;
    a.flags = flags;
    a.elem_size = elem_size;
    a.count = count;
    a.capacity = count;
    a.data = data;
    return a;
}

static inline x3trpc_arg_t x3trpc_arg_in(uint16_t type, uint32_t elem_size,
                                         uint32_t count, const void* data) {
    return x3trpc_arg_val(type, X3TRPC_ARG_IN, elem_size, count, (void*)data);
}

static inline x3trpc_arg_t x3trpc_arg_out(uint16_t type, uint32_t elem_size,
                                          uint32_t capacity, void* buffer) {
    x3trpc_arg_t a;
    a.type = type;
    a.flags = X3TRPC_ARG_OUT;
    a.elem_size = elem_size;
    a.count = 0u;
    a.capacity = capacity;
    a.data = buffer;
    return a;
}

static inline x3trpc_arg_t x3trpc_arg_inout(uint16_t type, uint32_t elem_size,
                                            uint32_t count, uint32_t capacity,
                                            void* data) {
    x3trpc_arg_t a;
    a.type = type;
    a.flags = X3TRPC_ARG_INOUT;
    a.elem_size = elem_size;
    a.count = count;
    a.capacity = capacity;
    a.data = data;
    return a;
}

static inline x3trpc_arg_t x3trpc_arg_int32(int32_t* val) {
    return x3trpc_arg_val(X3TRPC_TYPE_INT32, X3TRPC_ARG_IN, sizeof(int32_t), 1u, val);
}

static inline x3trpc_arg_t x3trpc_arg_uint32(uint32_t* val) {
    return x3trpc_arg_val(X3TRPC_TYPE_UINT32, X3TRPC_ARG_IN, sizeof(uint32_t), 1u, val);
}

static inline x3trpc_arg_t x3trpc_arg_int64(int64_t* val) {
    return x3trpc_arg_val(X3TRPC_TYPE_INT64, X3TRPC_ARG_IN, sizeof(int64_t), 1u, val);
}

static inline x3trpc_arg_t x3trpc_arg_float64(double* val) {
    return x3trpc_arg_val(X3TRPC_TYPE_FLOAT64, X3TRPC_ARG_IN, sizeof(double), 1u, val);
}

static inline x3trpc_arg_t x3trpc_arg_str(char* str, size_t max_len) {
    x3trpc_arg_t a;
    a.type = X3TRPC_TYPE_STRING;
    a.flags = X3TRPC_ARG_IN;
    a.elem_size = 1u;
    a.count = (uint32_t)(str ? strlen(str) + 1u : 0u);
    a.capacity = (uint32_t)max_len;
    a.data = str;
    return a;
}

#if defined(__cplusplus)
} /* extern "C" */
#endif

#endif /* _X3T_RPC_H_ */

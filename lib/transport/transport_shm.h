/**
 * @file transport_shm.h
 * @brief Public configuration and option definitions for the cross-platform
 *        Shared Memory (SHM) IPC transport driver (Windows & POSIX).
 *
 * This header defines the public constants, driver-specific option identifiers,
 * and configuration structure used to create and control lock-free shared-memory
 * IPC channels via the unified x3t transport API.
 */

#ifndef X3T_TRANSPORT_SHM_H
#define X3T_TRANSPORT_SHM_H

#include "transport.h"

_X3T_BEGIN_EXTERN_C()

/* ========================================================================== */
/* Shared Memory Transport Constants & Limits                                 */
/* ========================================================================== */

/** @brief Default maximum payload MTU in bytes (64 KB). */
#define X3T_SHM_DEFAULT_MTU        (65536u)

/** @brief Hard upper bound on a single message payload in bytes (16 MB). */
#define X3T_SHM_MAX_PAYLOAD        (16u * 1024u * 1024u)

/** @brief Default per-direction ring buffer capacity in bytes (1 MB). */
#define X3T_SHM_DEFAULT_RING_SIZE  (1024u * 1024u)

/** @brief Minimum per-direction ring buffer capacity in bytes (64 KB). */
#define X3T_SHM_MIN_RING_SIZE      (64u * 1024u)

/** @brief Maximum per-direction ring buffer capacity in bytes (64 MB). */
#define X3T_SHM_MAX_RING_SIZE      (64u * 1024u * 1024u)

/** @brief Default busy-wait spin iterations before sleeping on OS wait primitive. */
#define X3T_SHM_DEFAULT_SPIN_COUNT (2000u)

/** @brief Default maximum batch size for send_batch / recv_batch operations. */
#define X3T_SHM_DEFAULT_BATCH      (64u)

/** @brief Maximum channel name buffer length in bytes (including NUL terminator). */
#define X3T_SHM_MAX_NAME_LEN        (128u)

/** @brief Default maximum simultaneous clients per SHM hub channel. */
#define X3T_SHM_DEFAULT_MAX_CLIENTS (8u)

/** @brief Hard upper bound on simultaneous clients per SHM hub channel. */
#define X3T_SHM_HARD_MAX_CLIENTS    (64u)

/* ========================================================================== */
/* Shared Memory Driver-Specific Options                                      */
/* ========================================================================== */

/**
 * @enum x3t_shm_opt
 * @brief Configuration options specific to the Shared Memory IPC transport driver.
 *
 * Option identifiers are allocated in the driver-specific range starting at
 * `X3T_OPT_DRIVER_SPECIFIC_BASE + 0x100`.
 */
typedef enum x3t_shm_opt {
    /**
     * @brief Null-terminated SHM channel name string (characters in `[A-Za-z0-9_.-]`).
     *
     * Must be configured prior to calling #x3t_transport_open.
     * - set_opt: @c char* null-terminated string (length 1 .. X3T_SHM_MAX_NAME_LEN - 1).
     * - get_opt: writes the null-terminated string (including trailing NUL) and sets
     *   @c *optlen to @c strlen(name) + 1.
     */
    X3T_OPT_SHM_CHANNEL_NAME   = X3T_OPT_DRIVER_SPECIFIC_BASE + 0x101,

    /**
     * @brief Shared memory endpoint operating role.
     *
     * Must be configured prior to calling #x3t_transport_open.
     * Value type: @c uint32_t (1 = server/creator, 0 = client/attacher).
     */
    X3T_OPT_SHM_IS_SERVER      = X3T_OPT_DRIVER_SPECIFIC_BASE + 0x102,

    /**
     * @brief Per-direction SPSC ring buffer capacity in bytes.
     *
     * Must be configured prior to calling #x3t_transport_open. The requested size
     * is rounded up to a power of two and clamped to
     * `[X3T_SHM_MIN_RING_SIZE, X3T_SHM_MAX_RING_SIZE]`. If adjusted, the effective
     * size is written back into @c optval and #X3T_OK_CLAMPED is returned.
     * Value type: @c uint32_t.
     */
    X3T_OPT_SHM_RING_SIZE      = X3T_OPT_DRIVER_SPECIFIC_BASE + 0x103,

    /**
     * @brief Busy-wait spin iterations performed before sleeping on OS primitives.
     *
     * May be adjusted before or after opening the channel.
     * Value type: @c uint32_t (0 = pure OS wait with no busy-spinning).
     */
    X3T_OPT_SHM_SPIN_COUNT     = X3T_OPT_DRIVER_SPECIFIC_BASE + 0x104,

    /**
     * @brief Query whether the remote peer is currently attached to the SHM channel.
     *
     * Query only (get_opt).
     * Value type: @c uint32_t (1 = at least one peer attached, 0 = none attached).
     */
    X3T_OPT_SHM_PEER_CONNECTED = X3T_OPT_DRIVER_SPECIFIC_BASE + 0x105,

    /**
     * @brief Maximum number of simultaneous clients accepted by a SHM server hub.
     *
     * Must be configured prior to calling #x3t_transport_open. Clamped to
     * `[1, X3T_SHM_HARD_MAX_CLIENTS]` (default #X3T_SHM_DEFAULT_MAX_CLIENTS).
     * If adjusted, the effective value is written back into @c optval and
     * #X3T_OK_CLAMPED is returned.
     * Value type: @c uint32_t.
     */
    X3T_OPT_SHM_MAX_CLIENTS    = X3T_OPT_DRIVER_SPECIFIC_BASE + 0x106,

    /**
     * @brief Query the number of currently attached remote peers on the SHM channel.
     *
     * Query only (get_opt).
     * Value type: @c uint32_t (0..max_clients on server; 0 or 1 server-alive on client).
     */
    X3T_OPT_SHM_CLIENT_COUNT   = X3T_OPT_DRIVER_SPECIFIC_BASE + 0x107
} x3t_shm_opt_t;

/* ========================================================================== */
/* Shared Memory Configuration Structure                                      */
/* ========================================================================== */

/**
 * @struct x3t_shm_config
 * @brief Universal configuration structure for Shared Memory IPC transport instances.
 */
typedef struct x3t_shm_config {
    const char* channel_name;   /**< Unique channel name (alphanumeric, '_', '-', '.'). */
    bool        is_server;      /**< true = creator/server, false = client/peer. */
    uint32_t    ring_size;      /**< Per-direction ring size in bytes (0 = default 1 MB; power of 2). */
    uint32_t    initial_mtu;    /**< Max payload size in bytes (0 = default 65536). */
    uint32_t    spin_count;     /**< Busy-spin iterations before OS sleep (0 = default; set use_spin_count=true for explicit 0). */
    bool        use_spin_count; /**< If true, apply spin_count as-is (allowing 0 = no spin); if false and spin_count == 0, use X3T_SHM_DEFAULT_SPIN_COUNT. */
    bool        non_blocking;   /**< true = non-blocking I/O mode. */
    uint32_t    max_clients;    /**< Max simultaneous clients in server mode (0 = default X3T_SHM_DEFAULT_MAX_CLIENTS; clamped [1, X3T_SHM_HARD_MAX_CLIENTS]). */
} x3t_shm_config_t;

_X3T_END_EXTERN_C()

#endif /* X3T_TRANSPORT_SHM_H */

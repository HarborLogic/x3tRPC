/**
 * @file transport_tcp.h
 * @brief Common definitions and convenience header for x3t TCP transport drivers.
 *
 * This header provides access to the TCP transport configuration structures
 * and socket options unified in inetsockopt.h.
 */

#ifndef _X3T_TRANSPORT_TCP_H_
#define _X3T_TRANSPORT_TCP_H_

#include "transport.h"
#include "inetsockopt.h"

_X3T_BEGIN_EXTERN_C()

/* ========================================================================== */
/* TCP Transport Constants & Limits                                           */
/* ========================================================================== */

/** @brief Minimum configurable TCP payload MTU in bytes (0-byte payloads remain valid). */
#define X3T_TCP_MIN_PAYLOAD         (1u)

/** @brief Hard upper bound on a single TCP framed payload in bytes (16 MB). */
#define X3T_TCP_MAX_PAYLOAD         (16u * 1024u * 1024u)

/** @brief Default TCP payload MTU in bytes (64 KB). */
#define X3T_TCP_DEFAULT_MTU         (65536u)

/** @brief Default maximum batch size for TCP send_batch / recv_batch operations. */
#define X3T_TCP_DEFAULT_BATCH       (64u)

/** @brief Default maximum simultaneous clients in TCP server mode. */
#define X3T_TCP_DEFAULT_MAX_CLIENTS (64u)

/** @brief Hard upper bound on simultaneous clients in TCP server mode. */
#define X3T_TCP_HARD_MAX_CLIENTS         (1024u)

/** @brief Default idle connection timeout in milliseconds for TCP server clients (60 seconds; 0 = disabled). */
#define X3T_TCP_DEFAULT_IDLE_TIMEOUT_MS  (60000u)

/** @brief Default partial-frame completion timeout in milliseconds for TCP server clients (10 seconds; 0 = disabled). */
#define X3T_TCP_DEFAULT_FRAME_TIMEOUT_MS (10000u)

/** @brief Default maximum simultaneous connections per source IPv4 address (0 = unlimited up to max_clients). */
#define X3T_TCP_DEFAULT_MAX_PER_IP       (0u)

/** @brief Bounded fallback flush wait in milliseconds when non-blocking partial-frame buffering hits OOM. */
#define X3T_TCP_NONBLOCK_TX_FLUSH_MS     (250u)

/* ========================================================================== */
/* TCP Message Framing Definitions                                            */
/* ========================================================================== */

/**
 * @def X3T_TCP_MAGIC
 * @brief 4-byte framing magic number for x3t TCP stream transport ('X','3','T','P').
 */
#define X3T_TCP_MAGIC 0x58335450u

#pragma pack(push, 1)
/**
 * @struct x3t_tcp_frame_hdr
 * @brief Header prepended to every message over TCP stream connection.
 *
 * Provides robust message boundary detection and frame validation:
 * - magic: Verifies stream synchronization and identifies x3t protocol.
 * - len: Exact payload length in bytes (network byte order).
 */
typedef struct x3t_tcp_frame_hdr {
    uint32_t magic; /**< Framing magic number (X3T_TCP_MAGIC in network byte order). */
    uint32_t len;   /**< Payload byte length in network byte order. */
} x3t_tcp_frame_hdr_t;
#pragma pack(pop)

#if defined(__cplusplus)
  static_assert(sizeof(x3t_tcp_frame_hdr_t) == 8u, "x3t_tcp_frame_hdr_t must be exactly 8 bytes");
#elif defined(__STDC_VERSION__) && (__STDC_VERSION__ >= 201112L)
  _Static_assert(sizeof(x3t_tcp_frame_hdr_t) == 8u, "x3t_tcp_frame_hdr_t must be exactly 8 bytes");
#else
  typedef char x3t_tcp_static_assert_frame_hdr_size_8[(sizeof(x3t_tcp_frame_hdr_t) == 8u) ? 1 : -1];
#endif

_X3T_END_EXTERN_C()

#endif /* _X3T_TRANSPORT_TCP_H_ */

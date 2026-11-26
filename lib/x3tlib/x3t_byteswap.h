/**
 * @file x3t_byteswap.h
 * @brief High-performance byte swapping and endianness conversion utilities.
 *
 * Wire protocol defaults to Little-Endian (native on x86, x86_64, and ARM LE).
 * On little-endian hosts, endian conversions are zero-cost compile-time no-ops.
 * On big-endian hosts, optimized compiler intrinsics are used.
 */

#ifndef X3T_BYTESWAP_H
#define X3T_BYTESWAP_H

#include <stdint.h>
#include <stddef.h>

#if defined(_MSC_VER)
#  include <stdlib.h>
#endif

#ifdef __cplusplus
extern "C" {
#endif

/* ========================================================================= */
/* Raw Byte-Swapping Intrinsics                                              */
/* ========================================================================= */

static inline uint16_t x3t_bswap16(uint16_t v) {
#if defined(_MSC_VER)
    return _byteswap_ushort(v);
#elif defined(__GNUC__) || defined(__clang__)
    return __builtin_bswap16(v);
#else
    return (uint16_t)(((v & 0x00FFu) << 8u) | ((v & 0xFF00u) >> 8u));
#endif
}

static inline uint32_t x3t_bswap32(uint32_t v) {
#if defined(_MSC_VER)
    return _byteswap_ulong(v);
#elif defined(__GNUC__) || defined(__clang__)
    return __builtin_bswap32(v);
#else
    return (((v & 0x000000FFu) << 24u) |
            ((v & 0x0000FF00u) <<  8u) |
            ((v & 0x00FF0000u) >>  8u) |
            ((v & 0xFF000000u) >> 24u));
#endif
}

static inline uint64_t x3t_bswap64(uint64_t v) {
#if defined(_MSC_VER)
    return _byteswap_uint64(v);
#elif defined(__GNUC__) || defined(__clang__)
    return __builtin_bswap64(v);
#else
    return (((v & 0x00000000000000FFULL) << 56u) |
            ((v & 0x000000000000FF00ULL) << 40u) |
            ((v & 0x0000000000FF0000ULL) << 24u) |
            ((v & 0x00000000FF000000ULL) <<  8u) |
            ((v & 0x000000FF00000000ULL) >>  8u) |
            ((v & 0x0000FF0000000000ULL) >> 24u) |
            ((v & 0x00FF000000000000ULL) >> 40u) |
            ((v & 0xFF00000000000000ULL) >> 56u));
#endif
}

/* ========================================================================= */
/* Endianness Detection                                                      */
/* ========================================================================= */

#if (defined(__BYTE_ORDER__) && __BYTE_ORDER__ == __ORDER_BIG_ENDIAN__) || \
    defined(__BIG_ENDIAN__) || defined(_BIG_ENDIAN)
#  define X3T_IS_BIG_ENDIAN    1
#  define X3T_IS_LITTLE_ENDIAN 0
#else
#  define X3T_IS_BIG_ENDIAN    0
#  define X3T_IS_LITTLE_ENDIAN 1
#endif

/* ========================================================================= */
/* Host <-> Wire (Little-Endian) Conversions                                 */
/* ========================================================================= */

#if X3T_IS_BIG_ENDIAN
static inline uint16_t x3t_htole16(uint16_t v) { return x3t_bswap16(v); }
static inline uint16_t x3t_le16toh(uint16_t v) { return x3t_bswap16(v); }
static inline uint32_t x3t_htole32(uint32_t v) { return x3t_bswap32(v); }
static inline uint32_t x3t_le32toh(uint32_t v) { return x3t_bswap32(v); }
static inline uint64_t x3t_htole64(uint64_t v) { return x3t_bswap64(v); }
static inline uint64_t x3t_le64toh(uint64_t v) { return x3t_bswap64(v); }

static inline uint16_t x3t_htobe16(uint16_t v) { return v; }
static inline uint16_t x3t_be16toh(uint16_t v) { return v; }
static inline uint32_t x3t_htobe32(uint32_t v) { return v; }
static inline uint32_t x3t_be32toh(uint32_t v) { return v; }
static inline uint64_t x3t_htobe64(uint64_t v) { return v; }
static inline uint64_t x3t_be64toh(uint64_t v) { return v; }
#else
/* Little-Endian Host: Wire Little-Endian conversions are zero-cost compile-time no-ops */
static inline uint16_t x3t_htole16(uint16_t v) { return v; }
static inline uint16_t x3t_le16toh(uint16_t v) { return v; }
static inline uint32_t x3t_htole32(uint32_t v) { return v; }
static inline uint32_t x3t_le32toh(uint32_t v) { return v; }
static inline uint64_t x3t_htole64(uint64_t v) { return v; }
static inline uint64_t x3t_le64toh(uint64_t v) { return v; }

static inline uint16_t x3t_htobe16(uint16_t v) { return x3t_bswap16(v); }
static inline uint16_t x3t_be16toh(uint16_t v) { return x3t_bswap16(v); }
static inline uint32_t x3t_htobe32(uint32_t v) { return x3t_bswap32(v); }
static inline uint32_t x3t_be32toh(uint32_t v) { return x3t_bswap32(v); }
static inline uint64_t x3t_htobe64(uint64_t v) { return x3t_bswap64(v); }
static inline uint64_t x3t_be64toh(uint64_t v) { return x3t_bswap64(v); }
#endif

/*
 * Wire Protocol Endianness (Default Little-Endian):
 * x3t_hton* and x3t_ntoh* convert between Host and Wire (Little-Endian)
 */
static inline uint16_t x3t_hton16(uint16_t v) { return x3t_htole16(v); }
static inline uint16_t x3t_ntoh16(uint16_t v) { return x3t_le16toh(v); }
static inline uint32_t x3t_hton32(uint32_t v) { return x3t_htole32(v); }
static inline uint32_t x3t_ntoh32(uint32_t v) { return x3t_le32toh(v); }
static inline uint64_t x3t_hton64(uint64_t v) { return x3t_htole64(v); }
static inline uint64_t x3t_ntoh64(uint64_t v) { return x3t_le64toh(v); }

#ifdef __cplusplus
}
#endif

#endif /* X3T_BYTESWAP_H */

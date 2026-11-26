/**
 * @file x3t_crypto.h
 * @brief Hardware-accelerated packet integrity & checksum library for x3t:
 *        CRC32-C (Castagnoli, SSE4.2 / ARMv8-A CRC32 hardware intrinsics with Slice-by-8 fallback),
 *        CRC32 (IEEE 802.3), and datagram integrity verification primitives.
 *
 * @warning CRC32-C and CRC32-IEEE are NON-CRYPTOGRAPHIC error-detection checksums
 *          for catching accidental bit corruption. They are NOT a cryptographic MAC
 *          and do NOT provide authenticity or protection against intentional tampering.
 */

#ifndef X3T_CRYPTO_H
#define X3T_CRYPTO_H

#include <stddef.h>
#include <stdint.h>
#include <stdbool.h>
#include <assert.h>

#ifndef _X3T_IOVEC_DEFINED_
#define _X3T_IOVEC_DEFINED_
typedef struct x3t_iovec {
    const void* iov_base;   /**< Pointer to contiguous buffer segment. */
    size_t      iov_len;    /**< Length of buffer segment in bytes. */
} x3t_iovec_t;
#endif

#ifdef __cplusplus
extern "C" {
#endif

/**
 * @brief Computes Castagnoli CRC32-C (polynomial 0x1EDC6F41) using CPU hardware acceleration
 *        (Intel/AMD SSE4.2 or ARMv8-A CRC32) with an optimized Slice-by-8 software fallback.
 *
 * @warning Non-cryptographic checksum (accidental corruption detection only, not a MAC).
 * @param initial_crc Initial seed value (typically 0xFFFFFFFFu).
 * @param data Pointer to input buffer. Must NOT be NULL when length > 0 (contract violation: enforced via assert).
 * @param length Byte length of data to process.
 * @return Inverted 32-bit CRC32-C checksum (crc ^ 0xFFFFFFFFu).
 */
uint32_t x3t_crc32c(uint32_t initial_crc, const void* data, size_t length);

/**
 * @brief Computes Castagnoli CRC32-C without final bit inversion (for multi-chunk chaining).
 *
 * @param running_crc Running CRC accumulator (start with 0xFFFFFFFFu).
 * @param data Pointer to input buffer. Must NOT be NULL when length > 0 (contract violation: enforced via assert).
 * @param length Byte length of data to process.
 * @return Updated running CRC accumulator.
 */
uint32_t x3t_crc32c_update(uint32_t running_crc, const void* data, size_t length);

/**
 * @brief Finalizes a running CRC32-C accumulator by inverting all bits.
 *
 * @param running_crc Running CRC accumulator.
 * @return Final 32-bit CRC32-C checksum.
 */
static inline uint32_t x3t_crc32c_finalize(uint32_t running_crc) {
    return running_crc ^ 0xFFFFFFFFu;
}

/**
 * @brief Computes Castagnoli CRC32-C across a scatter-gather IO vector array.
 *
 * @param initial_crc Initial seed value (typically 0xFFFFFFFFu).
 * @param iov Array of IO vectors. Must NOT be NULL when iov_count > 0; each entry with iov_len > 0
 *            must have a non-NULL iov_base (contract violation: enforced via assert).
 * @param iov_count Number of IO vector elements.
 * @return Final 32-bit CRC32-C checksum.
 */
uint32_t x3t_crc32c_iovec(uint32_t initial_crc, const x3t_iovec_t* iov, size_t iov_count);

/**
 * @brief Computes standard IEEE 802.3 CRC-32 (polynomial 0xEDB88320) checksum.
 *
 * @warning Non-cryptographic checksum (accidental corruption detection only, not a MAC).
 * @param initial_crc Initial seed value (typically 0xFFFFFFFFu).
 * @param data Pointer to input buffer. Must NOT be NULL when length > 0 (contract violation: enforced via assert).
 * @param length Byte length of data to process.
 * @return Inverted 32-bit IEEE CRC-32 checksum.
 */
uint32_t x3t_crc32_ieee(uint32_t initial_crc, const void* data, size_t length);

/**
 * @brief Queries whether CPU hardware instruction acceleration (SSE4.2 or ARMv8-A CRC32) is active.
 *
 * @return true if hardware acceleration is active, false if using software Slice-by-8.
 */
bool x3t_crypto_has_hw_crc32c(void);

/**
 * @brief Bounds-checked append of a 4-byte little-endian CRC32-C checksum trailer to a packet buffer.
 *
 * @param packet_buffer Buffer holding packet data.
 * @param buf_cap Total writable capacity of packet_buffer in bytes (must be >= payload_len + 4).
 * @param payload_len Byte length of payload prior to trailer.
 * @return Pointer to start of appended 4-byte CRC trailer, or NULL if packet_buffer is NULL
 *         or buf_cap cannot fit payload_len + 4 bytes.
 */
void* x3t_packet_append_crc32c_checked(void* packet_buffer, size_t buf_cap, size_t payload_len);

/**
 * @brief Appends a 4-byte little-endian CRC32-C checksum trailer to a packet buffer.
 *
 * @note Prefer @c x3t_packet_append_crc32c_checked() when buffer capacity is known to guard
 *       against out-of-bounds trailer writes.
 * @param packet_buffer Buffer holding packet data, with at least 4 bytes of capacity after payload.
 *                      Must NOT be NULL (contract violation: enforced via assert).
 * @param payload_len Byte length of payload prior to trailer.
 * @return Pointer to start of appended 4-byte CRC trailer in packet_buffer, or NULL if packet_buffer is NULL.
 */
void* x3t_packet_append_crc32c(void* packet_buffer, size_t payload_len);

/**
 * @brief Verifies the 4-byte little-endian CRC32-C trailer at the end of a received packet.
 *
 * @warning Non-cryptographic checksum verification (detects accidental corruption only, not malicious tampering).
 * @param packet_data Pointer to packet data including 4-byte trailer.
 *                    Must NOT be NULL (contract violation: enforced via assert).
 * @param total_len Total packet length including 4-byte trailer.
 * @return true if packet checksum is valid (not corrupted), false if packet_data is NULL, corrupted, or total_len < 4.
 */
bool x3t_packet_verify_crc32c(const void* packet_data, size_t total_len);

#ifdef __cplusplus
}
#endif

#endif /* X3T_CRYPTO_H */

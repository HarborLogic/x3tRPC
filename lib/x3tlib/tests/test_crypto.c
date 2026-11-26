/**
 * @file test_crypto.c
 * @brief Unit test suite for hardware-accelerated CRC32-C and packet integrity verification.
 */

#include "../x3t_crypto.h"
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <assert.h>

#define CHECK(expr) do { \
    if (!(expr)) { \
        fprintf(stderr, "[FAIL] %s:%d: %s\n", __FILE__, __LINE__, #expr); \
        exit(1); \
    } \
} while (0)

static void test_rfc3720_test_vectors(void) {
    printf("[1] Testing RFC 3720 / RFC 7143 official Castagnoli test vectors...\n");

    /* 1. 32 zero bytes */
    uint8_t zeros[32];
    memset(zeros, 0x00, sizeof(zeros));
    uint32_t crc_zeros = x3t_crc32c(0xFFFFFFFFu, zeros, sizeof(zeros));
    CHECK(crc_zeros == 0x8A9136AAu);

    /* 2. 32 0xFF bytes */
    uint8_t ones[32];
    memset(ones, 0xFF, sizeof(ones));
    uint32_t crc_ones = x3t_crc32c(0xFFFFFFFFu, ones, sizeof(ones));
    CHECK(crc_ones == 0x62A8AB43u);

    /* 3. 32 bytes incrementing: 0x00, 0x01, ..., 0x1F */
    uint8_t inc[32];
    for (uint8_t i = 0; i < 32; ++i)
        inc[i] = i;
    uint32_t crc_inc = x3t_crc32c(0xFFFFFFFFu, inc, sizeof(inc));
    CHECK(crc_inc == 0x46DD794Eu);

    /* 4. 32 bytes decrementing: 0x1F, 0x1E, ..., 0x00 */
    uint8_t dec[32];
    for (uint8_t i = 0; i < 32; ++i)
        dec[i] = (uint8_t)(31 - i);
    uint32_t crc_dec = x3t_crc32c(0xFFFFFFFFu, dec, sizeof(dec));
    CHECK(crc_dec == 0x113FDB5Cu);

    /* 5. Standard ASCII string '123456789' */
    const char* str = "123456789";
    uint32_t crc_str = x3t_crc32c(0xFFFFFFFFu, str, strlen(str));
    CHECK(crc_str == 0xE3069283u);

    printf("  [PASS] test_rfc3720_test_vectors\n");
}

static void test_hardware_acceleration(void) {
    printf("[2] Testing hardware instruction acceleration detection...\n");
    bool has_hw = x3t_crypto_has_hw_crc32c();
    printf("  Hardware acceleration status: %s (SSE4.2 / ARMv8 CRC32)\n", has_hw ? "ACTIVE" : "FALLBACK (Slice-by-8)");
    printf("  [PASS] test_hardware_acceleration\n");
}

static void test_chained_updates_and_iovec(void) {
    printf("[3] Testing chained updates and scatter-gather iovec...\n");

    const char* part1 = "The quick brown ";
    const char* part2 = "fox jumps over ";
    const char* part3 = "the lazy dog";
    char combined[128];
    snprintf(combined, sizeof(combined), "%s%s%s", part1, part2, part3);

    /* Monolithic calculation */
    uint32_t crc_mono = x3t_crc32c(0xFFFFFFFFu, combined, strlen(combined));

    /* Chained calculation */
    uint32_t running = 0xFFFFFFFFu;
    running = x3t_crc32c_update(running, part1, strlen(part1));
    running = x3t_crc32c_update(running, part2, strlen(part2));
    running = x3t_crc32c_update(running, part3, strlen(part3));
    uint32_t crc_chained = x3t_crc32c_finalize(running);
    CHECK(crc_chained == crc_mono);

    /* Scatter-gather iovec calculation */
    x3t_iovec_t iov[3];
    iov[0].iov_base = part1;
    iov[0].iov_len  = strlen(part1);
    iov[1].iov_base = part2;
    iov[1].iov_len  = strlen(part2);
    iov[2].iov_base = part3;
    iov[2].iov_len  = strlen(part3);

    uint32_t crc_iov = x3t_crc32c_iovec(0xFFFFFFFFu, iov, 3);
    CHECK(crc_iov == crc_mono);

    printf("  [PASS] test_chained_updates_and_iovec\n");
}

static void test_packet_trailer_integrity(void) {
    printf("[4] Testing packet trailer append and corruption verification...\n");

    uint8_t packet[256];
    const char* msg = "x3tRPC High-Performance Packet Integrity Frame";
    size_t msg_len = strlen(msg);
    memcpy(packet, msg, msg_len);

    /* Append CRC32-C trailer */
    void* trailer = x3t_packet_append_crc32c(packet, msg_len);
    CHECK(trailer == (packet + msg_len));

    size_t total_len = msg_len + 4;

    /* Verify untouched packet */
    CHECK(x3t_packet_verify_crc32c(packet, total_len) == true);

    /* Test single-bit corruption in payload */
    packet[10] ^= 0x01;
    CHECK(x3t_packet_verify_crc32c(packet, total_len) == false);

    /* Revert corruption */
    packet[10] ^= 0x01;
    CHECK(x3t_packet_verify_crc32c(packet, total_len) == true);

    /* Test single-bit corruption in CRC trailer */
    packet[total_len - 1] ^= 0x80;
    CHECK(x3t_packet_verify_crc32c(packet, total_len) == false);

    /* Revert trailer corruption */
    packet[total_len - 1] ^= 0x80;
    CHECK(x3t_packet_verify_crc32c(packet, total_len) == true);

    /* Undersized packet check (< 4 bytes) */
    CHECK(x3t_packet_verify_crc32c(packet, 3) == false);

    printf("  [PASS] test_packet_trailer_integrity\n");
}

static void test_ieee_crc32(void) {
    printf("[5] Testing IEEE 802.3 CRC-32 standard test vector...\n");
    const char* str = "123456789";
    uint32_t crc = x3t_crc32_ieee(0xFFFFFFFFu, str, strlen(str));
    CHECK(crc == 0xCBF43926u);
    printf("  [PASS] test_ieee_crc32\n");
}

int main(void) {
    printf("=================================================================\n");
    printf("              x3t_crypto Unit Test Suite                         \n");
    printf("=================================================================\n");

    test_rfc3720_test_vectors();
    test_hardware_acceleration();
    test_chained_updates_and_iovec();
    test_packet_trailer_integrity();
    test_ieee_crc32();

    printf("=================================================================\n");
    printf("             ALL x3t_crypto TESTS PASSED (5/5)!                  \n");
    printf("=================================================================\n");
    return 0;
}

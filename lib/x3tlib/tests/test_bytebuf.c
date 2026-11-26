/**
 * @file test_bytebuf.c
 * @brief Comprehensive test suite for x3t_bytebuf serializer/deserializer.
 */

#include "x3t_bytebuf.h"
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <assert.h>
#include <math.h>

#define CHECK(expr) \
    do { \
        if (!(expr)) { \
            fprintf(stderr, "FAIL: %s at %s:%d\n", #expr, __FILE__, __LINE__); \
            exit(1); \
        } \
    } while (0)

static void test_basic_lifecycle(void) {
    printf("[1] Testing bb_init, reset, clear, capacity macros...\n");
    char raw[64];
    x3t_bb_t bb;
    bb_init(&bb, raw, sizeof(raw));

    CHECK(bb_get_data(&bb) == raw);
    CHECK(bb_get_length(&bb) == 0);
    CHECK(bb_get_cap(&bb) == sizeof(raw));
    CHECK(!bb_has_error(&bb));
    CHECK(bb_remaining(&bb) == sizeof(raw));
    CHECK(bb_length_available(&bb, 64));
    CHECK(!bb_length_available(&bb, 65));
    CHECK(bb_has_space(&bb, 32));

    bb_write32(&bb, 123456);
    CHECK(bb_get_length(&bb) == 4);
    CHECK(bb_remaining(&bb) == 60);

    bb_reset(&bb);
    CHECK(bb_get_length(&bb) == 0);
    CHECK(!bb_has_error(&bb));

    raw[0] = 'X';
    bb_clear(&bb);
    CHECK(raw[0] == 0);
    CHECK(bb_get_length(&bb) == 0);
    printf("  [PASS] test_basic_lifecycle\n");
}

static void test_numeric_little_endian(void) {
    printf("[2] Testing numeric writes, reads, and strict Little-Endian encoding...\n");
    char raw[128];
    x3t_bb_t bb;
    bb_init(&bb, raw, sizeof(raw));

    /* Test 8-bit */
    bb_write8(&bb, 0x7F);
    bb_write_u8(&bb, 0xFE);
    bb_write_char(&bb, 'A');

    /* Test 16-bit LE: 0x1234 -> byte 0: 0x34, byte 1: 0x12 */
    bb_write16(&bb, 0x1234);
    bb_write_u16(&bb, 0xAABB);
    bb_write_short(&bb, -500);

    /* Test 32-bit LE: 0x12345678 -> bytes: 78 56 34 12 */
    bb_write32(&bb, 0x12345678);
    bb_write_u32(&bb, 0xDEADBEEFu);
    bb_write_int(&bb, -1234567);

    /* Test 64-bit LE: 0x0102030405060708ULL -> bytes: 08 07 06 05 04 03 02 01 */
    bb_write64(&bb, 0x0102030405060708LL);
    bb_write_u64(&bb, 0xFEDCBA9876543210ULL);
    bb_write_long(&bb, -9876543210123LL);

    /* Test Floats & Doubles */
    bb_write_float(&bb, 3.14159f);
    bb_write_double(&bb, 2.718281828459045);

    CHECK(!bb_has_error(&bb));
    size_t total_written = bb_get_length(&bb);

    /* Explicitly verify byte layout for LE */
    const uint8_t* u = (const uint8_t*)raw;
    CHECK(u[0] == 0x7F);
    CHECK(u[1] == 0xFE);
    CHECK(u[2] == 'A');

    /* 16-bit 0x1234 */
    CHECK(u[3] == 0x34 && u[4] == 0x12);
    /* 16-bit 0xAABB */
    CHECK(u[5] == 0xBB && u[6] == 0xAA);

    /* 32-bit 0x12345678 (at offset 3 + 6 = 9) */
    CHECK(u[9] == 0x78 && u[10] == 0x56 && u[11] == 0x34 && u[12] == 0x12);

    /* Now rewind and read back everything */
    bb_reset(&bb);
    CHECK(bb_read8(&bb) == 0x7F);
    CHECK(bb_read_u8(&bb) == 0xFE);
    CHECK(bb_read_char(&bb) == 'A');

    CHECK(bb_read16(&bb) == 0x1234);
    CHECK(bb_read_u16(&bb) == 0xAABB);
    CHECK(bb_read_short(&bb) == -500);

    CHECK(bb_read32(&bb) == 0x12345678);
    CHECK(bb_read_u32(&bb) == 0xDEADBEEFu);
    CHECK(bb_read_int(&bb) == -1234567);

    CHECK(bb_read64(&bb) == 0x0102030405060708LL);
    CHECK(bb_read_u64(&bb) == 0xFEDCBA9876543210ULL);
    CHECK(bb_read_long(&bb) == -9876543210123LL);

    float f = bb_read_float(&bb);
    CHECK(fabsf(f - 3.14159f) < 0.00001f);

    double d = bb_read_double(&bb);
    CHECK(fabs(d - 2.718281828459045) < 0.0000000001);

    CHECK(bb_get_length(&bb) == total_written);
    CHECK(!bb_has_error(&bb));
    printf("  [PASS] test_numeric_little_endian\n");
}

static void test_raw_bytes_and_direct(void) {
    printf("[3] Testing raw bytes and direct zero-copy write/read...\n");
    char raw[128];
    x3t_bb_t bb;
    bb_init(&bb, raw, sizeof(raw));

    const uint8_t src[5] = { 10, 20, 30, 40, 50 };
    bb_write_bytes(&bb, src, 5);

    /* Direct write: obtain 4 bytes direct slice */
    char* direct_tx = bb_write_direct(&bb, 4);
    CHECK(direct_tx != NULL);
    direct_tx[0] = 'Z';
    direct_tx[1] = 'E';
    direct_tx[2] = 'R';
    direct_tx[3] = 'O';

    CHECK(bb_get_length(&bb) == 9);

    /* Read back */
    bb_reset(&bb);
    uint8_t dst[5];
    CHECK(bb_read_bytes(&bb, dst, 5));
    CHECK(memcmp(src, dst, 5) == 0);

    const char* direct_rx = bb_read_direct(&bb, 4);
    CHECK(direct_rx != NULL);
    CHECK(memcmp(direct_rx, "ZERO", 4) == 0);
    printf("  [PASS] test_raw_bytes_and_direct\n");
}

static void test_strings(void) {
    printf("[4] Testing string operations (C-strings, LP8/Pascal, LP16, LP32)...\n");
    char raw[512];
    x3t_bb_t bb;
    bb_init(&bb, raw, sizeof(raw));

    /* 1. C-string (null-terminated) */
    bb_write_cstr(&bb, "ZeroTerminatedCStr");
    /* 2. LP8 / Pascal string (1-byte len prefix) */
    bb_write_lp8(&bb, "PascalLP8String");
    /* 3. LP16 string (2-byte len prefix) */
    bb_write_lp16(&bb, "Hello LP16 String!");
    /* 4. LP32 string (4-byte len prefix) */
    bb_write_lp32(&bb, "Large LP32 String Payload");
    /* 5. Empty strings */
    bb_write_cstr(&bb, "");
    bb_write_lp8(&bb, "");
    bb_write_lp16(&bb, "");
    bb_write_lp32(&bb, "");
    /* 6. NULL strings */
    bb_write_cstr(&bb, NULL);
    bb_write_lp8(&bb, NULL);
    bb_write_lp16(&bb, NULL);
    bb_write_lp32(&bb, NULL);

    CHECK(!bb_has_error(&bb));

    /* Read back with copy */
    bb_reset(&bb);

    char buf[128];
    size_t out_len = 0;

    /* C-string */
    CHECK(bb_read_cstr_len(&bb, buf, sizeof(buf), &out_len));
    CHECK(strcmp(buf, "ZeroTerminatedCStr") == 0);
    CHECK(out_len == strlen("ZeroTerminatedCStr"));

    /* LP8 / Pascal */
    CHECK(bb_read_lp8(&bb, buf, sizeof(buf), &out_len));
    CHECK(strcmp(buf, "PascalLP8String") == 0);
    CHECK(out_len == strlen("PascalLP8String"));

    /* LP16 */
    CHECK(bb_read_lp16(&bb, buf, sizeof(buf), &out_len));
    CHECK(strcmp(buf, "Hello LP16 String!") == 0);
    CHECK(out_len == strlen("Hello LP16 String!"));

    /* LP32 */
    CHECK(bb_read_lp32(&bb, buf, sizeof(buf), &out_len));
    CHECK(strcmp(buf, "Large LP32 String Payload") == 0);
    CHECK(out_len == strlen("Large LP32 String Payload"));

    /* Empty strings */
    CHECK(bb_read_cstr(&bb, buf, sizeof(buf)));
    CHECK(strcmp(buf, "") == 0);
    CHECK(bb_read_lp8(&bb, buf, sizeof(buf), &out_len));
    CHECK(strcmp(buf, "") == 0 && out_len == 0);
    CHECK(bb_read_lp16(&bb, buf, sizeof(buf), &out_len));
    CHECK(strcmp(buf, "") == 0 && out_len == 0);
    CHECK(bb_read_lp32(&bb, buf, sizeof(buf), &out_len));
    CHECK(strcmp(buf, "") == 0 && out_len == 0);

    /* NULL strings written */
    CHECK(bb_read_cstr(&bb, buf, sizeof(buf)));
    CHECK(strcmp(buf, "") == 0);
    CHECK(bb_read_lp8(&bb, buf, sizeof(buf), &out_len));
    CHECK(strcmp(buf, "") == 0 && out_len == 0);
    CHECK(bb_read_lp16(&bb, buf, sizeof(buf), &out_len));
    CHECK(strcmp(buf, "") == 0 && out_len == 0);
    CHECK(bb_read_lp32(&bb, buf, sizeof(buf), &out_len));
    CHECK(strcmp(buf, "") == 0 && out_len == 0);

    CHECK(!bb_has_error(&bb));

    /* Test direct zero-copy reading */
    bb_reset(&bb);

    const char* d_cstr = bb_read_cstr_direct_len(&bb, &out_len);
    CHECK(d_cstr != NULL);
    CHECK(strcmp(d_cstr, "ZeroTerminatedCStr") == 0);
    CHECK(out_len == strlen("ZeroTerminatedCStr"));

    const char* d_lp8 = bb_read_lp8_direct(&bb, &out_len);
    CHECK(d_lp8 != NULL && out_len == strlen("PascalLP8String"));
    CHECK(memcmp(d_lp8, "PascalLP8String", out_len) == 0);

    const char* d_lp16 = bb_read_lp16_direct(&bb, &out_len);
    CHECK(d_lp16 != NULL && out_len == strlen("Hello LP16 String!"));
    CHECK(memcmp(d_lp16, "Hello LP16 String!", out_len) == 0);

    const char* d_lp32 = bb_read_lp32_direct(&bb, &out_len);
    CHECK(d_lp32 != NULL && out_len == strlen("Large LP32 String Payload"));
    CHECK(memcmp(d_lp32, "Large LP32 String Payload", out_len) == 0);

    printf("  [PASS] test_strings\n");
}

static void test_relative_and_seek(void) {
    printf("[5] Testing bb_relative and bb_seek...\n");
    char raw[64];
    x3t_bb_t bb;
    bb_init(&bb, raw, sizeof(raw));

    bb_write32(&bb, 0); // placeholder
    bb_write32(&bb, 100);
    bb_write32(&bb, 200);

    CHECK(bb_get_length(&bb) == 12);

    /* Seek back to 0 to patch placeholder */
    bb_seek(&bb, 0);
    CHECK(bb_get_length(&bb) == 0);
    bb_write32(&bb, 999);

    /* Relative skip 4 bytes */
    bb_relative(&bb, 4);
    CHECK(bb_get_length(&bb) == 8);
    CHECK(bb_read32(&bb) == 200);

    /* Read back placeholder */
    bb_seek(&bb, 0);
    CHECK(bb_read32(&bb) == 999);
    CHECK(bb_read32(&bb) == 100);
    CHECK(bb_read32(&bb) == 200);

    /* Relative backward */
    bb_relative(&bb, -8);
    CHECK(bb_get_length(&bb) == 4);
    CHECK(bb_read32(&bb) == 100);

    printf("  [PASS] test_relative_and_seek\n");
}

static void test_boundary_overflow(void) {
    printf("[6] Testing buffer boundaries and error flag enforcement...\n");
    char raw[8];
    x3t_bb_t bb;
    bb_init(&bb, raw, sizeof(raw));

    bb_write32(&bb, 1);
    CHECK(bb_get_length(&bb) == 4);
    CHECK(!bb_has_error(&bb));

    /* Attempt to write 8 bytes when only 4 remain */
    bb_write64(&bb, 9999LL);
    CHECK(bb_has_error(&bb));
    CHECK(bb_get_length(&bb) == 4); // length preserved, not corrupted!

    /* Direct write past boundary should return NULL */
    char* p = bb_write_direct(&bb, 5);
    CHECK(p == NULL);

    /* Reset clears error */
    bb_reset(&bb);
    CHECK(!bb_has_error(&bb));

    /* Read past boundary */
    bb_seek(&bb, 7);
    int16_t v = (int16_t)bb_read16(&bb); // needs 2 bytes, only 1 left
    (void)v;
    CHECK(bb_has_error(&bb));

    printf("  [PASS] test_boundary_overflow\n");
}

static void test_integer_overflow_and_bounds_hardening(void) {
    printf("[7] Testing integer overflow & bounds hardening (C-11 / M-22)...\n");
    char raw[32];
    memset(raw, 0, sizeof(raw));
    x3t_bb_t bb;
    bb_init(&bb, raw, sizeof(raw));

    /* Advance cursor so length + SIZE_MAX would wrap on naive addition */
    bb_write32(&bb, 0x11223344);
    CHECK(bb_get_length(&bb) == 4);
    CHECK(!bb_mem_available(&bb, SIZE_MAX));
    CHECK(!bb_length_available(&bb, SIZE_MAX));
    CHECK(!bb_mem_available(&bb, SIZE_MAX - 2));

    char sink[16];
    memset(sink, 0xCC, sizeof(sink));
    CHECK(!bb_read_bytes(&bb, sink, SIZE_MAX));
    CHECK(bb_has_error(&bb));

    /* Sticky error must make zero-length bb_read_bytes fail (M-22) */
    CHECK(!bb_read_bytes(&bb, sink, 0));

    bb_reset(&bb);
    bb_write32(&bb, 1);
    bb_write_bytes(&bb, sink, SIZE_MAX);
    CHECK(bb_has_error(&bb));
    CHECK(bb_get_length(&bb) == 4);

    bb_reset(&bb);
    CHECK(bb_read_direct(&bb, SIZE_MAX) == NULL);
    CHECK(bb_has_error(&bb));

    bb_reset(&bb);
    CHECK(bb_write_direct(&bb, SIZE_MAX) == NULL);
    CHECK(bb_has_error(&bb));

    /* bb_read_lp32 with crafted 0xFFFFFFFF length must fail without 32-bit len+1 wrap */
    bb_reset(&bb);
    bb_write_u32(&bb, 0xFFFFFFFFu);
    bb_reset(&bb);
    size_t out_len = 12345;
    sink[0] = 'Z';
    CHECK(!bb_read_lp32(&bb, sink, sizeof(sink), &out_len));
    CHECK(bb_has_error(&bb));
    CHECK(out_len == 0);
    CHECK(sink[0] == '\0');

    /* NULL / zero-sized destination must fail safely without 1-byte OOB write */
    bb_reset(&bb);
    bb_write_lp32(&bb, "abc");
    bb_reset(&bb);
    out_len = 99;
    CHECK(!bb_read_lp32(&bb, NULL, 0, &out_len));
    CHECK(bb_has_error(&bb));
    CHECK(out_len == 0);

    bb_reset(&bb);
    out_len = 99;
    CHECK(!bb_read_lp32(&bb, sink, 0, &out_len));
    CHECK(bb_has_error(&bb));
    CHECK(out_len == 0);

    /* bb_relative(INT32_MIN) must clamp length to 0 and set error cleanly without UB */
    bb_reset(&bb);
    bb_write32(&bb, 42);
    CHECK(bb_get_length(&bb) == 4);
    bb_relative(&bb, INT32_MIN);
    CHECK(bb_has_error(&bb));
    CHECK(bb_get_length(&bb) == 0);

    printf("  [PASS] test_integer_overflow_and_bounds_hardening\n");
}

int main(void) {
    printf("=================================================================\n");
    printf("              x3t_bytebuf Unit Test Suite                        \n");
    printf("=================================================================\n");
    test_basic_lifecycle();
    test_numeric_little_endian();
    test_raw_bytes_and_direct();
    test_strings();
    test_relative_and_seek();
    test_boundary_overflow();
    test_integer_overflow_and_bounds_hardening();
    printf("=================================================================\n");
    printf("             ALL x3t_bytebuf TESTS PASSED (7/7)!                 \n");
    printf("=================================================================\n");
    return 0;
}

/**
 * @file test_rbp.c
 * @brief Comprehensive test suite for x3t_rbp (Ring Buffer Pool).
 */

#include "x3t_rbp.h"
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <assert.h>

#if defined(_WIN32)
#include <windows.h>
#else
#include <pthread.h>
#include <unistd.h>
#endif

#define CHECK(expr) \
    do { \
        if (!(expr)) { \
            fprintf(stderr, "FAIL: %s at %s:%d\n", #expr, __FILE__, __LINE__); \
            exit(1); \
        } \
    } while (0)

static void test_basic_lifecycle(void) {
    printf("[1] Testing basic lifecycle, block capacity, and allocation...\n");
    x3trbp_t* pool = x3trbp_create(256, 4, 0);
    CHECK(pool != NULL);
    CHECK(x3trbp_capacity(pool) == 4);
    CHECK(x3trbp_available(pool) == 4);
    CHECK(x3trbp_block_size(pool) == 256);

    void* b0 = x3trbp_alloc(pool);
    CHECK(b0 != NULL);
    CHECK(x3trbp_available(pool) == 3);

    void* b1 = x3trbp_alloc(pool);
    CHECK(b1 != NULL && b1 != b0);
    CHECK(x3trbp_available(pool) == 2);

    void* b2 = x3trbp_alloc(pool);
    CHECK(b2 != NULL && b2 != b1 && b2 != b0);
    CHECK(x3trbp_available(pool) == 1);

    void* b3 = x3trbp_alloc(pool);
    CHECK(b3 != NULL);
    CHECK(x3trbp_available(pool) == 0);

    /* 5th allocation MUST fail: pool is full */
    void* b4 = x3trbp_alloc(pool);
    CHECK(b4 == NULL);
    CHECK(x3trbp_available(pool) == 0);

    /* Free b1 */
    CHECK(x3trbp_free(pool, b1));
    CHECK(x3trbp_available(pool) == 1);

    /* Next allocation should pick up b1 */
    void* b1_new = x3trbp_alloc(pool);
    CHECK(b1_new == b1);
    CHECK(x3trbp_available(pool) == 0);

    /* Free all */
    CHECK(x3trbp_free(pool, b0));
    CHECK(x3trbp_free(pool, b1_new));
    CHECK(x3trbp_free(pool, b2));
    CHECK(x3trbp_free(pool, b3));
    CHECK(x3trbp_available(pool) == 4);

    x3trbp_destroy(pool);
    printf("  [PASS] test_basic_lifecycle\n");
}

static void test_in_use_protection_and_wrap_around(void) {
    printf("[2] Testing wrap-around in-flight protection (zero corruption)...\n");
    x3trbp_t* pool = x3trbp_create(512, 4, 0);
    CHECK(pool != NULL);

    void* b0 = x3trbp_alloc(pool);
    void* b1 = x3trbp_alloc(pool);
    void* b2 = x3trbp_alloc(pool);
    void* b3 = x3trbp_alloc(pool);

    memset(b0, 0xAA, 512);
    memset(b1, 0xBB, 512);
    memset(b2, 0xCC, 512);
    memset(b3, 0xDD, 512);

    /* Free B1 and B2; keep B0 and B3 in-flight! */
    CHECK(x3trbp_free(pool, b1));
    CHECK(x3trbp_free(pool, b2));
    CHECK(x3trbp_available(pool) == 2);

    /* Head wrapped: must skip in-flight B0 and allocate B1 */
    void* new_b = x3trbp_alloc(pool);
    CHECK(new_b == b1);

    /* Allocate next: should allocate B2 */
    void* next_b = x3trbp_alloc(pool);
    CHECK(next_b == b2);

    /* Now all 4 blocks are active (B0, B1, B2, B3). Further alloc must fail */
    CHECK(x3trbp_alloc(pool) == NULL);

    /* Verify B0 and B3 were never corrupted */
    uint8_t cmp0[512], cmp3[512];
    memset(cmp0, 0xAA, 512);
    memset(cmp3, 0xDD, 512);
    CHECK(memcmp(b0, cmp0, 512) == 0);
    CHECK(memcmp(b3, cmp3, 512) == 0);

    /* Free all */
    CHECK(x3trbp_free(pool, b0));
    CHECK(x3trbp_free(pool, new_b));
    CHECK(x3trbp_free(pool, next_b));
    CHECK(x3trbp_free(pool, b3));
    CHECK(x3trbp_available(pool) == 4);

    x3trbp_destroy(pool);
    printf("  [PASS] test_in_use_protection_and_wrap_around\n");
}

static void test_static_and_cache_aligned(void) {
    printf("[3] Testing static embedded creation and 64-byte cache alignment...\n");
    size_t req_sz = x3trbp_calc_mem_size(100, 8, X3T_RBP_CACHE_ALIGNED);
    CHECK(req_sz > 0);

    uint8_t* raw_storage = (uint8_t*)malloc(req_sz);
    CHECK(raw_storage != NULL);

    x3trbp_t* pool = x3trbp_create_static(raw_storage, req_sz, 100, 8, X3T_RBP_CACHE_ALIGNED);
    CHECK(pool != NULL);

    void* blocks[8];
    for (int i = 0; i < 8; ++i) {
        blocks[i] = x3trbp_alloc(pool);
        CHECK(blocks[i] != NULL);
        /* Check 64-byte cache line alignment */
        CHECK(((uintptr_t)blocks[i] % 64) == 0);
    }

    CHECK(x3trbp_alloc(pool) == NULL);

    for (int i = 0; i < 8; ++i) {
        CHECK(x3trbp_free(pool, blocks[i]));
    }
    CHECK(x3trbp_available(pool) == 8);

    x3trbp_destroy(pool);
    free(raw_storage);
    printf("  [PASS] test_static_and_cache_aligned\n");
}

static void test_overflow_and_alignment_hardening(void) {
    printf("[4] Testing x3t_rbp overflow, min_size==0, and alignment hardening (C-12 / M-21)...\n");

    /* Overflow in x3trbp_calc_mem_size must return 0 */
    CHECK(x3trbp_calc_mem_size(SIZE_MAX, 2, 0) == 0);
    CHECK(x3trbp_calc_mem_size(SIZE_MAX - 16, 1, X3T_RBP_CACHE_ALIGNED) == 0);
    CHECK(x3trbp_calc_mem_size(1024, (SIZE_MAX / 512) + 1, 0) == 0);
    CHECK(x3trbp_calc_mem_size(0, 4, 0) == 0);
    CHECK(x3trbp_calc_mem_size(64, 0, 0) == 0);

    /* x3trbp_create_static must reject overflow (min_size == 0) */
    _Alignas(64) static uint8_t s_storage[4096];
    CHECK(x3trbp_create_static(s_storage, sizeof(s_storage), SIZE_MAX, 2, 0) == NULL);
    CHECK(x3trbp_create_static(s_storage, sizeof(s_storage), 1024, (SIZE_MAX / 512) + 1, 0) == NULL);
    CHECK(x3trbp_create_static(s_storage, sizeof(s_storage), 0, 4, 0) == NULL);
    CHECK(x3trbp_create_static(s_storage, sizeof(s_storage), 64, 0, 0) == NULL);

    /* Unaligned storage must be rejected (M-21) */
    CHECK(x3trbp_create_static(s_storage + 1, sizeof(s_storage) - 1, 64, 4, 0) == NULL);

#ifdef NDEBUG
    /* Foreign pointer passed to x3trbp_free must safely return false in Release (Debug asserts contract) */
    x3trbp_t* pool = x3trbp_create(64, 4, 0);
    CHECK(pool != NULL);
    uint8_t foreign_buf[64];
    memset(foreign_buf, 0, sizeof(foreign_buf));
    CHECK(!x3trbp_free(pool, foreign_buf));
    CHECK(x3trbp_available(pool) == 4);
    x3trbp_destroy(pool);
#endif

    printf("  [PASS] test_overflow_and_alignment_hardening\n");
}

int main(void) {
    printf("=================================================================\n");
    printf("               x3t_rbp Unit Test Suite                           \n");
    printf("=================================================================\n");
    test_basic_lifecycle();
    test_in_use_protection_and_wrap_around();
    test_static_and_cache_aligned();
    test_overflow_and_alignment_hardening();
    printf("=================================================================\n");
    printf("             ALL x3t_rbp TESTS PASSED (4/4)!                     \n");
    printf("=================================================================\n");
    return 0;
}

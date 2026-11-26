/**
 * @file test_ht.c
 * @brief Unit tests for x3t_ht high-performance hash table.
 */

#include "x3t_ht.h"
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#define CHECK(expr)                                                           \
    do {                                                                      \
        if (!(expr)) {                                                        \
            fprintf(stderr, "[FAIL] %s:%d: %s\n", __FILE__, __LINE__, #expr); \
            fflush(stderr);                                                   \
            exit(1);                                                          \
        }                                                                     \
    } while (0)

static void test_basic_crud(void) {
    x3t_ht_t* ht = x3t_ht_create(16);
    CHECK(ht != NULL);
    CHECK(x3t_ht_count(ht) == 0);
    CHECK(x3t_ht_capacity(ht) >= 16);

    int val1 = 100, val2 = 200, val3 = 300;
    bool ok = false;

    /* Insert */
    ok = x3t_ht_set(ht, "user.name", &val1);
    CHECK(ok);
    ok = x3t_ht_set(ht, "user.age", &val2);
    CHECK(ok);
    ok = x3t_ht_set(ht, "user.role", &val3);
    CHECK(ok);
    CHECK(x3t_ht_count(ht) == 3);

    /* Lookup */
    CHECK(x3t_ht_get(ht, "user.name") == &val1);
    CHECK(x3t_ht_get(ht, "user.age") == &val2);
    CHECK(x3t_ht_get(ht, "user.role") == &val3);
    CHECK(x3t_ht_get(ht, "non_existent") == NULL);

    CHECK(x3t_ht_contains(ht, "user.name") == true);
    CHECK(x3t_ht_contains(ht, "user.non_existent") == false);

    /* Update */
    int val1_new = 150;
    ok = x3t_ht_set(ht, "user.name", &val1_new);
    CHECK(ok);
    CHECK(x3t_ht_count(ht) == 3);
    CHECK(x3t_ht_get(ht, "user.name") == &val1_new);

    /* Remove */
    void* removed = x3t_ht_remove(ht, "user.age");
    CHECK(removed == &val2);
    CHECK(x3t_ht_count(ht) == 2);
    CHECK(x3t_ht_get(ht, "user.age") == NULL);
    CHECK(x3t_ht_contains(ht, "user.age") == false);

    /* Remove non-existent */
    removed = x3t_ht_remove(ht, "user.age");
    CHECK(removed == NULL);
    CHECK(x3t_ht_count(ht) == 2);

    x3t_ht_destroy(ht);
    printf("PASS: test_basic_crud\n");
}

static void test_grow_rehash(void) {
    x3t_ht_t* ht = x3t_ht_create(16);
    CHECK(ht != NULL);

    const int N = 2000;
    char keys[2000][32];
    int values[2000];

    for (int i = 0; i < N; ++i) {
        snprintf(keys[i], sizeof(keys[i]), "key_idx_%06d", i);
        values[i] = i * 7;
        bool ok = x3t_ht_set(ht, keys[i], &values[i]);
        CHECK(ok);
    }

    CHECK(x3t_ht_count(ht) == (size_t)N);
    CHECK(x3t_ht_capacity(ht) >= (size_t)N);

    /* Verify all entries */
    for (int i = 0; i < N; ++i) {
        int* v = (int*)x3t_ht_get(ht, keys[i]);
        CHECK(v != NULL);
        CHECK(*v == i * 7);
    }

    /* Remove half */
    for (int i = 0; i < N; i += 2) {
        int* v = (int*)x3t_ht_remove(ht, keys[i]);
        CHECK(v != NULL);
        CHECK(*v == i * 7);
    }
    CHECK(x3t_ht_count(ht) == (size_t)(N / 2));

    /* Check remaining half still present */
    for (int i = 0; i < N; ++i) {
        int* v = (int*)x3t_ht_get(ht, keys[i]);
        if (i % 2 == 0)
            CHECK(v == NULL);
        else {
            CHECK(v != NULL);
            CHECK(*v == i * 7);
        }
    }

    x3t_ht_destroy(ht);
    printf("PASS: test_grow_rehash\n");
}

static void test_backward_shift_deletion(void) {
    /* Test backward-shift algorithm specifically with hash collisions */
    x3t_ht_t* ht = x3t_ht_create(16);
    CHECK(ht != NULL);

    /* Insert 8 items */
    char keys[8][16];
    int vals[8];
    for (int i = 0; i < 8; ++i) {
        snprintf(keys[i], sizeof(keys[i]), "item_%d", i);
        vals[i] = i;
        bool ok = x3t_ht_set(ht, keys[i], &vals[i]);
        CHECK(ok);
    }

    /* Delete items in reverse and random order */
    void* removed = x3t_ht_remove(ht, keys[3]);
    CHECK(removed == &vals[3]);
    CHECK(x3t_ht_get(ht, keys[3]) == NULL);
    CHECK(x3t_ht_get(ht, keys[0]) == &vals[0]);
    CHECK(x3t_ht_get(ht, keys[4]) == &vals[4]);

    removed = x3t_ht_remove(ht, keys[0]);
    CHECK(removed == &vals[0]);
    CHECK(x3t_ht_get(ht, keys[0]) == NULL);
    CHECK(x3t_ht_get(ht, keys[1]) == &vals[1]);

    x3t_ht_destroy(ht);
    printf("PASS: test_backward_shift_deletion\n");
}

typedef struct iter_ctx {
    int count;
    int sum;
} iter_ctx_t;

static bool iter_callback(const char* key, void* val, void* user_data) {
    (void)key;
    iter_ctx_t* ctx = (iter_ctx_t*)user_data;
    ctx->count++;
    ctx->sum += *(int*)val;
    return true;
}

static void test_clear_and_iteration(void) {
    x3t_ht_t* ht = x3t_ht_create(32);
    CHECK(ht != NULL);
    int vals[5] = { 1, 2, 3, 4, 5 };
    const char* keys[5] = { "a", "b", "c", "d", "e" };

    for (int i = 0; i < 5; ++i) {
        bool ok = x3t_ht_set(ht, keys[i], &vals[i]);
        CHECK(ok);
    }

    iter_ctx_t ctx = { 0, 0 };
    x3t_ht_for_each(ht, iter_callback, &ctx);
    CHECK(ctx.count == 5);
    CHECK(ctx.sum == 15);

    /* Test clear */
    x3t_ht_clear(ht);
    CHECK(x3t_ht_count(ht) == 0);
    CHECK(x3t_ht_get(ht, "a") == NULL);

    /* Reuse after clear */
    int val_new = 42;
    bool ok = x3t_ht_set(ht, "hello", &val_new);
    CHECK(ok);
    CHECK(x3t_ht_count(ht) == 1);
    CHECK(x3t_ht_get(ht, "hello") == &val_new);

    x3t_ht_destroy(ht);
    printf("PASS: test_clear_and_iteration\n");
}

int main(void) {
    printf("=== Running x3t_ht Unit Tests ===\n");
    test_basic_crud();
    test_grow_rehash();
    test_backward_shift_deletion();
    test_clear_and_iteration();
    printf("=== All x3t_ht Unit Tests PASSED! ===\n");
    return 0;
}

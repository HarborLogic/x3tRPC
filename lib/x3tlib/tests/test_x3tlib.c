/**
 * @file test_x3tlib.c
 * @brief Comprehensive test suite for x3tlib primitives:
 *        Ring buffer (bytes, direct zero-copy, elements, static memory),
 *        Mempool (dynamic and static embedded),
 *        Lock-free SPSC queue (dynamic and static embedded),
 *        Thread affinity and Thread ID, Thread pool.
 */

#include "../x3tlib.h"
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <assert.h>

#define TEST_ASSERT(cond, msg) \
    do { \
        if (!(cond)) { \
            fprintf(stderr, "ASSERTION FAILED: %s (%s:%d)\n", msg, __FILE__, __LINE__); \
            exit(1); \
        } \
    } while (0)

/* ========================================================================= */
/* Test 1: Ring Buffer (Standard, Direct Zero-Copy, Elements, Static)       */
/* ========================================================================= */

typedef struct {
    uint32_t id;
    uint32_t timestamp;
    char     payload[24];
} test_record_32_t;

static void test_rb(void) {
    printf("[TEST] Running Ring Buffer (x3t_rb) tests...\n");

    /* 1.1 Dynamic create, byte write/read/peek/wrap */
    x3t_rb_t* rb = x3t_rb_create(16);
    TEST_ASSERT(rb != NULL, "Ring buffer create failed");
    TEST_ASSERT(x3t_rb_available_write(rb) == 16, "Initial available write should be 16");
    TEST_ASSERT(x3t_rb_available_read(rb) == 0, "Initial available read should be 0");

    const char* str1 = "HelloWorld"; // 10 bytes
    size_t written = x3t_rb_write(rb, str1, 10);
    TEST_ASSERT(written == 10, "Should write 10 bytes");
    TEST_ASSERT(x3t_rb_available_read(rb) == 10, "Available read should be 10");
    TEST_ASSERT(x3t_rb_available_write(rb) == 6, "Available write should be 6");

    char buf[32];
    memset(buf, 0, sizeof(buf));
    size_t peeked = x3t_rb_peek(rb, buf, 5);
    TEST_ASSERT(peeked == 5, "Peeked 5 bytes");
    TEST_ASSERT(memcmp(buf, "Hello", 5) == 0, "Peeked data should match");
    TEST_ASSERT(x3t_rb_available_read(rb) == 10, "Peek should not consume data");

    size_t read_bytes = x3t_rb_read(rb, buf, 5);
    TEST_ASSERT(read_bytes == 5, "Read 5 bytes");
    TEST_ASSERT(memcmp(buf, "Hello", 5) == 0, "Read data should match");
    TEST_ASSERT(x3t_rb_available_read(rb) == 5, "Available read should now be 5");

    // Write more to test wrap-around across circular buffer boundary
    const char* str2 = "12345678"; // 8 bytes
    written = x3t_rb_write(rb, str2, 8);
    TEST_ASSERT(written == 8, "Should write 8 bytes (wrapped around)");

    memset(buf, 0, sizeof(buf));
    read_bytes = x3t_rb_read(rb, buf, 13);
    TEST_ASSERT(read_bytes == 13, "Should read 13 bytes total");
    TEST_ASSERT(memcmp(buf, "World12345678", 13) == 0, "Data read across wrap-around should match");

    x3t_rb_reset(rb);
    TEST_ASSERT(x3t_rb_available_read(rb) == 0, "Reset should clear read available");
    TEST_ASSERT(x3t_rb_available_write(rb) == 16, "Reset should restore write available");
    x3t_rb_destroy(rb);

    /* 1.2 Direct Zero-Copy In-Place Write/Read */
    rb = x3t_rb_create(32);
    size_t contig_len = 0;
    uint8_t* wptr = x3t_rb_write_ptr(rb, &contig_len);
    TEST_ASSERT(wptr != NULL, "Write ptr should not be NULL");
    TEST_ASSERT(contig_len == 32, "Initial contiguous write should be 32");

    memcpy(wptr, "DIRECT_ZERO_COPY_DATA!", 22);
    x3t_rb_commit_write(rb, 22);
    TEST_ASSERT(x3t_rb_available_read(rb) == 22, "Available read mismatch after commit_write");

    const uint8_t* rptr = x3t_rb_read_ptr(rb, &contig_len);
    TEST_ASSERT(rptr != NULL, "Read ptr should not be NULL");
    TEST_ASSERT(contig_len == 22, "Contiguous read mismatch");
    TEST_ASSERT(memcmp(rptr, "DIRECT_ZERO_COPY_DATA!", 22) == 0, "Direct read content mismatch");
    x3t_rb_commit_read(rb, 22);
    TEST_ASSERT(x3t_rb_available_read(rb) == 0, "Buffer should be empty after commit_read");

    /* 1.3 Scatter-Gather Slices */
    x3t_rb_write(rb, "ABCDEFGH", 8);
    x3t_rb_advance_read(rb, 6); // tail is at 6
    x3t_rb_write(rb, "1234567890123456789012345678", 28); // wraps around!

    const uint8_t *p1 = NULL, *p2 = NULL;
    size_t len1 = 0, len2 = 0;
    size_t total_slices = x3t_rb_read_slices(rb, &p1, &len1, &p2, &len2);
    TEST_ASSERT(total_slices == 30, "Total slices bytes should be 30");
    TEST_ASSERT(p1 != NULL && len1 > 0, "Slice 1 should be non-empty");
    TEST_ASSERT(p2 != NULL && len2 > 0, "Slice 2 should be non-empty (wrap-around)");
    TEST_ASSERT(len1 + len2 == 30, "Slice sum should match total");
    x3t_rb_destroy(rb);

    /* 1.4 Element-Oriented Operations (32-byte elements) */
    TEST_ASSERT(sizeof(test_record_32_t) == 32, "Struct must be exactly 32 bytes");
    rb = x3t_rb_create(sizeof(test_record_32_t) * 4); // 4 elements capacity

    test_record_32_t records_in[3];
    for (uint32_t i = 0; i < 3; ++i) {
        records_in[i].id = i + 1;
        records_in[i].timestamp = 1000 + i;
        snprintf(records_in[i].payload, sizeof(records_in[i].payload), "Item #%u", i + 1);
    }

    size_t elems_written = x3t_rb_write_elems(rb, records_in, sizeof(test_record_32_t), 3);
    TEST_ASSERT(elems_written == 3, "Should write 3 complete elements");
    TEST_ASSERT(x3t_rb_available_read_elems(rb, sizeof(test_record_32_t)) == 3, "Available elements should be 3");
    TEST_ASSERT(x3t_rb_available_write_elems(rb, sizeof(test_record_32_t)) == 1, "Available write elements should be 1");

    test_record_32_t records_out[3];
    size_t elems_read = x3t_rb_read_elems(rb, records_out, sizeof(test_record_32_t), 3);
    TEST_ASSERT(elems_read == 3, "Should read 3 complete elements");
    for (uint32_t i = 0; i < 3; ++i) {
        TEST_ASSERT(records_out[i].id == records_in[i].id, "Element ID mismatch");
        TEST_ASSERT(strcmp(records_out[i].payload, records_in[i].payload) == 0, "Element payload mismatch");
    }
    x3t_rb_destroy(rb);

    /* 1.5 Static / Embedded Allocation (Zero Heap) */
    _Alignas(64) static uint8_t s_rb_buffer[512];
    x3t_rb_t* static_rb = x3t_rb_create_static(s_rb_buffer, sizeof(s_rb_buffer));
    TEST_ASSERT(static_rb != NULL, "Static ring buffer creation failed");
    TEST_ASSERT(static_rb->is_static == true, "Must be marked static");
    TEST_ASSERT(x3t_rb_capacity(static_rb) == sizeof(s_rb_buffer) - sizeof(x3t_rb_t), "Static capacity mismatch");

    written = x3t_rb_write(static_rb, "STATIC_EMBEDDED_OK", 18);
    TEST_ASSERT(written == 18, "Static buffer write failed");
    read_bytes = x3t_rb_read(static_rb, buf, 18);
    TEST_ASSERT(read_bytes == 18 && memcmp(buf, "STATIC_EMBEDDED_OK", 18) == 0, "Static read mismatch");

    x3t_rb_destroy(static_rb); // Must NOT free static memory!

    printf("       Ring Buffer (x3t_rb) tests PASSED.\n");
}

/* ========================================================================= */
/* Test 2: Memory Pool (Dynamic & Static Embedded)                          */
/* ========================================================================= */
#define TEST_CHUNK_SIZE 128
#define TEST_CHUNK_COUNT 32

static void test_mempool(void) {
    printf("[TEST] Running Mempool tests...\n");

    /* 2.1 Dynamic heap pool */
    x3t_mempool_t* pool = x3t_mempool_create(TEST_CHUNK_SIZE, TEST_CHUNK_COUNT, X3T_MEMPOOL_THREAD_SAFE | X3T_MEMPOOL_CACHE_ALIGNED);
    TEST_ASSERT(pool != NULL, "Mempool creation failed");
    TEST_ASSERT(x3t_mempool_available(pool) == TEST_CHUNK_COUNT, "Initial available chunks mismatch");
    TEST_ASSERT(x3t_mempool_capacity(pool) == TEST_CHUNK_COUNT, "Capacity mismatch");
    TEST_ASSERT(x3t_mempool_chunk_size(pool) == TEST_CHUNK_SIZE, "Chunk size mismatch");

    void* chunks[TEST_CHUNK_COUNT];
    for (size_t i = 0; i < TEST_CHUNK_COUNT; ++i) {
        chunks[i] = x3t_mempool_alloc(pool);
        TEST_ASSERT(chunks[i] != NULL, "Alloc returned NULL prematurely");
        TEST_ASSERT(x3t_mempool_owns(pool, chunks[i]), "Pool must own chunk");
        TEST_ASSERT(((uintptr_t)chunks[i] % 64) == 0, "Chunk must be 64-byte cache line aligned");
        // Touch memory to ensure writeable
        memset(chunks[i], 0xAA, TEST_CHUNK_SIZE);
    }

    TEST_ASSERT(x3t_mempool_available(pool) == 0, "Pool should be exhausted");
    TEST_ASSERT(x3t_mempool_alloc(pool) == NULL, "Alloc on exhausted pool should return NULL");

    // Free all chunks
    for (size_t i = 0; i < TEST_CHUNK_COUNT; ++i) {
        x3t_mempool_free(pool, chunks[i]);
    }
    TEST_ASSERT(x3t_mempool_available(pool) == TEST_CHUNK_COUNT, "All chunks should be available after free");

    x3t_mempool_destroy(pool);

    /* 2.2 Static Embedded Memory Pool (Zero Heap) */
    #define STATIC_POOL_CHUNKS 16
    #define STATIC_POOL_CHUNK_SIZE 64
    size_t req_bytes = x3t_mempool_calc_mem_size(STATIC_POOL_CHUNK_SIZE, STATIC_POOL_CHUNKS, X3T_MEMPOOL_CACHE_ALIGNED);
    uint8_t* static_mem = (uint8_t*)malloc(req_bytes); // simulate static BSS block
    TEST_ASSERT(static_mem != NULL, "Static mem alloc failed");

    x3t_mempool_t* static_pool = x3t_mempool_create_static(static_mem, req_bytes, STATIC_POOL_CHUNK_SIZE, X3T_MEMPOOL_CACHE_ALIGNED);
    TEST_ASSERT(static_pool != NULL, "Static mempool create failed");
    TEST_ASSERT(static_pool->is_static == true, "Must be marked static");
    TEST_ASSERT(x3t_mempool_capacity(static_pool) >= STATIC_POOL_CHUNKS, "Static chunk count mismatch");

    void* static_chunk = x3t_mempool_alloc(static_pool);
    TEST_ASSERT(static_chunk != NULL, "Static alloc failed");
    TEST_ASSERT(x3t_mempool_owns(static_pool, static_chunk), "Static owns mismatch");
    x3t_mempool_free(static_pool, static_chunk);

    x3t_mempool_destroy(static_pool); // Must not free static_mem
    free(static_mem);

    printf("       Mempool tests PASSED.\n");
}

/* ========================================================================= */
/* Test 3: Lock-free SPSC Queue (Dynamic & Static Embedded)                 */
/* ========================================================================= */
typedef struct {
    x3t_spsc_queue_t* q;
    size_t count;
} spsc_thread_ctx_t;

static void spsc_producer_fn(void* arg) {
    spsc_thread_ctx_t* ctx = (spsc_thread_ctx_t*)arg;
    for (size_t i = 1; i <= ctx->count; ++i) {
        while (!x3t_spsc_queue_push(ctx->q, (void*)(uintptr_t)i)) {
            x3t_thread_yield();
        }
    }
}

static void test_spsc_queue(void) {
    printf("[TEST] Running Lock-free SPSC Queue tests...\n");

    x3t_spsc_queue_t* q = x3t_spsc_queue_create(1024);
    TEST_ASSERT(q != NULL, "SPSC queue create failed");
    TEST_ASSERT(x3t_spsc_queue_capacity(q) >= 1024, "Capacity should be power of two >= 1024");
    TEST_ASSERT(x3t_spsc_queue_is_empty(q), "Queue should start empty");

    // Single item push/pop
    void* val = NULL;
    TEST_ASSERT(x3t_spsc_queue_push(q, (void*)0x1234), "Push failed");
    TEST_ASSERT(!x3t_spsc_queue_is_empty(q), "Queue should not be empty");
    TEST_ASSERT(x3t_spsc_queue_pop(q, &val), "Pop failed");
    TEST_ASSERT(val == (void*)0x1234, "Popped value mismatch");
    TEST_ASSERT(x3t_spsc_queue_is_empty(q), "Queue should be empty again");

    // Batch push/pop
    void* in_batch[16];
    void* out_batch[16];
    for (size_t i = 0; i < 16; ++i) {
        in_batch[i] = (void*)(uintptr_t)(100 + i);
    }
    size_t pushed = x3t_spsc_queue_push_batch(q, in_batch, 16);
    TEST_ASSERT(pushed == 16, "Batch push failed");
    TEST_ASSERT(x3t_spsc_queue_count(q) == 16, "Queue count mismatch");

    size_t popped = x3t_spsc_queue_pop_batch(q, out_batch, 16);
    TEST_ASSERT(popped == 16, "Batch pop failed");
    for (size_t i = 0; i < 16; ++i) {
        TEST_ASSERT(out_batch[i] == in_batch[i], "Batch data mismatch");
    }

    // Concurrent inter-thread streaming throughput test: 100,000 items
    const size_t TOTAL_STREAM_ITEMS = 100000;
    spsc_thread_ctx_t ctx;
    ctx.q = q;
    ctx.count = TOTAL_STREAM_ITEMS;

    x3t_thread_t* prod_th = x3t_thread_create(spsc_producer_fn, &ctx);
    TEST_ASSERT(prod_th != NULL, "Producer thread creation failed");

    size_t consumed = 0;
    while (consumed < TOTAL_STREAM_ITEMS) {
        void* item = NULL;
        if (x3t_spsc_queue_pop(q, &item)) {
            consumed++;
            TEST_ASSERT((uintptr_t)item == consumed, "Item out of order in stream");
        } else {
            x3t_thread_yield();
        }
    }

    x3t_thread_join(prod_th);
    x3t_thread_destroy(prod_th);

    TEST_ASSERT(consumed == TOTAL_STREAM_ITEMS, "Not all stream items were received");
    TEST_ASSERT(x3t_spsc_queue_is_empty(q), "Queue must be empty after stream test");
    x3t_spsc_queue_destroy(q);

    /* Static / Embedded SPSC Queue */
    _Alignas(64) static uint8_t s_q_mem[512];
    x3t_spsc_queue_t* static_q = x3t_spsc_queue_create_static(s_q_mem, sizeof(s_q_mem));
    TEST_ASSERT(static_q != NULL, "Static SPSC queue creation failed");
    TEST_ASSERT(static_q->is_static == true, "Must be marked static");
    TEST_ASSERT(x3t_spsc_queue_capacity(static_q) >= 2, "Static queue capacity too small");

    TEST_ASSERT(x3t_spsc_queue_push(static_q, (void*)0xFEED), "Static queue push failed");
    val = NULL;
    TEST_ASSERT(x3t_spsc_queue_pop(static_q, &val), "Static queue pop failed");
    TEST_ASSERT(val == (void*)0xFEED, "Static queue value mismatch");
    x3t_spsc_queue_destroy(static_q);

    printf("       Lock-free SPSC Queue tests PASSED (100,000 items streamed).\n");
}

/* ========================================================================= */
/* Test 4: Thread, Affinity & Thread IDs                                    */
/* ========================================================================= */
typedef struct {
    uint64_t observed_id;
    int      flag;
} thread_id_test_ctx_t;

static void id_test_thread_fn(void* arg) {
    thread_id_test_ctx_t* ctx = (thread_id_test_ctx_t*)arg;
    ctx->observed_id = x3t_thread_get_current_id();
    ctx->flag = 100;
}

static void test_thread_and_affinity(void) {
    printf("[TEST] Running Thread, CPU Affinity & Thread ID tests...\n");

    uint32_t cpus = x3t_hardware_concurrency();
    printf("       Detected logical CPU cores: %u\n", cpus);
    TEST_ASSERT(cpus >= 1, "At least 1 CPU core required");

    uint64_t main_thread_id = x3t_thread_get_current_id();
    printf("       Main thread ID: %llu\n", (unsigned long long)main_thread_id);
    TEST_ASSERT(main_thread_id != 0, "Main thread ID must not be zero");

    thread_id_test_ctx_t ctx = {0, 0};
    x3t_thread_t* th = x3t_thread_create(id_test_thread_fn, &ctx);
    TEST_ASSERT(th != NULL, "Thread create failed");

    uint64_t worker_id = x3t_thread_get_id(th);
    printf("       Created worker thread ID: %llu\n", (unsigned long long)worker_id);
    TEST_ASSERT(worker_id != 0, "Worker thread ID must not be zero");

    // Test pinning to core 0
    bool aff_ok = x3t_thread_set_affinity(th, 0);
    printf("       Thread affinity pinning result: %s\n", aff_ok ? "SUPPORTED/SUCCESS" : "UNSUPPORTED");

    x3t_thread_join(th);
    TEST_ASSERT(ctx.flag == 100, "Thread execution failed to set flag");
    TEST_ASSERT(ctx.observed_id == worker_id, "Thread observed ID must match handle ID");
    TEST_ASSERT(worker_id != main_thread_id, "Worker thread ID must be distinct from main thread ID");
    x3t_thread_destroy(th);

    printf("       Thread, CPU Affinity & Thread ID tests PASSED.\n");
}

/* ========================================================================= */
/* Test 5: Thread Local Storage (TLS)                                       */
/* ========================================================================= */
#if defined(_WIN32)
#ifndef WIN32_LEAN_AND_MEAN
#define WIN32_LEAN_AND_MEAN
#endif
#include <windows.h>
typedef LONG x3t_test_atomic_t;
#define ATOMIC_INC(p) InterlockedIncrement(p)
#else
typedef int x3t_test_atomic_t;
#define ATOMIC_INC(p) __sync_add_and_fetch(p, 1)
#endif

static X3T_THREAD_LOCAL int s_tls_static_val = 10;
static x3t_tls_key_t g_tls_key_nodtor = X3T_TLS_INVALID_KEY;
static x3t_tls_key_t g_tls_key_dtor   = X3T_TLS_INVALID_KEY;

static x3t_test_atomic_t g_dtor_call_count = 0;
static void*             g_dtor_last_val    = NULL;

#if defined(_WIN32)
static void CALLBACK test_tls_dtor_callback(void* val) {
#else
static void test_tls_dtor_callback(void* val) {
#endif
    ATOMIC_INC(&g_dtor_call_count);
    g_dtor_last_val = val;
}

static void tls_worker_thread_fn(void* arg) {
    (void)arg;

    /* Verify static TLS is thread-independent */
    TEST_ASSERT(s_tls_static_val == 10, "Initial static TLS value mismatch in worker");
    s_tls_static_val = 200;
    TEST_ASSERT(s_tls_static_val == 200, "Worker static TLS update failed");

    /* Verify dynamic TLS key without destructor starts as NULL in worker */
    TEST_ASSERT(x3t_tls_get(g_tls_key_nodtor) == NULL, "New worker thread TLS value must be NULL");
    TEST_ASSERT(x3t_tls_set(g_tls_key_nodtor, (void*)0x2222), "x3t_tls_set in worker failed");
    TEST_ASSERT(x3t_tls_get(g_tls_key_nodtor) == (void*)0x2222, "x3t_tls_get in worker mismatch");

    /* Set dynamic TLS key with destructor (must be cleaned up when worker exits) */
    TEST_ASSERT(x3t_tls_set(g_tls_key_dtor, (void*)0xABCD), "x3t_tls_set with dtor failed");
    TEST_ASSERT(x3t_tls_get(g_tls_key_dtor) == (void*)0xABCD, "x3t_tls_get with dtor mismatch");
}

static void test_tls(void) {
    printf("[TEST] Running Thread Local Storage (TLS) tests...\n");

    /* 1. Static TLS in main thread */
    s_tls_static_val = 50;

    /* 2. Create dynamic TLS keys */
    TEST_ASSERT(x3t_tls_create(&g_tls_key_nodtor, NULL), "x3t_tls_create (no dtor) failed");
    TEST_ASSERT(g_tls_key_nodtor != X3T_TLS_INVALID_KEY, "Invalid key returned");

    TEST_ASSERT(x3t_tls_create(&g_tls_key_dtor, test_tls_dtor_callback), "x3t_tls_create (with dtor) failed");
    TEST_ASSERT(g_tls_key_dtor != X3T_TLS_INVALID_KEY, "Invalid dtor key returned");

    /* Set main thread value */
    TEST_ASSERT(x3t_tls_set(g_tls_key_nodtor, (void*)0x1111), "x3t_tls_set in main thread failed");
    TEST_ASSERT(x3t_tls_get(g_tls_key_nodtor) == (void*)0x1111, "x3t_tls_get in main thread mismatch");

    /* 3. Spawn worker thread to test cross-thread isolation and destructor */
    g_dtor_call_count = 0;
    g_dtor_last_val = NULL;

    x3t_thread_t* th = x3t_thread_create(tls_worker_thread_fn, NULL);
    TEST_ASSERT(th != NULL, "Thread create for TLS test failed");

    x3t_thread_join(th);
    x3t_thread_destroy(th);

    /* 4. Verify main thread static and dynamic TLS remained untouched */
    TEST_ASSERT(s_tls_static_val == 50, "Main thread static TLS corrupted by worker thread");
    TEST_ASSERT(x3t_tls_get(g_tls_key_nodtor) == (void*)0x1111, "Main thread dynamic TLS corrupted by worker");

    /* 5. Verify destructor callback was executed upon worker thread termination */
    TEST_ASSERT(g_dtor_call_count == 1, "TLS destructor was not executed on thread exit");
    TEST_ASSERT(g_dtor_last_val == (void*)0xABCD, "TLS destructor received wrong value");

    /* 6. Destroy dynamic TLS keys */
    TEST_ASSERT(x3t_tls_destroy(g_tls_key_nodtor), "x3t_tls_destroy failed");
    TEST_ASSERT(x3t_tls_destroy(g_tls_key_dtor), "x3t_tls_destroy with dtor failed");

    printf("       Thread Local Storage (TLS) tests PASSED.\n");
}

/* ========================================================================= */
/* Test 6: Thread Pool                                                      */
/* ========================================================================= */
static x3t_test_atomic_t g_task_counter = 0;

static void pool_task_fn(void* arg) {
    (void)arg;
    ATOMIC_INC(&g_task_counter);
}

static void test_thread_pool(void) {
    printf("[TEST] Running Thread Pool tests...\n");

    const size_t NUM_WORKERS = 4;
    const size_t NUM_TASKS = 2000;

    x3t_thread_pool_t* pool = x3t_thread_pool_create(NUM_WORKERS, 4096, X3T_THREAD_POOL_PIN_CORES);
    TEST_ASSERT(pool != NULL, "Thread pool create failed");
    TEST_ASSERT(x3t_thread_pool_worker_count(pool) == NUM_WORKERS, "Worker count mismatch");

    g_task_counter = 0;

    for (size_t i = 0; i < NUM_TASKS; ++i) {
        while (!x3t_thread_pool_submit(pool, pool_task_fn, NULL)) {
            x3t_thread_yield();
        }
    }

    x3t_thread_pool_wait_idle(pool);
    TEST_ASSERT(g_task_counter == (x3t_test_atomic_t)NUM_TASKS, "All tasks must execute");

    x3t_thread_pool_destroy(pool);
    printf("       Thread Pool tests PASSED (%zu tasks executed concurrently).\n", NUM_TASKS);
}

/* ========================================================================= */
/* Test 7: Mutex and Condition Variable (Opaque Types)                      */
/* ========================================================================= */

typedef struct {
    x3t_mutex_t mutex;
    x3t_cond_t  cond;
    int         stage;
} cond_test_ctx_t;

static void cond_worker_fn(void* arg) {
    cond_test_ctx_t* ctx = (cond_test_ctx_t*)arg;
    x3t_thread_sleep_ms(30);

    x3t_mutex_lock(&ctx->mutex);
    ctx->stage = 1;
    x3t_cond_signal(&ctx->cond);
    x3t_mutex_unlock(&ctx->mutex);
}

static void test_mutex_and_cond(void) {
    printf("[TEST] Mutex and Condition Variable opaque synchronization...\n");

    /* 1. Basic Mutex lock / unlock */
    x3t_mutex_t mtx;
    x3t_mutex_init(&mtx);
    x3t_mutex_lock(&mtx);
    x3t_mutex_unlock(&mtx);
    x3t_mutex_destroy(&mtx);

    /* 2. Condition Variable timedwait timeout */
    cond_test_ctx_t ctx;
    ctx.stage = 0;
    x3t_mutex_init(&ctx.mutex);
    x3t_cond_init(&ctx.cond);

    x3t_mutex_lock(&ctx.mutex);
    uint64_t t0 = x3t_time_ms();
    bool signaled = x3t_cond_timedwait(&ctx.cond, &ctx.mutex, 50);
    uint64_t elapsed = x3t_time_ms() - t0;
    TEST_ASSERT(!signaled, "Timedwait should return false on timeout");
    TEST_ASSERT(elapsed >= 30, "Timedwait waited less than expected interval");
    x3t_mutex_unlock(&ctx.mutex);

    /* 3. Inter-thread signal & wait */
    x3t_thread_t* th = x3t_thread_create(cond_worker_fn, &ctx);
    TEST_ASSERT(th != NULL, "Worker thread creation failed");

    x3t_mutex_lock(&ctx.mutex);
    while (ctx.stage == 0)
        x3t_cond_wait(&ctx.cond, &ctx.mutex);
    TEST_ASSERT(ctx.stage == 1, "Condition variable signal failed to wake waiter");
    x3t_mutex_unlock(&ctx.mutex);

    x3t_thread_join(th);
    x3t_thread_destroy(th);

    x3t_cond_destroy(&ctx.cond);
    x3t_mutex_destroy(&ctx.mutex);
    printf("       Mutex and Condition Variable tests PASSED.\n");
}

/* ========================================================================= */
/* Main                                                                     */
/* ========================================================================= */
int main(void) {
    printf("====================================================\n");
    printf("               x3tlib Test Suite                    \n");
    printf("====================================================\n");

    test_rb();
    test_mempool();
    test_spsc_queue();
    test_thread_and_affinity();
    test_tls();
    test_mutex_and_cond();
    test_thread_pool();

    printf("====================================================\n");
    printf("  ALL x3tlib TESTS PASSED SUCCESSFULLY!             \n");
    printf("====================================================\n");
    return 0;
}

/**
 * @file x3t_mempool.c
 * @brief Thread-safe/Thread-unsafe Fixed-size Chunk Memory Pool.
 */

#include "x3t_mempool.h"
#include "x3t_thread.h"
#include "x3tlib.h"
#include <stdlib.h>
#include <string.h>
#include <assert.h>

#if defined(__cplusplus)
    /* C++11 native */
#elif defined(__STDC_VERSION__) && (__STDC_VERSION__ >= 201112L)
#  include <stdalign.h>
#  ifndef static_assert
#    define static_assert _Static_assert
#  endif
#elif defined(_MSC_VER)
#  ifndef alignof
#    define alignof(t) __alignof(t)
#  endif
#  ifndef static_assert
#    define static_assert(expr, msg) typedef char __x3t_mempool_sa_##__LINE__[(expr) ? 1 : -1]
#  endif
#else
#  ifndef alignof
#    define alignof(t) _Alignof(t)
#  endif
#  ifndef static_assert
#    define static_assert(expr, msg) _Static_assert(expr, msg)
#  endif
#endif

/* Compile-time verification of lock storage size and alignment */
static_assert(sizeof(x3t_mutex_t) <= sizeof(x3t_mempool_lock_storage_t),
              "x3t_mutex_t size exceeds opaque lock storage in x3t_mempool_t");
static_assert(alignof(x3t_mutex_t) <= alignof(x3t_mempool_lock_storage_t),
              "x3t_mutex_t alignment exceeds opaque lock storage in x3t_mempool_t");

static inline size_t x3t_mempool_calc_alignment(uint32_t flags) {
    size_t def_align = alignof(x3t_max_align_t);
    def_align = X3T_MAX(def_align, sizeof(void*));
    size_t alignment = (flags & X3T_MEMPOOL_CACHE_ALIGNED) ? 64u : def_align;
    alignment = X3T_MAX(alignment, def_align);
    return alignment;
}

static inline size_t x3t_mempool_calc_stride(size_t chunk_size, size_t alignment) {
    if (chunk_size == 0 || chunk_size > SIZE_MAX - alignment)
        return 0;
    size_t stride = (chunk_size + alignment - 1u) & ~(alignment - 1u);
    stride = X3T_MAX(stride, alignment);
    return stride;
}

size_t x3t_mempool_calc_mem_size(size_t chunk_size, size_t chunk_count, uint32_t flags) {
    if (!chunk_size || !chunk_count)
        return 0;

    size_t alignment = x3t_mempool_calc_alignment(flags);
    size_t stride = x3t_mempool_calc_stride(chunk_size, alignment);
    if (!stride)
        return 0;

    /* Check for integer multiplication overflow */
    if (stride > SIZE_MAX / chunk_count)
        return 0;
    size_t total_chunks_bytes = stride * chunk_count;

    /* Check for addition overflow: sizeof(x3t_mempool_t) + alignment + total_chunks_bytes */
    size_t overhead = sizeof(x3t_mempool_t) + alignment;
    if (total_chunks_bytes > SIZE_MAX - overhead)
        return 0;

    return overhead + total_chunks_bytes;
}

x3t_mempool_t* x3t_mempool_create(size_t chunk_size, size_t chunk_count, uint32_t flags) {
    if (!chunk_size || !chunk_count)
        return NULL;

    size_t alignment = x3t_mempool_calc_alignment(flags);
    size_t stride = x3t_mempool_calc_stride(chunk_size, alignment);
    if (!stride)
        return NULL;

    /* Check for integer multiplication overflow */
    if (stride > SIZE_MAX / chunk_count)
        return NULL;
    size_t total_bytes = stride * chunk_count;

    /* Check for addition overflow */
    if (total_bytes > SIZE_MAX - alignment)
        return NULL;

    x3t_mempool_t* pool = (x3t_mempool_t*)malloc(sizeof(x3t_mempool_t));
    if (!pool)
        return NULL;
    memset(pool, 0, sizeof(x3t_mempool_t));

    pool->raw_unaligned = (uint8_t*)malloc(total_bytes + alignment);
    if (!pool->raw_unaligned) {
        free(pool);
        return NULL;
    }

    uintptr_t addr = (uintptr_t)pool->raw_unaligned;
    uintptr_t offset = (alignment - (addr % alignment)) % alignment;
    pool->raw_aligned = pool->raw_unaligned + offset;

    pool->chunk_size = chunk_size;
    pool->chunk_count = chunk_count;
    pool->stride = stride;
    pool->flags = flags;
    pool->free_count = chunk_count;
    pool->is_static = false;

    if (flags & X3T_MEMPOOL_THREAD_SAFE)
        x3t_mutex_init(&pool->lock);

    /* Initialize intrusive free list */
    pool->free_list = pool->raw_aligned;
    for (size_t i = 0; i < chunk_count - 1; ++i) {
        uint8_t* current = pool->raw_aligned + i * stride;
        uint8_t* next = pool->raw_aligned + (i + 1) * stride;
        *(void**)current = next;
    }
    *(void**)(pool->raw_aligned + (chunk_count - 1) * stride) = NULL;

    return pool;
}

x3t_mempool_t* x3t_mempool_create_static(void* memory, size_t memory_size, size_t chunk_size, uint32_t flags) {
    assert(memory && "memory must not be NULL (contract violation)");

    if (!memory || !chunk_size || memory_size <= sizeof(x3t_mempool_t))
        return NULL;

    /* Verify that the caller-provided base pointer satisfies alignof(x3t_mempool_t) / alignof(x3t_max_align_t) */
    size_t req_align = X3T_MAX(alignof(x3t_mempool_t), alignof(x3t_max_align_t));
    if (((uintptr_t)memory % req_align) != 0)
        return NULL;

    size_t alignment = x3t_mempool_calc_alignment(flags);
    size_t stride = x3t_mempool_calc_stride(chunk_size, alignment);
    if (!stride)
        return NULL;

    uintptr_t base_addr = (uintptr_t)((uint8_t*)memory + sizeof(x3t_mempool_t));
    uintptr_t offset = (alignment - (base_addr % alignment)) % alignment;
    uint8_t* raw_aligned = (uint8_t*)(base_addr + offset);

    size_t header_and_offset = sizeof(x3t_mempool_t) + offset;
    if (memory_size <= header_and_offset)
        return NULL;
    size_t storage_avail = memory_size - header_and_offset;
    size_t chunk_count = storage_avail / stride;
    if (chunk_count == 0)
        return NULL;

    x3t_mempool_t* pool = (x3t_mempool_t*)memory;
    memset(pool, 0, sizeof(x3t_mempool_t));

    pool->raw_unaligned = (uint8_t*)memory;
    pool->raw_aligned = raw_aligned;
    pool->chunk_size = chunk_size;
    pool->chunk_count = chunk_count;
    pool->stride = stride;
    pool->flags = flags;
    pool->free_count = chunk_count;
    pool->is_static = true;

    if (flags & X3T_MEMPOOL_THREAD_SAFE)
        x3t_mutex_init(&pool->lock);

    /* Initialize intrusive free list */
    pool->free_list = pool->raw_aligned;
    for (size_t i = 0; i < chunk_count - 1; ++i) {
        uint8_t* current = pool->raw_aligned + i * stride;
        uint8_t* next = pool->raw_aligned + (i + 1) * stride;
        *(void**)current = next;
    }
    *(void**)(pool->raw_aligned + (chunk_count - 1) * stride) = NULL;

    return pool;
}

void x3t_mempool_destroy(x3t_mempool_t* pool) {
    if (!pool)
        return;

    if (pool->flags & X3T_MEMPOOL_THREAD_SAFE)
        x3t_mutex_destroy(&pool->lock);

    if (!pool->is_static) {
        if (pool->raw_unaligned) {
            free(pool->raw_unaligned);
            pool->raw_unaligned = NULL;
            pool->raw_aligned = NULL;
        }
        free(pool);
    }
}

void* x3t_mempool_alloc(x3t_mempool_t* pool) {
    assert(pool && "pool must not be NULL (contract violation)");
    if (!pool)
        return NULL;

    if (pool->flags & X3T_MEMPOOL_THREAD_SAFE)
        x3t_mutex_lock(&pool->lock);

    void* ptr = pool->free_list;
    if (ptr) {
        pool->free_list = *(void**)ptr;
        pool->free_count--;
    }

    if (pool->flags & X3T_MEMPOOL_THREAD_SAFE)
        x3t_mutex_unlock(&pool->lock);

    return ptr;
}

void x3t_mempool_free(x3t_mempool_t* pool, void* ptr) {
    assert(pool && "pool must not be NULL (contract violation)");
    assert(ptr && "ptr must not be NULL (contract violation)");
    if (!pool || !ptr)
        return;

    if (!x3t_mempool_owns(pool, ptr)) {
        assert(0 && "ptr does not belong to this mempool (contract violation)");
        return;
    }

    if (pool->flags & X3T_MEMPOOL_THREAD_SAFE)
        x3t_mutex_lock(&pool->lock);

    if (pool->free_count >= pool->chunk_count || ptr == pool->free_list) {
        if (pool->flags & X3T_MEMPOOL_THREAD_SAFE)
            x3t_mutex_unlock(&pool->lock);
        assert(0 && "Double free detected in x3t_mempool_free (contract violation)");
        return;
    }

    *(void**)ptr = pool->free_list;
    pool->free_list = ptr;
    pool->free_count++;

    if (pool->flags & X3T_MEMPOOL_THREAD_SAFE)
        x3t_mutex_unlock(&pool->lock);
}

size_t x3t_mempool_available(const x3t_mempool_t* pool) {
    assert(pool && "pool must not be NULL (contract violation)");
    if (!pool)
        return 0;

    size_t count;
    if (pool->flags & X3T_MEMPOOL_THREAD_SAFE) {
        x3t_mutex_t* lock = &((x3t_mempool_t*)(uintptr_t)pool)->lock;
        x3t_mutex_lock(lock);
        count = pool->free_count;
        x3t_mutex_unlock(lock);
    } else
        count = pool->free_count;
    return count;
}

size_t x3t_mempool_capacity(const x3t_mempool_t* pool) {
    assert(pool && "pool must not be NULL (contract violation)");
    return pool ? pool->chunk_count : 0;
}

size_t x3t_mempool_chunk_size(const x3t_mempool_t* pool) {
    assert(pool && "pool must not be NULL (contract violation)");
    return pool ? pool->chunk_size : 0;
}

bool x3t_mempool_owns(const x3t_mempool_t* pool, const void* ptr) {
    assert(pool && "pool must not be NULL (contract violation)");
    assert(ptr && "ptr must not be NULL (contract violation)");
    if (!pool || !ptr)
        return false;

    uintptr_t p = (uintptr_t)ptr;
    uintptr_t start = (uintptr_t)pool->raw_aligned;
    size_t span = pool->stride * pool->chunk_count;

    if (p < start || (size_t)(p - start) >= span)
        return false;

    return ((size_t)(p - start) % pool->stride) == 0;
}

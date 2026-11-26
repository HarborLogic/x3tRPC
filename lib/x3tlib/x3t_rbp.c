/**
 * @file x3t_rbp.c
 * @brief High-performance Ring Buffer Pool (x3trbp_t) implementation.
 */

#include "x3t_rbp.h"
#include "x3t_thread.h"
#include "x3tlib.h"
#include <stdlib.h>
#include <string.h>
#include <assert.h>
#include <stddef.h>
#include <stdint.h>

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
#    define static_assert(expr, msg) typedef char __static_assert_##__LINE__[(expr) ? 1 : -1]
#  endif
#else
#  ifndef alignof
#    define alignof(t) _Alignof(t)
#  endif
#  ifndef static_assert
#    define static_assert(expr, msg) _Static_assert(expr, msg)
#  endif
#endif

static_assert(sizeof(x3t_rbp_lock_storage_t) >= sizeof(x3t_mutex_t),
              "x3t_rbp_lock_storage_t size is smaller than x3t_mutex_t");
static_assert(alignof(x3t_rbp_lock_storage_t) >= alignof(x3t_mutex_t),
              "x3t_rbp_lock_storage_t alignment is smaller than x3t_mutex_t");

static inline bool x3trbp_align_up_size(size_t val, size_t alignment, size_t* out) {
    assert(alignment > 0 && (alignment & (alignment - 1)) == 0 &&
           "Alignment must be a power of 2 (contract violation)");
    if (val > SIZE_MAX - (alignment - 1u))
        return false;
    *out = (val + alignment - 1u) & ~(alignment - 1u);
    return true;
}

static inline uintptr_t x3trbp_align_up_ptr(uintptr_t ptr, size_t alignment) {
    assert(alignment > 0 && (alignment & (alignment - 1)) == 0 &&
           "Alignment must be a power of 2 (contract violation)");
    return (ptr + (uintptr_t)(alignment - 1u)) & ~(uintptr_t)(alignment - 1u);
}

static inline size_t x3trbp_block_alignment(uint32_t flags) {
    size_t align = (flags & X3T_RBP_CACHE_ALIGNED) ? 64u : alignof(x3t_max_align_t);
    return X3T_MAX(align, (size_t)16u);
}

size_t x3trbp_calc_mem_size(size_t block_size, size_t block_count, uint32_t flags) {
    if (block_size == 0 || block_count == 0)
        return 0;

    size_t align = x3trbp_block_alignment(flags);

    size_t stride = 0;
    if (!x3trbp_align_up_size(block_size, align, &stride))
        return 0;

    size_t header_aligned = 0;
    if (!x3trbp_align_up_size(sizeof(x3trbp_t), align, &header_aligned))
        return 0;

    size_t in_use_aligned = 0;
    if (!x3trbp_align_up_size(block_count, align, &in_use_aligned))
        return 0;

    if (stride > SIZE_MAX / block_count)
        return 0;
    size_t blocks_total = stride * block_count;

    if (header_aligned > SIZE_MAX - in_use_aligned)
        return 0;
    size_t total = header_aligned + in_use_aligned;

    if (total > SIZE_MAX - blocks_total)
        return 0;
    total += blocks_total;

    if (total > SIZE_MAX - align)
        return 0;
    total += align;

    return total;
}

x3trbp_t* x3trbp_create(size_t block_size, size_t block_count, uint32_t flags) {
    if (block_size == 0 || block_count == 0)
        return NULL;

    size_t total_size = x3trbp_calc_mem_size(block_size, block_count, flags);
    if (total_size == 0)
        return NULL;

    uint8_t* raw = (uint8_t*)malloc(total_size);
    if (!raw)
        return NULL;

    x3trbp_t* pool = x3trbp_create_static(raw, total_size, block_size, block_count, flags);
    if (!pool) {
        free(raw);
        return NULL;
    }
    pool->is_static = false;
    pool->raw_unaligned = raw;
    return pool;
}

x3trbp_t* x3trbp_create_static(void* storage, size_t storage_size,
                               size_t block_size, size_t block_count, uint32_t flags) {
    if (!storage || block_size == 0 || block_count == 0)
        return NULL;

    if (((uintptr_t)storage % alignof(x3trbp_t)) != 0)
        return NULL;

    size_t min_size = x3trbp_calc_mem_size(block_size, block_count, flags);
    if (min_size == 0 || storage_size < min_size)
        return NULL;

    size_t align = x3trbp_block_alignment(flags);

    size_t stride = 0;
    size_t header_aligned = 0;
    size_t in_use_aligned = 0;
    if (!x3trbp_align_up_size(block_size, align, &stride) ||
        !x3trbp_align_up_size(sizeof(x3trbp_t), align, &header_aligned) ||
        !x3trbp_align_up_size(block_count, align, &in_use_aligned))
        return NULL;

    uint8_t* raw = (uint8_t*)storage;
    x3trbp_t* pool = (x3trbp_t*)raw;
    memset(pool, 0, sizeof(x3trbp_t));

    uint8_t* in_use_ptr = raw + header_aligned;
    memset(in_use_ptr, 0, block_count);

    uint8_t* blocks_ptr = in_use_ptr + in_use_aligned;
    uint8_t* aligned_blocks = (uint8_t*)x3trbp_align_up_ptr((uintptr_t)blocks_ptr, align);

    pool->raw_unaligned = raw;
    pool->raw_aligned   = aligned_blocks;
    pool->block_size    = block_size;
    pool->block_count   = block_count;
    pool->stride        = stride;
    pool->head          = 0;
    pool->tail          = 0;
    pool->used_count    = 0;
    pool->in_use        = in_use_ptr;
    pool->flags         = flags;
    pool->is_static     = true;

    if (flags & X3T_RBP_THREAD_SAFE)
        x3t_mutex_init(&pool->lock);

    return pool;
}

void x3trbp_destroy(x3trbp_t* pool) {
    if (!pool)
        return;

    if (pool->flags & X3T_RBP_THREAD_SAFE)
        x3t_mutex_destroy(&pool->lock);

    if (!pool->is_static && pool->raw_unaligned)
        free(pool->raw_unaligned);
}

void* x3trbp_alloc(x3trbp_t* pool) {
    assert(pool && "pool must not be NULL (contract violation)");
    if (!pool)
        return NULL;

    if (pool->flags & X3T_RBP_THREAD_SAFE)
        x3t_mutex_lock(&pool->lock);

    if (pool->used_count >= pool->block_count) {
        if (pool->flags & X3T_RBP_THREAD_SAFE)
            x3t_mutex_unlock(&pool->lock);
        return NULL; /* Pool is full: all blocks in-flight */
    }

    size_t idx = pool->head;
    if (pool->in_use[idx]) {
        /* Head pointed to an in-use block. Probe forward for the next free block */
        size_t probed = 0;
        while (pool->in_use[idx] && probed < pool->block_count) {
            idx = (idx + 1) % pool->block_count;
            probed++;
        }
        if (pool->in_use[idx]) {
            if (pool->flags & X3T_RBP_THREAD_SAFE)
                x3t_mutex_unlock(&pool->lock);
            return NULL;
        }
    }

    pool->in_use[idx] = 1;
    pool->used_count++;
    pool->head = (idx + 1) % pool->block_count;

    void* ptr = pool->raw_aligned + (idx * pool->stride);

    if (pool->flags & X3T_RBP_THREAD_SAFE)
        x3t_mutex_unlock(&pool->lock);

    return ptr;
}

bool x3trbp_free(x3trbp_t* pool, void* ptr) {
    assert(pool && "pool must not be NULL (contract violation)");
    if (!pool || !ptr)
        return false;

    if (pool->flags & X3T_RBP_THREAD_SAFE)
        x3t_mutex_lock(&pool->lock);

    uintptr_t p = (uintptr_t)ptr;
    uintptr_t start = (uintptr_t)pool->raw_aligned;
    size_t span = pool->block_count * pool->stride;

    if (p < start || (size_t)(p - start) >= span) {
        if (pool->flags & X3T_RBP_THREAD_SAFE)
            x3t_mutex_unlock(&pool->lock);
        assert(0 && "Invalid block pointer passed to x3trbp_free (contract violation)");
        return false;
    }

    size_t offset = (size_t)(p - start);
    if ((offset % pool->stride) != 0) {
        if (pool->flags & X3T_RBP_THREAD_SAFE)
            x3t_mutex_unlock(&pool->lock);
        assert(0 && "Unaligned block pointer passed to x3trbp_free (contract violation)");
        return false;
    }

    size_t idx = offset / pool->stride;
    if (!pool->in_use[idx]) {
        if (pool->flags & X3T_RBP_THREAD_SAFE)
            x3t_mutex_unlock(&pool->lock);
        assert(0 && "Double free in x3trbp_free (contract violation)");
        return false;
    }

    pool->in_use[idx] = 0;
    pool->used_count--;

    /* Advance tail cursor while unassigned blocks permit */
    while (pool->used_count > 0 && !pool->in_use[pool->tail])
        pool->tail = (pool->tail + 1) % pool->block_count;

    if (pool->flags & X3T_RBP_THREAD_SAFE)
        x3t_mutex_unlock(&pool->lock);

    return true;
}

size_t x3trbp_available(const x3trbp_t* pool) {
    assert(pool && "pool must not be NULL (contract violation)");
    if (!pool)
        return 0;

    size_t avail = 0;
    if (pool->flags & X3T_RBP_THREAD_SAFE) {
        x3t_mutex_t* lock = &((x3trbp_t*)(uintptr_t)pool)->lock;
        x3t_mutex_lock(lock);
        avail = (pool->block_count > pool->used_count) ? (pool->block_count - pool->used_count) : 0;
        x3t_mutex_unlock(lock);
    } else
        avail = (pool->block_count > pool->used_count) ? (pool->block_count - pool->used_count) : 0;
    return avail;
}

size_t x3trbp_capacity(const x3trbp_t* pool) {
    assert(pool && "pool must not be NULL (contract violation)");
    return pool ? pool->block_count : 0;
}

size_t x3trbp_block_size(const x3trbp_t* pool) {
    assert(pool && "pool must not be NULL (contract violation)");
    return pool ? pool->block_size : 0;
}

void x3trbp_reset(x3trbp_t* pool) {
    assert(pool && "pool must not be NULL (contract violation)");
    if (!pool)
        return;

    if (pool->flags & X3T_RBP_THREAD_SAFE)
        x3t_mutex_lock(&pool->lock);
    pool->head = 0;
    pool->tail = 0;
    pool->used_count = 0;
    memset(pool->in_use, 0, pool->block_count);
    if (pool->flags & X3T_RBP_THREAD_SAFE)
        x3t_mutex_unlock(&pool->lock);
}

/**
 * @file x3t_mempool.h
 * @brief Fixed-size chunk/slab memory pool for high-performance zero-fragmentation allocation,
 *        supporting both dynamic heap allocation and embedded static pre-allocated memory.
 */

#ifndef X3T_MEMPOOL_H
#define X3T_MEMPOOL_H
#ifndef _X3T_MEMPOOL_H_
#define _X3T_MEMPOOL_H_
#endif

#include <stddef.h>
#include <stdint.h>
#include <stdbool.h>
#include "x3t_thread.h"

#ifdef __cplusplus
extern "C" {
#endif

/**
 * @def X3T_MEMPOOL_THREAD_SAFE
 * @brief Flag enabling thread-safe access to the memory pool.
 */
#define X3T_MEMPOOL_THREAD_SAFE   (1U << 0)

/**
 * @def X3T_MEMPOOL_CACHE_ALIGNED
 * @brief Flag requesting 64-byte CPU cache line alignment for each chunk.
 */
#define X3T_MEMPOOL_CACHE_ALIGNED (1U << 1)

/**
 * @typedef x3t_mempool_lock_storage_t
 * @brief Backward-compatible alias for opaque x3t_mutex_t storage.
 */
typedef x3t_mutex_t x3t_mempool_lock_storage_t;

/**
 * @struct x3t_mempool
 * @brief Memory pool state struct.
 * Exposed to allow static/stack allocation in embedded environments without heap.
 */
typedef struct x3t_mempool {
    uint8_t*    raw_unaligned; /**< Pointer to base unaligned storage. */
    uint8_t*    raw_aligned;   /**< Pointer to aligned chunks start. */
    size_t      chunk_size;    /**< Usable byte size per chunk. */
    size_t      chunk_count;   /**< Total chunk capacity. */
    size_t      stride;        /**< Byte stride between chunk starts (aligned). */
    size_t      free_count;    /**< Number of free chunks available. */
    void*       free_list;     /**< Head of intrusive free list. */
    uint32_t    flags;         /**< Configuration flags. */
    bool        is_static;     /**< True if pool uses static memory (no heap free). */
    x3t_mutex_t lock;          /**< Internal mutex storage for X3T_MEMPOOL_THREAD_SAFE. */
} x3t_mempool_t;

/* ========================================================================= */
/* Lifecycle & Memory Allocation (Dynamic Heap & Embedded Static)           */
/* ========================================================================= */

/**
 * @brief Creates and heap-allocates a fixed-size chunk memory pool.
 * @param chunk_size Size of each chunk in bytes (must be > 0).
 * @param chunk_count Total number of chunks to pre-allocate (must be > 0).
 * @param flags Bitwise OR of flags (e.g. X3T_MEMPOOL_THREAD_SAFE, X3T_MEMPOOL_CACHE_ALIGNED).
 * @return Pointer to new memory pool, or NULL on OOM.
 */
x3t_mempool_t* x3t_mempool_create(size_t chunk_size, size_t chunk_count, uint32_t flags);

/**
 * @brief Creates a memory pool inside a pre-allocated static/embedded memory buffer.
 * Formats memory without invoking malloc() or dynamic heap.
 * @param memory Pointer to pre-allocated continuous memory block.
 * @param memory_size Total size of memory block in bytes.
 * @param chunk_size Size of each chunk in bytes.
 * @param flags Bitwise OR of flags (e.g. X3T_MEMPOOL_THREAD_SAFE, X3T_MEMPOOL_CACHE_ALIGNED).
 * @return Pointer to memory pool, or NULL if memory_size is too small for even 1 chunk.
 */
x3t_mempool_t* x3t_mempool_create_static(void* memory, size_t memory_size, size_t chunk_size, uint32_t flags);

/**
 * @brief Calculates the exact byte size required for x3t_mempool_create_static().
 * @param chunk_size Size of each chunk in bytes.
 * @param chunk_count Number of chunks desired.
 * @param flags Configuration flags (X3T_MEMPOOL_CACHE_ALIGNED, etc.).
 * @return Total required byte size.
 */
size_t x3t_mempool_calc_mem_size(size_t chunk_size, size_t chunk_count, uint32_t flags);

/**
 * @brief Destroys memory pool and releases memory if heap-allocated.
 * Safe to call on static memory pools (destroys mutex if needed, does not free memory).
 * @param pool Memory pool instance.
 */
void x3t_mempool_destroy(x3t_mempool_t* pool);

/* ========================================================================= */
/* Allocation & Deallocation Operations (O(1) time)                          */
/* ========================================================================= */

/**
 * @brief Allocates one chunk from the pool in O(1) time.
 * @param pool Memory pool instance.
 * @return Pointer to allocated chunk, or NULL if pool is exhausted.
 */
void* x3t_mempool_alloc(x3t_mempool_t* pool);

/**
 * @brief Returns an allocated chunk back to the pool in O(1) time.
 * @param pool Memory pool instance.
 * @param ptr Pointer previously returned by x3t_mempool_alloc().
 */
void x3t_mempool_free(x3t_mempool_t* pool, void* ptr);

/**
 * @brief Returns the number of currently available (free) chunks in the pool.
 * @param pool Memory pool instance.
 * @return Number of free chunks.
 */
size_t x3t_mempool_available(const x3t_mempool_t* pool);

/**
 * @brief Returns the total capacity (total number of chunks) of the pool.
 * @param pool Memory pool instance.
 * @return Total chunk count.
 */
size_t x3t_mempool_capacity(const x3t_mempool_t* pool);

/**
 * @brief Returns the usable chunk size in bytes.
 * @param pool Memory pool instance.
 * @return Chunk size.
 */
size_t x3t_mempool_chunk_size(const x3t_mempool_t* pool);

/**
 * @brief Checks whether a given pointer belongs to this memory pool.
 * @param pool Memory pool instance.
 * @param ptr Pointer to test.
 * @return true if pointer belongs to this pool, false otherwise.
 */
bool x3t_mempool_owns(const x3t_mempool_t* pool, const void* ptr);

#ifdef __cplusplus
}
#endif

#endif /* X3T_MEMPOOL_H */

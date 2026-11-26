/**
 * @file x3t_rbp.h
 * @brief High-performance Ring Buffer Pool (x3trbp_t) for fixed-size block allocations
 *        arranged in circular order, preventing in-flight data overwrites and starvation.
 *        Supports both dynamic heap allocation and embedded static zero-heap storage.
 */

#ifndef X3T_RBP_H
#define X3T_RBP_H
#ifndef _X3T_RBP_H_
#define _X3T_RBP_H_
#endif

#include <stddef.h>
#include <stdint.h>
#include <stdbool.h>
#include "x3t_thread.h"

#ifndef X3T_MIN
#define X3T_MIN(a, b) (((a) < (b)) ? (a) : (b))
#endif
#ifndef X3T_MAX
#define X3T_MAX(a, b) (((a) > (b)) ? (a) : (b))
#endif
#ifndef X3T_CLAMP
#define X3T_CLAMP(val, min_val, max_val) (((val) < (min_val)) ? (min_val) : (((val) > (max_val)) ? (max_val) : (val)))
#endif

#ifdef __cplusplus
extern "C" {
#endif

/**
 * @def X3T_RBP_THREAD_SAFE
 * @brief Flag enabling thread-safe access to the ring buffer pool.
 */
#define X3T_RBP_THREAD_SAFE   (1U << 0)

/**
 * @def X3T_RBP_CACHE_ALIGNED
 * @brief Flag requesting 64-byte CPU cache line alignment for each block in the pool.
 */
#define X3T_RBP_CACHE_ALIGNED (1U << 1)

/**
 * @typedef x3t_rbp_lock_storage_t
 * @brief Backward-compatible alias for opaque x3t_mutex_t storage.
 */
typedef x3t_mutex_t x3t_rbp_lock_storage_t;

/**
 * @struct x3t_rbp
 * @brief Ring Buffer Pool state structure.
 */
typedef struct x3t_rbp {
    uint8_t*    raw_unaligned; /**< Base unaligned memory pointer for dynamic free. */
    uint8_t*    raw_aligned;   /**< Cache-aligned start of block storage. */
    size_t      block_size;    /**< Usable byte size per block. */
    size_t      block_count;   /**< Total number of blocks in the ring. */
    size_t      stride;        /**< Byte stride between block starts (aligned). */
    size_t      head;          /**< Next allocation ring index. */
    size_t      tail;          /**< Oldest allocated ring index. */
    size_t      used_count;    /**< Number of blocks currently in-flight. */
    uint8_t*    in_use;        /**< Array [block_count] tracking active in-flight blocks. */
    uint32_t    flags;         /**< Configuration flags (THREAD_SAFE, CACHE_ALIGNED). */
    bool        is_static;     /**< True if pool uses static pre-allocated memory. */
    x3t_mutex_t lock;          /**< Platform mutex storage when THREAD_SAFE is set. */
} x3t_rbp_t;

typedef x3t_rbp_t x3trbp_t;

/* ========================================================================== */
/* Lifecycle & Memory Sizing                                                  */
/* ========================================================================== */

/**
 * @brief Calculates the exact byte size needed to store an x3trbp pool in static memory.
 * @param block_size Usable byte size per block.
 * @param block_count Total number of blocks in the ring.
 * @param flags Configuration flags (X3T_RBP_CACHE_ALIGNED, X3T_RBP_THREAD_SAFE).
 * @return Total required byte size, or 0 on parameter overflow/error.
 */
size_t x3trbp_calc_mem_size(size_t block_size, size_t block_count, uint32_t flags);

/**
 * @brief Dynamically creates a ring buffer pool on the heap.
 * @param block_size Usable byte size per block.
 * @param block_count Total number of blocks in the ring.
 * @param flags Configuration flags.
 * @return Pointer to initialized x3trbp_t, or NULL on allocation failure.
 */
x3trbp_t* x3trbp_create(size_t block_size, size_t block_count, uint32_t flags);

/**
 * @brief Initializes a ring buffer pool in caller-provided static memory (zero heap).
 * @param storage Caller-allocated memory buffer.
 * @param storage_size Size of storage in bytes (must be >= x3trbp_calc_mem_size).
 * @param block_size Usable byte size per block.
 * @param block_count Total number of blocks in the ring.
 * @param flags Configuration flags.
 * @return Pointer to initialized x3trbp_t in storage, or NULL if storage is insufficient.
 */
x3trbp_t* x3trbp_create_static(void* storage, size_t storage_size,
                               size_t block_size, size_t block_count, uint32_t flags);

/**
 * @brief Destroys the ring buffer pool and frees heap resources if dynamically created.
 * @param pool Pointer to ring buffer pool (safe if NULL).
 */
void x3trbp_destroy(x3trbp_t* pool);

/* ========================================================================== */
/* Block Allocation & Deallocation                                            */
/* ========================================================================== */

/**
 * @brief Allocates the next available block from the circular ring.
 *        Guarantees that active in-flight blocks will NEVER be overwritten:
 *        returns NULL if the pool is full or if all blocks are in use.
 * @param pool Pointer to ring buffer pool. Must NOT be NULL (contract violation: enforced via assert).
 * @return Pointer to usable block memory of size `block_size`, or NULL if full.
 */
void* x3trbp_alloc(x3trbp_t* pool);

/**
 * @brief Releases an in-flight block back to the ring pool.
 * @param pool Pointer to ring buffer pool. Must NOT be NULL (contract violation: enforced via assert).
 * @param ptr Pointer previously returned by x3trbp_alloc (must belong to pool; enforced via assert).
 * @return true on success, false if ptr does not belong to pool or double-free detected.
 */
bool x3trbp_free(x3trbp_t* pool, void* ptr);

/* ========================================================================== */
/* Query & Maintenance                                                        */
/* ========================================================================== */

/**
 * @brief Returns the number of currently free / available blocks in the pool.
 * @param pool Pointer to ring buffer pool. Must NOT be NULL (contract violation: enforced via assert).
 * @return Number of available blocks.
 */
size_t x3trbp_available(const x3trbp_t* pool);

/**
 * @brief Returns the total block capacity of the pool.
 * @param pool Pointer to ring buffer pool. Must NOT be NULL (contract violation: enforced via assert).
 * @return Total block capacity.
 */
size_t x3trbp_capacity(const x3trbp_t* pool);

/**
 * @brief Returns the usable byte size of each block.
 * @param pool Pointer to ring buffer pool. Must NOT be NULL (contract violation: enforced via assert).
 * @return Block size in bytes.
 */
size_t x3trbp_block_size(const x3trbp_t* pool);

/**
 * @brief Resets all blocks in the pool to free state without reallocating memory.
 * @param pool Pointer to ring buffer pool. Must NOT be NULL (contract violation: enforced via assert).
 */
void x3trbp_reset(x3trbp_t* pool);

/* ========================================================================== */
/* Aliases with x3t_rbp prefix                                                */
/* ========================================================================== */

#define x3t_rbp_calc_mem_size x3trbp_calc_mem_size
#define x3t_rbp_create        x3trbp_create
#define x3t_rbp_create_static x3trbp_create_static
#define x3t_rbp_destroy       x3trbp_destroy
#define x3t_rbp_alloc         x3trbp_alloc
#define x3t_rbp_free          x3trbp_free
#define x3t_rbp_available     x3trbp_available
#define x3t_rbp_capacity      x3trbp_capacity
#define x3t_rbp_block_size    x3trbp_block_size
#define x3t_rbp_reset         x3trbp_reset

#ifdef __cplusplus
}
#endif

#endif /* X3T_RBP_H */

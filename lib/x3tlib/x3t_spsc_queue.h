/**
 * @file x3t_spsc_queue.h
 * @brief High-performance lock-free Single-Producer Single-Consumer (SPSC) bounded queue,
 *        supporting both dynamic heap allocation and embedded static pre-allocated memory.
 */

#ifndef X3T_SPSC_QUEUE_H
#define X3T_SPSC_QUEUE_H

#include <stddef.h>
#include <stdint.h>
#include <stdbool.h>

#if !defined(__cplusplus) && defined(__STDC_VERSION__) && (__STDC_VERSION__ >= 201112L) && !defined(__STDC_NO_ATOMICS__)
#  include <stdatomic.h>
#  define X3T_SPSC_USE_C11_ATOMICS 1
#else
#  define X3T_SPSC_USE_C11_ATOMICS 0
#endif

#ifdef __cplusplus
extern "C" {
#endif

#define X3T_CACHE_LINE_SIZE 64

#ifndef X3T_ALIGN
#if defined(__cplusplus) && __cplusplus >= 201103L
    #define X3T_ALIGN(n) alignas(n)
#elif defined(__STDC_VERSION__) && __STDC_VERSION__ >= 201112L
    #include <stdalign.h>
    #define X3T_ALIGN(n) alignas(n)
#elif defined(_MSC_VER)
    #define X3T_ALIGN(n) __declspec(align(n))
#elif defined(__GNUC__) || defined(__clang__)
    #define X3T_ALIGN(n) __attribute__((aligned(n)))
#else
    #define X3T_ALIGN(n)
#endif
#endif

#if X3T_SPSC_USE_C11_ATOMICS
typedef _Atomic size_t x3t_spsc_atomic_size_t;
#else
typedef volatile size_t x3t_spsc_atomic_size_t;
#endif

#if defined(_MSC_VER)
#  pragma warning(push)
#  pragma warning(disable : 4324) /* structure was padded due to alignment specifier */
#endif

/**
 * @struct x3t_spsc_queue
 * @brief Lock-free SPSC queue state with cache-line padded head and tail.
 * Exposed to allow static/stack allocation in embedded environments without heap.
 */
typedef struct x3t_spsc_queue {
    /* Producer cache line */
    X3T_ALIGN(64) x3t_spsc_atomic_size_t head;
    size_t                               tail_cached;
    uint8_t                              pad1[X3T_CACHE_LINE_SIZE - (sizeof(size_t) * 2)];

    /* Consumer cache line */
    X3T_ALIGN(64) x3t_spsc_atomic_size_t tail;
    size_t                               head_cached;
    uint8_t                              pad2[X3T_CACHE_LINE_SIZE - (sizeof(size_t) * 2)];

    /* Shared read-only state */
    X3T_ALIGN(64) size_t                 capacity;
    size_t                               mask;
    void**                               buffer;
    bool                                 is_static;
} x3t_spsc_queue_t;

#if defined(_MSC_VER)
#  pragma warning(pop)
#endif

/* ========================================================================= */
/* Lifecycle & Memory Allocation (Dynamic Heap & Embedded Static)            */
/* ========================================================================= */

/**
 * @brief Creates a heap-allocated lock-free SPSC queue (64-byte cache-line aligned).
 * @param capacity Requested capacity (will be rounded up to the nearest power of 2).
 * @return Pointer to queue instance, or NULL on OOM or invalid capacity.
 */
x3t_spsc_queue_t* x3t_spsc_queue_create(size_t capacity);

/**
 * @brief Initializes an SPSC queue using pre-allocated external pointer storage.
 * @param q Queue struct instance (stack or static, 64-byte aligned).
 * @param buffer Pre-allocated array of void* pointers (length must be power of 2).
 * @param capacity Number of void* pointers in buffer (must be power of 2 >= 2).
 * @return Pointer to q.
 */
x3t_spsc_queue_t* x3t_spsc_queue_init(x3t_spsc_queue_t* q, void** buffer, size_t capacity);

/**
 * @brief Formats a single static memory block into an SPSC queue.
 * @param memory Pointer to pre-allocated continuous memory block.
 * @param memory_size Size of memory block in bytes.
 * @return Pointer to SPSC queue, or NULL if memory_size too small.
 */
x3t_spsc_queue_t* x3t_spsc_queue_create_static(void* memory, size_t memory_size);

/**
 * @brief Calculates the byte size required for x3t_spsc_queue_create_static(),
 *        including X3T_CACHE_LINE_SIZE bytes of alignment margin for arbitrary base pointers.
 * @param capacity Desired capacity (power of 2 >= 2).
 * @return Total required byte size, or 0 on overflow.
 */
static inline size_t x3t_spsc_queue_calc_mem_size(size_t capacity) {
    size_t overhead = sizeof(x3t_spsc_queue_t) + X3T_CACHE_LINE_SIZE;
    if (capacity > (SIZE_MAX - overhead) / sizeof(void*))
        return 0;
    return overhead + capacity * sizeof(void*);
}

/**
 * @brief Destroys an SPSC queue. Frees memory only if heap-allocated.
 * Safe to call on static queues (no-op).
 * @param q Queue instance (safe if NULL).
 */
void x3t_spsc_queue_destroy(x3t_spsc_queue_t* q);

/* ========================================================================= */
/* Queue Operations (Wait-free O(1) Producer / Consumer)                     */
/* ========================================================================= */

/**
 * @brief Enqueues a single pointer item (Producer thread only).
 * @param q Queue instance.
 * @param item Pointer to enqueue.
 * @return true if enqueued, false if queue is full.
 */
bool x3t_spsc_queue_push(x3t_spsc_queue_t* q, void* item);

/**
 * @brief Dequeues a single pointer item (Consumer thread only).
 * @param q Queue instance.
 * @param item Output pointer receiving the dequeued item.
 * @return true if an item was dequeued, false if queue is empty.
 */
bool x3t_spsc_queue_pop(x3t_spsc_queue_t* q, void** item);

/**
 * @brief Enqueues a batch of pointers (Producer thread only).
 * @param q Queue instance.
 * @param items Array of pointers to enqueue.
 * @param count Number of pointers to enqueue.
 * @return Number of pointers actually enqueued.
 */
size_t x3t_spsc_queue_push_batch(x3t_spsc_queue_t* q, void* const* items, size_t count);

/**
 * @brief Dequeues a batch of pointers (Consumer thread only).
 * @param q Queue instance.
 * @param items Array of pointers to receive items.
 * @param max_count Maximum number of pointers to dequeue.
 * @return Number of pointers actually dequeued.
 */
size_t x3t_spsc_queue_pop_batch(x3t_spsc_queue_t* q, void** items, size_t max_count);

/**
 * @brief Returns the approximate number of items currently in the queue.
 * @param q Queue instance.
 * @return Number of items.
 */
size_t x3t_spsc_queue_count(const x3t_spsc_queue_t* q);

/**
 * @brief Returns the total capacity of the queue.
 * @param q Queue instance.
 * @return Queue capacity.
 */
size_t x3t_spsc_queue_capacity(const x3t_spsc_queue_t* q);

/**
 * @brief Checks if queue is currently empty.
 * @param q Queue instance.
 * @return true if empty, false otherwise.
 */
bool x3t_spsc_queue_is_empty(const x3t_spsc_queue_t* q);

/**
 * @brief Checks if queue is currently full.
 * @param q Queue instance.
 * @return true if full, false otherwise.
 */
bool x3t_spsc_queue_is_full(const x3t_spsc_queue_t* q);

#ifdef __cplusplus
}
#endif

#endif /* X3T_SPSC_QUEUE_H */

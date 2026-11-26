/**
 * @file x3t_spsc_queue.c
 * @brief High-performance Lock-Free Single-Producer Single-Consumer (SPSC) Queue.
 */

#if !defined(_WIN32) && !defined(_POSIX_C_SOURCE)
#define _POSIX_C_SOURCE 200809L
#endif

#include "x3t_spsc_queue.h"
#include "x3tlib.h"
#include <stdlib.h>
#include <string.h>
#include <assert.h>

#if defined(_WIN32)
#  include <malloc.h>
#endif

#if defined(__cplusplus)
    /* C++11 native static_assert / alignof */
#elif defined(__STDC_VERSION__) && (__STDC_VERSION__ >= 201112L)
#  include <stdalign.h>
#  if !defined(static_assert)
#    define static_assert _Static_assert
#  endif
#elif defined(_MSC_VER)
#  if !defined(alignof)
#    define alignof(t) __alignof(t)
#  endif
#  if !defined(static_assert)
#    define static_assert(expr, msg) typedef char __x3t_spsc_sa_##__LINE__[(expr) ? 1 : -1]
#  endif
#else
#  if !defined(alignof)
#    define alignof(t) _Alignof(t)
#  endif
#  if !defined(static_assert)
#    define static_assert(expr, msg) _Static_assert(expr, msg)
#  endif
#endif

static_assert(sizeof(x3t_spsc_atomic_size_t) == sizeof(size_t),
              "x3t_spsc_atomic_size_t size must match size_t");
static_assert(alignof(x3t_spsc_queue_t) >= X3T_CACHE_LINE_SIZE,
              "x3t_spsc_queue_t must be at least cache-line aligned");
static_assert((sizeof(x3t_spsc_queue_t) % X3T_CACHE_LINE_SIZE) == 0,
              "x3t_spsc_queue_t size must be a multiple of cache-line size");

#if X3T_SPSC_USE_C11_ATOMICS

static inline void x3t_atomic_init_size(x3t_spsc_atomic_size_t* ptr, size_t val) {
    atomic_init(ptr, val);
}

static inline size_t x3t_atomic_load_relaxed(const x3t_spsc_atomic_size_t* ptr) {
    return atomic_load_explicit((x3t_spsc_atomic_size_t*)(uintptr_t)ptr, memory_order_relaxed);
}

static inline size_t x3t_atomic_load_acquire(const x3t_spsc_atomic_size_t* ptr) {
    return atomic_load_explicit((x3t_spsc_atomic_size_t*)(uintptr_t)ptr, memory_order_acquire);
}

static inline void x3t_atomic_store_release(x3t_spsc_atomic_size_t* ptr, size_t val) {
    atomic_store_explicit(ptr, val, memory_order_release);
}

#elif defined(__GNUC__) || defined(__clang__)

static inline void x3t_atomic_init_size(x3t_spsc_atomic_size_t* ptr, size_t val) {
    __atomic_store_n(ptr, val, __ATOMIC_RELAXED);
}

static inline size_t x3t_atomic_load_relaxed(const x3t_spsc_atomic_size_t* ptr) {
    return __atomic_load_n(ptr, __ATOMIC_RELAXED);
}

static inline size_t x3t_atomic_load_acquire(const x3t_spsc_atomic_size_t* ptr) {
    return __atomic_load_n(ptr, __ATOMIC_ACQUIRE);
}

static inline void x3t_atomic_store_release(x3t_spsc_atomic_size_t* ptr, size_t val) {
    __atomic_store_n(ptr, val, __ATOMIC_RELEASE);
}

#elif defined(_MSC_VER)

#include <intrin.h>

#if defined(_M_ARM64) || defined(_M_ARM64EC)
static inline void x3t_atomic_init_size(x3t_spsc_atomic_size_t* ptr, size_t val) {
    __iso_volatile_store64((volatile __int64*)ptr, (__int64)val);
}

static inline size_t x3t_atomic_load_relaxed(const x3t_spsc_atomic_size_t* ptr) {
    return (size_t)__iso_volatile_load64((const volatile __int64*)ptr);
}

static inline size_t x3t_atomic_load_acquire(const x3t_spsc_atomic_size_t* ptr) {
    size_t val = (size_t)__iso_volatile_load64((const volatile __int64*)ptr);
    __dmb(_ARM64_BARRIER_ISH);
    return val;
}

static inline void x3t_atomic_store_release(x3t_spsc_atomic_size_t* ptr, size_t val) {
    __dmb(_ARM64_BARRIER_ISH);
    __iso_volatile_store64((volatile __int64*)ptr, (__int64)val);
}
#elif defined(_M_ARM)
static inline void x3t_atomic_init_size(x3t_spsc_atomic_size_t* ptr, size_t val) {
    __iso_volatile_store32((volatile __int32*)ptr, (__int32)val);
}

static inline size_t x3t_atomic_load_relaxed(const x3t_spsc_atomic_size_t* ptr) {
    return (size_t)__iso_volatile_load32((const volatile __int32*)ptr);
}

static inline size_t x3t_atomic_load_acquire(const x3t_spsc_atomic_size_t* ptr) {
    size_t val = (size_t)__iso_volatile_load32((const volatile __int32*)ptr);
    __dmb(_ARM_BARRIER_ISH);
    return val;
}

static inline void x3t_atomic_store_release(x3t_spsc_atomic_size_t* ptr, size_t val) {
    __dmb(_ARM_BARRIER_ISH);
    __iso_volatile_store32((volatile __int32*)ptr, (__int32)val);
}
#elif defined(_M_AMD64)
static inline void x3t_atomic_init_size(x3t_spsc_atomic_size_t* ptr, size_t val) {
    __iso_volatile_store64((volatile __int64*)ptr, (__int64)val);
}

static inline size_t x3t_atomic_load_relaxed(const x3t_spsc_atomic_size_t* ptr) {
    return (size_t)__iso_volatile_load64((const volatile __int64*)ptr);
}

static inline size_t x3t_atomic_load_acquire(const x3t_spsc_atomic_size_t* ptr) {
    size_t val = (size_t)__iso_volatile_load64((const volatile __int64*)ptr);
    _ReadWriteBarrier();
    return val;
}

static inline void x3t_atomic_store_release(x3t_spsc_atomic_size_t* ptr, size_t val) {
    _ReadWriteBarrier();
    __iso_volatile_store64((volatile __int64*)ptr, (__int64)val);
}
#elif defined(_M_IX86)
static inline void x3t_atomic_init_size(x3t_spsc_atomic_size_t* ptr, size_t val) {
    __iso_volatile_store32((volatile __int32*)ptr, (__int32)val);
}

static inline size_t x3t_atomic_load_relaxed(const x3t_spsc_atomic_size_t* ptr) {
    return (size_t)__iso_volatile_load32((const volatile __int32*)ptr);
}

static inline size_t x3t_atomic_load_acquire(const x3t_spsc_atomic_size_t* ptr) {
    size_t val = (size_t)__iso_volatile_load32((const volatile __int32*)ptr);
    _ReadWriteBarrier();
    return val;
}

static inline void x3t_atomic_store_release(x3t_spsc_atomic_size_t* ptr, size_t val) {
    _ReadWriteBarrier();
    __iso_volatile_store32((volatile __int32*)ptr, (__int32)val);
}
#else
#ifndef WIN32_LEAN_AND_MEAN
#define WIN32_LEAN_AND_MEAN
#endif
#include <windows.h>

static inline void x3t_atomic_init_size(x3t_spsc_atomic_size_t* ptr, size_t val) {
    *ptr = val;
}

static inline size_t x3t_atomic_load_relaxed(const x3t_spsc_atomic_size_t* ptr) {
    return *ptr;
}

static inline size_t x3t_atomic_load_acquire(const x3t_spsc_atomic_size_t* ptr) {
    size_t val = *ptr;
    MemoryBarrier();
    return val;
}

static inline void x3t_atomic_store_release(x3t_spsc_atomic_size_t* ptr, size_t val) {
    MemoryBarrier();
    *ptr = val;
}
#endif

#else
#error "Unsupported compiler or platform: atomic memory fences required."
#endif

static size_t next_power_of_two(size_t n) {
    if (n < 2u)
        return 2u;
    if (n > (SIZE_MAX >> 1) + 1u)
        return 0u; /* Overflow: next power of two exceeds SIZE_MAX */
    n--;
    n |= n >> 1;
    n |= n >> 2;
    n |= n >> 4;
    n |= n >> 8;
    n |= n >> 16;
#if SIZE_MAX > 0xFFFFFFFFu
    n |= n >> 32;
#endif
    return n + 1u;
}

static x3t_spsc_queue_t* x3t_spsc_alloc_aligned(void) {
#if defined(_WIN32)
    return (x3t_spsc_queue_t*)_aligned_malloc(sizeof(x3t_spsc_queue_t), X3T_CACHE_LINE_SIZE);
#else
    void* raw = NULL;
    if (posix_memalign(&raw, X3T_CACHE_LINE_SIZE, sizeof(x3t_spsc_queue_t)) != 0)
        return NULL;
    return (x3t_spsc_queue_t*)raw;
#endif
}

static void x3t_spsc_free_aligned(x3t_spsc_queue_t* q) {
#if defined(_WIN32)
    _aligned_free(q);
#else
    free(q);
#endif
}

x3t_spsc_queue_t* x3t_spsc_queue_init(x3t_spsc_queue_t* q, void** buffer, size_t capacity) {
    assert(q && "q must not be NULL (contract violation)");
    assert(buffer && "buffer must not be NULL (contract violation)");
    assert(capacity >= 2 && "capacity must be >= 2 (contract violation)");
    assert((capacity & (capacity - 1)) == 0 && "capacity must be a power of 2 (contract violation)");
    assert(((uintptr_t)q % X3T_CACHE_LINE_SIZE) == 0 && "q must be 64-byte aligned (contract violation)");

    memset(q, 0, sizeof(x3t_spsc_queue_t));
    q->buffer = buffer;
    q->capacity = capacity;
    q->mask = capacity - 1u;
    x3t_atomic_init_size(&q->head, 0u);
    q->tail_cached = 0u;
    x3t_atomic_init_size(&q->tail, 0u);
    q->head_cached = 0u;
    q->is_static = true;

    return q;
}

x3t_spsc_queue_t* x3t_spsc_queue_create_static(void* memory, size_t memory_size) {
    assert(memory && "memory must not be NULL (contract violation)");
    if (!memory || memory_size < sizeof(x3t_spsc_queue_t) + 2u * sizeof(void*))
        return NULL;

    uintptr_t base = (uintptr_t)memory;
    uintptr_t aligned_base = (base + (X3T_CACHE_LINE_SIZE - 1u)) & ~((uintptr_t)(X3T_CACHE_LINE_SIZE - 1u));
    size_t align_offset = (size_t)(aligned_base - base);

    if (memory_size < align_offset + sizeof(x3t_spsc_queue_t) + 2u * sizeof(void*))
        return NULL;

    size_t remaining_size = memory_size - align_offset;
    size_t raw_capacity = (remaining_size - sizeof(x3t_spsc_queue_t)) / sizeof(void*);
    /* Find highest power of 2 <= raw_capacity */
    size_t cap = next_power_of_two(raw_capacity);
    if (cap == 0u)
        cap = (SIZE_MAX >> 1) + 1u;
    else if (cap > raw_capacity)
        cap >>= 1;
    if (cap < 2u)
        return NULL;

    x3t_spsc_queue_t* q = (x3t_spsc_queue_t*)aligned_base;
    void** buffer = (void**)((uint8_t*)aligned_base + sizeof(x3t_spsc_queue_t));

    return x3t_spsc_queue_init(q, buffer, cap);
}

x3t_spsc_queue_t* x3t_spsc_queue_create(size_t capacity) {
    assert(capacity > 0 && "capacity must be positive (contract violation)");
    if (capacity == 0u)
        return NULL;

    size_t cap = next_power_of_two(capacity);
    if (cap == 0u || cap > SIZE_MAX / sizeof(void*))
        return NULL;

    x3t_spsc_queue_t* q = x3t_spsc_alloc_aligned();
    if (!q)
        return NULL;

    void** buf = (void**)malloc(cap * sizeof(void*));
    if (!buf) {
        x3t_spsc_free_aligned(q);
        return NULL;
    }

    x3t_spsc_queue_init(q, buf, cap);
    q->is_static = false;
    return q;
}

void x3t_spsc_queue_destroy(x3t_spsc_queue_t* q) {
    if (!q)
        return;
    if (!q->is_static) {
        if (q->buffer) {
            free(q->buffer);
            q->buffer = NULL;
        }
        x3t_spsc_free_aligned(q);
    }
}

bool x3t_spsc_queue_push(x3t_spsc_queue_t* q, void* item) {
    assert(q && "q must not be NULL (contract violation)");
    assert(item && "item must not be NULL (contract violation)");

    size_t head = x3t_atomic_load_relaxed(&q->head);
    if (head - q->tail_cached >= q->capacity) {
        q->tail_cached = x3t_atomic_load_acquire(&q->tail);
        if (head - q->tail_cached >= q->capacity)
            return false; /* queue full */
    }

    q->buffer[head & q->mask] = item;
    x3t_atomic_store_release(&q->head, head + 1u);
    return true;
}

bool x3t_spsc_queue_pop(x3t_spsc_queue_t* q, void** item) {
    assert(q && "q must not be NULL (contract violation)");
    assert(item && "item must not be NULL (contract violation)");

    size_t tail = x3t_atomic_load_relaxed(&q->tail);
    if (tail == q->head_cached) {
        q->head_cached = x3t_atomic_load_acquire(&q->head);
        if (tail == q->head_cached)
            return false; /* queue empty */
    }

    *item = q->buffer[tail & q->mask];
    x3t_atomic_store_release(&q->tail, tail + 1u);
    return true;
}

size_t x3t_spsc_queue_push_batch(x3t_spsc_queue_t* q, void* const* items, size_t count) {
    assert(q && "q must not be NULL (contract violation)");
    assert(items && "items must not be NULL (contract violation)");
    if (!count)
        return 0u;

    size_t head = x3t_atomic_load_relaxed(&q->head);
    size_t avail = q->capacity - (head - q->tail_cached);
    if (avail < count) {
        q->tail_cached = x3t_atomic_load_acquire(&q->tail);
        avail = q->capacity - (head - q->tail_cached);
    }

    size_t to_push = X3T_MIN(count, avail);
    for (size_t i = 0; i < to_push; ++i)
        q->buffer[(head + i) & q->mask] = items[i];

    if (to_push > 0u)
        x3t_atomic_store_release(&q->head, head + to_push);

    return to_push;
}

size_t x3t_spsc_queue_pop_batch(x3t_spsc_queue_t* q, void** items, size_t max_count) {
    assert(q && "q must not be NULL (contract violation)");
    assert(items && "items must not be NULL (contract violation)");
    if (!max_count)
        return 0u;

    size_t tail = x3t_atomic_load_relaxed(&q->tail);
    size_t avail = q->head_cached - tail;
    if (avail < max_count) {
        q->head_cached = x3t_atomic_load_acquire(&q->head);
        avail = q->head_cached - tail;
    }

    size_t to_pop = X3T_MIN(max_count, avail);
    for (size_t i = 0; i < to_pop; ++i)
        items[i] = q->buffer[(tail + i) & q->mask];

    if (to_pop > 0u)
        x3t_atomic_store_release(&q->tail, tail + to_pop);

    return to_pop;
}

size_t x3t_spsc_queue_count(const x3t_spsc_queue_t* q) {
    assert(q && "q must not be NULL (contract violation)");
    size_t tail = x3t_atomic_load_acquire(&q->tail);
    size_t head = x3t_atomic_load_acquire(&q->head);
    size_t diff = head - tail;
    return X3T_MIN(diff, q->capacity);
}

size_t x3t_spsc_queue_capacity(const x3t_spsc_queue_t* q) {
    assert(q && "q must not be NULL (contract violation)");
    return q->capacity;
}

bool x3t_spsc_queue_is_empty(const x3t_spsc_queue_t* q) {
    assert(q && "q must not be NULL (contract violation)");
    size_t tail = x3t_atomic_load_acquire(&q->tail);
    size_t head = x3t_atomic_load_acquire(&q->head);
    return head == tail;
}

bool x3t_spsc_queue_is_full(const x3t_spsc_queue_t* q) {
    assert(q && "q must not be NULL (contract violation)");
    size_t tail = x3t_atomic_load_acquire(&q->tail);
    size_t head = x3t_atomic_load_acquire(&q->head);
    return (size_t)(head - tail) >= q->capacity;
}

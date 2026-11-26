/**
 * @file x3t_rb.h
 * @brief High-performance contiguous circular byte buffer (ring buffer) for streaming,
 *        zero-copy direct slicing, element-oriented access, and embedded static allocation.
 */

#ifndef X3T_RB_H
#define X3T_RB_H
#ifndef _X3T_RB_H_
#define _X3T_RB_H_
#endif

#include <stddef.h>
#include <stdint.h>
#include <stdbool.h>

#ifdef __cplusplus
extern "C" {
#endif

/**
 * @struct x3t_rb
 * @brief Circular byte buffer (ring buffer) state.
 * Exposed to allow static/stack allocation in embedded environments without heap.
 */
typedef struct x3t_rb {
    uint8_t* data;      /**< Underlying byte buffer. */
    size_t   capacity;  /**< Maximum allocated capacity in bytes. */
    size_t   head;      /**< Write position offset. */
    size_t   tail;      /**< Read position offset. */
    size_t   size;      /**< Current number of valid unread bytes stored. */
    bool     is_static; /**< True if buffer was statically allocated (no free() on destroy). */
} x3t_rb_t;

/* ========================================================================= */
/* Lifecycle & Memory Allocation (Dynamic & Embedded Static)                */
/* ========================================================================= */

/**
 * @brief Creates and heap-allocates a new ring buffer.
 * @param capacity Maximum capacity in bytes (must be > 0).
 * @return Pointer to new ring buffer, or NULL on OOM.
 */
x3t_rb_t* x3t_rb_create(size_t capacity);

/**
 * @brief Initializes an existing ring buffer struct using pre-allocated external buffer.
 * Suitable for embedded systems with zero dynamic heap allocations.
 * @param rb Pointer to existing ring buffer struct (stack or static).
 * @param buffer Pointer to pre-allocated byte storage.
 * @param capacity Capacity of buffer in bytes.
 * @return Pointer to rb, or NULL if arguments invalid.
 */
x3t_rb_t* x3t_rb_init(x3t_rb_t* rb, void* buffer, size_t capacity);

/**
 * @brief Formats a single static memory block into a ring buffer.
 * Places x3t_rb_t header at start and uses remaining bytes as circular storage.
 * @param memory Pointer to pre-allocated continuous memory block.
 * @param memory_size Total size of memory block in bytes (must be > sizeof(x3t_rb_t)).
 * @return Pointer to ring buffer inside memory, or NULL if memory_size too small.
 */
x3t_rb_t* x3t_rb_create_static(void* memory, size_t memory_size);

/**
 * @brief Calculates required memory size for x3t_rb_create_static().
 * @param capacity Desired buffer capacity in bytes (must be > 0).
 * @return Total required bytes (sizeof(x3t_rb_t) + capacity), or 0 on invalid capacity / overflow.
 */
static inline size_t x3t_rb_calc_mem_size(size_t capacity) {
    if (capacity == 0 || capacity > SIZE_MAX - sizeof(x3t_rb_t))
        return 0;
    return sizeof(x3t_rb_t) + capacity;
}

/**
 * @brief Destroys a ring buffer. Frees heap memory only if dynamically allocated.
 * Safe to call on statically allocated ring buffers (becomes no-op).
 * @param rb Ring buffer instance.
 */
void x3t_rb_destroy(x3t_rb_t* rb);

/**
 * @brief Resets the ring buffer to empty state without freeing memory.
 */
void x3t_rb_reset(x3t_rb_t* rb);

/* ========================================================================= */
/* Capacity & Status Queries                                                */
/* ========================================================================= */

/**
 * @brief Returns the number of unread bytes available in the buffer.
 */
size_t x3t_rb_available_read(const x3t_rb_t* rb);

/**
 * @brief Returns the remaining free space available for writing in bytes.
 */
size_t x3t_rb_available_write(const x3t_rb_t* rb);

/**
 * @brief Returns the total capacity of the ring buffer in bytes.
 */
static inline size_t x3t_rb_capacity(const x3t_rb_t* rb) {
    return rb ? rb->capacity : 0;
}

/* ========================================================================= */
/* Standard Byte Read/Write (Copies memory)                                 */
/* ========================================================================= */

/**
 * @brief Writes bytes into the ring buffer.
 * @param rb Ring buffer instance.
 * @param src Pointer to source data.
 * @param len Number of bytes to write.
 * @return Number of bytes actually written.
 */
size_t x3t_rb_write(x3t_rb_t* rb, const void* src, size_t len);

/**
 * @brief Reads and consumes bytes from the ring buffer.
 * @param rb Ring buffer instance.
 * @param dst Pointer to destination buffer.
 * @param len Number of bytes to read.
 * @return Number of bytes actually read and consumed.
 */
size_t x3t_rb_read(x3t_rb_t* rb, void* dst, size_t len);

/**
 * @brief Peeks at bytes in the ring buffer without consuming them.
 * @param rb Ring buffer instance.
 * @param dst Pointer to destination buffer.
 * @param len Number of bytes to inspect.
 * @return Number of bytes copied to dst.
 */
size_t x3t_rb_peek(const x3t_rb_t* rb, void* dst, size_t len);

/**
 * @brief Advances read position without copying data (consumes bytes).
 * @param rb Ring buffer instance.
 * @param len Number of bytes to discard/consume.
 * @return Number of bytes actually advanced.
 */
size_t x3t_rb_advance_read(x3t_rb_t* rb, size_t len);

/* ========================================================================= */
/* Direct Zero-Copy Operations (In-place buffer loaning)                    */
/* ========================================================================= */

/**
 * @brief Obtains a direct pointer for zero-copy in-place writing (e.g. socket recv).
 * Returns the first contiguous free segment before circular wrap-around.
 * After writing up to *out_contiguous_len bytes, call x3t_rb_commit_write().
 * @param rb Ring buffer instance.
 * @param out_contiguous_len Output parameter receiving contiguous free bytes.
 * @return Direct pointer to write buffer, or NULL if buffer is completely full.
 */
uint8_t* x3t_rb_write_ptr(x3t_rb_t* rb, size_t* out_contiguous_len);

/**
 * @brief Commits bytes directly written into the buffer obtained from x3t_rb_write_ptr().
 * @param rb Ring buffer instance.
 * @param len Number of bytes written (must be <= out_contiguous_len).
 */
void x3t_rb_commit_write(x3t_rb_t* rb, size_t len);

/**
 * @brief Obtains a direct pointer for zero-copy in-place reading/parsing (e.g. socket send).
 * Returns the first contiguous readable segment before circular wrap-around.
 * After processing up to *out_contiguous_len bytes, call x3t_rb_commit_read().
 * @param rb Ring buffer instance.
 * @param out_contiguous_len Output parameter receiving contiguous readable bytes.
 * @return Direct pointer to read buffer, or NULL if buffer is empty.
 */
const uint8_t* x3t_rb_read_ptr(const x3t_rb_t* rb, size_t* out_contiguous_len);

/**
 * @brief Commits/consumes bytes read directly via x3t_rb_read_ptr().
 * Equivalent to x3t_rb_advance_read().
 * @param rb Ring buffer instance.
 * @param len Number of bytes consumed (must be <= out_contiguous_len).
 */
void x3t_rb_commit_read(x3t_rb_t* rb, size_t len);

/**
 * @brief Obtains up to two contiguous readable slices for scatter-gather zero-copy (e.g. sendmsg/WSASend).
 * If data wraps around the circular boundary, both p1 and p2 will be non-NULL.
 * @param rb Ring buffer instance.
 * @param p1 Output pointer to first slice (or NULL if empty).
 * @param len1 Output length of first slice.
 * @param p2 Output pointer to second slice (or NULL if no wrap-around).
 * @param len2 Output length of second slice.
 * @return Total readable bytes (len1 + len2).
 */
size_t x3t_rb_read_slices(const x3t_rb_t* rb, const uint8_t** p1, size_t* len1, const uint8_t** p2, size_t* len2);

/**
 * @brief Obtains up to two contiguous writable slices for scatter-gather zero-copy (e.g. recvmsg/WSARecv).
 * @param rb Ring buffer instance.
 * @param p1 Output pointer to first writable slice.
 * @param len1 Output length of first slice.
 * @param p2 Output pointer to second writable slice.
 * @param len2 Output length of second slice.
 * @return Total free writable bytes (len1 + len2).
 */
size_t x3t_rb_write_slices(x3t_rb_t* rb, uint8_t** p1, size_t* len1, uint8_t** p2, size_t* len2);

/* ========================================================================= */
/* Element-Oriented Operations (Atomic element boundary preservation)       */
/* ========================================================================= */

/**
 * @brief Writes whole structured elements into the buffer.
 * Guarantees atomic element preservation (no partial element writes).
 * @param rb Ring buffer instance.
 * @param src Pointer to array of elements.
 * @param elem_size Size of each element in bytes.
 * @param elem_count Number of elements to write.
 * @return Number of whole elements actually written.
 */
size_t x3t_rb_write_elems(x3t_rb_t* rb, const void* src, size_t elem_size, size_t elem_count);

/**
 * @brief Reads and consumes whole structured elements from the buffer.
 * @param rb Ring buffer instance.
 * @param dst Pointer to destination element array.
 * @param elem_size Size of each element in bytes.
 * @param elem_count Maximum number of elements to read.
 * @return Number of whole elements actually read.
 */
size_t x3t_rb_read_elems(x3t_rb_t* rb, void* dst, size_t elem_size, size_t elem_count);

/**
 * @brief Peeks at whole structured elements without consuming them.
 * @param rb Ring buffer instance.
 * @param dst Pointer to destination element array.
 * @param elem_size Size of each element in bytes.
 * @param elem_count Maximum number of elements to inspect.
 * @return Number of whole elements actually copied.
 */
size_t x3t_rb_peek_elems(const x3t_rb_t* rb, void* dst, size_t elem_size, size_t elem_count);

/**
 * @brief Returns the number of complete elements available for reading.
 */
size_t x3t_rb_available_read_elems(const x3t_rb_t* rb, size_t elem_size);

/**
 * @brief Returns the number of complete elements that can be written.
 */
size_t x3t_rb_available_write_elems(const x3t_rb_t* rb, size_t elem_size);

#ifdef __cplusplus
}
#endif

#endif /* X3T_RB_H */

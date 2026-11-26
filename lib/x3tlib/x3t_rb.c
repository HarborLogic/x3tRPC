/**
 * @file x3t_rb.c
 * @brief High-performance Byte Ring Buffer implementation.
 */

#include "x3t_rb.h"
#include "x3tlib.h"
#include <stdlib.h>
#include <string.h>
#include <assert.h>

#if defined(__STDC_VERSION__) && (__STDC_VERSION__ >= 201112L)
    #include <stdalign.h>
#elif defined(_MSC_VER)
    #ifndef alignof
    #define alignof(t) __alignof(t)
    #endif
#else
    #ifndef alignof
    #define alignof(t) _Alignof(t)
    #endif
#endif

x3t_rb_t* x3t_rb_create(size_t capacity) {
    if (capacity == 0)
        return NULL;

    x3t_rb_t* rb = (x3t_rb_t*)malloc(sizeof(x3t_rb_t));
    if (!rb)
        return NULL;

    rb->data = (uint8_t*)malloc(capacity);
    if (!rb->data) {
        free(rb);
        return NULL;
    }

    rb->capacity = capacity;
    rb->head = 0;
    rb->tail = 0;
    rb->size = 0;
    rb->is_static = false;
    return rb;
}

x3t_rb_t* x3t_rb_init(x3t_rb_t* rb, void* buffer, size_t capacity) {
    assert(rb && "rb must not be NULL (contract violation)");
    assert(buffer && "buffer must not be NULL (contract violation)");
    if (!rb || !buffer || capacity == 0)
        return NULL;

    rb->data = (uint8_t*)buffer;
    rb->capacity = capacity;
    rb->head = 0;
    rb->tail = 0;
    rb->size = 0;
    rb->is_static = true;
    return rb;
}

x3t_rb_t* x3t_rb_create_static(void* memory, size_t memory_size) {
    assert(memory && "memory must not be NULL (contract violation)");
    if (!memory || memory_size <= sizeof(x3t_rb_t))
        return NULL;

    /* Verify base pointer alignment for x3t_rb_t */
    if (((uintptr_t)memory % alignof(x3t_rb_t)) != 0)
        return NULL;

    x3t_rb_t* rb = (x3t_rb_t*)memory;
    uint8_t* storage = (uint8_t*)memory + sizeof(x3t_rb_t);
    size_t capacity = memory_size - sizeof(x3t_rb_t);
    if (capacity == 0)
        return NULL;

    return x3t_rb_init(rb, storage, capacity);
}

void x3t_rb_destroy(x3t_rb_t* rb) {
    if (!rb)
        return;
    if (!rb->is_static) {
        if (rb->data) {
            free(rb->data);
            rb->data = NULL;
        }
        free(rb);
    }
}

size_t x3t_rb_available_read(const x3t_rb_t* rb) {
    assert(rb && "rb must not be NULL (contract violation)");
    return rb ? rb->size : 0;
}

size_t x3t_rb_available_write(const x3t_rb_t* rb) {
    assert(rb && "rb must not be NULL (contract violation)");
    return rb ? (rb->capacity - rb->size) : 0;
}

size_t x3t_rb_write(x3t_rb_t* rb, const void* src, size_t len) {
    assert(rb && "rb must not be NULL (contract violation)");
    assert(src && "src must not be NULL (contract violation)");
    if (!rb || !src || !len)
        return 0;

    size_t avail = x3t_rb_available_write(rb);
    size_t to_write = X3T_MIN(len, avail);
    if (!to_write)
        return 0;

    const uint8_t* p = (const uint8_t*)src;
    size_t first_part = X3T_MIN(to_write, rb->capacity - rb->head);
    memcpy(rb->data + rb->head, p, first_part);

    size_t second_part = to_write - first_part;
    if (second_part > 0) {
        memcpy(rb->data, p + first_part, second_part);
        rb->head = second_part;
    } else
        rb->head = (first_part == rb->capacity - rb->head) ? 0u : (rb->head + first_part);

    rb->size += to_write;
    return to_write;
}

size_t x3t_rb_peek(const x3t_rb_t* rb, void* dst, size_t len) {
    assert(rb && "rb must not be NULL (contract violation)");
    assert(dst && "dst must not be NULL (contract violation)");
    if (!rb || !dst || !len)
        return 0;

    size_t avail = x3t_rb_available_read(rb);
    size_t to_read = X3T_MIN(len, avail);
    if (!to_read)
        return 0;

    uint8_t* p = (uint8_t*)dst;
    size_t first_part = X3T_MIN(to_read, rb->capacity - rb->tail);
    memcpy(p, rb->data + rb->tail, first_part);

    size_t second_part = to_read - first_part;
    if (second_part > 0)
        memcpy(p + first_part, rb->data, second_part);

    return to_read;
}

size_t x3t_rb_read(x3t_rb_t* rb, void* dst, size_t len) {
    assert(rb && "rb must not be NULL (contract violation)");
    assert(dst && "dst must not be NULL (contract violation)");
    if (!rb || !dst || !len)
        return 0;

    size_t copied = x3t_rb_peek(rb, dst, len);
    if (copied > 0)
        x3t_rb_advance_read(rb, copied);
    return copied;
}

size_t x3t_rb_advance_read(x3t_rb_t* rb, size_t len) {
    assert(rb && "rb must not be NULL (contract violation)");
    if (!rb || !len)
        return 0;

    size_t to_advance = X3T_MIN(len, rb->size);
    if (!to_advance)
        return 0;

    size_t tail_to_end = rb->capacity - rb->tail;
    if (to_advance < tail_to_end)
        rb->tail += to_advance;
    else
        rb->tail = to_advance - tail_to_end;
    rb->size -= to_advance;
    return to_advance;
}

void x3t_rb_reset(x3t_rb_t* rb) {
    assert(rb && "rb must not be NULL (contract violation)");
    if (!rb)
        return;
    rb->head = 0;
    rb->tail = 0;
    rb->size = 0;
}

/* ========================================================================= */
/* Direct Zero-Copy Operations                                              */
/* ========================================================================= */

uint8_t* x3t_rb_write_ptr(x3t_rb_t* rb, size_t* out_contiguous_len) {
    assert(rb && "rb must not be NULL (contract violation)");
    assert(out_contiguous_len && "out_contiguous_len must not be NULL (contract violation)");
    if (!rb || !out_contiguous_len)
        return NULL;

    size_t avail = rb->capacity - rb->size;
    if (!avail) {
        *out_contiguous_len = 0;
        return NULL;
    }

    size_t contig = X3T_MIN(avail, rb->capacity - rb->head);
    *out_contiguous_len = contig;
    return rb->data + rb->head;
}

void x3t_rb_commit_write(x3t_rb_t* rb, size_t len) {
    assert(rb && "rb must not be NULL (contract violation)");
    if (!rb || !len)
        return;

    size_t avail = rb->capacity - rb->size;
    size_t contig = X3T_MIN(avail, rb->capacity - rb->head);
    assert(len <= contig && "len exceeds contiguous write slice capacity (contract violation)");
    if (len > contig)
        return;

    rb->head = (len == rb->capacity - rb->head) ? 0u : (rb->head + len);
    rb->size += len;
}

const uint8_t* x3t_rb_read_ptr(const x3t_rb_t* rb, size_t* out_contiguous_len) {
    assert(rb && "rb must not be NULL (contract violation)");
    assert(out_contiguous_len && "out_contiguous_len must not be NULL (contract violation)");
    if (!rb || !out_contiguous_len)
        return NULL;

    if (!rb->size) {
        *out_contiguous_len = 0;
        return NULL;
    }

    size_t contig = X3T_MIN(rb->size, rb->capacity - rb->tail);
    *out_contiguous_len = contig;
    return rb->data + rb->tail;
}

void x3t_rb_commit_read(x3t_rb_t* rb, size_t len) {
    x3t_rb_advance_read(rb, len);
}

size_t x3t_rb_read_slices(const x3t_rb_t* rb, const uint8_t** p1, size_t* len1, const uint8_t** p2, size_t* len2) {
    assert(rb && "rb must not be NULL (contract violation)");
    assert(p1 && len1 && p2 && len2 && "contract violation");
    if (!rb || !p1 || !len1 || !p2 || !len2)
        return 0;

    if (!rb->size) {
        *p1 = NULL;
        *len1 = 0;
        *p2 = NULL;
        *len2 = 0;
        return 0;
    }

    size_t first = X3T_MIN(rb->size, rb->capacity - rb->tail);
    *p1 = rb->data + rb->tail;
    *len1 = first;

    size_t second = rb->size - first;
    if (second > 0) {
        *p2 = rb->data;
        *len2 = second;
    } else {
        *p2 = NULL;
        *len2 = 0;
    }

    return rb->size;
}

size_t x3t_rb_write_slices(x3t_rb_t* rb, uint8_t** p1, size_t* len1, uint8_t** p2, size_t* len2) {
    assert(rb && "rb must not be NULL (contract violation)");
    assert(p1 && len1 && p2 && len2 && "contract violation");
    if (!rb || !p1 || !len1 || !p2 || !len2)
        return 0;

    size_t avail = rb->capacity - rb->size;
    if (!avail) {
        *p1 = NULL;
        *len1 = 0;
        *p2 = NULL;
        *len2 = 0;
        return 0;
    }

    size_t first = X3T_MIN(avail, rb->capacity - rb->head);
    *p1 = rb->data + rb->head;
    *len1 = first;

    size_t second = avail - first;
    if (second > 0) {
        *p2 = rb->data;
        *len2 = second;
    } else {
        *p2 = NULL;
        *len2 = 0;
    }

    return avail;
}

/* ========================================================================= */
/* Element-Oriented Operations                                              */
/* ========================================================================= */

size_t x3t_rb_available_read_elems(const x3t_rb_t* rb, size_t elem_size) {
    assert(rb && "rb must not be NULL (contract violation)");
    if (!rb || !elem_size)
        return 0;
    return rb->size / elem_size;
}

size_t x3t_rb_available_write_elems(const x3t_rb_t* rb, size_t elem_size) {
    assert(rb && "rb must not be NULL (contract violation)");
    if (!rb || !elem_size)
        return 0;
    return (rb->capacity - rb->size) / elem_size;
}

size_t x3t_rb_write_elems(x3t_rb_t* rb, const void* src, size_t elem_size, size_t elem_count) {
    assert(rb && "rb must not be NULL (contract violation)");
    assert(src && "src must not be NULL (contract violation)");
    if (!rb || !src || !elem_size || !elem_count)
        return 0;

    size_t avail_elems = x3t_rb_available_write_elems(rb, elem_size);
    size_t to_write = X3T_MIN(elem_count, avail_elems);
    if (!to_write)
        return 0;

    size_t bytes = to_write * elem_size;
    size_t written_bytes = x3t_rb_write(rb, src, bytes);
    assert(written_bytes == bytes && "element write count mismatch (contract violation)");
    (void)written_bytes;
    return to_write;
}

size_t x3t_rb_peek_elems(const x3t_rb_t* rb, void* dst, size_t elem_size, size_t elem_count) {
    assert(rb && "rb must not be NULL (contract violation)");
    assert(dst && "dst must not be NULL (contract violation)");
    if (!rb || !dst || !elem_size || !elem_count)
        return 0;

    size_t avail_elems = x3t_rb_available_read_elems(rb, elem_size);
    size_t to_read = X3T_MIN(elem_count, avail_elems);
    if (!to_read)
        return 0;

    size_t bytes = to_read * elem_size;
    size_t read_bytes = x3t_rb_peek(rb, dst, bytes);
    assert(read_bytes == bytes && "element peek count mismatch (contract violation)");
    (void)read_bytes;
    return to_read;
}

size_t x3t_rb_read_elems(x3t_rb_t* rb, void* dst, size_t elem_size, size_t elem_count) {
    assert(rb && "rb must not be NULL (contract violation)");
    assert(dst && "dst must not be NULL (contract violation)");
    if (!rb || !dst || !elem_size || !elem_count)
        return 0;

    size_t avail_elems = x3t_rb_available_read_elems(rb, elem_size);
    size_t to_read = X3T_MIN(elem_count, avail_elems);
    if (!to_read)
        return 0;

    size_t bytes = to_read * elem_size;
    size_t read_bytes = x3t_rb_read(rb, dst, bytes);
    assert(read_bytes == bytes && "element read count mismatch (contract violation)");
    (void)read_bytes;
    return to_read;
}

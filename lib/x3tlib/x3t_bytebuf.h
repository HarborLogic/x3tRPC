/**
 * @file x3t_bytebuf.h
 * @brief High-performance byte buffer serializer and deserializer with strict
 *        Little-Endian standardization, boundary safety, and zero-copy direct access.
 *        Follows Contract-by-Design (no defensive NULL checks; assert on contract violation).
 *        Supports C strings (null-terminated), Pascal / LP8, LP16, and LP32 string formats.
 */

#ifndef _X3T_BYTEBUF_H_
#define _X3T_BYTEBUF_H_

#include <stdint.h>
#include <stddef.h>
#include <stdbool.h>
#include <string.h>
#include <assert.h>

#include "x3t_byteswap.h"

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
 * @brief Byte buffer descriptor wrapping an existing raw memory slice.
 */
typedef struct x3t_bb_s {
    char*   data;     /**< Pointer to target buffer memory */
    size_t  length;   /**< Current offset / written bytes count */
    size_t  cap;      /**< Total capacity of the buffer in bytes */
    int     error;    /**< 1 if boundary error / overflow / underflow occurred, 0 otherwise */
} x3t_bb_t;

/* ========================================================================== */
/* Buffer Boundary Checking & Contract Inlines                                */
/* ========================================================================== */

/**
 * @brief Checks if at least `needed` bytes are available from current position,
 *        branchlessly updating the sticky error flag if space is insufficient.
 * @param bb Pointer to byte buffer. Must NOT be NULL (contract violation: enforced via assert).
 * @param needed Number of bytes required.
 * @return true if space is available and buffer has no prior error, false otherwise.
 */
static inline bool bb_mem_available(x3t_bb_t *bb, size_t needed) {
    assert(bb && "bb must not be NULL (contract violation)");
    if (bb->error || bb->length > bb->cap || needed > bb->cap - bb->length) {
        bb->error = 1;
        return false;
    }
    return true;
}

/**
 * @brief Checks if at least `needbytes` bytes are available from current position (read-only query).
 * @param bb Pointer to byte buffer. Must NOT be NULL (contract violation: enforced via assert).
 * @param needbytes Number of bytes required.
 * @return true if available without error, false otherwise.
 */
static inline bool bb_length_available(const x3t_bb_t *bb, size_t needbytes) {
    assert(bb && "bb must not be NULL (contract violation)");
    return !bb->error && bb->length <= bb->cap && needbytes <= bb->cap - bb->length;
}

/**
 * @brief Alias for bb_length_available.
 * @param bb Pointer to byte buffer. Must NOT be NULL (contract violation: enforced via assert).
 * @param needbytes Number of bytes required.
 */
static inline bool bb_has_space(const x3t_bb_t *bb, size_t needbytes) {
    return bb_length_available(bb, needbytes);
}

/**
 * @brief Returns remaining bytes from current cursor position until capacity.
 * @param bb Pointer to byte buffer. Must NOT be NULL (contract violation: enforced via assert).
 * @return Available remaining bytes.
 */
static inline size_t bb_remaining(const x3t_bb_t *bb) {
    assert(bb && "bb must not be NULL (contract violation)");
    return (bb->length < bb->cap) ? (bb->cap - bb->length) : 0;
}

/* ========================================================================== */
/* Buffer Lifecycle & Cursor Positioning                                      */
/* ========================================================================== */

/**
 * @brief Initializes a byte buffer wrapping a destination memory region.
 * @param bb Pointer to byte buffer structure. Must NOT be NULL (contract violation: enforced via assert).
 * @param dst Target buffer memory (must not be NULL if dstlen > 0).
 * @param dstlen Size of target buffer in bytes.
 */
static inline void bb_init(x3t_bb_t *bb, char *dst, size_t dstlen) {
    assert(bb && "bb must not be NULL (contract violation)");
    bb->data = dst;
    bb->length = 0;
    bb->cap = (dst && dstlen > 0) ? dstlen : 0;
    bb->error = (!dst && dstlen > 0) ? 1 : 0;
}

/**
 * @brief Resets current cursor position (length) and clears error flag.
 *        Does NOT zero out memory for maximum performance.
 * @param bb Pointer to byte buffer. Must NOT be NULL (contract violation: enforced via assert).
 */
static inline void bb_reset(x3t_bb_t *bb) {
    assert(bb && "bb must not be NULL (contract violation)");
    bb->length = 0;
    bb->error = 0;
}

/**
 * @brief Resets cursor position and zeros out underlying memory.
 * @param bb Pointer to byte buffer. Must NOT be NULL (contract violation: enforced via assert).
 */
static inline void bb_clear(x3t_bb_t *bb) {
    assert(bb && "bb must not be NULL (contract violation)");
    if (bb->data && bb->cap > 0)
        memset(bb->data, 0, bb->cap);
    bb->length = 0;
    bb->error = 0;
}

/**
 * @brief Shifts current cursor position by `pos` bytes (forward if > 0, backward if < 0).
 * @param bb Pointer to byte buffer. Must NOT be NULL (contract violation: enforced via assert).
 * @param pos Signed byte offset shift.
 */
static inline void bb_relative(x3t_bb_t *bb, int32_t pos) {
    assert(bb && "bb must not be NULL (contract violation)");
    if (pos >= 0) {
        size_t upos = (size_t)pos;
        if (bb->length > bb->cap || upos > bb->cap - bb->length) {
            bb->length = bb->cap;
            bb->error = 1;
        } else
            bb->length += upos;
    } else {
        size_t dpos = (size_t)((uint32_t)0 - (uint32_t)pos);
        if (dpos > bb->length) {
            bb->length = 0;
            bb->error = 1;
        } else
            bb->length -= dpos;
    }
}

/**
 * @brief Sets cursor position to an absolute offset within buffer.
 * @param bb Pointer to byte buffer. Must NOT be NULL (contract violation: enforced via assert).
 * @param pos Absolute byte offset to seek to.
 */
static inline void bb_seek(x3t_bb_t *bb, size_t pos) {
    assert(bb && "bb must not be NULL (contract violation)");
    if (pos > bb->cap) {
        bb->length = bb->cap;
        bb->error = 1;
    } else
        bb->length = pos;
}

/* ========================================================================== */
/* Direct Zero-Copy Pointers                                                  */
/* ========================================================================== */

/**
 * @brief Advances cursor by `length` bytes and returns pointer to start of written region.
 * @param bb Pointer to byte buffer. Must NOT be NULL (contract violation: enforced via assert in bb_mem_available).
 * @param length Byte length to reserve.
 * @return Direct pointer to slice, or NULL if insufficient capacity.
 */
static inline char *bb_write_direct(x3t_bb_t *bb, size_t length) {
    if (!bb_mem_available(bb, length))
        return NULL;
    if (!bb->data)
        return NULL;
    char *ptr = bb->data + bb->length;
    bb->length += length;
    return ptr;
}

/**
 * @brief Advances cursor by `length` bytes and returns pointer to start of read region.
 * @param bb Pointer to byte buffer. Must NOT be NULL (contract violation: enforced via assert in bb_mem_available).
 * @param length Byte length to read.
 * @return Direct pointer to slice, or NULL if insufficient capacity.
 */
static inline const char *bb_read_direct(x3t_bb_t *bb, size_t length) {
    if (!bb_mem_available(bb, length))
        return NULL;
    if (!bb->data)
        return NULL;
    const char *ptr = bb->data + bb->length;
    bb->length += length;
    return ptr;
}

/* ========================================================================== */
/* Fast Inlined Write Functions (Standardized Little-Endian)                  */
/* ========================================================================== */

static inline void bb_write8(x3t_bb_t *bb, int value) {
    if (!bb_mem_available(bb, 1))
        return;
    bb->data[bb->length++] = (char)(uint8_t)value;
}

static inline void bb_write16(x3t_bb_t *bb, int value) {
    if (!bb_mem_available(bb, sizeof(uint16_t)))
        return;
    uint16_t le = x3t_htole16((uint16_t)value);
    memcpy(bb->data + bb->length, &le, sizeof(uint16_t));
    bb->length += sizeof(uint16_t);
}

static inline void bb_write32(x3t_bb_t *bb, int value) {
    if (!bb_mem_available(bb, sizeof(uint32_t)))
        return;
    uint32_t le = x3t_htole32((uint32_t)value);
    memcpy(bb->data + bb->length, &le, sizeof(uint32_t));
    bb->length += sizeof(uint32_t);
}

static inline void bb_write64(x3t_bb_t *bb, long long value) {
    if (!bb_mem_available(bb, sizeof(uint64_t)))
        return;
    uint64_t le = x3t_htole64((uint64_t)value);
    memcpy(bb->data + bb->length, &le, sizeof(uint64_t));
    bb->length += sizeof(uint64_t);
}

/**
 * @brief Writes raw bytes from `src` into buffer.
 * @param bb Byte buffer. Must NOT be NULL (contract violation: enforced via assert in bb_mem_available).
 * @param src Pointer to source data. Must NOT be NULL when length > 0 (contract violation: enforced via assert).
 * @param length Byte length to write.
 */
static inline void bb_write_bytes(x3t_bb_t *bb, const void *src, size_t length) {
    assert(bb && "bb must not be NULL (contract violation)");
    if (length == 0)
        return;
    assert(src && "src must not be NULL when length > 0 (contract violation)");
    if (!src) {
        bb->error = 1;
        return;
    }
    if (!bb_mem_available(bb, length))
        return;
    memcpy(bb->data + bb->length, src, length);
    bb->length += length;
}

static inline void bb_write_float(x3t_bb_t *bb, float value) {
    uint32_t u;
    memcpy(&u, &value, sizeof(float));
    bb_write32(bb, (int)u);
}

static inline void bb_write_double(x3t_bb_t *bb, double value) {
    uint64_t u;
    memcpy(&u, &value, sizeof(double));
    bb_write64(bb, (long long)u);
}

/* ========================================================================== */
/* Fast Inlined Read Functions (Standardized Little-Endian)                   */
/* ========================================================================== */

static inline int bb_read8(x3t_bb_t *bb) {
    if (!bb_mem_available(bb, 1))
        return 0;
    uint8_t v = (uint8_t)bb->data[bb->length++];
    return (int)v;
}

static inline int bb_read16(x3t_bb_t *bb) {
    if (!bb_mem_available(bb, sizeof(uint16_t)))
        return 0;
    uint16_t le = 0;
    memcpy(&le, bb->data + bb->length, sizeof(uint16_t));
    bb->length += sizeof(uint16_t);
    return (int)(uint16_t)x3t_le16toh(le);
}

/**
 * @brief Reads a 32-bit little-endian integer as signed int.
 * @note For unsigned 32-bit values or lengths, prefer @c bb_read_u32() to avoid
 *       sign-extension when converting to wider unsigned types (e.g. size_t).
 */
static inline int bb_read32(x3t_bb_t *bb) {
    if (!bb_mem_available(bb, sizeof(uint32_t)))
        return 0;
    uint32_t le = 0;
    memcpy(&le, bb->data + bb->length, sizeof(uint32_t));
    bb->length += sizeof(uint32_t);
    return (int)(int32_t)x3t_le32toh(le);
}

static inline long long bb_read64(x3t_bb_t *bb) {
    if (!bb_mem_available(bb, sizeof(uint64_t)))
        return 0;
    uint64_t le = 0;
    memcpy(&le, bb->data + bb->length, sizeof(uint64_t));
    bb->length += sizeof(uint64_t);
    return (long long)x3t_le64toh(le);
}

/**
 * @brief Reads raw bytes from buffer into destination buffer `dst`.
 * @param bb Byte buffer. Must NOT be NULL (contract violation: enforced via assert in bb_mem_available).
 * @param dst Destination memory buffer. Must NOT be NULL when length > 0 (contract violation: enforced via assert).
 * @param length Byte length to read.
 * @return true on success (and no prior error when length == 0), false if remaining capacity is insufficient or error flag is set.
 */
static inline bool bb_read_bytes(x3t_bb_t *bb, void *dst, size_t length) {
    assert(bb && "bb must not be NULL (contract violation)");
    if (length == 0)
        return !bb->error;
    assert(dst && "dst must not be NULL when length > 0 (contract violation)");
    if (!dst) {
        bb->error = 1;
        return false;
    }
    if (!bb_mem_available(bb, length))
        return false;
    memcpy(dst, bb->data + bb->length, length);
    bb->length += length;
    return true;
}

static inline float bb_read_float(x3t_bb_t *bb) {
    uint32_t u = (uint32_t)bb_read32(bb);
    float f = 0.0f;
    memcpy(&f, &u, sizeof(float));
    return f;
}

static inline double bb_read_double(x3t_bb_t *bb) {
    uint64_t u = (uint64_t)bb_read64(bb);
    double d = 0.0;
    memcpy(&d, &u, sizeof(double));
    return d;
}

/* ========================================================================== */
/* 1. C String Operations (Null-Terminated C-Strings)                         */
/* ========================================================================== */

/**
 * @brief Writes null-terminated C-string (includes trailing '\\0' byte).
 * @param bb Byte buffer. Must NOT be NULL (contract violation: enforced via assert).
 * @param str Null-terminated string (if NULL, writes single '\\0').
 */
void bb_write_cstr(x3t_bb_t *bb, const char *str);

/**
 * @brief Reads null-terminated C-string into caller buffer.
 * @param bb Byte buffer. Must NOT be NULL (contract violation: enforced via assert).
 * @param dst Destination buffer. Must NOT be NULL when dst_max > 0 (contract violation: enforced via assert).
 * @param dst_max Maximum capacity of destination buffer.
 * @return true on success, false if unterminated before buffer end or truncated.
 */
bool bb_read_cstr(x3t_bb_t *bb, char *dst, size_t dst_max);

/**
 * @brief Reads null-terminated C-string into caller buffer and returns string length.
 * @param bb Byte buffer. Must NOT be NULL (contract violation: enforced via assert).
 * @param dst Destination buffer. Must NOT be NULL when dst_max > 0 (contract violation: enforced via assert).
 * @param dst_max Maximum capacity of destination buffer.
 * @param out_len Optional output for string length (excluding trailing '\\0').
 * @return true on success, false if unterminated before buffer end or truncated.
 */
bool bb_read_cstr_len(x3t_bb_t *bb, char *dst, size_t dst_max, size_t *out_len);

/**
 * @brief Returns direct zero-copy pointer to null-terminated C-string in buffer and advances past '\\0'.
 *        Guarantees returned pointer is genuinely null-terminated inside the buffer.
 * @param bb Byte buffer. Must NOT be NULL (contract violation: enforced via assert).
 */
const char *bb_read_cstr_direct(x3t_bb_t *bb);

/**
 * @brief Returns direct zero-copy pointer to null-terminated C-string in buffer and outputs string length.
 * @param bb Byte buffer. Must NOT be NULL (contract violation: enforced via assert).
 * @param out_len Optional output for string length.
 */
const char *bb_read_cstr_direct_len(x3t_bb_t *bb, size_t *out_len);

/* ========================================================================== */
/* 2. LP8 / Pascal String Operations (8-bit length prefix, 0..255)            */
/* ========================================================================== */

/**
 * @brief Writes LP8 (Pascal) string: 1-byte length followed by UTF-8 bytes (no trailing '\\0' written).
 * @param bb Byte buffer. Must NOT be NULL (contract violation: enforced via assert).
 * @param str Input string (length clamped to 255; if NULL writes length 0).
 */
void bb_write_lp8(x3t_bb_t *bb, const char *str);

/**
 * @brief Reads LP8 (Pascal) string into destination buffer, appending trailing '\\0'.
 * @param bb Byte buffer. Must NOT be NULL (contract violation: enforced via assert).
 * @param dst Destination buffer. Must NOT be NULL when dst_max > 0 (contract violation: enforced via assert).
 * @param dst_max Maximum capacity of destination buffer.
 * @param out_len Optional output for string length.
 * @return true on success, false on overflow or truncation.
 */
bool bb_read_lp8(x3t_bb_t *bb, char *dst, size_t dst_max, size_t *out_len);

/**
 * @brief Returns direct zero-copy pointer to LP8 string bytes and outputs string length.
 *        Note: returned slice is NOT null-terminated!
 * @param bb Byte buffer. Must NOT be NULL (contract violation: enforced via assert).
 * @param out_len Optional output for string length.
 */
const char *bb_read_lp8_direct(x3t_bb_t *bb, size_t *out_len);

/* ========================================================================== */
/* 3. LP16 String Operations (16-bit LE length prefix, 0..65535)              */
/* ========================================================================== */

/**
 * @brief Writes LP16 string: 2-byte little-endian length followed by UTF-8 bytes.
 * @param bb Byte buffer. Must NOT be NULL (contract violation: enforced via assert).
 * @param str Input string (length clamped to 65535; if NULL writes length 0).
 */
void bb_write_lp16(x3t_bb_t *bb, const char *str);

/**
 * @brief Reads LP16 string into destination buffer, appending trailing '\\0'.
 * @param bb Byte buffer. Must NOT be NULL (contract violation: enforced via assert).
 * @param dst Destination buffer. Must NOT be NULL when dst_max > 0 (contract violation: enforced via assert).
 * @param dst_max Maximum capacity of destination buffer.
 * @param out_len Optional output for string length.
 * @return true on success, false on overflow or truncation.
 */
bool bb_read_lp16(x3t_bb_t *bb, char *dst, size_t dst_max, size_t *out_len);

/**
 * @brief Returns direct zero-copy pointer to LP16 string bytes and outputs string length.
 *        Note: returned slice is NOT null-terminated!
 * @param bb Byte buffer. Must NOT be NULL (contract violation: enforced via assert).
 * @param out_len Optional output for string length.
 */
const char *bb_read_lp16_direct(x3t_bb_t *bb, size_t *out_len);

/* ========================================================================== */
/* 4. LP32 String Operations (32-bit LE length prefix, large strings/blobs)   */
/* ========================================================================== */

/**
 * @brief Writes LP32 string: 4-byte little-endian length followed by UTF-8 bytes.
 * @param bb Byte buffer. Must NOT be NULL (contract violation: enforced via assert).
 * @param str Input string (length clamped to UINT32_MAX / 0xFFFFFFFF; if NULL writes length 0).
 */
void bb_write_lp32(x3t_bb_t *bb, const char *str);

/**
 * @brief Reads LP32 string into destination buffer, appending trailing '\\0'.
 * @param bb Byte buffer. Must NOT be NULL (contract violation: enforced via assert).
 * @param dst Destination buffer. Must NOT be NULL when dst_max > 0 (contract violation: enforced via assert).
 * @param dst_max Maximum capacity of destination buffer.
 * @param out_len Optional output for string length.
 * @return true on success, false on overflow or truncation.
 */
bool bb_read_lp32(x3t_bb_t *bb, char *dst, size_t dst_max, size_t *out_len);

/**
 * @brief Returns direct zero-copy pointer to LP32 string bytes and outputs string length.
 * @param bb Byte buffer. Must NOT be NULL (contract violation: enforced via assert).
 * @param out_len Optional output for string length.
 */
const char *bb_read_lp32_direct(x3t_bb_t *bb, size_t *out_len);

/* ========================================================================== */
/* Macros for Direct Property Access & Aliases                                */
/* ========================================================================== */

#define bb_get_data(b)        ((b)->data)
#define bb_get_length(b)      ((b)->length)
#define bb_get_cap(b)         ((b)->cap)
#define bb_has_error(b)       ((b)->error != 0)

#define bb_write_char(bb, v)  bb_write8(bb, (int)(v))
#define bb_read_char(bb)      (char)bb_read8(bb)
#define bb_write_u8(bb, v)    bb_write8(bb, (int)(uint8_t)(v))
#define bb_read_u8(bb)        (uint8_t)bb_read8(bb)

#define bb_write_short(bb, v) bb_write16(bb, (int)(int16_t)(v))
#define bb_read_short(bb)     (int16_t)bb_read16(bb)
#define bb_write_u16(bb, v)   bb_write16(bb, (int)(uint16_t)(v))
#define bb_read_u16(bb)       (uint16_t)bb_read16(bb)

#define bb_write_int(bb, v)   bb_write32(bb, (int)(int32_t)(v))
#define bb_read_int(bb)       (int32_t)bb_read32(bb)
#define bb_write_u32(bb, v)   bb_write32(bb, (int)(uint32_t)(v))
#define bb_read_u32(bb)       (uint32_t)bb_read32(bb)

#define bb_write_long(bb, v)  bb_write64(bb, (long long)(v))
#define bb_read_long(bb)      (long long)bb_read64(bb)
#define bb_write_u64(bb, v)   bb_write64(bb, (long long)(uint64_t)(v))
#define bb_read_u64(bb)       (uint64_t)bb_read64(bb)

/* Backward compatibility aliases */
#define bb_write_str(bb, s)             bb_write_lp16(bb, s)
#define bb_read_str(bb, d, m, o)        bb_read_lp16(bb, d, m, o)
#define bb_read_str_direct(bb, o)       bb_read_lp16_direct(bb, o)
#define bb_write_string(bb, s)          bb_write_lp16(bb, s)
#define bb_read_string(bb, d, m, o)     bb_read_lp16(bb, d, m, o)

/* Pascal aliases */
#define bb_write_pascal(bb, s)          bb_write_lp8(bb, s)
#define bb_read_pascal(bb, d, m, o)     bb_read_lp8(bb, d, m, o)
#define bb_read_pascal_direct(bb, o)    bb_read_lp8_direct(bb, o)

#ifdef __cplusplus
}
#endif

#endif /* _X3T_BYTEBUF_H_ */

/**
 * @file x3t_bytebuf.c
 * @brief High-performance byte buffer implementation (C-strings, Pascal LP8, LP16, LP32).
 *        Follows Contract-by-Design with runtime boundary and integer-overflow protection.
 */

#include "x3t_bytebuf.h"
#include <assert.h>
#include <string.h>

/* ========================================================================== */
/* 1. C String Operations (Null-Terminated C-Strings)                         */
/* ========================================================================== */

void bb_write_cstr(x3t_bb_t *bb, const char *str) {
    assert(bb && "bb must not be NULL (contract violation)");
    if (!str) {
        bb_write8(bb, 0);
        return;
    }
    size_t len = strlen(str);
    if (len == SIZE_MAX) {
        bb->error = 1;
        return;
    }
    bb_write_bytes(bb, str, len + 1); /* includes trailing '\0' */
}

bool bb_read_cstr_len(x3t_bb_t *bb, char *dst, size_t dst_max, size_t *out_len) {
    assert(bb && "bb must not be NULL (contract violation)");
    assert((dst != NULL || dst_max == 0) && "dst must not be NULL when dst_max > 0 (contract violation)");

    if (out_len)
        *out_len = 0;

    if (!dst || dst_max == 0) {
        bb->error = 1;
        return false;
    }

    dst[0] = '\0';

    if (bb->error || bb->length > bb->cap || !bb->data) {
        bb->error = 1;
        return false;
    }

    size_t start = bb->length;
    while (bb->length < bb->cap && bb->data[bb->length] != '\0')
        bb->length++;

    if (bb->length >= bb->cap) {
        /* Unterminated string before end of buffer */
        bb->length = start;
        bb->error = 1;
        return false;
    }

    size_t len = bb->length - start;
    if (len >= dst_max) {
        bb->length = start;
        bb->error = 1;
        return false;
    }

    bb->length++; /* consume null terminator */
    memcpy(dst, bb->data + start, len + 1);
    if (out_len)
        *out_len = len;
    return true;
}

bool bb_read_cstr(x3t_bb_t *bb, char *dst, size_t dst_max) {
    return bb_read_cstr_len(bb, dst, dst_max, NULL);
}

const char *bb_read_cstr_direct_len(x3t_bb_t *bb, size_t *out_len) {
    assert(bb && "bb must not be NULL (contract violation)");
    if (out_len)
        *out_len = 0;

    if (bb->error || bb->length > bb->cap || !bb->data) {
        bb->error = 1;
        return NULL;
    }

    size_t start = bb->length;
    while (bb->length < bb->cap && bb->data[bb->length] != '\0')
        bb->length++;

    if (bb->length >= bb->cap) {
        bb->length = start;
        bb->error = 1;
        return NULL;
    }

    size_t len = bb->length - start;
    const char *ptr = bb->data + start;
    bb->length++; /* consume null terminator */
    if (out_len)
        *out_len = len;
    return ptr;
}

const char *bb_read_cstr_direct(x3t_bb_t *bb) {
    return bb_read_cstr_direct_len(bb, NULL);
}

/* ========================================================================== */
/* 2. LP8 / Pascal String Operations (8-bit length prefix, 0..255)            */
/* ========================================================================== */

void bb_write_lp8(x3t_bb_t *bb, const char *str) {
    assert(bb && "bb must not be NULL (contract violation)");
    size_t len = str ? strlen(str) : 0u;
    len = X3T_MIN(len, (size_t)0xFFu);
    if (!bb_mem_available(bb, 1u + len))
        return;
    bb->data[bb->length++] = (char)(uint8_t)len;
    if (len > 0) {
        memcpy(bb->data + bb->length, str, len);
        bb->length += len;
    }
}

bool bb_read_lp8(x3t_bb_t *bb, char *dst, size_t dst_max, size_t *out_len) {
    assert(bb && "bb must not be NULL (contract violation)");
    assert((dst != NULL || dst_max == 0) && "dst must not be NULL when dst_max > 0 (contract violation)");

    if (out_len)
        *out_len = 0;

    if (!dst || dst_max == 0) {
        bb->error = 1;
        return false;
    }

    dst[0] = '\0';

    uint8_t len = (uint8_t)bb_read8(bb);
    if (bb->error)
        return false;

    if ((size_t)len >= dst_max) {
        bb->error = 1;
        return false;
    }

    if (len > 0 && !bb_read_bytes(bb, dst, len)) {
        dst[0] = '\0';
        return false;
    }
    dst[len] = '\0';
    if (out_len)
        *out_len = (size_t)len;
    return true;
}

const char *bb_read_lp8_direct(x3t_bb_t *bb, size_t *out_len) {
    assert(bb && "bb must not be NULL (contract violation)");
    if (out_len)
        *out_len = 0;

    uint8_t len = (uint8_t)bb_read8(bb);
    if (bb->error)
        return NULL;

    const char *ptr = bb_read_direct(bb, len);
    if (!ptr)
        return NULL;

    if (out_len)
        *out_len = (size_t)len;
    return ptr;
}

/* ========================================================================== */
/* 3. LP16 String Operations (16-bit LE length prefix, 0..65535)              */
/* ========================================================================== */

void bb_write_lp16(x3t_bb_t *bb, const char *str) {
    assert(bb && "bb must not be NULL (contract violation)");
    size_t len = str ? strlen(str) : 0u;
    len = X3T_MIN(len, (size_t)0xFFFFu);
    if (!bb_mem_available(bb, sizeof(uint16_t) + len))
        return;
    uint16_t le = x3t_htole16((uint16_t)len);
    memcpy(bb->data + bb->length, &le, sizeof(uint16_t));
    bb->length += sizeof(uint16_t);
    if (len > 0) {
        memcpy(bb->data + bb->length, str, len);
        bb->length += len;
    }
}

bool bb_read_lp16(x3t_bb_t *bb, char *dst, size_t dst_max, size_t *out_len) {
    assert(bb && "bb must not be NULL (contract violation)");
    assert((dst != NULL || dst_max == 0) && "dst must not be NULL when dst_max > 0 (contract violation)");

    if (out_len)
        *out_len = 0;

    if (!dst || dst_max == 0) {
        bb->error = 1;
        return false;
    }

    dst[0] = '\0';

    uint16_t len = (uint16_t)bb_read16(bb);
    if (bb->error)
        return false;

    if ((size_t)len >= dst_max) {
        bb->error = 1;
        return false;
    }

    if (len > 0 && !bb_read_bytes(bb, dst, len)) {
        dst[0] = '\0';
        return false;
    }
    dst[len] = '\0';
    if (out_len)
        *out_len = (size_t)len;
    return true;
}

const char *bb_read_lp16_direct(x3t_bb_t *bb, size_t *out_len) {
    assert(bb && "bb must not be NULL (contract violation)");
    if (out_len)
        *out_len = 0;

    uint16_t len = (uint16_t)bb_read16(bb);
    if (bb->error)
        return NULL;

    const char *ptr = bb_read_direct(bb, len);
    if (!ptr)
        return NULL;

    if (out_len)
        *out_len = (size_t)len;
    return ptr;
}

/* ========================================================================== */
/* 4. LP32 String Operations (32-bit LE length prefix)                        */
/* ========================================================================== */

void bb_write_lp32(x3t_bb_t *bb, const char *str) {
    assert(bb && "bb must not be NULL (contract violation)");
    size_t len = str ? strlen(str) : 0u;
    len = X3T_MIN(len, (size_t)0xFFFFFFFFu);
    if (len > SIZE_MAX - sizeof(uint32_t)) {
        bb->error = 1;
        return;
    }
    if (!bb_mem_available(bb, sizeof(uint32_t) + len))
        return;
    uint32_t le = x3t_htole32((uint32_t)len);
    memcpy(bb->data + bb->length, &le, sizeof(uint32_t));
    bb->length += sizeof(uint32_t);
    if (len > 0) {
        memcpy(bb->data + bb->length, str, len);
        bb->length += len;
    }
}

bool bb_read_lp32(x3t_bb_t *bb, char *dst, size_t dst_max, size_t *out_len) {
    assert(bb && "bb must not be NULL (contract violation)");
    assert((dst != NULL || dst_max == 0) && "dst must not be NULL when dst_max > 0 (contract violation)");

    if (out_len)
        *out_len = 0;

    if (!dst || dst_max == 0) {
        bb->error = 1;
        return false;
    }

    dst[0] = '\0';

    uint32_t len = (uint32_t)bb_read32(bb);
    if (bb->error)
        return false;

    if ((size_t)len >= dst_max) {
        bb->error = 1;
        return false;
    }

    if (len > 0 && !bb_read_bytes(bb, dst, (size_t)len)) {
        dst[0] = '\0';
        return false;
    }
    dst[len] = '\0';
    if (out_len)
        *out_len = (size_t)len;
    return true;
}

const char *bb_read_lp32_direct(x3t_bb_t *bb, size_t *out_len) {
    assert(bb && "bb must not be NULL (contract violation)");
    if (out_len)
        *out_len = 0;

    uint32_t len = (uint32_t)bb_read32(bb);
    if (bb->error)
        return NULL;

    const char *ptr = bb_read_direct(bb, (size_t)len);
    if (!ptr)
        return NULL;

    if (out_len)
        *out_len = (size_t)len;
    return ptr;
}

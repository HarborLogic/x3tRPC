/**
 * @file x3t_ht.c
 * @brief High-performance String-Key to Pointer-Value Hash Table implementation
 *        with per-table CSPRNG-seeded SipHash-2-4 and overflow-checked resizing.
 */

#if !defined(_WIN32) && !defined(_GNU_SOURCE)
#define _GNU_SOURCE
#endif

#include "x3t_ht.h"
#include "x3t_byteswap.h"
#include <stdlib.h>
#include <string.h>
#include <assert.h>

#if defined(_WIN32)
#  ifndef WIN32_LEAN_AND_MEAN
#    define WIN32_LEAN_AND_MEAN
#  endif
#  include <windows.h>
#  include <bcrypt.h>
#  if defined(_MSC_VER)
#    pragma comment(lib, "bcrypt.lib")
#  endif
#else
#  include <unistd.h>
#  include <fcntl.h>
#  include <errno.h>
#  include <time.h>
#  if defined(__linux__) && defined(__GLIBC__) && ((__GLIBC__ > 2) || (__GLIBC__ == 2 && __GLIBC_MINOR__ >= 25))
#    include <sys/random.h>
#    define X3T_HT_HAS_GETRANDOM 1
#  else
#    define X3T_HT_HAS_GETRANDOM 0
#  endif
#endif

typedef struct x3t_ht_entry {
    uint64_t hash;  /**< 64-bit keyed SipHash-2-4 hash; 0 signifies an empty slot */
    char*    key;   /**< Duplicated string key */
    void*    val;   /**< Stored pointer value */
} x3t_ht_entry_t;

struct x3t_ht {
    x3t_ht_entry_t* entries;
    size_t          capacity;  /**< Always a power of 2 */
    size_t          mask;      /**< capacity - 1 */
    size_t          count;     /**< Number of active entries */
    uint64_t        seed0;     /**< Per-table 128-bit SipHash key (low 64 bits) */
    uint64_t        seed1;     /**< Per-table 128-bit SipHash key (high 64 bits) */
};

/* ========================================================================== */
/* Per-Table CSPRNG Seeding & SipHash-2-4                                     */
/* ========================================================================== */

static uint64_t x3t_splitmix64(uint64_t x) {
    x += 0x9E3779B97F4A7C15ULL;
    x = (x ^ (x >> 30)) * 0xBF58476D1CE4E5B9ULL;
    x = (x ^ (x >> 27)) * 0x94D049BB133111EBULL;
    return x ^ (x >> 31);
}

static bool x3t_os_random_bytes(void* dst, size_t len) {
    assert(dst && len > 0 && "dst must be valid with len > 0 (contract violation)");
#if defined(_WIN32)
    return BCryptGenRandom(NULL, (PUCHAR)dst, (ULONG)len, BCRYPT_USE_SYSTEM_PREFERRED_RNG) == 0;
#else
    uint8_t* p = (uint8_t*)dst;
    size_t done = 0;

#  if X3T_HT_HAS_GETRANDOM
    while (done < len) {
        ssize_t n = getrandom(p + done, len - done, 0);
        if (n > 0) {
            done += (size_t)n;
            continue;
        }
        if (n < 0 && errno == EINTR)
            continue;
        break;
    }
    if (done == len)
        return true;
#  endif

    int fd = open("/dev/urandom", O_RDONLY | O_CLOEXEC);
    if (fd < 0)
        return false;
    while (done < len) {
        ssize_t n = read(fd, p + done, len - done);
        if (n > 0) {
            done += (size_t)n;
            continue;
        }
        if (n < 0 && errno == EINTR)
            continue;
        break;
    }
    close(fd);
    return done == len;
#endif
}

static void x3t_ht_init_seed(x3t_ht_t* ht) {
    assert(ht && "ht must not be NULL (contract violation)");
    uint64_t seeds[2] = { 0u, 0u };
    if (x3t_os_random_bytes(seeds, sizeof(seeds))) {
        ht->seed0 = seeds[0];
        ht->seed1 = seeds[1];
        return;
    }

    /* Non-cryptographic fallback if OS CSPRNG is temporarily unavailable */
#if defined(_WIN32)
    static volatile LONGLONG g_fallback_seq = 0;
    LARGE_INTEGER qpc;
    qpc.QuadPart = 0;
    QueryPerformanceCounter(&qpc);
    uint64_t seq = (uint64_t)InterlockedIncrement64(&g_fallback_seq);
    uint64_t mix0 = (uint64_t)qpc.QuadPart ^ ((uint64_t)GetCurrentProcessId() << 32) ^ (uint64_t)GetCurrentThreadId();
    uint64_t mix1 = (uint64_t)(uintptr_t)ht ^ (seq * 0x9E3779B97F4A7C15ULL);
#else
    static uint64_t g_fallback_seq = 0;
    struct timespec ts;
    memset(&ts, 0, sizeof(ts));
    (void)clock_gettime(CLOCK_MONOTONIC, &ts);
    uint64_t seq = __atomic_add_fetch(&g_fallback_seq, 1u, __ATOMIC_RELAXED);
    uint64_t mix0 = ((uint64_t)ts.tv_sec << 32) ^ (uint64_t)ts.tv_nsec ^ ((uint64_t)getpid() << 16);
    uint64_t mix1 = (uint64_t)(uintptr_t)ht ^ (seq * 0x9E3779B97F4A7C15ULL);
#endif
    ht->seed0 = x3t_splitmix64(mix0 ^ mix1);
    ht->seed1 = x3t_splitmix64(mix1 ^ ht->seed0);
}

static inline uint64_t x3t_rotl64(uint64_t x, unsigned int b) {
    return (x << b) | (x >> (64u - b));
}

#define X3T_SIPROUND(v0, v1, v2, v3) \
    do {                             \
        (v0) += (v1);                \
        (v1) = x3t_rotl64((v1), 13); \
        (v1) ^= (v0);                \
        (v0) = x3t_rotl64((v0), 32); \
        (v2) += (v3);                \
        (v3) = x3t_rotl64((v3), 16); \
        (v3) ^= (v2);                \
        (v0) += (v3);                \
        (v3) = x3t_rotl64((v3), 21); \
        (v3) ^= (v0);                \
        (v2) += (v1);                \
        (v1) = x3t_rotl64((v1), 17); \
        (v1) ^= (v2);                \
        (v2) = x3t_rotl64((v2), 32); \
    } while (0)

static uint64_t x3t_ht_hash_key(const x3t_ht_t* ht, const char* key) {
    assert(ht && "ht must not be NULL (contract violation)");
    assert(key && "key must not be NULL (contract violation)");

    const uint8_t* in = (const uint8_t*)key;
    size_t inlen = strlen(key);

    uint64_t v0 = 0x736F6D6570736575ULL ^ ht->seed0;
    uint64_t v1 = 0x646F72616E646F6DULL ^ ht->seed1;
    uint64_t v2 = 0x6C7967656E657261ULL ^ ht->seed0;
    uint64_t v3 = 0x7465646279746573ULL ^ ht->seed1;

    const uint8_t* end = in + (inlen & ~(size_t)7u);
    while (in < end) {
        uint64_t m_le;
        memcpy(&m_le, in, sizeof(uint64_t));
        uint64_t m = x3t_le64toh(m_le);
        v3 ^= m;
        X3T_SIPROUND(v0, v1, v2, v3);
        X3T_SIPROUND(v0, v1, v2, v3);
        v0 ^= m;
        in += 8;
    }

    uint64_t b = ((uint64_t)inlen) << 56;
    size_t rem = inlen & 7u;
    for (size_t i = 0; i < rem; ++i)
        b |= ((uint64_t)in[i]) << (i * 8u);

    v3 ^= b;
    X3T_SIPROUND(v0, v1, v2, v3);
    X3T_SIPROUND(v0, v1, v2, v3);
    v0 ^= b;

    v2 ^= 0xFFULL;
    X3T_SIPROUND(v0, v1, v2, v3);
    X3T_SIPROUND(v0, v1, v2, v3);
    X3T_SIPROUND(v0, v1, v2, v3);
    X3T_SIPROUND(v0, v1, v2, v3);

    uint64_t h = v0 ^ v1 ^ v2 ^ v3;
    return h ? h : 1ULL;
}

#undef X3T_SIPROUND

/* ========================================================================== */
/* Internal Helpers                                                           */
/* ========================================================================== */

static char* x3t_ht_strdup(const char* s) {
    assert(s && "s must not be NULL (contract violation)");
    if (!s)
        return NULL;
    size_t len = strlen(s);
    if (len == SIZE_MAX)
        return NULL;
    char* copy = (char*)malloc(len + 1u);
    if (copy)
        memcpy(copy, s, len + 1u);
    return copy;
}

static size_t x3t_ht_next_pow2(size_t n) {
    if (n < 16u)
        return 16u;
    if (n > (SIZE_MAX >> 1))
        return 0u;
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

static bool x3t_ht_resize(x3t_ht_t* ht, size_t new_cap) {
    assert(ht && "ht must not be NULL (contract violation)");
    if (new_cap == 0u)
        return false;

    new_cap = x3t_ht_next_pow2(new_cap);
    if (new_cap == 0u || new_cap <= ht->count || new_cap > SIZE_MAX / sizeof(x3t_ht_entry_t))
        return false;

    x3t_ht_entry_t* new_entries = (x3t_ht_entry_t*)calloc(new_cap, sizeof(x3t_ht_entry_t));
    if (!new_entries)
        return false;

    size_t new_mask = new_cap - 1u;
    if (ht->entries) {
        for (size_t i = 0; i < ht->capacity; ++i) {
            uint64_t h = ht->entries[i].hash;
            if (h != 0u) {
                size_t dest_idx = (size_t)(h & (uint64_t)new_mask);
                while (new_entries[dest_idx].hash != 0u)
                    dest_idx = (dest_idx + 1u) & new_mask;
                new_entries[dest_idx] = ht->entries[i];
            }
        }
        free(ht->entries);
    }

    ht->entries  = new_entries;
    ht->capacity = new_cap;
    ht->mask     = new_mask;
    return true;
}

/* ========================================================================== */
/* Public API                                                                 */
/* ========================================================================== */

x3t_ht_t* x3t_ht_create(size_t initial_capacity) {
    size_t req = (initial_capacity == 0u) ? 32u : initial_capacity;
    size_t cap = x3t_ht_next_pow2(req);
    if (cap == 0u || cap > SIZE_MAX / sizeof(x3t_ht_entry_t))
        return NULL;

    x3t_ht_t* ht = (x3t_ht_t*)calloc(1, sizeof(x3t_ht_t));
    if (!ht)
        return NULL;

    x3t_ht_init_seed(ht);

    if (!x3t_ht_resize(ht, cap)) {
        free(ht);
        return NULL;
    }

    return ht;
}

void x3t_ht_destroy(x3t_ht_t* ht) {
    if (!ht)
        return;
    if (ht->entries) {
        for (size_t i = 0; i < ht->capacity; ++i) {
            if (ht->entries[i].hash != 0u && ht->entries[i].key)
                free(ht->entries[i].key);
        }
        free(ht->entries);
    }
    free(ht);
}

void* x3t_ht_get(const x3t_ht_t* ht, const char* key) {
    if (!ht || !ht->entries || ht->count == 0u || !key)
        return NULL;

    assert((ht->capacity & (ht->capacity - 1u)) == 0u && "capacity must be power of 2 (contract violation)");

    uint64_t hash = x3t_ht_hash_key(ht, key);
    size_t mask   = ht->mask;
    size_t i      = (size_t)(hash & (uint64_t)mask);

    while (1) {
        uint64_t h = ht->entries[i].hash;
        if (h == 0u)
            return NULL; /* Empty bucket: key not present */
        if (h == hash && strcmp(ht->entries[i].key, key) == 0)
            return ht->entries[i].val;
        i = (i + 1u) & mask;
    }
}

bool x3t_ht_contains(const x3t_ht_t* ht, const char* key) {
    if (!ht || !ht->entries || ht->count == 0u || !key)
        return false;

    assert((ht->capacity & (ht->capacity - 1u)) == 0u && "capacity must be power of 2 (contract violation)");

    uint64_t hash = x3t_ht_hash_key(ht, key);
    size_t mask   = ht->mask;
    size_t i      = (size_t)(hash & (uint64_t)mask);

    while (1) {
        uint64_t h = ht->entries[i].hash;
        if (h == 0u)
            return false;
        if (h == hash && strcmp(ht->entries[i].key, key) == 0)
            return true;
        i = (i + 1u) & mask;
    }
}

bool x3t_ht_set(x3t_ht_t* ht, const char* key, void* val) {
    if (!ht || !ht->entries || !key)
        return false;

    assert((ht->capacity & (ht->capacity - 1u)) == 0u && "capacity must be power of 2 (contract violation)");

    /* Grow if load factor would exceed 70% (overflow-free calculation) */
    size_t max_load = (ht->capacity / 10u) * 7u + ((ht->capacity % 10u) * 7u) / 10u;
    if (ht->count >= max_load) {
        if (ht->capacity > (SIZE_MAX >> 1) || !x3t_ht_resize(ht, ht->capacity * 2u))
            return false;
    }

    uint64_t hash = x3t_ht_hash_key(ht, key);
    size_t mask   = ht->mask;
    size_t i      = (size_t)(hash & (uint64_t)mask);

    while (1) {
        uint64_t h = ht->entries[i].hash;
        if (h == 0u) {
            /* Empty slot: insert new entry */
            char* key_copy = x3t_ht_strdup(key);
            if (!key_copy)
                return false;
            ht->entries[i].hash = hash;
            ht->entries[i].key  = key_copy;
            ht->entries[i].val  = val;
            ht->count++;
            return true;
        }
        if (h == hash && strcmp(ht->entries[i].key, key) == 0) {
            /* Key already exists: update stored value */
            ht->entries[i].val = val;
            return true;
        }
        i = (i + 1u) & mask;
    }
}

void* x3t_ht_remove(x3t_ht_t* ht, const char* key) {
    if (!ht || !ht->entries || ht->count == 0u || !key)
        return NULL;

    assert((ht->capacity & (ht->capacity - 1u)) == 0u && "capacity must be power of 2 (contract violation)");

    uint64_t hash = x3t_ht_hash_key(ht, key);
    size_t mask   = ht->mask;
    size_t i      = (size_t)(hash & (uint64_t)mask);

    while (ht->entries[i].hash != 0u) {
        if (ht->entries[i].hash == hash && strcmp(ht->entries[i].key, key) == 0) {
            void* old_val = ht->entries[i].val;
            free(ht->entries[i].key);
            ht->count--;

            /* Knuth Algorithm 6.4R: Backward-shift cluster to eliminate tombstones */
            size_t j = i;
            while (1) {
                j = (j + 1u) & mask;
                if (ht->entries[j].hash == 0u)
                    break;
                size_t k = (size_t)(ht->entries[j].hash & (uint64_t)mask);
                bool between = (i <= j) ? (i < k && k <= j) : (i < k || k <= j);
                if (!between) {
                    ht->entries[i] = ht->entries[j];
                    i = j;
                }
            }

            ht->entries[i].hash = 0u;
            ht->entries[i].key  = NULL;
            ht->entries[i].val  = NULL;
            return old_val;
        }
        i = (i + 1u) & mask;
    }

    return NULL;
}

size_t x3t_ht_count(const x3t_ht_t* ht) {
    return ht ? ht->count : 0u;
}

size_t x3t_ht_capacity(const x3t_ht_t* ht) {
    return ht ? ht->capacity : 0u;
}

void x3t_ht_clear(x3t_ht_t* ht) {
    if (!ht || !ht->entries)
        return;

    for (size_t i = 0; i < ht->capacity; ++i) {
        if (ht->entries[i].hash != 0u && ht->entries[i].key)
            free(ht->entries[i].key);
        ht->entries[i].hash = 0u;
        ht->entries[i].key  = NULL;
        ht->entries[i].val  = NULL;
    }
    ht->count = 0u;
}

void x3t_ht_for_each(const x3t_ht_t* ht, x3t_ht_iter_fn fn, void* user_data) {
    if (!ht || !ht->entries || !fn)
        return;

    for (size_t i = 0; i < ht->capacity; ++i) {
        if (ht->entries[i].hash != 0u) {
            if (!fn(ht->entries[i].key, ht->entries[i].val, user_data))
                break;
        }
    }
}

/**
 * @file x3t_ht.h
 * @brief High-performance String-Key to Pointer-Value Hash Table for x3tlib.
 *
 * Designed for maximum throughput and DoS resistance in latency-critical hot paths.
 *
 * Architectural Features:
 * - Per-Table CSPRNG-Seeded SipHash-2-4:
 *   Each hash table generates a unique 128-bit random seed from the OS CSPRNG at creation
 *   time to defend against algorithmic hash-flooding DoS attacks.
 * - Open Addressing with Linear Probing and 64-bit Cached Hashes:
 *   Entries are stored in a contiguous flat array for optimal CPU L1/L2 cache locality.
 *   Non-matching slots are rejected via a single 64-bit integer comparison before strcmp().
 * - Knuth Backward-Shift Deletion:
 *   Removes entries in O(1) time without tombstones, preserving optimal probe sequence lengths
 *   indefinitely and eliminating search degradation over sustained insert/delete workloads.
 * - Power-of-Two Capacity with Overflow-Checked Growth:
 *   Bucket indexing uses bitwise AND (`hash & mask`) with overflow-safe sizing.
 */

#ifndef X3T_HT_H
#define X3T_HT_H

#include <stddef.h>
#include <stdint.h>
#include <stdbool.h>

#ifdef __cplusplus
extern "C" {
#endif

/**
 * @brief Opaque hash table structure handle.
 */
typedef struct x3t_ht x3t_ht_t;

/**
 * @brief Callback signature for hash table iteration.
 * @param key Null-terminated string key.
 * @param val Pointer value stored with the key (may be NULL).
 * @param user_data User-provided context pointer.
 * @return Return true to continue iteration, or false to stop early.
 */
typedef bool (*x3t_ht_iter_fn)(const char* key, void* val, void* user_data);

/**
 * @brief Computes a deterministic 32-bit FNV-1a hash of a null-terminated string.
 *        Guaranteed to return non-zero (0 is reserved as an empty-slot sentinel).
 * @note Utility helper preserved for API compatibility; x3t_ht internally uses a
 *       per-table CSPRNG-seeded SipHash-2-4 hash to prevent hash-flooding DoS.
 * @param str Null-terminated string (safe if NULL).
 * @return 32-bit non-zero hash code.
 */
static inline uint32_t x3t_ht_hash_str(const char* str) {
    uint32_t h = 2166136261u;
    if (str) {
        const uint8_t* p = (const uint8_t*)str;
        while (*p) {
            h ^= *p++;
            h *= 16777619u;
        }
    }
    return h ? h : 1u;
}

/**
 * @brief Creates a new string-to-pointer hash table with a per-table CSPRNG seed.
 * @param initial_capacity Initial bucket capacity (rounded up to power of 2, min 16).
 *                         Pass 0 for default (32). Returns NULL on overflow or OOM.
 * @return Allocated hash table pointer, or NULL on allocation failure / invalid capacity.
 */
x3t_ht_t* x3t_ht_create(size_t initial_capacity);

/**
 * @brief Destroys the hash table, freeing all internal keys and table storage.
 *        Note: Does NOT free the user pointer values stored in the table.
 * @param ht Hash table handle (safe if NULL).
 */
void x3t_ht_destroy(x3t_ht_t* ht);

/**
 * @brief Retrieves the pointer value associated with a string key.
 *        Fast-path O(1) operation: checks cached hash before strcmp().
 * @param ht Hash table handle (safe if NULL).
 * @param key Null-terminated string key (safe if NULL).
 * @return Stored pointer value, or NULL if key is not found or ht/key is NULL.
 */
void* x3t_ht_get(const x3t_ht_t* ht, const char* key);

/**
 * @brief Checks if a key exists in the hash table (correctly handles keys whose value is NULL).
 * @param ht Hash table handle (safe if NULL).
 * @param key Null-terminated string key (safe if NULL).
 * @return true if key exists, false otherwise.
 */
bool x3t_ht_contains(const x3t_ht_t* ht, const char* key);

/**
 * @brief Inserts or updates a key-value mapping.
 *        The key string is duplicated internally. If the key already exists,
 *        its value is updated. If load factor exceeds 70%, capacity doubles automatically.
 * @param ht Hash table handle (returns false if NULL).
 * @param key Null-terminated string key (returns false if NULL).
 * @param val Pointer value to store (may be NULL).
 * @return true on success, false on invalid arguments, overflow, or allocation failure.
 */
bool x3t_ht_set(x3t_ht_t* ht, const char* key, void* val);

/**
 * @brief Removes a key and its value from the hash table.
 *        Uses Knuth backward-shift deletion to eliminate tombstones.
 * @param ht Hash table handle (safe if NULL).
 * @param key Null-terminated string key (safe if NULL).
 * @return The previously stored pointer value, or NULL if key was not found.
 */
void* x3t_ht_remove(x3t_ht_t* ht, const char* key);

/**
 * @brief Returns the number of active entries in the hash table.
 * @param ht Hash table handle (safe if NULL, returns 0).
 * @return Number of entries.
 */
size_t x3t_ht_count(const x3t_ht_t* ht);

/**
 * @brief Returns the current capacity (bucket count) of the hash table.
 * @param ht Hash table handle (safe if NULL, returns 0).
 * @return Bucket capacity.
 */
size_t x3t_ht_capacity(const x3t_ht_t* ht);

/**
 * @brief Removes all entries from the hash table, freeing duplicated keys.
 *        Maintains allocated bucket array for future inserts without reallocating.
 * @param ht Hash table handle (safe if NULL).
 */
void x3t_ht_clear(x3t_ht_t* ht);

/**
 * @brief Iterates over all active entries in the hash table.
 * @param ht Hash table handle (safe if NULL).
 * @param fn Callback function invoked for each key-value pair (safe if NULL).
 * @param user_data Context pointer forwarded to callback.
 */
void x3t_ht_for_each(const x3t_ht_t* ht, x3t_ht_iter_fn fn, void* user_data);

#ifdef __cplusplus
}
#endif

#endif /* X3T_HT_H */

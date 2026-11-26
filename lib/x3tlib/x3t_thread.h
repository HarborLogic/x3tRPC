/**
 * @file x3t_thread.h
 * @brief Cross-platform thread creation, synchronization, and CPU core affinity pinning.
 */

#ifndef X3T_THREAD_H
#define X3T_THREAD_H
#ifndef _X3T_THREAD_H_
#define _X3T_THREAD_H_
#endif

#include <stddef.h>
#include <stdint.h>
#include <stdbool.h>

#if defined(__cplusplus)
#  include <cstddef>
#endif

#ifdef __cplusplus
extern "C" {
#endif

/**
 * @typedef x3t_max_align_t
 * @brief Portable maximum fundamental alignment type consistent between C11 and C++17
 *        on both MSVC (8-byte alignment matching std::max_align_t) and POSIX/GCC/Clang.
 */
#if defined(__cplusplus)
typedef std::max_align_t x3t_max_align_t;
#elif defined(_MSC_VER)
typedef union {
    double    align_dbl;
    long long align_ll;
    void*     align_ptr;
} x3t_max_align_t;
#elif defined(__STDC_VERSION__) && (__STDC_VERSION__ >= 201112L)
typedef max_align_t x3t_max_align_t;
#else
typedef union {
    long double align_ldbl;
    long long   align_ll;
    void*       align_ptr;
} x3t_max_align_t;
#endif

/**
 * @brief Thread entry point function prototype.
 * @param arg User-provided argument.
 */
typedef void (*x3t_thread_fn_t)(void* arg);

/**
 * @struct x3t_thread
 * @brief Opaque handle to a thread instance.
 */
typedef struct x3t_thread x3t_thread_t;

/**
 * @brief Creates and starts a new thread.
 * @param fn Entry point function.
 * @param arg Pointer passed to fn.
 * @return Thread handle, or NULL on error.
 */
x3t_thread_t* x3t_thread_create(x3t_thread_fn_t fn, void* arg);

/**
 * @brief Binds a thread to execute exclusively on a specific CPU core.
 * @param thread Thread handle.
 * @param cpu_core_id Logical CPU core index (0 to N-1).
 * @return true on success, false if affinity pinning failed or unsupported.
 */
bool x3t_thread_set_affinity(x3t_thread_t* thread, uint32_t cpu_core_id);

/**
 * @brief Binds the currently executing calling thread to a specific CPU core.
 * @param cpu_core_id Logical CPU core index (0 to N-1).
 * @return true on success, false otherwise.
 */
bool x3t_set_current_thread_affinity(uint32_t cpu_core_id);

/**
 * @brief Waits for a thread to complete execution.
 * @param thread Thread handle.
 * @return true on successful join, false otherwise.
 */
bool x3t_thread_join(x3t_thread_t* thread);

/**
 * @brief Destroys and cleans up a thread handle (safe if NULL).
 *        If the thread has not been joined, detaches it before releasing the handle.
 * @param thread Thread handle (safe if NULL).
 */
void x3t_thread_destroy(x3t_thread_t* thread);

/**
 * @brief Returns the number of logical CPU cores on the current machine.
 * @return Logical core count (at least 1).
 */
uint32_t x3t_hardware_concurrency(void);

/**
 * @brief Returns the number of logical CPU cores on the current machine (alias for x3t_hardware_concurrency).
 * @return Logical core count (at least 1).
 */
uint32_t x3t_get_processor_count(void);

/**
 * @brief Returns the unique identifier of a thread.
 * @param thread Thread handle.
 * @return Thread identifier (64-bit integer).
 */
uint64_t x3t_thread_get_id(const x3t_thread_t* thread);

/**
 * @brief Returns the identifier of the calling thread.
 * @return Current thread identifier (64-bit integer).
 */
uint64_t x3t_thread_get_current_id(void);

/**
 * @brief Yields execution to other threads ready to run.
 */
void x3t_thread_yield(void);

/**
 * @brief Sleeps for at least the specified number of milliseconds (retrying on EINTR on POSIX).
 * @param ms Duration in milliseconds.
 */
void x3t_thread_sleep_ms(uint32_t ms);

/* ========================================================================= */
/* Thread Local Storage (TLS)                                                */
/* ========================================================================= */

/**
 * @def X3T_THREAD_LOCAL
 * @brief Portable specifier for static / global thread-local storage variables.
 */
#if (defined(__cplusplus) && __cplusplus >= 201103L) || (defined(_MSVC_LANG) && _MSVC_LANG >= 201103L)
#  define X3T_THREAD_LOCAL thread_local
#elif defined(_MSC_VER)
#  define X3T_THREAD_LOCAL __declspec(thread)
#elif defined(__STDC_VERSION__) && (__STDC_VERSION__ >= 201112L)
#  define X3T_THREAD_LOCAL _Thread_local
#elif defined(__GNUC__) || defined(__clang__)
#  define X3T_THREAD_LOCAL __thread
#else
#  define X3T_THREAD_LOCAL _Thread_local
#endif

/**
 * @brief Destructor callback prototype invoked when a thread exits with a non-NULL TLS value.
 * @param value The value associated with the TLS key in the terminating thread.
 */
#if defined(_WIN32)
#  if !defined(CALLBACK)
#    define CALLBACK __stdcall
#  endif
#  if !defined(X3T_CALLBACK)
#    define X3T_CALLBACK CALLBACK
#  endif
typedef void (CALLBACK *x3t_tls_destructor_fn_t)(void* value);
#else
#  if !defined(X3T_CALLBACK)
#    define X3T_CALLBACK
#  endif
typedef void (*x3t_tls_destructor_fn_t)(void* value);
#endif

/**
 * @typedef x3t_tls_key_t
 * @brief Opaque identifier for dynamic thread-local storage slot.
 * Operates without dynamic heap allocation (zero-heap value type).
 */
typedef uintptr_t x3t_tls_key_t;

/**
 * @def X3T_TLS_INVALID_KEY
 * @brief Sentinel value representing an uninitialized or invalid TLS key.
 */
#define X3T_TLS_INVALID_KEY ((x3t_tls_key_t)(uintptr_t)-1)

/**
 * @brief Creates a new dynamic Thread Local Storage key with optional destructor.
 * @param out_key Pointer to store the created TLS key. Must not be NULL.
 * @param destructor Optional cleanup callback invoked when a thread terminates with non-NULL value.
 *                   May be NULL if no per-thread cleanup is required.
 * @return true on success, false on failure (e.g. system out of TLS slots).
 */
bool x3t_tls_create(x3t_tls_key_t* out_key, x3t_tls_destructor_fn_t destructor);

/**
 * @brief Destroys a dynamic TLS key and frees its slot.
 *        Consistent across Win32 and POSIX: does NOT invoke destructors on remaining
 *        live threads. Callers should clear per-thread values or join worker threads
 *        before destroying the key to avoid leaking per-thread allocations.
 * @param key TLS key previously created with x3t_tls_create().
 * @return true on success, false on invalid key.
 */
bool x3t_tls_destroy(x3t_tls_key_t key);

/**
 * @brief Retrieves the thread-specific value associated with the specified TLS key.
 * Fast-path zero overhead. Design by contract: key must be valid.
 * @param key Valid TLS key.
 * @return Thread-specific pointer, or NULL if no value has been set in this thread.
 */
void* x3t_tls_get(x3t_tls_key_t key);

/**
 * @brief Associates a thread-specific value with the specified TLS key.
 * Fast-path zero overhead. Design by contract: key must be valid.
 * @param key Valid TLS key.
 * @param value Pointer to store for the calling thread (may be NULL to clear).
 * @return true on success, false on failure.
 */
bool x3t_tls_set(x3t_tls_key_t key, const void* value);

/* ========================================================================= */
/* Synchronization Primitives (Mutex & Condition Variable)                  */
/* ========================================================================= */

/**
 * @def X3T_MUTEX_STORAGE_SIZE
 * @brief Byte capacity for opaque platform mutex storage (64 bytes).
 */
#define X3T_MUTEX_STORAGE_SIZE 64u

/**
 * @def X3T_COND_STORAGE_SIZE
 * @brief Byte capacity for opaque platform condition variable storage (64 bytes).
 */
#define X3T_COND_STORAGE_SIZE  64u

#if defined(__GNUC__) || defined(__clang__)
#  define X3T_MAY_ALIAS __attribute__((__may_alias__))
#else
#  define X3T_MAY_ALIAS
#endif

/**
 * @struct x3t_mutex
 * @brief Opaque cross-platform mutex synchronization primitive.
 * Byte-padded (64 bytes) and maximally aligned to safely accommodate CRITICAL_SECTION
 * and pthread_mutex_t across all supported architectures without exposing OS headers.
 */
typedef struct x3t_mutex {
    union X3T_MAY_ALIAS {
        uint8_t         bytes[X3T_MUTEX_STORAGE_SIZE];
        x3t_max_align_t align_max;
        uint64_t        align_u64;
        void*           align_ptr;
    } storage;
} x3t_mutex_t;

/**
 * @struct x3t_cond
 * @brief Opaque cross-platform condition variable synchronization primitive.
 * Byte-padded (64 bytes) and maximally aligned to safely accommodate CONDITION_VARIABLE
 * and pthread_cond_t across all supported architectures without exposing OS headers.
 */
typedef struct x3t_cond {
    union X3T_MAY_ALIAS {
        uint8_t         bytes[X3T_COND_STORAGE_SIZE];
        x3t_max_align_t align_max;
        uint64_t        align_u64;
        void*           align_ptr;
    } storage;
} x3t_cond_t;

/**
 * @brief Initializes a mutex.
 * Design by contract: m must not be NULL.
 * @param m Pointer to uninitialized mutex.
 */
void x3t_mutex_init(x3t_mutex_t* m);

/**
 * @brief Acquires exclusive lock on a mutex, blocking until available.
 * Design by contract: m must not be NULL.
 * @param m Pointer to initialized mutex.
 */
void x3t_mutex_lock(x3t_mutex_t* m);

/**
 * @brief Releases exclusive lock on a mutex.
 * Design by contract: m must not be NULL.
 * @param m Pointer to locked mutex.
 */
void x3t_mutex_unlock(x3t_mutex_t* m);

/**
 * @brief Releases system resources associated with a mutex.
 * Design by contract: m must not be NULL.
 * @param m Pointer to initialized mutex.
 */
void x3t_mutex_destroy(x3t_mutex_t* m);

/**
 * @brief Initializes a condition variable (configured with CLOCK_MONOTONIC on POSIX where supported).
 * Design by contract: c must not be NULL.
 * @param c Pointer to uninitialized condition variable.
 */
void x3t_cond_init(x3t_cond_t* c);

/**
 * @brief Atomically releases mutex and waits indefinitely on condition variable.
 * @note Spurious wakeups may occur on all platforms; callers MUST always wait in a
 *       predicate loop (e.g. `while (!ready) x3t_cond_wait(&c, &m);`).
 * Design by contract: c and m must not be NULL; m must be locked by calling thread.
 * @param c Pointer to initialized condition variable.
 * @param m Pointer to locked mutex.
 */
void x3t_cond_wait(x3t_cond_t* c, x3t_mutex_t* m);

/**
 * @brief Atomically releases mutex and waits up to ms milliseconds on condition variable.
 * @note Spurious wakeups may cause this function to return true before the predicate
 *       becomes true; callers MUST verify their predicate in a loop with a monotonic deadline.
 * Design by contract: c and m must not be NULL; m must be locked by calling thread.
 * @param c Pointer to initialized condition variable.
 * @param m Pointer to locked mutex.
 * @param ms Timeout in milliseconds.
 * @return true if signaled or spuriously woken before timeout, false on timeout or failure.
 */
bool x3t_cond_timedwait(x3t_cond_t* c, x3t_mutex_t* m, uint32_t ms);

/**
 * @brief Unblocks at least one thread waiting on condition variable.
 * Design by contract: c must not be NULL.
 * @param c Pointer to initialized condition variable.
 */
void x3t_cond_signal(x3t_cond_t* c);

/**
 * @brief Unblocks all threads waiting on condition variable.
 * Design by contract: c must not be NULL.
 * @param c Pointer to initialized condition variable.
 */
void x3t_cond_broadcast(x3t_cond_t* c);

/**
 * @brief Releases system resources associated with condition variable.
 * Design by contract: c must not be NULL.
 * @param c Pointer to initialized condition variable.
 */
void x3t_cond_destroy(x3t_cond_t* c);

#ifdef __cplusplus
}
#endif

#endif /* _X3T_THREAD_H_ */

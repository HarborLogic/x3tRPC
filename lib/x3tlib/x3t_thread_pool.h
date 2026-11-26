/**
 * @file x3t_thread_pool.h
 * @brief High-performance worker thread pool with CPU core pinning support.
 */

#ifndef X3T_THREAD_POOL_H
#define X3T_THREAD_POOL_H
#ifndef _X3T_THREAD_POOL_H_
#define _X3T_THREAD_POOL_H_
#endif

#include "x3t_thread.h"
#include <stddef.h>
#include <stdint.h>
#include <stdbool.h>

#ifdef __cplusplus
extern "C" {
#endif

/**
 * @def X3T_THREAD_POOL_PIN_CORES
 * @brief Flag to pin worker threads 0..N-1 to consecutive CPU cores.
 */
#define X3T_THREAD_POOL_PIN_CORES (1U << 0)

/**
 * @brief Task callback prototype.
 * @param arg User-provided task argument.
 */
typedef void (*x3t_task_fn_t)(void* arg);

/**
 * @struct x3t_thread_pool
 * @brief Opaque thread pool handle.
 */
typedef struct x3t_thread_pool x3t_thread_pool_t;

/**
 * @brief Creates a worker thread pool.
 * @param worker_count Number of worker threads (0 = auto-detect hardware concurrency).
 * @param queue_capacity Maximum capacity of task queue (0 = default 1024).
 * @param flags Configuration flags (e.g. X3T_THREAD_POOL_PIN_CORES).
 * @return Thread pool handle, or NULL on error.
 */
x3t_thread_pool_t* x3t_thread_pool_create(size_t worker_count, size_t queue_capacity, uint32_t flags);

/**
 * @brief Submits a work item to the thread pool.
 * @param pool Thread pool handle.
 * @param fn Function to execute.
 * @param arg Argument passed to function.
 * @return true if enqueued, false if queue is full or pool is shutting down.
 */
bool x3t_thread_pool_submit(x3t_thread_pool_t* pool, x3t_task_fn_t fn, void* arg);

/**
 * @brief Blocks until all queued tasks have finished executing.
 * @note Contract: Must NOT be called from within a task executing on this pool
 *       as this will cause a recursive self-deadlock.
 * @param pool Thread pool handle.
 */
void x3t_thread_pool_wait_idle(x3t_thread_pool_t* pool);

/**
 * @brief Shuts down the thread pool and frees all resources.
 * Waits for in-flight tasks to complete before returning.
 * @note Contract: Must NOT be called from within a task executing on this pool
 *       as this will cause a recursive self-deadlock.
 * @param pool Thread pool handle.
 */
void x3t_thread_pool_destroy(x3t_thread_pool_t* pool);

/**
 * @brief Returns the number of worker threads in the pool.
 * @param pool Thread pool handle.
 * @return Worker thread count.
 */
size_t x3t_thread_pool_worker_count(const x3t_thread_pool_t* pool);

/**
 * @brief Returns the number of tasks currently waiting in the queue.
 * @param pool Thread pool handle.
 * @return Number of queued tasks.
 */
size_t x3t_thread_pool_pending_tasks(const x3t_thread_pool_t* pool);

#ifdef __cplusplus
}
#endif

#endif /* _X3T_THREAD_POOL_H_ */

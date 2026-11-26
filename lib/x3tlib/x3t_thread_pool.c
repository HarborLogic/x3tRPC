/**
 * @file x3t_thread_pool.c
 * @brief Thread pool implementation with task queue and CPU affinity pinning.
 */

#include "x3t_thread_pool.h"
#include <stdlib.h>
#include <string.h>
#include <assert.h>

typedef struct x3t_task {
    x3t_task_fn_t fn;
    void*         arg;
} x3t_task_t;

struct x3t_thread_pool {
    x3t_thread_t** workers;
    size_t         worker_count;

    x3t_task_t*    tasks;
    size_t         queue_capacity;
    size_t         queue_head;
    size_t         queue_tail;
    size_t         queue_count;

    size_t         active_workers;
    bool           stop;

    x3t_mutex_t    lock;
    x3t_cond_t     work_cv;
    x3t_cond_t     idle_cv;
};

static void worker_routine(void* arg) {
    x3t_thread_pool_t* pool = (x3t_thread_pool_t*)arg;
    assert(pool && "worker pool must not be NULL (contract violation)");

    while (1) {
        x3t_mutex_lock(&pool->lock);
        while (pool->queue_count == 0 && !pool->stop)
            x3t_cond_wait(&pool->work_cv, &pool->lock);

        if (pool->stop && pool->queue_count == 0) {
            x3t_mutex_unlock(&pool->lock);
            break;
        }

        x3t_task_t task = pool->tasks[pool->queue_tail];
        pool->queue_tail = (pool->queue_tail + 1) % pool->queue_capacity;
        pool->queue_count--;
        pool->active_workers++;

        x3t_mutex_unlock(&pool->lock);

        if (task.fn)
            task.fn(task.arg);

        x3t_mutex_lock(&pool->lock);
        pool->active_workers--;
        if (pool->queue_count == 0 && pool->active_workers == 0)
            x3t_cond_broadcast(&pool->idle_cv);
        x3t_mutex_unlock(&pool->lock);
    }
}

x3t_thread_pool_t* x3t_thread_pool_create(size_t worker_count, size_t queue_capacity, uint32_t flags) {
    if (worker_count == 0)
        worker_count = x3t_hardware_concurrency();
    if (worker_count == 0)
        worker_count = 1;
    if (queue_capacity == 0)
        queue_capacity = 1024;

    if (queue_capacity > SIZE_MAX / sizeof(x3t_task_t) ||
        worker_count > SIZE_MAX / sizeof(x3t_thread_t*))
        return NULL;

    x3t_thread_pool_t* pool = (x3t_thread_pool_t*)malloc(sizeof(x3t_thread_pool_t));
    if (!pool)
        return NULL;
    memset(pool, 0, sizeof(x3t_thread_pool_t));

    pool->tasks = (x3t_task_t*)malloc(queue_capacity * sizeof(x3t_task_t));
    if (!pool->tasks) {
        free(pool);
        return NULL;
    }

    pool->workers = (x3t_thread_t**)malloc(worker_count * sizeof(x3t_thread_t*));
    if (!pool->workers) {
        free(pool->tasks);
        free(pool);
        return NULL;
    }
    memset(pool->workers, 0, worker_count * sizeof(x3t_thread_t*));

    pool->worker_count = worker_count;
    pool->queue_capacity = queue_capacity;
    pool->queue_head = 0;
    pool->queue_tail = 0;
    pool->queue_count = 0;
    pool->active_workers = 0;
    pool->stop = false;

    x3t_mutex_init(&pool->lock);
    x3t_cond_init(&pool->work_cv);
    x3t_cond_init(&pool->idle_cv);

    uint32_t num_cpus = x3t_hardware_concurrency();
    for (size_t i = 0; i < worker_count; ++i) {
        pool->workers[i] = x3t_thread_create(worker_routine, pool);
        if (!pool->workers[i]) {
            /* Out of system thread resources: gracefully roll back previously spawned threads */
            x3t_mutex_lock(&pool->lock);
            pool->stop = true;
            x3t_cond_broadcast(&pool->work_cv);
            x3t_mutex_unlock(&pool->lock);

            bool all_joined = true;
            for (size_t j = 0; j < i; ++j) {
                if (pool->workers[j]) {
                    bool joined = x3t_thread_join(pool->workers[j]);
                    assert(joined && "x3t_thread_join failed during thread pool rollback (contract violation)");
                    if (!joined)
                        all_joined = false;
                    x3t_thread_destroy(pool->workers[j]);
                    pool->workers[j] = NULL;
                }
            }
            if (!all_joined)
                abort();

            x3t_mutex_destroy(&pool->lock);
            x3t_cond_destroy(&pool->work_cv);
            x3t_cond_destroy(&pool->idle_cv);

            free(pool->workers);
            free(pool->tasks);
            free(pool);
            return NULL;
        }

        if (flags & X3T_THREAD_POOL_PIN_CORES)
            x3t_thread_set_affinity(pool->workers[i], (uint32_t)(i % num_cpus));
    }

    return pool;
}

bool x3t_thread_pool_submit(x3t_thread_pool_t* pool, x3t_task_fn_t fn, void* arg) {
    assert(pool && "pool must not be NULL (contract violation)");
    assert(fn && "fn must not be NULL (contract violation)");

    x3t_mutex_lock(&pool->lock);
    if (pool->stop || pool->queue_count >= pool->queue_capacity) {
        x3t_mutex_unlock(&pool->lock);
        return false;
    }

    pool->tasks[pool->queue_head].fn = fn;
    pool->tasks[pool->queue_head].arg = arg;
    pool->queue_head = (pool->queue_head + 1) % pool->queue_capacity;
    pool->queue_count++;

    x3t_cond_signal(&pool->work_cv);
    x3t_mutex_unlock(&pool->lock);
    return true;
}

void x3t_thread_pool_wait_idle(x3t_thread_pool_t* pool) {
    assert(pool && "pool must not be NULL (contract violation)");

    x3t_mutex_lock(&pool->lock);
    while (pool->queue_count > 0 || pool->active_workers > 0)
        x3t_cond_wait(&pool->idle_cv, &pool->lock);
    x3t_mutex_unlock(&pool->lock);
}

void x3t_thread_pool_destroy(x3t_thread_pool_t* pool) {
    if (!pool)
        return;

    x3t_mutex_lock(&pool->lock);
    pool->stop = true;
    x3t_cond_broadcast(&pool->work_cv);
    x3t_mutex_unlock(&pool->lock);

    bool all_joined = true;
    for (size_t i = 0; i < pool->worker_count; ++i) {
        if (pool->workers[i]) {
            bool joined = x3t_thread_join(pool->workers[i]);
            assert(joined && "x3t_thread_join failed during thread pool destroy (contract violation)");
            if (!joined)
                all_joined = false;
            x3t_thread_destroy(pool->workers[i]);
            pool->workers[i] = NULL;
        }
    }
    if (!all_joined)
        abort();

    x3t_mutex_destroy(&pool->lock);
    x3t_cond_destroy(&pool->work_cv);
    x3t_cond_destroy(&pool->idle_cv);

    free(pool->workers);
    free(pool->tasks);
    free(pool);
}

size_t x3t_thread_pool_worker_count(const x3t_thread_pool_t* pool) {
    assert(pool && "pool must not be NULL (contract violation)");
    return pool->worker_count;
}

size_t x3t_thread_pool_pending_tasks(const x3t_thread_pool_t* pool) {
    assert(pool && "pool must not be NULL (contract violation)");
    x3t_thread_pool_t* p = (x3t_thread_pool_t*)pool;
    x3t_mutex_lock(&p->lock);
    size_t count = p->queue_count;
    x3t_mutex_unlock(&p->lock);
    return count;
}

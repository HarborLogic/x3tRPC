/**
 * @file x3t_thread.hpp
 * @brief Header-only C++17 RAII wrappers for x3t_thread, x3t_tls_key_t, and x3t_thread_pool.
 */

#ifndef X3T_CPP_THREAD_HPP
#define X3T_CPP_THREAD_HPP

#if (!defined(_MSVC_LANG) && __cplusplus < 201703L) || (defined(_MSVC_LANG) && _MSVC_LANG < 201703L)
#error "x3t C++ wrappers require C++17 or newer"
#endif

#if defined(__has_include)
#  if __has_include("x3t_thread.h")
#    include "x3t_thread.h"
#  elif __has_include("../lib/x3tlib/x3t_thread.h")
#    include "../lib/x3tlib/x3t_thread.h"
#  else
#    include "x3t_thread.h"
#  endif
#else
#  include "x3t_thread.h"
#endif

#if defined(__has_include)
#  if __has_include("x3t_thread_pool.h")
#    include "x3t_thread_pool.h"
#  elif __has_include("../lib/x3tlib/x3t_thread_pool.h")
#    include "../lib/x3tlib/x3t_thread_pool.h"
#  else
#    include "x3t_thread_pool.h"
#  endif
#else
#  include "x3t_thread_pool.h"
#endif

#include <cstddef>
#include <cstdint>
#include <memory>
#include <new>
#include <type_traits>
#include <utility>

namespace x3t {

namespace detail {

/**
 * @struct CallableBox
 * @brief Non-template base holding the type-erased invoker for C callback dispatch.
 */
struct CallableBox {
    void (*run_and_delete)(CallableBox*) noexcept;
};

/**
 * @struct CallableTrampoline
 * @brief Internal type-erased C callback trampoline for invoking C++17 callables.
 * @tparam DecayedFn Decayed callable type.
 */
template <typename DecayedFn>
struct CallableTrampoline final : CallableBox {
    DecayedFn func;

    template <typename F>
    explicit CallableTrampoline(F&& f) noexcept(std::is_nothrow_constructible_v<DecayedFn, F&&>)
        : CallableBox{&CallableTrampoline::run}, func(std::forward<F>(f)) {}

    static void run(CallableBox* base) noexcept {
        auto* raw = static_cast<CallableTrampoline*>(base);
        try {
            std::unique_ptr<CallableTrampoline> self(raw);
            if constexpr (std::is_invocable_v<DecayedFn&>) {
                self->func();
            } else {
                std::move(self->func)();
            }
        } catch (...) {
            /* Never unwind C++ exceptions across C frames */
        }
    }
};

extern "C" inline void x3t_cpp_callable_trampoline(void* arg) noexcept {
    if (!arg) {
        return;
    }
    auto* box = static_cast<CallableBox*>(arg);
    box->run_and_delete(box);
}

} /* namespace detail */

/* ========================================================================= */
/* Thread                                                                    */
/* ========================================================================= */

/**
 * @class Thread
 * @brief Move-only RAII wrapper around @c x3t_thread_t*.
 *
 * Follows deterministic join-on-destroy semantics (similar to C++20 @c std::jthread):
 * if the thread is still joinable when destroyed or overwritten by move-assignment,
 * it is joined before calling @c x3t_thread_destroy(). This guarantees both that the
 * underlying C thread thunk cannot race with handle destruction and that captured
 * stack references remain valid across the thread's lifetime.
 */
class Thread {
public:
    /**
     * @brief Constructs an empty (non-running) thread handle.
     */
    Thread() noexcept = default;

    /**
     * @brief Adopts ownership of an existing @c x3t_thread_t* handle.
     * @param handle Raw thread pointer (may be nullptr).
     */
    explicit Thread(x3t_thread_t* handle) noexcept : thread_(handle), joined_(false) {}

    /**
     * @brief Joins the thread if still joinable, then destroys its native handle.
     */
    ~Thread() noexcept {
        destroy_current();
    }

    Thread(const Thread&) = delete;
    Thread& operator=(const Thread&) = delete;

    /**
     * @brief Move constructor transferring thread ownership.
     */
    Thread(Thread&& other) noexcept : thread_(other.thread_), joined_(other.joined_) {
        other.thread_ = nullptr;
        other.joined_ = false;
    }

    /**
     * @brief Move assignment operator joining/destroying any currently owned thread first.
     */
    Thread& operator=(Thread&& other) noexcept {
        if (this != &other) {
            destroy_current();
            thread_ = other.thread_;
            joined_ = other.joined_;
            other.thread_ = nullptr;
            other.joined_ = false;
        }
        return *this;
    }

    /* ===================================================================== */
    /* Static Factories                                                      */
    /* ===================================================================== */

    /**
     * @brief Creates and starts a new thread using a zero-heap C callback.
     * @param fn Thread entry point function (must not be nullptr).
     * @param arg User context pointer forwarded to @p fn.
     * @return Valid Thread on success, or an invalid Thread on error.
     */
    [[nodiscard]] static Thread create(x3t_thread_fn_t fn, void* arg) noexcept {
        if (!fn) {
            return Thread{};
        }
        return Thread(x3t_thread_create(fn, arg));
    }

    /**
     * @brief Spawns a new thread executing an arbitrary C++17 callable or lambda.
     *
     * Allocates a small type-erased trampoline via @c new(std::nothrow) which is deleted
     * automatically on thread exit, or immediately if OS thread creation fails.
     *
     * @tparam Fn Nullary invocable type (lambda, functor, function pointer, etc.).
     * @param fn Callable to move or copy onto the new thread.
     * @return Valid Thread on success, or an invalid Thread on OOM or OS thread failure.
     */
    template <typename Fn,
              typename DecayedFn = std::decay_t<Fn>,
              typename = std::enable_if_t<std::is_invocable_v<DecayedFn&> || std::is_invocable_v<DecayedFn>>>
    [[nodiscard]] static Thread spawn(Fn&& fn) noexcept(std::is_nothrow_constructible_v<DecayedFn, Fn&&>) {
        if constexpr (std::is_pointer_v<DecayedFn>) {
            if (!fn) {
                return Thread{};
            }
        }

        using Trampoline = detail::CallableTrampoline<DecayedFn>;

        Trampoline* box = new (std::nothrow) Trampoline(std::forward<Fn>(fn));
        if (!box) {
            return Thread{};
        }

        x3t_thread_t* handle = x3t_thread_create(&detail::x3t_cpp_callable_trampoline,
                                                 static_cast<detail::CallableBox*>(box));
        if (!handle) {
            delete box;
            return Thread{};
        }

        return Thread(handle);
    }

    /* ===================================================================== */
    /* Accessors & Thread Control                                            */
    /* ===================================================================== */

    /**
     * @brief Checks whether this wrapper owns a valid thread handle.
     */
    [[nodiscard]] bool valid() const noexcept {
        return thread_ != nullptr;
    }

    /**
     * @brief Boolean conversion equivalent to @ref valid().
     */
    [[nodiscard]] explicit operator bool() const noexcept {
        return valid();
    }

    /**
     * @brief Checks whether the thread is valid and has not yet been joined.
     */
    [[nodiscard]] bool joinable() const noexcept {
        return thread_ != nullptr && !joined_;
    }

    /**
     * @brief Blocks until the thread finishes execution.
     * @note Idempotent on already-joined valid threads (returns true).
     * @return true if joined successfully, false if invalid or join failed.
     */
    bool join() noexcept {
        if (!thread_) {
            return false;
        }
        if (joined_) {
            return true;
        }
        if (x3t_thread_join(thread_)) {
            joined_ = true;
            return true;
        }
        return false;
    }

    /**
     * @brief Pins this thread to execute on a specific logical CPU core.
     * @param core_id Logical CPU core index (0 to N-1).
     * @return true on success, false if invalid, unsupported, or affinity call failed.
     */
    bool set_affinity(uint32_t core_id) noexcept {
        if (!thread_) {
            return false;
        }
        return x3t_thread_set_affinity(thread_, core_id);
    }

    /**
     * @brief Returns the unique 64-bit thread identifier (0 if invalid).
     */
    [[nodiscard]] uint64_t id() const noexcept {
        return thread_ ? x3t_thread_get_id(thread_) : 0u;
    }

    /**
     * @brief Returns the underlying mutable C thread handle.
     */
    [[nodiscard]] x3t_thread_t* native_handle() noexcept {
        return thread_;
    }

    /**
     * @brief Returns the underlying const C thread handle.
     */
    [[nodiscard]] const x3t_thread_t* native_handle() const noexcept {
        return thread_;
    }

    /**
     * @brief Releases ownership of the underlying C handle without joining or destroying it.
     * @return Previously owned @c x3t_thread_t* pointer (may be nullptr).
     */
    x3t_thread_t* release() noexcept {
        x3t_thread_t* handle = thread_;
        thread_ = nullptr;
        joined_ = false;
        return handle;
    }

    /**
     * @brief Swaps handles with another Thread instance.
     */
    void swap(Thread& other) noexcept {
        std::swap(thread_, other.thread_);
        std::swap(joined_, other.joined_);
    }

    /* ===================================================================== */
    /* Static Utilities                                                      */
    /* ===================================================================== */

    /**
     * @brief Pins the calling thread to a specific logical CPU core.
     * @param core_id Logical CPU core index (0 to N-1).
     * @return true on success, false otherwise.
     */
    static bool set_current_affinity(uint32_t core_id) noexcept {
        return x3t_set_current_thread_affinity(core_id);
    }

    /**
     * @brief Returns the number of logical CPU cores available on this machine (>= 1).
     */
    [[nodiscard]] static uint32_t hardware_concurrency() noexcept {
        return x3t_hardware_concurrency();
    }

    /**
     * @brief Returns the unique 64-bit identifier of the calling thread.
     */
    [[nodiscard]] static uint64_t current_id() noexcept {
        return x3t_thread_get_current_id();
    }

    /**
     * @brief Yields the current thread's time slice to other runnable threads.
     */
    static void yield() noexcept {
        x3t_thread_yield();
    }

    /**
     * @brief Sleeps the calling thread for at least @p ms milliseconds.
     * @param ms Duration in milliseconds.
     */
    static void sleep_ms(uint32_t ms) noexcept {
        x3t_thread_sleep_ms(ms);
    }

private:
    void destroy_current() noexcept {
        if (!thread_) {
            return;
        }
        if (!joined_ && x3t_thread_get_id(thread_) != x3t_thread_get_current_id()) {
            (void)x3t_thread_join(thread_);
            joined_ = true;
        }
        x3t_thread_destroy(thread_);
        thread_ = nullptr;
        joined_ = false;
    }

    x3t_thread_t* thread_ = nullptr;
    bool          joined_ = false;
};

/* ========================================================================= */
/* TlsKey                                                                    */
/* ========================================================================= */

/**
 * @class TlsKey
 * @brief Move-only zero-heap RAII wrapper around @c x3t_tls_key_t.
 * @tparam T Pointee type stored per-thread in this TLS slot (defaults to @c void).
 */
template <typename T = void>
class TlsKey {
    static_assert(!std::is_reference_v<T>, "TlsKey value type T cannot be a reference");
    static_assert(!std::is_function_v<T>, "TlsKey value type T cannot be a function type");

public:
    /**
     * @brief Constructs an invalid TLS key handle.
     */
    TlsKey() noexcept = default;

    /**
     * @brief Adopts ownership of an existing @c x3t_tls_key_t slot.
     * @param key Native TLS key (may be X3T_TLS_INVALID_KEY).
     */
    explicit TlsKey(x3t_tls_key_t key) noexcept : key_(key) {}

    /**
     * @brief Destroys the TLS key slot if valid.
     * @note For cross-platform portability across POSIX (@c pthread_key_delete) and Windows
     *       (@c FlsFree), callers should clear TLS values or join worker threads before
     *       destroying a key registered with a non-null destructor callback.
     */
    ~TlsKey() noexcept {
        if (key_ != X3T_TLS_INVALID_KEY) {
            (void)x3t_tls_destroy(key_);
            key_ = X3T_TLS_INVALID_KEY;
        }
    }

    TlsKey(const TlsKey&) = delete;
    TlsKey& operator=(const TlsKey&) = delete;

    /**
     * @brief Move constructor transferring TLS slot ownership.
     */
    TlsKey(TlsKey&& other) noexcept : key_(other.key_) {
        other.key_ = X3T_TLS_INVALID_KEY;
    }

    /**
     * @brief Move assignment operator destroying any currently owned TLS key first.
     */
    TlsKey& operator=(TlsKey&& other) noexcept {
        if (this != &other) {
            if (key_ != X3T_TLS_INVALID_KEY) {
                (void)x3t_tls_destroy(key_);
            }
            key_ = other.key_;
            other.key_ = X3T_TLS_INVALID_KEY;
        }
        return *this;
    }

    /**
     * @brief Allocates a new OS thread-local storage key slot.
     * @param dtor Optional per-thread exit destructor callback (use @c X3T_CALLBACK on Windows
     *             for x86 calling convention compatibility). May be nullptr.
     * @return Valid TlsKey on success, or an invalid TlsKey if the OS is out of TLS slots.
     */
    [[nodiscard]] static TlsKey create(x3t_tls_destructor_fn_t dtor = nullptr) noexcept {
        x3t_tls_key_t key = X3T_TLS_INVALID_KEY;
        if (!x3t_tls_create(&key, dtor)) {
            return TlsKey{};
        }
        return TlsKey(key);
    }

    /**
     * @brief Checks whether this wrapper owns a valid TLS key slot.
     */
    [[nodiscard]] bool valid() const noexcept {
        return key_ != X3T_TLS_INVALID_KEY;
    }

    /**
     * @brief Boolean conversion equivalent to @ref valid().
     */
    [[nodiscard]] explicit operator bool() const noexcept {
        return valid();
    }

    /**
     * @brief Returns the underlying native @c x3t_tls_key_t value.
     */
    [[nodiscard]] x3t_tls_key_t native_handle() const noexcept {
        return key_;
    }

    /**
     * @brief Releases ownership of the underlying TLS key without destroying it.
     * @return Previously owned @c x3t_tls_key_t (or X3T_TLS_INVALID_KEY).
     */
    x3t_tls_key_t release() noexcept {
        x3t_tls_key_t k = key_;
        key_ = X3T_TLS_INVALID_KEY;
        return k;
    }

    /**
     * @brief Swaps handles with another TlsKey instance.
     */
    void swap(TlsKey& other) noexcept {
        std::swap(key_, other.key_);
    }

    /**
     * @brief Retrieves the calling thread's pointer value for this TLS key.
     * @return Thread-specific @c T* pointer, or nullptr if unset or key is invalid.
     */
    [[nodiscard]] T* get() const noexcept {
        if (key_ == X3T_TLS_INVALID_KEY) {
            return nullptr;
        }
        return static_cast<T*>(x3t_tls_get(key_));
    }

    /**
     * @brief Sets the calling thread's pointer value for this TLS key.
     * @param value Pointer to store for the calling thread (may be nullptr to clear).
     * @return true on success, false if the key is invalid or OS call failed.
     */
    bool set(T* value) const noexcept {
        if (key_ == X3T_TLS_INVALID_KEY) {
            return false;
        }
        return x3t_tls_set(key_, const_cast<const void*>(static_cast<const volatile void*>(value)));
    }

private:
    x3t_tls_key_t key_ = X3T_TLS_INVALID_KEY;
};

/* ========================================================================= */
/* ThreadPool                                                                */
/* ========================================================================= */

/**
 * @class ThreadPool
 * @brief Move-only RAII wrapper around @c x3t_thread_pool_t*.
 *
 * Shuts down cleanly on destruction, draining queued and in-flight tasks before
 * joining all worker threads. Supports both a zero-heap raw C callback fast path
 * and arbitrary C++17 callables/lambdas.
 */
class ThreadPool {
public:
    /**
     * @brief Constructs an empty (invalid) thread pool handle.
     */
    ThreadPool() noexcept = default;

    /**
     * @brief Adopts ownership of an existing @c x3t_thread_pool_t* handle.
     * @param handle Raw thread pool pointer (may be nullptr).
     */
    explicit ThreadPool(x3t_thread_pool_t* handle) noexcept : pool_(handle) {}

    /**
     * @brief Shuts down the thread pool, drains in-flight work, and frees resources.
     * @note Contract: Must NOT be destroyed from within a task executing on this pool.
     */
    ~ThreadPool() noexcept {
        if (pool_) {
            x3t_thread_pool_destroy(pool_);
            pool_ = nullptr;
        }
    }

    ThreadPool(const ThreadPool&) = delete;
    ThreadPool& operator=(const ThreadPool&) = delete;

    /**
     * @brief Move constructor transferring thread pool ownership.
     */
    ThreadPool(ThreadPool&& other) noexcept : pool_(other.pool_) {
        other.pool_ = nullptr;
    }

    /**
     * @brief Move assignment operator destroying any currently owned pool first.
     */
    ThreadPool& operator=(ThreadPool&& other) noexcept {
        if (this != &other) {
            if (pool_) {
                x3t_thread_pool_destroy(pool_);
            }
            pool_ = other.pool_;
            other.pool_ = nullptr;
        }
        return *this;
    }

    /**
     * @brief Creates a worker thread pool.
     * @param worker_count Number of worker threads (0 = auto-detect hardware concurrency).
     * @param queue_capacity Task queue capacity (0 = default 1024).
     * @param flags Configuration flags (e.g. X3T_THREAD_POOL_PIN_CORES).
     * @return Valid ThreadPool on success, or an invalid ThreadPool on error/OOM.
     */
    [[nodiscard]] static ThreadPool create(size_t worker_count = 0u,
                                           size_t queue_capacity = 0u,
                                           uint32_t flags = 0u) noexcept {
        return ThreadPool(x3t_thread_pool_create(worker_count, queue_capacity, flags));
    }

    /**
     * @brief Checks whether this wrapper owns a valid thread pool handle.
     */
    [[nodiscard]] bool valid() const noexcept {
        return pool_ != nullptr;
    }

    /**
     * @brief Boolean conversion equivalent to @ref valid().
     */
    [[nodiscard]] explicit operator bool() const noexcept {
        return valid();
    }

    /**
     * @brief Returns the underlying mutable C thread pool handle.
     */
    [[nodiscard]] x3t_thread_pool_t* native_handle() noexcept {
        return pool_;
    }

    /**
     * @brief Returns the underlying const C thread pool handle.
     */
    [[nodiscard]] const x3t_thread_pool_t* native_handle() const noexcept {
        return pool_;
    }

    /**
     * @brief Releases ownership of the underlying C handle without destroying it.
     * @return Previously owned @c x3t_thread_pool_t* pointer (may be nullptr).
     */
    x3t_thread_pool_t* release() noexcept {
        x3t_thread_pool_t* handle = pool_;
        pool_ = nullptr;
        return handle;
    }

    /**
     * @brief Swaps handles with another ThreadPool instance.
     */
    void swap(ThreadPool& other) noexcept {
        std::swap(pool_, other.pool_);
    }

    /**
     * @brief Submits a raw C task callback (zero-heap fast path).
     * @param fn Task function to execute (must not be nullptr).
     * @param arg User argument passed to @p fn.
     * @return true if enqueued, false if queue is full, shutting down, or arguments invalid.
     */
    bool submit(x3t_task_fn_t fn, void* arg) noexcept {
        if (!pool_ || !fn) {
            return false;
        }
        return x3t_thread_pool_submit(pool_, fn, arg);
    }

    /**
     * @brief Submits an arbitrary C++17 callable or lambda to the thread pool.
     *
     * Wraps @p fn via @c new(std::nothrow); deletes the wrapper automatically after execution,
     * or immediately if enqueueing fails (e.g. queue full or shutting down).
     *
     * @tparam Fn Nullary invocable type.
     * @param fn Callable to move or copy into the task queue.
     * @return true if enqueued, false on invalid pool, OOM, or full queue.
     */
    template <typename Fn,
              typename DecayedFn = std::decay_t<Fn>,
              typename = std::enable_if_t<std::is_invocable_v<DecayedFn&> || std::is_invocable_v<DecayedFn>>>
    bool submit(Fn&& fn) noexcept(std::is_nothrow_constructible_v<DecayedFn, Fn&&>) {
        if (!pool_) {
            return false;
        }
        if constexpr (std::is_pointer_v<DecayedFn>) {
            if (!fn) {
                return false;
            }
        }

        using TaskBox = detail::CallableTrampoline<DecayedFn>;

        TaskBox* box = new (std::nothrow) TaskBox(std::forward<Fn>(fn));
        if (!box) {
            return false;
        }

        if (!x3t_thread_pool_submit(pool_, &detail::x3t_cpp_callable_trampoline,
                                    static_cast<detail::CallableBox*>(box))) {
            delete box;
            return false;
        }
        return true;
    }

    /**
     * @brief Blocks until all queued and active tasks have completed.
     * @note Contract: Must NOT be called from within a task executing on this pool.
     */
    void wait_idle() noexcept {
        if (pool_) {
            x3t_thread_pool_wait_idle(pool_);
        }
    }

    /**
     * @brief Returns the number of worker threads in this pool (0 if invalid).
     */
    [[nodiscard]] size_t worker_count() const noexcept {
        return pool_ ? x3t_thread_pool_worker_count(pool_) : 0u;
    }

    /**
     * @brief Returns the number of queued tasks waiting to run (0 if invalid).
     */
    [[nodiscard]] size_t pending_tasks() const noexcept {
        return pool_ ? x3t_thread_pool_pending_tasks(pool_) : 0u;
    }

private:
    x3t_thread_pool_t* pool_ = nullptr;
};

} /* namespace x3t */

#endif /* X3T_CPP_THREAD_HPP */

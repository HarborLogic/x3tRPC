/**
 * @file x3t_spsc_queue.hpp
 * @brief Header-only C++17 RAII wrapper for x3t_spsc_queue (lock-free bounded SPSC queue).
 */

#ifndef X3T_CPP_SPSC_QUEUE_HPP
#define X3T_CPP_SPSC_QUEUE_HPP

#if (!defined(_MSVC_LANG) && __cplusplus < 201703L) || (defined(_MSVC_LANG) && _MSVC_LANG < 201703L)
#error "x3t C++ wrappers require C++17 or newer"
#endif

#if defined(_MSC_VER)
#  pragma warning(push)
#  pragma warning(disable : 4324) /* structure was padded due to alignment specifier */
#endif

#if defined(__has_include)
#  if __has_include("x3t_spsc_queue.h")
#    include "x3t_spsc_queue.h"
#  elif __has_include("../lib/x3tlib/x3t_spsc_queue.h")
#    include "../lib/x3tlib/x3t_spsc_queue.h"
#  else
#    include "x3t_spsc_queue.h"
#  endif
#else
#  include "x3t_spsc_queue.h"
#endif

#if defined(_MSC_VER)
#  pragma warning(pop)
#endif

#include <algorithm>
#include <cstddef>
#include <cstdint>
#include <limits>
#include <optional>
#include <type_traits>
#include <utility>

namespace x3t {

/**
 * @class SpscQueue
 * @brief Move-only RAII wrapper around @c x3t_spsc_queue_t* for lock-free @c T* pointer transport.
 *
 * Single-Producer Single-Consumer wait-free bounded queue. Only one thread may invoke
 * @ref push() / @ref push_batch(), and only one thread may invoke @ref pop() / @ref pop_batch().
 *
 * @tparam T Pointee type stored in the queue (defaults to @c void).
 */
template <typename T = void>
class SpscQueue {
    static_assert(!std::is_reference_v<T>, "SpscQueue element type T cannot be a reference");
    static_assert(!std::is_function_v<T>, "SpscQueue element type T cannot be a function type");

public:
    using value_type = T*; /**< Pointer element type stored by this queue. */

    /**
     * @brief Constructs an empty (invalid) SPSC queue handle.
     */
    SpscQueue() noexcept = default;

    /**
     * @brief Adopts ownership of an existing @c x3t_spsc_queue_t* handle.
     * @param handle Raw SPSC queue pointer (may be nullptr).
     */
    explicit SpscQueue(x3t_spsc_queue_t* handle) noexcept : q_(handle) {}

    /**
     * @brief Destroys the SPSC queue (frees heap memory only if dynamically allocated).
     */
    ~SpscQueue() noexcept {
        if (q_) {
            x3t_spsc_queue_destroy(q_);
            q_ = nullptr;
        }
    }

    SpscQueue(const SpscQueue&) = delete;
    SpscQueue& operator=(const SpscQueue&) = delete;

    /**
     * @brief Move constructor transferring queue ownership.
     */
    SpscQueue(SpscQueue&& other) noexcept : q_(other.q_) {
        other.q_ = nullptr;
    }

    /**
     * @brief Move assignment operator destroying any currently owned queue first.
     */
    SpscQueue& operator=(SpscQueue&& other) noexcept {
        if (this != &other) {
            if (q_) {
                x3t_spsc_queue_destroy(q_);
            }
            q_ = other.q_;
            other.q_ = nullptr;
        }
        return *this;
    }

    /* ===================================================================== */
    /* Static Factories                                                      */
    /* ===================================================================== */

    /**
     * @brief Creates a heap-allocated lock-free SPSC queue.
     * @param capacity Requested capacity (must be > 0; rounded up to power of 2 >= 2).
     * @return Valid SpscQueue on success, or an invalid SpscQueue on error/OOM.
     */
    [[nodiscard]] static SpscQueue create(size_t capacity) noexcept {
        if (capacity == 0u) {
            return SpscQueue{};
        }
        return SpscQueue(x3t_spsc_queue_create(capacity));
    }

    /**
     * @brief Formats a single pre-allocated static memory block into an SPSC queue.
     * @note @p memory should be aligned to @c alignof(x3t_spsc_queue_t) (64 bytes) or include
     *       up to @c X3T_CACHE_LINE_SIZE - 1 extra bytes for alignment padding, and must
     *       outlive the returned SpscQueue instance.
     * @param memory Pointer to pre-allocated continuous memory block.
     * @param memory_size Size of @p memory in bytes.
     * @return Valid SpscQueue on success, or an invalid SpscQueue if memory is invalid or too small.
     */
    [[nodiscard]] static SpscQueue create_static(void* memory, size_t memory_size) noexcept {
        if (!memory) {
            return SpscQueue{};
        }
        return SpscQueue(x3t_spsc_queue_create_static(memory, memory_size));
    }

    /**
     * @brief Initializes an SPSC queue using caller-owned control struct and pointer array.
     * @note Both @p q and @p buffer must outlive the returned SpscQueue instance.
     * @param q Caller-owned @c x3t_spsc_queue_t state storage.
     * @param buffer Pre-allocated array of @c void* pointers.
     * @param capacity Number of entries in @p buffer (must be a power of 2 >= 2).
     * @return Valid SpscQueue on success, or an invalid SpscQueue on invalid arguments.
     */
    [[nodiscard]] static SpscQueue init_external(x3t_spsc_queue_t& q,
                                                 void** buffer,
                                                 size_t capacity) noexcept {
        if (!buffer || capacity < 2u || (capacity & (capacity - 1u)) != 0u) {
            return SpscQueue{};
        }
        return SpscQueue(x3t_spsc_queue_init(&q, buffer, capacity));
    }

    /**
     * @brief Calculates the static memory size required for @ref create_static(),
     *        including @c X3T_CACHE_LINE_SIZE bytes of alignment margin.
     * @param capacity Desired capacity (power of 2 >= 2).
     * @return Required byte size (@c sizeof(x3t_spsc_queue_t) + @c X3T_CACHE_LINE_SIZE + @p capacity * sizeof(void*)),
     *         or 0 on overflow.
     */
    [[nodiscard]] static constexpr size_t calc_static_size(size_t capacity) noexcept {
        constexpr size_t kOverhead = sizeof(x3t_spsc_queue_t) + static_cast<size_t>(X3T_CACHE_LINE_SIZE);
        if (capacity > ((std::numeric_limits<size_t>::max)() - kOverhead) / sizeof(void*)) {
            return 0u;
        }
        return kOverhead + capacity * sizeof(void*);
    }

    /* ===================================================================== */
    /* Accessors & Handle Management                                         */
    /* ===================================================================== */

    /**
     * @brief Checks whether this wrapper owns a valid SPSC queue handle.
     */
    [[nodiscard]] bool valid() const noexcept {
        return q_ != nullptr;
    }

    /**
     * @brief Boolean conversion equivalent to @ref valid().
     */
    [[nodiscard]] explicit operator bool() const noexcept {
        return valid();
    }

    /**
     * @brief Returns the underlying mutable C SPSC queue handle.
     */
    [[nodiscard]] x3t_spsc_queue_t* native_handle() noexcept {
        return q_;
    }

    /**
     * @brief Returns the underlying const C SPSC queue handle.
     */
    [[nodiscard]] const x3t_spsc_queue_t* native_handle() const noexcept {
        return q_;
    }

    /**
     * @brief Releases ownership of the underlying C handle without destroying it.
     * @return Previously owned @c x3t_spsc_queue_t* pointer (may be nullptr).
     */
    x3t_spsc_queue_t* release() noexcept {
        x3t_spsc_queue_t* handle = q_;
        q_ = nullptr;
        return handle;
    }

    /**
     * @brief Swaps handles with another SpscQueue instance.
     */
    void swap(SpscQueue& other) noexcept {
        std::swap(q_, other.q_);
    }

    /* ===================================================================== */
    /* Producer / Consumer Operations                                        */
    /* ===================================================================== */

    /**
     * @brief Enqueues a single non-null pointer item (Producer thread only).
     * @param item Non-null pointer to enqueue.
     * @return true if enqueued, false if queue is full, invalid, or @p item is nullptr.
     */
    bool push(T* item) noexcept {
        if (!q_ || !item) {
            return false;
        }
        return x3t_spsc_queue_push(q_, to_raw(item));
    }

    /**
     * @brief Dequeues a single pointer item (Consumer thread only).
     * @return Popped pointer wrapped in @c std::optional<T*>, or @c std::nullopt if empty or invalid.
     */
    std::optional<T*> pop() noexcept {
        if (!q_) {
            return std::nullopt;
        }
        void* raw = nullptr;
        if (!x3t_spsc_queue_pop(q_, &raw)) {
            return std::nullopt;
        }
        return from_raw(raw);
    }

    /**
     * @brief Dequeues a single pointer item into an output reference (Consumer thread only).
     * @param out Receives the dequeued pointer when this method returns true.
     * @return true if an item was dequeued, false if queue is empty or invalid.
     */
    bool pop(T*& out) noexcept {
        if (!q_) {
            return false;
        }
        void* raw = nullptr;
        if (!x3t_spsc_queue_pop(q_, &raw)) {
            return false;
        }
        out = from_raw(raw);
        return true;
    }

    /**
     * @brief Enqueues a batch of pointers (Producer thread only).
     * @param items Array of pointers to enqueue.
     * @param count Number of pointers in @p items.
     * @return Number of pointers actually enqueued.
     */
    size_t push_batch(T* const* items, size_t count) noexcept {
        if (!q_ || !items || count == 0u) {
            return 0u;
        }
        if constexpr (std::is_same_v<T, void>) {
            return x3t_spsc_queue_push_batch(q_, items, count);
        } else {
            constexpr size_t kChunk = 64u;
            size_t pushed = 0u;
            while (pushed < count) {
                void* tmp[kChunk];
                const size_t remaining = count - pushed;
                const size_t batch = (std::min)(remaining, kChunk);
                for (size_t i = 0u; i < batch; ++i) {
                    tmp[i] = to_raw(items[pushed + i]);
                }
                const size_t n = x3t_spsc_queue_push_batch(q_, tmp, batch);
                pushed += n;
                if (n < batch) {
                    break;
                }
            }
            return pushed;
        }
    }

    /**
     * @brief Dequeues a batch of pointers (Consumer thread only).
     * @param out Destination array to receive dequeued pointers.
     * @param max_count Maximum number of pointers to dequeue.
     * @return Number of pointers actually dequeued.
     */
    size_t pop_batch(T** out, size_t max_count) noexcept {
        if (!q_ || !out || max_count == 0u) {
            return 0u;
        }
        if constexpr (std::is_same_v<T, void>) {
            return x3t_spsc_queue_pop_batch(q_, out, max_count);
        } else {
            constexpr size_t kChunk = 64u;
            size_t popped = 0u;
            while (popped < max_count) {
                void* tmp[kChunk];
                const size_t remaining = max_count - popped;
                const size_t batch = (std::min)(remaining, kChunk);
                const size_t n = x3t_spsc_queue_pop_batch(q_, tmp, batch);
                for (size_t i = 0u; i < n; ++i) {
                    out[popped + i] = from_raw(tmp[i]);
                }
                popped += n;
                if (n < batch) {
                    break;
                }
            }
            return popped;
        }
    }

    /* ===================================================================== */
    /* Capacity & Status Queries                                             */
    /* ===================================================================== */

    /**
     * @brief Returns the approximate number of items currently queued (0 if invalid).
     */
    [[nodiscard]] size_t count() const noexcept {
        return q_ ? x3t_spsc_queue_count(q_) : 0u;
    }

    /**
     * @brief Returns the total capacity of the queue (0 if invalid).
     */
    [[nodiscard]] size_t capacity() const noexcept {
        return q_ ? x3t_spsc_queue_capacity(q_) : 0u;
    }

    /**
     * @brief Checks whether the queue is currently empty (returns true if invalid).
     */
    [[nodiscard]] bool empty() const noexcept {
        return q_ ? x3t_spsc_queue_is_empty(q_) : true;
    }

    /**
     * @brief Checks whether the queue is currently full (returns false if invalid).
     */
    [[nodiscard]] bool full() const noexcept {
        return q_ ? x3t_spsc_queue_is_full(q_) : false;
    }

private:
    static void* to_raw(T* ptr) noexcept {
        return const_cast<void*>(static_cast<const volatile void*>(ptr));
    }

    static T* from_raw(void* ptr) noexcept {
        return static_cast<T*>(ptr);
    }

    x3t_spsc_queue_t* q_ = nullptr;
};

} /* namespace x3t */

#endif /* X3T_CPP_SPSC_QUEUE_HPP */

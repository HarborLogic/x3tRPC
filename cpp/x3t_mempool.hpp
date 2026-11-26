/**
 * @file x3t_mempool.hpp
 * @brief Header-only C++17 RAII wrapper for x3t_mempool (O(1) fixed-size chunk memory pool).
 */

#ifndef X3T_CPP_MEMPOOL_HPP
#define X3T_CPP_MEMPOOL_HPP

#if (!defined(_MSVC_LANG) && __cplusplus < 201703L) || (defined(_MSVC_LANG) && _MSVC_LANG < 201703L)
#error "x3t C++ wrappers require C++17 or newer"
#endif

#if defined(__has_include)
#  if __has_include("x3t_mempool.h")
#    include "x3t_mempool.h"
#  elif __has_include("../lib/x3tlib/x3t_mempool.h")
#    include "../lib/x3tlib/x3t_mempool.h"
#  else
#    include "x3t_mempool.h"
#  endif
#else
#  include "x3t_mempool.h"
#endif

#include <algorithm>
#include <cassert>
#include <cstddef>
#include <cstdint>
#include <memory>
#include <new>
#include <type_traits>
#include <utility>

namespace x3t {

/**
 * @class MemPool
 * @brief Move-only RAII wrapper around @c x3t_mempool_t* with typed smart pointer allocation.
 *
 * Provides deterministic cleanup of dynamic or static fixed-size slab pools as well as
 * zero-overhead @c std::unique_ptr smart pointers (@ref RawPtr and @ref UniquePtr) backed
 * by the pool's O(1) allocator.
 */
class MemPool {
public:
    /**
     * @struct RawDeleter
     * @brief Custom deleter returning raw chunk pointers back to their owning @c x3t_mempool_t.
     * @note Stores the underlying @c x3t_mempool_t* handle, so moving the parent MemPool object
     *       does not invalidate live RawPtr instances. The pool must still outlive all chunks.
     */
    struct RawDeleter {
        x3t_mempool_t* pool = nullptr; /**< Owning pool handle. */

        void operator()(void* ptr) const noexcept {
            if (pool && ptr) {
                x3t_mempool_free(pool, ptr);
            }
        }
    };

    /**
     * @typedef RawPtr
     * @brief RAII smart pointer owning a raw chunk allocated from a MemPool.
     */
    using RawPtr = std::unique_ptr<void, RawDeleter>;

    /**
     * @struct ObjectDeleter
     * @brief Custom deleter invoking @c ~T() and returning the chunk to its owning @c x3t_mempool_t.
     * @tparam T Constructed object type stored inside the chunk.
     * @note Stores the underlying @c x3t_mempool_t* handle, so moving the parent MemPool object
     *       does not invalidate live UniquePtr instances. The pool must still outlive all objects.
     */
    template <typename T>
    struct ObjectDeleter {
        x3t_mempool_t* pool = nullptr; /**< Owning pool handle. */

        void operator()(T* ptr) const noexcept {
            if (ptr) {
                ptr->~T();
                if (pool) {
                    x3t_mempool_free(pool, ptr);
                }
            }
        }
    };

    /**
     * @typedef UniquePtr
     * @brief RAII smart pointer owning an object placement-constructed in a MemPool chunk.
     * @tparam T Object type stored in the chunk.
     */
    template <typename T>
    using UniquePtr = std::unique_ptr<T, ObjectDeleter<T>>;

    /**
     * @brief Constructs an empty (invalid) memory pool handle.
     */
    MemPool() noexcept = default;

    /**
     * @brief Adopts ownership of an existing @c x3t_mempool_t* handle.
     * @param handle Raw memory pool pointer (may be nullptr).
     */
    explicit MemPool(x3t_mempool_t* handle) noexcept : pool_(handle) {}

    /**
     * @brief Destroys the memory pool (and releases heap memory if dynamically allocated).
     */
    ~MemPool() noexcept {
        if (pool_) {
            x3t_mempool_destroy(pool_);
            pool_ = nullptr;
        }
    }

    MemPool(const MemPool&) = delete;
    MemPool& operator=(const MemPool&) = delete;

    /**
     * @brief Move constructor transferring memory pool ownership.
     */
    MemPool(MemPool&& other) noexcept : pool_(other.pool_) {
        other.pool_ = nullptr;
    }

    /**
     * @brief Move assignment operator destroying any currently owned pool first.
     */
    MemPool& operator=(MemPool&& other) noexcept {
        if (this != &other) {
            if (pool_) {
                x3t_mempool_destroy(pool_);
            }
            pool_ = other.pool_;
            other.pool_ = nullptr;
        }
        return *this;
    }

    /* ===================================================================== */
    /* Static Factories                                                      */
    /* ===================================================================== */

    /**
     * @brief Minimum required byte alignment for static buffers passed to @ref create_static().
     *
     * Matches @c x3t_mempool.c across all supported compilers (at least 16 bytes,
     * @c alignof(std::max_align_t), and @c alignof(x3t_mempool_t)), preventing
     * alignment rejections under MSVC where C++ @c alignof(std::max_align_t) is 8.
     */
    static constexpr size_t kStaticBufferAlignment =
        (std::max)((std::max)(size_t{16u}, alignof(std::max_align_t)), alignof(x3t_mempool_t));

    /**
     * @brief Creates and heap-allocates a fixed-size chunk memory pool.
     * @param chunk_size Usable size of each chunk in bytes (must be > 0).
     * @param chunk_count Total number of chunks to pre-allocate (must be > 0).
     * @param flags Bitwise OR of pool flags (e.g. X3T_MEMPOOL_THREAD_SAFE, X3T_MEMPOOL_CACHE_ALIGNED).
     * @return Valid MemPool on success, or an invalid MemPool on error/OOM.
     */
    [[nodiscard]] static MemPool create(size_t chunk_size,
                                        size_t chunk_count,
                                        uint32_t flags = X3T_MEMPOOL_CACHE_ALIGNED) noexcept {
        return MemPool(x3t_mempool_create(chunk_size, chunk_count, flags));
    }

    /**
     * @brief Creates a memory pool inside a caller-provided static memory buffer (zero heap).
     * @note @p memory must be aligned to at least @ref kStaticBufferAlignment (at least 16 bytes
     *       and @c alignof(std::max_align_t), e.g. @c alignas(x3t::MemPool::kStaticBufferAlignment)
     *       or @c alignas(16)) to satisfy @c x3t_mempool_create_static() across all toolchains
     *       (including MSVC), and must outlive this MemPool.
     * @param memory Pointer to pre-allocated continuous memory block.
     * @param memory_size Total size of @p memory in bytes.
     * @param chunk_size Usable size of each chunk in bytes (must be > 0).
     * @param flags Bitwise OR of pool flags.
     * @return Valid MemPool on success, or an invalid MemPool if arguments are invalid or too small.
     */
    [[nodiscard]] static MemPool create_static(void* memory,
                                               size_t memory_size,
                                               size_t chunk_size,
                                               uint32_t flags = X3T_MEMPOOL_CACHE_ALIGNED) noexcept {
        if (!memory) {
            return MemPool{};
        }
        return MemPool(x3t_mempool_create_static(memory, memory_size, chunk_size, flags));
    }

    /**
     * @brief Calculates the exact byte size required for @ref create_static().
     * @param chunk_size Usable size of each chunk in bytes.
     * @param chunk_count Desired number of chunks.
     * @param flags Configuration flags.
     * @return Total required byte size, or 0 on invalid arguments or overflow.
     */
    [[nodiscard]] static size_t calc_static_size(size_t chunk_size,
                                                 size_t chunk_count,
                                                 uint32_t flags = X3T_MEMPOOL_CACHE_ALIGNED) noexcept {
        return x3t_mempool_calc_mem_size(chunk_size, chunk_count, flags);
    }

    /* ===================================================================== */
    /* Accessors & Handle Management                                         */
    /* ===================================================================== */

    /**
     * @brief Checks whether this wrapper owns a valid memory pool handle.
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
     * @brief Returns the underlying mutable C memory pool handle.
     */
    [[nodiscard]] x3t_mempool_t* native_handle() noexcept {
        return pool_;
    }

    /**
     * @brief Returns the underlying const C memory pool handle.
     */
    [[nodiscard]] const x3t_mempool_t* native_handle() const noexcept {
        return pool_;
    }

    /**
     * @brief Releases ownership of the underlying C handle without destroying it.
     * @return Previously owned @c x3t_mempool_t* pointer (may be nullptr).
     */
    x3t_mempool_t* release() noexcept {
        x3t_mempool_t* handle = pool_;
        pool_ = nullptr;
        return handle;
    }

    /**
     * @brief Swaps handles with another MemPool instance.
     */
    void swap(MemPool& other) noexcept {
        std::swap(pool_, other.pool_);
    }

    /* ===================================================================== */
    /* Allocation, Deallocation & Queries                                    */
    /* ===================================================================== */

    /**
     * @brief Allocates one raw chunk from the pool in O(1) time.
     * @return Pointer to allocated chunk, or nullptr if pool is exhausted or invalid.
     */
    [[nodiscard]] void* alloc() noexcept {
        if (!pool_) {
            return nullptr;
        }
        return x3t_mempool_alloc(pool_);
    }

    /**
     * @brief Returns a previously allocated chunk back to the pool in O(1) time.
     * @param ptr Pointer returned by @ref alloc() (nullptr is a safe no-op).
     */
    void free(void* ptr) noexcept {
        if (pool_ && ptr) {
            x3t_mempool_free(pool_, ptr);
        }
    }

    /**
     * @brief Returns the number of currently available (free) chunks (0 if invalid).
     */
    [[nodiscard]] size_t available() const noexcept {
        return pool_ ? x3t_mempool_available(pool_) : 0u;
    }

    /**
     * @brief Returns the total chunk capacity of the pool (0 if invalid).
     */
    [[nodiscard]] size_t capacity() const noexcept {
        return pool_ ? x3t_mempool_capacity(pool_) : 0u;
    }

    /**
     * @brief Returns the usable chunk size in bytes (0 if invalid).
     */
    [[nodiscard]] size_t chunk_size() const noexcept {
        return pool_ ? x3t_mempool_chunk_size(pool_) : 0u;
    }

    /**
     * @brief Checks whether a pointer belongs to this memory pool.
     * @param ptr Pointer to test (nullptr returns false).
     * @return true if @p ptr is a valid chunk address in this pool, false otherwise.
     */
    [[nodiscard]] bool owns(const void* ptr) const noexcept {
        if (!pool_ || !ptr) {
            return false;
        }
        return x3t_mempool_owns(pool_, ptr);
    }

    /* ===================================================================== */
    /* RAII Smart Pointer Allocation                                         */
    /* ===================================================================== */

    /**
     * @brief Allocates one raw chunk managed by an RAII @ref RawPtr.
     * @return Valid RawPtr on success, or an empty RawPtr if exhausted or invalid.
     */
    [[nodiscard]] RawPtr alloc_unique() noexcept {
        return RawPtr(alloc(), RawDeleter{pool_});
    }

    /**
     * @brief Allocates a chunk and placement-constructs an object of type @p T.
     *
     * Verifies both @c chunk_size() >= sizeof(T) and chunk alignment >= @c alignof(T).
     * If @p T's constructor throws an exception (when exceptions are enabled), the raw
     * chunk is automatically returned to the pool before unwinding without leaking.
     *
     * @tparam T Object type to construct (must not be an array type).
     * @tparam Args Constructor argument types forwarded to @p T.
     * @param args Constructor arguments forwarded to @p T.
     * @return Valid @c UniquePtr<T> on success, or an empty @c UniquePtr<T> if the pool
     *         is invalid, exhausted, or incompatible with @p T's size/alignment.
     */
    template <typename T, typename... Args>
    [[nodiscard]] UniquePtr<T> make_unique(Args&&... args) noexcept(std::is_nothrow_constructible_v<T, Args...>) {
        static_assert(!std::is_array_v<T>, "MemPool::make_unique does not support array types");

        if (!pool_) {
            return UniquePtr<T>(nullptr, ObjectDeleter<T>{nullptr});
        }

        const size_t pool_align = guaranteed_chunk_alignment();
        assert(chunk_size() >= sizeof(T) && "MemPool chunk_size is smaller than sizeof(T)");
        assert(pool_align >= alignof(T) && "MemPool chunk alignment is insufficient for alignof(T)");
        if (chunk_size() < sizeof(T) || pool_align < alignof(T)) {
            return UniquePtr<T>(nullptr, ObjectDeleter<T>{pool_});
        }

        RawPtr raw = alloc_unique();
        if (!raw) {
            return UniquePtr<T>(nullptr, ObjectDeleter<T>{pool_});
        }

        assert((reinterpret_cast<uintptr_t>(raw.get()) % alignof(T)) == 0u &&
               "Allocated MemPool chunk does not satisfy alignof(T)");

        T* obj = ::new (raw.get()) T(std::forward<Args>(args)...);
        (void)raw.release();
        return UniquePtr<T>(obj, ObjectDeleter<T>{pool_});
    }

private:
    size_t guaranteed_chunk_alignment() const noexcept {
        constexpr size_t default_align = (std::max)(alignof(std::max_align_t), sizeof(void*));
        constexpr size_t cache_align = (std::max)(default_align, size_t{64u});
        return (pool_->flags & X3T_MEMPOOL_CACHE_ALIGNED) ? cache_align : default_align;
    }

    x3t_mempool_t* pool_ = nullptr;
};

} /* namespace x3t */

#endif /* X3T_CPP_MEMPOOL_HPP */

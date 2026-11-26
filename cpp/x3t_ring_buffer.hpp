/**
 * @file x3t_ring_buffer.hpp
 * @brief Header-only C++17 RAII wrapper for x3t_rb (contiguous circular byte ring buffer).
 */

#ifndef X3T_CPP_RING_BUFFER_HPP
#define X3T_CPP_RING_BUFFER_HPP

#if (!defined(_MSVC_LANG) && __cplusplus < 201703L) || (defined(_MSVC_LANG) && _MSVC_LANG < 201703L)
#error "x3t C++ wrappers require C++17 or newer"
#endif

#if defined(__has_include)
#  if __has_include("x3t_rb.h")
#    include "x3t_rb.h"
#  elif __has_include("../lib/x3tlib/x3t_rb.h")
#    include "../lib/x3tlib/x3t_rb.h"
#  else
#    include "x3t_rb.h"
#  endif
#else
#  include "x3t_rb.h"
#endif

#include <array>
#include <cstddef>
#include <cstdint>
#include <limits>
#include <optional>
#include <type_traits>
#include <utility>

namespace x3t {

/**
 * @class RingBuffer
 * @brief Move-only RAII wrapper around @c x3t_rb_t*.
 *
 * Supports dynamic heap allocation, single-block static formatting, and external
 * struct+buffer initialization with deterministic zero-overhead cleanup.
 */
class RingBuffer {
public:
    /**
     * @struct ReadSlice
     * @brief Contiguous readable byte slice returned by scatter-gather read queries.
     */
    struct ReadSlice {
        const uint8_t* data = nullptr; /**< Pointer to readable bytes (nullptr if empty). */
        size_t         size = 0u;      /**< Length of readable slice in bytes. */
    };

    /**
     * @struct WriteSlice
     * @brief Contiguous writable byte slice returned by scatter-gather write queries.
     */
    struct WriteSlice {
        uint8_t* data = nullptr; /**< Pointer to writable space (nullptr if full). */
        size_t   size = 0u;      /**< Length of writable slice in bytes. */
    };

    /**
     * @brief Constructs an empty (invalid) ring buffer handle.
     */
    RingBuffer() noexcept = default;

    /**
     * @brief Adopts ownership of an existing @c x3t_rb_t* handle.
     * @param handle Raw ring buffer pointer (may be nullptr).
     */
    explicit RingBuffer(x3t_rb_t* handle) noexcept : rb_(handle) {}

    /**
     * @brief Destroys the ring buffer, freeing heap memory if dynamically allocated.
     */
    ~RingBuffer() noexcept {
        if (rb_) {
            x3t_rb_destroy(rb_);
            rb_ = nullptr;
        }
    }

    RingBuffer(const RingBuffer&) = delete;
    RingBuffer& operator=(const RingBuffer&) = delete;

    /**
     * @brief Move constructor transferring ring buffer ownership.
     */
    RingBuffer(RingBuffer&& other) noexcept : rb_(other.rb_) {
        other.rb_ = nullptr;
    }

    /**
     * @brief Move assignment operator destroying any currently owned buffer first.
     */
    RingBuffer& operator=(RingBuffer&& other) noexcept {
        if (this != &other) {
            if (rb_) {
                x3t_rb_destroy(rb_);
            }
            rb_ = other.rb_;
            other.rb_ = nullptr;
        }
        return *this;
    }

    /* ===================================================================== */
    /* Static Factories                                                      */
    /* ===================================================================== */

    /**
     * @brief Creates and heap-allocates a new ring buffer.
     * @param capacity Maximum capacity in bytes (must be > 0).
     * @return Valid RingBuffer on success, or an invalid RingBuffer on error/OOM.
     */
    [[nodiscard]] static RingBuffer create(size_t capacity) noexcept {
        return RingBuffer(x3t_rb_create(capacity));
    }

    /**
     * @brief Formats a single pre-allocated static memory block into a ring buffer.
     * @note The caller must ensure @p memory is aligned to @c alignof(x3t_rb_t) and
     *       outlives the returned RingBuffer instance.
     * @param memory Pointer to pre-allocated continuous memory block.
     * @param memory_size Total size of @p memory in bytes (must be > sizeof(x3t_rb_t)).
     * @return Valid RingBuffer on success, or an invalid RingBuffer on invalid arguments.
     */
    [[nodiscard]] static RingBuffer create_static(void* memory, size_t memory_size) noexcept {
        if (!memory) {
            return RingBuffer{};
        }
        return RingBuffer(x3t_rb_create_static(memory, memory_size));
    }

    /**
     * @brief Initializes a ring buffer using caller-owned control struct and byte buffer.
     * @note Both @p storage and @p buffer must outlive the returned RingBuffer instance.
     * @param storage Caller-owned @c x3t_rb_t state storage.
     * @param buffer Pointer to pre-allocated byte storage.
     * @param capacity Capacity of @p buffer in bytes (must be > 0).
     * @return Valid RingBuffer on success, or an invalid RingBuffer on invalid arguments.
     */
    [[nodiscard]] static RingBuffer init_external(x3t_rb_t& storage, void* buffer, size_t capacity) noexcept {
        if (!buffer || capacity == 0u) {
            return RingBuffer{};
        }
        return RingBuffer(x3t_rb_init(&storage, buffer, capacity));
    }

    /**
     * @brief Calculates the exact static memory size required for @ref create_static().
     * @param capacity Desired buffer capacity in bytes.
     * @return Total required bytes (@c sizeof(x3t_rb_t) + @p capacity), or 0 on overflow.
     */
    [[nodiscard]] static constexpr size_t calc_static_size(size_t capacity) noexcept {
        return (capacity > (std::numeric_limits<size_t>::max)() - sizeof(x3t_rb_t))
                   ? 0u
                   : (sizeof(x3t_rb_t) + capacity);
    }

    /* ===================================================================== */
    /* Accessors & Handle Management                                         */
    /* ===================================================================== */

    /**
     * @brief Checks whether this wrapper owns a valid ring buffer handle.
     */
    [[nodiscard]] bool valid() const noexcept {
        return rb_ != nullptr;
    }

    /**
     * @brief Boolean conversion equivalent to @ref valid().
     */
    [[nodiscard]] explicit operator bool() const noexcept {
        return valid();
    }

    /**
     * @brief Returns the underlying mutable C ring buffer handle.
     */
    [[nodiscard]] x3t_rb_t* native_handle() noexcept {
        return rb_;
    }

    /**
     * @brief Returns the underlying const C ring buffer handle.
     */
    [[nodiscard]] const x3t_rb_t* native_handle() const noexcept {
        return rb_;
    }

    /**
     * @brief Releases ownership of the underlying C handle without destroying it.
     * @return Previously owned @c x3t_rb_t* pointer (may be nullptr).
     */
    x3t_rb_t* release() noexcept {
        x3t_rb_t* handle = rb_;
        rb_ = nullptr;
        return handle;
    }

    /**
     * @brief Swaps handles with another RingBuffer instance.
     */
    void swap(RingBuffer& other) noexcept {
        std::swap(rb_, other.rb_);
    }

    /**
     * @brief Returns the total capacity of the ring buffer in bytes (0 if invalid).
     */
    [[nodiscard]] size_t capacity() const noexcept {
        return rb_ ? x3t_rb_capacity(rb_) : 0u;
    }

    /**
     * @brief Returns the number of unread bytes currently stored (0 if invalid).
     */
    [[nodiscard]] size_t available_read() const noexcept {
        return rb_ ? x3t_rb_available_read(rb_) : 0u;
    }

    /**
     * @brief Returns the remaining free byte space available for writing (0 if invalid).
     */
    [[nodiscard]] size_t available_write() const noexcept {
        return rb_ ? x3t_rb_available_write(rb_) : 0u;
    }

    /**
     * @brief Returns true if no unread bytes are present (also true if invalid).
     */
    [[nodiscard]] bool empty() const noexcept {
        return available_read() == 0u;
    }

    /**
     * @brief Returns true if the buffer is valid and has no free write space.
     */
    [[nodiscard]] bool full() const noexcept {
        return rb_ ? (x3t_rb_available_write(rb_) == 0u) : false;
    }

    /* ===================================================================== */
    /* Byte Stream Operations                                                */
    /* ===================================================================== */

    /**
     * @brief Resets buffer read/write positions to empty without freeing storage.
     */
    void reset() noexcept {
        if (rb_) {
            x3t_rb_reset(rb_);
        }
    }

    /**
     * @brief Writes up to @p len bytes into the ring buffer.
     * @param src Pointer to source bytes.
     * @param len Number of bytes to write.
     * @return Number of bytes actually written.
     */
    size_t write(const void* src, size_t len) noexcept {
        if (!rb_ || !src || len == 0u) {
            return 0u;
        }
        return x3t_rb_write(rb_, src, len);
    }

    /**
     * @brief Reads and consumes up to @p len bytes from the ring buffer.
     * @param dst Pointer to destination buffer.
     * @param len Number of bytes to read.
     * @return Number of bytes actually read and consumed.
     */
    size_t read(void* dst, size_t len) noexcept {
        if (!rb_ || !dst || len == 0u) {
            return 0u;
        }
        return x3t_rb_read(rb_, dst, len);
    }

    /**
     * @brief Copies up to @p len bytes from the ring buffer without consuming them.
     * @param dst Pointer to destination buffer.
     * @param len Number of bytes to inspect.
     * @return Number of bytes copied to @p dst.
     */
    size_t peek(void* dst, size_t len) const noexcept {
        if (!rb_ || !dst || len == 0u) {
            return 0u;
        }
        return x3t_rb_peek(rb_, dst, len);
    }

    /**
     * @brief Discards up to @p len unread bytes without copying.
     * @param len Number of bytes to advance/consume.
     * @return Number of bytes actually advanced.
     */
    size_t advance_read(size_t len) noexcept {
        if (!rb_ || len == 0u) {
            return 0u;
        }
        return x3t_rb_advance_read(rb_, len);
    }

    /* ===================================================================== */
    /* Zero-Copy Direct Pointer & Scatter-Gather Slicing Operations          */
    /* ===================================================================== */

    /**
     * @brief Obtains a direct pointer to the first contiguous writable segment.
     * @param out_contig Receives the number of contiguous writable bytes.
     * @return Pointer to writable memory, or nullptr if full or invalid.
     */
    [[nodiscard]] uint8_t* write_ptr(size_t& out_contig) noexcept {
        if (!rb_) {
            out_contig = 0u;
            return nullptr;
        }
        return x3t_rb_write_ptr(rb_, &out_contig);
    }

    /**
     * @brief Commits bytes directly written via @ref write_ptr().
     * @param len Number of bytes written (must be <= contiguous length returned by write_ptr).
     */
    void commit_write(size_t len) noexcept {
        if (rb_ && len > 0u) {
            x3t_rb_commit_write(rb_, len);
        }
    }

    /**
     * @brief Obtains a direct pointer to the first contiguous readable segment.
     * @param out_contig Receives the number of contiguous readable bytes.
     * @return Pointer to readable memory, or nullptr if empty or invalid.
     */
    [[nodiscard]] const uint8_t* read_ptr(size_t& out_contig) const noexcept {
        if (!rb_) {
            out_contig = 0u;
            return nullptr;
        }
        return x3t_rb_read_ptr(rb_, &out_contig);
    }

    /**
     * @brief Commits/consumes bytes read directly via @ref read_ptr().
     * @param len Number of bytes consumed.
     */
    void commit_read(size_t len) noexcept {
        if (rb_ && len > 0u) {
            x3t_rb_commit_read(rb_, len);
        }
    }

    /**
     * @brief Obtains up to two contiguous readable slices for scatter-gather I/O.
     * @param out Output array of 2 ReadSlice descriptors.
     * @return Total readable bytes (@c out[0].size + @c out[1].size).
     */
    size_t read_slices(ReadSlice out[2]) const noexcept {
        if (!out) {
            return 0u;
        }
        if (!rb_) {
            out[0] = {nullptr, 0u};
            out[1] = {nullptr, 0u};
            return 0u;
        }
        return x3t_rb_read_slices(rb_, &out[0].data, &out[0].size, &out[1].data, &out[1].size);
    }

    /**
     * @brief Obtains up to two contiguous readable slices into a @c std::array.
     * @param out Output array receiving the two readable slices.
     * @return Total readable bytes.
     */
    size_t read_slices(std::array<ReadSlice, 2>& out) const noexcept {
        return read_slices(out.data());
    }

    /**
     * @brief Returns both contiguous readable slices by value (supports C++17 structured bindings).
     * @return Pair of ReadSlice descriptors in a @c std::array.
     */
    [[nodiscard]] std::array<ReadSlice, 2> read_slices() const noexcept {
        std::array<ReadSlice, 2> slices{};
        (void)read_slices(slices);
        return slices;
    }

    /**
     * @brief Obtains up to two contiguous readable slices via direct output references.
     * @param p1 Output pointer to first readable slice (or nullptr if empty).
     * @param len1 Output length of first readable slice.
     * @param p2 Output pointer to second readable slice (or nullptr if no wrap-around).
     * @param len2 Output length of second readable slice.
     * @return Total readable bytes (@p len1 + @p len2).
     */
    size_t read_slices(const uint8_t*& p1, size_t& len1, const uint8_t*& p2, size_t& len2) const noexcept {
        if (!rb_) {
            p1 = nullptr;
            len1 = 0u;
            p2 = nullptr;
            len2 = 0u;
            return 0u;
        }
        return x3t_rb_read_slices(rb_, &p1, &len1, &p2, &len2);
    }

    /**
     * @brief Obtains up to two contiguous writable slices for scatter-gather I/O.
     * @param out Output array of 2 WriteSlice descriptors.
     * @return Total writable bytes (@c out[0].size + @c out[1].size).
     */
    size_t write_slices(WriteSlice out[2]) noexcept {
        if (!out) {
            return 0u;
        }
        if (!rb_) {
            out[0] = {nullptr, 0u};
            out[1] = {nullptr, 0u};
            return 0u;
        }
        return x3t_rb_write_slices(rb_, &out[0].data, &out[0].size, &out[1].data, &out[1].size);
    }

    /**
     * @brief Obtains up to two contiguous writable slices into a @c std::array.
     * @param out Output array receiving the two writable slices.
     * @return Total writable bytes.
     */
    size_t write_slices(std::array<WriteSlice, 2>& out) noexcept {
        return write_slices(out.data());
    }

    /**
     * @brief Returns both contiguous writable slices by value (supports C++17 structured bindings).
     * @return Pair of WriteSlice descriptors in a @c std::array.
     */
    [[nodiscard]] std::array<WriteSlice, 2> write_slices() noexcept {
        std::array<WriteSlice, 2> slices{};
        (void)write_slices(slices);
        return slices;
    }

    /**
     * @brief Obtains up to two contiguous writable slices via direct output references.
     * @param p1 Output pointer to first writable slice (or nullptr if full).
     * @param len1 Output length of first writable slice.
     * @param p2 Output pointer to second writable slice (or nullptr if no wrap-around).
     * @param len2 Output length of second writable slice.
     * @return Total writable bytes (@p len1 + @p len2).
     */
    size_t write_slices(uint8_t*& p1, size_t& len1, uint8_t*& p2, size_t& len2) noexcept {
        if (!rb_) {
            p1 = nullptr;
            len1 = 0u;
            p2 = nullptr;
            len2 = 0u;
            return 0u;
        }
        return x3t_rb_write_slices(rb_, &p1, &len1, &p2, &len2);
    }

    /* ===================================================================== */
    /* Typed Trivially-Copyable Element Operations                           */
    /* ===================================================================== */

    /**
     * @brief Returns the number of complete elements of type @p T available to read.
     */
    template <typename T>
    [[nodiscard]] size_t available_read_elems() const noexcept {
        static_assert(std::is_trivially_copyable_v<T>,
                      "RingBuffer element type T must be trivially copyable");
        return rb_ ? x3t_rb_available_read_elems(rb_, sizeof(T)) : 0u;
    }

    /**
     * @brief Returns the number of complete elements of type @p T that fit in free space.
     */
    template <typename T>
    [[nodiscard]] size_t available_write_elems() const noexcept {
        static_assert(std::is_trivially_copyable_v<T>,
                      "RingBuffer element type T must be trivially copyable");
        return rb_ ? x3t_rb_available_write_elems(rb_, sizeof(T)) : 0u;
    }

    /**
     * @brief Atomically writes whole elements of trivially copyable type @p T.
     * @param elems Pointer to source array of elements.
     * @param count Number of elements to write.
     * @return Number of whole elements actually written.
     */
    template <typename T>
    size_t write_elems(const T* elems, size_t count) noexcept {
        static_assert(std::is_trivially_copyable_v<T>,
                      "RingBuffer element type T must be trivially copyable");
        if (!rb_ || !elems || count == 0u) {
            return 0u;
        }
        return x3t_rb_write_elems(rb_, elems, sizeof(T), count);
    }

    /**
     * @brief Atomically reads and consumes whole elements of trivially copyable type @p T.
     * @param elems Pointer to destination element array.
     * @param count Maximum number of elements to read.
     * @return Number of whole elements actually read.
     */
    template <typename T>
    size_t read_elems(T* elems, size_t count) noexcept {
        static_assert(std::is_trivially_copyable_v<T>,
                      "RingBuffer element type T must be trivially copyable");
        static_assert(!std::is_const_v<T>,
                      "RingBuffer::read_elems destination type T must not be const");
        if (!rb_ || !elems || count == 0u) {
            return 0u;
        }
        return x3t_rb_read_elems(rb_, elems, sizeof(T), count);
    }

    /**
     * @brief Atomically peeks at whole elements of trivially copyable type @p T without consuming them.
     * @param elems Pointer to destination element array.
     * @param count Maximum number of elements to inspect.
     * @return Number of whole elements actually copied.
     */
    template <typename T>
    size_t peek_elems(T* elems, size_t count) const noexcept {
        static_assert(std::is_trivially_copyable_v<T>,
                      "RingBuffer element type T must be trivially copyable");
        static_assert(!std::is_const_v<T>,
                      "RingBuffer::peek_elems destination type T must not be const");
        if (!rb_ || !elems || count == 0u) {
            return 0u;
        }
        return x3t_rb_peek_elems(rb_, elems, sizeof(T), count);
    }

    /**
     * @brief Atomically pushes a single trivially copyable element into the ring buffer.
     * @param elem Element to write.
     * @return true if the complete element was written, false if insufficient space or invalid.
     */
    template <typename T>
    bool push(const T& elem) noexcept {
        static_assert(std::is_trivially_copyable_v<T>,
                      "RingBuffer element type T must be trivially copyable");
        return write_elems<T>(&elem, 1u) == 1u;
    }

    /**
     * @brief Atomically pops a single trivially copyable element from the ring buffer.
     * @return Popped element wrapped in @c std::optional<T>, or @c std::nullopt if fewer than
     *         @c sizeof(T) bytes are available or the ring buffer is invalid.
     */
    template <typename T>
    std::optional<T> pop() noexcept(std::is_nothrow_default_constructible_v<T>) {
        static_assert(std::is_trivially_copyable_v<T>,
                      "RingBuffer element type T must be trivially copyable");
        static_assert(!std::is_const_v<T>,
                      "RingBuffer::pop<T> element type T must not be const");
        static_assert(std::is_default_constructible_v<T>,
                      "RingBuffer::pop<T> requires T to be default-constructible");
        if (!rb_ || available_read() < sizeof(T)) {
            return std::nullopt;
        }
        T value{};
        if (x3t_rb_read_elems(rb_, &value, sizeof(T), 1u) != 1u) {
            return std::nullopt;
        }
        return std::optional<T>(value);
    }

private:
    x3t_rb_t* rb_ = nullptr;
};

} /* namespace x3t */

#endif /* X3T_CPP_RING_BUFFER_HPP */

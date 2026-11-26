/**
 * @file x3t_transport.hpp
 * @brief Header-only C++17+ zero-overhead RAII wrappers for the unified x3t Transport API
 *        (UDP, TCP, Shared Memory IPC, and custom VTable drivers).
 */

#ifndef X3T_CPP_TRANSPORT_HPP
#define X3T_CPP_TRANSPORT_HPP

#if (!defined(_MSVC_LANG) && __cplusplus < 201703L) || (defined(_MSVC_LANG) && _MSVC_LANG < 201703L)
#error "x3t C++ wrappers require C++17 or newer"
#endif

#if defined(__has_include)
#  if __has_include("transport.h")
#    include "transport.h"
#    include "inetsockopt.h"
#    include "transport_tcp.h"
#    include "transport_shm.h"
#  elif __has_include("../lib/transport/transport.h")
#    include "../lib/transport/transport.h"
#    include "../lib/transport/inetsockopt.h"
#    include "../lib/transport/transport_tcp.h"
#    include "../lib/transport/transport_shm.h"
#  elif __has_include("transport/transport.h")
#    include "transport/transport.h"
#    include "transport/inetsockopt.h"
#    include "transport/transport_tcp.h"
#    include "transport/transport_shm.h"
#  else
#    include "transport.h"
#    include "inetsockopt.h"
#    include "transport_tcp.h"
#    include "transport_shm.h"
#  endif
#else
#  include "transport.h"
#  include "inetsockopt.h"
#  include "transport_tcp.h"
#  include "transport_shm.h"
#endif

#include "x3t_mempool.hpp"

#include <algorithm>
#include <array>
#include <cassert>
#include <cstddef>
#include <cstdint>
#include <cstring>
#include <initializer_list>
#include <optional>
#include <string>
#include <string_view>
#include <type_traits>
#include <utility>

namespace x3t {

/* ========================================================================= */
/* Result Type & Status Helpers                                              */
/* ========================================================================= */

/**
 * @typedef Result
 * @brief Zero-friction alias for @c x3t_result_t transport status codes.
 */
using Result = x3t_result_t;

/**
 * @brief Returns true if @p r indicates success (@c X3T_OK or @c X3T_OK_CLAMPED).
 */
[[nodiscard]] constexpr bool ok(x3t_result_t r) noexcept {
    return r >= X3T_OK;
}

/**
 * @brief Returns true if a batch I/O return count @p count_or_err is non-negative.
 */
[[nodiscard]] constexpr bool ok(int count_or_err) noexcept {
    return count_or_err >= 0;
}

/**
 * @brief Returns true if @p r indicates an option value was accepted and clamped.
 */
[[nodiscard]] constexpr bool is_clamped(x3t_result_t r) noexcept {
    return r == X3T_OK_CLAMPED;
}

/* ========================================================================= */
/* Scatter-Gather IOVec Helpers                                              */
/* ========================================================================= */

/**
 * @brief Constructs an @c x3t_iovec_t descriptor from a raw buffer pointer and byte length.
 */
[[nodiscard]] constexpr x3t_iovec_t make_iov(const void* data, size_t len) noexcept {
    return x3t_iovec_t{data, len};
}

/**
 * @brief Constructs an @c x3t_iovec_t descriptor from a @c std::string_view.
 */
[[nodiscard]] constexpr x3t_iovec_t make_iov(std::string_view sv) noexcept {
    return x3t_iovec_t{sv.data(), sv.size()};
}

/* ========================================================================= */
/* Aligned Static Storage Helper                                             */
/* ========================================================================= */

#if defined(_MSC_VER)
#  pragma warning(push)
#  pragma warning(disable : 4324) /* structure was padded due to alignment specifier */
#endif

/**
 * @class StaticStorage
 * @brief 64-byte cache-line-aligned raw byte storage for stack/static @ref Transport::init_static().
 * @tparam StorageBytes Number of bytes to reserve (must be >= @c ops->storage_size).
 */
template <size_t StorageBytes>
class StaticStorage {
    static_assert(StorageBytes > 0u, "StaticStorage size must be greater than 0");

public:
    alignas(64) std::byte buf[StorageBytes]{}; /**< Cache-line aligned raw storage buffer. */

    /**
     * @brief Returns a mutable pointer to the aligned storage buffer.
     */
    [[nodiscard]] void* data() noexcept {
        return static_cast<void*>(buf);
    }

    /**
     * @brief Returns a const pointer to the aligned storage buffer.
     */
    [[nodiscard]] const void* data() const noexcept {
        return static_cast<const void*>(buf);
    }

    /**
     * @brief Returns the byte capacity of this storage buffer.
     */
    [[nodiscard]] static constexpr size_t size() noexcept {
        return StorageBytes;
    }
};

#if defined(_MSC_VER)
#  pragma warning(pop)
#endif

/* ========================================================================= */
/* Endpoint                                                                  */
/* ========================================================================= */

/**
 * @class Endpoint
 * @brief Value-type wrapper around @c x3t_endpoint_t supporting IPv4, IPv6, CAN, Serial, and SHM.
 */
class Endpoint {
public:
    /**
     * @brief Constructs an empty (@c X3T_EP_NONE) endpoint.
     */
    constexpr Endpoint() noexcept = default;

    /**
     * @brief Constructs an Endpoint from a raw @c x3t_endpoint_t structure.
     */
    constexpr Endpoint(const x3t_endpoint_t& ep) noexcept : ep_(ep) {}

    /* ===================================================================== */
    /* Static Factories                                                      */
    /* ===================================================================== */

    /**
     * @brief Constructs an IPv4 endpoint from network-byte-order address and port.
     * @param ip_net_order IPv4 address in network byte order.
     * @param port_net_order Port number in network byte order.
     */
    [[nodiscard]] static Endpoint from_ipv4(uint32_t ip_net_order, uint16_t port_net_order) noexcept {
        x3t_endpoint_t ep{};
        x3t_endpoint_set_ipv4(&ep, ip_net_order, port_net_order);
        return Endpoint(ep);
    }

    /**
     * @brief Constructs an IPv4 endpoint from 4 octets and a host-byte-order port.
     *
     * Requires zero OS socket header dependencies; converts to network byte order portably.
     *
     * @param a First IPv4 octet (most significant).
     * @param b Second IPv4 octet.
     * @param c Third IPv4 octet.
     * @param d Fourth IPv4 octet (least significant).
     * @param host_port Port number in host byte order.
     */
    [[nodiscard]] static Endpoint from_ipv4_host(uint8_t a,
                                                 uint8_t b,
                                                 uint8_t c,
                                                 uint8_t d,
                                                 uint16_t host_port) noexcept {
        const uint8_t ip_bytes[4] = {a, b, c, d};
        const uint8_t port_bytes[2] = {
            static_cast<uint8_t>((host_port >> 8u) & 0xFFu),
            static_cast<uint8_t>(host_port & 0xFFu)
        };
        uint32_t ip_net = 0u;
        uint16_t port_net = 0u;
        std::memcpy(&ip_net, ip_bytes, sizeof(ip_net));
        std::memcpy(&port_net, port_bytes, sizeof(port_net));
        return from_ipv4(ip_net, port_net);
    }

    /**
     * @brief Constructs an IPv6 endpoint from 16 address bytes and a network-byte-order port.
     * @param ip 16-byte IPv6 address in network byte order (nullptr returns empty Endpoint).
     * @param port_net_order Port number in network byte order.
     */
    [[nodiscard]] static Endpoint from_ipv6(const uint8_t ip[16], uint16_t port_net_order) noexcept {
        if (!ip) {
            return Endpoint{};
        }
        x3t_endpoint_t ep{};
        x3t_endpoint_set_ipv6(&ep, ip, port_net_order);
        return Endpoint(ep);
    }

    /**
     * @brief Constructs an IPv6 endpoint from a 16-byte @c std::array and a network-byte-order port.
     * @param ip 16-byte IPv6 address in network byte order.
     * @param port_net_order Port number in network byte order.
     */
    [[nodiscard]] static Endpoint from_ipv6(const std::array<uint8_t, 16>& ip,
                                            uint16_t port_net_order) noexcept {
        return from_ipv6(ip.data(), port_net_order);
    }

    /**
     * @brief Constructs an IPv6 endpoint from 16 address bytes and a host-byte-order port.
     * @param ip 16-byte IPv6 address in network byte order (nullptr returns empty Endpoint).
     * @param host_port Port number in host byte order.
     */
    [[nodiscard]] static Endpoint from_ipv6_host(const uint8_t ip[16], uint16_t host_port) noexcept {
        if (!ip) {
            return Endpoint{};
        }
        const uint8_t port_bytes[2] = {
            static_cast<uint8_t>((host_port >> 8u) & 0xFFu),
            static_cast<uint8_t>(host_port & 0xFFu)
        };
        uint16_t port_net = 0u;
        std::memcpy(&port_net, port_bytes, sizeof(port_net));
        return from_ipv6(ip, port_net);
    }

    /**
     * @brief Constructs an IPv6 endpoint from a 16-byte @c std::array and a host-byte-order port.
     * @param ip 16-byte IPv6 address in network byte order.
     * @param host_port Port number in host byte order.
     */
    [[nodiscard]] static Endpoint from_ipv6_host(const std::array<uint8_t, 16>& ip,
                                                 uint16_t host_port) noexcept {
        return from_ipv6_host(ip.data(), host_port);
    }

    /**
     * @brief Constructs a CAN bus endpoint from a CAN identifier and bus index.
     * @param can_id Standard (11-bit) or extended (29-bit) CAN identifier.
     * @param bus_id CAN bus/channel index (defaults to 0).
     */
    [[nodiscard]] static Endpoint from_can(uint32_t can_id, uint8_t bus_id = 0u) noexcept {
        x3t_endpoint_t ep{};
        x3t_endpoint_set_can(&ep, can_id, bus_id);
        return Endpoint(ep);
    }

    /**
     * @brief Constructs a serial / RS-485 bus endpoint from a node identifier.
     * @param node_id Device/station address on the serial bus.
     */
    [[nodiscard]] static Endpoint from_serial(uint16_t node_id) noexcept {
        x3t_endpoint_t ep{};
        x3t_endpoint_set_serial(&ep, node_id);
        return Endpoint(ep);
    }

    /**
     * @brief Constructs a Shared Memory IPC endpoint from a peer PID and slot identifier.
     * @param pid Peer OS process identifier.
     * @param slot_id Channel or peer slot index (defaults to 0).
     */
    [[nodiscard]] static Endpoint from_shm(uint32_t pid, uint32_t slot_id = 0u) noexcept {
        x3t_endpoint_t ep{};
        x3t_endpoint_set_shm(&ep, pid, slot_id);
        return Endpoint(ep);
    }

    /**
     * @brief Parses a human-readable endpoint string (IPv4, IPv6, CAN, Serial, or SHM).
     *
     * Safely NUL-terminates @p text inside a fixed stack buffer without heap allocation.
     *
     * @param text Non-empty endpoint string (e.g. "127.0.0.1:8080", "can0:0x123", "serial:42", "shm:1234:0").
     * @return Parsed Endpoint wrapped in @c std::optional, or @c std::nullopt on syntax error.
     */
    [[nodiscard]] static std::optional<Endpoint> parse(std::string_view text) noexcept {
        if (text.empty() || text.size() >= 128u || text.find('\0') != std::string_view::npos) {
            return std::nullopt;
        }
        char buf[128];
        std::memcpy(buf, text.data(), text.size());
        buf[text.size()] = '\0';

        x3t_endpoint_t ep{};
        if (x3t_string_to_endpoint(&ep, buf) != X3T_OK) {
            return std::nullopt;
        }
        return Endpoint(ep);
    }

    /* ===================================================================== */
    /* Accessors & Formatting                                                */
    /* ===================================================================== */

    /**
     * @brief Returns the endpoint address family (@c x3t_endpoint_type_t).
     */
    [[nodiscard]] constexpr x3t_endpoint_type_t type() const noexcept {
        return static_cast<x3t_endpoint_type_t>(ep_.type);
    }

    /**
     * @brief Returns true if this endpoint has a family other than @c X3T_EP_NONE.
     */
    [[nodiscard]] constexpr bool valid() const noexcept {
        return ep_.type != X3T_EP_NONE;
    }

    /**
     * @brief Boolean conversion equivalent to @ref valid().
     */
    [[nodiscard]] constexpr explicit operator bool() const noexcept {
        return valid();
    }

    /**
     * @brief Returns a const reference to the underlying @c x3t_endpoint_t structure.
     */
    [[nodiscard]] constexpr const x3t_endpoint_t& native() const noexcept {
        return ep_;
    }

    /**
     * @brief Returns a mutable reference to the underlying @c x3t_endpoint_t structure.
     */
    [[nodiscard]] constexpr x3t_endpoint_t& native() noexcept {
        return ep_;
    }

    /**
     * @brief Returns the IPv4 port in host byte order (0 if not @c X3T_EP_IPV4).
     */
    [[nodiscard]] uint16_t ipv4_port_host() const noexcept {
        if (ep_.type != X3T_EP_IPV4) {
            return 0u;
        }
        uint8_t bytes[2]{};
        std::memcpy(bytes, &ep_.addr.ipv4.port, sizeof(bytes));
        return static_cast<uint16_t>((static_cast<uint16_t>(bytes[0]) << 8u) |
                                     static_cast<uint16_t>(bytes[1]));
    }

    /**
     * @brief Returns the IPv6 port in host byte order (0 if not @c X3T_EP_IPV6).
     */
    [[nodiscard]] uint16_t ipv6_port_host() const noexcept {
        if (ep_.type != X3T_EP_IPV6) {
            return 0u;
        }
        uint8_t bytes[2]{};
        std::memcpy(bytes, &ep_.addr.ipv6.port, sizeof(bytes));
        return static_cast<uint16_t>((static_cast<uint16_t>(bytes[0]) << 8u) |
                                     static_cast<uint16_t>(bytes[1]));
    }

    /**
     * @brief Formats this endpoint into a caller-supplied character buffer (zero heap).
     * @param dst Destination buffer.
     * @param dstlen Destination buffer capacity in bytes.
     * @return @c X3T_OK on success, @c X3T_ERR_NO_MEM if too small, or negative error code.
     */
    x3t_result_t format(char* dst, size_t dstlen) const noexcept {
        if (!dst || dstlen == 0u) {
            return X3T_ERR_INVALID_ARG;
        }
        return x3t_endpoint_to_string(dst, dstlen, &ep_);
    }

    /**
     * @brief Formats this endpoint into a @c std::string (empty string if invalid/unsupported).
     */
    [[nodiscard]] std::string to_string() const {
        char buf[128]{};
        if (format(buf, sizeof(buf)) != X3T_OK) {
            return std::string{};
        }
        return std::string(buf);
    }

    /* ===================================================================== */
    /* Equality Comparison                                                   */
    /* ===================================================================== */

    /**
     * @brief Compares two endpoints by family and active address fields.
     */
    [[nodiscard]] bool operator==(const Endpoint& other) const noexcept {
        return x3t_endpoint_equal(&ep_, &other.ep_);
    }

    /**
     * @brief Inequality comparison operator.
     */
    [[nodiscard]] bool operator!=(const Endpoint& other) const noexcept {
        return !(*this == other);
    }

private:
    x3t_endpoint_t ep_{};
};

/* ========================================================================= */
/* RxBatch & RxLease (RAII Receive Buffer Guards)                            */
/* ========================================================================= */

class Transport;

/**
 * @class RxBatch
 * @brief Fixed-capacity move-only RAII guard for driver-loaned RX message batches.
 *
 * Automatically invokes @c x3t_transport_release_batch() on destruction, move-overwrite,
 * or before reuse in @ref Transport::recv_batch().
 *
 * @note Stores the underlying @c x3t_transport_t* pointer, so moving the parent @ref Transport
 *       object does not invalidate a live RxBatch. The underlying transport must outlive all
 *       active RxBatch instances holding buffers loaned from it.
 *
 * @tparam MaxCount Maximum number of messages stored per batch (defaults to 64).
 */
template <size_t MaxCount = 64u>
class RxBatch {
    static_assert(MaxCount > 0u, "RxBatch MaxCount must be greater than 0");
    static_assert(std::is_trivially_copyable_v<x3t_rx_msg_t>,
                  "x3t_rx_msg_t must be trivially copyable");

public:
    /**
     * @brief Constructs an empty receive batch holding no loaned buffers.
     */
    RxBatch() noexcept = default;

    /**
     * @brief Releases any held receive buffers back to the owning transport driver.
     */
    ~RxBatch() noexcept {
        release();
    }

    RxBatch(const RxBatch&) = delete;
    RxBatch& operator=(const RxBatch&) = delete;

    /**
     * @brief Move constructor transferring ownership of all loaned RX buffers.
     */
    RxBatch(RxBatch&& other) noexcept : owner_(other.owner_), count_(other.count_) {
        if (count_ > 0u) {
            std::memcpy(msgs_.data(), other.msgs_.data(), count_ * sizeof(x3t_rx_msg_t));
        }
        other.owner_ = nullptr;
        other.count_ = 0u;
    }

    /**
     * @brief Move assignment operator releasing any currently held buffers first.
     */
    RxBatch& operator=(RxBatch&& other) noexcept {
        if (this != &other) {
            release();
            owner_ = other.owner_;
            count_ = other.count_;
            if (count_ > 0u) {
                std::memcpy(msgs_.data(), other.msgs_.data(), count_ * sizeof(x3t_rx_msg_t));
            }
            other.owner_ = nullptr;
            other.count_ = 0u;
        }
        return *this;
    }

    /**
     * @brief Explicitly returns all loaned RX buffers back to the transport driver.
     */
    void release() noexcept {
        if (owner_ && count_ > 0u) {
            x3t_transport_release_batch(owner_, msgs_.data(), count_);
        }
        owner_ = nullptr;
        count_ = 0u;
    }

    /**
     * @brief Returns the number of valid received messages currently held.
     */
    [[nodiscard]] size_t size() const noexcept {
        return count_;
    }

    /**
     * @brief Returns true if no messages are currently held.
     */
    [[nodiscard]] bool empty() const noexcept {
        return count_ == 0u;
    }

    /**
     * @brief Returns the compile-time maximum batch capacity.
     */
    [[nodiscard]] static constexpr size_t capacity() noexcept {
        return MaxCount;
    }

    /**
     * @brief Accesses the received message descriptor at index @p i.
     */
    [[nodiscard]] x3t_rx_msg_t& operator[](size_t i) noexcept {
        assert(i < count_ && "RxBatch index out of range");
        return msgs_[i];
    }

    /**
     * @brief Accesses the const received message descriptor at index @p i.
     */
    [[nodiscard]] const x3t_rx_msg_t& operator[](size_t i) const noexcept {
        assert(i < count_ && "RxBatch index out of range");
        return msgs_[i];
    }

    /**
     * @brief Returns a pointer to the underlying @c x3t_rx_msg_t array.
     */
    [[nodiscard]] x3t_rx_msg_t* data() noexcept {
        return msgs_.data();
    }

    /**
     * @brief Returns a const pointer to the underlying @c x3t_rx_msg_t array.
     */
    [[nodiscard]] const x3t_rx_msg_t* data() const noexcept {
        return msgs_.data();
    }

    [[nodiscard]] x3t_rx_msg_t* begin() noexcept { return msgs_.data(); }
    [[nodiscard]] const x3t_rx_msg_t* begin() const noexcept { return msgs_.data(); }
    [[nodiscard]] const x3t_rx_msg_t* cbegin() const noexcept { return msgs_.data(); }

    [[nodiscard]] x3t_rx_msg_t* end() noexcept { return msgs_.data() + count_; }
    [[nodiscard]] const x3t_rx_msg_t* end() const noexcept { return msgs_.data() + count_; }
    [[nodiscard]] const x3t_rx_msg_t* cend() const noexcept { return msgs_.data() + count_; }

    /**
     * @brief Returns a non-owning @c std::string_view over the payload of message @p i.
     */
    [[nodiscard]] std::string_view payload_view(size_t i) const noexcept {
        assert(i < count_ && "RxBatch index out of range");
        const x3t_rx_msg_t& msg = msgs_[i];
        if (!msg.payload || msg.len == 0u) {
            return std::string_view{};
        }
        return std::string_view(static_cast<const char*>(msg.payload), msg.len);
    }

    /**
     * @brief Returns the source @ref Endpoint of message @p i.
     */
    [[nodiscard]] Endpoint src(size_t i) const noexcept {
        assert(i < count_ && "RxBatch index out of range");
        return Endpoint(msgs_[i].src);
    }

private:
    friend class Transport;

    std::array<x3t_rx_msg_t, MaxCount> msgs_{};
    x3t_transport_t*                   owner_ = nullptr;
    size_t                             count_ = 0u;
};

/**
 * @class RxLease
 * @brief Non-owning-array RAII lease over a caller-provided @c x3t_rx_msg_t buffer span.
 *
 * Useful when batch sizes are determined at runtime. Automatically returns all loaned
 * driver buffers on destruction. Both the backing @c x3t_rx_msg_t array and the owning
 * transport handle must outlive the RxLease.
 */
class RxLease {
public:
    /**
     * @brief Constructs an empty receive lease.
     */
    RxLease() noexcept = default;

    /**
     * @brief Constructs a lease managing @p count received messages from @p owner.
     */
    RxLease(x3t_transport_t* owner, x3t_rx_msg_t* msgs, size_t count) noexcept
        : owner_(owner), msgs_(msgs), count_(count) {}

    /**
     * @brief Releases any held receive buffers back to the transport driver.
     */
    ~RxLease() noexcept {
        release();
    }

    RxLease(const RxLease&) = delete;
    RxLease& operator=(const RxLease&) = delete;

    /**
     * @brief Move constructor transferring lease ownership.
     */
    RxLease(RxLease&& other) noexcept
        : owner_(other.owner_), msgs_(other.msgs_), count_(other.count_) {
        other.owner_ = nullptr;
        other.msgs_ = nullptr;
        other.count_ = 0u;
    }

    /**
     * @brief Move assignment operator releasing any currently held lease first.
     */
    RxLease& operator=(RxLease&& other) noexcept {
        if (this != &other) {
            release();
            owner_ = other.owner_;
            msgs_ = other.msgs_;
            count_ = other.count_;
            other.owner_ = nullptr;
            other.msgs_ = nullptr;
            other.count_ = 0u;
        }
        return *this;
    }

    /**
     * @brief Explicitly returns all leased RX buffers back to the transport driver.
     */
    void release() noexcept {
        if (owner_ && msgs_ && count_ > 0u) {
            x3t_transport_release_batch(owner_, msgs_, count_);
        }
        owner_ = nullptr;
        msgs_ = nullptr;
        count_ = 0u;
    }

    [[nodiscard]] size_t size() const noexcept { return count_; }
    [[nodiscard]] bool empty() const noexcept { return count_ == 0u; }

    [[nodiscard]] x3t_rx_msg_t& operator[](size_t i) noexcept {
        assert(msgs_ && i < count_ && "RxLease index out of range");
        return msgs_[i];
    }

    [[nodiscard]] const x3t_rx_msg_t& operator[](size_t i) const noexcept {
        assert(msgs_ && i < count_ && "RxLease index out of range");
        return msgs_[i];
    }

    [[nodiscard]] x3t_rx_msg_t* data() noexcept { return msgs_; }
    [[nodiscard]] const x3t_rx_msg_t* data() const noexcept { return msgs_; }

    [[nodiscard]] x3t_rx_msg_t* begin() noexcept { return msgs_; }
    [[nodiscard]] const x3t_rx_msg_t* begin() const noexcept { return msgs_; }
    [[nodiscard]] const x3t_rx_msg_t* cbegin() const noexcept { return msgs_; }

    [[nodiscard]] x3t_rx_msg_t* end() noexcept { return msgs_ ? (msgs_ + count_) : nullptr; }
    [[nodiscard]] const x3t_rx_msg_t* end() const noexcept { return msgs_ ? (msgs_ + count_) : nullptr; }
    [[nodiscard]] const x3t_rx_msg_t* cend() const noexcept { return msgs_ ? (msgs_ + count_) : nullptr; }

    /**
     * @brief Returns a non-owning @c std::string_view over the payload of message @p i.
     */
    [[nodiscard]] std::string_view payload_view(size_t i) const noexcept {
        assert(msgs_ && i < count_ && "RxLease index out of range");
        const x3t_rx_msg_t& msg = msgs_[i];
        if (!msg.payload || msg.len == 0u) {
            return std::string_view{};
        }
        return std::string_view(static_cast<const char*>(msg.payload), msg.len);
    }

    /**
     * @brief Returns the source @ref Endpoint of message @p i.
     */
    [[nodiscard]] Endpoint src(size_t i) const noexcept {
        assert(msgs_ && i < count_ && "RxLease index out of range");
        return Endpoint(msgs_[i].src);
    }

private:
    x3t_transport_t* owner_ = nullptr;
    x3t_rx_msg_t*    msgs_  = nullptr;
    size_t           count_ = 0u;
};

/* ========================================================================= */
/* TxMessage Builder                                                         */
/* ========================================================================= */

/**
 * @struct TxMessage
 * @brief Lightweight zero-overhead builder around @c x3t_tx_msg_t for batch transmissions.
 */
struct TxMessage {
    x3t_tx_msg_t msg{}; /**< Underlying C transmit message descriptor. */

    /**
     * @brief Builds a single-buffer transmit descriptor targeting @p dst.
     * @note @p iov_storage must remain alive until @ref Transport::send_batch() completes.
     */
    [[nodiscard]] static TxMessage from_buffer(const Endpoint& dst,
                                               const void* data,
                                               size_t len,
                                               x3t_iovec_t& iov_storage,
                                               uint32_t flags = 0u) noexcept {
        TxMessage tx{};
        tx.msg.dst = dst.native();
        tx.msg.flags = flags;
        if (len > 0u) {
            iov_storage.iov_base = data;
            iov_storage.iov_len = len;
            tx.msg.iov = &iov_storage;
            tx.msg.iov_count = 1u;
        } else {
            iov_storage.iov_base = data;
            iov_storage.iov_len = 0u;
            tx.msg.iov = (data != nullptr) ? &iov_storage : nullptr;
            tx.msg.iov_count = (data != nullptr) ? 1u : 0u;
        }
        return tx;
    }

    /**
     * @brief Builds a single-buffer transmit descriptor for connected / one-dest / TCP / SHM transports.
     * @note @p iov_storage must remain alive until @ref Transport::send_batch() completes.
     */
    [[nodiscard]] static TxMessage from_buffer(const void* data,
                                               size_t len,
                                               x3t_iovec_t& iov_storage,
                                               uint32_t flags = 0u) noexcept {
        return from_buffer(Endpoint{}, data, len, iov_storage, flags);
    }

    /**
     * @brief Builds a scatter-gather transmit descriptor targeting @p dst.
     */
    [[nodiscard]] static TxMessage from_iov(const Endpoint& dst,
                                            const x3t_iovec_t* iov,
                                            size_t iov_count,
                                            uint32_t flags = 0u) noexcept {
        TxMessage tx{};
        tx.msg.dst = dst.native();
        tx.msg.iov = iov;
        tx.msg.iov_count = iov_count;
        tx.msg.flags = flags;
        return tx;
    }

    /**
     * @brief Builds a scatter-gather transmit descriptor for connected / one-dest / TCP / SHM transports.
     */
    [[nodiscard]] static TxMessage from_iov(const x3t_iovec_t* iov,
                                            size_t iov_count,
                                            uint32_t flags = 0u) noexcept {
        return from_iov(Endpoint{}, iov, iov_count, flags);
    }

    [[nodiscard]] constexpr const x3t_tx_msg_t& native() const noexcept { return msg; }
    [[nodiscard]] constexpr x3t_tx_msg_t& native() noexcept { return msg; }
    [[nodiscard]] constexpr operator const x3t_tx_msg_t&() const noexcept { return msg; }
};

/* ========================================================================= */
/* Fluent Driver Configuration Builders                                      */
/* ========================================================================= */

/**
 * @struct UdpConfig
 * @brief Aggregate & fluent builder wrapper around @c x3t_inet_udp_config_t.
 */
struct UdpConfig {
    const char* bind_ip      = nullptr; /**< Local IPv4 bind address (nullptr = INADDR_ANY). */
    uint16_t    bind_port    = 0u;      /**< Local UDP port (0 = ephemeral OS port). */
    uint32_t    initial_mtu  = 0u;      /**< Initial MTU in bytes (0 = driver default 1472). */
    bool        non_blocking = false;   /**< Open socket in non-blocking mode. */

    UdpConfig& with_bind_ip(const char* ip) noexcept {
        bind_ip = ip;
        return *this;
    }

    UdpConfig& with_bind_port(uint16_t port) noexcept {
        bind_port = port;
        return *this;
    }

    UdpConfig& with_initial_mtu(uint32_t mtu) noexcept {
        initial_mtu = mtu;
        return *this;
    }

    UdpConfig& with_non_blocking(bool enabled = true) noexcept {
        non_blocking = enabled;
        return *this;
    }

    [[nodiscard]] constexpr x3t_inet_udp_config_t to_c() const noexcept {
        return x3t_inet_udp_config_t{bind_ip, bind_port, initial_mtu, non_blocking};
    }

    [[nodiscard]] constexpr operator x3t_inet_udp_config_t() const noexcept {
        return to_c();
    }
};

/**
 * @struct TcpConfig
 * @brief Aggregate & fluent builder wrapper around @c x3t_inet_tcp_config_t.
 */
struct TcpConfig {
    const char* bind_ip      = nullptr; /**< Local IPv4 bind address (nullptr = INADDR_ANY). */
    uint16_t    bind_port    = 0u;      /**< Local TCP port (0 = ephemeral). */
    const char* peer_ip      = nullptr; /**< Remote peer IPv4 address (client mode). */
    uint16_t    peer_port    = 0u;      /**< Remote peer TCP port (client mode). */
    bool        is_server    = false;   /**< true = server (listen/accept), false = client (connect). */
    uint32_t    initial_mtu  = 0u;      /**< Initial MTU in bytes (0 = default 65536). */
    bool        non_blocking = false;   /**< Open socket in non-blocking mode. */
    bool        tcp_nodelay  = false;   /**< Disable Nagle's algorithm (TCP_NODELAY). */

    TcpConfig& with_bind_ip(const char* ip) noexcept {
        bind_ip = ip;
        return *this;
    }

    TcpConfig& with_bind_port(uint16_t port) noexcept {
        bind_port = port;
        return *this;
    }

    TcpConfig& with_peer_ip(const char* ip) noexcept {
        peer_ip = ip;
        return *this;
    }

    TcpConfig& with_peer_port(uint16_t port) noexcept {
        peer_port = port;
        return *this;
    }

    TcpConfig& with_is_server(bool server_mode = true) noexcept {
        is_server = server_mode;
        return *this;
    }

    TcpConfig& with_initial_mtu(uint32_t mtu) noexcept {
        initial_mtu = mtu;
        return *this;
    }

    TcpConfig& with_non_blocking(bool enabled = true) noexcept {
        non_blocking = enabled;
        return *this;
    }

    TcpConfig& with_tcp_nodelay(bool enabled = true) noexcept {
        tcp_nodelay = enabled;
        return *this;
    }

    /**
     * @brief Convenience factory for a TCP server configuration.
     */
    [[nodiscard]] static constexpr TcpConfig server(const char* ip,
                                                    uint16_t port = 0u,
                                                    bool nb = false) noexcept {
        return TcpConfig{ip, port, nullptr, 0u, true, 0u, nb, true};
    }

    /**
     * @brief Convenience factory for a TCP client configuration.
     */
    [[nodiscard]] static constexpr TcpConfig client(const char* remote_ip,
                                                    uint16_t remote_port,
                                                    bool nb = false) noexcept {
        return TcpConfig{nullptr, 0u, remote_ip, remote_port, false, 0u, nb, true};
    }

    [[nodiscard]] constexpr x3t_inet_tcp_config_t to_c() const noexcept {
        return x3t_inet_tcp_config_t{
            bind_ip, bind_port, peer_ip, peer_port, is_server, initial_mtu, non_blocking, tcp_nodelay
        };
    }

    [[nodiscard]] constexpr operator x3t_inet_tcp_config_t() const noexcept {
        return to_c();
    }
};

/**
 * @struct ShmConfig
 * @brief Aggregate & fluent builder wrapper around @c x3t_shm_config_t.
 */
struct ShmConfig {
    const char* channel_name   = nullptr; /**< Unique SHM channel name ([A-Za-z0-9_.-]). */
    bool        is_server      = false;   /**< true = server/creator, false = client/attacher. */
    uint32_t    ring_size      = 0u;      /**< Per-direction ring size in bytes (0 = default 1 MB). */
    uint32_t    initial_mtu    = 0u;      /**< Initial MTU in bytes (0 = default 65536). */
    uint32_t    spin_count     = 0u;      /**< Busy-wait spin iterations before OS sleep. */
    bool        use_spin_count = false;   /**< If true, apply spin_count as-is (even 0). */
    bool        non_blocking   = false;   /**< Open channel in non-blocking mode. */
    uint32_t    max_clients    = 0u;      /**< Max simultaneous clients in server mode (0 = default 8). */

    ShmConfig& with_channel_name(const char* name) noexcept {
        channel_name = name;
        return *this;
    }

    ShmConfig& with_is_server(bool server_mode = true) noexcept {
        is_server = server_mode;
        return *this;
    }

    ShmConfig& with_ring_size(uint32_t bytes) noexcept {
        ring_size = bytes;
        return *this;
    }

    ShmConfig& with_initial_mtu(uint32_t mtu) noexcept {
        initial_mtu = mtu;
        return *this;
    }

    ShmConfig& with_spin_count(uint32_t spins) noexcept {
        spin_count = spins;
        use_spin_count = true;
        return *this;
    }

    ShmConfig& with_non_blocking(bool enabled = true) noexcept {
        non_blocking = enabled;
        return *this;
    }

    ShmConfig& with_max_clients(uint32_t count) noexcept {
        max_clients = count;
        return *this;
    }

    /**
     * @brief Convenience factory for a SHM server/creator configuration.
     */
    [[nodiscard]] static constexpr ShmConfig server(const char* name,
                                                    uint32_t ring_bytes = 0u,
                                                    bool nb = false,
                                                    uint32_t max_cl = 0u) noexcept {
        return ShmConfig{name, true, ring_bytes, 0u, 0u, false, nb, max_cl};
    }

    /**
     * @brief Convenience factory for a SHM client/attacher configuration.
     */
    [[nodiscard]] static constexpr ShmConfig client(const char* name,
                                                    bool nb = false) noexcept {
        return ShmConfig{name, false, 0u, 0u, 0u, false, nb, 0u};
    }

    [[nodiscard]] constexpr x3t_shm_config_t to_c() const noexcept {
        return x3t_shm_config_t{
            channel_name, is_server, ring_size, initial_mtu, spin_count, use_spin_count, non_blocking, max_clients
        };
    }

    [[nodiscard]] constexpr operator x3t_shm_config_t() const noexcept {
        return to_c();
    }
};

/* ========================================================================= */
/* Transport (Base Move-Only RAII Handle)                                    */
/* ========================================================================= */

/**
 * @class Transport
 * @brief Zero-overhead move-only RAII wrapper around @c x3t_transport_t*.
 *
 * Manages dynamic or statically initialized transport instances for any driver implementing
 * @c x3t_transport_ops_t (UDP, TCP, SHM, or custom user drivers). Has no C++ virtual table;
 * all dispatch goes directly through the underlying C VTable.
 *
 * @note @c ~Transport() is intentionally non-virtual to maintain zero-overhead value-handle
 *       semantics (@c sizeof(Transport) == sizeof(x3t_transport_t*)). Derived wrappers
 *       (@ref UdpTransport, @ref TcpTransport, @ref ShmTransport) are @c final and add zero
 *       data members, so moving them by value into @c Transport is slicing-safe; however,
 *       polymorphic heap deletion through a @c Transport* pointer is unsupported.
 */
class Transport {
public:
    /**
     * @brief Constructs an empty (invalid) transport handle.
     */
    Transport() noexcept = default;

    /**
     * @brief Adopts ownership of an existing @c x3t_transport_t* handle.
     * @param handle Raw transport pointer (may be nullptr).
     */
    explicit Transport(x3t_transport_t* handle) noexcept : handle_(handle) {}

    /**
     * @brief Destroys the owned transport via @c x3t_transport_destroy().
     */
    ~Transport() noexcept {
        reset();
    }

    Transport(const Transport&) = delete;
    Transport& operator=(const Transport&) = delete;

    /**
     * @brief Move constructor transferring transport ownership.
     */
    Transport(Transport&& other) noexcept : handle_(other.handle_) {
        other.handle_ = nullptr;
    }

    /**
     * @brief Move assignment operator destroying any currently owned transport first.
     */
    Transport& operator=(Transport&& other) noexcept {
        if (this != &other) {
            reset();
            handle_ = other.handle_;
            other.handle_ = nullptr;
        }
        return *this;
    }

    /* ===================================================================== */
    /* Static Factories                                                      */
    /* ===================================================================== */

    /**
     * @brief Dynamically creates a transport instance from a driver VTable.
     * @param ops Driver operations table (nullptr defaults to UDP in C API).
     * @param config Optional driver-specific configuration struct pointer.
     * @param out_err Optional pointer receiving the exact @c x3t_result_t status code.
     * @return Valid Transport on success, or an invalid Transport on failure.
     */
    [[nodiscard]] static Transport create(const x3t_transport_ops_t* ops,
                                          const void* config = nullptr,
                                          x3t_result_t* out_err = nullptr) noexcept {
        x3t_transport_t* t = nullptr;
        const x3t_result_t err = x3t_transport_create(&t, ops, config);
        if (out_err) {
            *out_err = err;
        }
        if (!ok(err) || !t) {
            return Transport{};
        }
        return Transport(t);
    }

    /**
     * @brief Initializes a transport inside caller-provided static storage.
     * @note @p storage must remain valid until the returned Transport is destroyed.
     * @param storage Aligned memory block of at least @c ops->storage_size bytes.
     * @param storage_size Byte capacity of @p storage.
     * @param ops Driver operations table (nullptr defaults to UDP in C API).
     * @param config Optional driver-specific configuration struct pointer.
     * @param out_err Optional pointer receiving the exact @c x3t_result_t status code.
     * @return Valid Transport on success, or an invalid Transport on failure.
     */
    [[nodiscard]] static Transport init_static(void* storage,
                                               size_t storage_size,
                                               const x3t_transport_ops_t* ops,
                                               const void* config = nullptr,
                                               x3t_result_t* out_err = nullptr) noexcept {
        auto* t = static_cast<x3t_transport_t*>(storage);
        const x3t_result_t err = x3t_transport_init_static(t, storage_size, ops, config);
        if (out_err) {
            *out_err = err;
        }
        if (!ok(err)) {
            return Transport{};
        }
        return Transport(t);
    }

    /**
     * @brief Initializes a transport inside a @ref StaticStorage block.
     */
    template <size_t StorageBytes>
    [[nodiscard]] static Transport init_static(StaticStorage<StorageBytes>& storage,
                                               const x3t_transport_ops_t* ops,
                                               const void* config = nullptr,
                                               x3t_result_t* out_err = nullptr) noexcept {
        return init_static(storage.data(), storage.size(), ops, config, out_err);
    }

    /**
     * @brief Creates a UDP datagram transport using an optional raw C config.
     */
    [[nodiscard]] static Transport create_udp(const x3t_inet_udp_config_t* cfg = nullptr,
                                              x3t_result_t* out_err = nullptr) noexcept {
        return create(&x3t_transport_udp_ops, cfg, out_err);
    }

    /**
     * @brief Creates a UDP datagram transport using a @ref UdpConfig builder.
     */
    [[nodiscard]] static Transport create_udp(const UdpConfig& cfg,
                                              x3t_result_t* out_err = nullptr) noexcept {
        const x3t_inet_udp_config_t raw = cfg.to_c();
        return create_udp(&raw, out_err);
    }

    /**
     * @brief Creates a TCP stream transport using an optional raw C config.
     */
    [[nodiscard]] static Transport create_tcp(const x3t_inet_tcp_config_t* cfg = nullptr,
                                              x3t_result_t* out_err = nullptr) noexcept {
        return create(&x3t_transport_tcp_ops, cfg, out_err);
    }

    /**
     * @brief Creates a TCP stream transport using a @ref TcpConfig builder.
     */
    [[nodiscard]] static Transport create_tcp(const TcpConfig& cfg,
                                              x3t_result_t* out_err = nullptr) noexcept {
        const x3t_inet_tcp_config_t raw = cfg.to_c();
        return create_tcp(&raw, out_err);
    }

    /**
     * @brief Creates a Shared Memory IPC transport using an optional raw C config.
     */
    [[nodiscard]] static Transport create_shm(const x3t_shm_config_t* cfg = nullptr,
                                              x3t_result_t* out_err = nullptr) noexcept {
        return create(&x3t_transport_shm_ops, cfg, out_err);
    }

    /**
     * @brief Creates a Shared Memory IPC transport using a @ref ShmConfig builder.
     */
    [[nodiscard]] static Transport create_shm(const ShmConfig& cfg,
                                              x3t_result_t* out_err = nullptr) noexcept {
        const x3t_shm_config_t raw = cfg.to_c();
        return create_shm(&raw, out_err);
    }

    /* ===================================================================== */
    /* Handle Management & Inspection                                        */
    /* ===================================================================== */

    /**
     * @brief Checks whether this wrapper owns a valid transport handle.
     */
    [[nodiscard]] bool valid() const noexcept {
        return handle_ != nullptr;
    }

    /**
     * @brief Boolean conversion equivalent to @ref valid().
     */
    [[nodiscard]] explicit operator bool() const noexcept {
        return valid();
    }

    /**
     * @brief Returns the underlying mutable C transport handle.
     */
    [[nodiscard]] x3t_transport_t* native_handle() noexcept {
        return handle_;
    }

    /**
     * @brief Returns the underlying const C transport handle.
     */
    [[nodiscard]] const x3t_transport_t* native_handle() const noexcept {
        return handle_;
    }

    /**
     * @brief Releases ownership of the underlying C handle without destroying it.
     */
    x3t_transport_t* release() noexcept {
        x3t_transport_t* t = handle_;
        handle_ = nullptr;
        return t;
    }

    /**
     * @brief Destroys the currently owned transport (if any) and optionally adopts @p new_handle.
     */
    void reset(x3t_transport_t* new_handle = nullptr) noexcept {
        if (handle_ == new_handle) {
            return;
        }
        if (handle_) {
            x3t_transport_destroy(handle_);
        }
        handle_ = new_handle;
    }

    /**
     * @brief Swaps handles with another Transport instance.
     */
    void swap(Transport& other) noexcept {
        std::swap(handle_, other.handle_);
    }

    /**
     * @brief Returns the driver's human-readable name (e.g. "udp", "tcp", "shm"), or "" if invalid.
     */
    [[nodiscard]] const char* driver_name() const noexcept {
        if (!handle_ || !handle_->ops || !handle_->ops->name) {
            return "";
        }
        return handle_->ops->name;
    }

    /* ===================================================================== */
    /* Lifecycle & Readiness                                                 */
    /* ===================================================================== */

    /**
     * @brief Opens the underlying communication channel.
     */
    x3t_result_t open() noexcept {
        if (!handle_) {
            return X3T_ERR_NOT_READY;
        }
        return x3t_transport_open(handle_);
    }

    /**
     * @brief Closes the underlying communication channel.
     */
    x3t_result_t close() noexcept {
        if (!handle_) {
            return X3T_ERR_NOT_READY;
        }
        return x3t_transport_close(handle_);
    }

    /**
     * @brief Polls the channel for readiness up to @p timeout_ms milliseconds.
     * @param timeout_ms Timeout in ms (0 = immediate non-blocking check, (uint32_t)-1 = infinite).
     * @return @c X3T_OK if ready, @c X3T_ERR_WOULD_BLOCK on timeout, or negative error code.
     */
    x3t_result_t poll(uint32_t timeout_ms) noexcept {
        if (!handle_) {
            return X3T_ERR_NOT_READY;
        }
        return x3t_transport_poll(handle_, timeout_ms);
    }

    /**
     * @brief Queries current driver capabilities and runtime limits (zero-filled if invalid).
     */
    [[nodiscard]] x3t_transport_caps_t caps() const noexcept {
        x3t_transport_caps_t out{};
        if (handle_) {
            x3t_transport_get_caps(handle_, &out);
        }
        return out;
    }

    /* ===================================================================== */
    /* Batch & Convenience Transmission                                      */
    /* ===================================================================== */

    /**
     * @brief Transmits a batch of scatter-gather outgoing messages.
     * @return Number of messages sent (>= 0), or negative @c x3t_result_t error code.
     */
    int send_batch(const x3t_tx_msg_t* msgs, size_t count) noexcept {
        if (!handle_) {
            return X3T_ERR_NOT_READY;
        }
        if (count == 0u) {
            return x3t_transport_send_batch(handle_, msgs, 0u);
        }
        if (!msgs) {
            return X3T_ERR_INVALID_ARG;
        }
        return x3t_transport_send_batch(handle_, msgs, count);
    }

    /**
     * @brief Transmits a single contiguous buffer to a specified destination endpoint.
     */
    int send(const Endpoint& dst, const void* data, size_t len, uint32_t flags = 0u) noexcept {
        if (!handle_) {
            return X3T_ERR_NOT_READY;
        }
        if (len > 0u && !data) {
            return X3T_ERR_INVALID_ARG;
        }
        x3t_iovec_t iov{data, len};
        x3t_tx_msg_t msg{};
        msg.dst = dst.native();
        msg.iov = (len > 0u) ? &iov : nullptr;
        msg.iov_count = (len > 0u) ? 1u : 0u;
        msg.flags = flags;
        return x3t_transport_send_batch(handle_, &msg, 1u);
    }

    /**
     * @brief Transmits a single contiguous buffer on a connected, one-destination, TCP, or SHM channel.
     */
    int send(const void* data, size_t len, uint32_t flags = 0u) noexcept {
        return send(Endpoint{}, data, len, flags);
    }

    /**
     * @brief Transmits a @c std::string_view payload to a specified destination endpoint.
     */
    int send(const Endpoint& dst, std::string_view payload) noexcept {
        return send(dst, payload.data(), payload.size(), 0u);
    }

    /**
     * @brief Transmits a @c std::string_view payload on a connected, one-destination, TCP, or SHM channel.
     */
    int send(std::string_view payload) noexcept {
        return send(Endpoint{}, payload.data(), payload.size(), 0u);
    }

    /**
     * @brief Transmits a single scatter-gather message from an @c x3t_iovec_t array to @p dst.
     */
    int send_iov(const Endpoint& dst,
                 const x3t_iovec_t* iov,
                 size_t iov_count,
                 uint32_t flags = 0u) noexcept {
        if (!handle_) {
            return X3T_ERR_NOT_READY;
        }
        if (iov_count > 0u && !iov) {
            return X3T_ERR_INVALID_ARG;
        }
        x3t_tx_msg_t msg{};
        msg.dst = dst.native();
        msg.iov = iov;
        msg.iov_count = iov_count;
        msg.flags = flags;
        return x3t_transport_send_batch(handle_, &msg, 1u);
    }

    /**
     * @brief Transmits a single scatter-gather message on a connected, one-destination, TCP, or SHM channel.
     */
    int send_iov(const x3t_iovec_t* iov, size_t iov_count, uint32_t flags = 0u) noexcept {
        return send_iov(Endpoint{}, iov, iov_count, flags);
    }

    /**
     * @brief Transmits a single scatter-gather message from an initializer list to @p dst.
     */
    int send_iov(const Endpoint& dst,
                 std::initializer_list<x3t_iovec_t> iovs,
                 uint32_t flags = 0u) noexcept {
        return send_iov(dst, iovs.begin(), iovs.size(), flags);
    }

    /**
     * @brief Transmits a single scatter-gather message from an initializer list on a connected channel.
     */
    int send_iov(std::initializer_list<x3t_iovec_t> iovs, uint32_t flags = 0u) noexcept {
        return send_iov(Endpoint{}, iovs.begin(), iovs.size(), flags);
    }

    /* ===================================================================== */
    /* Batch Reception & Release                                             */
    /* ===================================================================== */

    /**
     * @brief Receives a batch of incoming messages into a raw @c x3t_rx_msg_t array.
     * @note Caller must return received buffers via @ref release_batch().
     * @return Number of messages received (>= 0), or negative @c x3t_result_t error code.
     */
    int recv_batch(x3t_rx_msg_t* msgs, size_t max_count) noexcept {
        if (!handle_) {
            return X3T_ERR_NOT_READY;
        }
        if (max_count == 0u) {
            return x3t_transport_recv_batch(handle_, msgs, 0u);
        }
        if (!msgs) {
            return X3T_ERR_INVALID_ARG;
        }
        return x3t_transport_recv_batch(handle_, msgs, max_count);
    }

    /**
     * @brief Receives a batch of incoming messages into an RAII @ref RxBatch guard.
     *
     * Automatically releases any previously held buffers in @p batch prior to receiving.
     *
     * @tparam N Maximum capacity of @p batch.
     * @param batch Receive batch guard populated on success.
     * @return Number of messages received (>= 0), or negative @c x3t_result_t error code.
     */
    template <size_t N>
    int recv_batch(RxBatch<N>& batch) noexcept {
        batch.release();
        if (!handle_) {
            return X3T_ERR_NOT_READY;
        }
        const int rc = x3t_transport_recv_batch(handle_, batch.msgs_.data(), N);
        if (rc > 0) {
            const size_t raw_count = static_cast<size_t>(rc);
            assert(raw_count <= N && "Driver recv_batch returned count exceeding RxBatch capacity");
            const size_t safe_count = (std::min)(raw_count, N);
            batch.owner_ = handle_;
            batch.count_ = safe_count;
            return static_cast<int>(safe_count);
        }
        return rc;
    }

    /**
     * @brief Receives a batch into caller-supplied @p storage and returns an RAII @ref RxLease.
     * @param storage Array of at least @p max_count descriptors (must outlive the returned RxLease).
     * @param max_count Maximum messages to receive.
     * @param out_rc Optional pointer receiving the raw @c recv_batch return count or error code.
     * @return Valid RxLease owning the received count (empty if rc <= 0).
     */
    [[nodiscard]] RxLease recv_lease(x3t_rx_msg_t* storage,
                                     size_t max_count,
                                     int* out_rc = nullptr) noexcept {
        const int rc = recv_batch(storage, max_count);
        if (rc > 0) {
            const size_t raw_count = static_cast<size_t>(rc);
            assert(raw_count <= max_count && "Driver recv_batch returned count exceeding max_count");
            const size_t safe_count = (std::min)(raw_count, max_count);
            if (out_rc) {
                *out_rc = static_cast<int>(safe_count);
            }
            return RxLease(handle_, storage, safe_count);
        }
        if (out_rc) {
            *out_rc = rc;
        }
        return RxLease{};
    }

    /**
     * @brief Returns manually received message buffers back to the transport driver.
     */
    void release_batch(x3t_rx_msg_t* msgs, size_t count) noexcept {
        if (handle_ && msgs && count > 0u) {
            x3t_transport_release_batch(handle_, msgs, count);
        }
    }

    /* ===================================================================== */
    /* Generic Typed & Raw Options                                           */
    /* ===================================================================== */

    /**
     * @brief Low-level untyped option setter forwarding directly to @c x3t_transport_set_opt().
     */
    x3t_result_t set_opt_raw(uint32_t opt, void* optval, size_t optlen) noexcept {
        if (!handle_) {
            return X3T_ERR_NOT_READY;
        }
        return x3t_transport_set_opt(handle_, opt, optval, optlen);
    }

    /**
     * @brief Low-level untyped option getter forwarding directly to @c x3t_transport_get_opt().
     */
    x3t_result_t get_opt_raw(uint32_t opt, void* optval, size_t* optlen) const noexcept {
        if (!handle_) {
            return X3T_ERR_NOT_READY;
        }
        return x3t_transport_get_opt(handle_, opt, optval, optlen);
    }

    /**
     * @brief Sets a typed option by mutable reference, allowing driver clamping write-back.
     * @tparam T Trivially copyable, non-const option value type.
     * @param opt Option identifier.
     * @param val In/out option value (updated in place if driver returns @c X3T_OK_CLAMPED).
     */
    template <typename T, std::enable_if_t<!std::is_const_v<T>, int> = 0>
    x3t_result_t set_opt(uint32_t opt, T& val) noexcept {
        static_assert(std::is_trivially_copyable_v<T>,
                      "Transport option value type T must be trivially copyable");
        if (!handle_) {
            return X3T_ERR_NOT_READY;
        }
        return x3t_transport_set_opt(handle_, opt, static_cast<void*>(&val), sizeof(T));
    }

    /**
     * @brief Sets a typed option from a const reference or temporary rvalue.
     * @tparam T Trivially copyable option value type.
     */
    template <typename T>
    x3t_result_t set_opt(uint32_t opt, const T& val) noexcept {
        static_assert(std::is_trivially_copyable_v<T>,
                      "Transport option value type T must be trivially copyable");
        if (!handle_) {
            return X3T_ERR_NOT_READY;
        }
        T tmp = val;
        return x3t_transport_set_opt(handle_, opt, static_cast<void*>(&tmp), sizeof(T));
    }

    /**
     * @brief Queries a typed transport option.
     * @tparam T Trivially copyable, default-constructible option value type.
     * @param opt Option identifier.
     * @param out_err Optional pointer receiving the exact @c x3t_result_t code.
     * @return Option value wrapped in @c std::optional<T>, or @c std::nullopt on failure.
     */
    template <typename T>
    [[nodiscard]] std::optional<T> get_opt(uint32_t opt,
                                           x3t_result_t* out_err = nullptr) const noexcept {
        static_assert(std::is_trivially_copyable_v<T>,
                      "Transport option value type T must be trivially copyable");
        static_assert(std::is_default_constructible_v<T>,
                      "Transport option value type T must be default constructible");
        if (!handle_) {
            if (out_err) {
                *out_err = X3T_ERR_NOT_READY;
            }
            return std::nullopt;
        }
        T val{};
        size_t len = sizeof(T);
        const x3t_result_t err = x3t_transport_get_opt(handle_, opt, static_cast<void*>(&val), &len);
        if (err < X3T_OK) {
            if (out_err) {
                *out_err = err;
            }
            return std::nullopt;
        }
        if (len < sizeof(T)) {
            if (out_err) {
                *out_err = X3T_ERR_INVALID_ARG;
            }
            return std::nullopt;
        }
        if (out_err) {
            *out_err = err;
        }
        return val;
    }

    /* ===================================================================== */
    /* Standard Transport Options                                            */
    /* ===================================================================== */

    /**
     * @brief Sets maximum payload MTU in bytes; writes back clamped MTU if @c X3T_OK_CLAMPED.
     */
    x3t_result_t set_max_payload_size(uint32_t& mtu) noexcept {
        return set_opt(X3T_OPT_MAX_PAYLOAD_SIZE, mtu);
    }

    /**
     * @brief Sets maximum payload MTU in bytes from a const value or literal.
     */
    x3t_result_t set_max_payload_size(const uint32_t& mtu) noexcept {
        return set_opt(X3T_OPT_MAX_PAYLOAD_SIZE, mtu);
    }

    /**
     * @brief Queries the effective maximum payload MTU in bytes.
     */
    [[nodiscard]] std::optional<uint32_t> max_payload_size(x3t_result_t* out_err = nullptr) const noexcept {
        return get_opt<uint32_t>(X3T_OPT_MAX_PAYLOAD_SIZE, out_err);
    }

    /**
     * @brief Sets the underlying OS/driver receive buffer size in bytes.
     */
    x3t_result_t set_rcvbuf_size(uint32_t bytes) noexcept {
        return set_opt(X3T_OPT_RCVBUF_SIZE, bytes);
    }

    /**
     * @brief Sets the underlying OS/driver receive buffer size in bytes; writes back clamped value on @c X3T_OK_CLAMPED.
     */
    x3t_result_t set_rcvbuf_size(uint32_t* inout_bytes) noexcept {
        if (!inout_bytes) {
            return X3T_ERR_INVALID_ARG;
        }
        return set_opt(X3T_OPT_RCVBUF_SIZE, *inout_bytes);
    }

    /**
     * @brief Queries the underlying OS/driver receive buffer size in bytes.
     */
    [[nodiscard]] std::optional<uint32_t> rcvbuf_size(x3t_result_t* out_err = nullptr) const noexcept {
        return get_opt<uint32_t>(X3T_OPT_RCVBUF_SIZE, out_err);
    }

    /**
     * @brief Sets the underlying OS/driver send buffer size in bytes.
     */
    x3t_result_t set_sndbuf_size(uint32_t bytes) noexcept {
        return set_opt(X3T_OPT_SNDBUF_SIZE, bytes);
    }

    /**
     * @brief Sets the underlying OS/driver send buffer size in bytes; writes back clamped value on @c X3T_OK_CLAMPED.
     */
    x3t_result_t set_sndbuf_size(uint32_t* inout_bytes) noexcept {
        if (!inout_bytes) {
            return X3T_ERR_INVALID_ARG;
        }
        return set_opt(X3T_OPT_SNDBUF_SIZE, *inout_bytes);
    }

    /**
     * @brief Queries the underlying OS/driver send buffer size in bytes.
     */
    [[nodiscard]] std::optional<uint32_t> sndbuf_size(x3t_result_t* out_err = nullptr) const noexcept {
        return get_opt<uint32_t>(X3T_OPT_SNDBUF_SIZE, out_err);
    }

    /**
     * @brief Enables or disables non-blocking I/O mode.
     */
    x3t_result_t set_nonblocking(bool enabled) noexcept {
        const uint32_t v = enabled ? 1u : 0u;
        return set_opt(X3T_OPT_NONBLOCKING, v);
    }

    /**
     * @brief Queries whether non-blocking I/O mode is active.
     */
    [[nodiscard]] std::optional<bool> is_nonblocking(x3t_result_t* out_err = nullptr) const noexcept {
        return get_bool_opt(X3T_OPT_NONBLOCKING, out_err);
    }

    /**
     * @brief Sets the default I/O timeout in milliseconds.
     */
    x3t_result_t set_timeout_ms(uint32_t ms) noexcept {
        return set_opt(X3T_OPT_TIMEOUT_MS, ms);
    }

    /**
     * @brief Queries the configured I/O timeout in milliseconds.
     */
    [[nodiscard]] std::optional<uint32_t> timeout_ms(x3t_result_t* out_err = nullptr) const noexcept {
        return get_opt<uint32_t>(X3T_OPT_TIMEOUT_MS, out_err);
    }

    /**
     * @brief Enables or disables broadcast transmission.
     */
    x3t_result_t set_broadcast(bool enabled) noexcept {
        const uint32_t v = enabled ? 1u : 0u;
        return set_opt(X3T_OPT_BROADCAST, v);
    }

    /**
     * @brief Queries whether broadcast transmission is enabled.
     */
    [[nodiscard]] std::optional<bool> is_broadcast(x3t_result_t* out_err = nullptr) const noexcept {
        return get_bool_opt(X3T_OPT_BROADCAST, out_err);
    }

    /**
     * @brief Injects a custom raw @c x3t_mempool_t* for RX buffer loans (nullptr restores internal pool).
     * @note The custom pool must outlive this Transport and all active @ref RxBatch instances.
     */
    x3t_result_t set_mempool(x3t_mempool_t* pool) noexcept {
        return set_opt(X3T_OPT_MEMPOOL, pool);
    }

    /**
     * @brief Injects a custom @ref MemPool for RX buffer loans.
     * @note @p pool must outlive this Transport and all active @ref RxBatch instances.
     */
    x3t_result_t set_mempool(MemPool& pool) noexcept {
        return set_mempool(pool.native_handle());
    }

    /**
     * @brief Queries the currently configured RX @c x3t_mempool_t* (nullptr if none/invalid).
     */
    [[nodiscard]] x3t_mempool_t* mempool(x3t_result_t* out_err = nullptr) const noexcept {
        const auto p = get_opt<x3t_mempool_t*>(X3T_OPT_MEMPOOL, out_err);
        return p.has_value() ? *p : nullptr;
    }

    /**
     * @brief Associates the transport with a single fixed destination endpoint.
     */
    x3t_result_t set_one_destination(const Endpoint& dst) noexcept {
        return set_opt(X3T_OPT_USE_ONE_DESTINATION, dst.native());
    }

    /**
     * @brief Dissolves any fixed single-destination association.
     */
    x3t_result_t clear_one_destination() noexcept {
        const uint32_t disable = 0u;
        return set_opt(X3T_OPT_USE_ONE_DESTINATION, disable);
    }

    /**
     * @brief Queries the active single-destination endpoint, if configured/connected.
     */
    [[nodiscard]] std::optional<Endpoint> one_destination(x3t_result_t* out_err = nullptr) const noexcept {
        const auto ep = get_opt<x3t_endpoint_t>(X3T_OPT_USE_ONE_DESTINATION, out_err);
        if (!ep.has_value()) {
            return std::nullopt;
        }
        return Endpoint(*ep);
    }

protected:
    [[nodiscard]] std::optional<bool> get_bool_opt(uint32_t opt,
                                                   x3t_result_t* out_err = nullptr) const noexcept {
        const auto v = get_opt<uint32_t>(opt, out_err);
        if (!v.has_value()) {
            return std::nullopt;
        }
        return (*v != 0u);
    }

    x3t_transport_t* handle_ = nullptr;
};

/* ========================================================================= */
/* UdpTransport                                                              */
/* ========================================================================= */

/**
 * @class UdpTransport
 * @brief Zero-overhead specialized RAII wrapper for UDP datagram transports.
 * @note Non-polymorphic value-handle subclass of @ref Transport (adds zero data members).
 */
class UdpTransport final : public Transport {
public:
    UdpTransport() noexcept = default;
    explicit UdpTransport(x3t_transport_t* handle) noexcept : Transport(handle) {}
    ~UdpTransport() noexcept = default;

    UdpTransport(const UdpTransport&) = delete;
    UdpTransport& operator=(const UdpTransport&) = delete;
    UdpTransport(UdpTransport&&) noexcept = default;
    UdpTransport& operator=(UdpTransport&&) noexcept = default;

    /**
     * @brief Creates a heap-allocated UDP transport instance.
     */
    [[nodiscard]] static UdpTransport create(const x3t_inet_udp_config_t* cfg = nullptr,
                                             x3t_result_t* out_err = nullptr) noexcept {
        x3t_transport_t* t = nullptr;
        const x3t_result_t err = x3t_transport_create_udp(&t, cfg);
        if (out_err) {
            *out_err = err;
        }
        return (ok(err) && t) ? UdpTransport(t) : UdpTransport{};
    }

    /**
     * @brief Creates a heap-allocated UDP transport instance from a @ref UdpConfig.
     */
    [[nodiscard]] static UdpTransport create(const UdpConfig& cfg,
                                             x3t_result_t* out_err = nullptr) noexcept {
        const x3t_inet_udp_config_t raw = cfg.to_c();
        return create(&raw, out_err);
    }

    /**
     * @brief Initializes a UDP transport inside caller-provided static storage.
     */
    [[nodiscard]] static UdpTransport init_static(void* storage,
                                                  size_t storage_size,
                                                  const x3t_inet_udp_config_t* cfg = nullptr,
                                                  x3t_result_t* out_err = nullptr) noexcept {
        auto* t = static_cast<x3t_transport_t*>(storage);
        const x3t_result_t err = x3t_transport_init_static(t, storage_size, &x3t_transport_udp_ops, cfg);
        if (out_err) {
            *out_err = err;
        }
        return ok(err) ? UdpTransport(t) : UdpTransport{};
    }

    /**
     * @brief Initializes a UDP transport inside caller-provided static storage from a @ref UdpConfig.
     */
    [[nodiscard]] static UdpTransport init_static(void* storage,
                                                  size_t storage_size,
                                                  const UdpConfig& cfg,
                                                  x3t_result_t* out_err = nullptr) noexcept {
        const x3t_inet_udp_config_t raw = cfg.to_c();
        return init_static(storage, storage_size, &raw, out_err);
    }

    /**
     * @brief Initializes a UDP transport inside a @ref StaticStorage block.
     */
    template <size_t StorageBytes>
    [[nodiscard]] static UdpTransport init_static(StaticStorage<StorageBytes>& storage,
                                                  const x3t_inet_udp_config_t* cfg = nullptr,
                                                  x3t_result_t* out_err = nullptr) noexcept {
        return init_static(storage.data(), storage.size(), cfg, out_err);
    }

    /**
     * @brief Initializes a UDP transport inside a @ref StaticStorage block from a @ref UdpConfig.
     */
    template <size_t StorageBytes>
    [[nodiscard]] static UdpTransport init_static(StaticStorage<StorageBytes>& storage,
                                                  const UdpConfig& cfg,
                                                  x3t_result_t* out_err = nullptr) noexcept {
        return init_static(storage.data(), storage.size(), cfg, out_err);
    }

    /**
     * @brief Enables or disables @c SO_REUSEADDR.
     */
    x3t_result_t set_reuseaddr(bool enabled) noexcept {
        const uint32_t v = enabled ? 1u : 0u;
        return set_opt(X3T_OPT_INET_REUSEADDR, v);
    }

    /**
     * @brief Queries whether @c SO_REUSEADDR is enabled.
     */
    [[nodiscard]] std::optional<bool> is_reuseaddr(x3t_result_t* out_err = nullptr) const noexcept {
        return get_bool_opt(X3T_OPT_INET_REUSEADDR, out_err);
    }

    /**
     * @brief Enables or disables @c SO_REUSEPORT (RSS flow distribution where supported).
     */
    x3t_result_t set_reuseport(bool enabled) noexcept {
        const uint32_t v = enabled ? 1u : 0u;
        return set_opt(X3T_OPT_INET_REUSEPORT, v);
    }

    /**
     * @brief Queries whether @c SO_REUSEPORT is enabled.
     */
    [[nodiscard]] std::optional<bool> is_reuseport(x3t_result_t* out_err = nullptr) const noexcept {
        return get_bool_opt(X3T_OPT_INET_REUSEPORT, out_err);
    }

    /**
     * @brief Sets the local UDP bind port in host byte order (must be called before @ref open()).
     */
    x3t_result_t set_bind_port(uint16_t host_port) noexcept {
        return set_opt(X3T_OPT_INET_BIND_PORT, host_port);
    }

    /**
     * @brief Queries the local bound UDP port in host byte order (resolves ephemeral ports after open).
     */
    [[nodiscard]] std::optional<uint16_t> bind_port(x3t_result_t* out_err = nullptr) const noexcept {
        return get_opt<uint16_t>(X3T_OPT_INET_BIND_PORT, out_err);
    }

    /**
     * @brief Sets the local bind IPv4 address in network byte order (must be called before @ref open()).
     */
    x3t_result_t set_bind_ip(uint32_t ip_net_order) noexcept {
        return set_opt(X3T_OPT_INET_BIND_IP, ip_net_order);
    }

    /**
     * @brief Queries the local bind IPv4 address in network byte order.
     */
    [[nodiscard]] std::optional<uint32_t> bind_ip(x3t_result_t* out_err = nullptr) const noexcept {
        return get_opt<uint32_t>(X3T_OPT_INET_BIND_IP, out_err);
    }

    /**
     * @brief Queries the native OS socket handle (@c SOCKET on Windows, file descriptor on Unix).
     */
    [[nodiscard]] std::optional<uintptr_t> socket_handle(x3t_result_t* out_err = nullptr) const noexcept {
        return get_opt<uintptr_t>(X3T_OPT_INET_SOCKET_HANDLE, out_err);
    }

    /**
     * @brief Queries hardware Receive Side Scaling (RSS) capabilities of the bound interface.
     */
    [[nodiscard]] std::optional<x3t_inet_rss_info_t> query_rss_info(x3t_result_t* out_err = nullptr) const noexcept {
        return get_opt<x3t_inet_rss_info_t>(X3T_OPT_INET_RSS_INFO, out_err);
    }
};

/* ========================================================================= */
/* TcpTransport                                                              */
/* ========================================================================= */

/**
 * @class TcpTransport
 * @brief Zero-overhead specialized RAII wrapper for framed TCP stream transports.
 * @note Non-polymorphic value-handle subclass of @ref Transport (adds zero data members).
 */
class TcpTransport final : public Transport {
public:
    TcpTransport() noexcept = default;
    explicit TcpTransport(x3t_transport_t* handle) noexcept : Transport(handle) {}
    ~TcpTransport() noexcept = default;

    TcpTransport(const TcpTransport&) = delete;
    TcpTransport& operator=(const TcpTransport&) = delete;
    TcpTransport(TcpTransport&&) noexcept = default;
    TcpTransport& operator=(TcpTransport&&) noexcept = default;

    /**
     * @brief Creates a heap-allocated TCP transport instance.
     */
    [[nodiscard]] static TcpTransport create(const x3t_inet_tcp_config_t* cfg = nullptr,
                                             x3t_result_t* out_err = nullptr) noexcept {
        x3t_transport_t* t = nullptr;
        const x3t_result_t err = x3t_transport_create_tcp(&t, cfg);
        if (out_err) {
            *out_err = err;
        }
        return (ok(err) && t) ? TcpTransport(t) : TcpTransport{};
    }

    /**
     * @brief Creates a heap-allocated TCP transport instance from a @ref TcpConfig.
     */
    [[nodiscard]] static TcpTransport create(const TcpConfig& cfg,
                                             x3t_result_t* out_err = nullptr) noexcept {
        const x3t_inet_tcp_config_t raw = cfg.to_c();
        return create(&raw, out_err);
    }

    /**
     * @brief Initializes a TCP transport inside caller-provided static storage.
     */
    [[nodiscard]] static TcpTransport init_static(void* storage,
                                                  size_t storage_size,
                                                  const x3t_inet_tcp_config_t* cfg = nullptr,
                                                  x3t_result_t* out_err = nullptr) noexcept {
        auto* t = static_cast<x3t_transport_t*>(storage);
        const x3t_result_t err = x3t_transport_init_static(t, storage_size, &x3t_transport_tcp_ops, cfg);
        if (out_err) {
            *out_err = err;
        }
        return ok(err) ? TcpTransport(t) : TcpTransport{};
    }

    /**
     * @brief Initializes a TCP transport inside caller-provided static storage from a @ref TcpConfig.
     */
    [[nodiscard]] static TcpTransport init_static(void* storage,
                                                  size_t storage_size,
                                                  const TcpConfig& cfg,
                                                  x3t_result_t* out_err = nullptr) noexcept {
        const x3t_inet_tcp_config_t raw = cfg.to_c();
        return init_static(storage, storage_size, &raw, out_err);
    }

    /**
     * @brief Initializes a TCP transport inside a @ref StaticStorage block.
     */
    template <size_t StorageBytes>
    [[nodiscard]] static TcpTransport init_static(StaticStorage<StorageBytes>& storage,
                                                  const x3t_inet_tcp_config_t* cfg = nullptr,
                                                  x3t_result_t* out_err = nullptr) noexcept {
        return init_static(storage.data(), storage.size(), cfg, out_err);
    }

    /**
     * @brief Initializes a TCP transport inside a @ref StaticStorage block from a @ref TcpConfig.
     */
    template <size_t StorageBytes>
    [[nodiscard]] static TcpTransport init_static(StaticStorage<StorageBytes>& storage,
                                                  const TcpConfig& cfg,
                                                  x3t_result_t* out_err = nullptr) noexcept {
        return init_static(storage.data(), storage.size(), cfg, out_err);
    }

    /**
     * @brief Enables or disables @c SO_REUSEADDR.
     */
    x3t_result_t set_reuseaddr(bool enabled) noexcept {
        const uint32_t v = enabled ? 1u : 0u;
        return set_opt(X3T_OPT_INET_REUSEADDR, v);
    }

    /**
     * @brief Queries whether @c SO_REUSEADDR is enabled.
     */
    [[nodiscard]] std::optional<bool> is_reuseaddr(x3t_result_t* out_err = nullptr) const noexcept {
        return get_bool_opt(X3T_OPT_INET_REUSEADDR, out_err);
    }

    /**
     * @brief Sets the local TCP bind/listen port in host byte order (before @ref open()).
     */
    x3t_result_t set_bind_port(uint16_t host_port) noexcept {
        return set_opt(X3T_OPT_INET_BIND_PORT, host_port);
    }

    /**
     * @brief Queries the local bound TCP port in host byte order.
     */
    [[nodiscard]] std::optional<uint16_t> bind_port(x3t_result_t* out_err = nullptr) const noexcept {
        return get_opt<uint16_t>(X3T_OPT_INET_BIND_PORT, out_err);
    }

    /**
     * @brief Sets the local bind IPv4 address in network byte order (before @ref open()).
     */
    x3t_result_t set_bind_ip(uint32_t ip_net_order) noexcept {
        return set_opt(X3T_OPT_INET_BIND_IP, ip_net_order);
    }

    /**
     * @brief Queries the local bind IPv4 address in network byte order.
     */
    [[nodiscard]] std::optional<uint32_t> bind_ip(x3t_result_t* out_err = nullptr) const noexcept {
        return get_opt<uint32_t>(X3T_OPT_INET_BIND_IP, out_err);
    }

    /**
     * @brief Enables or disables @c TCP_NODELAY (disables Nagle's algorithm when true).
     */
    x3t_result_t set_nodelay(bool enabled) noexcept {
        const uint32_t v = enabled ? 1u : 0u;
        return set_opt(X3T_OPT_INET_TCP_NODELAY, v);
    }

    /**
     * @brief Queries whether @c TCP_NODELAY is enabled.
     */
    [[nodiscard]] std::optional<bool> is_nodelay(x3t_result_t* out_err = nullptr) const noexcept {
        return get_bool_opt(X3T_OPT_INET_TCP_NODELAY, out_err);
    }

    /**
     * @brief Enables or disables TCP keep-alive probes (@c SO_KEEPALIVE).
     */
    x3t_result_t set_keepalive(bool enabled) noexcept {
        const uint32_t v = enabled ? 1u : 0u;
        return set_opt(X3T_OPT_INET_TCP_KEEPALIVE, v);
    }

    /**
     * @brief Queries whether TCP keep-alive probes (@c SO_KEEPALIVE) are enabled.
     */
    [[nodiscard]] std::optional<bool> is_keepalive(x3t_result_t* out_err = nullptr) const noexcept {
        return get_bool_opt(X3T_OPT_INET_TCP_KEEPALIVE, out_err);
    }

    /**
     * @brief Enables or disables @c SO_REUSEPORT (where supported).
     */
    x3t_result_t set_reuseport(bool enabled) noexcept {
        const uint32_t v = enabled ? 1u : 0u;
        return set_opt(X3T_OPT_INET_REUSEPORT, v);
    }

    /**
     * @brief Queries whether @c SO_REUSEPORT is enabled.
     */
    [[nodiscard]] std::optional<bool> is_reuseport(x3t_result_t* out_err = nullptr) const noexcept {
        return get_bool_opt(X3T_OPT_INET_REUSEPORT, out_err);
    }

    /**
     * @brief Sets the server listen backlog queue depth (before @ref open()).
     */
    x3t_result_t set_backlog(uint32_t depth) noexcept {
        return set_opt(X3T_OPT_INET_TCP_BACKLOG, depth);
    }

    /**
     * @brief Queries the configured server listen backlog queue depth.
     */
    [[nodiscard]] std::optional<uint32_t> backlog(x3t_result_t* out_err = nullptr) const noexcept {
        return get_opt<uint32_t>(X3T_OPT_INET_TCP_BACKLOG, out_err);
    }

    /**
     * @brief Configures maximum simultaneous connected clients (server mode); writes back clamped count on @c X3T_OK_CLAMPED.
     */
    x3t_result_t set_max_clients(uint32_t& count) noexcept {
        return set_opt(X3T_OPT_INET_TCP_MAX_CLIENTS, count);
    }

    /**
     * @brief Configures maximum simultaneous connected clients (server mode) from a const value or literal.
     */
    x3t_result_t set_max_clients(const uint32_t& count) noexcept {
        return set_opt(X3T_OPT_INET_TCP_MAX_CLIENTS, count);
    }

    /**
     * @brief Queries configured maximum simultaneous connected clients.
     */
    [[nodiscard]] std::optional<uint32_t> max_clients(x3t_result_t* out_err = nullptr) const noexcept {
        return get_opt<uint32_t>(X3T_OPT_INET_TCP_MAX_CLIENTS, out_err);
    }

    /**
     * @brief Queries current count of active connected clients (server mode).
     */
    [[nodiscard]] std::optional<uint32_t> client_count(x3t_result_t* out_err = nullptr) const noexcept {
        return get_opt<uint32_t>(X3T_OPT_INET_TCP_CLIENT_COUNT, out_err);
    }

    /**
     * @brief Sets the idle connection timeout in milliseconds for server clients (0 = disabled).
     */
    x3t_result_t set_idle_timeout_ms(uint32_t ms) noexcept {
        return set_opt(X3T_OPT_INET_TCP_IDLE_TIMEOUT_MS, ms);
    }

    /**
     * @brief Queries the configured idle connection timeout in milliseconds.
     */
    [[nodiscard]] std::optional<uint32_t> idle_timeout_ms(x3t_result_t* out_err = nullptr) const noexcept {
        return get_opt<uint32_t>(X3T_OPT_INET_TCP_IDLE_TIMEOUT_MS, out_err);
    }

    /**
     * @brief Sets the partial-frame completion timeout in milliseconds for server clients (0 = disabled).
     */
    x3t_result_t set_frame_timeout_ms(uint32_t ms) noexcept {
        return set_opt(X3T_OPT_INET_TCP_FRAME_TIMEOUT_MS, ms);
    }

    /**
     * @brief Queries the configured partial-frame completion timeout in milliseconds.
     */
    [[nodiscard]] std::optional<uint32_t> frame_timeout_ms(x3t_result_t* out_err = nullptr) const noexcept {
        return get_opt<uint32_t>(X3T_OPT_INET_TCP_FRAME_TIMEOUT_MS, out_err);
    }

    /**
     * @brief Sets the maximum simultaneous connections per source IPv4 address (0 = unlimited);
     *        writes back clamped value on @c X3T_OK_CLAMPED.
     */
    x3t_result_t set_max_per_ip(uint32_t& count) noexcept {
        return set_opt(X3T_OPT_INET_TCP_MAX_PER_IP, count);
    }

    /**
     * @brief Sets the maximum simultaneous connections per source IPv4 address (0 = unlimited)
     *        from a const value or literal.
     */
    x3t_result_t set_max_per_ip(const uint32_t& count) noexcept {
        return set_opt(X3T_OPT_INET_TCP_MAX_PER_IP, count);
    }

    /**
     * @brief Queries the configured per-IP connection limit.
     */
    [[nodiscard]] std::optional<uint32_t> max_per_ip(x3t_result_t* out_err = nullptr) const noexcept {
        return get_opt<uint32_t>(X3T_OPT_INET_TCP_MAX_PER_IP, out_err);
    }

    /**
     * @brief Configures TCP operating role (true = server, false = client; before @ref open()).
     */
    x3t_result_t set_is_server(bool server_mode) noexcept {
        const uint32_t v = server_mode ? 1u : 0u;
        return set_opt(X3T_OPT_INET_TCP_IS_SERVER, v);
    }

    /**
     * @brief Queries whether this instance is configured in TCP server mode.
     */
    [[nodiscard]] std::optional<bool> is_server(x3t_result_t* out_err = nullptr) const noexcept {
        return get_bool_opt(X3T_OPT_INET_TCP_IS_SERVER, out_err);
    }

    /**
     * @brief Queries the active native OS socket handle.
     */
    [[nodiscard]] std::optional<uintptr_t> socket_handle(x3t_result_t* out_err = nullptr) const noexcept {
        return get_opt<uintptr_t>(X3T_OPT_INET_SOCKET_HANDLE, out_err);
    }

    /**
     * @brief Queries hardware Receive Side Scaling (RSS) capabilities of the bound interface.
     */
    [[nodiscard]] std::optional<x3t_inet_rss_info_t> query_rss_info(x3t_result_t* out_err = nullptr) const noexcept {
        return get_opt<x3t_inet_rss_info_t>(X3T_OPT_INET_RSS_INFO, out_err);
    }
};

/* ========================================================================= */
/* ShmTransport                                                              */
/* ========================================================================= */

/**
 * @class ShmTransport
 * @brief Zero-overhead specialized RAII wrapper for lock-free Shared Memory IPC transports.
 * @note Non-polymorphic value-handle subclass of @ref Transport (adds zero data members).
 */
class ShmTransport final : public Transport {
public:
    ShmTransport() noexcept = default;
    explicit ShmTransport(x3t_transport_t* handle) noexcept : Transport(handle) {}
    ~ShmTransport() noexcept = default;

    ShmTransport(const ShmTransport&) = delete;
    ShmTransport& operator=(const ShmTransport&) = delete;
    ShmTransport(ShmTransport&&) noexcept = default;
    ShmTransport& operator=(ShmTransport&&) noexcept = default;

    /**
     * @brief Creates a heap-allocated Shared Memory IPC transport instance.
     */
    [[nodiscard]] static ShmTransport create(const x3t_shm_config_t* cfg = nullptr,
                                             x3t_result_t* out_err = nullptr) noexcept {
        x3t_transport_t* t = nullptr;
        const x3t_result_t err = x3t_transport_create_shm(&t, cfg);
        if (out_err) {
            *out_err = err;
        }
        return (ok(err) && t) ? ShmTransport(t) : ShmTransport{};
    }

    /**
     * @brief Creates a heap-allocated Shared Memory IPC transport instance from a @ref ShmConfig.
     */
    [[nodiscard]] static ShmTransport create(const ShmConfig& cfg,
                                             x3t_result_t* out_err = nullptr) noexcept {
        const x3t_shm_config_t raw = cfg.to_c();
        return create(&raw, out_err);
    }

    /**
     * @brief Initializes a Shared Memory IPC transport inside caller-provided static storage.
     */
    [[nodiscard]] static ShmTransport init_static(void* storage,
                                                  size_t storage_size,
                                                  const x3t_shm_config_t* cfg = nullptr,
                                                  x3t_result_t* out_err = nullptr) noexcept {
        auto* t = static_cast<x3t_transport_t*>(storage);
        const x3t_result_t err = x3t_transport_init_static(t, storage_size, &x3t_transport_shm_ops, cfg);
        if (out_err) {
            *out_err = err;
        }
        return ok(err) ? ShmTransport(t) : ShmTransport{};
    }

    /**
     * @brief Initializes a Shared Memory IPC transport inside static storage from a @ref ShmConfig.
     */
    [[nodiscard]] static ShmTransport init_static(void* storage,
                                                  size_t storage_size,
                                                  const ShmConfig& cfg,
                                                  x3t_result_t* out_err = nullptr) noexcept {
        const x3t_shm_config_t raw = cfg.to_c();
        return init_static(storage, storage_size, &raw, out_err);
    }

    /**
     * @brief Initializes a Shared Memory IPC transport inside a @ref StaticStorage block.
     */
    template <size_t StorageBytes>
    [[nodiscard]] static ShmTransport init_static(StaticStorage<StorageBytes>& storage,
                                                  const x3t_shm_config_t* cfg = nullptr,
                                                  x3t_result_t* out_err = nullptr) noexcept {
        return init_static(storage.data(), storage.size(), cfg, out_err);
    }

    /**
     * @brief Initializes a Shared Memory IPC transport inside a @ref StaticStorage block from a @ref ShmConfig.
     */
    template <size_t StorageBytes>
    [[nodiscard]] static ShmTransport init_static(StaticStorage<StorageBytes>& storage,
                                                  const ShmConfig& cfg,
                                                  x3t_result_t* out_err = nullptr) noexcept {
        return init_static(storage.data(), storage.size(), cfg, out_err);
    }

    /**
     * @brief Configures the SHM channel name prior to @ref open() (characters in @c [A-Za-z0-9_.-]).
     */
    x3t_result_t set_channel_name(std::string_view name) noexcept {
        if (!handle_) {
            return X3T_ERR_NOT_READY;
        }
        if (name.empty() || name.size() >= X3T_SHM_MAX_NAME_LEN ||
            name.find('\0') != std::string_view::npos) {
            return X3T_ERR_INVALID_ARG;
        }
        char buf[X3T_SHM_MAX_NAME_LEN]{};
        std::memcpy(buf, name.data(), name.size());
        buf[name.size()] = '\0';
        return x3t_transport_set_opt(handle_, X3T_OPT_SHM_CHANNEL_NAME, buf, name.size() + 1u);
    }

    /**
     * @brief Queries the configured SHM channel name into a caller-supplied buffer (zero heap).
     */
    x3t_result_t channel_name(char* dst, size_t dstlen) const noexcept {
        if (!handle_) {
            return X3T_ERR_NOT_READY;
        }
        if (!dst || dstlen == 0u) {
            return X3T_ERR_INVALID_ARG;
        }
        size_t len = dstlen;
        return x3t_transport_get_opt(handle_, X3T_OPT_SHM_CHANNEL_NAME, dst, &len);
    }

    /**
     * @brief Queries the configured SHM channel name as a @c std::string.
     */
    [[nodiscard]] std::optional<std::string> channel_name(x3t_result_t* out_err = nullptr) const {
        if (!handle_) {
            if (out_err) {
                *out_err = X3T_ERR_NOT_READY;
            }
            return std::nullopt;
        }
        char buf[X3T_SHM_MAX_NAME_LEN]{};
        size_t len = sizeof(buf);
        const x3t_result_t err = x3t_transport_get_opt(handle_, X3T_OPT_SHM_CHANNEL_NAME, buf, &len);
        if (out_err) {
            *out_err = err;
        }
        if (err < X3T_OK) {
            return std::nullopt;
        }
        buf[X3T_SHM_MAX_NAME_LEN - 1u] = '\0';
        if (len > 0u && len <= sizeof(buf) && buf[len - 1u] == '\0') {
            return std::string(buf, len - 1u);
        }
        return std::string(buf);
    }

    /**
     * @brief Configures SHM operating role (true = server/creator, false = client/attacher; before open).
     */
    x3t_result_t set_is_server(bool server_mode) noexcept {
        const uint32_t v = server_mode ? 1u : 0u;
        return set_opt(X3T_OPT_SHM_IS_SERVER, v);
    }

    /**
     * @brief Queries whether this SHM endpoint is configured as server/creator.
     */
    [[nodiscard]] std::optional<bool> is_server(x3t_result_t* out_err = nullptr) const noexcept {
        return get_bool_opt(X3T_OPT_SHM_IS_SERVER, out_err);
    }

    /**
     * @brief Sets per-direction ring capacity in bytes (rounded up to power of 2 & clamped).
     * @param bytes In/out ring size; updated with effective value when @c X3T_OK_CLAMPED is returned.
     */
    x3t_result_t set_ring_size(uint32_t& bytes) noexcept {
        return set_opt(X3T_OPT_SHM_RING_SIZE, bytes);
    }

    /**
     * @brief Sets per-direction ring capacity in bytes from a const value or literal.
     */
    x3t_result_t set_ring_size(const uint32_t& bytes) noexcept {
        return set_opt(X3T_OPT_SHM_RING_SIZE, bytes);
    }

    /**
     * @brief Queries the effective per-direction ring capacity in bytes.
     */
    [[nodiscard]] std::optional<uint32_t> ring_size(x3t_result_t* out_err = nullptr) const noexcept {
        return get_opt<uint32_t>(X3T_OPT_SHM_RING_SIZE, out_err);
    }

    /**
     * @brief Sets the number of busy-wait spin iterations before sleeping on OS primitives.
     */
    x3t_result_t set_spin_count(uint32_t spins) noexcept {
        return set_opt(X3T_OPT_SHM_SPIN_COUNT, spins);
    }

    /**
     * @brief Queries the configured busy-wait spin count.
     */
    [[nodiscard]] std::optional<uint32_t> spin_count(x3t_result_t* out_err = nullptr) const noexcept {
        return get_opt<uint32_t>(X3T_OPT_SHM_SPIN_COUNT, out_err);
    }

    /**
     * @brief Queries whether the remote peer is currently attached to the SHM channel.
     */
    [[nodiscard]] bool is_peer_connected(x3t_result_t* out_err = nullptr) const noexcept {
        const auto v = get_opt<uint32_t>(X3T_OPT_SHM_PEER_CONNECTED, out_err);
        return v.has_value() && (*v != 0u);
    }

    /**
     * @brief Configures maximum simultaneous clients in server mode (clamped [1, 64]); writes back clamped count on @c X3T_OK_CLAMPED.
     */
    x3t_result_t set_max_clients(uint32_t& count) noexcept {
        return set_opt(X3T_OPT_SHM_MAX_CLIENTS, count);
    }

    /**
     * @brief Configures maximum simultaneous clients in server mode (clamped [1, 64]) from a const value or literal.
     */
    x3t_result_t set_max_clients(const uint32_t& count) noexcept {
        return set_opt(X3T_OPT_SHM_MAX_CLIENTS, count);
    }

    /**
     * @brief Queries configured maximum simultaneous clients.
     */
    [[nodiscard]] std::optional<uint32_t> max_clients(x3t_result_t* out_err = nullptr) const noexcept {
        return get_opt<uint32_t>(X3T_OPT_SHM_MAX_CLIENTS, out_err);
    }

    /**
     * @brief Queries current count of attached remote peers on the SHM channel.
     */
    [[nodiscard]] std::optional<uint32_t> client_count(x3t_result_t* out_err = nullptr) const noexcept {
        return get_opt<uint32_t>(X3T_OPT_SHM_CLIENT_COUNT, out_err);
    }
};

static_assert(sizeof(Transport) == sizeof(x3t_transport_t*),
              "Transport wrapper must have zero overhead beyond a single handle pointer");
static_assert(sizeof(UdpTransport) == sizeof(Transport),
              "UdpTransport must add zero data members");
static_assert(sizeof(TcpTransport) == sizeof(Transport),
              "TcpTransport must add zero data members");
static_assert(sizeof(ShmTransport) == sizeof(Transport),
              "ShmTransport must add zero data members");

} /* namespace x3t */

#endif /* X3T_CPP_TRANSPORT_HPP */

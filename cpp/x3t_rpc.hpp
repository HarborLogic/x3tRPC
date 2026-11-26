/**
 * @file x3t_rpc.hpp
 * @brief Header-only C++17+ RAII wrappers for the x3tRPC subsystem.
 *
 * Provides:
 *  - x3t::RpcServer: RAII wrapper for x3trpc_server_t with support for
 *                    C-style callbacks, C++17 member function pointers,
 *                    std::function / lambdas, session enumeration, and typed options.
 *  - x3t::RpcClient: RAII wrapper for x3trpc_client_t with support for
 *                    synchronous calls, asynchronous calls with lambdas,
 *                    catalog caching, reconnection, telemetry, and typed options.
 *  - Helper functions for creating typed x3trpc_arg_t containers.
 */

#ifndef X3T_RPC_HPP
#define X3T_RPC_HPP

#if (!defined(_MSVC_LANG) && __cplusplus < 201703L) || (defined(_MSVC_LANG) && _MSVC_LANG < 201703L)
#error "x3t RPC C++ wrappers require C++17 or newer"
#endif

#if defined(__has_include)
#  if __has_include("../RPC/x3tRPC.h")
#    include "../RPC/x3tRPC.h"
#  elif __has_include("RPC/x3tRPC.h")
#    include "RPC/x3tRPC.h"
#  elif __has_include("x3tRPC.h")
#    include "x3tRPC.h"
#  else
#    error "Cannot find x3tRPC.h header"
#  endif
#else
#  include "x3tRPC.h"
#endif

#include <cassert>
#include <cstddef>
#include <cstdint>
#include <cstring>
#include <functional>
#include <limits>
#include <memory>
#include <mutex>
#include <optional>
#include <stdexcept>
#include <string>
#include <string_view>
#include <type_traits>
#include <utility>
#include <vector>

namespace x3t {

/* ========================================================================= */
/* Helper Argument Functions                                                 */
/* ========================================================================= */

namespace rpc {

template <typename T>
inline x3trpc_arg_t make_arg_in(uint16_t type, const T* val, uint32_t count = 1u) {
    static_assert(sizeof(T) <= static_cast<size_t>((std::numeric_limits<uint32_t>::max)()),
                  "RPC argument element size exceeds uint32_t limit");
    return x3trpc_arg_in(type, static_cast<uint32_t>(sizeof(T)), count, val);
}

template <typename T>
inline x3trpc_arg_t make_arg_out(uint16_t type, T* buffer, uint32_t capacity = 1u) {
    static_assert(sizeof(T) <= static_cast<size_t>((std::numeric_limits<uint32_t>::max)()),
                  "RPC argument element size exceeds uint32_t limit");
    return x3trpc_arg_out(type, static_cast<uint32_t>(sizeof(T)), capacity, buffer);
}

template <typename T>
inline x3trpc_arg_t make_arg_inout(uint16_t type, T* data, uint32_t count = 1u, uint32_t capacity = 1u) {
    static_assert(sizeof(T) <= static_cast<size_t>((std::numeric_limits<uint32_t>::max)()),
                  "RPC argument element size exceeds uint32_t limit");
    return x3trpc_arg_inout(type, static_cast<uint32_t>(sizeof(T)), count, capacity, data);
}

inline x3trpc_arg_t make_arg_string(const char* str) {
    if (!str) {
        return x3trpc_arg_val(X3TRPC_TYPE_STRING, X3TRPC_ARG_IN, 1u, 0u, nullptr);
    }
    const size_t slen = std::strlen(str);
    if (slen >= static_cast<size_t>((std::numeric_limits<uint32_t>::max)())) {
        throw std::length_error("RPC string argument exceeds uint32_t length limit");
    }
    const auto len = static_cast<uint32_t>(slen + 1u);
    return x3trpc_arg_val(X3TRPC_TYPE_STRING, X3TRPC_ARG_IN, 1u, len, const_cast<char*>(str));
}

inline x3trpc_arg_t make_arg_string_out(char* buffer, size_t capacity) {
    if (capacity > static_cast<size_t>((std::numeric_limits<uint32_t>::max)())) {
        throw std::length_error("RPC string output buffer capacity exceeds uint32_t limit");
    }
    return x3trpc_arg_out(X3TRPC_TYPE_STRING, 1u, static_cast<uint32_t>(capacity), buffer);
}

} // namespace rpc

/* ========================================================================= */
/* Forward Declarations & Detail Handlers                                    */
/* ========================================================================= */

namespace detail {

struct ServerHandlerBase {
    virtual ~ServerHandlerBase() = default;
    virtual int32_t invoke(x3trpc_server_t* s, const x3trpc_call_info_t* c,
                           x3trpc_arg_t* args, size_t count, void* userptr) = 0;
};

using ServerLambdaFn = std::function<int32_t(x3trpc_server_t*, const x3trpc_call_info_t*,
                                             x3trpc_arg_t*, size_t)>;

struct ServerLambdaHandler final : ServerHandlerBase {
    ServerLambdaFn fn_;

    explicit ServerLambdaHandler(ServerLambdaFn fn) : fn_(std::move(fn)) {}

    int32_t invoke(x3trpc_server_t* s, const x3trpc_call_info_t* c,
                   x3trpc_arg_t* args, size_t count, void* userptr) override {
        (void)userptr;
        return fn_(s, c, args, count);
    }
};

template <auto Method, typename T>
struct ServerMemberHandler final : ServerHandlerBase {
    T* instance_;

    explicit ServerMemberHandler(T* instance) noexcept : instance_(instance) {}

    int32_t invoke(x3trpc_server_t* s, const x3trpc_call_info_t* c,
                   x3trpc_arg_t* args, size_t count, void* userptr) override {
        return (instance_->*Method)(s, c, args, count, userptr);
    }
};

struct ServerHandlerRegistry {
    std::mutex mutex;
    std::vector<std::pair<uint32_t, std::unique_ptr<ServerHandlerBase>>> active;
    std::vector<std::unique_ptr<ServerHandlerBase>> retired;
};

struct SessionEnumCtx {
    bool (*invoke)(void* fn_ptr, const x3trpc_conn_stats_t& conn);
    void* fn_ptr;
};

using AsyncCallbackFn = std::function<void(int32_t status, const x3trpc_arg_t* out_args, size_t out_arg_count)>;
using CatalogUpdateCallbackFn = std::function<void(uint32_t new_version)>;

struct CatalogCbState {
    std::mutex mutex;
    CatalogUpdateCallbackFn callback;
};

extern "C" inline int32_t x3t_cpp_rpc_server_handler_trampoline(x3trpc_server_t* s,
                                                                const x3trpc_call_info_t* c,
                                                                x3trpc_arg_t* args,
                                                                size_t count,
                                                                void* userptr,
                                                                void* ctxptr) noexcept {
    if (!ctxptr) {
        return static_cast<int32_t>(X3TRPC_ERR_INVALID_ARG);
    }
    try {
        auto* handler = static_cast<ServerHandlerBase*>(ctxptr);
        return handler->invoke(s, c, args, count, userptr);
    } catch (...) {
        return static_cast<int32_t>(X3T_ERR_GENERIC);
    }
}

extern "C" inline bool x3t_cpp_rpc_session_enum_trampoline(x3trpc_server_t* server,
                                                           const x3trpc_conn_stats_t* conn,
                                                           void* userptr) noexcept {
    (void)server;
    if (!conn || !userptr) {
        return false;
    }
    try {
        auto* ctx = static_cast<SessionEnumCtx*>(userptr);
        if (!ctx->invoke || !ctx->fn_ptr) {
            return false;
        }
        return ctx->invoke(ctx->fn_ptr, *conn);
    } catch (...) {
        return false;
    }
}

extern "C" inline void x3t_cpp_rpc_async_cb_trampoline(x3trpc_client_t* c,
                                                       int32_t status,
                                                       const x3trpc_arg_t* out_args,
                                                       size_t out_arg_count,
                                                       void* userptr,
                                                       void* ctxptr) noexcept {
    (void)c;
    (void)ctxptr;
    if (!userptr) {
        return;
    }
    try {
        std::unique_ptr<AsyncCallbackFn> cb_ptr(static_cast<AsyncCallbackFn*>(userptr));
        if (cb_ptr && *cb_ptr) {
            (*cb_ptr)(status, out_args, out_arg_count);
        }
    } catch (...) {
        /* Never unwind C++ exceptions across C frames */
    }
}

extern "C" inline void x3t_cpp_rpc_catalog_cb_trampoline(x3trpc_client_t* c,
                                                         uint32_t new_ver,
                                                         void* userptr) noexcept {
    (void)c;
    if (!userptr) {
        return;
    }
    try {
        auto* state = static_cast<CatalogCbState*>(userptr);
        CatalogUpdateCallbackFn cb_copy;
        {
            std::lock_guard<std::mutex> lk(state->mutex);
            cb_copy = state->callback;
        }
        if (cb_copy) {
            cb_copy(new_ver);
        }
    } catch (...) {
        /* Never unwind C++ exceptions across C frames */
    }
}

} // namespace detail

/* ========================================================================= */
/* x3t::RpcServer                                                            */
/* ========================================================================= */

/**
 * @class RpcServer
 * @brief RAII wrapper managing an RPC server instance (`x3trpc_server_t`).
 */
class RpcServer {
public:
    RpcServer() noexcept = default;

    explicit RpcServer(x3trpc_server_t* handle) noexcept : server_(handle) {}

    explicit RpcServer(const x3trpc_server_config_t& cfg) {
        x3trpc_result_t rc = x3trpc_server_create(&server_, &cfg);
        if (rc != X3TRPC_OK) {
            server_ = nullptr;
            throw std::runtime_error("Failed to create x3trpc_server");
        }
    }

    ~RpcServer() noexcept {
        reset();
    }

    /* Move-only semantics */
    RpcServer(RpcServer&& other) noexcept
        : server_(std::exchange(other.server_, nullptr))
        , handlers_(std::move(other.handlers_)) {}

    RpcServer& operator=(RpcServer&& other) noexcept {
        if (this != &other) {
            reset();
            server_ = std::exchange(other.server_, nullptr);
            handlers_ = std::move(other.handlers_);
        }
        return *this;
    }

    RpcServer(const RpcServer&) = delete;
    RpcServer& operator=(const RpcServer&) = delete;

    static RpcServer create(const x3trpc_server_config_t& cfg) {
        return RpcServer(cfg);
    }

    void reset() noexcept {
        if (server_) {
            x3trpc_server_stop(server_);
            x3trpc_server_destroy(server_);
            server_ = nullptr;
        }
        handlers_.reset();
    }

    /**
     * @brief Releases ownership of the underlying C server handle without stopping or destroying it.
     * @note Callers must ensure no C++ lambda/member handlers registered via this wrapper remain
     *       active on the released handle after this RpcServer is destroyed.
     */
    x3trpc_server_t* release() noexcept {
        return std::exchange(server_, nullptr);
    }

    void swap(RpcServer& other) noexcept {
        std::swap(server_, other.server_);
        std::swap(handlers_, other.handlers_);
    }

    [[nodiscard]] bool valid() const noexcept { return server_ != nullptr; }
    explicit operator bool() const noexcept { return valid(); }
    [[nodiscard]] x3trpc_server_t* handle() const noexcept { return server_; }
    [[nodiscard]] x3trpc_server_t* native_handle() const noexcept { return server_; }

    x3trpc_result_t start() noexcept {
        if (!server_) {
            return X3TRPC_ERR_NOT_READY;
        }
        return x3trpc_server_start(server_);
    }

    x3trpc_result_t stop() noexcept {
        if (!server_) {
            return X3TRPC_OK;
        }
        x3trpc_result_t rc = x3trpc_server_stop(server_);
        if (rc == X3TRPC_OK && handlers_) {
            std::lock_guard<std::mutex> lk(handlers_->mutex);
            handlers_->retired.clear();
        }
        return rc;
    }

    [[nodiscard]] bool is_running() const noexcept {
        return server_ && x3trpc_server_is_running(server_);
    }

    [[nodiscard]] x3t_endpoint_t get_endpoint() const {
        if (!server_) {
            throw std::runtime_error("RpcServer handle is null");
        }
        x3t_endpoint_t ep{};
        x3trpc_result_t rc = x3trpc_server_get_endpoint(server_, &ep);
        if (rc != X3TRPC_OK) {
            throw std::runtime_error("Failed to get server endpoint");
        }
        return ep;
    }

    [[nodiscard]] std::string get_endpoint_string() const {
        x3t_endpoint_t ep = get_endpoint();
        char buf[128]{};
        x3t_result_t rc = x3t_endpoint_to_string(buf, sizeof(buf), &ep);
        if (rc != X3T_OK) {
            throw std::runtime_error("Failed to format server endpoint string");
        }
        return std::string(buf);
    }

    /**
     * @brief Registers a raw C-style procedure descriptor.
     */
    x3trpc_result_t register_proc(const x3trpc_proc_desc_t& desc,
                                  uint32_t* out_proc_id = nullptr) noexcept {
        if (!server_) {
            return X3TRPC_ERR_NOT_READY;
        }
        if (!desc.name || desc.name[0] == '\0' || !desc.callback ||
            (desc.arg_count > 0u && !desc.args)) {
            return X3TRPC_ERR_INVALID_ARG;
        }
        return x3trpc_server_register_proc(server_, &desc, out_proc_id);
    }

    /**
     * @brief Unregisters a previously registered procedure by ID.
     *
     * When the server is stopped, any owned C++ handler object is destroyed immediately.
     * When running, owned handler objects are retired and freed safely on @ref stop() or @ref reset()
     * so concurrent worker threads cannot encounter a use-after-free.
     */
    x3trpc_result_t unregister_proc(uint32_t proc_id) noexcept {
        if (!server_) {
            return X3TRPC_ERR_NOT_READY;
        }
        x3trpc_result_t rc = x3trpc_server_unregister_proc(server_, proc_id);
        if (rc == X3TRPC_OK && handlers_) {
            std::lock_guard<std::mutex> lk(handlers_->mutex);
            for (auto it = handlers_->active.begin(); it != handlers_->active.end(); ++it) {
                if (it->first == proc_id) {
                    if (!x3trpc_server_is_running(server_)) {
                        handlers_->active.erase(it);
                    } else {
                        try {
                            handlers_->retired.push_back(std::move(it->second));
                            handlers_->active.erase(it);
                        } catch (...) {
                            /* Retain in active list until stop()/reset() to avoid leak or UAF */
                        }
                    }
                    break;
                }
            }
        }
        return rc;
    }

    /**
     * @brief Registers a C++17 class member function as an RPC procedure.
     *
     * Exceptions thrown by the member function are caught at the `extern "C"` boundary
     * and translated to a negative RPC error status.
     *
     * Example:
     *   server.register_member<&MyService::add>("math.add", 0, 0, args, 2, &service);
     */
    template <auto Method, typename T>
    uint32_t register_member(const char* name,
                             uint32_t flags,
                             uint32_t max_time_us,
                             const proc_argd_t* args,
                             size_t arg_count,
                             T* instance,
                             void* userptr = nullptr) {
        if (!server_) {
            throw std::runtime_error("RpcServer handle is null");
        }
        if (!instance) {
            throw std::invalid_argument("Instance pointer cannot be null");
        }
        if (!name || name[0] == '\0') {
            throw std::invalid_argument("Procedure name cannot be null or empty");
        }
        if (arg_count > 0u && !args) {
            throw std::invalid_argument("Argument descriptor pointer cannot be null when arg_count > 0");
        }

        auto handler = std::make_unique<detail::ServerMemberHandler<Method, T>>(instance);
        return register_owned_handler(name, flags, max_time_us, args, arg_count, userptr, std::move(handler));
    }

    /**
     * @brief Registers a lambda or std::function as an RPC procedure.
     *
     * Exceptions thrown by the handler are caught at the `extern "C"` boundary
     * and translated to a negative RPC error status.
     *
     * Example:
     *   server.register_handler("math.add", 0, 0, args, 2,
     *       [](x3trpc_server_t*, const x3trpc_call_info_t*, x3trpc_arg_t* a, size_t) {
     *           *(int32_t*)a[2].data = *(int32_t*)a[0].data + *(int32_t*)a[1].data;
     *           return X3TRPC_OK;
     *       });
     */
    uint32_t register_handler(const char* name,
                              uint32_t flags,
                              uint32_t max_time_us,
                              const proc_argd_t* args,
                              size_t arg_count,
                              detail::ServerLambdaFn fn) {
        if (!server_) {
            throw std::runtime_error("RpcServer handle is null");
        }
        if (!fn) {
            throw std::invalid_argument("Procedure handler callback cannot be empty");
        }
        if (!name || name[0] == '\0') {
            throw std::invalid_argument("Procedure name cannot be null or empty");
        }
        if (arg_count > 0u && !args) {
            throw std::invalid_argument("Argument descriptor pointer cannot be null when arg_count > 0");
        }

        auto handler = std::make_unique<detail::ServerLambdaHandler>(std::move(fn));
        return register_owned_handler(name, flags, max_time_us, args, arg_count, nullptr, std::move(handler));
    }

    /**
     * @brief Enumerates active authenticated sessions on the server.
     *
     * @tparam Fn Callable taking `const x3trpc_conn_stats_t&`, returning `bool` (false stops early)
     *            or `void` (visits all active sessions).
     * @return Number of sessions enumerated.
     */
    template <typename Fn,
              typename = std::enable_if_t<std::is_invocable_v<Fn&, const x3trpc_conn_stats_t&>>>
    size_t enum_sessions(Fn&& fn) const noexcept {
        if (!server_) {
            return 0u;
        }
        if constexpr (std::is_constructible_v<bool, const Fn&>) {
            if (!static_cast<bool>(fn)) {
                return 0u;
            }
        }

        using FnRef = std::remove_reference_t<Fn>;
        detail::SessionEnumCtx ctx{};
        ctx.fn_ptr = const_cast<void*>(static_cast<const void*>(std::addressof(fn)));
        ctx.invoke = [](void* ptr, const x3trpc_conn_stats_t& conn) -> bool {
            auto& callable = *static_cast<FnRef*>(ptr);
            using Ret = std::invoke_result_t<FnRef&, const x3trpc_conn_stats_t&>;
            if constexpr (std::is_void_v<Ret>) {
                callable(conn);
                return true;
            } else {
                return static_cast<bool>(callable(conn));
            }
        };

        return x3trpc_server_enum_sessions(server_, &detail::x3t_cpp_rpc_session_enum_trampoline, &ctx);
    }

    /**
     * @brief Queries live telemetry for a specific session ID (non-throwing overload).
     */
    x3trpc_result_t get_session_stats(uint64_t session_id,
                                      x3trpc_conn_stats_t& out_stats) const noexcept {
        if (!server_) {
            return X3TRPC_ERR_NOT_READY;
        }
        return x3trpc_server_get_session_stats(server_, session_id, &out_stats);
    }

    /**
     * @brief Queries live telemetry for a specific session ID.
     */
    [[nodiscard]] std::optional<x3trpc_conn_stats_t> get_session_stats(
        uint64_t session_id,
        x3trpc_result_t* out_err = nullptr) const noexcept {
        x3trpc_conn_stats_t stats{};
        x3trpc_result_t rc = get_session_stats(session_id, stats);
        if (out_err) {
            *out_err = rc;
        }
        if (rc != X3TRPC_OK) {
            return std::nullopt;
        }
        return stats;
    }

    /**
     * @brief Queries server runtime diagnostics (throws on null handle or error).
     */
    [[nodiscard]] x3trpc_server_stats_t get_stats() const {
        if (!server_) {
            throw std::runtime_error("RpcServer handle is null");
        }
        x3trpc_server_stats_t stats{};
        x3trpc_result_t rc = x3trpc_server_get_stats(server_, &stats);
        if (rc != X3TRPC_OK) {
            throw std::runtime_error("Failed to get server stats");
        }
        return stats;
    }

    /**
     * @brief Queries server runtime diagnostics (non-throwing overload).
     */
    x3trpc_result_t get_stats(x3trpc_server_stats_t& out_stats) const noexcept {
        if (!server_) {
            return X3TRPC_ERR_NOT_READY;
        }
        return x3trpc_server_get_stats(server_, &out_stats);
    }

    /* ===================================================================== */
    /* Generic & Typed Server Options                                        */
    /* ===================================================================== */

    template <typename T>
    x3trpc_result_t set_opt(uint32_t opt, const T& val) noexcept {
        static_assert(std::is_trivially_copyable_v<T> && !std::is_pointer_v<T>,
                      "RpcServer::set_opt<T> requires a trivially copyable non-pointer type; "
                      "use set_auth_secret() for authentication strings");
        if (!server_) {
            return X3TRPC_ERR_NOT_READY;
        }
        if (opt == X3TRPC_OPT_AUTH_SECRET) {
            return X3TRPC_ERR_INVALID_ARG;
        }
        return x3trpc_server_set_opt(server_, opt, &val, sizeof(T));
    }

    template <typename T>
    x3trpc_result_t get_opt(uint32_t opt, T& val) const noexcept {
        static_assert(std::is_trivially_copyable_v<T> && !std::is_pointer_v<T>,
                      "RpcServer::get_opt<T> requires a trivially copyable non-pointer type; "
                      "use get_transport_handle() for pointer options");
        static_assert(!std::is_const_v<T>, "RpcServer::get_opt<T> output type T must not be const");
        if (!server_) {
            return X3TRPC_ERR_NOT_READY;
        }
        size_t len = sizeof(T);
        x3trpc_result_t rc = x3trpc_server_get_opt(server_, opt, &val, &len);
        if (rc != X3TRPC_OK) {
            return rc;
        }
        if (len != sizeof(T)) {
            return X3TRPC_ERR_INVALID_ARG;
        }
        return X3TRPC_OK;
    }

    x3trpc_result_t set_checksum(bool enabled) noexcept {
        return set_opt<bool>(X3TRPC_OPT_CHECKSUM, enabled);
    }

    [[nodiscard]] std::optional<bool> get_checksum(x3trpc_result_t* out_err = nullptr) const noexcept {
        return get_opt_value<bool>(X3TRPC_OPT_CHECKSUM, out_err);
    }

    x3trpc_result_t set_auth_secret(const char* secret) noexcept {
        if (!server_) {
            return X3TRPC_ERR_NOT_READY;
        }
        const char* s = secret ? secret : "";
        const size_t len = std::strlen(s);
        if (len >= X3TRPC_MAX_AUTH_SECRET_LEN) {
            return X3TRPC_ERR_INVALID_ARG;
        }
        return x3trpc_server_set_opt(server_, X3TRPC_OPT_AUTH_SECRET, s, len + 1u);
    }

    x3trpc_result_t set_auth_secret(const std::string& secret) noexcept {
        if (secret.find('\0') != std::string::npos) {
            return X3TRPC_ERR_INVALID_ARG;
        }
        return set_auth_secret(secret.c_str());
    }

    x3trpc_result_t set_ban_policy(const x3trpc_ban_policy_t& policy) noexcept {
        return set_opt<x3trpc_ban_policy_t>(X3TRPC_OPT_BAN_POLICY, policy);
    }

    [[nodiscard]] std::optional<x3trpc_ban_policy_t> get_ban_policy(
        x3trpc_result_t* out_err = nullptr) const noexcept {
        return get_opt_value<x3trpc_ban_policy_t>(X3TRPC_OPT_BAN_POLICY, out_err);
    }

    x3trpc_result_t set_crypto_hooks(const x3trpc_crypto_hooks_t& hooks) noexcept {
        return set_opt<x3trpc_crypto_hooks_t>(X3TRPC_OPT_CRYPTO_HOOKS, hooks);
    }

    [[nodiscard]] std::optional<x3trpc_crypto_hooks_t> get_crypto_hooks(
        x3trpc_result_t* out_err = nullptr) const noexcept {
        return get_opt_value<x3trpc_crypto_hooks_t>(X3TRPC_OPT_CRYPTO_HOOKS, out_err);
    }

    x3trpc_result_t set_monitor_hook(const x3trpc_monitor_hook_t& hook) noexcept {
        return set_opt<x3trpc_monitor_hook_t>(X3TRPC_OPT_MONITOR_HOOK, hook);
    }

    [[nodiscard]] std::optional<x3trpc_monitor_hook_t> get_monitor_hook(
        x3trpc_result_t* out_err = nullptr) const noexcept {
        return get_opt_value<x3trpc_monitor_hook_t>(X3TRPC_OPT_MONITOR_HOOK, out_err);
    }

    x3trpc_result_t set_heartbeat_ms(uint32_t ms) noexcept {
        return set_opt<uint32_t>(X3TRPC_OPT_HEARTBEAT_MS, ms);
    }

    [[nodiscard]] std::optional<uint32_t> get_heartbeat_ms(x3trpc_result_t* out_err = nullptr) const noexcept {
        return get_opt_value<uint32_t>(X3TRPC_OPT_HEARTBEAT_MS, out_err);
    }

    x3trpc_result_t set_session_timeout_ms(uint32_t ms) noexcept {
        return set_opt<uint32_t>(X3TRPC_OPT_SESSION_TIMEOUT_MS, ms);
    }

    [[nodiscard]] std::optional<uint32_t> get_session_timeout_ms(x3trpc_result_t* out_err = nullptr) const noexcept {
        return get_opt_value<uint32_t>(X3TRPC_OPT_SESSION_TIMEOUT_MS, out_err);
    }

    [[nodiscard]] x3t_transport_t* get_transport_handle(x3trpc_result_t* out_err = nullptr) const noexcept {
        if (!server_) {
            if (out_err) {
                *out_err = X3TRPC_ERR_NOT_READY;
            }
            return nullptr;
        }
        x3t_transport_t* t = nullptr;
        size_t len = sizeof(t);
        x3trpc_result_t rc = x3trpc_server_get_opt(server_, X3TRPC_OPT_TRANSPORT_HANDLE, &t, &len);
        if (rc == X3TRPC_OK && len != sizeof(t)) {
            rc = X3TRPC_ERR_INVALID_ARG;
        }
        if (out_err) {
            *out_err = rc;
        }
        if (rc != X3TRPC_OK) {
            return nullptr;
        }
        return t;
    }

    [[nodiscard]] std::optional<uint32_t> get_worker_count(x3trpc_result_t* out_err = nullptr) const noexcept {
        uint32_t count = 0u;
        x3trpc_result_t rc = get_opt<uint32_t>(X3TRPC_OPT_WORKER_COUNT, count);
        if (rc == X3TRPC_ERR_UNSUPPORTED && server_) {
            x3trpc_server_stats_t stats{};
            rc = x3trpc_server_get_stats(server_, &stats);
            if (rc == X3TRPC_OK) {
                count = stats.worker_count;
            }
        }
        if (out_err) {
            *out_err = rc;
        }
        if (rc != X3TRPC_OK) {
            return std::nullopt;
        }
        return count;
    }

private:
    template <typename T>
    [[nodiscard]] std::optional<T> get_opt_value(uint32_t opt,
                                                 x3trpc_result_t* out_err = nullptr) const noexcept {
        T val{};
        x3trpc_result_t rc = get_opt<T>(opt, val);
        if (out_err) {
            *out_err = rc;
        }
        if (rc != X3TRPC_OK) {
            return std::nullopt;
        }
        return val;
    }

    uint32_t register_owned_handler(const char* name,
                                    uint32_t flags,
                                    uint32_t max_time_us,
                                    const proc_argd_t* args,
                                    size_t arg_count,
                                    void* userptr,
                                    std::unique_ptr<detail::ServerHandlerBase> handler) {
        if (!handlers_) {
            handlers_ = std::make_unique<detail::ServerHandlerRegistry>();
        }

        detail::ServerHandlerBase* raw_handler = handler.get();

        x3trpc_proc_desc_t desc{};
        desc.name = name;
        desc.flags = flags;
        desc.max_exec_time_us = max_time_us;
        desc.args = args;
        desc.arg_count = arg_count;
        desc.callback = &detail::x3t_cpp_rpc_server_handler_trampoline;
        desc.userptr = userptr;
        desc.ctxptr = raw_handler;

        std::lock_guard<std::mutex> lk(handlers_->mutex);
        handlers_->active.reserve(handlers_->active.size() + 1u);

        uint32_t proc_id = 0u;
        x3trpc_result_t rc = x3trpc_server_register_proc(server_, &desc, &proc_id);
        if (rc != X3TRPC_OK) {
            throw std::runtime_error("Failed to register RPC procedure");
        }

        handlers_->active.emplace_back(proc_id, std::move(handler));
        return proc_id;
    }

    x3trpc_server_t* server_ = nullptr;
    std::unique_ptr<detail::ServerHandlerRegistry> handlers_;
};

/* ========================================================================= */
/* x3t::RpcClient                                                            */
/* ========================================================================= */

/**
 * @class RpcClient
 * @brief RAII wrapper managing an RPC client instance (`x3trpc_client_t`).
 */
class RpcClient {
public:
    using AsyncCallback = detail::AsyncCallbackFn;
    using CatalogUpdateCallback = detail::CatalogUpdateCallbackFn;

    RpcClient() noexcept = default;

    explicit RpcClient(x3trpc_client_t* handle) noexcept : client_(handle) {}

    explicit RpcClient(const x3trpc_client_config_t& cfg) {
        x3trpc_result_t rc = x3trpc_client_create(&client_, &cfg);
        if (rc != X3TRPC_OK) {
            client_ = nullptr;
            throw std::runtime_error("Failed to create x3trpc_client");
        }
    }

    ~RpcClient() noexcept {
        reset();
    }

    /* Move-only semantics */
    RpcClient(RpcClient&& other) noexcept
        : client_(std::exchange(other.client_, nullptr))
        , catalog_state_(std::move(other.catalog_state_)) {}

    RpcClient& operator=(RpcClient&& other) noexcept {
        if (this != &other) {
            reset();
            client_ = std::exchange(other.client_, nullptr);
            catalog_state_ = std::move(other.catalog_state_);
        }
        return *this;
    }

    RpcClient(const RpcClient&) = delete;
    RpcClient& operator=(const RpcClient&) = delete;

    static RpcClient create(const x3trpc_client_config_t& cfg) {
        return RpcClient(cfg);
    }

    void reset() noexcept {
        if (client_) {
            if (catalog_state_) {
                {
                    std::lock_guard<std::mutex> lk(catalog_state_->mutex);
                    catalog_state_->callback = nullptr;
                }
                x3trpc_client_set_catalog_update_cb(client_, nullptr, nullptr);
            }
            x3trpc_client_disconnect(client_);
            x3trpc_client_destroy(client_);
            client_ = nullptr;
        }
        catalog_state_.reset();
    }

    /**
     * @brief Releases ownership of the underlying C client handle without disconnecting or destroying it.
     * @note Any C++ catalog callback registered through this wrapper is unregistered first.
     *       Disconnect the client before calling @ref release() if a catalog callback may be concurrently running.
     */
    x3trpc_client_t* release() noexcept {
        if (client_ && catalog_state_) {
            {
                std::lock_guard<std::mutex> lk(catalog_state_->mutex);
                catalog_state_->callback = nullptr;
            }
            x3trpc_client_set_catalog_update_cb(client_, nullptr, nullptr);
        }
        return std::exchange(client_, nullptr);
    }

    void swap(RpcClient& other) noexcept {
        std::swap(client_, other.client_);
        std::swap(catalog_state_, other.catalog_state_);
    }

    [[nodiscard]] bool valid() const noexcept { return client_ != nullptr; }
    explicit operator bool() const noexcept { return valid(); }
    [[nodiscard]] x3trpc_client_t* handle() const noexcept { return client_; }
    [[nodiscard]] x3trpc_client_t* native_handle() const noexcept { return client_; }

    x3trpc_result_t connect(uint32_t timeout_ms = 2000u) noexcept {
        if (!client_) {
            return X3TRPC_ERR_NOT_READY;
        }
        return x3trpc_client_connect(client_, timeout_ms);
    }

    x3trpc_result_t reconnect(uint32_t timeout_ms = 0u) noexcept {
        if (!client_) {
            return X3TRPC_ERR_NOT_READY;
        }
        return x3trpc_client_reconnect(client_, timeout_ms);
    }

    x3trpc_result_t disconnect() noexcept {
        if (!client_) {
            return X3TRPC_OK;
        }
        return x3trpc_client_disconnect(client_);
    }

    [[nodiscard]] bool is_connected() const noexcept {
        return client_ && x3trpc_client_is_connected(client_);
    }

    [[nodiscard]] std::optional<uint32_t> resolve_proc(std::string_view name) const {
        if (!client_ || name.empty() || name.find('\0') != std::string_view::npos) {
            return std::nullopt;
        }
        std::string n(name);
        uint32_t proc_id = 0u;
        x3trpc_result_t rc = x3trpc_client_find_proc(client_, n.c_str(), &proc_id);
        if (rc == X3TRPC_OK) {
            return proc_id;
        }
        return std::nullopt;
    }

    /**
     * @brief Retrieves a cached procedure descriptor by procedure ID (non-throwing overload).
     */
    x3trpc_result_t get_proc_info(uint32_t proc_id,
                                  x3trpc_catalog_entry_t& out_entry) const noexcept {
        if (!client_) {
            return X3TRPC_ERR_NOT_READY;
        }
        return x3trpc_client_get_proc_info(client_, proc_id, &out_entry);
    }

    /**
     * @brief Retrieves a cached procedure descriptor by procedure ID.
     */
    [[nodiscard]] std::optional<x3trpc_catalog_entry_t> get_proc_info(
        uint32_t proc_id,
        x3trpc_result_t* out_err = nullptr) const noexcept {
        x3trpc_catalog_entry_t entry{};
        x3trpc_result_t rc = get_proc_info(proc_id, entry);
        if (out_err) {
            *out_err = rc;
        }
        if (rc != X3TRPC_OK) {
            return std::nullopt;
        }
        return entry;
    }

    /**
     * @brief Retrieves a cached procedure descriptor by procedure name.
     */
    [[nodiscard]] std::optional<x3trpc_catalog_entry_t> get_proc_info(
        std::string_view proc_name,
        x3trpc_result_t* out_err = nullptr) const {
        if (!client_) {
            if (out_err) {
                *out_err = X3TRPC_ERR_NOT_READY;
            }
            return std::nullopt;
        }
        auto pid = resolve_proc(proc_name);
        if (!pid) {
            if (out_err) {
                *out_err = X3TRPC_ERR_NOT_FOUND;
            }
            return std::nullopt;
        }
        return get_proc_info(*pid, out_err);
    }

    /**
     * @brief Performs a synchronous blocking RPC call by procedure ID.
     */
    int32_t call_sync(uint32_t proc_id,
                      x3trpc_arg_t* args,
                      size_t arg_count,
                      uint32_t timeout_ms = 0u) noexcept {
        if (!client_) {
            return static_cast<int32_t>(X3TRPC_ERR_NOT_READY);
        }
        if (arg_count > 0u && !args) {
            return static_cast<int32_t>(X3TRPC_ERR_INVALID_ARG);
        }
        return x3trpc_client_call_sync(client_, proc_id, args, arg_count, timeout_ms);
    }

    /**
     * @brief Performs a synchronous blocking RPC call by procedure name.
     */
    int32_t call_sync(std::string_view proc_name,
                      x3trpc_arg_t* args,
                      size_t arg_count,
                      uint32_t timeout_ms = 0u) {
        if (!client_) {
            return static_cast<int32_t>(X3TRPC_ERR_NOT_READY);
        }
        auto pid = resolve_proc(proc_name);
        if (!pid) {
            return static_cast<int32_t>(X3TRPC_ERR_NOT_FOUND);
        }
        return call_sync(*pid, args, arg_count, timeout_ms);
    }

    /**
     * @brief Performs an asynchronous non-blocking RPC call with a lambda callback.
     */
    x3trpc_result_t call_async(uint32_t proc_id,
                               const x3trpc_arg_t* in_args,
                               size_t in_arg_count,
                               AsyncCallback cb,
                               uint32_t timeout_ms = 0u) {
        if (!client_) {
            return X3TRPC_ERR_NOT_READY;
        }
        if (in_arg_count > 0u && !in_args) {
            return X3TRPC_ERR_INVALID_ARG;
        }

        auto holder = std::make_unique<AsyncCallback>(std::move(cb));

        x3trpc_result_t rc = x3trpc_client_call_async(client_,
                                                      proc_id,
                                                      in_args,
                                                      in_arg_count,
                                                      timeout_ms,
                                                      &detail::x3t_cpp_rpc_async_cb_trampoline,
                                                      holder.get(),
                                                      nullptr);
        if (rc == X3TRPC_OK) {
            (void)holder.release(); /* Ownership transferred to callback trampoline */
        }
        return rc;
    }

    /**
     * @brief Performs an asynchronous non-blocking RPC call by procedure name.
     */
    x3trpc_result_t call_async(std::string_view proc_name,
                               const x3trpc_arg_t* in_args,
                               size_t in_arg_count,
                               AsyncCallback cb,
                               uint32_t timeout_ms = 0u) {
        if (!client_) {
            return X3TRPC_ERR_NOT_READY;
        }
        auto pid = resolve_proc(proc_name);
        if (!pid) {
            return X3TRPC_ERR_NOT_FOUND;
        }
        return call_async(*pid, in_args, in_arg_count, std::move(cb), timeout_ms);
    }

    /**
     * @brief Subscribes to live procedure catalog updates pushed by the server.
     *
     * Uses stable heap-owned state protected by an internal mutex so moving this
     * @ref RpcClient or replacing the callback while connected is memory- and thread-safe.
     * Passing an empty callback unsubscribes from future notifications.
     */
    x3trpc_result_t on_catalog_update(CatalogUpdateCallback cb) {
        if (!client_) {
            return X3TRPC_ERR_NOT_READY;
        }
        if (!cb) {
            if (catalog_state_) {
                std::lock_guard<std::mutex> lk(catalog_state_->mutex);
                catalog_state_->callback = nullptr;
            }
            return x3trpc_client_set_catalog_update_cb(client_, nullptr, nullptr);
        }

        if (!catalog_state_) {
            catalog_state_ = std::make_unique<detail::CatalogCbState>();
        }
        {
            std::lock_guard<std::mutex> lk(catalog_state_->mutex);
            catalog_state_->callback = std::move(cb);
        }
        return x3trpc_client_set_catalog_update_cb(client_,
                                                   &detail::x3t_cpp_rpc_catalog_cb_trampoline,
                                                   catalog_state_.get());
    }

    /**
     * @brief Queries client runtime diagnostics and telemetry (throws on null handle or error).
     */
    [[nodiscard]] x3trpc_client_stats_t get_stats() const {
        if (!client_) {
            throw std::runtime_error("RpcClient handle is null");
        }
        x3trpc_client_stats_t stats{};
        x3trpc_result_t rc = x3trpc_client_get_stats(client_, &stats);
        if (rc != X3TRPC_OK) {
            throw std::runtime_error("Failed to get client stats");
        }
        return stats;
    }

    /**
     * @brief Queries client runtime diagnostics and telemetry (non-throwing overload).
     */
    x3trpc_result_t get_stats(x3trpc_client_stats_t& out_stats) const noexcept {
        if (!client_) {
            return X3TRPC_ERR_NOT_READY;
        }
        return x3trpc_client_get_stats(client_, &out_stats);
    }

    /* ===================================================================== */
    /* Generic & Typed Client Options                                        */
    /* ===================================================================== */

    template <typename T>
    x3trpc_result_t set_opt(uint32_t opt, const T& val) noexcept {
        static_assert(std::is_trivially_copyable_v<T> && !std::is_pointer_v<T>,
                      "RpcClient::set_opt<T> requires a trivially copyable non-pointer type; "
                      "use set_auth_secret() for authentication strings");
        if (!client_) {
            return X3TRPC_ERR_NOT_READY;
        }
        if (opt == X3TRPC_OPT_AUTH_SECRET) {
            return X3TRPC_ERR_INVALID_ARG;
        }
        return x3trpc_client_set_opt(client_, opt, &val, sizeof(T));
    }

    template <typename T>
    x3trpc_result_t get_opt(uint32_t opt, T& val) const noexcept {
        static_assert(std::is_trivially_copyable_v<T> && !std::is_pointer_v<T>,
                      "RpcClient::get_opt<T> requires a trivially copyable non-pointer type; "
                      "use get_transport_handle() for pointer options");
        static_assert(!std::is_const_v<T>, "RpcClient::get_opt<T> output type T must not be const");
        if (!client_) {
            return X3TRPC_ERR_NOT_READY;
        }
        size_t len = sizeof(T);
        x3trpc_result_t rc = x3trpc_client_get_opt(client_, opt, &val, &len);
        if (rc != X3TRPC_OK) {
            return rc;
        }
        if (len != sizeof(T)) {
            return X3TRPC_ERR_INVALID_ARG;
        }
        return X3TRPC_OK;
    }

    x3trpc_result_t set_reconnect_attempts(uint32_t attempts) noexcept {
        return set_opt<uint32_t>(X3TRPC_OPT_RECONNECT_ATTEMPTS, attempts);
    }

    [[nodiscard]] std::optional<uint32_t> get_reconnect_attempts(x3trpc_result_t* out_err = nullptr) const noexcept {
        return get_opt_value<uint32_t>(X3TRPC_OPT_RECONNECT_ATTEMPTS, out_err);
    }

    x3trpc_result_t set_reconnect_backoff_ms(uint32_t ms) noexcept {
        return set_opt<uint32_t>(X3TRPC_OPT_RECONNECT_BACKOFF_MS, ms);
    }

    [[nodiscard]] std::optional<uint32_t> get_reconnect_backoff_ms(x3trpc_result_t* out_err = nullptr) const noexcept {
        return get_opt_value<uint32_t>(X3TRPC_OPT_RECONNECT_BACKOFF_MS, out_err);
    }

    x3trpc_result_t set_checksum(bool enabled) noexcept {
        return set_opt<bool>(X3TRPC_OPT_CHECKSUM, enabled);
    }

    [[nodiscard]] std::optional<bool> get_checksum(x3trpc_result_t* out_err = nullptr) const noexcept {
        return get_opt_value<bool>(X3TRPC_OPT_CHECKSUM, out_err);
    }

    [[nodiscard]] std::optional<uint64_t> get_session_id(x3trpc_result_t* out_err = nullptr) const noexcept {
        return get_opt_value<uint64_t>(X3TRPC_OPT_SESSION_ID, out_err);
    }

    x3trpc_result_t set_session_id(uint64_t session_id) noexcept {
        return set_opt<uint64_t>(X3TRPC_OPT_SESSION_ID, session_id);
    }

    x3trpc_result_t set_call_timeout_ms(uint32_t ms) noexcept {
        return set_opt<uint32_t>(X3TRPC_OPT_CALL_TIMEOUT_MS, ms);
    }

    [[nodiscard]] std::optional<uint32_t> get_call_timeout_ms(x3trpc_result_t* out_err = nullptr) const noexcept {
        return get_opt_value<uint32_t>(X3TRPC_OPT_CALL_TIMEOUT_MS, out_err);
    }

    x3trpc_result_t set_retry_interval_ms(uint32_t ms) noexcept {
        return set_opt<uint32_t>(X3TRPC_OPT_RETRY_INTERVAL_MS, ms);
    }

    [[nodiscard]] std::optional<uint32_t> get_retry_interval_ms(x3trpc_result_t* out_err = nullptr) const noexcept {
        return get_opt_value<uint32_t>(X3TRPC_OPT_RETRY_INTERVAL_MS, out_err);
    }

    x3trpc_result_t set_max_retries(uint32_t retries) noexcept {
        return set_opt<uint32_t>(X3TRPC_OPT_MAX_RETRIES, retries);
    }

    [[nodiscard]] std::optional<uint32_t> get_max_retries(x3trpc_result_t* out_err = nullptr) const noexcept {
        return get_opt_value<uint32_t>(X3TRPC_OPT_MAX_RETRIES, out_err);
    }

    x3trpc_result_t set_heartbeat_ms(uint32_t ms) noexcept {
        return set_opt<uint32_t>(X3TRPC_OPT_HEARTBEAT_MS, ms);
    }

    [[nodiscard]] std::optional<uint32_t> get_heartbeat_ms(x3trpc_result_t* out_err = nullptr) const noexcept {
        return get_opt_value<uint32_t>(X3TRPC_OPT_HEARTBEAT_MS, out_err);
    }

    x3trpc_result_t set_auth_secret(const char* secret) noexcept {
        if (!client_) {
            return X3TRPC_ERR_NOT_READY;
        }
        const char* s = secret ? secret : "";
        const size_t len = std::strlen(s);
        if (len >= X3TRPC_MAX_AUTH_SECRET_LEN) {
            return X3TRPC_ERR_INVALID_ARG;
        }
        return x3trpc_client_set_opt(client_, X3TRPC_OPT_AUTH_SECRET, s, len + 1u);
    }

    x3trpc_result_t set_auth_secret(const std::string& secret) noexcept {
        if (secret.find('\0') != std::string::npos) {
            return X3TRPC_ERR_INVALID_ARG;
        }
        return set_auth_secret(secret.c_str());
    }

    x3trpc_result_t set_crypto_hooks(const x3trpc_crypto_hooks_t& hooks) noexcept {
        return set_opt<x3trpc_crypto_hooks_t>(X3TRPC_OPT_CRYPTO_HOOKS, hooks);
    }

    [[nodiscard]] std::optional<x3trpc_crypto_hooks_t> get_crypto_hooks(
        x3trpc_result_t* out_err = nullptr) const noexcept {
        return get_opt_value<x3trpc_crypto_hooks_t>(X3TRPC_OPT_CRYPTO_HOOKS, out_err);
    }

    x3trpc_result_t set_monitor_hook(const x3trpc_monitor_hook_t& hook) noexcept {
        return set_opt<x3trpc_monitor_hook_t>(X3TRPC_OPT_MONITOR_HOOK, hook);
    }

    [[nodiscard]] std::optional<x3trpc_monitor_hook_t> get_monitor_hook(
        x3trpc_result_t* out_err = nullptr) const noexcept {
        return get_opt_value<x3trpc_monitor_hook_t>(X3TRPC_OPT_MONITOR_HOOK, out_err);
    }

    [[nodiscard]] x3t_transport_t* get_transport_handle(x3trpc_result_t* out_err = nullptr) const noexcept {
        if (!client_) {
            if (out_err) {
                *out_err = X3TRPC_ERR_NOT_READY;
            }
            return nullptr;
        }
        x3t_transport_t* t = nullptr;
        size_t len = sizeof(t);
        x3trpc_result_t rc = x3trpc_client_get_opt(client_, X3TRPC_OPT_TRANSPORT_HANDLE, &t, &len);
        if (rc == X3TRPC_OK && len != sizeof(t)) {
            rc = X3TRPC_ERR_INVALID_ARG;
        }
        if (out_err) {
            *out_err = rc;
        }
        if (rc != X3TRPC_OK) {
            return nullptr;
        }
        return t;
    }

private:
    template <typename T>
    [[nodiscard]] std::optional<T> get_opt_value(uint32_t opt,
                                                 x3trpc_result_t* out_err = nullptr) const noexcept {
        T val{};
        x3trpc_result_t rc = get_opt<T>(opt, val);
        if (out_err) {
            *out_err = rc;
        }
        if (rc != X3TRPC_OK) {
            return std::nullopt;
        }
        return val;
    }

    x3trpc_client_t* client_ = nullptr;
    std::unique_ptr<detail::CatalogCbState> catalog_state_;
};

} // namespace x3t

#endif /* X3T_RPC_HPP */

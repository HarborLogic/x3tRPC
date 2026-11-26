/**
 * @file test_cpp_rpc.cpp
 * @brief Comprehensive C++17+ test suite for x3t::RpcServer and x3t::RpcClient RAII wrappers.
 */

#include "x3t_rpc.hpp"

#include <atomic>
#include <cstdint>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <stdexcept>
#include <string>
#include <thread>
#include <chrono>

namespace {

int g_failures = 0;

void check_failed(const char* expr, const char* file, int line) {
    std::fprintf(stderr, "[FAIL] %s:%d: assertion failed: %s\n", file, line, expr);
    ++g_failures;
}

#define CHECK(cond)                                         \
    do {                                                    \
        if (!(cond)) {                                      \
            check_failed(#cond, __FILE__, __LINE__);        \
            return;                                         \
        }                                                   \
    } while (false)

/* ========================================================================= */
/* Test Service Class for Member Function Registration                       */
/* ========================================================================= */

class MathService {
public:
    int32_t call_count = 0;

    int32_t add(x3trpc_server_t* s, const x3trpc_call_info_t* c,
                x3trpc_arg_t* args, size_t count, void* userptr) {
        (void)s; (void)c; (void)userptr;
        ++call_count;
        if (count >= 3 && args[0].data && args[1].data && args[2].data) {
            auto a = *static_cast<const int32_t*>(args[0].data);
            auto b = *static_cast<const int32_t*>(args[1].data);
            *static_cast<int32_t*>(args[2].data) = a + b;
            args[2].count = 1;
        }
        return X3TRPC_OK;
    }

    int32_t multiply(x3trpc_server_t* s, const x3trpc_call_info_t* c,
                     x3trpc_arg_t* args, size_t count, void* userptr) {
        (void)s; (void)c; (void)userptr;
        ++call_count;
        if (count >= 3 && args[0].data && args[1].data && args[2].data) {
            auto a = *static_cast<const int32_t*>(args[0].data);
            auto b = *static_cast<const int32_t*>(args[1].data);
            *static_cast<int32_t*>(args[2].data) = a * b;
            args[2].count = 1;
        }
        return X3TRPC_OK;
    }
};

/* ========================================================================= */
/* Test Cases                                                                */
/* ========================================================================= */

void test_server_client_lifecycle_and_member_registration() {
    std::printf("[1] Testing RpcServer & RpcClient Lifecycle and Member Function Registration...\n");

    x3trpc_server_config_t scfg{};
    scfg.bind_ip = "127.0.0.1";
    scfg.bind_port = 0;
    scfg.worker_count = 2;

    x3t::RpcServer server(scfg);
    CHECK(server.valid());
    CHECK(static_cast<bool>(server));
    CHECK(!server.is_running());

    MathService service;

    proc_argd_t math_args[3] = {
        { X3TRPC_TYPE_INT32, X3TRPC_ARG_IN,  sizeof(int32_t), 1, "a" },
        { X3TRPC_TYPE_INT32, X3TRPC_ARG_IN,  sizeof(int32_t), 1, "b" },
        { X3TRPC_TYPE_INT32, X3TRPC_ARG_OUT, sizeof(int32_t), 1, "result" }
    };

    /* Register member functions directly on service instance */
    uint32_t add_pid = server.register_member<&MathService::add>(
        "math.add", 0, 0, math_args, 3, &service);
    CHECK(add_pid != 0);

    uint32_t mul_pid = server.register_member<&MathService::multiply>(
        "math.multiply", 0, 0, math_args, 3, &service);
    CHECK(mul_pid != 0);

    CHECK(server.start() == X3TRPC_OK);
    CHECK(server.is_running());

    std::string s_ep = server.get_endpoint_string();
    CHECK(!s_ep.empty());
    std::printf("    Server listening on %s\n", s_ep.c_str());

    /* Create Client */
    x3trpc_client_config_t ccfg{};
    ccfg.server_addr = s_ep.c_str();
    ccfg.default_timeout_ms = 2000;

    x3t::RpcClient client(ccfg);
    CHECK(client.valid());
    CHECK(!client.is_connected());

    CHECK(client.connect(2000) == X3TRPC_OK);
    CHECK(client.is_connected());

    /* Test 1: Synchronous call to member function math.add */
    int32_t a = 30, b = 12, res = 0;
    x3trpc_arg_t call_args[3];
    call_args[0] = x3t::rpc::make_arg_in(X3TRPC_TYPE_INT32, &a);
    call_args[1] = x3t::rpc::make_arg_in(X3TRPC_TYPE_INT32, &b);
    call_args[2] = x3t::rpc::make_arg_out(X3TRPC_TYPE_INT32, &res);

    CHECK(client.call_sync(add_pid, call_args, 3, 2000) == X3TRPC_OK);
    CHECK(res == 42);
    CHECK(service.call_count == 1);
    std::printf("    Member function math.add(30, 12) = %d [PASS]\n", res);

    /* Test 2: Synchronous call by name: math.multiply */
    a = 6; b = 7; res = 0;
    call_args[0] = x3t::rpc::make_arg_in(X3TRPC_TYPE_INT32, &a);
    call_args[1] = x3t::rpc::make_arg_in(X3TRPC_TYPE_INT32, &b);
    call_args[2] = x3t::rpc::make_arg_out(X3TRPC_TYPE_INT32, &res);

    CHECK(client.call_sync("math.multiply", call_args, 3, 2000) == X3TRPC_OK);
    CHECK(res == 42);
    CHECK(service.call_count == 2);
    std::printf("    Member function math.multiply(6, 7) = %d [PASS]\n", res);

    /* Move semantics test */
    x3t::RpcClient moved_client = std::move(client);
    CHECK(!client.valid());
    CHECK(moved_client.valid());
    CHECK(moved_client.is_connected());

    /* Call via moved client */
    a = 100; b = 250; res = 0;
    call_args[0] = x3t::rpc::make_arg_in(X3TRPC_TYPE_INT32, &a);
    call_args[1] = x3t::rpc::make_arg_in(X3TRPC_TYPE_INT32, &b);
    call_args[2] = x3t::rpc::make_arg_out(X3TRPC_TYPE_INT32, &res);
    CHECK(moved_client.call_sync("math.add", call_args, 3, 2000) == X3TRPC_OK);
    CHECK(res == 350);
    std::printf("    Moved client math.add(100, 250) = %d [PASS]\n", res);

    moved_client.disconnect();
    CHECK(!moved_client.is_connected());
    server.stop();
    CHECK(!server.is_running());
    std::printf("  [PASS] test_server_client_lifecycle_and_member_registration\n");
}

void test_lambda_handler_and_async_calls() {
    std::printf("[2] Testing Lambda / std::function Registration and Asynchronous Calls...\n");

    x3trpc_server_config_t scfg{};
    scfg.bind_ip = "127.0.0.1";
    scfg.bind_port = 0;
    scfg.worker_count = 2;

    x3t::RpcServer server(scfg);

    proc_argd_t dargs[2] = {
        { X3TRPC_TYPE_INT32, X3TRPC_ARG_IN,  sizeof(int32_t), 1, "in_val" },
        { X3TRPC_TYPE_INT32, X3TRPC_ARG_OUT, sizeof(int32_t), 1, "out_val" }
    };

    /* Register lambda procedure */
    server.register_handler("lambda.double", 0, 0, dargs, 2,
        [](x3trpc_server_t*, const x3trpc_call_info_t*, x3trpc_arg_t* args, size_t count) -> int32_t {
            if (count >= 2 && args[0].data && args[1].data) {
                auto in_v = *static_cast<const int32_t*>(args[0].data);
                *static_cast<int32_t*>(args[1].data) = in_v * 2;
                args[1].count = 1;
            }
            return X3TRPC_OK;
        });

    CHECK(server.start() == X3TRPC_OK);
    std::string s_ep = server.get_endpoint_string();

    x3trpc_client_config_t ccfg{};
    ccfg.server_addr = s_ep.c_str();

    x3t::RpcClient client(ccfg);
    CHECK(client.connect(2000) == X3TRPC_OK);

    /* Test async call with lambda callback */
    int32_t in_val = 21;
    x3trpc_arg_t in_arg = x3t::rpc::make_arg_in(X3TRPC_TYPE_INT32, &in_val);

    std::atomic<bool> async_done{false};
    std::atomic<int32_t> async_result{0};

    x3trpc_result_t arc = client.call_async("lambda.double", &in_arg, 1,
        [&async_done, &async_result](int32_t status, const x3trpc_arg_t* out_args, size_t out_count) {
            if (status == X3TRPC_OK && out_count > 0 && out_args[0].data) {
                async_result.store(*static_cast<const int32_t*>(out_args[0].data));
            }
            async_done.store(true);
        }, 2000);

    CHECK(arc == X3TRPC_OK);

    /* Wait for async completion */
    for (int i = 0; i < 200 && !async_done.load(); ++i) {
        std::this_thread::sleep_for(std::chrono::milliseconds(10));
    }

    CHECK(async_done.load());
    CHECK(async_result.load() == 42);
    std::printf("    Async call lambda.double(21) returned %d [PASS]\n", async_result.load());

    client.disconnect();
    server.stop();
    std::printf("  [PASS] test_lambda_handler_and_async_calls\n");
}

void test_live_catalog_updates_cpp() {
    std::printf("[3] Testing Live Catalog Updates and dynamic resolution in C++...\n");

    x3trpc_server_config_t scfg{};
    scfg.bind_ip = "127.0.0.1";
    scfg.bind_port = 0;
    scfg.worker_count = 2;

    x3t::RpcServer server(scfg);
    CHECK(server.start() == X3TRPC_OK);
    std::string s_ep = server.get_endpoint_string();

    x3trpc_client_config_t ccfg{};
    ccfg.server_addr = s_ep.c_str();

    x3t::RpcClient client(ccfg);
    CHECK(client.connect(2000) == X3TRPC_OK);

    std::atomic<uint32_t> notified_version{0};
    client.on_catalog_update([&notified_version](uint32_t new_ver) {
        notified_version.store(new_ver);
    });

    /* Verify dynamic.proc does not exist yet */
    CHECK(!client.resolve_proc("dynamic.square").has_value());

    /* Register dynamic.square on the running server */
    proc_argd_t dargs[2] = {
        { X3TRPC_TYPE_INT32, X3TRPC_ARG_IN,  sizeof(int32_t), 1, "x" },
        { X3TRPC_TYPE_INT32, X3TRPC_ARG_OUT, sizeof(int32_t), 1, "res" }
    };

    uint32_t dyn_pid = server.register_handler("dynamic.square", 0, 0, dargs, 2,
        [](x3trpc_server_t*, const x3trpc_call_info_t*, x3trpc_arg_t* args, size_t count) -> int32_t {
            if (count >= 2 && args[0].data && args[1].data) {
                auto x = *static_cast<const int32_t*>(args[0].data);
                *static_cast<int32_t*>(args[1].data) = x * x;
                args[1].count = 1;
            }
            return X3TRPC_OK;
        });
    CHECK(dyn_pid != 0);

    /* Wait for catalog push notification on client */
    for (int i = 0; i < 200 && notified_version.load() == 0; ++i) {
        std::this_thread::sleep_for(std::chrono::milliseconds(10));
    }

    CHECK(notified_version.load() > 0);
    auto resolved = client.resolve_proc("dynamic.square");
    CHECK(resolved.has_value());
    CHECK(*resolved == dyn_pid);
    std::printf("    Live CATALOG_PUSH resolved dynamic.square = %u [PASS]\n", *resolved);

    /* Invoke dynamic procedure */
    int32_t val = 9, out_val = 0;
    x3trpc_arg_t c_args[2];
    c_args[0] = x3t::rpc::make_arg_in(X3TRPC_TYPE_INT32, &val);
    c_args[1] = x3t::rpc::make_arg_out(X3TRPC_TYPE_INT32, &out_val);

    CHECK(client.call_sync(*resolved, c_args, 2, 2000) == X3TRPC_OK);
    CHECK(out_val == 81);
    std::printf("    dynamic.square(9) = %d [PASS]\n", out_val);

    client.disconnect();
    server.stop();
    std::printf("  [PASS] test_live_catalog_updates_cpp\n");
}

void test_move_client_with_active_catalog_cb() {
    std::printf("[4] Testing RpcClient Move-Construct & Move-Assign With Active catalog_cb (C-13)...\n");

    x3trpc_server_config_t scfg{};
    scfg.bind_ip = "127.0.0.1";
    scfg.bind_port = 0;
    scfg.worker_count = 2;

    x3t::RpcServer server(scfg);
    CHECK(server.start() == X3TRPC_OK);
    std::string s_ep = server.get_endpoint_string();

    x3trpc_client_config_t ccfg{};
    ccfg.server_addr = s_ep.c_str();

    std::atomic<uint32_t> push_ver{0};
    x3t::RpcClient moved_client;
    {
        x3t::RpcClient c1(ccfg);
        CHECK(c1.connect(2000) == X3TRPC_OK);
        CHECK(c1.on_catalog_update([&push_ver](uint32_t ver) {
            push_ver.store(ver);
        }) == X3TRPC_OK);

        /* Move-construct into c2, then move-assign into moved_client; c1 and c2 die at scope exit */
        x3t::RpcClient c2(std::move(c1));
        CHECK(!c1.valid());
        CHECK(c2.valid());

        moved_client = std::move(c2);
        CHECK(!c2.valid());
        CHECK(moved_client.valid());
    }

    /* Trigger CATALOG_PUSH after c1 and c2 have been destroyed */
    proc_argd_t dargs[2] = {
        { X3TRPC_TYPE_INT32, X3TRPC_ARG_IN,  sizeof(int32_t), 1, "x" },
        { X3TRPC_TYPE_INT32, X3TRPC_ARG_OUT, sizeof(int32_t), 1, "res" }
    };
    uint32_t dyn_pid = server.register_handler("moved.inc", 0, 0, dargs, 2,
        [](x3trpc_server_t*, const x3trpc_call_info_t*, x3trpc_arg_t* args, size_t count) -> int32_t {
            if (count >= 2 && args[0].data && args[1].data) {
                *static_cast<int32_t*>(args[1].data) = *static_cast<const int32_t*>(args[0].data) + 1;
                args[1].count = 1;
            }
            return X3TRPC_OK;
        });
    CHECK(dyn_pid != 0);

    for (int i = 0; i < 200 && push_ver.load() == 0; ++i)
        std::this_thread::sleep_for(std::chrono::milliseconds(10));

    CHECK(push_ver.load() > 0);
    auto resolved = moved_client.resolve_proc("moved.inc");
    CHECK(resolved.has_value() && *resolved == dyn_pid);

    int32_t x = 41, y = 0;
    x3trpc_arg_t args[2] = {
        x3t::rpc::make_arg_in(X3TRPC_TYPE_INT32, &x),
        x3t::rpc::make_arg_out(X3TRPC_TYPE_INT32, &y)
    };
    CHECK(moved_client.call_sync(*resolved, args, 2, 2000) == X3TRPC_OK);
    CHECK(y == 42);

    moved_client.disconnect();
    server.stop();
    std::printf("  [PASS] test_move_client_with_active_catalog_cb\n");
}

void test_auth_secret_and_throwing_handler() {
    std::printf("[5] Testing set_auth_secret() and Exception-Safe C++ Handlers (H-34, H-35)...\n");

    x3trpc_server_config_t scfg{};
    scfg.bind_ip = "127.0.0.1";
    scfg.bind_port = 0;
    scfg.worker_count = 2;

    x3t::RpcServer server(scfg);
    {
        /* Temporary std::string destroyed immediately to verify deep copy in C layer */
        std::string tmp_secret = "cpp_secret_99";
        CHECK(server.set_auth_secret(tmp_secret) == X3TRPC_OK);
    }

    proc_argd_t pargs[2] = {
        { X3TRPC_TYPE_INT32, X3TRPC_ARG_IN,  sizeof(int32_t), 1, "in" },
        { X3TRPC_TYPE_INT32, X3TRPC_ARG_OUT, sizeof(int32_t), 1, "out" }
    };

    uint32_t throw_pid = server.register_handler("boom.throw", 0, 0, pargs, 2,
        [](x3trpc_server_t*, const x3trpc_call_info_t*, x3trpc_arg_t*, size_t) -> int32_t {
            throw std::runtime_error("intentional C++ exception inside RPC handler");
        });
    CHECK(throw_pid != 0);

    uint32_t ok_pid = server.register_handler("safe.echo", 0, 0, pargs, 2,
        [](x3trpc_server_t*, const x3trpc_call_info_t*, x3trpc_arg_t* args, size_t count) -> int32_t {
            if (count >= 2 && args[0].data && args[1].data) {
                *static_cast<int32_t*>(args[1].data) = *static_cast<const int32_t*>(args[0].data);
                args[1].count = 1;
            }
            return X3TRPC_OK;
        });
    CHECK(ok_pid != 0);
    CHECK(server.start() == X3TRPC_OK);

    std::string s_ep = server.get_endpoint_string();
    x3trpc_client_config_t ccfg{};
    ccfg.server_addr = s_ep.c_str();

    /* Wrong secret must fail authentication */
    x3t::RpcClient bad_client(ccfg);
    CHECK(bad_client.set_auth_secret("wrong_secret") == X3TRPC_OK);
    CHECK(bad_client.connect(1000) == X3TRPC_ERR_AUTH_FAILED);

    /* Correct secret via set_auth_secret() must connect cleanly */
    x3t::RpcClient client(ccfg);
    {
        std::string tmp_cli_secret = "cpp_secret_99";
        CHECK(client.set_auth_secret(tmp_cli_secret) == X3TRPC_OK);
    }
    CHECK(client.connect(2000) == X3TRPC_OK);

    /* Invoking throwing handler must NOT crash/unwind across C frames; returns negative error */
    int32_t in_v = 7, out_v = 0;
    x3trpc_arg_t args[2] = {
        x3t::rpc::make_arg_in(X3TRPC_TYPE_INT32, &in_v),
        x3t::rpc::make_arg_out(X3TRPC_TYPE_INT32, &out_v)
    };
    int32_t throw_rc = client.call_sync(throw_pid, args, 2, 2000);
    CHECK(throw_rc < 0);

    /* Async callback throwing must also be caught safely without unwinding through C IO thread */
    std::atomic<bool> async_called{false};
    CHECK(client.call_async(ok_pid, &args[0], 1,
        [&async_called](int32_t, const x3trpc_arg_t*, size_t) {
            async_called.store(true);
            throw std::runtime_error("intentional exception in async callback");
        }, 2000) == X3TRPC_OK);
    for (int i = 0; i < 200 && !async_called.load(); ++i)
        std::this_thread::sleep_for(std::chrono::milliseconds(10));
    CHECK(async_called.load());

    /* Server and client remain healthy after caught exceptions */
    in_v = 123;
    out_v = 0;
    CHECK(client.call_sync(ok_pid, args, 2, 2000) == X3TRPC_OK);
    CHECK(out_v == 123);

    client.disconnect();
    server.stop();
    std::printf("  [PASS] test_auth_secret_and_throwing_handler\n");
}

void test_cpp_parity_apis() {
    std::printf("[6] Testing C++ Parity APIs (checksum, stats, enum_sessions, reconnect, unregister) (M-27)...\n");

    x3trpc_server_config_t scfg{};
    scfg.bind_ip = "127.0.0.1";
    scfg.bind_port = 0;
    scfg.worker_count = 2;

    x3t::RpcServer server(scfg);
    CHECK(server.set_checksum(true) == X3TRPC_OK);
    auto srv_chk = server.get_checksum();
    CHECK(srv_chk.has_value() && *srv_chk == true);
    auto wc = server.get_worker_count();
    CHECK(wc.has_value() && *wc == 2u);

    proc_argd_t pargs[2] = {
        { X3TRPC_TYPE_INT32, X3TRPC_ARG_IN,  sizeof(int32_t), 1, "in" },
        { X3TRPC_TYPE_INT32, X3TRPC_ARG_OUT, sizeof(int32_t), 1, "out" }
    };
    uint32_t ping_pid = server.register_handler("parity.ping", 0, 0, pargs, 2,
        [](x3trpc_server_t*, const x3trpc_call_info_t*, x3trpc_arg_t* args, size_t count) -> int32_t {
            if (count >= 2 && args[0].data && args[1].data) {
                *static_cast<int32_t*>(args[1].data) = *static_cast<const int32_t*>(args[0].data) + 100;
                args[1].count = 1;
            }
            return X3TRPC_OK;
        });
    CHECK(ping_pid != 0);
    CHECK(server.start() == X3TRPC_OK);
    CHECK(server.get_transport_handle() != nullptr);

    std::string s_ep = server.get_endpoint_string();
    x3trpc_client_config_t ccfg{};
    ccfg.server_addr = s_ep.c_str();

    x3t::RpcClient client(ccfg);
    CHECK(client.set_checksum(true) == X3TRPC_OK);
    auto cli_chk = client.get_checksum();
    CHECK(cli_chk.has_value() && *cli_chk == true);
    CHECK(client.connect(2000) == X3TRPC_OK);
    CHECK(client.get_transport_handle() != nullptr);

    auto sid_opt = client.get_session_id();
    CHECK(sid_opt.has_value() && *sid_opt != 0ull);

    auto pinfo = client.get_proc_info("parity.ping");
    CHECK(pinfo.has_value() && pinfo->proc_id == ping_pid && pinfo->arg_count == 2u);

    int32_t x = 5, y = 0;
    x3trpc_arg_t args[2] = {
        x3t::rpc::make_arg_in(X3TRPC_TYPE_INT32, &x),
        x3t::rpc::make_arg_out(X3TRPC_TYPE_INT32, &y)
    };
    CHECK(client.call_sync(ping_pid, args, 2, 2000) == X3TRPC_OK);
    CHECK(y == 105);

    /* Stats + enum_sessions + get_session_stats */
    x3trpc_client_stats_t cstats = client.get_stats();
    CHECK(cstats.connected && cstats.session_id == *sid_opt && cstats.total_calls_completed >= 1u);

    x3trpc_server_stats_t sstats = server.get_stats();
    CHECK(sstats.active_sessions == 1u && sstats.total_requests_recvd >= 1u);

    bool found_session = false;
    size_t enumerated = server.enum_sessions([&](const x3trpc_conn_stats_t& conn) {
        if (conn.session_id == *sid_opt) {
            auto direct = server.get_session_stats(conn.session_id);
            CHECK(direct.has_value() && direct->session_id == conn.session_id);
            found_session = true;
        }
    });
    CHECK(enumerated == 1u && found_session);

    /* Explicit reconnect + post-reconnect call */
    CHECK(client.reconnect(2000) == X3TRPC_OK);
    x = 12;
    y = 0;
    CHECK(client.call_sync(ping_pid, args, 2, 2000) == X3TRPC_OK);
    CHECK(y == 112);

    /* Unregister procedure -> subsequent call returns X3TRPC_ERR_NOT_FOUND */
    CHECK(server.unregister_proc(ping_pid) == X3TRPC_OK);
    int32_t unreg_rc = client.call_sync(ping_pid, args, 2, 1000);
    CHECK(unreg_rc == X3TRPC_ERR_NOT_FOUND);

    client.disconnect();
    server.stop();
    std::printf("  [PASS] test_cpp_parity_apis\n");
}

} // namespace

int main() {
    std::printf("=================================================================\n");
    std::printf("            x3tRPC C++17 Header-Only RAII Test Suite             \n");
    std::printf("=================================================================\n");

    test_server_client_lifecycle_and_member_registration();
    test_lambda_handler_and_async_calls();
    test_live_catalog_updates_cpp();
    test_move_client_with_active_catalog_cb();
    test_auth_secret_and_throwing_handler();
    test_cpp_parity_apis();

    std::printf("=================================================================\n");
    if (g_failures == 0) {
        std::printf("          ALL C++17 x3tRPC TESTS PASSED SUCCESSFULLY!            \n");
        std::printf("=================================================================\n");
        return 0;
    } else {
        std::printf("          FAILED: %d C++ tests failed!\n", g_failures);
        std::printf("=================================================================\n");
        return 1;
    }
}

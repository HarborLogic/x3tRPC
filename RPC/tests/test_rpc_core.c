/**
 * @file test_rpc_core.c
 * @brief Comprehensive functional and unit test suite for x3tRPC.
 */

#ifndef _CRT_SECURE_NO_WARNINGS
#define _CRT_SECURE_NO_WARNINGS
#endif
#if defined(_WIN32)
#  ifndef WIN32_LEAN_AND_MEAN
#    define WIN32_LEAN_AND_MEAN
#  endif
#  include <windows.h>
#else
#  include <unistd.h>
#endif
#include "../x3tRPC.h"
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <assert.h>

#define CHECK(expr) do { \
    if (!(expr)) { \
        fprintf(stderr, "[FAIL] %s:%d: %s\n", __FILE__, __LINE__, #expr); \
        exit(1); \
    } \
} while (0)

/* ========================================================================== */
/* Test Procedures & Handlers                                                 */
/* ========================================================================== */

/* Procedure 1: math.add(int32 a, int32 b, OUT int32 result) */
static int32_t proc_add_cb(x3trpc_server_t* server,
                           const x3trpc_call_info_t* call,
                           x3trpc_arg_t* args,
                           size_t arg_count,
                           void* userptr,
                           void* ctxptr) {
    (void)server; (void)call; (void)userptr; (void)ctxptr;
    CHECK(arg_count == 3);
    int32_t a = *(int32_t*)args[0].data;
    int32_t b = *(int32_t*)args[1].data;
    *(int32_t*)args[2].data = a + b;
    args[2].count = 1;
    return X3TRPC_OK;
}

/* Procedure 2: array.sum(int32[] items, OUT int64 total) */
static int32_t proc_sum_cb(x3trpc_server_t* server,
                           const x3trpc_call_info_t* call,
                           x3trpc_arg_t* args,
                           size_t arg_count,
                           void* userptr,
                           void* ctxptr) {
    (void)server; (void)call; (void)userptr; (void)ctxptr;
    CHECK(arg_count == 2);
    const int32_t* items = (const int32_t*)args[0].data;
    uint32_t count = args[0].count;
    int64_t sum = 0;
    for (uint32_t i = 0; i < count; ++i) {
        sum += items[i];
    }
    *(int64_t*)args[1].data = sum;
    args[1].count = 1;
    return X3TRPC_OK;
}

/* Procedure 3: system.log(string msg) - ONEWAY */
static volatile int g_oneway_called = 0;
static char g_last_log_msg[128] = {0};

static int32_t proc_log_cb(x3trpc_server_t* server,
                           const x3trpc_call_info_t* call,
                           x3trpc_arg_t* args,
                           size_t arg_count,
                           void* userptr,
                           void* ctxptr) {
    (void)server; (void)call; (void)userptr; (void)ctxptr;
    CHECK(arg_count == 1);
    if (args[0].data && args[0].count > 0) {
        strncpy(g_last_log_msg, (const char*)args[0].data, sizeof(g_last_log_msg) - 1);
    }
    g_oneway_called++;
    return X3TRPC_OK;
}

/* Procedure 4: echo.str(string in, OUT string out) */
static int32_t proc_echo_cb(x3trpc_server_t* server,
                            const x3trpc_call_info_t* call,
                            x3trpc_arg_t* args,
                            size_t arg_count,
                            void* userptr,
                            void* ctxptr) {
    (void)server; (void)call; (void)userptr; (void)ctxptr;
    CHECK(arg_count == 2);
    const char* in = (const char*)args[0].data;
    char* out = (char*)args[1].data;
    size_t in_len = strlen(in);
    strncpy(out, in, args[1].capacity - 1);
    out[args[1].capacity - 1] = '\0';
    args[1].count = (uint32_t)(in_len + 1);
    return X3TRPC_OK;
}

/* Procedure 5: test.slow(int32 delay_ms) */
static int32_t proc_slow_cb(x3trpc_server_t* server,
                            const x3trpc_call_info_t* call,
                            x3trpc_arg_t* args,
                            size_t arg_count,
                            void* userptr,
                            void* ctxptr) {
    (void)server; (void)call; (void)userptr; (void)ctxptr;
    int32_t d = (arg_count > 0 && args[0].data) ? *(int32_t*)args[0].data : 500;
    x3t_thread_sleep_ms((uint32_t)d);
    return X3TRPC_OK;
}

/* ========================================================================== */
/* Test Cases                                                                 */
/* ========================================================================== */

static void test_rpc_udp_sync_and_async(void) {
    printf("[1] Testing RPC Server & Client over UDP (default driver)...\n");

    x3trpc_server_t* s = NULL;
    x3trpc_server_config_t scfg;
    memset(&scfg, 0, sizeof(scfg));
    scfg.bind_ip = "127.0.0.1";
    scfg.bind_port = 0; /* Ephemeral */
    scfg.worker_count = 2;
    scfg.auth_secret = "secret123";
    scfg.ban_policy.enabled = false; /* Disabled in tests */

    CHECK(x3trpc_server_create(&s, &scfg) == X3TRPC_OK);

    /* Register procedures */
    proc_argd_t add_args[3] = {
        { X3TRPC_TYPE_INT32, X3TRPC_ARG_IN,  sizeof(int32_t), 1, "a" },
        { X3TRPC_TYPE_INT32, X3TRPC_ARG_IN,  sizeof(int32_t), 1, "b" },
        { X3TRPC_TYPE_INT32, X3TRPC_ARG_OUT, sizeof(int32_t), 1, "result" }
    };
    x3trpc_proc_desc_t add_desc = {
        "math.add", 0, 0, add_args, (uint16_t)X3T_COUNT(add_args), proc_add_cb, NULL, NULL
    };
    uint32_t add_proc_id = 0;
    CHECK(x3trpc_server_register_proc(s, &add_desc, &add_proc_id) == X3TRPC_OK);
    CHECK(add_proc_id != 0);

    proc_argd_t sum_args[2] = {
        { X3TRPC_TYPE_INT32, X3TRPC_ARG_IN | X3TRPC_ARG_VARLEN, sizeof(int32_t), 16, "items" },
        { X3TRPC_TYPE_INT64, X3TRPC_ARG_OUT, sizeof(int64_t), 1, "total" }
    };
    x3trpc_proc_desc_t sum_desc = {
        "array.sum", 0, 0, sum_args, (uint16_t)X3T_COUNT(sum_args), proc_sum_cb, NULL, NULL
    };
    uint32_t sum_proc_id = 0;
    CHECK(x3trpc_server_register_proc(s, &sum_desc, &sum_proc_id) == X3TRPC_OK);

    proc_argd_t log_args[1] = {
        { X3TRPC_TYPE_STRING, X3TRPC_ARG_IN, 1, 128, "msg" }
    };
    x3trpc_proc_desc_t log_desc = {
        "system.log", X3TRPC_PO_ONEWAY, 0, log_args, (uint16_t)X3T_COUNT(log_args), proc_log_cb, NULL, NULL
    };
    uint32_t log_proc_id = 0;
    CHECK(x3trpc_server_register_proc(s, &log_desc, &log_proc_id) == X3TRPC_OK);

    proc_argd_t echo_args[2] = {
        { X3TRPC_TYPE_STRING, X3TRPC_ARG_IN,  1, 128, "in" },
        { X3TRPC_TYPE_STRING, X3TRPC_ARG_OUT, 1, 128, "out" }
    };
    x3trpc_proc_desc_t echo_desc = {
        "echo.str", X3TRPC_HIGHPRIOR, 0, echo_args, (uint16_t)X3T_COUNT(echo_args), proc_echo_cb, NULL, NULL
    };
    uint32_t echo_proc_id = 0;
    CHECK(x3trpc_server_register_proc(s, &echo_desc, &echo_proc_id) == X3TRPC_OK);

    /* Start server */
    CHECK(x3trpc_server_start(s) == X3TRPC_OK);

    x3t_endpoint_t bound_ep;
    CHECK(x3trpc_server_get_endpoint(s, &bound_ep) == X3TRPC_OK);
    char ep_str[64];
    CHECK(x3t_endpoint_to_string(ep_str, sizeof(ep_str), &bound_ep) == X3T_OK);
    printf("    Server bound to %s\n", ep_str);

    /* Create client and connect */
    x3trpc_client_t* c = NULL;
    x3trpc_client_config_t ccfg;
    memset(&ccfg, 0, sizeof(ccfg));
    ccfg.server_addr = ep_str;
    ccfg.auth_secret = "secret123";
    ccfg.default_timeout_ms = 3000;

    CHECK(x3trpc_client_create(&c, &ccfg) == X3TRPC_OK);
    CHECK(x3trpc_client_connect(c, 2000) == X3TRPC_OK);

    /* Verify local cached catalog */
    uint32_t found_id = 0;
    CHECK(x3trpc_client_find_proc(c, "math.add", &found_id) == X3TRPC_OK);
    CHECK(found_id == add_proc_id);

    /* Test 1: Synchronous call math.add(40, 2) -> 42 */
    int32_t val_a = 40, val_b = 2, val_res = 0;
    x3trpc_arg_t call_args[3];
    call_args[0] = x3trpc_arg_val(X3TRPC_TYPE_INT32, X3TRPC_ARG_IN, sizeof(int32_t), 1, &val_a);
    call_args[1] = x3trpc_arg_val(X3TRPC_TYPE_INT32, X3TRPC_ARG_IN, sizeof(int32_t), 1, &val_b);
    call_args[2] = x3trpc_arg_val(X3TRPC_TYPE_INT32, X3TRPC_ARG_OUT, sizeof(int32_t), 1, &val_res);
    call_args[2].capacity = 1;

    int32_t rc = x3trpc_client_call_sync(c, add_proc_id, call_args, X3T_COUNT(call_args), 2000);
    CHECK(rc == X3TRPC_OK);
    CHECK(val_res == 42);
    printf("    math.add(40, 2) = %d [PASS]\n", val_res);

    /* Test 2: Synchronous call array.sum([10, 20, 30, 40]) -> 100 */
    int32_t arr[4] = {10, 20, 30, 40};
    int64_t total = 0;
    x3trpc_arg_t sum_call_args[2];
    sum_call_args[0] = x3trpc_arg_val(X3TRPC_TYPE_INT32, X3TRPC_ARG_IN, sizeof(int32_t), (uint32_t)X3T_COUNT(arr), arr);
    sum_call_args[1] = x3trpc_arg_val(X3TRPC_TYPE_INT64, X3TRPC_ARG_OUT, sizeof(int64_t), 1, &total);
    sum_call_args[1].capacity = 1;

    rc = x3trpc_client_call_sync(c, sum_proc_id, sum_call_args, X3T_COUNT(sum_call_args), 2000);
    CHECK(rc == X3TRPC_OK);
    CHECK(total == 100);
    printf("    array.sum([10,20,30,40]) = %lld [PASS]\n", (long long)total);

    /* Test 3: High priority string echo */
    char in_str[] = "Hello x3tRPC HighPrior!";
    char out_str[128] = {0};
    x3trpc_arg_t echo_call_args[2];
    echo_call_args[0] = x3trpc_arg_val(X3TRPC_TYPE_STRING, X3TRPC_ARG_IN, 1, (uint32_t)(strlen(in_str) + 1), in_str);
    echo_call_args[1] = x3trpc_arg_val(X3TRPC_TYPE_STRING, X3TRPC_ARG_OUT, 1, 0, out_str);
    echo_call_args[1].capacity = sizeof(out_str);

    rc = x3trpc_client_call_sync(c, echo_proc_id, echo_call_args, X3T_COUNT(echo_call_args), 2000);
    CHECK(rc == X3TRPC_OK);
    CHECK(strcmp(out_str, in_str) == 0);
    printf("    echo.str returned: '%s' [PASS]\n", out_str);

    /* Test 4: One-way call system.log */
    char log_text[] = "Audit message from client";
    x3trpc_arg_t log_call_args[1];
    log_call_args[0] = x3trpc_arg_val(X3TRPC_TYPE_STRING, X3TRPC_ARG_IN, 1, (uint32_t)(strlen(log_text) + 1), log_text);

    int old_oneway = g_oneway_called;
    rc = x3trpc_client_call_sync(c, log_proc_id, log_call_args, X3T_COUNT(log_call_args), 1000);
    CHECK(rc == X3TRPC_OK);

    /* Allow server worker a moment to process one-way */
    for (int wait = 0; wait < 100 && g_oneway_called == old_oneway; ++wait) {
        x3t_thread_sleep_ms(10);
    }
    CHECK(g_oneway_called > old_oneway);
    CHECK(strcmp(g_last_log_msg, log_text) == 0);
    printf("    system.log (ONEWAY) processed: '%s' [PASS]\n", g_last_log_msg);

    /* Cleanup */
    x3trpc_client_disconnect(c);
    x3trpc_client_destroy(c);
    x3trpc_server_stop(s);
    x3trpc_server_destroy(s);
    printf("  [PASS] test_rpc_udp_sync_and_async\n");
}

/* ========================================================================== */
/* Asynchronous Call Test                                                     */
/* ========================================================================== */

static volatile bool g_async_done = false;
static int32_t       g_async_res = 0;

static void async_add_callback(x3trpc_client_t* client,
                               int32_t rpc_status,
                               const x3trpc_arg_t* out_args,
                               size_t out_count,
                               void* userptr,
                               void* ctxptr) {
    (void)client; (void)userptr; (void)ctxptr;
    CHECK(rpc_status == X3TRPC_OK);
    CHECK(out_count == 1);
    CHECK(out_args[0].data != NULL);
    g_async_res = *(int32_t*)out_args[0].data;
    g_async_done = true;
}

static void test_rpc_async_call(void) {
    printf("[2] Testing Asynchronous Non-Blocking Procedure Calls...\n");

    x3trpc_server_t* s = NULL;
    x3trpc_server_config_t scfg;
    memset(&scfg, 0, sizeof(scfg));
    scfg.bind_ip = "127.0.0.1";
    scfg.bind_port = 0;
    scfg.worker_count = 2;
    scfg.ban_policy.enabled = false;
    CHECK(x3trpc_server_create(&s, &scfg) == X3TRPC_OK);

    proc_argd_t add_args[3] = {
        { X3TRPC_TYPE_INT32, X3TRPC_ARG_IN,  sizeof(int32_t), 1, "a" },
        { X3TRPC_TYPE_INT32, X3TRPC_ARG_IN,  sizeof(int32_t), 1, "b" },
        { X3TRPC_TYPE_INT32, X3TRPC_ARG_OUT, sizeof(int32_t), 1, "result" }
    };
    x3trpc_proc_desc_t add_desc = {
        "math.add", 0, 0, add_args, (uint16_t)X3T_COUNT(add_args), proc_add_cb, NULL, NULL
    };
    uint32_t add_proc_id = 0;
    CHECK(x3trpc_server_register_proc(s, &add_desc, &add_proc_id) == X3TRPC_OK);
    CHECK(x3trpc_server_start(s) == X3TRPC_OK);

    x3t_endpoint_t bound_ep;
    CHECK(x3trpc_server_get_endpoint(s, &bound_ep) == X3TRPC_OK);
    char ep_str[64];
    CHECK(x3t_endpoint_to_string(ep_str, sizeof(ep_str), &bound_ep) == X3T_OK);

    x3trpc_client_t* c = NULL;
    x3trpc_client_config_t ccfg;
    memset(&ccfg, 0, sizeof(ccfg));
    ccfg.server_addr = ep_str;
    CHECK(x3trpc_client_create(&c, &ccfg) == X3TRPC_OK);
    CHECK(x3trpc_client_connect(c, 2000) == X3TRPC_OK);

    g_async_done = false;
    g_async_res = 0;

    int32_t a = 15, b = 27;
    x3trpc_arg_t args[2];
    args[0] = x3trpc_arg_val(X3TRPC_TYPE_INT32, X3TRPC_ARG_IN, sizeof(int32_t), 1, &a);
    args[1] = x3trpc_arg_val(X3TRPC_TYPE_INT32, X3TRPC_ARG_IN, sizeof(int32_t), 1, &b);

    CHECK(x3trpc_client_call_async(c, add_proc_id, args, X3T_COUNT(args), 2000,
                                   async_add_callback, NULL, NULL) == X3TRPC_OK);

    /* Wait for async callback execution */
    for (int wait = 0; wait < 200 && !g_async_done; ++wait) {
        x3t_thread_sleep_ms(10);
    }
    CHECK(g_async_done);
    CHECK(g_async_res == 42);
    printf("    Async callback executed: 15 + 27 = %d [PASS]\n", g_async_res);

    x3trpc_client_disconnect(c);
    x3trpc_client_destroy(c);
    x3trpc_server_stop(s);
    x3trpc_server_destroy(s);
    printf("  [PASS] test_rpc_async_call\n");
}

/* ========================================================================== */
/* Dynamic Catalog Live Push Test                                             */
/* ========================================================================== */

static volatile uint32_t g_catalog_push_ver = 0;

static void on_catalog_pushed(x3trpc_client_t* client, uint32_t ver, void* u) {
    (void)client; (void)u;
    g_catalog_push_ver = ver;
}

static void test_rpc_catalog_live_push(void) {
    printf("[3] Testing Dynamic Procedure Registration & Live CATALOG_PUSH...\n");

    x3trpc_server_t* s = NULL;
    x3trpc_server_config_t scfg;
    memset(&scfg, 0, sizeof(scfg));
    scfg.bind_ip = "127.0.0.1";
    scfg.bind_port = 0;
    scfg.worker_count = 2;
    scfg.ban_policy.enabled = false;
    CHECK(x3trpc_server_create(&s, &scfg) == X3TRPC_OK);
    CHECK(x3trpc_server_start(s) == X3TRPC_OK);

    x3t_endpoint_t bound_ep;
    CHECK(x3trpc_server_get_endpoint(s, &bound_ep) == X3TRPC_OK);
    char ep_str[64];
    CHECK(x3t_endpoint_to_string(ep_str, sizeof(ep_str), &bound_ep) == X3T_OK);

    x3trpc_client_t* c = NULL;
    x3trpc_client_config_t ccfg;
    memset(&ccfg, 0, sizeof(ccfg));
    ccfg.server_addr = ep_str;
    CHECK(x3trpc_client_create(&c, &ccfg) == X3TRPC_OK);
    CHECK(x3trpc_client_connect(c, 2000) == X3TRPC_OK);

    g_catalog_push_ver = 0;
    CHECK(x3trpc_client_set_catalog_update_cb(c, on_catalog_pushed, NULL) == X3TRPC_OK);

    /* Initially "dynamic.proc" must not exist on client */
    uint32_t dyn_id = 0;
    CHECK(x3trpc_client_find_proc(c, "dynamic.proc", &dyn_id) == X3TRPC_ERR_NOT_FOUND);

    /* Register procedure dynamically while running */
    proc_argd_t dargs[1] = { { X3TRPC_TYPE_INT32, X3TRPC_ARG_IN, 4, 1, "x" } };
    x3trpc_proc_desc_t ddesc = { "dynamic.proc", 0, 0, dargs, (uint16_t)X3T_COUNT(dargs), proc_add_cb, NULL, NULL };
    CHECK(x3trpc_server_register_proc(s, &ddesc, &dyn_id) == X3TRPC_OK);

    /* Wait for client to receive live CATALOG_PUSH */
    for (int wait = 0; wait < 200 && g_catalog_push_ver == 0; ++wait) {
        x3t_thread_sleep_ms(10);
    }
    CHECK(g_catalog_push_ver != 0);

    /* Client now can find the dynamically registered procedure */
    uint32_t resolved_id = 0;
    CHECK(x3trpc_client_find_proc(c, "dynamic.proc", &resolved_id) == X3TRPC_OK);
    CHECK(resolved_id == dyn_id);
    printf("    Live CATALOG_PUSH received: ver=%u, resolved_id=%u [PASS]\n",
           g_catalog_push_ver, resolved_id);

    x3trpc_client_disconnect(c);
    x3trpc_client_destroy(c);
    x3trpc_server_stop(s);
    x3trpc_server_destroy(s);
    printf("  [PASS] test_rpc_catalog_live_push\n");
}

/* ========================================================================== */
/* Call Timeout Enforcement Test                                              */
/* ========================================================================== */

static void test_rpc_call_timeout(void) {
    printf("[4] Testing Synchronous Call Timeout Enforcement...\n");

    x3trpc_server_t* s = NULL;
    x3trpc_server_config_t scfg;
    memset(&scfg, 0, sizeof(scfg));
    scfg.bind_ip = "127.0.0.1";
    scfg.bind_port = 0;
    scfg.worker_count = 2;
    scfg.ban_policy.enabled = false;
    CHECK(x3trpc_server_create(&s, &scfg) == X3TRPC_OK);

    x3trpc_proc_desc_t slow_desc = {
        "test.slow", 0, 0, NULL, 0, proc_slow_cb, NULL, NULL
    };
    uint32_t slow_id = 0;
    CHECK(x3trpc_server_register_proc(s, &slow_desc, &slow_id) == X3TRPC_OK);
    CHECK(x3trpc_server_start(s) == X3TRPC_OK);

    x3t_endpoint_t bound_ep;
    CHECK(x3trpc_server_get_endpoint(s, &bound_ep) == X3TRPC_OK);
    char ep_str[64];
    CHECK(x3t_endpoint_to_string(ep_str, sizeof(ep_str), &bound_ep) == X3T_OK);

    x3trpc_client_t* c = NULL;
    x3trpc_client_config_t ccfg;
    memset(&ccfg, 0, sizeof(ccfg));
    ccfg.server_addr = ep_str;
    CHECK(x3trpc_client_create(&c, &ccfg) == X3TRPC_OK);
    CHECK(x3trpc_client_connect(c, 2000) == X3TRPC_OK);

    /* Call procedure with 1000ms delay, but specify 150ms timeout on client */
    int32_t delay_ms = 1000;
    x3trpc_arg_t arg = x3trpc_arg_val(X3TRPC_TYPE_INT32, X3TRPC_ARG_IN, sizeof(int32_t), 1, &delay_ms);

    uint64_t t0 = x3t_time_ms();
    int32_t rc = x3trpc_client_call_sync(c, slow_id, &arg, 1, 150);
    uint64_t elapsed = x3t_time_ms() - t0;

    CHECK(rc == X3TRPC_ERR_TIMEOUT);
    CHECK(elapsed < 600); /* Promptly returned around 150ms without blocking indefinitely */
    printf("    Call timed out as expected in %llu ms [PASS]\n", (unsigned long long)elapsed);

    x3trpc_client_disconnect(c);
    x3trpc_client_destroy(c);
    x3trpc_server_stop(s);
    x3trpc_server_destroy(s);
    printf("  [PASS] test_rpc_call_timeout\n");
}

/* ========================================================================== */
/* Multi-Driver RPC: TCP Stream Transport                                     */
/* ========================================================================== */

static void test_rpc_tcp_transport(void) {
    printf("[5] Testing RPC over Framed TCP Stream Transport...\n");

    x3trpc_server_t* s = NULL;
    x3trpc_server_config_t scfg;
    memset(&scfg, 0, sizeof(scfg));
    scfg.transport_ops = &x3t_transport_tcp_ops;
    scfg.bind_ip = "127.0.0.1";
    scfg.bind_port = 0;
    scfg.worker_count = 2;
    scfg.ban_policy.enabled = false;

    CHECK(x3trpc_server_create(&s, &scfg) == X3TRPC_OK);

    proc_argd_t add_args[3] = {
        { X3TRPC_TYPE_INT32, X3TRPC_ARG_IN,  sizeof(int32_t), 1, "a" },
        { X3TRPC_TYPE_INT32, X3TRPC_ARG_IN,  sizeof(int32_t), 1, "b" },
        { X3TRPC_TYPE_INT32, X3TRPC_ARG_OUT, sizeof(int32_t), 1, "result" }
    };
    x3trpc_proc_desc_t add_desc = {
        "math.add", 0, 0, add_args, (uint16_t)X3T_COUNT(add_args), proc_add_cb, NULL, NULL
    };
    uint32_t add_proc_id = 0;
    CHECK(x3trpc_server_register_proc(s, &add_desc, &add_proc_id) == X3TRPC_OK);
    CHECK(x3trpc_server_start(s) == X3TRPC_OK);

    x3t_endpoint_t bound_ep;
    CHECK(x3trpc_server_get_endpoint(s, &bound_ep) == X3TRPC_OK);
    char ep_str[64];
    CHECK(x3t_endpoint_to_string(ep_str, sizeof(ep_str), &bound_ep) == X3T_OK);

    x3trpc_client_t* c = NULL;
    x3trpc_client_config_t ccfg;
    memset(&ccfg, 0, sizeof(ccfg));
    ccfg.transport_ops = &x3t_transport_tcp_ops;
    ccfg.server_addr = ep_str;
    CHECK(x3trpc_client_create(&c, &ccfg) == X3TRPC_OK);
    CHECK(x3trpc_client_connect(c, 2000) == X3TRPC_OK);

    int32_t a = 100, b = 250, res = 0;
    x3trpc_arg_t call_args[3];
    call_args[0] = x3trpc_arg_val(X3TRPC_TYPE_INT32, X3TRPC_ARG_IN, sizeof(int32_t), 1, &a);
    call_args[1] = x3trpc_arg_val(X3TRPC_TYPE_INT32, X3TRPC_ARG_IN, sizeof(int32_t), 1, &b);
    call_args[2] = x3trpc_arg_val(X3TRPC_TYPE_INT32, X3TRPC_ARG_OUT, sizeof(int32_t), 1, &res);
    call_args[2].capacity = 1;

    CHECK(x3trpc_client_call_sync(c, add_proc_id, call_args, X3T_COUNT(call_args), 2000) == X3TRPC_OK);
    CHECK(res == 350);
    printf("    TCP RPC math.add(100, 250) = %d [PASS]\n", res);

    x3trpc_client_disconnect(c);
    x3trpc_client_destroy(c);
    x3trpc_server_stop(s);
    x3trpc_server_destroy(s);
    printf("  [PASS] test_rpc_tcp_transport\n");
}

/* ========================================================================== */
/* Multi-Driver RPC: Shared Memory (SHM) Transport                            */
/* ========================================================================== */

static void test_rpc_shm_transport(void) {
    printf("[6] Testing RPC over Lock-Free Shared Memory (SHM) Transport...\n");

    char chan_name[64];
#if defined(_WIN32)
    snprintf(chan_name, sizeof(chan_name), "x3t_rpc_shm_%lu", (unsigned long)GetCurrentProcessId());
#else
    snprintf(chan_name, sizeof(chan_name), "x3t_rpc_shm_%ld", (long)getpid());
#endif

    x3t_shm_config_t server_shm_cfg;
    memset(&server_shm_cfg, 0, sizeof(server_shm_cfg));
    server_shm_cfg.channel_name = chan_name;
    server_shm_cfg.is_server    = true;
    server_shm_cfg.ring_size    = 65536;

    x3trpc_server_t* s = NULL;
    x3trpc_server_config_t scfg;
    memset(&scfg, 0, sizeof(scfg));
    scfg.transport_ops    = &x3t_transport_shm_ops;
    scfg.transport_config = &server_shm_cfg;
    scfg.worker_count     = 2;
    scfg.ban_policy.enabled = false;

    CHECK(x3trpc_server_create(&s, &scfg) == X3TRPC_OK);

    proc_argd_t add_args[3] = {
        { X3TRPC_TYPE_INT32, X3TRPC_ARG_IN,  sizeof(int32_t), 1, "a" },
        { X3TRPC_TYPE_INT32, X3TRPC_ARG_IN,  sizeof(int32_t), 1, "b" },
        { X3TRPC_TYPE_INT32, X3TRPC_ARG_OUT, sizeof(int32_t), 1, "result" }
    };
    x3trpc_proc_desc_t add_desc = {
        "math.add", 0, 0, add_args, (uint16_t)X3T_COUNT(add_args), proc_add_cb, NULL, NULL
    };
    uint32_t add_proc_id = 0;
    CHECK(x3trpc_server_register_proc(s, &add_desc, &add_proc_id) == X3TRPC_OK);
    CHECK(x3trpc_server_start(s) == X3TRPC_OK);

    x3t_shm_config_t client_shm_cfg;
    memset(&client_shm_cfg, 0, sizeof(client_shm_cfg));
    client_shm_cfg.channel_name = chan_name;
    client_shm_cfg.is_server    = false;

    x3trpc_client_t* c = NULL;
    x3trpc_client_config_t ccfg;
    memset(&ccfg, 0, sizeof(ccfg));
    ccfg.transport_ops    = &x3t_transport_shm_ops;
    ccfg.transport_config = &client_shm_cfg;

    CHECK(x3trpc_client_create(&c, &ccfg) == X3TRPC_OK);
    CHECK(x3trpc_client_connect(c, 2000) == X3TRPC_OK);

    int32_t a = 500, b = 700, res = 0;
    x3trpc_arg_t call_args[3];
    call_args[0] = x3trpc_arg_val(X3TRPC_TYPE_INT32, X3TRPC_ARG_IN, sizeof(int32_t), 1, &a);
    call_args[1] = x3trpc_arg_val(X3TRPC_TYPE_INT32, X3TRPC_ARG_IN, sizeof(int32_t), 1, &b);
    call_args[2] = x3trpc_arg_val(X3TRPC_TYPE_INT32, X3TRPC_ARG_OUT, sizeof(int32_t), 1, &res);
    call_args[2].capacity = 1;

    CHECK(x3trpc_client_call_sync(c, add_proc_id, call_args, X3T_COUNT(call_args), 2000) == X3TRPC_OK);
    CHECK(res == 1200);
    printf("    SHM RPC math.add(500, 700) = %d [PASS]\n", res);

    x3trpc_client_disconnect(c);
    x3trpc_client_destroy(c);
    x3trpc_server_stop(s);
    x3trpc_server_destroy(s);
    printf("  [PASS] test_rpc_shm_transport\n");
}

/* ========================================================================== */
/* Test 7: Large Datagram UDP Fragmentation & Reassembly                      */
/* ========================================================================== */

static int32_t proc_blob_echo_handler(x3trpc_server_t* s, const x3trpc_call_info_t* c,
                                      x3trpc_arg_t* args, size_t count, void* u, void* ctx) {
    (void)s; (void)c; (void)u; (void)ctx;
    if (count < 2 || !args[0].data || !args[1].data)
        return X3TRPC_ERR_INVALID_ARG;
    if (args[1].capacity < args[0].count)
        return X3TRPC_ERR_OVERFLOW;

    memcpy(args[1].data, args[0].data, args[0].count * args[0].elem_size);
    args[1].count = args[0].count;
    return X3TRPC_OK;
}

static int32_t proc_blob_checksum_handler(x3trpc_server_t* s, const x3trpc_call_info_t* c,
                                          x3trpc_arg_t* args, size_t count, void* u, void* ctx) {
    (void)s; (void)c; (void)u; (void)ctx;
    if (count < 2 || !args[0].data || !args[1].data)
        return X3TRPC_ERR_INVALID_ARG;

    const uint8_t* p = (const uint8_t*)args[0].data;
    size_t len = args[0].count * args[0].elem_size;
    uint32_t sum = 0;
    for (size_t i = 0; i < len; ++i) {
        sum = (sum * 31u) + p[i];
    }
    *(uint32_t*)args[1].data = sum;
    args[1].count = 1;
    return X3TRPC_OK;
}

static void test_rpc_udp_fragmentation(void) {
    printf("[7] Testing Large Datagram UDP Fragmentation & Reassembly (> MTU)...\n");

    x3trpc_server_t* s = NULL;
    x3trpc_server_config_t scfg;
    memset(&scfg, 0, sizeof(scfg));
    scfg.bind_ip = "127.0.0.1";
    scfg.bind_port = 0;
    scfg.worker_count = 2;
    scfg.transport_ops = &x3t_transport_udp_ops;

    CHECK(x3trpc_server_create(&s, &scfg) == X3TRPC_OK);

    static const proc_argd_t blob_echo_args[2] = {
        { X3TRPC_TYPE_BYTES, X3TRPC_ARG_IN,  1, 65536, "in_blob" },
        { X3TRPC_TYPE_BYTES, X3TRPC_ARG_OUT, 1, 65536, "out_blob" }
    };
    x3trpc_proc_desc_t echo_desc = {
        "blob.echo", 0, 0, blob_echo_args, 2, proc_blob_echo_handler, NULL, NULL
    };
    uint32_t echo_proc_id = 0;
    CHECK(x3trpc_server_register_proc(s, &echo_desc, &echo_proc_id) == X3TRPC_OK);

    static const proc_argd_t blob_checksum_args[2] = {
        { X3TRPC_TYPE_BYTES, X3TRPC_ARG_IN,  1, 131072, "in_data" },
        { X3TRPC_TYPE_UINT32, X3TRPC_ARG_OUT, sizeof(uint32_t), 1, "out_checksum" }
    };
    x3trpc_proc_desc_t checksum_desc = {
        "blob.checksum", 0, 0, blob_checksum_args, 2, proc_blob_checksum_handler, NULL, NULL
    };
    uint32_t checksum_proc_id = 0;
    CHECK(x3trpc_server_register_proc(s, &checksum_desc, &checksum_proc_id) == X3TRPC_OK);

    CHECK(x3trpc_server_start(s) == X3TRPC_OK);

    x3t_endpoint_t server_ep;
    CHECK(x3trpc_server_get_endpoint(s, &server_ep) == X3TRPC_OK);
    char ep_str[64];
    CHECK(x3t_endpoint_to_string(ep_str, sizeof(ep_str), &server_ep) == X3T_OK);

    x3trpc_client_t* c = NULL;
    x3trpc_client_config_t ccfg;
    memset(&ccfg, 0, sizeof(ccfg));
    ccfg.server_addr = ep_str;
    ccfg.default_timeout_ms = 4000;
    ccfg.retry_interval_ms = 300;
    ccfg.transport_ops = &x3t_transport_udp_ops;

    CHECK(x3trpc_client_create(&c, &ccfg) == X3TRPC_OK);
    CHECK(x3trpc_client_connect(c, 2000) == X3TRPC_OK);

    /* Test 1: 16,000 bytes echo (> 11 fragments each way) */
    const size_t sz1 = 16000;
    uint8_t* tx_buf1 = (uint8_t*)malloc(sz1);
    uint8_t* rx_buf1 = (uint8_t*)malloc(sz1);
    CHECK(tx_buf1 && rx_buf1);
    for (size_t i = 0; i < sz1; ++i) {
        tx_buf1[i] = (uint8_t)((i * 7u + 13u) & 0xFFu);
        rx_buf1[i] = 0;
    }

    x3trpc_arg_t echo_args[2];
    echo_args[0] = x3trpc_arg_val(X3TRPC_TYPE_BYTES, X3TRPC_ARG_IN, 1, (uint32_t)sz1, tx_buf1);
    echo_args[1] = x3trpc_arg_val(X3TRPC_TYPE_BYTES, X3TRPC_ARG_OUT, 1, 0, rx_buf1);
    echo_args[1].capacity = (uint32_t)sz1;

    int32_t rc = x3trpc_client_call_sync(c, echo_proc_id, echo_args, 2, 4000);
    CHECK(rc == X3TRPC_OK);
    CHECK(echo_args[1].count == (uint32_t)sz1);
    CHECK(memcmp(tx_buf1, rx_buf1, sz1) == 0);
    printf("    16,000-byte UDP blob.echo roundtrip succeeded (~12 fragments) [PASS]\n");

    /* Test 2: 64,000 bytes checksum (~48 fragments) */
    const size_t sz2 = 64000;
    uint8_t* tx_buf2 = (uint8_t*)malloc(sz2);
    CHECK(tx_buf2);
    uint32_t expected_sum = 0;
    for (size_t i = 0; i < sz2; ++i) {
        tx_buf2[i] = (uint8_t)((i ^ 0xAAu) & 0xFFu);
        expected_sum = (expected_sum * 31u) + tx_buf2[i];
    }

    uint32_t returned_sum = 0;
    x3trpc_arg_t cs_args[2];
    cs_args[0] = x3trpc_arg_val(X3TRPC_TYPE_BYTES, X3TRPC_ARG_IN, 1, (uint32_t)sz2, tx_buf2);
    cs_args[1] = x3trpc_arg_val(X3TRPC_TYPE_UINT32, X3TRPC_ARG_OUT, sizeof(uint32_t), 1, &returned_sum);
    cs_args[1].capacity = 1;

    rc = x3trpc_client_call_sync(c, checksum_proc_id, cs_args, 2, 5000);
    CHECK(rc == X3TRPC_OK);
    CHECK(returned_sum == expected_sum);
    printf("    64,000-byte UDP blob.checksum succeeded (~48 fragments) [PASS]\n");

    /* Test 3: 32,000 bytes echo roundtrip */
    const size_t sz3 = 32000;
    uint8_t* tx_buf3 = (uint8_t*)malloc(sz3);
    uint8_t* rx_buf3 = (uint8_t*)malloc(sz3);
    CHECK(tx_buf3 && rx_buf3);
    for (size_t i = 0; i < sz3; ++i) {
        tx_buf3[i] = (uint8_t)((i * 17u + 42u) & 0xFFu);
        rx_buf3[i] = 0;
    }

    x3trpc_arg_t echo_args3[2];
    echo_args3[0] = x3trpc_arg_val(X3TRPC_TYPE_BYTES, X3TRPC_ARG_IN, 1, (uint32_t)sz3, tx_buf3);
    echo_args3[1] = x3trpc_arg_val(X3TRPC_TYPE_BYTES, X3TRPC_ARG_OUT, 1, 0, rx_buf3);
    echo_args3[1].capacity = (uint32_t)sz3;

    rc = x3trpc_client_call_sync(c, echo_proc_id, echo_args3, 2, 4000);
    CHECK(rc == X3TRPC_OK);
    CHECK(echo_args3[1].count == (uint32_t)sz3);
    CHECK(memcmp(tx_buf3, rx_buf3, sz3) == 0);
    printf("    32,000-byte UDP blob.echo roundtrip succeeded (~24 fragments) [PASS]\n");

    free(tx_buf1);
    free(rx_buf1);
    free(tx_buf2);
    free(tx_buf3);
    free(rx_buf3);

    x3trpc_client_disconnect(c);
    x3trpc_client_destroy(c);
    x3trpc_server_stop(s);
    x3trpc_server_destroy(s);

    printf("  [PASS] test_rpc_udp_fragmentation\n");
}

/* ========================================================================== */
/* Main Test Runner                                                           */
/* ========================================================================== */

int main(void) {
    printf("=================================================================\n");
    printf("              x3tRPC Core Functional Test Suite                  \n");
    printf("=================================================================\n");

    test_rpc_udp_sync_and_async();
    test_rpc_async_call();
    test_rpc_catalog_live_push();
    test_rpc_call_timeout();
    test_rpc_tcp_transport();
    test_rpc_shm_transport();
    test_rpc_udp_fragmentation();

    printf("=================================================================\n");
    printf("             ALL x3tRPC CORE TESTS PASSED (7/7)!                 \n");
    printf("=================================================================\n");
    return 0;
}

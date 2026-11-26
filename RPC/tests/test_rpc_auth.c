/**
 * @file test_rpc_auth.c
 * @brief Authentication, Exponential Ban Policy, and Crypto/Monitor Hooks Test Suite.
 */

#ifndef _CRT_SECURE_NO_WARNINGS
#define _CRT_SECURE_NO_WARNINGS
#endif
#include "../x3tRPC.h"
#include "inetsockopt.h"
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#define CHECK(expr) do { \
    if (!(expr)) { \
        fprintf(stderr, "[FAIL] %s:%d: %s\n", __FILE__, __LINE__, #expr); \
        exit(1); \
    } \
} while (0)

static int32_t dummy_auth_proc_cb(x3trpc_server_t* s,
                                  const x3trpc_call_info_t* c,
                                  x3trpc_arg_t* args,
                                  size_t cnt,
                                  void* u, void* ctx) {
    (void)s; (void)c; (void)u; (void)ctx;
    if (cnt > 0 && args[0].data) {
        *(int32_t*)args[0].data += 10;
    }
    return X3TRPC_OK;
}

/* ========================================================================== */
/* Crypto Hooks (XOR cipher with 4-byte header nonce and 4-byte tail tag)     */
/* ========================================================================== */

static volatile int g_crypto_tx_count = 0;
static volatile int g_crypto_rx_count = 0;

static int32_t test_encrypt_tx(void* slab_base, size_t headroom, size_t plain_len,
                               size_t tailroom, uint64_t session_id,
                               const x3t_endpoint_t* peer,
                               size_t* out_wire_offset, size_t* out_wire_len,
                               void* userptr) {
    (void)session_id; (void)peer; (void)userptr;
    CHECK(headroom >= 4);
    CHECK(tailroom >= 4);

    uint8_t* p = (uint8_t*)slab_base;
    /* Write 4-byte nonce into headroom */
    p[headroom - 4] = 0xAA;
    p[headroom - 3] = 0xBB;
    p[headroom - 2] = 0xCC;
    p[headroom - 1] = 0xDD;

    /* In-place XOR transform on plain body */
    uint8_t* body = p + headroom;
    for (size_t i = 0; i < plain_len; ++i) {
        body[i] ^= 0x5A;
    }

    /* Write 4-byte tag into tailroom */
    p[headroom + plain_len]     = 0x11;
    p[headroom + plain_len + 1] = 0x22;
    p[headroom + plain_len + 2] = 0x33;
    p[headroom + plain_len + 3] = 0x44;

    *out_wire_offset = headroom - 4;
    *out_wire_len    = plain_len + 8;
    g_crypto_tx_count++;
    return 0;
}

static int32_t test_decrypt_rx(void* rx_buf, size_t rx_len, uint64_t session_id,
                               const x3t_endpoint_t* peer,
                               size_t* out_plain_offset, size_t* out_plain_len,
                               void* userptr) {
    (void)session_id; (void)peer; (void)userptr;
    if (rx_len < 8)
        return -1;

    uint8_t* p = (uint8_t*)rx_buf;
    /* Verify nonce */
    if (p[0] != 0xAA || p[1] != 0xBB || p[2] != 0xCC || p[3] != 0xDD)
        return -1;
    /* Verify tag */
    if (p[rx_len - 4] != 0x11 || p[rx_len - 3] != 0x22 ||
        p[rx_len - 2] != 0x33 || p[rx_len - 1] != 0x44)
        return -1;

    /* In-place XOR reverse transform */
    size_t plain_len = rx_len - 8;
    uint8_t* body = p + 4;
    for (size_t i = 0; i < plain_len; ++i) {
        body[i] ^= 0x5A;
    }

    *out_plain_offset = 4;
    *out_plain_len    = plain_len;
    g_crypto_rx_count++;
    return 0;
}

/* ========================================================================== */
/* Passive Monitor Hook                                                       */
/* ========================================================================== */

static volatile int g_mon_tx_count = 0;
static volatile int g_mon_rx_count = 0;

static void test_mon_tx(const void* data, size_t len, const x3t_endpoint_t* dst, void* u) {
    (void)data; (void)len; (void)dst; (void)u;
    g_mon_tx_count++;
}

static void test_mon_rx(const void* data, size_t len, const x3t_endpoint_t* src, void* u) {
    (void)data; (void)len; (void)src; (void)u;
    g_mon_rx_count++;
}

/* ========================================================================== */
/* Test Cases                                                                 */
/* ========================================================================== */

static void test_rpc_auth_token_validation(void) {
    printf("[1] Testing Authentication Token Validation (Success vs Rejection)...\n");

    x3trpc_server_t* s = NULL;
    x3trpc_server_config_t scfg;
    memset(&scfg, 0, sizeof(scfg));
    scfg.bind_ip = "127.0.0.1";
    scfg.bind_port = 0;
    scfg.worker_count = 2;
    scfg.auth_secret = "CorrectSuperSecretKey42!";
    scfg.ban_policy.enabled = false; /* Disable ban for simple auth check */

    CHECK(x3trpc_server_create(&s, &scfg) == X3TRPC_OK);
    CHECK(x3trpc_server_start(s) == X3TRPC_OK);

    x3t_endpoint_t bound_ep;
    CHECK(x3trpc_server_get_endpoint(s, &bound_ep) == X3TRPC_OK);
    char ep_str[64];
    CHECK(x3t_endpoint_to_string(ep_str, sizeof(ep_str), &bound_ep) == X3T_OK);

    /* Client 1: connect with WRONG password -> must fail with X3TRPC_ERR_AUTH_FAILED */
    x3trpc_client_t* bad_c = NULL;
    x3trpc_client_config_t bad_cfg;
    memset(&bad_cfg, 0, sizeof(bad_cfg));
    bad_cfg.server_addr = ep_str;
    bad_cfg.auth_secret = "WrongPassword!";
    CHECK(x3trpc_client_create(&bad_c, &bad_cfg) == X3TRPC_OK);
    x3trpc_result_t bad_res = x3trpc_client_connect(bad_c, 1000);
    CHECK(bad_res == X3TRPC_ERR_AUTH_FAILED);
    printf("    Client with bad secret correctly rejected with X3TRPC_ERR_AUTH_FAILED [PASS]\n");
    x3trpc_client_destroy(bad_c);

    /* Client 2: connect with CORRECT password -> must succeed */
    x3trpc_client_t* good_c = NULL;
    x3trpc_client_config_t good_cfg;
    memset(&good_cfg, 0, sizeof(good_cfg));
    good_cfg.server_addr = ep_str;
    good_cfg.auth_secret = "CorrectSuperSecretKey42!";
    CHECK(x3trpc_client_create(&good_c, &good_cfg) == X3TRPC_OK);
    CHECK(x3trpc_client_connect(good_c, 2000) == X3TRPC_OK);
    printf("    Client with valid secret successfully authenticated [PASS]\n");

    x3trpc_client_disconnect(good_c);
    x3trpc_client_destroy(good_c);
    x3trpc_server_stop(s);
    x3trpc_server_destroy(s);
    printf("  [PASS] test_rpc_auth_token_validation\n");
}

static void test_rpc_exponential_ban(void) {
    printf("[2] Testing Exponential Security Ban Policy & Silent Drop...\n");

    x3trpc_server_t* s = NULL;
    x3trpc_server_config_t scfg;
    memset(&scfg, 0, sizeof(scfg));
    scfg.bind_ip = "127.0.0.1";
    scfg.bind_port = 0;
    scfg.worker_count = 2;
    scfg.auth_secret = "OnlyAuthorizedUsersAllowed";
    scfg.ban_policy.enabled = true;
    scfg.ban_policy.max_free_failures = 2; /* Ban on 3rd failure */
    scfg.ban_policy.initial_ban_ms = 400;  /* 400ms ban for quick test */
    scfg.ban_policy.max_ban_ms = 10000;
    scfg.ban_policy.backoff_factor = 2;
    scfg.ban_policy.silent_drop = true;

    CHECK(x3trpc_server_create(&s, &scfg) == X3TRPC_OK);
    CHECK(x3trpc_server_start(s) == X3TRPC_OK);

    x3t_endpoint_t bound_ep;
    CHECK(x3trpc_server_get_endpoint(s, &bound_ep) == X3TRPC_OK);
    char ep_str[64];
    CHECK(x3t_endpoint_to_string(ep_str, sizeof(ep_str), &bound_ep) == X3T_OK);

    /* Create client on a stable local socket */
    x3trpc_client_t* c = NULL;
    x3trpc_client_config_t cfg;
    memset(&cfg, 0, sizeof(cfg));
    cfg.server_addr = ep_str;
    cfg.auth_secret = "hack_attempt_1";
    CHECK(x3trpc_client_create(&c, &cfg) == X3TRPC_OK);

    /* Attempt 1: fail */
    CHECK(x3trpc_client_connect(c, 500) == X3TRPC_ERR_AUTH_FAILED);

    /* Attempt 2: fail */
    CHECK(x3trpc_client_set_opt(c, X3TRPC_OPT_AUTH_SECRET, "hack_attempt_2", 0) == X3TRPC_OK);
    CHECK(x3trpc_client_connect(c, 500) == X3TRPC_ERR_AUTH_FAILED);

    /* Attempt 3: triggers ban -> subsequent attempts are silently dropped resulting in timeout */
    CHECK(x3trpc_client_set_opt(c, X3TRPC_OPT_AUTH_SECRET, "hack_attempt_3", 0) == X3TRPC_OK);
    CHECK(x3trpc_client_connect(c, 500) == X3TRPC_ERR_AUTH_FAILED);

    /* Attempt 4: IP+Port is now BANNED. Even with the CORRECT secret, server drops packet silently */
    CHECK(x3trpc_client_set_opt(c, X3TRPC_OPT_AUTH_SECRET, "OnlyAuthorizedUsersAllowed", 0) == X3TRPC_OK);
    x3trpc_result_t ban_rc = x3trpc_client_connect(c, 300);
    CHECK(ban_rc == X3TRPC_ERR_IO || ban_rc == X3TRPC_ERR_TIMEOUT);
    printf("    Banned client dropped silently (timed out) [PASS]\n");

    /* Wait for 400ms ban expiration */
    x3t_thread_sleep_ms(500);

    /* Attempt 5: After ban expiration, connect with correct secret succeeds */
    CHECK(x3trpc_client_set_opt(c, X3TRPC_OPT_AUTH_SECRET, "OnlyAuthorizedUsersAllowed", 0) == X3TRPC_OK);
    CHECK(x3trpc_client_connect(c, 2000) == X3TRPC_OK);
    printf("    Client successfully reconnected after ban expiration [PASS]\n");

    x3trpc_client_disconnect(c);
    x3trpc_client_destroy(c);
    x3trpc_server_stop(s);
    x3trpc_server_destroy(s);
    printf("  [PASS] test_rpc_exponential_ban\n");
}

static void test_rpc_crypto_and_monitor_hooks(void) {
    printf("[3] Testing In-Place Crypto Hooks & Traffic Monitor Tap...\n");

    g_crypto_tx_count = 0;
    g_crypto_rx_count = 0;
    g_mon_tx_count = 0;
    g_mon_rx_count = 0;

    x3trpc_server_t* s = NULL;
    x3trpc_server_config_t scfg;
    memset(&scfg, 0, sizeof(scfg));
    scfg.bind_ip = "127.0.0.1";
    scfg.bind_port = 0;
    scfg.worker_count = 2;
    scfg.ban_policy.enabled = false;

    /* Configure server hooks */
    scfg.crypto_hooks.headroom_bytes = 16;
    scfg.crypto_hooks.tailroom_bytes = 16;
    scfg.crypto_hooks.encrypt_tx     = test_encrypt_tx;
    scfg.crypto_hooks.decrypt_rx     = test_decrypt_rx;

    scfg.monitor_hook.on_tx = test_mon_tx;
    scfg.monitor_hook.on_rx = test_mon_rx;

    CHECK(x3trpc_server_create(&s, &scfg) == X3TRPC_OK);

    proc_argd_t dargs[1] = { { X3TRPC_TYPE_INT32, X3TRPC_ARG_INOUT, sizeof(int32_t), 1, "val" } };
    x3trpc_proc_desc_t ddesc = { "test.inc", 0, 0, dargs, (uint16_t)X3T_COUNT(dargs), dummy_auth_proc_cb, NULL, NULL };
    uint32_t pid = 0;
    CHECK(x3trpc_server_register_proc(s, &ddesc, &pid) == X3TRPC_OK);
    CHECK(x3trpc_server_start(s) == X3TRPC_OK);

    x3t_endpoint_t bound_ep;
    CHECK(x3trpc_server_get_endpoint(s, &bound_ep) == X3TRPC_OK);
    char ep_str[64];
    CHECK(x3t_endpoint_to_string(ep_str, sizeof(ep_str), &bound_ep) == X3T_OK);

    x3trpc_client_t* c = NULL;
    x3trpc_client_config_t ccfg;
    memset(&ccfg, 0, sizeof(ccfg));
    ccfg.server_addr = ep_str;
    ccfg.crypto_hooks.headroom_bytes = 16;
    ccfg.crypto_hooks.tailroom_bytes = 16;
    ccfg.crypto_hooks.encrypt_tx     = test_encrypt_tx;
    ccfg.crypto_hooks.decrypt_rx     = test_decrypt_rx;
    ccfg.monitor_hook.on_tx          = test_mon_tx;
    ccfg.monitor_hook.on_rx          = test_mon_rx;
    CHECK(x3trpc_client_create(&c, &ccfg) == X3TRPC_OK);
    CHECK(x3trpc_client_connect(c, 2000) == X3TRPC_OK);

    int32_t val = 50;
    x3trpc_arg_t call_arg = x3trpc_arg_val(X3TRPC_TYPE_INT32, X3TRPC_ARG_INOUT, sizeof(int32_t), 1, &val);
    CHECK(x3trpc_client_call_sync(c, pid, &call_arg, 1, 2000) == X3TRPC_OK);
    CHECK(val == 60);

    /* Verify crypto transforms fired */
    CHECK(g_crypto_tx_count > 0);
    CHECK(g_crypto_rx_count > 0);
    printf("    Crypto transform active: %d TX encrypted, %d RX decrypted [PASS]\n",
           g_crypto_tx_count, g_crypto_rx_count);

    /* Verify monitor taps fired */
    CHECK(g_mon_rx_count > 0);
    CHECK(g_mon_tx_count > 0);
    printf("    Monitor hook captured: %d RX, %d TX frames [PASS]\n", g_mon_rx_count, g_mon_tx_count);

    x3trpc_client_disconnect(c);
    x3trpc_client_destroy(c);
    x3trpc_server_stop(s);
    x3trpc_server_destroy(s);
    printf("  [PASS] test_rpc_crypto_and_monitor_hooks\n");
}

static void test_rpc_session_hijack_and_direct_indexing(void) {
    printf("[4] Testing Session Direct Indexing & Address Spoofing Silent Drop...\n");

    x3trpc_server_t* s = NULL;
    x3trpc_server_config_t scfg;
    memset(&scfg, 0, sizeof(scfg));
    scfg.bind_ip = "127.0.0.1";
    scfg.bind_port = 0;
    scfg.worker_count = 2;
    scfg.auth_secret = "LegitAuthSecret123";

    CHECK(x3trpc_server_create(&s, &scfg) == X3TRPC_OK);
    proc_argd_t d_args[1] = {
        { X3TRPC_TYPE_INT32, X3TRPC_ARG_INOUT, sizeof(int32_t), 1, "val" }
    };
    x3trpc_proc_desc_t ddesc = { "math.inc", 0, 0, d_args, 1, dummy_auth_proc_cb, NULL, NULL };
    uint32_t pid = 0;
    CHECK(x3trpc_server_register_proc(s, &ddesc, &pid) == X3TRPC_OK);
    CHECK(x3trpc_server_start(s) == X3TRPC_OK);

    x3t_endpoint_t bound_ep;
    CHECK(x3trpc_server_get_endpoint(s, &bound_ep) == X3TRPC_OK);
    char ep_str[64];
    CHECK(x3t_endpoint_to_string(ep_str, sizeof(ep_str), &bound_ep) == X3T_OK);

    /* 1. Client A: authenticates legitimately */
    x3trpc_client_t* client_a = NULL;
    x3trpc_client_config_t cfg_a;
    memset(&cfg_a, 0, sizeof(cfg_a));
    cfg_a.server_addr = ep_str;
    cfg_a.auth_secret = "LegitAuthSecret123";
    CHECK(x3trpc_client_create(&client_a, &cfg_a) == X3TRPC_OK);
    CHECK(x3trpc_client_connect(client_a, 2000) == X3TRPC_OK);

    uint64_t session_a = 0;
    size_t sid_len = sizeof(uint64_t);
    CHECK(x3trpc_client_get_opt(client_a, X3TRPC_OPT_SESSION_ID, &session_a, &sid_len) == X3TRPC_OK);
    CHECK(session_a != 0);

    int32_t val_a = 10;
    x3trpc_arg_t arg_a = x3trpc_arg_val(X3TRPC_TYPE_INT32, X3TRPC_ARG_INOUT, sizeof(int32_t), 1, &val_a);
    CHECK(x3trpc_client_call_sync(client_a, pid, &arg_a, 1, 2000) == X3TRPC_OK);
    CHECK(val_a == 20);
    printf("    Legitimate Client A call succeeded (val = 20) [PASS]\n");

    /* 2. Client B: authenticates legitimately on its own separate socket/port */
    x3trpc_client_t* client_b = NULL;
    x3trpc_client_config_t cfg_b;
    memset(&cfg_b, 0, sizeof(cfg_b));
    cfg_b.server_addr = ep_str;
    cfg_b.auth_secret = "LegitAuthSecret123";
    CHECK(x3trpc_client_create(&client_b, &cfg_b) == X3TRPC_OK);
    CHECK(x3trpc_client_connect(client_b, 2000) == X3TRPC_OK);

    uint64_t session_b = 0;
    sid_len = sizeof(uint64_t);
    CHECK(x3trpc_client_get_opt(client_b, X3TRPC_OPT_SESSION_ID, &session_b, &sid_len) == X3TRPC_OK);
    CHECK(session_b != 0);
    CHECK(session_a != session_b);

    /* 3. Client B attempts to hijack Client A's session ID */
    CHECK(x3trpc_client_set_opt(client_b, X3TRPC_OPT_SESSION_ID, &session_a, sizeof(uint64_t)) == X3TRPC_OK);
    int32_t val_b = 100;
    x3trpc_arg_t arg_b = x3trpc_arg_val(X3TRPC_TYPE_INT32, X3TRPC_ARG_INOUT, sizeof(int32_t), 1, &val_b);
    int32_t b_rc = x3trpc_client_call_sync(client_b, pid, &arg_b, 1, 300);
    /* Server must silently drop it because peer address does not match session owner! */
    CHECK(b_rc == X3TRPC_ERR_TIMEOUT);
    printf("    Attacker Client B session hijack rejected with silent drop (timed out) [PASS]\n");

    /* 4. Client B with an invalid/out-of-range session ID (e.g. 9999) */
    uint64_t bad_sid = 9999u;
    CHECK(x3trpc_client_set_opt(client_b, X3TRPC_OPT_SESSION_ID, &bad_sid, sizeof(uint64_t)) == X3TRPC_OK);
    b_rc = x3trpc_client_call_sync(client_b, pid, &arg_b, 1, 300);
    CHECK(b_rc == X3TRPC_ERR_TIMEOUT);
    printf("    Out-of-range session ID rejected with silent drop [PASS]\n");

    /* 5. Client B restores its own legitimate session ID and succeeds */
    CHECK(x3trpc_client_set_opt(client_b, X3TRPC_OPT_SESSION_ID, &session_b, sizeof(uint64_t)) == X3TRPC_OK);
    val_b = 200;
    CHECK(x3trpc_client_call_sync(client_b, pid, &arg_b, 1, 2000) == X3TRPC_OK);
    CHECK(val_b == 210);
    printf("    Client B with its own legitimate session ID succeeds [PASS]\n");

    /* 6. Legitimate Client A continues without disruption */
    int32_t val_a2 = 50;
    x3trpc_arg_t arg_a2 = x3trpc_arg_val(X3TRPC_TYPE_INT32, X3TRPC_ARG_INOUT, sizeof(int32_t), 1, &val_a2);
    CHECK(x3trpc_client_call_sync(client_a, pid, &arg_a2, 1, 2000) == X3TRPC_OK);
    CHECK(val_a2 == 60);
    printf("    Legitimate Client A continues without disruption [PASS]\n");

    x3trpc_client_disconnect(client_b);
    x3trpc_client_destroy(client_b);
    x3trpc_client_disconnect(client_a);
    x3trpc_client_destroy(client_a);
    x3trpc_server_stop(s);
    x3trpc_server_destroy(s);
    printf("  [PASS] test_rpc_session_hijack_and_direct_indexing\n");
}

static void test_rpc_session_reaper_and_client_autoreconnect(void) {
    printf("[5] Testing Server Session Inactivity Reaper & Client Auto-Reconnect...\n");

    x3trpc_server_t* s = NULL;
    x3trpc_server_config_t scfg;
    memset(&scfg, 0, sizeof(scfg));
    scfg.bind_ip = "127.0.0.1";
    scfg.bind_port = 0;
    scfg.worker_count = 2;
    scfg.auth_secret = "ReaperSecret999";
    scfg.session_timeout_ms = 300;

    CHECK(x3trpc_server_create(&s, &scfg) == X3TRPC_OK);
    proc_argd_t d_args[1] = {
        { X3TRPC_TYPE_INT32, X3TRPC_ARG_INOUT, sizeof(int32_t), 1, "val" }
    };
    x3trpc_proc_desc_t ddesc = { "math.inc", 0, 0, d_args, 1, dummy_auth_proc_cb, NULL, NULL };
    uint32_t pid = 0;
    CHECK(x3trpc_server_register_proc(s, &ddesc, &pid) == X3TRPC_OK);
    CHECK(x3trpc_server_start(s) == X3TRPC_OK);

    x3t_endpoint_t bound_ep;
    CHECK(x3trpc_server_get_endpoint(s, &bound_ep) == X3TRPC_OK);
    char ep_str[64];
    CHECK(x3t_endpoint_to_string(ep_str, sizeof(ep_str), &bound_ep) == X3T_OK);

    /* Phase 1: Test Server Inactivity Reaper (without client auto-reconnect) */
    x3trpc_client_t* c1 = NULL;
    x3trpc_client_config_t cfg1;
    memset(&cfg1, 0, sizeof(cfg1));
    cfg1.server_addr = ep_str;
    cfg1.auth_secret = "ReaperSecret999";
    cfg1.reconnect_attempts = 0;
    CHECK(x3trpc_client_create(&c1, &cfg1) == X3TRPC_OK);
    CHECK(x3trpc_client_connect(c1, 2000) == X3TRPC_OK);

    x3trpc_server_stats_t stats1;
    CHECK(x3trpc_server_get_stats(s, &stats1) == X3TRPC_OK);
    CHECK(stats1.active_sessions == 1);

    int32_t val1 = 10;
    x3trpc_arg_t arg1 = x3trpc_arg_val(X3TRPC_TYPE_INT32, X3TRPC_ARG_INOUT, sizeof(int32_t), 1, &val1);
    CHECK(x3trpc_client_call_sync(c1, pid, &arg1, 1, 2000) == X3TRPC_OK);
    CHECK(val1 == 20);

    /* Sleep longer than session_timeout_ms (300ms) */
    x3t_thread_sleep_ms(450);

    /* Server reaper must have expired the inactive session */
    CHECK(x3trpc_server_get_stats(s, &stats1) == X3TRPC_OK);
    CHECK(stats1.active_sessions == 0);
    printf("    Server session reaper automatically evicted inactive session [PASS]\n");

    /* Call with now-dead session should fail with timeout (silent drop) */
    val1 = 30;
    arg1 = x3trpc_arg_val(X3TRPC_TYPE_INT32, X3TRPC_ARG_INOUT, sizeof(int32_t), 1, &val1);
    int32_t dead_rc = x3trpc_client_call_sync(c1, pid, &arg1, 1, 200);
    CHECK(dead_rc == X3TRPC_ERR_TIMEOUT);
    printf("    Expired session call silently dropped by server [PASS]\n");

    x3trpc_client_destroy(c1);

    /* Phase 2: Test Client Auto-Reconnect with retry attempts */
    x3trpc_client_t* c2 = NULL;
    x3trpc_client_config_t cfg2;
    memset(&cfg2, 0, sizeof(cfg2));
    cfg2.server_addr = ep_str;
    cfg2.auth_secret = "ReaperSecret999";
    cfg2.reconnect_attempts = 3;
    cfg2.reconnect_backoff_ms = 50;
    CHECK(x3trpc_client_create(&c2, &cfg2) == X3TRPC_OK);
    CHECK(x3trpc_client_connect(c2, 2000) == X3TRPC_OK);

    uint64_t sid_before = 0;
    size_t sid_len = sizeof(uint64_t);
    CHECK(x3trpc_client_get_opt(c2, X3TRPC_OPT_SESSION_ID, &sid_before, &sid_len) == X3TRPC_OK);
    CHECK(sid_before != 0);

    int32_t val2 = 100;
    x3trpc_arg_t arg2 = x3trpc_arg_val(X3TRPC_TYPE_INT32, X3TRPC_ARG_INOUT, sizeof(int32_t), 1, &val2);
    CHECK(x3trpc_client_call_sync(c2, pid, &arg2, 1, 2000) == X3TRPC_OK);
    CHECK(val2 == 110);

    /* Wait for session to expire on server */
    x3t_thread_sleep_ms(450);

    /* Call triggers silent drop, timeout, auto-reconnect, and succeeds */
    val2 = 200;
    arg2 = x3trpc_arg_val(X3TRPC_TYPE_INT32, X3TRPC_ARG_INOUT, sizeof(int32_t), 1, &val2);
    int32_t auto_rc = x3trpc_client_call_sync(c2, pid, &arg2, 1, 300);
    CHECK(auto_rc == X3TRPC_OK);
    CHECK(val2 == 210);

    uint64_t sid_after = 0;
    sid_len = sizeof(uint64_t);
    CHECK(x3trpc_client_get_opt(c2, X3TRPC_OPT_SESSION_ID, &sid_after, &sid_len) == X3TRPC_OK);
    CHECK(sid_after != 0);
    CHECK(sid_after != sid_before);
    printf("    Client auto-reconnect recovered connection with new session ID [PASS]\n");

    /* Phase 3: Explicit reconnect API */
    CHECK(x3trpc_client_reconnect(c2, 1000) == X3TRPC_OK);
    uint64_t sid_phase3 = 0;
    sid_len = sizeof(uint64_t);
    CHECK(x3trpc_client_get_opt(c2, X3TRPC_OPT_SESSION_ID, &sid_phase3, &sid_len) == X3TRPC_OK);
    CHECK(sid_phase3 != 0);
    CHECK(sid_phase3 != sid_after);

    val2 = 300;
    arg2 = x3trpc_arg_val(X3TRPC_TYPE_INT32, X3TRPC_ARG_INOUT, sizeof(int32_t), 1, &val2);
    CHECK(x3trpc_client_call_sync(c2, pid, &arg2, 1, 2000) == X3TRPC_OK);
    CHECK(val2 == 310);
    printf("    Explicit x3trpc_client_reconnect call succeeded [PASS]\n");

    x3trpc_client_disconnect(c2);
    x3trpc_client_destroy(c2);
    x3trpc_server_stop(s);
    x3trpc_server_destroy(s);
    printf("  [PASS] test_rpc_session_reaper_and_client_autoreconnect\n");
}

/* ========================================================================== */
/* Test 6: Telemetry, Ping Telemetry, Session Enumeration & Checksum Tracking */
/* ========================================================================== */

typedef struct enum_test_ctx {
    uint64_t            target_sid;
    bool                found;
    x3trpc_conn_stats_t stats;
} enum_test_ctx_t;

static bool enum_test_cb(x3trpc_server_t* server, const x3trpc_conn_stats_t* conn, void* userptr) {
    (void)server;
    enum_test_ctx_t* ctx = (enum_test_ctx_t*)userptr;
    if (conn->session_id == ctx->target_sid) {
        ctx->found = true;
        ctx->stats = *conn;
    }
    return true;
}

static int32_t test_corrupt_crc_tx(void* slab_base, size_t headroom, size_t plain_len,
                                   size_t tailroom, uint64_t session_id,
                                   const x3t_endpoint_t* peer,
                                   size_t* out_wire_offset, size_t* out_wire_len,
                                   void* userptr) {
    (void)tailroom;
    (void)session_id;
    (void)peer;
    (void)userptr;
    uint8_t* p = (uint8_t*)slab_base + headroom;
    if (plain_len > 32)
        p[32] ^= 0xFF;
    *out_wire_offset = headroom;
    *out_wire_len = plain_len;
    return 0;
}

static void test_rpc_telemetry_and_session_stats(void) {
    printf("[6] Testing Telemetry, Stats & Session Enumeration API...\n");

    x3trpc_server_t* s = NULL;
    x3trpc_server_config_t scfg;
    memset(&scfg, 0, sizeof(scfg));
    scfg.bind_ip = "127.0.0.1";
    scfg.bind_port = 0;
    scfg.worker_count = 2;
    scfg.auth_secret = "telemetry_secret";
    scfg.session_timeout_ms = 5000;
    scfg.enable_checksum = true;
    CHECK(x3trpc_server_create(&s, &scfg) == X3TRPC_OK);

    proc_argd_t test_arg = { X3TRPC_TYPE_INT32, X3TRPC_ARG_INOUT, sizeof(int32_t), 1, "val" };
    x3trpc_proc_desc_t desc = {
        "math.inc", 0, 0, &test_arg, 1, dummy_auth_proc_cb, NULL, NULL
    };
    uint32_t pid = 0;
    CHECK(x3trpc_server_register_proc(s, &desc, &pid) == X3TRPC_OK);
    CHECK(x3trpc_server_start(s) == X3TRPC_OK);

    x3t_endpoint_t bound_ep;
    CHECK(x3trpc_server_get_endpoint(s, &bound_ep) == X3TRPC_OK);
    char ep_str[64];
    CHECK(x3t_endpoint_to_string(ep_str, sizeof(ep_str), &bound_ep) == X3T_OK);

    x3trpc_client_t* c = NULL;
    x3trpc_client_config_t ccfg;
    memset(&ccfg, 0, sizeof(ccfg));
    ccfg.server_addr = ep_str;
    ccfg.auth_secret = "telemetry_secret";
    ccfg.heartbeat_ms = 50;
    ccfg.enable_checksum = true;
    CHECK(x3trpc_client_create(&c, &ccfg) == X3TRPC_OK);
    CHECK(x3trpc_client_connect(c, 2000) == X3TRPC_OK);

    /* Generate RPC traffic */
    for (int i = 0; i < 5; ++i) {
        int32_t v = i * 10;
        x3trpc_arg_t a = x3trpc_arg_val(X3TRPC_TYPE_INT32, X3TRPC_ARG_INOUT, sizeof(int32_t), 1, &v);
        CHECK(x3trpc_client_call_sync(c, pid, &a, 1, 1000) == X3TRPC_OK);
        CHECK(v == (i * 10) + 10);
    }

    /* Wait for heartbeats to update ping telemetry */
    x3t_thread_sleep_ms(150);

    /* 1. Client Telemetry & Stats */
    x3trpc_client_stats_t cstats;
    CHECK(x3trpc_client_get_stats(c, &cstats) == X3TRPC_OK);
    CHECK(cstats.connected);
    CHECK(cstats.session_id != 0);
    CHECK(cstats.connected_at_ms > 0);
    CHECK(cstats.total_calls_sent >= 5);
    CHECK(cstats.total_calls_completed >= 5);
    CHECK(cstats.total_bytes_sent > 0);
    CHECK(cstats.total_bytes_rcvd > 0);
    printf("    Client stats: session_id=%llu sent_bytes=%llu rcvd_bytes=%llu srtt=%u ms [PASS]\n",
           (unsigned long long)cstats.session_id,
           (unsigned long long)cstats.total_bytes_sent,
           (unsigned long long)cstats.total_bytes_rcvd,
           cstats.ping.srtt_ms);

    /* 2. Server Global Stats */
    x3trpc_server_stats_t sstats;
    CHECK(x3trpc_server_get_stats(s, &sstats) == X3TRPC_OK);
    CHECK(sstats.active_sessions == 1);
    CHECK(sstats.active_reliable_channels == 1);
    CHECK(sstats.total_requests_recvd >= 5);
    CHECK(sstats.total_responses_sent >= 5);
    CHECK(sstats.total_bytes_sent > 0);
    CHECK(sstats.total_bytes_rcvd > 0);
    printf("    Server stats: active_sessions=%u total_reqs=%llu total_resps=%llu [PASS]\n",
           sstats.active_sessions,
           (unsigned long long)sstats.total_requests_recvd,
           (unsigned long long)sstats.total_responses_sent);

    /* 3. Server Active Session Enumeration API */
    enum_test_ctx_t enum_ctx;
    memset(&enum_ctx, 0, sizeof(enum_ctx));
    enum_ctx.target_sid = cstats.session_id;
    size_t enum_count = x3trpc_server_enum_sessions(s, enum_test_cb, &enum_ctx);
    CHECK(enum_count == 1);
    CHECK(enum_ctx.found);
    CHECK(enum_ctx.stats.session_id == cstats.session_id);
    CHECK(enum_ctx.stats.connected_at_ms > 0);
    CHECK(enum_ctx.stats.total_bytes_rcvd > 0);
    CHECK(enum_ctx.stats.total_bytes_sent > 0);
    CHECK(enum_ctx.stats.active_reliable_channels == 1);
    printf("    Session enum: sid=%llu duration=%llu ms rx_rate=%llu B/s tx_rate=%llu B/s [PASS]\n",
           (unsigned long long)enum_ctx.stats.session_id,
           (unsigned long long)enum_ctx.stats.duration_ms,
           (unsigned long long)enum_ctx.stats.bytes_rcvd_per_sec,
           (unsigned long long)enum_ctx.stats.bytes_sent_per_sec);

    /* 4. Server Direct Session Stats Query */
    x3trpc_conn_stats_t direct_conn;
    CHECK(x3trpc_server_get_session_stats(s, cstats.session_id, &direct_conn) == X3TRPC_OK);
    CHECK(direct_conn.session_id == cstats.session_id);
    CHECK(direct_conn.connected_at_ms == enum_ctx.stats.connected_at_ms);

    x3trpc_conn_stats_t not_found_conn;
    CHECK(x3trpc_server_get_session_stats(s, 99999999, &not_found_conn) == X3TRPC_ERR_NOT_FOUND);
    printf("    Direct session query: valid session verified, invalid session returned NOT_FOUND [PASS]\n");

    /* 5. Checksum Corruption & Silent Drop Tracking */
    CHECK(x3trpc_server_get_stats(s, &sstats) == X3TRPC_OK);
    uint32_t corrupted_before = sstats.total_corrupted_frags;

    x3trpc_client_t* bad_c = NULL;
    x3trpc_client_config_t bad_cfg;
    memset(&bad_cfg, 0, sizeof(bad_cfg));
    bad_cfg.server_addr = ep_str;
    bad_cfg.auth_secret = "telemetry_secret";
    bad_cfg.enable_checksum = true;
    bad_cfg.crypto_hooks.encrypt_tx = test_corrupt_crc_tx;
    CHECK(x3trpc_client_create(&bad_c, &bad_cfg) == X3TRPC_OK);

    /* Connection should fail because auth request has corrupt CRC and is dropped */
    int32_t conn_rc = x3trpc_client_connect(bad_c, 300);
    CHECK(conn_rc != X3TRPC_OK);

    CHECK(x3trpc_server_get_stats(s, &sstats) == X3TRPC_OK);
    CHECK(sstats.total_corrupted_frags > corrupted_before);
    printf("    Checksum integrity: %u corrupted fragment(s) dropped and tracked by server [PASS]\n",
           sstats.total_corrupted_frags - corrupted_before);

    x3trpc_client_destroy(bad_c);
    x3trpc_client_disconnect(c);
    x3trpc_client_destroy(c);
    x3trpc_server_stop(s);
    x3trpc_server_destroy(s);
    printf("  [PASS] test_rpc_telemetry_and_session_stats\n");
}

/* ========================================================================== */
/* Test 7: Malformed / Adversarial RPC Wire Validation & Reply-Cache Guards   */
/* ========================================================================== */

static int32_t adv_echo_str_cb(x3trpc_server_t* s, const x3trpc_call_info_t* c,
                               x3trpc_arg_t* args, size_t cnt,
                               void* u, void* ctx) {
    (void)s; (void)c; (void)u; (void)ctx;
    if (cnt >= 2 && args[0].data && args[1].data) {
        *(int32_t*)args[1].data = (int32_t)strlen((const char*)args[0].data);
        args[1].count = 1;
    }
    return X3TRPC_OK;
}

static int32_t adv_math_cb(x3trpc_server_t* s, const x3trpc_call_info_t* c,
                           x3trpc_arg_t* args, size_t cnt,
                           void* u, void* ctx) {
    (void)s; (void)c; (void)u; (void)ctx;
    if (cnt >= 2 && args[0].data && args[1].data) {
        *(int32_t*)args[1].data = *(const int32_t*)args[0].data + 1;
        args[1].count = 1;
    }
    return X3TRPC_OK;
}

static size_t build_wire_hdr(uint8_t* dst, size_t cap,
                             uint8_t msg_type, uint8_t flags,
                             uint64_t sid, uint32_t call_id,
                             uint32_t proc_id, uint32_t payload_len) {
    x3t_bb_t bb;
    bb_init(&bb, (char*)dst, cap);
    bb_write_u32(&bb, X3TRPC_WIRE_MAGIC);
    bb_write_u16(&bb, (uint16_t)X3TRPC_WIRE_VERSION);
    bb_write_u8(&bb, msg_type);
    bb_write_u8(&bb, flags);
    bb_write_u64(&bb, sid);
    bb_write_u32(&bb, call_id);
    bb_write_u32(&bb, proc_id);
    bb_write_u32(&bb, 0u);
    bb_write_u32(&bb, payload_len);
    CHECK(!bb_has_error(&bb));
    return bb_get_length(&bb);
}

static void send_raw_udp(x3t_transport_t* tr, const x3t_endpoint_t* dst,
                         const uint8_t* data, size_t len) {
    x3t_iovec_t iov = { data, len };
    x3t_tx_msg_t tx;
    memset(&tx, 0, sizeof(tx));
    tx.dst = *dst;
    tx.iov = &iov;
    tx.iov_count = 1u;
    int sent = x3t_transport_send_batch(tr, &tx, 1u);
    CHECK(sent == 1);
}

static bool recv_raw_udp_status(x3t_transport_t* tr, uint32_t timeout_ms,
                                int32_t* out_status, uint64_t* out_hdr_sid) {
    if (x3t_transport_poll(tr, timeout_ms) != X3T_OK)
        return false;
    x3t_rx_msg_t rx;
    memset(&rx, 0, sizeof(rx));
    int recvd = x3t_transport_recv_batch(tr, &rx, 1u);
    if (recvd != 1)
        return false;
    bool ok = false;
    if (rx.len >= 36u) {
        x3t_bb_t bb;
        bb_init(&bb, (char*)rx.payload, rx.len);
        (void)bb_read_u32(&bb); /* magic */
        (void)bb_read_u16(&bb); /* version */
        (void)bb_read_u8(&bb);  /* msg_type */
        (void)bb_read_u8(&bb);  /* flags */
        uint64_t sid = bb_read_u64(&bb);
        (void)bb_read_u32(&bb); /* call_id */
        (void)bb_read_u32(&bb); /* proc_id */
        (void)bb_read_u32(&bb); /* catalog_version */
        (void)bb_read_u32(&bb); /* payload_len */
        int32_t st = (int32_t)bb_read_u32(&bb);
        if (!bb_has_error(&bb)) {
            if (out_status)
                *out_status = st;
            if (out_hdr_sid)
                *out_hdr_sid = sid;
            ok = true;
        }
    }
    x3t_transport_release_batch(tr, &rx, 1u);
    return ok;
}

static bool capture_first_sid_cb(x3trpc_server_t* server, const x3trpc_conn_stats_t* conn, void* userptr) {
    (void)server;
    uint64_t* out_sid = (uint64_t*)userptr;
    *out_sid = conn->session_id;
    return false;
}

static void test_rpc_adversarial_wire_hardening(void) {
    printf("[7] Testing Adversarial Wire Validation & Reply-Cache Isolation (C-01..C-05, H-01..H-03, H-12)...\n");

    x3trpc_server_t* s = NULL;
    x3trpc_server_config_t scfg;
    memset(&scfg, 0, sizeof(scfg));
    scfg.bind_ip = "127.0.0.1";
    scfg.bind_port = 0;
    scfg.worker_count = 2;
    scfg.auth_secret = "adv_secret";
    scfg.session_timeout_ms = 5000;
    scfg.ban_policy.enabled = false;
    CHECK(x3trpc_server_create(&s, &scfg) == X3TRPC_OK);

    proc_argd_t str_args[2] = {
        { X3TRPC_TYPE_STRING, X3TRPC_ARG_IN,  1u,              32u, "str_in" },
        { X3TRPC_TYPE_INT32,  X3TRPC_ARG_OUT, sizeof(int32_t), 1u,  "len_out" }
    };
    x3trpc_proc_desc_t str_desc = {
        "adv.echo_str", 0, 0, str_args, 2, adv_echo_str_cb, NULL, NULL
    };
    uint32_t str_pid = 0;
    CHECK(x3trpc_server_register_proc(s, &str_desc, &str_pid) == X3TRPC_OK);

    proc_argd_t math_args[2] = {
        { X3TRPC_TYPE_INT32, X3TRPC_ARG_IN,  sizeof(int32_t), 1u, "x" },
        { X3TRPC_TYPE_INT32, X3TRPC_ARG_OUT, sizeof(int32_t), 1u, "y" }
    };
    x3trpc_proc_desc_t math_desc = {
        "adv.math", 0, 0, math_args, 2, adv_math_cb, NULL, NULL
    };
    uint32_t math_pid = 0;
    CHECK(x3trpc_server_register_proc(s, &math_desc, &math_pid) == X3TRPC_OK);

    CHECK(x3trpc_server_start(s) == X3TRPC_OK);

    x3t_endpoint_t srv_ep;
    CHECK(x3trpc_server_get_endpoint(s, &srv_ep) == X3TRPC_OK);
    char ep_str[64];
    CHECK(x3t_endpoint_to_string(ep_str, sizeof(ep_str), &srv_ep) == X3T_OK);

    x3t_inet_udp_config_t ucfg;
    memset(&ucfg, 0, sizeof(ucfg));
    ucfg.bind_ip = "127.0.0.1";
    ucfg.bind_port = 0;
    ucfg.initial_mtu = 1472;
    ucfg.non_blocking = true;
    x3t_transport_t* raw_tr = NULL;
    CHECK(x3t_transport_create(&raw_tr, &x3t_transport_udp_ops, &ucfg) == X3T_OK);
    CHECK(x3t_transport_open(raw_tr) == X3T_OK);

    uint8_t pkt[512];
    int32_t st = 0;

    /* (a) H-12: Pre-auth unknown proc_id must be silently dropped */
    memset(pkt, 0, sizeof(pkt));
    build_wire_hdr(pkt, sizeof(pkt), X3TRPC_MSG_CALL_REQ, 0, 0ull, 10u, 0x00012345u, 2u);
    send_raw_udp(raw_tr, &srv_ep, pkt, 34u);
    CHECK(!recv_raw_udp_status(raw_tr, 80u, &st, NULL));

    /* (b) C-03 / H-02: Pre-auth fragmented packet must be silently dropped */
    memset(pkt, 0, sizeof(pkt));
    build_wire_hdr(pkt, sizeof(pkt), X3TRPC_MSG_CALL_REQ, X3TRPC_WIRE_FLAG_FRAG, 0ull, 11u, math_pid, 32u);
    {
        x3t_bb_t fbb;
        bb_init(&fbb, (char*)(pkt + 32u), sizeof(pkt) - 32u);
        bb_write_u32(&fbb, 0u);  /* frag_idx */
        bb_write_u32(&fbb, 2u);  /* frag_count */
        bb_write_u32(&fbb, 32u); /* total_len */
        bb_write_u32(&fbb, 0u);  /* frag_offset */
    }
    send_raw_udp(raw_tr, &srv_ep, pkt, 64u);
    CHECK(!recv_raw_udp_status(raw_tr, 80u, &st, NULL));

    /* Authenticate raw_tr via X3TRPC_SVC_AUTH (call_id = 1) to test post-auth parser defenses */
    {
        uint8_t body[64];
        x3t_bb_t abb;
        bb_init(&abb, (char*)body, sizeof(body));
        bb_write_u16(&abb, 1u);
        bb_write_u16(&abb, 0u);
        bb_write_u16(&abb, X3TRPC_TYPE_STRING);
        bb_write_u32(&abb, 1u);
        bb_write_u32(&abb, 11u);
        bb_write_bytes(&abb, "adv_secret", 11u);
        size_t blen = bb_get_length(&abb);
        build_wire_hdr(pkt, sizeof(pkt), X3TRPC_MSG_CALL_REQ, 0, 0ull, 1u, X3TRPC_SVC_AUTH, (uint32_t)blen);
        memcpy(pkt + 32u, body, blen);
        send_raw_udp(raw_tr, &srv_ep, pkt, 32u + blen);
        CHECK(recv_raw_udp_status(raw_tr, 500u, &st, NULL));
        CHECK(st == X3TRPC_OK);
    }

    uint64_t raw_sid = 0;
    size_t n_sess = x3trpc_server_enum_sessions(s, capture_first_sid_cb, &raw_sid);
    CHECK(n_sess == 1u && raw_sid != 0ull);

    /* (c) C-04: Oversized heartbeat body (> 24B, 120B) must be dropped without stack OOB/leak */
    memset(pkt, 0x41, sizeof(pkt));
    build_wire_hdr(pkt, sizeof(pkt), X3TRPC_MSG_HEARTBEAT, 0, raw_sid, 20u, 0u, 120u);
    send_raw_udp(raw_tr, &srv_ep, pkt, 32u + 120u);
    CHECK(!recv_raw_udp_status(raw_tr, 80u, &st, NULL));

    /* (d) C-01 / C-02: Mismatched elem_size (8 vs 4) and elem_cnt > capacity (16 vs 1) rejected cleanly */
    {
        uint8_t body[128];
        x3t_bb_t abb;
        bb_init(&abb, (char*)body, sizeof(body));
        bb_write_u16(&abb, 1u);
        bb_write_u16(&abb, 0u);
        bb_write_u16(&abb, X3TRPC_TYPE_INT32);
        bb_write_u32(&abb, 8u); /* wrong elem_size */
        bb_write_u32(&abb, 1u);
        bb_write_u64(&abb, 0x1122334455667788ull);
        size_t blen = bb_get_length(&abb);
        build_wire_hdr(pkt, sizeof(pkt), X3TRPC_MSG_CALL_REQ, 0, raw_sid, 21u, math_pid, (uint32_t)blen);
        memcpy(pkt + 32u, body, blen);
        send_raw_udp(raw_tr, &srv_ep, pkt, 32u + blen);
        CHECK(recv_raw_udp_status(raw_tr, 500u, &st, NULL));
        CHECK(st == X3TRPC_ERR_INVALID_ARG);

        bb_init(&abb, (char*)body, sizeof(body));
        bb_write_u16(&abb, 1u);
        bb_write_u16(&abb, 0u);
        bb_write_u16(&abb, X3TRPC_TYPE_INT32);
        bb_write_u32(&abb, sizeof(int32_t));
        bb_write_u32(&abb, 16u); /* > capacity 1 */
        for (int i = 0; i < 16; ++i)
            bb_write_u32(&abb, (uint32_t)i);
        blen = bb_get_length(&abb);
        build_wire_hdr(pkt, sizeof(pkt), X3TRPC_MSG_CALL_REQ, 0, raw_sid, 22u, math_pid, (uint32_t)blen);
        memcpy(pkt + 32u, body, blen);
        send_raw_udp(raw_tr, &srv_ep, pkt, 32u + blen);
        CHECK(recv_raw_udp_status(raw_tr, 500u, &st, NULL));
        CHECK(st == X3TRPC_ERR_INVALID_ARG);
    }

    /* (e) H-01: Unterminated X3TRPC_TYPE_STRING rejected cleanly */
    {
        uint8_t body[64];
        x3t_bb_t abb;
        bb_init(&abb, (char*)body, sizeof(body));
        bb_write_u16(&abb, 1u);
        bb_write_u16(&abb, 0u);
        bb_write_u16(&abb, X3TRPC_TYPE_STRING);
        bb_write_u32(&abb, 1u);
        bb_write_u32(&abb, 8u);
        bb_write_bytes(&abb, "ABCDEFGH", 8u); /* no NUL terminator */
        size_t blen = bb_get_length(&abb);
        build_wire_hdr(pkt, sizeof(pkt), X3TRPC_MSG_CALL_REQ, 0, raw_sid, 23u, str_pid, (uint32_t)blen);
        memcpy(pkt + 32u, body, blen);
        send_raw_udp(raw_tr, &srv_ep, pkt, 32u + blen);
        CHECK(recv_raw_udp_status(raw_tr, 500u, &st, NULL));
        CHECK(st == X3TRPC_ERR_INVALID_ARG);
    }

    /* (f) C-03 / H-02 / H-03: Mismatched total_len & overlapping fragment ranges rejected */
    {
        /* Pair 1: frag 0 declares total_len=64, frag 1 claims total_len=128 */
        memset(pkt, 0, sizeof(pkt));
        build_wire_hdr(pkt, sizeof(pkt), X3TRPC_MSG_CALL_REQ, X3TRPC_WIRE_FLAG_FRAG, raw_sid, 30u, math_pid, 48u);
        x3t_bb_t fbb;
        bb_init(&fbb, (char*)(pkt + 32u), 16u);
        bb_write_u32(&fbb, 0u); bb_write_u32(&fbb, 2u); bb_write_u32(&fbb, 64u); bb_write_u32(&fbb, 0u);
        send_raw_udp(raw_tr, &srv_ep, pkt, 80u);

        bb_init(&fbb, (char*)(pkt + 32u), 16u);
        bb_write_u32(&fbb, 1u); bb_write_u32(&fbb, 2u); bb_write_u32(&fbb, 128u); bb_write_u32(&fbb, 32u);
        send_raw_udp(raw_tr, &srv_ep, pkt, 80u);
        CHECK(!recv_raw_udp_status(raw_tr, 80u, &st, NULL));

        /* Pair 2: frag 0 covers [0, 32), frag 1 overlaps [16, 48) */
        build_wire_hdr(pkt, sizeof(pkt), X3TRPC_MSG_CALL_REQ, X3TRPC_WIRE_FLAG_FRAG, raw_sid, 31u, math_pid, 48u);
        bb_init(&fbb, (char*)(pkt + 32u), 16u);
        bb_write_u32(&fbb, 0u); bb_write_u32(&fbb, 2u); bb_write_u32(&fbb, 64u); bb_write_u32(&fbb, 0u);
        send_raw_udp(raw_tr, &srv_ep, pkt, 80u);

        bb_init(&fbb, (char*)(pkt + 32u), 16u);
        bb_write_u32(&fbb, 1u); bb_write_u32(&fbb, 2u); bb_write_u32(&fbb, 64u); bb_write_u32(&fbb, 16u);
        send_raw_udp(raw_tr, &srv_ep, pkt, 80u);
        CHECK(!recv_raw_udp_status(raw_tr, 80u, &st, NULL));
    }

    /* (g) C-05: reply_cache must NOT replay AUTH (call_id=1) or cross-session responses */
    {
        uint8_t body[64];
        x3t_bb_t abb;
        bb_init(&abb, (char*)body, sizeof(body));
        bb_write_u16(&abb, 1u);
        bb_write_u16(&abb, 0u);
        bb_write_u16(&abb, X3TRPC_TYPE_STRING);
        bb_write_u32(&abb, 1u);
        bb_write_u32(&abb, 11u);
        bb_write_bytes(&abb, "wrong_pass", 11u);
        size_t blen = bb_get_length(&abb);
        build_wire_hdr(pkt, sizeof(pkt), X3TRPC_MSG_CALL_REQ, 0, 0ull, 1u, X3TRPC_SVC_AUTH, (uint32_t)blen);
        memcpy(pkt + 32u, body, blen);
        send_raw_udp(raw_tr, &srv_ep, pkt, 32u + blen);
        CHECK(recv_raw_udp_status(raw_tr, 500u, &st, NULL));
        CHECK(st == X3TRPC_ERR_AUTH_FAILED);

        /* Execute a real call (call_id=50) on raw_sid so it enters reply_cache */
        bb_init(&abb, (char*)body, sizeof(body));
        bb_write_u16(&abb, 1u);
        bb_write_u16(&abb, 0u);
        bb_write_u16(&abb, X3TRPC_TYPE_INT32);
        bb_write_u32(&abb, sizeof(int32_t));
        bb_write_u32(&abb, 1u);
        bb_write_u32(&abb, 41u);
        blen = bb_get_length(&abb);
        build_wire_hdr(pkt, sizeof(pkt), X3TRPC_MSG_CALL_REQ, 0, raw_sid, 50u, math_pid, (uint32_t)blen);
        memcpy(pkt + 32u, body, blen);
        send_raw_udp(raw_tr, &srv_ep, pkt, 32u + blen);
        CHECK(recv_raw_udp_status(raw_tr, 500u, &st, NULL));
        CHECK(st == X3TRPC_OK);

        /* Replaying same call_id=50 with a different session_id must NOT hit reply_cache */
        build_wire_hdr(pkt, sizeof(pkt), X3TRPC_MSG_CALL_REQ, 0, raw_sid ^ 0x10000000ull, 50u, math_pid, (uint32_t)blen);
        send_raw_udp(raw_tr, &srv_ep, pkt, 32u + blen);
        CHECK(!recv_raw_udp_status(raw_tr, 80u, &st, NULL));
    }

    /* Verify server remains completely healthy for a normal client after all malformed frames */
    x3trpc_client_t* good_c = NULL;
    x3trpc_client_config_t ccfg;
    memset(&ccfg, 0, sizeof(ccfg));
    ccfg.server_addr = ep_str;
    ccfg.auth_secret = "adv_secret";
    CHECK(x3trpc_client_create(&good_c, &ccfg) == X3TRPC_OK);
    CHECK(x3trpc_client_connect(good_c, 2000) == X3TRPC_OK);

    int32_t in_x = 99, out_y = 0;
    x3trpc_arg_t args[2] = {
        x3trpc_arg_val(X3TRPC_TYPE_INT32, X3TRPC_ARG_IN,  sizeof(int32_t), 1u, &in_x),
        x3trpc_arg_val(X3TRPC_TYPE_INT32, X3TRPC_ARG_OUT, sizeof(int32_t), 1u, &out_y)
    };
    args[1].capacity = 1u;
    CHECK(x3trpc_client_call_sync(good_c, math_pid, args, 2u, 2000) == X3TRPC_OK);
    CHECK(out_y == 100);

    x3trpc_client_disconnect(good_c);
    x3trpc_client_destroy(good_c);
    x3t_transport_destroy(raw_tr);
    x3trpc_server_stop(s);
    x3trpc_server_destroy(s);
    printf("  [PASS] test_rpc_adversarial_wire_hardening\n");
}

/* ========================================================================== */
/* Test 8: Fragmented Call+Resp With Checksum & Crypto Hooks on HB/PUSH       */
/* ========================================================================== */

static int32_t blob_echo_cb(x3trpc_server_t* s, const x3trpc_call_info_t* c,
                            x3trpc_arg_t* args, size_t cnt,
                            void* u, void* ctx) {
    (void)s; (void)c; (void)u; (void)ctx;
    if (cnt >= 2 && args[0].data && args[1].data && args[0].count <= args[1].capacity) {
        memcpy(args[1].data, args[0].data, args[0].count);
        args[1].count = args[0].count;
        return X3TRPC_OK;
    }
    return X3TRPC_ERR_INVALID_ARG;
}

static volatile uint32_t g_push_ver_seen = 0;

static void test_push_ver_cb(x3trpc_client_t* c, uint32_t new_ver, void* u) {
    (void)c; (void)u;
    g_push_ver_seen = new_ver;
}

static void test_rpc_frag_checksum_and_crypto_hb_push(void) {
    printf("[8] Testing Fragmented RPC+CRC32-C and Encrypted Heartbeats & CATALOG_PUSH (H-04..H-07)...\n");

    g_crypto_tx_count = 0;
    g_crypto_rx_count = 0;
    g_push_ver_seen = 0;

    x3trpc_server_t* s = NULL;
    x3trpc_server_config_t scfg;
    memset(&scfg, 0, sizeof(scfg));
    scfg.bind_ip = "127.0.0.1";
    scfg.bind_port = 0;
    scfg.worker_count = 2;
    scfg.auth_secret = "fc_secret";
    scfg.enable_checksum = true;
    scfg.crypto_hooks.encrypt_tx = test_encrypt_tx;
    scfg.crypto_hooks.decrypt_rx = test_decrypt_rx;
    scfg.crypto_hooks.headroom_bytes = 4u;
    scfg.crypto_hooks.tailroom_bytes = 4u;
    CHECK(x3trpc_server_create(&s, &scfg) == X3TRPC_OK);

    proc_argd_t blob_args[2] = {
        { X3TRPC_TYPE_BYTES, X3TRPC_ARG_IN,  1u, 4096u, "in_blob" },
        { X3TRPC_TYPE_BYTES, X3TRPC_ARG_OUT, 1u, 4096u, "out_blob" }
    };
    x3trpc_proc_desc_t blob_desc = {
        "blob.echo", 0, 0, blob_args, 2, blob_echo_cb, NULL, NULL
    };
    uint32_t blob_pid = 0;
    CHECK(x3trpc_server_register_proc(s, &blob_desc, &blob_pid) == X3TRPC_OK);
    CHECK(x3trpc_server_start(s) == X3TRPC_OK);

    x3t_endpoint_t bound_ep;
    CHECK(x3trpc_server_get_endpoint(s, &bound_ep) == X3TRPC_OK);
    char ep_str[64];
    CHECK(x3t_endpoint_to_string(ep_str, sizeof(ep_str), &bound_ep) == X3T_OK);

    x3trpc_client_t* c = NULL;
    x3trpc_client_config_t ccfg;
    memset(&ccfg, 0, sizeof(ccfg));
    ccfg.server_addr = ep_str;
    ccfg.auth_secret = "fc_secret";
    ccfg.enable_checksum = true;
    ccfg.heartbeat_ms = 40;
    ccfg.crypto_hooks.encrypt_tx = test_encrypt_tx;
    ccfg.crypto_hooks.decrypt_rx = test_decrypt_rx;
    ccfg.crypto_hooks.headroom_bytes = 4u;
    ccfg.crypto_hooks.tailroom_bytes = 4u;
    CHECK(x3trpc_client_create(&c, &ccfg) == X3TRPC_OK);
    CHECK(x3trpc_client_set_catalog_update_cb(c, test_push_ver_cb, NULL) == X3TRPC_OK);
    CHECK(x3trpc_client_connect(c, 2000) == X3TRPC_OK);

    /* 4000-byte payload forces multi-fragment UDP request AND response with CRC + crypto */
    uint8_t tx_blob[4000];
    uint8_t rx_blob[4000];
    for (size_t i = 0; i < sizeof(tx_blob); ++i)
        tx_blob[i] = (uint8_t)((i * 29u + 7u) & 0xFFu);
    memset(rx_blob, 0, sizeof(rx_blob));

    x3trpc_arg_t bargs[2] = {
        x3trpc_arg_val(X3TRPC_TYPE_BYTES, X3TRPC_ARG_IN,  1u, (uint32_t)sizeof(tx_blob), tx_blob),
        x3trpc_arg_val(X3TRPC_TYPE_BYTES, X3TRPC_ARG_OUT, 1u, 0u, rx_blob)
    };
    bargs[1].capacity = (uint32_t)sizeof(rx_blob);
    CHECK(x3trpc_client_call_sync(c, blob_pid, bargs, 2u, 3000) == X3TRPC_OK);
    CHECK(bargs[1].count == sizeof(tx_blob));
    CHECK(memcmp(rx_blob, tx_blob, sizeof(tx_blob)) == 0);
    printf("    4000-byte fragmented req+resp with CRC32-C + crypto hooks verified [PASS]\n");

    /* Wait for encrypted heartbeats to run */
    int tx_before_hb = g_crypto_tx_count;
    x3t_thread_sleep_ms(130);
    CHECK(g_crypto_tx_count > tx_before_hb);

    /* Dynamic registration must deliver encrypted CATALOG_PUSH with CRC32-C */
    uint32_t ver_before_push = g_push_ver_seen;
    proc_argd_t dyn_arg = { X3TRPC_TYPE_INT32, X3TRPC_ARG_INOUT, sizeof(int32_t), 1u, "v" };
    x3trpc_proc_desc_t dyn_desc = {
        "dyn.encrypted_push", 0, 0, &dyn_arg, 1, dummy_auth_proc_cb, NULL, NULL
    };
    uint32_t dyn_pid = 0;
    CHECK(x3trpc_server_register_proc(s, &dyn_desc, &dyn_pid) == X3TRPC_OK);

    for (int i = 0; i < 200 && g_push_ver_seen <= ver_before_push; ++i)
        x3t_thread_sleep_ms(10);
    CHECK(g_push_ver_seen > ver_before_push);

    uint32_t resolved = 0;
    CHECK(x3trpc_client_find_proc(c, "dyn.encrypted_push", &resolved) == X3TRPC_OK);
    CHECK(resolved == dyn_pid);
    printf("    Encrypted heartbeats + CATALOG_PUSH verified (ver=%u) [PASS]\n", g_push_ver_seen);

    x3trpc_client_disconnect(c);
    x3trpc_client_destroy(c);
    x3trpc_server_stop(s);
    x3trpc_server_destroy(s);
    printf("  [PASS] test_rpc_frag_checksum_and_crypto_hb_push\n");
}

/* ========================================================================== */
/* Test 9: Re-entrant Session Enumeration & Per-Second Telemetry (H-09/H-36)  */
/* ========================================================================== */

typedef struct reentrant_enum_ctx {
    uint64_t            expected_sid;
    bool                inner_ok;
    x3trpc_conn_stats_t inner_conn;
    x3trpc_server_stats_t inner_srv;
} reentrant_enum_ctx_t;

static bool reentrant_enum_cb(x3trpc_server_t* server, const x3trpc_conn_stats_t* conn, void* userptr) {
    reentrant_enum_ctx_t* ctx = (reentrant_enum_ctx_t*)userptr;
    if (conn->session_id == ctx->expected_sid) {
        x3trpc_result_t r1 = x3trpc_server_get_session_stats(server, conn->session_id, &ctx->inner_conn);
        x3trpc_result_t r2 = x3trpc_server_get_stats(server, &ctx->inner_srv);
        if (r1 == X3TRPC_OK && r2 == X3TRPC_OK)
            ctx->inner_ok = true;
    }
    return true;
}

static void test_rpc_reentrant_enum_and_per_sec_telemetry(void) {
    printf("[9] Testing Re-entrant Session Enum & Rolling Per-Second Telemetry (H-09, H-14, H-36)...\n");

    x3trpc_server_t* s = NULL;
    x3trpc_server_config_t scfg;
    memset(&scfg, 0, sizeof(scfg));
    scfg.bind_ip = "127.0.0.1";
    scfg.bind_port = 0;
    scfg.worker_count = 2;
    scfg.auth_secret = "reen_secret";
    scfg.enable_checksum = true;
    CHECK(x3trpc_server_create(&s, &scfg) == X3TRPC_OK);

    proc_argd_t arg = { X3TRPC_TYPE_INT32, X3TRPC_ARG_INOUT, sizeof(int32_t), 1u, "v" };
    x3trpc_proc_desc_t desc = { "reen.inc", 0, 0, &arg, 1, dummy_auth_proc_cb, NULL, NULL };
    uint32_t pid = 0;
    CHECK(x3trpc_server_register_proc(s, &desc, &pid) == X3TRPC_OK);
    CHECK(x3trpc_server_start(s) == X3TRPC_OK);

    x3t_endpoint_t bound_ep;
    CHECK(x3trpc_server_get_endpoint(s, &bound_ep) == X3TRPC_OK);
    char ep_str[64];
    CHECK(x3t_endpoint_to_string(ep_str, sizeof(ep_str), &bound_ep) == X3T_OK);

    x3trpc_client_t* c = NULL;
    x3trpc_client_config_t ccfg;
    memset(&ccfg, 0, sizeof(ccfg));
    ccfg.server_addr = ep_str;
    ccfg.auth_secret = "reen_secret";
    ccfg.heartbeat_ms = 40;
    ccfg.enable_checksum = true;
    CHECK(x3trpc_client_create(&c, &ccfg) == X3TRPC_OK);
    CHECK(x3trpc_client_connect(c, 2000) == X3TRPC_OK);

    for (int i = 0; i < 4; ++i) {
        int32_t v = i;
        x3trpc_arg_t a = x3trpc_arg_val(X3TRPC_TYPE_INT32, X3TRPC_ARG_INOUT, sizeof(int32_t), 1u, &v);
        CHECK(x3trpc_client_call_sync(c, pid, &a, 1u, 1500) == X3TRPC_OK);
        CHECK(v == i + 10);
    }

    x3t_thread_sleep_ms(140);

    x3trpc_client_stats_t cstats;
    CHECK(x3trpc_client_get_stats(c, &cstats) == X3TRPC_OK);
    CHECK(cstats.session_id != 0ull);

    reentrant_enum_ctx_t rctx;
    memset(&rctx, 0, sizeof(rctx));
    rctx.expected_sid = cstats.session_id;
    size_t visited = x3trpc_server_enum_sessions(s, reentrant_enum_cb, &rctx);
    CHECK(visited == 1u);
    CHECK(rctx.inner_ok);
    CHECK(rctx.inner_conn.session_id == cstats.session_id);
    CHECK(rctx.inner_conn.ping.rto_ms > 0u);
    CHECK(rctx.inner_conn.active_reliable_channels_per_sec >= 1u);
    CHECK(rctx.inner_srv.active_reliable_channels_per_sec >= 1u);
    CHECK(rctx.inner_conn.unacked_frags_per_sec == 0u);
    CHECK(cstats.unacked_frags_per_sec == 0u);
    printf("    Re-entrant enum_sessions completed without deadlock; rto_ms=%u, rel_ch/s=%u [PASS]\n",
           rctx.inner_conn.ping.rto_ms, rctx.inner_conn.active_reliable_channels_per_sec);

    x3trpc_client_disconnect(c);
    x3trpc_client_destroy(c);
    x3trpc_server_stop(s);
    x3trpc_server_destroy(s);
    printf("  [PASS] test_rpc_reentrant_enum_and_per_sec_telemetry\n");
}

/* ========================================================================== */
/* Test 10: Concurrent Shared Client Calls + Mid-Flight Reconnect (C-06/C-07) */
/* ========================================================================== */

typedef struct conc_worker_ctx {
    x3trpc_client_t* client;
    uint32_t         proc_id;
    int              worker_id;
    int              iterations;
    int              ok_calls;
} conc_worker_ctx_t;

static void conc_client_worker_fn(void* arg) {
    conc_worker_ctx_t* ctx = (conc_worker_ctx_t*)arg;
    for (int i = 0; i < ctx->iterations; ++i) {
        int32_t v = ctx->worker_id * 1000 + i;
        int32_t expected = v + 10;
        x3trpc_arg_t a = x3trpc_arg_val(X3TRPC_TYPE_INT32, X3TRPC_ARG_INOUT, sizeof(int32_t), 1u, &v);
        int32_t rc = x3trpc_client_call_sync(ctx->client, ctx->proc_id, &a, 1u, 500);
        if (rc == X3TRPC_OK) {
            CHECK(v == expected);
            ctx->ok_calls++;
        }
        x3t_thread_sleep_ms(2);
    }
}

static void test_rpc_concurrent_client_calls_and_reconnect(void) {
    printf("[10] Testing Concurrent Shared-Client Calls + Mid-Flight Reconnect (C-06, C-07, H-08, H-13, H-15)...\n");

    x3trpc_server_t* s = NULL;
    x3trpc_server_config_t scfg;
    memset(&scfg, 0, sizeof(scfg));
    scfg.bind_ip = "127.0.0.1";
    scfg.bind_port = 0;
    scfg.worker_count = 4;
    scfg.auth_secret = "conc_secret";
    CHECK(x3trpc_server_create(&s, &scfg) == X3TRPC_OK);

    proc_argd_t arg = { X3TRPC_TYPE_INT32, X3TRPC_ARG_INOUT, sizeof(int32_t), 1u, "v" };
    x3trpc_proc_desc_t desc = { "conc.inc", 0, 0, &arg, 1, dummy_auth_proc_cb, NULL, NULL };
    uint32_t pid = 0;
    CHECK(x3trpc_server_register_proc(s, &desc, &pid) == X3TRPC_OK);
    CHECK(x3trpc_server_start(s) == X3TRPC_OK);

    x3t_endpoint_t bound_ep;
    CHECK(x3trpc_server_get_endpoint(s, &bound_ep) == X3TRPC_OK);
    char ep_str[64];
    CHECK(x3t_endpoint_to_string(ep_str, sizeof(ep_str), &bound_ep) == X3T_OK);

    x3trpc_client_t* c = NULL;
    x3trpc_client_config_t ccfg;
    memset(&ccfg, 0, sizeof(ccfg));
    ccfg.server_addr = ep_str;
    ccfg.auth_secret = "conc_secret";
    ccfg.reconnect_attempts = 3;
    ccfg.reconnect_backoff_ms = 20;
    CHECK(x3trpc_client_create(&c, &ccfg) == X3TRPC_OK);
    CHECK(x3trpc_client_connect(c, 2000) == X3TRPC_OK);

    conc_worker_ctx_t wctx[4];
    x3t_thread_t* threads[4];
    for (int i = 0; i < 4; ++i) {
        wctx[i].client = c;
        wctx[i].proc_id = pid;
        wctx[i].worker_id = i + 1;
        wctx[i].iterations = 35;
        wctx[i].ok_calls = 0;
        threads[i] = x3t_thread_create(conc_client_worker_fn, &wctx[i]);
        CHECK(threads[i] != NULL);
    }

    /* Trigger two mid-flight reconnects while 4 worker threads hammer the same client */
    x3t_thread_sleep_ms(25);
    CHECK(x3trpc_client_reconnect(c, 2000) == X3TRPC_OK);
    x3t_thread_sleep_ms(25);
    CHECK(x3trpc_client_reconnect(c, 2000) == X3TRPC_OK);

    int total_ok = 0;
    for (int i = 0; i < 4; ++i) {
        CHECK(x3t_thread_join(threads[i]));
        x3t_thread_destroy(threads[i]);
        total_ok += wctx[i].ok_calls;
    }
    CHECK(total_ok > 0);

    /* Post-reconnect sanity call must succeed cleanly */
    int32_t final_v = 77;
    x3trpc_arg_t final_arg = x3trpc_arg_val(X3TRPC_TYPE_INT32, X3TRPC_ARG_INOUT, sizeof(int32_t), 1u, &final_v);
    CHECK(x3trpc_client_call_sync(c, pid, &final_arg, 1u, 2000) == X3TRPC_OK);
    CHECK(final_v == 87);
    printf("    4 concurrent threads + 2 mid-flight reconnects completed cleanly (%d ok calls) [PASS]\n",
           total_ok);

    x3trpc_client_disconnect(c);
    x3trpc_client_destroy(c);
    x3trpc_server_stop(s);
    x3trpc_server_destroy(s);
    printf("  [PASS] test_rpc_concurrent_client_calls_and_reconnect\n");
}

int main(void) {
    printf("=================================================================\n");
    printf("        x3tRPC Authentication, Security & Hooks Test Suite       \n");
    printf("=================================================================\n");

    test_rpc_auth_token_validation();
    test_rpc_exponential_ban();
    test_rpc_crypto_and_monitor_hooks();
    test_rpc_session_hijack_and_direct_indexing();
    test_rpc_session_reaper_and_client_autoreconnect();
    test_rpc_telemetry_and_session_stats();
    test_rpc_adversarial_wire_hardening();
    test_rpc_frag_checksum_and_crypto_hb_push();
    test_rpc_reentrant_enum_and_per_sec_telemetry();
    test_rpc_concurrent_client_calls_and_reconnect();

    printf("=================================================================\n");
    printf("        ALL x3tRPC AUTH & SECURITY TESTS PASSED (10/10)!         \n");
    printf("=================================================================\n");
    return 0;
}

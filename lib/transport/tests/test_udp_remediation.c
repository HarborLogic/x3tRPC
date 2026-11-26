/**
 * @file test_udp_remediation.c
 * @brief Targeted verification tests for UDP transport fixes and features.
 */

#ifndef _CRT_SECURE_NO_WARNINGS
#define _CRT_SECURE_NO_WARNINGS
#endif
#ifndef _WINSOCK_DEPRECATED_NO_WARNINGS
#define _WINSOCK_DEPRECATED_NO_WARNINGS
#endif

#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <stdint.h>
#include <stdbool.h>
#include <limits.h>

#include "transport.h"
#include "inetsockopt.h"
#include "transport_win32.h"
#include "transport_unix.h"
#include "x3t_mempool.h"
#include "x3t_thread.h"

#if defined(_WIN32)
#include <winsock2.h>
#include <ws2tcpip.h>
#include <windows.h>
#pragma comment(lib, "ws2_32.lib")
#else
#include <arpa/inet.h>
#include <sys/socket.h>
#include <time.h>
#include <unistd.h>
#endif

#define CHECK(expr)                                                           \
    do {                                                                      \
        if (!(expr)) {                                                        \
            fprintf(stderr, "[FAIL] %s:%d: %s\n", __FILE__, __LINE__, #expr); \
            fflush(stderr);                                                   \
            exit(1);                                                          \
        }                                                                     \
    } while (0)

static uint64_t test_monotonic_ms(void) {
#if defined(_WIN32)
    return (uint64_t)GetTickCount64();
#else
    struct timespec ts;
    int clk_rc = clock_gettime(CLOCK_MONOTONIC, &ts);
    CHECK(clk_rc == 0);
    return (uint64_t)ts.tv_sec * 1000ULL + (uint64_t)(ts.tv_nsec / 1000000L);
#endif
}

static void test_ephemeral_port_lifecycle(void) {
    printf("[1] Testing ephemeral port (bind_port = 0) lifecycle...\n");

    x3t_result_t rc;
    x3t_transport_t* t = NULL;
    x3t_inet_udp_config_t cfg = {
        .bind_ip = "127.0.0.1",
        .bind_port = 0,
        .initial_mtu = 1472,
        .non_blocking = 1
    };

    rc = x3t_transport_create_udp(&t, &cfg);
    CHECK(rc == X3T_OK);

    /* Open socket - OS assigns ephemeral port */
    rc = x3t_transport_open(t);
    CHECK(rc == X3T_OK);

    uint16_t port1 = 0;
    size_t optlen = sizeof(port1);
    rc = x3t_transport_get_opt(t, X3T_OPT_INET_BIND_PORT, &port1, &optlen);
    CHECK(rc == X3T_OK);
    CHECK(port1 > 0);
    printf("    First open: assigned ephemeral port %u\n", port1);

    /* Close socket - should reset bind_port to 0 internally */
    rc = x3t_transport_close(t);
    CHECK(rc == X3T_OK);

    optlen = sizeof(port1);
    rc = x3t_transport_get_opt(t, X3T_OPT_INET_BIND_PORT, &port1, &optlen);
    CHECK(rc == X3T_OK);
    CHECK(port1 == 0);
    printf("    After close: bind_port reset to %u (verified ephemeral reset)\n", port1);

    /* Re-open socket - OS assigns another (or same available) ephemeral port cleanly without EADDRINUSE */
    rc = x3t_transport_open(t);
    CHECK(rc == X3T_OK);

    uint16_t port2 = 0;
    optlen = sizeof(port2);
    rc = x3t_transport_get_opt(t, X3T_OPT_INET_BIND_PORT, &port2, &optlen);
    CHECK(rc == X3T_OK);
    CHECK(port2 > 0);
    printf("    Second open: assigned ephemeral port %u\n", port2);

    x3t_transport_destroy(t);
    printf("    PASS: Ephemeral port lifecycle verified.\n");
}

static void test_payload_clamping_and_open_lock(void) {
    printf("[2] Testing MTU clamping, rx_pool reallocation, and open state mutation guards...\n");

    x3t_result_t rc;
    x3t_transport_t* t = NULL;
    rc = x3t_transport_create_udp(&t, NULL);
    CHECK(rc == X3T_OK);

    /* Requesting larger than max UDP payload -> clamped to 65507 */
    uint32_t req_mtu = 70000;
    rc = x3t_transport_set_opt(t, X3T_OPT_MAX_PAYLOAD_SIZE, &req_mtu, sizeof(req_mtu));
    CHECK(rc == X3T_OK_CLAMPED);
    CHECK(req_mtu == 65507);
    CHECK(t->max_payload_size == 65507);

    /* Verify rx_pool was resized */
    CHECK(t->rx_pool != NULL);
    CHECK(x3t_mempool_chunk_size(t->rx_pool) >= 65507);

    /* Requesting smaller than min UDP payload -> clamped to 1 */
    req_mtu = 0;
    rc = x3t_transport_set_opt(t, X3T_OPT_MAX_PAYLOAD_SIZE, &req_mtu, sizeof(req_mtu));
    CHECK(rc == X3T_OK_CLAMPED);
    CHECK(req_mtu == 1);
    CHECK(t->max_payload_size == 1);

    /* Set reasonable payload */
    req_mtu = 1472;
    rc = x3t_transport_set_opt(t, X3T_OPT_MAX_PAYLOAD_SIZE, &req_mtu, sizeof(req_mtu));
    CHECK(rc == X3T_OK);
    CHECK(t->max_payload_size == 1472);

    /* Open transport */
    rc = x3t_transport_open(t);
    CHECK(rc == X3T_OK);

    /* Mutation while open must fail with X3T_ERR_NOT_READY */
    req_mtu = 2048;
    rc = x3t_transport_set_opt(t, X3T_OPT_MAX_PAYLOAD_SIZE, &req_mtu, sizeof(req_mtu));
    CHECK(rc == X3T_ERR_NOT_READY);

    void* dummy_pool = NULL;
    rc = x3t_transport_set_opt(t, X3T_OPT_MEMPOOL, &dummy_pool, sizeof(dummy_pool));
    CHECK(rc == X3T_ERR_NOT_READY);

    uint16_t new_port = 12345;
    rc = x3t_transport_set_opt(t, X3T_OPT_INET_BIND_PORT, &new_port, sizeof(new_port));
    CHECK(rc == X3T_ERR_NOT_READY);

    uint32_t new_ip = htonl(INADDR_LOOPBACK);
    rc = x3t_transport_set_opt(t, X3T_OPT_INET_BIND_IP, &new_ip, sizeof(new_ip));
    CHECK(rc == X3T_ERR_NOT_READY);

    x3t_transport_destroy(t);
    printf("    PASS: MTU clamping & open-state guards verified.\n");
}

static void test_broadcast_and_reuseaddr_options(void) {
    printf("[3] Testing BROADCAST and REUSEADDR options (set & get)...\n");

    x3t_result_t rc;
    x3t_transport_t* t = NULL;
    rc = x3t_transport_create_udp(&t, NULL);
    CHECK(rc == X3T_OK);

    /* Enable broadcast before open */
    uint32_t bc = 1;
    rc = x3t_transport_set_opt(t, X3T_OPT_BROADCAST, &bc, sizeof(bc));
    CHECK(rc == X3T_OK);

    uint32_t get_bc = 0;
    size_t optlen = sizeof(get_bc);
    rc = x3t_transport_get_opt(t, X3T_OPT_BROADCAST, &get_bc, &optlen);
    CHECK(rc == X3T_OK);
    CHECK(get_bc == 1);

    /* Enable reuseaddr before open */
    uint32_t ra = 1;
    rc = x3t_transport_set_opt(t, X3T_OPT_INET_REUSEADDR, &ra, sizeof(ra));
    CHECK(rc == X3T_OK);

    uint32_t get_ra = 0;
    optlen = sizeof(get_ra);
    rc = x3t_transport_get_opt(t, X3T_OPT_INET_REUSEADDR, &get_ra, &optlen);
    CHECK(rc == X3T_OK);
    CHECK(get_ra == 1);

    /* Open transport */
    rc = x3t_transport_open(t);
    CHECK(rc == X3T_OK);

    /* Disable broadcast while open */
    bc = 0;
    rc = x3t_transport_set_opt(t, X3T_OPT_BROADCAST, &bc, sizeof(bc));
    CHECK(rc == X3T_OK);
    optlen = sizeof(get_bc);
    rc = x3t_transport_get_opt(t, X3T_OPT_BROADCAST, &get_bc, &optlen);
    CHECK(rc == X3T_OK);
    CHECK(get_bc == 0);

    x3t_transport_destroy(t);
    printf("    PASS: BROADCAST and REUSEADDR options verified.\n");
}

static void test_zero_byte_datagram(void) {
    printf("[4] Testing 0-byte datagram transmission and reception...\n");

    x3t_result_t rc;
    x3t_transport_t* srv = NULL;
    x3t_transport_t* cli = NULL;

    x3t_inet_udp_config_t srv_cfg = {
        .bind_ip = "127.0.0.1",
        .bind_port = 0,
        .initial_mtu = 1472,
        .non_blocking = 1
    };
    x3t_inet_udp_config_t cli_cfg = {
        .bind_ip = "127.0.0.1",
        .bind_port = 0,
        .initial_mtu = 1472,
        .non_blocking = 1
    };

    rc = x3t_transport_create_udp(&srv, &srv_cfg);
    CHECK(rc == X3T_OK);
    rc = x3t_transport_create_udp(&cli, &cli_cfg);
    CHECK(rc == X3T_OK);

    rc = x3t_transport_open(srv);
    CHECK(rc == X3T_OK);
    rc = x3t_transport_open(cli);
    CHECK(rc == X3T_OK);

    uint16_t srv_port = 0;
    size_t optlen = sizeof(srv_port);
    rc = x3t_transport_get_opt(srv, X3T_OPT_INET_BIND_PORT, &srv_port, &optlen);
    CHECK(rc == X3T_OK);

    /* Prepare 0-byte datagram */
    x3t_tx_msg_t tx_msg;
    memset(&tx_msg, 0, sizeof(tx_msg));
    tx_msg.dst.type = X3T_EP_IPV4;
    tx_msg.dst.addr.ipv4.ip = htonl(INADDR_LOOPBACK);
    tx_msg.dst.addr.ipv4.port = htons(srv_port);
    tx_msg.iov = NULL;
    tx_msg.iov_count = 0;

    int sent = x3t_transport_send_batch(cli, &tx_msg, 1);
    CHECK(sent == 1);

    /* Poll server */
    x3t_result_t poll_res = x3t_transport_poll(srv, 500);
    CHECK(poll_res == X3T_OK);

    /* Recv on server */
    x3t_rx_msg_t rx_msg;
    memset(&rx_msg, 0, sizeof(rx_msg));
    int recvd = x3t_transport_recv_batch(srv, &rx_msg, 1);
    CHECK(recvd == 1);
    CHECK(rx_msg.len == 0);
    CHECK(rx_msg.payload != NULL);

    x3t_transport_release_batch(srv, &rx_msg, 1);

    x3t_transport_destroy(srv);
    x3t_transport_destroy(cli);
    printf("    PASS: 0-byte datagram verified.\n");
}

static void test_poll_timeout_monotonic(void) {
    printf("[5] Testing poll timeout monotonic behavior...\n");

    x3t_result_t rc;
    x3t_transport_t* t = NULL;
    x3t_inet_udp_config_t cfg = {
        .bind_ip = "127.0.0.1",
        .bind_port = 0,
        .non_blocking = 1
    };
    rc = x3t_transport_create_udp(&t, &cfg);
    CHECK(rc == X3T_OK);
    rc = x3t_transport_open(t);
    CHECK(rc == X3T_OK);

    /* Poll on empty socket with 50ms timeout */
    x3t_result_t res = x3t_transport_poll(t, 50);
    CHECK(res == X3T_ERR_WOULD_BLOCK);

    x3t_transport_destroy(t);
    printf("    PASS: Poll timeout verified.\n");
}

static void test_caps_and_invalid_bind_ip(void) {
    printf("[6] Testing get_caps().flags, invalid bind_ip, and socket handle optlen...\n");

    x3t_result_t rc;

    /* Invalid non-empty bind_ip must fail with X3T_ERR_INVALID_ARG */
    x3t_inet_udp_config_t bad_cfg = {
        .bind_ip = "not.an.ip.addr",
        .bind_port = 0,
        .initial_mtu = 1472,
        .non_blocking = true
    };
    x3t_transport_t* bad_t = NULL;
    rc = x3t_transport_create_udp(&bad_t, &bad_cfg);
    CHECK(rc == X3T_ERR_INVALID_ARG);
    CHECK(bad_t == NULL);

    uint64_t stack_buf[64];
    rc = x3t_transport_init_static((x3t_transport_t*)stack_buf, sizeof(stack_buf),
                                   &x3t_transport_udp_ops, &bad_cfg);
    CHECK(rc == X3T_ERR_INVALID_ARG);

    /* Valid transport caps (checksum strictly belongs to RPC layer, not transport) */
    x3t_transport_t* t = NULL;
    rc = x3t_transport_create_udp(&t, NULL);
    CHECK(rc == X3T_OK);

    x3t_transport_caps_t caps;
    memset(&caps, 0, sizeof(caps));
    x3t_transport_get_caps(t, &caps);
    CHECK(caps.max_payload_size == 1472u);
    CHECK(caps.max_batch_size == 64u);
    CHECK(caps.flags == (X3T_CAP_MULTI_CLIENT | X3T_CAP_BROADCAST));

    /* Default timeout_ms must be infinite ((uint32_t)-1) */
    uint32_t def_timeout = 0;
    size_t optlen = sizeof(def_timeout);
    rc = x3t_transport_get_opt(t, X3T_OPT_TIMEOUT_MS, &def_timeout, &optlen);
    CHECK(rc == X3T_OK);
    CHECK(def_timeout == (uint32_t)-1);

    /* SOCKET_HANDLE requires sizeof(uintptr_t) */
    uint8_t tiny_buf[1] = { 0 };
    optlen = sizeof(tiny_buf);
    rc = x3t_transport_get_opt(t, X3T_OPT_INET_SOCKET_HANDLE, tiny_buf, &optlen);
    CHECK(rc == X3T_ERR_INVALID_ARG);
    if (sizeof(uintptr_t) > sizeof(uint32_t)) {
        uint32_t u32_buf = 0;
        optlen = sizeof(u32_buf);
        rc = x3t_transport_get_opt(t, X3T_OPT_INET_SOCKET_HANDLE, &u32_buf, &optlen);
        CHECK(rc == X3T_ERR_INVALID_ARG);
    }

    uintptr_t sock_handle = 0;
    optlen = sizeof(sock_handle);
    rc = x3t_transport_get_opt(t, X3T_OPT_INET_SOCKET_HANDLE, &sock_handle, &optlen);
    CHECK(rc == X3T_OK);
    CHECK(optlen == sizeof(uintptr_t));

#if !defined(_WIN32) && defined(SO_REUSEPORT)
    /* On Unix with SO_REUSEPORT, post-open mutation must fail with X3T_ERR_NOT_READY */
    rc = x3t_transport_open(t);
    CHECK(rc == X3T_OK);
    uint32_t rp = 1;
    rc = x3t_transport_set_opt(t, X3T_OPT_INET_REUSEPORT, &rp, sizeof(rp));
    CHECK(rc == X3T_ERR_NOT_READY);
#endif

    x3t_transport_destroy(t);
    printf("    PASS: get_caps().flags, invalid bind_ip, and socket handle verified.\n");
}

static void test_tx_validation_and_null_zero_safety(void) {
    printf("[7] Testing TX MTU overflow, (!iov, iov_count>0), and (NULL, 0) safety...\n");

    x3t_result_t rc;
    int io_rc;
    x3t_transport_t* srv = NULL;
    x3t_transport_t* cli = NULL;
    x3t_inet_udp_config_t cfg = {
        .bind_ip = "127.0.0.1",
        .bind_port = 0,
        .initial_mtu = 64,
        .non_blocking = true
    };
    rc = x3t_transport_create_udp(&srv, &cfg);
    CHECK(rc == X3T_OK);
    rc = x3t_transport_create_udp(&cli, &cfg);
    CHECK(rc == X3T_OK);

    /* (NULL, 0) on closed transport must return X3T_ERR_NOT_READY without asserting */
    io_rc = x3t_transport_send_batch(cli, NULL, 0);
    CHECK(io_rc == X3T_ERR_NOT_READY);
    io_rc = x3t_transport_recv_batch(srv, NULL, 0);
    CHECK(io_rc == X3T_ERR_NOT_READY);
    x3t_transport_release_batch(srv, NULL, 0);

    rc = x3t_transport_open(srv);
    CHECK(rc == X3T_OK);
    rc = x3t_transport_open(cli);
    CHECK(rc == X3T_OK);

    /* (NULL, 0) on open transport must return 0 safely */
    io_rc = x3t_transport_send_batch(cli, NULL, 0);
    CHECK(io_rc == 0);
    io_rc = x3t_transport_recv_batch(srv, NULL, 0);
    CHECK(io_rc == 0);
    x3t_transport_release_batch(srv, NULL, 0);

    uint16_t srv_port = 0;
    size_t optlen = sizeof(srv_port);
    rc = x3t_transport_get_opt(srv, X3T_OPT_INET_BIND_PORT, &srv_port, &optlen);
    CHECK(rc == X3T_OK);

    x3t_endpoint_t dst;
    x3t_endpoint_set_ipv4(&dst, htonl(INADDR_LOOPBACK), htons(srv_port));

    /* Case A: (!iov && iov_count > 0) -> X3T_ERR_INVALID_ARG */
    x3t_tx_msg_t bad_null_iov;
    memset(&bad_null_iov, 0, sizeof(bad_null_iov));
    bad_null_iov.dst = dst;
    bad_null_iov.iov = NULL;
    bad_null_iov.iov_count = 1;
    io_rc = x3t_transport_send_batch(cli, &bad_null_iov, 1);
    CHECK(io_rc == X3T_ERR_INVALID_ARG);

    /* Case B: (iov_base == NULL && iov_len > 0) -> X3T_ERR_INVALID_ARG */
    x3t_iovec_t bad_base_iov = { NULL, 10 };
    x3t_tx_msg_t bad_base_msg;
    memset(&bad_base_msg, 0, sizeof(bad_base_msg));
    bad_base_msg.dst = dst;
    bad_base_msg.iov = &bad_base_iov;
    bad_base_msg.iov_count = 1;
    io_rc = x3t_transport_send_batch(cli, &bad_base_msg, 1);
    CHECK(io_rc == X3T_ERR_INVALID_ARG);

    /* Case C: Payload exceeding configured MTU (64 bytes) -> X3T_ERR_INVALID_ARG */
    uint8_t oversized[65];
    memset(oversized, 0xAB, sizeof(oversized));
    x3t_iovec_t over_iov = { oversized, sizeof(oversized) };
    x3t_tx_msg_t over_msg;
    memset(&over_msg, 0, sizeof(over_msg));
    over_msg.dst = dst;
    over_msg.iov = &over_iov;
    over_msg.iov_count = 1;
    io_rc = x3t_transport_send_batch(cli, &over_msg, 1);
    CHECK(io_rc == X3T_ERR_INVALID_ARG);

    /* Case D: Multi-segment scatter-gather sum exceeding MTU -> X3T_ERR_INVALID_ARG */
    x3t_iovec_t split_over[2] = { { oversized, 32 }, { oversized, 33 } };
    over_msg.iov = split_over;
    over_msg.iov_count = 2;
    io_rc = x3t_transport_send_batch(cli, &over_msg, 1);
    CHECK(io_rc == X3T_ERR_INVALID_ARG);

    /* Case E: Batch with msg[0] valid (64B) + msg[1] oversized (65B) -> partial send returns 1
     * (Exercises fast-path TransmitPackets / sendmmsg fallback!) */
    rc = x3t_transport_set_opt(cli, X3T_OPT_USE_ONE_DESTINATION, &dst, sizeof(dst));
    CHECK(rc == X3T_OK);
    x3t_iovec_t ok_iov = { oversized, 64 };
    x3t_tx_msg_t mixed[2];
    memset(mixed, 0, sizeof(mixed));
    mixed[0].iov = &ok_iov;
    mixed[0].iov_count = 1;
    mixed[1].iov = &over_iov;
    mixed[1].iov_count = 1;
    io_rc = x3t_transport_send_batch(cli, mixed, 2);
    CHECK(io_rc == 1);

    /* Verify server received the 1 valid 64B packet with src.len == 6 */
    rc = x3t_transport_poll(srv, 500);
    CHECK(rc == X3T_OK);
    x3t_rx_msg_t rx;
    memset(&rx, 0xCC, sizeof(rx));
    io_rc = x3t_transport_recv_batch(srv, &rx, 1);
    CHECK(io_rc == 1);
    CHECK(rx.len == 64u);
    CHECK(rx.src.type == X3T_EP_IPV4);
    CHECK(rx.src.len == 6u);
    x3t_transport_release_batch(srv, &rx, 1);

    x3t_transport_destroy(cli);
    x3t_transport_destroy(srv);
    printf("    PASS: TX validation & (NULL, 0) safety verified.\n");
}

static void test_custom_mempool_chunk_size_safety(void) {
    printf("[8] Testing custom mempool chunk_size validation...\n");

    x3t_result_t rc;
    x3t_transport_t* t = NULL;
    x3t_inet_udp_config_t cfg = {
        .bind_ip = "127.0.0.1",
        .bind_port = 0,
        .initial_mtu = 1472,
        .non_blocking = true
    };
    rc = x3t_transport_create_udp(&t, &cfg);
    CHECK(rc == X3T_OK);
    x3t_mempool_t* orig_pool = t->rx_pool;
    CHECK(orig_pool != NULL);
    CHECK(t->owns_rx_pool == true);

    /* Create custom pool with chunk_size = 512 (< MTU 1472) -> must be rejected */
    x3t_mempool_t* small_pool = x3t_mempool_create(512, 8, X3T_MEMPOOL_CACHE_ALIGNED);
    CHECK(small_pool != NULL);
    rc = x3t_transport_set_opt(t, X3T_OPT_MEMPOOL, &small_pool, sizeof(small_pool));
    CHECK(rc == X3T_ERR_INVALID_ARG);
    /* Original owned pool must remain untouched */
    CHECK(t->rx_pool == orig_pool);
    CHECK(t->owns_rx_pool == true);

    /* Lower MTU to 512, now small_pool fits and must succeed */
    uint32_t mtu = 512;
    rc = x3t_transport_set_opt(t, X3T_OPT_MAX_PAYLOAD_SIZE, &mtu, sizeof(mtu));
    CHECK(rc == X3T_OK);
    rc = x3t_transport_set_opt(t, X3T_OPT_MEMPOOL, &small_pool, sizeof(small_pool));
    CHECK(rc == X3T_OK);
    CHECK(t->rx_pool == small_pool);
    CHECK(t->owns_rx_pool == false);

    /* Raising MTU above custom pool chunk_size must fail without mutating MTU or optval */
    uint32_t big_mtu = (uint32_t)x3t_mempool_chunk_size(small_pool) + 1u;
    uint32_t saved_big = big_mtu;
    rc = x3t_transport_set_opt(t, X3T_OPT_MAX_PAYLOAD_SIZE, &big_mtu, sizeof(big_mtu));
    CHECK(rc == X3T_ERR_INVALID_ARG);
    CHECK(big_mtu == saved_big);
    CHECK(t->max_payload_size == 512u);
    CHECK(t->rx_pool == small_pool);

    /* Restoring internal pool via NULL must succeed and restore owns_rx_pool */
    x3t_mempool_t* null_pool = NULL;
    rc = x3t_transport_set_opt(t, X3T_OPT_MEMPOOL, &null_pool, sizeof(null_pool));
    CHECK(rc == X3T_OK);
    CHECK(t->rx_pool != NULL && t->rx_pool != small_pool);
    CHECK(t->owns_rx_pool == true);

    x3t_transport_destroy(t);
    x3t_mempool_destroy(small_pool);
    printf("    PASS: Custom mempool chunk_size validation verified.\n");
}

static void test_preopen_rcvbuf_sndbuf(void) {
    printf("[9] Testing pre-open & post-open RCVBUF/SNDBUF options...\n");

    x3t_result_t rc;
    x3t_transport_t* t = NULL;
    rc = x3t_transport_create_udp(&t, NULL);
    CHECK(rc == X3T_OK);

    /* Unset & closed -> X3T_ERR_NOT_READY */
    uint32_t val = 0;
    size_t optlen = sizeof(val);
    rc = x3t_transport_get_opt(t, X3T_OPT_RCVBUF_SIZE, &val, &optlen);
    CHECK(rc == X3T_ERR_NOT_READY);
    optlen = sizeof(val);
    rc = x3t_transport_get_opt(t, X3T_OPT_SNDBUF_SIZE, &val, &optlen);
    CHECK(rc == X3T_ERR_NOT_READY);

    /* Values > INT_MAX must be rejected with X3T_ERR_INVALID_ARG */
    uint32_t too_big = (uint32_t)INT_MAX + 1u;
    rc = x3t_transport_set_opt(t, X3T_OPT_RCVBUF_SIZE, &too_big, sizeof(too_big));
    CHECK(rc == X3T_ERR_INVALID_ARG);
    rc = x3t_transport_set_opt(t, X3T_OPT_SNDBUF_SIZE, &too_big, sizeof(too_big));
    CHECK(rc == X3T_ERR_INVALID_ARG);

    /* Set pre-open and read back cached values */
    uint32_t rcv_req = 131072u;
    uint32_t snd_req = 131072u;
    rc = x3t_transport_set_opt(t, X3T_OPT_RCVBUF_SIZE, &rcv_req, sizeof(rcv_req));
    CHECK(rc == X3T_OK);
    rc = x3t_transport_set_opt(t, X3T_OPT_SNDBUF_SIZE, &snd_req, sizeof(snd_req));
    CHECK(rc == X3T_OK);

    optlen = sizeof(val);
    rc = x3t_transport_get_opt(t, X3T_OPT_RCVBUF_SIZE, &val, &optlen);
    CHECK(rc == X3T_OK);
    CHECK(val == rcv_req);
    optlen = sizeof(val);
    rc = x3t_transport_get_opt(t, X3T_OPT_SNDBUF_SIZE, &val, &optlen);
    CHECK(rc == X3T_OK);
    CHECK(val == snd_req);

    /* Open applies cached buffer sizes; live getsockopt returns OS-effective size >= requested */
    rc = x3t_transport_open(t);
    CHECK(rc == X3T_OK);
    optlen = sizeof(val);
    rc = x3t_transport_get_opt(t, X3T_OPT_RCVBUF_SIZE, &val, &optlen);
    CHECK(rc == X3T_OK);
    CHECK(val >= 65536u);
    optlen = sizeof(val);
    rc = x3t_transport_get_opt(t, X3T_OPT_SNDBUF_SIZE, &val, &optlen);
    CHECK(rc == X3T_OK);
    CHECK(val >= 65536u);

    /* Live post-open update */
    uint32_t rcv_live = 65536u;
    rc = x3t_transport_set_opt(t, X3T_OPT_RCVBUF_SIZE, &rcv_live, sizeof(rcv_live));
    CHECK(rc == X3T_OK);

    x3t_transport_destroy(t);
    printf("    PASS: Pre-open & post-open RCVBUF/SNDBUF verified.\n");
}

static void test_blocking_timeout_ms_enforcement(void) {
    printf("[10] Testing X3T_OPT_TIMEOUT_MS enforcement in blocking mode...\n");

    x3t_result_t rc;
    int io_rc;
    x3t_transport_t* srv = NULL;
    x3t_transport_t* cli = NULL;
    x3t_inet_udp_config_t srv_cfg = {
        .bind_ip = "127.0.0.1",
        .bind_port = 0,
        .initial_mtu = 1472,
        .non_blocking = false
    };
    x3t_inet_udp_config_t cli_cfg = {
        .bind_ip = "127.0.0.1",
        .bind_port = 0,
        .initial_mtu = 1472,
        .non_blocking = true
    };
    rc = x3t_transport_create_udp(&srv, &srv_cfg);
    CHECK(rc == X3T_OK);
    rc = x3t_transport_create_udp(&cli, &cli_cfg);
    CHECK(rc == X3T_OK);
    rc = x3t_transport_open(srv);
    CHECK(rc == X3T_OK);
    rc = x3t_transport_open(cli);
    CHECK(rc == X3T_OK);

    /* Blocking mode with timeout_ms = 0 must immediately return X3T_ERR_WOULD_BLOCK when empty */
    uint32_t t0 = 0;
    rc = x3t_transport_set_opt(srv, X3T_OPT_TIMEOUT_MS, &t0, sizeof(t0));
    CHECK(rc == X3T_OK);
    x3t_rx_msg_t rx;
    memset(&rx, 0, sizeof(rx));
    uint64_t start_ms = test_monotonic_ms();
    io_rc = x3t_transport_recv_batch(srv, &rx, 1);
    CHECK(io_rc == X3T_ERR_WOULD_BLOCK);
    uint64_t elapsed0 = test_monotonic_ms() - start_ms;
    CHECK(elapsed0 < 200u);

    /* Blocking mode with timeout_ms = 60 must time out with X3T_ERR_WOULD_BLOCK */
    uint32_t t60 = 60;
    rc = x3t_transport_set_opt(srv, X3T_OPT_TIMEOUT_MS, &t60, sizeof(t60));
    CHECK(rc == X3T_OK);
    start_ms = test_monotonic_ms();
    io_rc = x3t_transport_recv_batch(srv, &rx, 1);
    CHECK(io_rc == X3T_ERR_WOULD_BLOCK);
    uint64_t elapsed60 = test_monotonic_ms() - start_ms;
    CHECK(elapsed60 >= 30u && elapsed60 < 2000u);

    /* Also verify blocking recv_batch with timeout_ms = 60 succeeds immediately when data is queued */
    uint16_t srv_port = 0;
    size_t optlen = sizeof(srv_port);
    rc = x3t_transport_get_opt(srv, X3T_OPT_INET_BIND_PORT, &srv_port, &optlen);
    CHECK(rc == X3T_OK);
    const char* msg_str = "timed-ok";
    x3t_iovec_t iov = { msg_str, strlen(msg_str) };
    x3t_tx_msg_t tx;
    memset(&tx, 0, sizeof(tx));
    x3t_endpoint_set_ipv4(&tx.dst, htonl(INADDR_LOOPBACK), htons(srv_port));
    tx.iov = &iov;
    tx.iov_count = 1;
    io_rc = x3t_transport_send_batch(cli, &tx, 1);
    CHECK(io_rc == 1);

    x3t_rx_msg_t rx_batch[4];
    memset(rx_batch, 0xEE, sizeof(rx_batch));
    int recvd = x3t_transport_recv_batch(srv, rx_batch, 4);
    CHECK(recvd == 1);
    CHECK(rx_batch[0].len == strlen(msg_str));
    CHECK(memcmp(rx_batch[0].payload, msg_str, rx_batch[0].len) == 0);
    CHECK(rx_batch[0].src.type == X3T_EP_IPV4);
    CHECK(rx_batch[0].src.len == 6u);
    x3t_transport_release_batch(srv, rx_batch, 1);

    x3t_transport_destroy(cli);
    x3t_transport_destroy(srv);
    printf("    PASS: Blocking TIMEOUT_MS enforcement verified.\n");
}

static void test_zero_byte_batch_rx_and_src_len(void) {
    printf("[11] Testing 2 consecutive 0-byte datagrams in 1 recv_batch call & src.len == 6...\n");

    x3t_result_t rc;
    int io_rc;
    x3t_transport_t* srv = NULL;
    x3t_transport_t* cli = NULL;
    x3t_inet_udp_config_t srv_cfg = {
        .bind_ip = "127.0.0.1",
        .bind_port = 0,
        .initial_mtu = 1472,
        .non_blocking = true
    };
    x3t_inet_udp_config_t cli_cfg = {
        .bind_ip = "127.0.0.1",
        .bind_port = 0,
        .initial_mtu = 1472,
        .non_blocking = true
    };
    rc = x3t_transport_create_udp(&srv, &srv_cfg);
    CHECK(rc == X3T_OK);
    rc = x3t_transport_create_udp(&cli, &cli_cfg);
    CHECK(rc == X3T_OK);
    rc = x3t_transport_open(srv);
    CHECK(rc == X3T_OK);
    rc = x3t_transport_open(cli);
    CHECK(rc == X3T_OK);

    uint16_t srv_port = 0;
    size_t optlen = sizeof(srv_port);
    rc = x3t_transport_get_opt(srv, X3T_OPT_INET_BIND_PORT, &srv_port, &optlen);
    CHECK(rc == X3T_OK);

    uint16_t cli_port = 0;
    optlen = sizeof(cli_port);
    rc = x3t_transport_get_opt(cli, X3T_OPT_INET_BIND_PORT, &cli_port, &optlen);
    CHECK(rc == X3T_OK);

    x3t_tx_msg_t tx[2];
    memset(tx, 0, sizeof(tx));
    x3t_endpoint_set_ipv4(&tx[0].dst, htonl(INADDR_LOOPBACK), htons(srv_port));
    x3t_endpoint_set_ipv4(&tx[1].dst, htonl(INADDR_LOOPBACK), htons(srv_port));
    tx[0].iov = NULL;
    tx[0].iov_count = 0;
    tx[1].iov = NULL;
    tx[1].iov_count = 0;

    io_rc = x3t_transport_send_batch(cli, tx, 2);
    CHECK(io_rc == 2);
    rc = x3t_transport_poll(srv, 500);
    CHECK(rc == X3T_OK);
    /* Give loopback kernel queue a tiny moment so both datagrams are enqueued before single batch call */
    x3t_thread_sleep_ms(10);

    x3t_rx_msg_t rx[4];
    memset(rx, 0xAA, sizeof(rx));
    int recvd = x3t_transport_recv_batch(srv, rx, 4);
    CHECK(recvd == 2);
    for (int i = 0; i < 2; i++) {
        CHECK(rx[i].len == 0u);
        CHECK(rx[i].payload != NULL);
        CHECK(rx[i].src.type == X3T_EP_IPV4);
        CHECK(rx[i].src.len == 6u);
        CHECK(rx[i].src.addr.ipv4.ip == htonl(INADDR_LOOPBACK));
        CHECK(rx[i].src.addr.ipv4.port == htons(cli_port));
    }
    x3t_transport_release_batch(srv, rx, 2);

    x3t_transport_destroy(cli);
    x3t_transport_destroy(srv);
    printf("    PASS: Batch 0-byte datagram RX (i > 0) & src.len == 6 verified.\n");
}

static void test_full_mtu_exact_mempool_roundtrip(void) {
    printf("[12] Testing full-MTU (1472B) UDP roundtrip with exact 1472B mempool (no +4B transport CRC)...\n");

    x3t_result_t rc;
    int io_rc;

    x3t_mempool_t* exact_pool = x3t_mempool_create(1472, 8, X3T_MEMPOOL_CACHE_ALIGNED);
    CHECK(exact_pool != NULL);

    x3t_transport_t* srv = NULL;
    x3t_transport_t* cli = NULL;
    x3t_inet_udp_config_t cfg = {
        .bind_ip = "127.0.0.1",
        .bind_port = 0,
        .initial_mtu = 1472,
        .non_blocking = true
    };

    rc = x3t_transport_create_udp(&srv, &cfg);
    CHECK(rc == X3T_OK);
    rc = x3t_transport_set_opt(srv, X3T_OPT_MEMPOOL, &exact_pool, sizeof(exact_pool));
    CHECK(rc == X3T_OK);
    rc = x3t_transport_open(srv);
    CHECK(rc == X3T_OK);

    rc = x3t_transport_create_udp(&cli, &cfg);
    CHECK(rc == X3T_OK);
    rc = x3t_transport_open(cli);
    CHECK(rc == X3T_OK);

    uint16_t srv_port = 0;
    size_t optlen = sizeof(srv_port);
    rc = x3t_transport_get_opt(srv, X3T_OPT_INET_BIND_PORT, &srv_port, &optlen);
    CHECK(rc == X3T_OK);

    uint8_t full_payload[1472];
    for (size_t i = 0; i < sizeof(full_payload); ++i)
        full_payload[i] = (uint8_t)((i * 37u + 11u) & 0xFFu);

    x3t_iovec_t iov = { full_payload, sizeof(full_payload) };
    x3t_tx_msg_t tx;
    memset(&tx, 0, sizeof(tx));
    x3t_endpoint_set_ipv4(&tx.dst, htonl(INADDR_LOOPBACK), htons(srv_port));
    tx.iov = &iov;
    tx.iov_count = 1;

    io_rc = x3t_transport_send_batch(cli, &tx, 1);
    CHECK(io_rc == 1);

    rc = x3t_transport_poll(srv, 500);
    CHECK(rc == X3T_OK);

    x3t_rx_msg_t rx;
    memset(&rx, 0, sizeof(rx));
    io_rc = x3t_transport_recv_batch(srv, &rx, 1);
    CHECK(io_rc == 1);
    CHECK(rx.len == sizeof(full_payload));
    CHECK(memcmp(rx.payload, full_payload, sizeof(full_payload)) == 0);
    x3t_transport_release_batch(srv, &rx, 1);

    /* Ensure all chunks in exact_pool remain intact and allocatable after full-MTU RX */
    CHECK(x3t_mempool_available(exact_pool) == 8u);
    void* chunks[8];
    for (size_t i = 0; i < 8u; ++i) {
        chunks[i] = x3t_mempool_alloc(exact_pool);
        CHECK(chunks[i] != NULL);
    }
    for (size_t i = 0; i < 8u; ++i)
        x3t_mempool_free(exact_pool, chunks[i]);

    x3t_transport_destroy(cli);
    x3t_transport_destroy(srv);
    x3t_mempool_destroy(exact_pool);
    printf("    PASS: Full-MTU (1472B) exact-chunk mempool roundtrip verified.\n");
}

int main(void) {
    printf("=================================================================\n");
    printf("         x3t UDP Transport Targeted Remediation Tests            \n");
    printf("=================================================================\n");

    test_ephemeral_port_lifecycle();
    test_payload_clamping_and_open_lock();
    test_broadcast_and_reuseaddr_options();
    test_zero_byte_datagram();
    test_poll_timeout_monotonic();
    test_caps_and_invalid_bind_ip();
    test_tx_validation_and_null_zero_safety();
    test_custom_mempool_chunk_size_safety();
    test_preopen_rcvbuf_sndbuf();
    test_blocking_timeout_ms_enforcement();
    test_zero_byte_batch_rx_and_src_len();
    test_full_mtu_exact_mempool_roundtrip();

    printf("=================================================================\n");
    printf("            ALL TARGETED UDP REMEDIATION TESTS PASSED!           \n");
    printf("=================================================================\n");
    return 0;
}

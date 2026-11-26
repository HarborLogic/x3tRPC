/**
 * @file test_tcp_remediation.c
 * @brief Comprehensive verification tests for TCP transport fixes and hardening.
 */

#ifndef _CRT_SECURE_NO_WARNINGS
#define _CRT_SECURE_NO_WARNINGS
#endif
#ifndef WIN32_LEAN_AND_MEAN
#define WIN32_LEAN_AND_MEAN
#endif

#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <stdint.h>
#include <stdbool.h>

#if defined(_WIN32)
#include <windows.h>
#include <winsock2.h>
#include <ws2tcpip.h>
#pragma comment(lib, "ws2_32.lib")
typedef SOCKET test_raw_sock_t;
#define TEST_INVALID_SOCK INVALID_SOCKET
#define test_close_raw_sock(s) closesocket(s)
#else
#include <sys/types.h>
#include <sys/socket.h>
#include <netinet/in.h>
#include <arpa/inet.h>
#include <unistd.h>
typedef int test_raw_sock_t;
#define TEST_INVALID_SOCK (-1)
#define test_close_raw_sock(s) close(s)
#endif

#include "transport.h"
#include "transport_tcp.h"
#include "inetsockopt.h"
#include "x3t_mempool.h"
#include "x3t_thread.h"

#define CHECK(expr)                                                           \
    do {                                                                      \
        if (!(expr)) {                                                        \
            fprintf(stderr, "[FAIL] %s:%d: %s\n", __FILE__, __LINE__, #expr); \
            fflush(stderr);                                                   \
            exit(1);                                                          \
        }                                                                     \
    } while (0)

static void test_send_all(test_raw_sock_t s, const uint8_t* data, size_t len) {
    size_t off = 0;
    while (off < len) {
#if defined(_WIN32)
        int rc = send(s, (const char*)(data + off), (int)(len - off), 0);
#else
        ssize_t rc = send(s, data + off, len - off, 0);
#endif
        CHECK(rc > 0);
        off += (size_t)rc;
    }
}

static size_t test_append_frame(uint8_t* dst, uint32_t magic, uint32_t payload_len, const void* payload) {
    x3t_tcp_frame_hdr_t hdr;
    hdr.magic = htonl(magic);
    hdr.len   = htonl(payload_len);
    memcpy(dst, &hdr, sizeof(hdr));
    if (payload && payload_len > 0) {
        memcpy(dst + sizeof(hdr), payload, payload_len);
        return sizeof(hdr) + (size_t)payload_len;
    }
    return sizeof(hdr);
}

/* ========================================================================== */
/* Test 1: Ephemeral Port Handling                                            */
/* ========================================================================== */
static void test_ephemeral_port_lifecycle(void) {
    printf("[1] Testing ephemeral port (bind_port = 0) lifecycle...\n");

    x3t_result_t rc;
    x3t_inet_tcp_config_t cfg;
    memset(&cfg, 0, sizeof(cfg));
    cfg.bind_ip   = "127.0.0.1";
    cfg.bind_port = 0;
    cfg.is_server = true;

    x3t_transport_t* srv = NULL;
    rc = x3t_transport_create(&srv, &x3t_transport_tcp_ops, &cfg);
    CHECK(rc == X3T_OK && srv != NULL);

    /* Open server socket - OS assigns ephemeral port */
    rc = x3t_transport_open(srv);
    CHECK(rc == X3T_OK);

    uint16_t port1 = 0;
    size_t optlen = sizeof(port1);
    rc = x3t_transport_get_opt(srv, X3T_OPT_INET_BIND_PORT, &port1, &optlen);
    CHECK(rc == X3T_OK);
    CHECK(port1 > 0);
    printf("    First open: assigned ephemeral port %u\n", port1);

    /* Close server - should reset bind_port to 0 internally */
    rc = x3t_transport_close(srv);
    CHECK(rc == X3T_OK);

    optlen = sizeof(port1);
    rc = x3t_transport_get_opt(srv, X3T_OPT_INET_BIND_PORT, &port1, &optlen);
    CHECK(rc == X3T_OK);
    CHECK(port1 == 0);
    printf("    After close: bind_port reset to %u (verified ephemeral reset)\n", port1);

    /* Re-open server - should succeed and acquire a new ephemeral port without WSAEADDRINUSE */
    rc = x3t_transport_open(srv);
    CHECK(rc == X3T_OK);

    uint16_t port2 = 0;
    optlen = sizeof(port2);
    rc = x3t_transport_get_opt(srv, X3T_OPT_INET_BIND_PORT, &port2, &optlen);
    CHECK(rc == X3T_OK);
    CHECK(port2 > 0);
    printf("    Second open: assigned ephemeral port %u\n", port2);

    x3t_transport_destroy(srv);
    printf("    Test 1 PASSED.\n");
}

/* ========================================================================== */
/* Test 2: Options Mutation Safety & get_opt Implementations                 */
/* ========================================================================== */
static void test_options_mutation_and_get_opt(void) {
    printf("[2] Testing options mutation safety and get_opt implementations...\n");

    x3t_result_t rc;
    x3t_inet_tcp_config_t cfg;
    memset(&cfg, 0, sizeof(cfg));
    cfg.bind_ip      = "127.0.0.1";
    cfg.bind_port    = 0;
    cfg.is_server    = true;
    cfg.tcp_nodelay  = true;

    x3t_transport_t* srv = NULL;
    rc = x3t_transport_create(&srv, &x3t_transport_tcp_ops, &cfg);
    CHECK(rc == X3T_OK && srv != NULL);

    /* Verify get_opt for new TCP options */
    uint32_t nodelay = 0;
    size_t optlen = sizeof(nodelay);
    rc = x3t_transport_get_opt(srv, X3T_OPT_INET_TCP_NODELAY, &nodelay, &optlen);
    CHECK(rc == X3T_OK);
    CHECK(nodelay == 1);

    uint32_t backlog = 0;
    optlen = sizeof(backlog);
    rc = x3t_transport_get_opt(srv, X3T_OPT_INET_TCP_BACKLOG, &backlog, &optlen);
    CHECK(rc == X3T_OK);
    CHECK(backlog == SOMAXCONN);

    uint32_t is_server = 0;
    optlen = sizeof(is_server);
    rc = x3t_transport_get_opt(srv, X3T_OPT_INET_TCP_IS_SERVER, &is_server, &optlen);
    CHECK(rc == X3T_OK);
    CHECK(is_server == 1);

    /* Open transport */
    rc = x3t_transport_open(srv);
    CHECK(rc == X3T_OK);

    /* Disallowed mutations while open: must return X3T_ERR_NOT_READY */
    uint32_t new_mtu = 32768;
    rc = x3t_transport_set_opt(srv, X3T_OPT_MAX_PAYLOAD_SIZE, &new_mtu, sizeof(new_mtu));
    CHECK(rc == X3T_ERR_NOT_READY);

    void* dummy_pool = NULL;
    rc = x3t_transport_set_opt(srv, X3T_OPT_MEMPOOL, &dummy_pool, sizeof(dummy_pool));
    CHECK(rc == X3T_ERR_NOT_READY);

    uint16_t new_port = 12345;
    rc = x3t_transport_set_opt(srv, X3T_OPT_INET_BIND_PORT, &new_port, sizeof(new_port));
    CHECK(rc == X3T_ERR_NOT_READY);

    uint32_t new_ip = htonl(INADDR_LOOPBACK);
    rc = x3t_transport_set_opt(srv, X3T_OPT_INET_BIND_IP, &new_ip, sizeof(new_ip));
    CHECK(rc == X3T_ERR_NOT_READY);

    /* Close transport */
    rc = x3t_transport_close(srv);
    CHECK(rc == X3T_OK);

    /* Verify MTU clamping and rx_pool reallocation when closed */
    uint32_t huge_mtu = 32 * 1024 * 1024; /* 32 MB > 16 MB max */
    rc = x3t_transport_set_opt(srv, X3T_OPT_MAX_PAYLOAD_SIZE, &huge_mtu, sizeof(huge_mtu));
    CHECK(rc == X3T_OK_CLAMPED);
    CHECK(huge_mtu == 16 * 1024 * 1024);
    CHECK(srv->max_payload_size == 16 * 1024 * 1024);
    CHECK(srv->rx_pool != NULL);

    x3t_transport_destroy(srv);
    printf("    Test 2 PASSED.\n");
}

/* ========================================================================== */
/* Test 3: Zero-Byte Message Support                                          */
/* ========================================================================== */
static void test_zero_byte_messages(void) {
    printf("[3] Testing 0-byte message framing and transmission...\n");

    x3t_result_t rc;
    x3t_inet_tcp_config_t srv_cfg;
    memset(&srv_cfg, 0, sizeof(srv_cfg));
    srv_cfg.bind_ip   = "127.0.0.1";
    srv_cfg.bind_port = 0;
    srv_cfg.is_server = true;

    x3t_transport_t* srv = NULL;
    rc = x3t_transport_create(&srv, &x3t_transport_tcp_ops, &srv_cfg);
    CHECK(rc == X3T_OK);
    rc = x3t_transport_open(srv);
    CHECK(rc == X3T_OK);

    uint16_t port = 0;
    size_t optlen = sizeof(port);
    rc = x3t_transport_get_opt(srv, X3T_OPT_INET_BIND_PORT, &port, &optlen);
    CHECK(rc == X3T_OK);

    x3t_inet_tcp_config_t cli_cfg;
    memset(&cli_cfg, 0, sizeof(cli_cfg));
    cli_cfg.peer_ip   = "127.0.0.1";
    cli_cfg.peer_port = port;
    cli_cfg.is_server = false;

    x3t_transport_t* cli = NULL;
    rc = x3t_transport_create(&cli, &x3t_transport_tcp_ops, &cli_cfg);
    CHECK(rc == X3T_OK);
    rc = x3t_transport_open(cli);
    CHECK(rc == X3T_OK);

    /* Construct batch:
     * msg 0: 0-byte (iov_count = 0, iov = NULL)
     * msg 1: 5-byte ("Hello")
     * msg 2: 0-byte (iov_count = 0, iov = non-NULL)
     */
    const char* hello = "Hello";
    x3t_iovec_t iov_hello = { (const void*)hello, 5 };

    x3t_tx_msg_t tx[3];
    memset(tx, 0, sizeof(tx));
    tx[0].iov       = NULL;
    tx[0].iov_count = 0;

    tx[1].iov       = &iov_hello;
    tx[1].iov_count = 1;

    x3t_iovec_t dummy_iov = { NULL, 0 };
    tx[2].iov       = &dummy_iov;
    tx[2].iov_count = 0;

    int sent = x3t_transport_send_batch(cli, tx, 3);
    CHECK(sent == 3);
    printf("    Client sent batch of 3 messages (including two 0-byte frames).\n");

    /* Server poll and recv */
    rc = x3t_transport_poll(srv, 2000);
    CHECK(rc == X3T_OK);

    x3t_rx_msg_t rx[4];
    memset(rx, 0, sizeof(rx));
    int received = x3t_transport_recv_batch(srv, rx, 4);
    CHECK(received == 3);

    CHECK(rx[0].len == 0);
    CHECK(rx[0].payload != NULL);
    printf("    Msg 0 verified: 0-byte frame.\n");

    CHECK(rx[1].len == 5);
    CHECK(memcmp(rx[1].payload, "Hello", 5) == 0);
    printf("    Msg 1 verified: 'Hello'.\n");

    CHECK(rx[2].len == 0);
    CHECK(rx[2].payload != NULL);
    printf("    Msg 2 verified: 0-byte frame.\n");

    x3t_transport_release_batch(srv, rx, (size_t)received);

    x3t_transport_destroy(cli);
    x3t_transport_destroy(srv);
    printf("    Test 3 PASSED.\n");
}

/* ========================================================================== */
/* Test 4: Payload Truncation & Overflow Guards                               */
/* ========================================================================== */
static void test_payload_overflow_guard(void) {
    printf("[4] Testing 32-bit truncation and overflow guards in send_batch...\n");

    x3t_result_t tr_rc;
    x3t_inet_tcp_config_t srv_cfg;
    memset(&srv_cfg, 0, sizeof(srv_cfg));
    srv_cfg.bind_ip   = "127.0.0.1";
    srv_cfg.bind_port = 0;
    srv_cfg.is_server = true;

    x3t_transport_t* srv = NULL;
    tr_rc = x3t_transport_create(&srv, &x3t_transport_tcp_ops, &srv_cfg);
    CHECK(tr_rc == X3T_OK);
    tr_rc = x3t_transport_open(srv);
    CHECK(tr_rc == X3T_OK);

    uint16_t port = 0;
    size_t optlen = sizeof(port);
    tr_rc = x3t_transport_get_opt(srv, X3T_OPT_INET_BIND_PORT, &port, &optlen);
    CHECK(tr_rc == X3T_OK);

    x3t_inet_tcp_config_t cli_cfg;
    memset(&cli_cfg, 0, sizeof(cli_cfg));
    cli_cfg.peer_ip   = "127.0.0.1";
    cli_cfg.peer_port = port;
    cli_cfg.is_server = false;

    x3t_transport_t* cli = NULL;
    tr_rc = x3t_transport_create(&cli, &x3t_transport_tcp_ops, &cli_cfg);
    CHECK(tr_rc == X3T_OK);
    tr_rc = x3t_transport_open(cli);
    CHECK(tr_rc == X3T_OK);

    /* Construct message where chunk length exceeds max_payload_size */
    x3t_iovec_t huge_iov = { (const void*)0x1000, (size_t)cli->max_payload_size + 100 };
    x3t_tx_msg_t tx;
    memset(&tx, 0, sizeof(tx));
    tx.iov = &huge_iov;
    tx.iov_count = 1;

    int rc = x3t_transport_send_batch(cli, &tx, 1);
    CHECK(rc == X3T_ERR_INVALID_ARG);
    printf("    Attempting to send chunk exceeding max_payload_size correctly returned X3T_ERR_INVALID_ARG.\n");

    /* Construct message where two chunks cause size_t overflow */
    x3t_iovec_t oflow_iov[2] = {
        { (const void*)0x1000, SIZE_MAX - 10 },
        { (const void*)0x1000, 20 }
    };
    tx.iov = oflow_iov;
    tx.iov_count = 2;

    rc = x3t_transport_send_batch(cli, &tx, 1);
    CHECK(rc == X3T_ERR_INVALID_ARG);
    printf("    Attempting to send overflowing chunks correctly returned X3T_ERR_INVALID_ARG.\n");

    x3t_transport_destroy(cli);
    x3t_transport_destroy(srv);
    printf("    Test 4 PASSED.\n");
}

/* ========================================================================== */
/* Test 5: Server Mode Socket Reset & Reconnect Handling                      */
/* ========================================================================== */
static void test_server_socket_reset_and_reconnect(void) {
    printf("[5] Testing server mode socket reset (EOF / RST) and reconnection...\n");

    x3t_result_t rc;
    int io_rc;
    x3t_inet_tcp_config_t srv_cfg;
    memset(&srv_cfg, 0, sizeof(srv_cfg));
    srv_cfg.bind_ip   = "127.0.0.1";
    srv_cfg.bind_port = 0;
    srv_cfg.is_server = true;

    x3t_transport_t* srv = NULL;
    rc = x3t_transport_create(&srv, &x3t_transport_tcp_ops, &srv_cfg);
    CHECK(rc == X3T_OK);
    rc = x3t_transport_open(srv);
    CHECK(rc == X3T_OK);

    uint16_t port = 0;
    size_t optlen = sizeof(port);
    rc = x3t_transport_get_opt(srv, X3T_OPT_INET_BIND_PORT, &port, &optlen);
    CHECK(rc == X3T_OK);

    /* 1. Client 1 connects and sends a message */
    x3t_inet_tcp_config_t cli_cfg1;
    memset(&cli_cfg1, 0, sizeof(cli_cfg1));
    cli_cfg1.peer_ip   = "127.0.0.1";
    cli_cfg1.peer_port = port;
    cli_cfg1.is_server = false;

    x3t_transport_t* cli1 = NULL;
    rc = x3t_transport_create(&cli1, &x3t_transport_tcp_ops, &cli_cfg1);
    CHECK(rc == X3T_OK);
    rc = x3t_transport_open(cli1);
    CHECK(rc == X3T_OK);

    const char* m1 = "Client 1";
    x3t_iovec_t iov1 = { (const void*)m1, strlen(m1) };
    x3t_tx_msg_t tx1 = { .iov = &iov1, .iov_count = 1 };
    io_rc = x3t_transport_send_batch(cli1, &tx1, 1);
    CHECK(io_rc == 1);

    rc = x3t_transport_poll(srv, 2000);
    CHECK(rc == X3T_OK);
    x3t_rx_msg_t rx1;
    io_rc = x3t_transport_recv_batch(srv, &rx1, 1);
    CHECK(io_rc == 1);
    CHECK(rx1.len == strlen(m1));
    x3t_transport_release_batch(srv, &rx1, 1);
    printf("    Server received message from Client 1.\n");

    /* 2. Disconnect Client 1 */
    x3t_transport_close(cli1);
    x3t_transport_destroy(cli1);
    printf("    Client 1 closed.\n");

    /* 3. Server calls recv_batch: peer EOF triggers reset of client_sock */
    int res = x3t_transport_recv_batch(srv, &rx1, 1);
    CHECK(res == X3T_ERR_NOT_READY);
    printf("    Server detected client disconnect; reset client socket state.\n");

    /* 4. Client 2 connects to the same server */
    x3t_inet_tcp_config_t cli_cfg2;
    memset(&cli_cfg2, 0, sizeof(cli_cfg2));
    cli_cfg2.peer_ip   = "127.0.0.1";
    cli_cfg2.peer_port = port;
    cli_cfg2.is_server = false;

    x3t_transport_t* cli2 = NULL;
    rc = x3t_transport_create(&cli2, &x3t_transport_tcp_ops, &cli_cfg2);
    CHECK(rc == X3T_OK);
    rc = x3t_transport_open(cli2);
    CHECK(rc == X3T_OK);

    const char* m2 = "Client 2 reconnect";
    x3t_iovec_t iov2 = { (const void*)m2, strlen(m2) };
    x3t_tx_msg_t tx2 = { .iov = &iov2, .iov_count = 1 };
    io_rc = x3t_transport_send_batch(cli2, &tx2, 1);
    CHECK(io_rc == 1);

    /* Server polls and accepts new client without double-timeout */
    rc = x3t_transport_poll(srv, 2000);
    CHECK(rc == X3T_OK);

    x3t_rx_msg_t rx2;
    io_rc = x3t_transport_recv_batch(srv, &rx2, 1);
    CHECK(io_rc == 1);
    CHECK(rx2.len == strlen(m2));
    CHECK(memcmp(rx2.payload, m2, rx2.len) == 0);
    x3t_transport_release_batch(srv, &rx2, 1);
    printf("    Server accepted Client 2 and successfully received message!\n");

    x3t_transport_destroy(cli2);
    x3t_transport_destroy(srv);
    printf("    Test 5 PASSED.\n");
}

/* ========================================================================== */
/* Test 6: Asynchronous Non-Blocking Connect Poll Completion                  */
/* ========================================================================== */
static void test_async_connect_poll(void) {
    printf("[6] Testing asynchronous non-blocking connect poll completion...\n");

    x3t_result_t rc;
    x3t_inet_tcp_config_t srv_cfg;
    memset(&srv_cfg, 0, sizeof(srv_cfg));
    srv_cfg.bind_ip   = "127.0.0.1";
    srv_cfg.bind_port = 0;
    srv_cfg.is_server = true;

    x3t_transport_t* srv = NULL;
    rc = x3t_transport_create(&srv, &x3t_transport_tcp_ops, &srv_cfg);
    CHECK(rc == X3T_OK);
    rc = x3t_transport_open(srv);
    CHECK(rc == X3T_OK);

    uint16_t port = 0;
    size_t optlen = sizeof(port);
    rc = x3t_transport_get_opt(srv, X3T_OPT_INET_BIND_PORT, &port, &optlen);
    CHECK(rc == X3T_OK);

    /* Create non-blocking client */
    x3t_inet_tcp_config_t cli_cfg;
    memset(&cli_cfg, 0, sizeof(cli_cfg));
    cli_cfg.peer_ip      = "127.0.0.1";
    cli_cfg.peer_port    = port;
    cli_cfg.is_server    = false;
    cli_cfg.non_blocking = true;

    x3t_transport_t* cli = NULL;
    rc = x3t_transport_create(&cli, &x3t_transport_tcp_ops, &cli_cfg);
    CHECK(rc == X3T_OK);
    rc = x3t_transport_open(cli);
    CHECK(rc == X3T_OK);

    /* Poll client to complete non-blocking connect */
    x3t_result_t poll_res = x3t_transport_poll(cli, 2000);
    CHECK(poll_res == X3T_OK);
    printf("    Non-blocking client connect successfully completed via poll().\n");

    x3t_transport_destroy(cli);
    x3t_transport_destroy(srv);
    printf("    Test 6 PASSED.\n");
}

/* ========================================================================== */
/* Test 7: Temporary rx_pool Exhaustion Must Not Corrupt Framing              */
/* ========================================================================== */
static void test_pool_exhaustion_preserves_framing(void) {
    printf("[7] Testing temporary rx_pool exhaustion preserves TCP framing...\n");

    x3t_result_t rc;
    int io_rc;
    x3t_mempool_t* small_pool = x3t_mempool_create(256, 2, X3T_MEMPOOL_CACHE_ALIGNED);
    CHECK(small_pool != NULL);
    CHECK(x3t_mempool_available(small_pool) == 2);

    x3t_inet_tcp_config_t srv_cfg;
    memset(&srv_cfg, 0, sizeof(srv_cfg));
    srv_cfg.bind_ip     = "127.0.0.1";
    srv_cfg.bind_port   = 0;
    srv_cfg.is_server   = true;
    srv_cfg.initial_mtu = 256;

    x3t_transport_t* srv = NULL;
    rc = x3t_transport_create(&srv, &x3t_transport_tcp_ops, &srv_cfg);
    CHECK(rc == X3T_OK);
    rc = x3t_transport_set_opt(srv, X3T_OPT_MEMPOOL, &small_pool, sizeof(small_pool));
    CHECK(rc == X3T_OK);
    rc = x3t_transport_open(srv);
    CHECK(rc == X3T_OK);

    uint16_t port = 0;
    size_t optlen = sizeof(port);
    rc = x3t_transport_get_opt(srv, X3T_OPT_INET_BIND_PORT, &port, &optlen);
    CHECK(rc == X3T_OK);

    x3t_inet_tcp_config_t cli_cfg;
    memset(&cli_cfg, 0, sizeof(cli_cfg));
    cli_cfg.peer_ip     = "127.0.0.1";
    cli_cfg.peer_port   = port;
    cli_cfg.is_server   = false;
    cli_cfg.initial_mtu = 256;

    x3t_transport_t* cli = NULL;
    rc = x3t_transport_create(&cli, &x3t_transport_tcp_ops, &cli_cfg);
    CHECK(rc == X3T_OK);
    rc = x3t_transport_open(cli);
    CHECK(rc == X3T_OK);

    /* Accept connection on server first */
    rc = x3t_transport_poll(srv, 2000);
    CHECK(rc == X3T_OK);

    /* Send 3 distinct frames while server pool only has 2 buffers */
    const char* f1 = "Frame-1-Alpha";
    const char* f2 = "Frame-2-Beta";
    const char* f3 = "Frame-3-Gamma";
    x3t_iovec_t iov1 = { f1, strlen(f1) };
    x3t_iovec_t iov2 = { f2, strlen(f2) };
    x3t_iovec_t iov3 = { f3, strlen(f3) };

    x3t_tx_msg_t tx[3];
    memset(tx, 0, sizeof(tx));
    tx[0].iov = &iov1; tx[0].iov_count = 1;
    tx[1].iov = &iov2; tx[1].iov_count = 1;
    tx[2].iov = &iov3; tx[2].iov_count = 1;

    io_rc = x3t_transport_send_batch(cli, tx, 3);
    CHECK(io_rc == 3);

    /* Receive first 2 messages without releasing them so rx_pool becomes exhausted */
    x3t_rx_msg_t held[4];
    memset(held, 0, sizeof(held));
    int held_count = 0;
    while (held_count < 2) {
        rc = x3t_transport_poll(srv, 2000);
        CHECK(rc == X3T_OK);
        int recv_rc = x3t_transport_recv_batch(srv, &held[held_count], (size_t)(4 - held_count));
        CHECK(recv_rc > 0);
        held_count += recv_rc;
    }
    CHECK(held_count == 2);
    CHECK(x3t_mempool_available(small_pool) == 0);

    /* Attempt to receive Frame 3 while pool is exhausted: must return X3T_ERR_NO_MEM,
     * and MUST NOT consume the frame header or corrupt stream framing. */
    x3t_rx_msg_t rx_tmp;
    memset(&rx_tmp, 0, sizeof(rx_tmp));
    rc = x3t_transport_poll(srv, 2000);
    CHECK(rc == X3T_OK);
    int oom1 = x3t_transport_recv_batch(srv, &rx_tmp, 1);
    CHECK(oom1 == X3T_ERR_NO_MEM);

    /* Repeat while still exhausted: must STILL return X3T_ERR_NO_MEM (not X3T_ERR_IO!) */
    int oom2 = x3t_transport_recv_batch(srv, &rx_tmp, 1);
    CHECK(oom2 == X3T_ERR_NO_MEM);
    printf("    Exhausted rx_pool returned X3T_ERR_NO_MEM twice without framing corruption.\n");

    /* Verify and release held buffers */
    CHECK(held[0].len == strlen(f1) && memcmp(held[0].payload, f1, held[0].len) == 0);
    CHECK(held[1].len == strlen(f2) && memcmp(held[1].payload, f2, held[1].len) == 0);
    x3t_transport_release_batch(srv, held, (size_t)held_count);
    CHECK(x3t_mempool_available(small_pool) == 2);

    /* Frame 3 must now be cleanly readable with exact payload */
    rc = x3t_transport_poll(srv, 2000);
    CHECK(rc == X3T_OK);
    x3t_rx_msg_t rx3;
    memset(&rx3, 0, sizeof(rx3));
    int rc3 = x3t_transport_recv_batch(srv, &rx3, 1);
    CHECK(rc3 == 1);
    CHECK(rx3.len == strlen(f3) && memcmp(rx3.payload, f3, rx3.len) == 0);
    x3t_transport_release_batch(srv, &rx3, 1);
    CHECK(x3t_mempool_available(small_pool) == 2);
    printf("    After buffer release, Frame 3 ('%s') received intact.\n", f3);

    x3t_transport_destroy(cli);
    x3t_transport_destroy(srv);
    x3t_mempool_destroy(small_pool);
    printf("    Test 7 PASSED.\n");
}

/* ========================================================================== */
/* Test 8: Invalid Magic / Oversized Frame Mid-Batch & Poll Wakeup            */
/* ========================================================================== */
static void test_invalid_magic_and_oversized_mid_batch(void) {
    printf("[8] Testing invalid magic & oversized header mid-batch preservation and reset...\n");

    x3t_result_t rc;
    int io_rc;
    int sock_rc;

    x3t_mempool_t* pool = x3t_mempool_create(256, 8, X3T_MEMPOOL_CACHE_ALIGNED);
    CHECK(pool != NULL);

    x3t_inet_tcp_config_t srv_cfg;
    memset(&srv_cfg, 0, sizeof(srv_cfg));
    srv_cfg.bind_ip     = "127.0.0.1";
    srv_cfg.bind_port   = 0;
    srv_cfg.is_server   = true;
    srv_cfg.initial_mtu = 256;

    x3t_transport_t* srv = NULL;
    rc = x3t_transport_create(&srv, &x3t_transport_tcp_ops, &srv_cfg);
    CHECK(rc == X3T_OK);
    rc = x3t_transport_set_opt(srv, X3T_OPT_MEMPOOL, &pool, sizeof(pool));
    CHECK(rc == X3T_OK);
    rc = x3t_transport_open(srv);
    CHECK(rc == X3T_OK);

    uint16_t port = 0;
    size_t optlen = sizeof(port);
    rc = x3t_transport_get_opt(srv, X3T_OPT_INET_BIND_PORT, &port, &optlen);
    CHECK(rc == X3T_OK);

    /* Part A: Raw client sends [Valid Frame 1][Valid Frame 2][Bad Magic Frame] in one write */
    test_raw_sock_t raw_cli = socket(AF_INET, SOCK_STREAM, 0);
    CHECK(raw_cli != TEST_INVALID_SOCK);

    struct sockaddr_in sa;
    memset(&sa, 0, sizeof(sa));
    sa.sin_family      = AF_INET;
    sa.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    sa.sin_port        = htons(port);
    sock_rc = connect(raw_cli, (struct sockaddr*)&sa, sizeof(sa));
    CHECK(sock_rc == 0);

    /* Accept raw client on server */
    rc = x3t_transport_poll(srv, 2000);
    CHECK(rc == X3T_OK);

    uint8_t wire[128];
    size_t wire_len = 0;
    wire_len += test_append_frame(wire + wire_len, X3T_TCP_MAGIC, 5, "First");
    wire_len += test_append_frame(wire + wire_len, X3T_TCP_MAGIC, 6, "Second");
    wire_len += test_append_frame(wire + wire_len, 0xDEADBEEFu,   4, "Junk");
    test_send_all(raw_cli, wire, wire_len);

    /* Wait for data and extract valid frames without leaking buffers */
    rc = x3t_transport_poll(srv, 2000);
    CHECK(rc == X3T_OK);
    x3t_rx_msg_t rx[4];
    memset(rx, 0, sizeof(rx));
    int recvd = x3t_transport_recv_batch(srv, rx, 4);
    CHECK(recvd == 2);
    CHECK(rx[0].len == 5 && memcmp(rx[0].payload, "First", 5) == 0);
    CHECK(rx[1].len == 6 && memcmp(rx[1].payload, "Second", 6) == 0);
    CHECK(x3t_mempool_available(pool) == 6);

    x3t_transport_release_batch(srv, rx, (size_t)recvd);
    CHECK(x3t_mempool_available(pool) == 8);
    printf("    Preserved 2 valid messages mid-batch with 0 leaked buffers.\n");

    /* Invalid magic header is still in rx_rb while raw_cli stays quiet:
     * poll() MUST wake immediately (X3T_OK) so caller detects the error! */
    rc = x3t_transport_poll(srv, 2000);
    CHECK(rc == X3T_OK);

    /* Next recv_batch catches invalid magic at recv_count == 0, drops connection & resets rx_rb */
    int err_rc = x3t_transport_recv_batch(srv, rx, 4);
    CHECK(err_rc == X3T_ERR_IO);

    uint32_t connected = 1;
    optlen = sizeof(connected);
    rc = x3t_transport_get_opt(srv, X3T_OPT_USE_ONE_DESTINATION, &connected, &optlen);
    CHECK(rc == X3T_OK);
    CHECK(connected == 0);
    CHECK(x3t_mempool_available(pool) == 8);
    test_close_raw_sock(raw_cli);
    printf("    Bad magic triggered immediate poll wakeup, X3T_ERR_IO, and clean connection reset.\n");

    /* Part B: Oversized frame mid-batch (payload_len > max_payload_size) */
    test_raw_sock_t raw_cli2 = socket(AF_INET, SOCK_STREAM, 0);
    CHECK(raw_cli2 != TEST_INVALID_SOCK);
    sock_rc = connect(raw_cli2, (struct sockaddr*)&sa, sizeof(sa));
    CHECK(sock_rc == 0);
    rc = x3t_transport_poll(srv, 2000);
    CHECK(rc == X3T_OK);

    wire_len = 0;
    wire_len += test_append_frame(wire + wire_len, X3T_TCP_MAGIC, 2, "Ok");
    wire_len += test_append_frame(wire + wire_len, X3T_TCP_MAGIC, srv->max_payload_size + 1, NULL);
    test_send_all(raw_cli2, wire, wire_len);

    rc = x3t_transport_poll(srv, 2000);
    CHECK(rc == X3T_OK);
    recvd = x3t_transport_recv_batch(srv, rx, 4);
    CHECK(recvd == 1);
    CHECK(rx[0].len == 2 && memcmp(rx[0].payload, "Ok", 2) == 0);
    x3t_transport_release_batch(srv, rx, 1);
    CHECK(x3t_mempool_available(pool) == 8);

    /* Oversized header sitting in rx_rb must also wake poll() immediately and return X3T_ERR_IO */
    rc = x3t_transport_poll(srv, 2000);
    CHECK(rc == X3T_OK);
    io_rc = x3t_transport_recv_batch(srv, rx, 4);
    CHECK(io_rc == X3T_ERR_IO);
    connected = 1;
    optlen = sizeof(connected);
    rc = x3t_transport_get_opt(srv, X3T_OPT_USE_ONE_DESTINATION, &connected, &optlen);
    CHECK(rc == X3T_OK);
    CHECK(connected == 0);
    test_close_raw_sock(raw_cli2);

    /* Part C: Verify server cleanly accepts a normal x3t client after rx_rb reset */
    x3t_inet_tcp_config_t cli_cfg;
    memset(&cli_cfg, 0, sizeof(cli_cfg));
    cli_cfg.peer_ip     = "127.0.0.1";
    cli_cfg.peer_port   = port;
    cli_cfg.is_server   = false;
    cli_cfg.initial_mtu = 256;

    x3t_transport_t* cli = NULL;
    rc = x3t_transport_create(&cli, &x3t_transport_tcp_ops, &cli_cfg);
    CHECK(rc == X3T_OK);
    rc = x3t_transport_open(cli);
    CHECK(rc == X3T_OK);

    const char* ok_msg = "Recovered";
    x3t_iovec_t ok_iov = { ok_msg, strlen(ok_msg) };
    x3t_tx_msg_t ok_tx;
    memset(&ok_tx, 0, sizeof(ok_tx));
    ok_tx.iov = &ok_iov;
    ok_tx.iov_count = 1;
    io_rc = x3t_transport_send_batch(cli, &ok_tx, 1);
    CHECK(io_rc == 1);

    rc = x3t_transport_poll(srv, 2000);
    CHECK(rc == X3T_OK);
    io_rc = x3t_transport_recv_batch(srv, rx, 1);
    CHECK(io_rc == 1);
    CHECK(rx[0].len == strlen(ok_msg) && memcmp(rx[0].payload, ok_msg, rx[0].len) == 0);
    x3t_transport_release_batch(srv, rx, 1);
    CHECK(x3t_mempool_available(pool) == 8);
    printf("    Server cleanly recovered and received '%s' from new client.\n", ok_msg);

    x3t_transport_destroy(cli);
    x3t_transport_destroy(srv);
    x3t_mempool_destroy(pool);
    printf("    Test 8 PASSED.\n");
}

/* ========================================================================== */
/* Test 9: Client EOF & RST Handling + Direct init_static Validation          */
/* ========================================================================== */
static void test_client_eof_rst_and_init_static(void) {
    printf("[9] Testing client EOF/RST cleanup and direct init_static validation...\n");

    x3t_result_t rc;
    int io_rc;
    int sock_rc;

    /* Direct vtable init_static validation */
    uint64_t tiny_buf[2];
    rc = x3t_transport_tcp_ops.init_static(NULL, sizeof(tiny_buf), NULL);
    CHECK(rc == X3T_ERR_INVALID_ARG);
    rc = x3t_transport_tcp_ops.init_static((x3t_transport_t*)tiny_buf, sizeof(tiny_buf), NULL);
    CHECK(rc == X3T_ERR_NO_MEM);
    printf("    Direct TCP init_static returned X3T_ERR_INVALID_ARG (NULL) and X3T_ERR_NO_MEM (undersized).\n");

    /* Part A: Client EOF closes socket and clears OPEN + CONNECTED flags cleanly */
    x3t_inet_tcp_config_t srv_cfg;
    memset(&srv_cfg, 0, sizeof(srv_cfg));
    srv_cfg.bind_ip   = "127.0.0.1";
    srv_cfg.bind_port = 0;
    srv_cfg.is_server = true;

    x3t_transport_t* srv = NULL;
    rc = x3t_transport_create(&srv, &x3t_transport_tcp_ops, &srv_cfg);
    CHECK(rc == X3T_OK);
    rc = x3t_transport_open(srv);
    CHECK(rc == X3T_OK);

    uint16_t port = 0;
    size_t optlen = sizeof(port);
    rc = x3t_transport_get_opt(srv, X3T_OPT_INET_BIND_PORT, &port, &optlen);
    CHECK(rc == X3T_OK);

    x3t_inet_tcp_config_t cli_cfg;
    memset(&cli_cfg, 0, sizeof(cli_cfg));
    cli_cfg.peer_ip   = "127.0.0.1";
    cli_cfg.peer_port = port;
    cli_cfg.is_server = false;

    x3t_transport_t* cli = NULL;
    rc = x3t_transport_create(&cli, &x3t_transport_tcp_ops, &cli_cfg);
    CHECK(rc == X3T_OK);
    rc = x3t_transport_open(cli);
    CHECK(rc == X3T_OK);

    /* Exchange one message to ensure full connection establishment */
    const char* ping = "Ping";
    x3t_iovec_t ping_iov = { ping, strlen(ping) };
    x3t_tx_msg_t ping_tx;
    memset(&ping_tx, 0, sizeof(ping_tx));
    ping_tx.iov = &ping_iov;
    ping_tx.iov_count = 1;
    io_rc = x3t_transport_send_batch(cli, &ping_tx, 1);
    CHECK(io_rc == 1);

    rc = x3t_transport_poll(srv, 2000);
    CHECK(rc == X3T_OK);
    x3t_rx_msg_t rx;
    memset(&rx, 0, sizeof(rx));
    io_rc = x3t_transport_recv_batch(srv, &rx, 1);
    CHECK(io_rc == 1);
    x3t_transport_release_batch(srv, &rx, 1);

    /* Server gracefully closes connection (sends TCP FIN -> client EOF) */
    rc = x3t_transport_close(srv);
    CHECK(rc == X3T_OK);

    rc = x3t_transport_poll(cli, 2000);
    CHECK(rc == X3T_OK);
    int eof_rc = x3t_transport_recv_batch(cli, &rx, 1);
    CHECK(eof_rc == X3T_ERR_NOT_READY);

    /* Verify client socket was closed and flags cleared */
    uint32_t connected = 1;
    optlen = sizeof(connected);
    rc = x3t_transport_get_opt(cli, X3T_OPT_USE_ONE_DESTINATION, &connected, &optlen);
    CHECK(rc == X3T_OK);
    CHECK(connected == 0);

    uintptr_t sock_handle = 0;
    optlen = sizeof(sock_handle);
    rc = x3t_transport_get_opt(cli, X3T_OPT_INET_SOCKET_HANDLE, &sock_handle, &optlen);
    CHECK(rc == X3T_OK);
#if defined(_WIN32)
    CHECK((SOCKET)sock_handle == INVALID_SOCKET);
#else
    CHECK((int)(intptr_t)sock_handle < 0);
#endif

    /* Subsequent poll/recv must return X3T_ERR_NOT_READY since OPEN flag is cleared */
    rc = x3t_transport_poll(cli, 100);
    CHECK(rc == X3T_ERR_NOT_READY);
    io_rc = x3t_transport_recv_batch(cli, &rx, 1);
    CHECK(io_rc == X3T_ERR_NOT_READY);
    rc = x3t_transport_close(cli);
    CHECK(rc == X3T_OK);
    printf("    Client EOF closed socket, cleared OPEN/CONNECTED flags, and reset cleanly.\n");

    /* Verify client can cleanly reopen to the reopened server */
    rc = x3t_transport_open(srv);
    CHECK(rc == X3T_OK);
    optlen = sizeof(port);
    rc = x3t_transport_get_opt(srv, X3T_OPT_INET_BIND_PORT, &port, &optlen);
    CHECK(rc == X3T_OK);

    x3t_endpoint_t new_peer;
    memset(&new_peer, 0, sizeof(new_peer));
    x3t_endpoint_set_ipv4(&new_peer, htonl(INADDR_LOOPBACK), htons(port));
    rc = x3t_transport_set_opt(cli, X3T_OPT_USE_ONE_DESTINATION, &new_peer, sizeof(new_peer));
    CHECK(rc == X3T_OK);
    rc = x3t_transport_open(cli);
    CHECK(rc == X3T_OK);
    io_rc = x3t_transport_send_batch(cli, &ping_tx, 1);
    CHECK(io_rc == 1);
    rc = x3t_transport_poll(srv, 2000);
    CHECK(rc == X3T_OK);
    io_rc = x3t_transport_recv_batch(srv, &rx, 1);
    CHECK(io_rc == 1);
    CHECK(rx.len == strlen(ping) && memcmp(rx.payload, ping, rx.len) == 0);
    x3t_transport_release_batch(srv, &rx, 1);
    printf("    Client cleanly reopened and exchanged data after EOF reset.\n");

    /* Part B: Server RST handling (abortive close with SO_LINGER {1, 0}) */
    rc = x3t_transport_close(cli);
    CHECK(rc == X3T_OK);
    io_rc = x3t_transport_recv_batch(srv, &rx, 1);
    CHECK(io_rc == X3T_ERR_NOT_READY);

    test_raw_sock_t rst_cli = socket(AF_INET, SOCK_STREAM, 0);
    CHECK(rst_cli != TEST_INVALID_SOCK);
    struct sockaddr_in sa;
    memset(&sa, 0, sizeof(sa));
    sa.sin_family      = AF_INET;
    sa.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    sa.sin_port        = htons(port);
    sock_rc = connect(rst_cli, (struct sockaddr*)&sa, sizeof(sa));
    CHECK(sock_rc == 0);
    rc = x3t_transport_poll(srv, 2000);
    CHECK(rc == X3T_OK);

    struct linger lg;
    lg.l_onoff  = 1;
    lg.l_linger = 0;
    sock_rc = setsockopt(rst_cli, SOL_SOCKET, SO_LINGER, (const char*)&lg, sizeof(lg));
    CHECK(sock_rc == 0);
    test_close_raw_sock(rst_cli);

    rc = x3t_transport_poll(srv, 2000);
    CHECK(rc == X3T_OK);
    int rst_rc = x3t_transport_recv_batch(srv, &rx, 1);
    CHECK(rst_rc == X3T_ERR_IO);
    connected = 1;
    optlen = sizeof(connected);
    rc = x3t_transport_get_opt(srv, X3T_OPT_USE_ONE_DESTINATION, &connected, &optlen);
    CHECK(rc == X3T_OK);
    CHECK(connected == 0);
    printf("    Server RST returned X3T_ERR_IO and reset client socket cleanly.\n");

    /* Part C: Client RST handling (raw server sends abortive RST via SO_LINGER {1, 0}) */
    test_raw_sock_t raw_srv = socket(AF_INET, SOCK_STREAM, 0);
    CHECK(raw_srv != TEST_INVALID_SOCK);
    struct sockaddr_in laddr;
    memset(&laddr, 0, sizeof(laddr));
    laddr.sin_family      = AF_INET;
    laddr.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    laddr.sin_port        = 0;
    sock_rc = bind(raw_srv, (struct sockaddr*)&laddr, sizeof(laddr));
    CHECK(sock_rc == 0);
    sock_rc = listen(raw_srv, 4);
    CHECK(sock_rc == 0);
#if defined(_WIN32)
    int laddr_len = sizeof(laddr);
#else
    socklen_t laddr_len = sizeof(laddr);
#endif
    sock_rc = getsockname(raw_srv, (struct sockaddr*)&laddr, &laddr_len);
    CHECK(sock_rc == 0);

    x3t_endpoint_t raw_peer;
    memset(&raw_peer, 0, sizeof(raw_peer));
    x3t_endpoint_set_ipv4(&raw_peer, htonl(INADDR_LOOPBACK), laddr.sin_port);
    rc = x3t_transport_set_opt(cli, X3T_OPT_USE_ONE_DESTINATION, &raw_peer, sizeof(raw_peer));
    CHECK(rc == X3T_OK);
    rc = x3t_transport_open(cli);
    CHECK(rc == X3T_OK);

    test_raw_sock_t raw_acc = accept(raw_srv, NULL, NULL);
    CHECK(raw_acc != TEST_INVALID_SOCK);
    sock_rc = setsockopt(raw_acc, SOL_SOCKET, SO_LINGER, (const char*)&lg, sizeof(lg));
    CHECK(sock_rc == 0);
    test_close_raw_sock(raw_acc);
    test_close_raw_sock(raw_srv);

    rc = x3t_transport_poll(cli, 2000);
    CHECK(rc == X3T_OK);
    int cli_rst_rc = x3t_transport_recv_batch(cli, &rx, 1);
    CHECK(cli_rst_rc == X3T_ERR_IO);
    connected = 1;
    optlen = sizeof(connected);
    rc = x3t_transport_get_opt(cli, X3T_OPT_USE_ONE_DESTINATION, &connected, &optlen);
    CHECK(rc == X3T_OK);
    CHECK(connected == 0);
    rc = x3t_transport_poll(cli, 100);
    CHECK(rc == X3T_ERR_NOT_READY);
    printf("    Client RST returned X3T_ERR_IO, closed socket, and cleared OPEN/CONNECTED.\n");

    x3t_transport_destroy(cli);
    x3t_transport_destroy(srv);
    printf("    Test 9 PASSED.\n");
}

/* ========================================================================== */
/* Test 10: DoS Hardening (MAX_PER_IP, Slowloris Frame Timeout, Idle Timeout) */
/* ========================================================================== */
static void test_dos_limits_slowloris_and_idle_eviction(void) {
    printf("[10] Testing TCP MAX_PER_IP, Slowloris partial-frame timeout, and idle eviction (H-24)...\n");

    x3t_result_t rc;
    int sock_rc;

    x3t_inet_tcp_config_t srv_cfg;
    memset(&srv_cfg, 0, sizeof(srv_cfg));
    srv_cfg.bind_ip      = "127.0.0.1";
    srv_cfg.bind_port    = 0;
    srv_cfg.is_server    = true;
    srv_cfg.non_blocking = true;
    srv_cfg.initial_mtu  = 4096;

    x3t_transport_t* srv = NULL;
    rc = x3t_transport_create(&srv, &x3t_transport_tcp_ops, &srv_cfg);
    CHECK(rc == X3T_OK);

    uint32_t max_clients = 8;
    rc = x3t_transport_set_opt(srv, X3T_OPT_INET_TCP_MAX_CLIENTS, &max_clients, sizeof(max_clients));
    CHECK(rc == X3T_OK);

    uint32_t max_per_ip = 2;
    rc = x3t_transport_set_opt(srv, X3T_OPT_INET_TCP_MAX_PER_IP, &max_per_ip, sizeof(max_per_ip));
    CHECK(rc == X3T_OK);

    uint32_t frame_to = 120;
    rc = x3t_transport_set_opt(srv, X3T_OPT_INET_TCP_FRAME_TIMEOUT_MS, &frame_to, sizeof(frame_to));
    CHECK(rc == X3T_OK);

    uint32_t idle_to = 600;
    rc = x3t_transport_set_opt(srv, X3T_OPT_INET_TCP_IDLE_TIMEOUT_MS, &idle_to, sizeof(idle_to));
    CHECK(rc == X3T_OK);

    uint32_t got_val = 0;
    size_t optlen = sizeof(got_val);
    rc = x3t_transport_get_opt(srv, X3T_OPT_INET_TCP_MAX_PER_IP, &got_val, &optlen);
    CHECK(rc == X3T_OK && got_val == 2);
    optlen = sizeof(got_val);
    rc = x3t_transport_get_opt(srv, X3T_OPT_INET_TCP_FRAME_TIMEOUT_MS, &got_val, &optlen);
    CHECK(rc == X3T_OK && got_val == 120);
    optlen = sizeof(got_val);
    rc = x3t_transport_get_opt(srv, X3T_OPT_INET_TCP_IDLE_TIMEOUT_MS, &got_val, &optlen);
    CHECK(rc == X3T_OK && got_val == 600);

    rc = x3t_transport_open(srv);
    CHECK(rc == X3T_OK);

    uint16_t port = 0;
    optlen = sizeof(port);
    rc = x3t_transport_get_opt(srv, X3T_OPT_INET_BIND_PORT, &port, &optlen);
    CHECK(rc == X3T_OK && port > 0);

    struct sockaddr_in sa;
    memset(&sa, 0, sizeof(sa));
    sa.sin_family      = AF_INET;
    sa.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    sa.sin_port        = htons(port);

    /* Connect 2 allowed clients from 127.0.0.1 */
    test_raw_sock_t c1 = socket(AF_INET, SOCK_STREAM, 0);
    test_raw_sock_t c2 = socket(AF_INET, SOCK_STREAM, 0);
    CHECK(c1 != TEST_INVALID_SOCK && c2 != TEST_INVALID_SOCK);
    sock_rc = connect(c1, (struct sockaddr*)&sa, sizeof(sa));
    CHECK(sock_rc == 0);
    sock_rc = connect(c2, (struct sockaddr*)&sa, sizeof(sa));
    CHECK(sock_rc == 0);

    /* Drive accept drain until both clients are registered */
    uint32_t cli_cnt = 0;
    x3t_rx_msg_t rx;
    memset(&rx, 0, sizeof(rx));
    for (int i = 0; i < 40 && cli_cnt < 2u; ++i) {
        (void)x3t_transport_poll(srv, 10);
        (void)x3t_transport_recv_batch(srv, &rx, 1);
        optlen = sizeof(cli_cnt);
        rc = x3t_transport_get_opt(srv, X3T_OPT_INET_TCP_CLIENT_COUNT, &cli_cnt, &optlen);
        CHECK(rc == X3T_OK);
    }
    CHECK(cli_cnt == 2u);

    /* 3rd connection from same IP must be rejected by MAX_PER_IP = 2 */
    test_raw_sock_t c3 = socket(AF_INET, SOCK_STREAM, 0);
    CHECK(c3 != TEST_INVALID_SOCK);
    sock_rc = connect(c3, (struct sockaddr*)&sa, sizeof(sa));
    CHECK(sock_rc == 0);

    for (int i = 0; i < 10; ++i) {
        (void)x3t_transport_poll(srv, 10);
        (void)x3t_transport_recv_batch(srv, &rx, 1);
    }
    optlen = sizeof(cli_cnt);
    rc = x3t_transport_get_opt(srv, X3T_OPT_INET_TCP_CLIENT_COUNT, &cli_cnt, &optlen);
    CHECK(rc == X3T_OK && cli_cnt == 2u);
    test_close_raw_sock(c3);
    printf("    MAX_PER_IP=2 kept client_count at 2 and rejected 3rd connection.\n");

    /* Refresh c2's last_activity_ms with a complete valid 0-byte frame right before Slowloris phase */
    uint8_t keepalive_frame[8];
    size_t ka_len = test_append_frame(keepalive_frame, X3T_TCP_MAGIC, 0u, NULL);
    test_send_all(c2, keepalive_frame, ka_len);
    for (int i = 0; i < 20; ++i) {
        (void)x3t_transport_poll(srv, 10);
        int got_ka = x3t_transport_recv_batch(srv, &rx, 1);
        if (got_ka == 1) {
            x3t_transport_release_batch(srv, &rx, 1);
            break;
        }
    }

    /* Slowloris partial-frame drip on c1: send only 4 bytes of 8-byte header */
    uint32_t partial_magic = htonl(X3T_TCP_MAGIC);
    test_send_all(c1, (const uint8_t*)&partial_magic, sizeof(partial_magic));

    /* Pull partial bytes into server rx_rb */
    for (int i = 0; i < 5; ++i) {
        (void)x3t_transport_poll(srv, 10);
        (void)x3t_transport_recv_batch(srv, &rx, 1);
    }

    /* Wait past frame_timeout_ms (120ms) while staying well under idle_timeout_ms (600ms) */
    x3t_thread_sleep_ms(160);
    (void)x3t_transport_poll(srv, 10);
    (void)x3t_transport_recv_batch(srv, &rx, 1);

    optlen = sizeof(cli_cnt);
    rc = x3t_transport_get_opt(srv, X3T_OPT_INET_TCP_CLIENT_COUNT, &cli_cnt, &optlen);
    CHECK(rc == X3T_OK && cli_cnt == 1u);
    printf("    Slowloris client evicted after frame_timeout_ms=120ms (client_count=1).\n");

    /* Wait past idle_timeout_ms (600ms total) so idle c2 is evicted as well */
    x3t_thread_sleep_ms(500);
    (void)x3t_transport_poll(srv, 10);
    (void)x3t_transport_recv_batch(srv, &rx, 1);

    optlen = sizeof(cli_cnt);
    rc = x3t_transport_get_opt(srv, X3T_OPT_INET_TCP_CLIENT_COUNT, &cli_cnt, &optlen);
    CHECK(rc == X3T_OK && cli_cnt == 0u);
    printf("    Idle client evicted after idle_timeout_ms=600ms (client_count=0).\n");

    test_close_raw_sock(c1);
    test_close_raw_sock(c2);
    x3t_transport_destroy(srv);
    printf("    Test 10 PASSED.\n");
}

int main(void) {
    printf("================================================================\n");
    printf("  Running Comprehensive TCP Transport Remediation Test Suite    \n");
    printf("================================================================\n");

    test_ephemeral_port_lifecycle();
    test_options_mutation_and_get_opt();
    test_zero_byte_messages();
    test_payload_overflow_guard();
    test_server_socket_reset_and_reconnect();
    test_async_connect_poll();
    test_pool_exhaustion_preserves_framing();
    test_invalid_magic_and_oversized_mid_batch();
    test_client_eof_rst_and_init_static();
    test_dos_limits_slowloris_and_idle_eviction();

    printf("================================================================\n");
    printf("  All TCP Remediation Tests PASSED Successfully! (10/10)        \n");
    printf("================================================================\n");
    return 0;
}

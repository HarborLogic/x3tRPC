/**
 * @file test_linux_features.c
 * @brief Test Linux-specific high-performance features: SO_REUSEPORT and sendmmsg/recvmmsg batching.
 */

#if defined(__linux__)

#ifndef _GNU_SOURCE
#define _GNU_SOURCE
#endif

#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "transport.h"
#include "inetsockopt.h"
#include "x3t_mempool.h"

#define BATCH_COUNT 32
#define TEST_PORT   9922

#define CHECK(expr)                                                           \
    do {                                                                      \
        if (!(expr)) {                                                        \
            fprintf(stderr, "[FAIL] %s:%d: %s\n", __FILE__, __LINE__, #expr); \
            fflush(stderr);                                                   \
            exit(1);                                                          \
        }                                                                     \
    } while (0)

int main(void) {
    printf("=== Testing Linux High-Load Features (SO_REUSEPORT & recvmmsg/sendmmsg) ===\n");

    x3t_result_t rc;

    /* 1. Test SO_REUSEPORT: Bind two separate listeners to the exact same port */
    printf("[1] Testing SO_REUSEPORT: Binding two server sockets to port %d...\n", TEST_PORT);

    x3t_inet_udp_config_t srv1_cfg = {
        .bind_ip      = "127.0.0.1",
        .bind_port    = TEST_PORT,
        .initial_mtu  = 1472,
        .non_blocking = true
    };
    x3t_transport_t* srv1 = NULL;
    rc = x3t_transport_create(&srv1, &x3t_transport_udp_ops, &srv1_cfg);
    CHECK(rc == X3T_OK);

    uint32_t reuseport = 1;
    rc = x3t_transport_set_opt(srv1, X3T_OPT_INET_REUSEPORT, &reuseport, sizeof(reuseport));
    CHECK(rc == X3T_OK);
    rc = x3t_transport_open(srv1);
    CHECK(rc == X3T_OK);
    printf("    Server 1 bound to port %d with SO_REUSEPORT.\n", TEST_PORT);

    x3t_transport_t* srv2 = NULL;
    rc = x3t_transport_create(&srv2, &x3t_transport_udp_ops, &srv1_cfg);
    CHECK(rc == X3T_OK);
    rc = x3t_transport_set_opt(srv2, X3T_OPT_INET_REUSEPORT, &reuseport, sizeof(reuseport));
    CHECK(rc == X3T_OK);
    rc = x3t_transport_open(srv2);
    CHECK(rc == X3T_OK);
    printf("    Server 2 bound to SAME port %d with SO_REUSEPORT (Kernel RSS load-sharing enabled)!\n", TEST_PORT);

    /* 2. Test sendmmsg / recvmmsg batching */
    printf("[2] Testing sendmmsg / recvmmsg with %d datagrams in a single call...\n", BATCH_COUNT);

    x3t_inet_udp_config_t cli_cfg = {
        .bind_ip      = "127.0.0.1",
        .bind_port    = 0,
        .initial_mtu  = 1472,
        .non_blocking = true
    };
    x3t_transport_t* cli = NULL;
    rc = x3t_transport_create(&cli, &x3t_transport_udp_ops, &cli_cfg);
    CHECK(rc == X3T_OK);

    x3t_endpoint_t dst_ep;
    rc = x3t_string_to_endpoint(&dst_ep, "127.0.0.1:9922");
    CHECK(rc == X3T_OK);
    rc = x3t_transport_set_opt(cli, X3T_OPT_USE_ONE_DESTINATION, &dst_ep, sizeof(dst_ep));
    CHECK(rc == X3T_OK);
    rc = x3t_transport_open(cli);
    CHECK(rc == X3T_OK);

    x3t_tx_msg_t tx_msgs[BATCH_COUNT];
    x3t_iovec_t  iovs[BATCH_COUNT];
    char         payload_bufs[BATCH_COUNT][32];

    for (int i = 0; i < BATCH_COUNT; i++) {
        snprintf(payload_bufs[i], sizeof(payload_bufs[i]), "MmsgPkt-%03d", i);
        iovs[i].iov_base = payload_bufs[i];
        iovs[i].iov_len  = strlen(payload_bufs[i]);
        memset(&tx_msgs[i], 0, sizeof(tx_msgs[i]));
        tx_msgs[i].iov       = &iovs[i];
        tx_msgs[i].iov_count = 1;
    }

    int sent = x3t_transport_send_batch(cli, tx_msgs, BATCH_COUNT);
    printf("    Transmitted %d datagrams via sendmmsg() batch.\n", sent);
    CHECK(sent == BATCH_COUNT);

    /* Poll both servers and collect total received datagrams */
    int total_recvd = 0;
    x3t_rx_msg_t rx_batch[BATCH_COUNT];

    /* Give kernel brief moment to deliver */
    x3t_transport_poll(srv1, 100);
    x3t_transport_poll(srv2, 100);

    int r1 = x3t_transport_recv_batch(srv1, rx_batch, BATCH_COUNT);
    if (r1 > 0) {
        printf("    Server 1 recvmmsg() received %d packets.\n", r1);
        total_recvd += r1;
        x3t_transport_release_batch(srv1, rx_batch, (size_t)r1);
    }

    int r2 = x3t_transport_recv_batch(srv2, rx_batch, BATCH_COUNT);
    if (r2 > 0) {
        printf("    Server 2 recvmmsg() received %d packets.\n", r2);
        total_recvd += r2;
        x3t_transport_release_batch(srv2, rx_batch, (size_t)r2);
    }

    printf("    Total received by both SO_REUSEPORT listeners: %d / %d\n", total_recvd, BATCH_COUNT);
    CHECK(total_recvd == BATCH_COUNT);

    /* Teardown */
    x3t_transport_destroy(cli);
    x3t_transport_destroy(srv1);
    x3t_transport_destroy(srv2);

    printf("=== All Linux High-Load Feature Tests PASSED! ===\n");
    return 0;
}

#else

int main(void) {
    return 0;
}

#endif

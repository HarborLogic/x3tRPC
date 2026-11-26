/**
 * @file test_one_destination.c
 * @brief Unit test verifying X3T_OPT_USE_ONE_DESTINATION option on connected UDP sockets.
 */

#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "transport.h"
#include "inetsockopt.h"

#define TEST_PORT 9895

#define CHECK(expr)                                                           \
    do {                                                                      \
        if (!(expr)) {                                                        \
            fprintf(stderr, "[FAIL] %s:%d: %s\n", __FILE__, __LINE__, #expr); \
            fflush(stderr);                                                   \
            exit(1);                                                          \
        }                                                                     \
    } while (0)

int main(void) {
    printf("=== Testing X3T_OPT_USE_ONE_DESTINATION ===\n");

    x3t_result_t rc;

    /* 1. Setup Server */
    x3t_inet_udp_config_t srv_cfg = {
        .bind_ip      = "127.0.0.1",
        .bind_port    = TEST_PORT,
        .initial_mtu  = 1472,
        .non_blocking = true
    };

    x3t_transport_t* srv = NULL;
    rc = x3t_transport_create(&srv, &x3t_transport_udp_ops, &srv_cfg);
    CHECK(rc == X3T_OK);
    rc = x3t_transport_open(srv);
    CHECK(rc == X3T_OK);
    printf("[1] Server started on 127.0.0.1:%u\n", TEST_PORT);

    /* 2. Setup Client */
    x3t_inet_udp_config_t cli_cfg = {
        .bind_ip      = "127.0.0.1",
        .bind_port    = 0,
        .initial_mtu  = 1472,
        .non_blocking = true
    };

    x3t_transport_t* cli = NULL;
    rc = x3t_transport_create(&cli, &x3t_transport_udp_ops, &cli_cfg);
    CHECK(rc == X3T_OK);

    /* 3. Configure USE_ONE_DESTINATION before open */
    printf("[2] Configuring X3T_OPT_USE_ONE_DESTINATION on client...\n");
    x3t_endpoint_t target_ep;
    rc = x3t_string_to_endpoint(&target_ep, "127.0.0.1:9895");
    CHECK(rc == X3T_OK);

    rc = x3t_transport_set_opt(cli, X3T_OPT_USE_ONE_DESTINATION, &target_ep, sizeof(target_ep));
    CHECK(rc == X3T_OK);

    /* Verify via get_opt */
    x3t_endpoint_t queried_ep;
    size_t optlen = sizeof(queried_ep);
    rc = x3t_transport_get_opt(cli, X3T_OPT_USE_ONE_DESTINATION, &queried_ep, &optlen);
    CHECK(rc == X3T_OK);
    CHECK(queried_ep.type == X3T_EP_IPV4);
    CHECK(queried_ep.addr.ipv4.ip == target_ep.addr.ipv4.ip);
    CHECK(queried_ep.addr.ipv4.port == target_ep.addr.ipv4.port);

    uint32_t is_connected = 0;
    optlen = sizeof(is_connected);
    rc = x3t_transport_get_opt(cli, X3T_OPT_USE_ONE_DESTINATION, &is_connected, &optlen);
    CHECK(rc == X3T_OK);
    CHECK(is_connected == 1);
    printf("    Verified X3T_OPT_USE_ONE_DESTINATION via get_opt: is_connected=%u\n", is_connected);

    /* 4. Open Client */
    rc = x3t_transport_open(cli);
    CHECK(rc == X3T_OK);

    /* 5. Transmit batch WITHOUT setting dst in messages! */
    printf("[3] Sending 3 packets with empty/zeroed dst in tx_msgs...\n");
    x3t_tx_msg_t tx_msgs[3];
    x3t_iovec_t  iovs[3];
    const char* payloads[3] = { "Connected-Msg-1", "Connected-Msg-2", "Connected-Msg-3" };

    for (int i = 0; i < 3; i++) {
        memset(&tx_msgs[i].dst, 0, sizeof(tx_msgs[i].dst)); /* NO destination set! */
        iovs[i].iov_base = payloads[i];
        iovs[i].iov_len  = strlen(payloads[i]);
        tx_msgs[i].iov   = &iovs[i];
        tx_msgs[i].iov_count = 1;
        tx_msgs[i].flags = 0;
    }

    int sent = x3t_transport_send_batch(cli, tx_msgs, 3);
    printf("    Sent: %d packets (expected 3)\n", sent);
    CHECK(sent == 3);

    /* 6. Receive on Server */
    printf("[4] Polling and receiving on server...\n");
    rc = x3t_transport_poll(srv, 1000);
    CHECK(rc == X3T_OK);

    x3t_rx_msg_t rx_msgs[3];
    int recvd = x3t_transport_recv_batch(srv, rx_msgs, 3);
    printf("    Server received: %d packets\n", recvd);
    CHECK(recvd == 3);

    for (int i = 0; i < 3; i++) {
        char buf[64] = { 0 };
        CHECK(rx_msgs[i].len < sizeof(buf));
        memcpy(buf, rx_msgs[i].payload, rx_msgs[i].len);
        printf("    Packet %d: data=\"%s\"\n", i, buf);
        CHECK(strcmp(buf, payloads[i]) == 0);
    }
    x3t_transport_release_batch(srv, rx_msgs, 3);

    /* 7. Test Disabling ONE_DESTINATION */
    printf("[5] Disabling X3T_OPT_USE_ONE_DESTINATION...\n");
    uint32_t disable = 0;
    rc = x3t_transport_set_opt(cli, X3T_OPT_USE_ONE_DESTINATION, &disable, sizeof(disable));
    CHECK(rc == X3T_OK);

    optlen = sizeof(is_connected);
    rc = x3t_transport_get_opt(cli, X3T_OPT_USE_ONE_DESTINATION, &is_connected, &optlen);
    CHECK(rc == X3T_OK);
    CHECK(is_connected == 0);
    printf("    Verified disabled: is_connected=%u\n", is_connected);

    /* 8. Sending without dst must now fail with X3T_ERR_INVALID_ARG */
    printf("[6] Verifying that sending without dst fails after disable...\n");
    int failed_sent = x3t_transport_send_batch(cli, tx_msgs, 1);
    CHECK(failed_sent == X3T_ERR_INVALID_ARG);
    printf("    Expected error received: %d\n", failed_sent);

    /* Clean up */
    x3t_transport_destroy(cli);
    x3t_transport_destroy(srv);

    printf("=== All tests for X3T_OPT_USE_ONE_DESTINATION PASSED! ===\n");
    return 0;
}

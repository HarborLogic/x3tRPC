/**
 * @file client.c
 * @brief Example UDP client demonstrating vectorized batch transmission and reply reception.
 */

#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "transport.h"
#include "inetsockopt.h"

#if defined(_WIN32)
  #define WIN32_LEAN_AND_MEAN
  #include <windows.h>
  #include <winsock2.h>
  #include <ws2tcpip.h>
#else
  #include <arpa/inet.h>
#endif

#define SERVER_PORT 9876
#define CLIENT_BATCH_SIZE 4

int main(int argc, char* argv[]) {
    uint16_t target_port = SERVER_PORT;
    const char* target_ip = "127.0.0.1";

    if (argc > 1)
        target_port = (uint16_t)atoi(argv[1]);

    printf("=== x3tRPC Transport Client ===\n");
    printf("Target server: %s:%u\n", target_ip, target_port);

    x3t_inet_udp_config_t cfg = {
        .bind_ip      = "127.0.0.1",
        .bind_port    = 0, /* Ephemeral client port */
        .initial_mtu  = 1472,
        .non_blocking = true
    };

    x3t_transport_t* cli = NULL;
    x3t_result_t res = x3t_transport_create(&cli, &x3t_transport_udp_ops, &cfg);
    if (res != X3T_OK) {
        fprintf(stderr, "Failed to create client transport: %d\n", res);
        return 1;
    }

    res = x3t_transport_open(cli);
    if (res != X3T_OK) {
        fprintf(stderr, "Failed to open client transport: %d\n", res);
        x3t_transport_destroy(cli);
        return 1;
    }

    /* Target server address parsed from string */
    char target_str[64];
    snprintf(target_str, sizeof(target_str), "%s:%u", target_ip, target_port);

    x3t_endpoint_t server_ep;
    if (x3t_string_to_endpoint(&server_ep, target_str) != X3T_OK) {
        fprintf(stderr, "Failed to parse target endpoint: %s\n", target_str);
        x3t_transport_destroy(cli);
        return 1;
    }

    /* Prepare a batch of messages with scatter-gather (Header + Payload) */
    printf("Preparing batch of %d packets with scatter-gather chunks...\n", CLIENT_BATCH_SIZE);

    x3t_tx_msg_t tx_msgs[CLIENT_BATCH_SIZE];
    x3t_iovec_t  iovs[CLIENT_BATCH_SIZE][2];

    const char* headers[CLIENT_BATCH_SIZE] = {
        "[RPC_REQ id=101 method=ping]",
        "[RPC_REQ id=102 method=getUser]",
        "[RPC_REQ id=103 method=sendTelemetry]",
        "[RPC_REQ id=104 method=shutdown]"
    };

    const char* bodies[CLIENT_BATCH_SIZE] = {
        "{\"timestamp\": 1700000000}",
        "{\"user_id\": 42}",
        "{\"temp\": 24.5, \"volt\": 3.3}",
        "{\"graceful\": true}"
    };

    for (int i = 0; i < CLIENT_BATCH_SIZE; i++) {
        iovs[i][0].iov_base = headers[i];
        iovs[i][0].iov_len  = strlen(headers[i]);

        iovs[i][1].iov_base = bodies[i];
        iovs[i][1].iov_len  = strlen(bodies[i]);

        tx_msgs[i].dst       = server_ep;
        tx_msgs[i].iov       = iovs[i];
        tx_msgs[i].iov_count = 2;
        tx_msgs[i].flags     = 0;
    }

    /* Send batch directly to OS kernel */
    int sent = x3t_transport_send_batch(cli, tx_msgs, CLIENT_BATCH_SIZE);
    printf("Sent %d of %d packets in a single batch call.\n", sent, CLIENT_BATCH_SIZE);

    if (sent <= 0) {
        fprintf(stderr, "Failed to send batch: %d\n", sent);
        x3t_transport_destroy(cli);
        return 1;
    }

    /* Poll and receive replies until all are received or timeout */
    printf("Waiting for server ACK responses...\n");
    x3t_rx_msg_t rx_msgs[CLIENT_BATCH_SIZE];
    int total_recvd = 0;

    while (total_recvd < sent) {
        res = x3t_transport_poll(cli, 1000);
        if (res == X3T_ERR_WOULD_BLOCK) {
            printf("Timeout waiting for more replies.\n");
            break;
        }
        if (res != X3T_OK) {
            fprintf(stderr, "Poll failed: %d\n", res);
            break;
        }

        int recvd = x3t_transport_recv_batch(cli, &rx_msgs[total_recvd], (size_t)(CLIENT_BATCH_SIZE - total_recvd));
        if (recvd <= 0)
            break;

        for (int i = 0; i < recvd; i++) {
            int idx = total_recvd + i;
            printf("  [%d] Reply: \"%.*s\" (len=%zu)\n",
                   idx, (int)rx_msgs[idx].len, (const char*)rx_msgs[idx].payload, rx_msgs[idx].len);
        }

        total_recvd += recvd;
    }

    printf("Total received %d of %d expected replies.\n", total_recvd, sent);

    /* Release receive buffers */
    x3t_transport_release_batch(cli, rx_msgs, (size_t)total_recvd);

    printf("Client finished successfully.\n");
    x3t_transport_destroy(cli);
    return 0;
}

/**
 * @file server.c
 * @brief Example UDP server demonstrating batched reception and reply using x3tRPC transport API.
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
#define MAX_BATCH   16

int main(int argc, char* argv[]) {
    uint16_t port = SERVER_PORT;
    if (argc > 1)
        port = (uint16_t)atoi(argv[1]);

    printf("=== x3tRPC Transport Server ===\n");
    printf("Starting UDP server on 127.0.0.1:%u...\n", port);

    x3t_inet_udp_config_t cfg = {
        .bind_ip      = "127.0.0.1",
        .bind_port    = port,
        .initial_mtu  = 1472,
        .non_blocking = true
    };

    x3t_transport_t* srv = NULL;
    x3t_result_t res = x3t_transport_create(&srv, &x3t_transport_udp_ops, &cfg);
    if (res != X3T_OK) {
        fprintf(stderr, "Failed to create transport: %d\n", res);
        return 1;
    }

    res = x3t_transport_open(srv);
    if (res != X3T_OK) {
        fprintf(stderr, "Failed to open transport: %d\n", res);
        x3t_transport_destroy(srv);
        return 1;
    }

    uint16_t actual_port = 0;
    size_t opt_len = sizeof(actual_port);
    x3t_transport_get_opt(srv, X3T_OPT_INET_BIND_PORT, &actual_port, &opt_len);
    printf("Server bound and listening on 127.0.0.1:%u\n", actual_port);
    printf("Waiting for batches (timeout 10s)...\n");

    x3t_rx_msg_t rx_msgs[MAX_BATCH];
    x3t_tx_msg_t tx_msgs[MAX_BATCH];
    x3t_iovec_t  iovs[MAX_BATCH];
    char         ack_buffers[MAX_BATCH][64];

    int total_packets_processed = 0;
    int max_cycles = 10;

    while (max_cycles-- > 0) {
        res = x3t_transport_poll(srv, 2000);
        if (res == X3T_ERR_WOULD_BLOCK) {
            printf("Polling timeout (no incoming packets)...\n");
            continue;
        }
        if (res != X3T_OK) {
            fprintf(stderr, "Poll error: %d\n", res);
            break;
        }

        int recvd = x3t_transport_recv_batch(srv, rx_msgs, MAX_BATCH);
        if (recvd <= 0)
            continue;

        printf("Received batch of %d packet(s):\n", recvd);

        /* Process packets and prepare batched ACK replies */
        for (int i = 0; i < recvd; i++) {
            char sender_str[64] = {0};
            x3t_endpoint_to_string(sender_str, sizeof(sender_str), &rx_msgs[i].src);

            printf("  [%d] From %s, len=%zu, data=\"%.*s\"\n",
                   i, sender_str,
                   rx_msgs[i].len,
                   (int)rx_msgs[i].len,
                   (const char*)rx_msgs[i].payload);

            /* Prepare ACK */
            snprintf(ack_buffers[i], sizeof(ack_buffers[i]), "ACK: Packet #%d received", total_packets_processed + i);
            iovs[i].iov_base = ack_buffers[i];
            iovs[i].iov_len  = strlen(ack_buffers[i]);

            tx_msgs[i].dst       = rx_msgs[i].src;
            tx_msgs[i].iov       = &iovs[i];
            tx_msgs[i].iov_count = 1;
            tx_msgs[i].flags     = 0;
        }

        /* Send batched ACK reply */
        int sent = x3t_transport_send_batch(srv, tx_msgs, (size_t)recvd);
        printf("Sent batch of %d ACK packet(s)\n", sent);

        total_packets_processed += recvd;

        /* Release driver-allocated receive buffers */
        x3t_transport_release_batch(srv, rx_msgs, (size_t)recvd);

        /* Exit when we processed all expected client packets */
        if (total_packets_processed >= 4)
            break;
    }

    printf("Server shutting down. Total packets processed: %d\n", total_packets_processed);
    x3t_transport_destroy(srv);
    return 0;
}

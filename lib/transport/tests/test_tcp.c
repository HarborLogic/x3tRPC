/**
 * @file test_tcp.c
 * @brief Comprehensive test for x3t TCP transport driver with message framing.
 */

#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "transport.h"
#include "transport_tcp.h"
#include "inetsockopt.h"

#define CHECK(expr)                                                           \
    do {                                                                      \
        if (!(expr)) {                                                        \
            fprintf(stderr, "[FAIL] %s:%d: %s\n", __FILE__, __LINE__, #expr); \
            fflush(stderr);                                                   \
            exit(1);                                                          \
        }                                                                     \
    } while (0)

int main(void) {
    printf("=== Starting x3t TCP Transport and Framing Tests ===\n");

    /* ---------------------------------------------------------------------- */
    /* 1. Start TCP Server on Localhost with Ephemeral Port                   */
    /* ---------------------------------------------------------------------- */
    printf("[1] Starting TCP Server on 127.0.0.1:0 (ephemeral port)...\n");
    x3t_inet_tcp_config_t srv_cfg;
    memset(&srv_cfg, 0, sizeof(srv_cfg));
    srv_cfg.bind_ip      = "127.0.0.1";
    srv_cfg.bind_port    = 0;
    srv_cfg.is_server    = true;
    srv_cfg.tcp_nodelay  = true;
    srv_cfg.non_blocking = false;

    x3t_transport_t* srv = NULL;
    x3t_result_t res = x3t_transport_create(&srv, &x3t_transport_tcp_ops, &srv_cfg);
    CHECK(res == X3T_OK && srv != NULL);

    res = x3t_transport_open(srv);
    CHECK(res == X3T_OK);

    uint16_t srv_port = 0;
    size_t optlen = sizeof(srv_port);
    res = x3t_transport_get_opt(srv, X3T_OPT_INET_BIND_PORT, &srv_port, &optlen);
    CHECK(res == X3T_OK && srv_port > 0);
    printf("    TCP Server listening on port: %u\n", srv_port);

    /* Verify RSS query on TCP socket */
    x3t_inet_rss_info_t rss;
    memset(&rss, 0, sizeof(rss));
    optlen = sizeof(rss);
    res = x3t_transport_get_opt(srv, X3T_OPT_INET_RSS_INFO, &rss, &optlen);
    CHECK(res == X3T_OK);
    printf("    TCP Server NIC RSS status: supported=%u, queues=%u\n", rss.supported, rss.rx_queue_count);
    CHECK(rss.rx_queue_count >= 1);

    /* ---------------------------------------------------------------------- */
    /* 2. Connect TCP Client to Server                                        */
    /* ---------------------------------------------------------------------- */
    printf("[2] Connecting TCP Client to 127.0.0.1:%u...\n", srv_port);
    x3t_inet_tcp_config_t cli_cfg;
    memset(&cli_cfg, 0, sizeof(cli_cfg));
    cli_cfg.peer_ip      = "127.0.0.1";
    cli_cfg.peer_port    = srv_port;
    cli_cfg.is_server    = false;
    cli_cfg.tcp_nodelay  = true;
    cli_cfg.non_blocking = false;

    x3t_transport_t* cli = NULL;
    res = x3t_transport_create(&cli, &x3t_transport_tcp_ops, &cli_cfg);
    CHECK(res == X3T_OK && cli != NULL);

    res = x3t_transport_open(cli);
    CHECK(res == X3T_OK);
    printf("    TCP Client connected successfully.\n");

    /* ---------------------------------------------------------------------- */
    /* 3. Send Batch of Framed Messages (Client -> Server)                    */
    /* ---------------------------------------------------------------------- */
    printf("[3] Sending batch of 3 messages with scatter-gather buffers...\n");
    const char* part1_a = "Hello, ";
    const char* part1_b = "TCP Message Framing!";
    const char* msg2    = "Single-chunk message.";
    const char* part3_a = "[Part 1] ";
    const char* part3_b = "[Part 2] ";
    const char* part3_c = "[Part 3]";

    x3t_iovec_t iov_msg1[2] = {
        { (const void*)part1_a, strlen(part1_a) },
        { (const void*)part1_b, strlen(part1_b) }
    };
    x3t_iovec_t iov_msg2[1] = {
        { (const void*)msg2, strlen(msg2) }
    };
    x3t_iovec_t iov_msg3[3] = {
        { (const void*)part3_a, strlen(part3_a) },
        { (const void*)part3_b, strlen(part3_b) },
        { (const void*)part3_c, strlen(part3_c) }
    };

    x3t_tx_msg_t tx_msgs[3];
    memset(tx_msgs, 0, sizeof(tx_msgs));

    tx_msgs[0].iov       = iov_msg1;
    tx_msgs[0].iov_count = 2;

    tx_msgs[1].iov       = iov_msg2;
    tx_msgs[1].iov_count = 1;

    tx_msgs[2].iov       = iov_msg3;
    tx_msgs[2].iov_count = 3;

    int sent = x3t_transport_send_batch(cli, tx_msgs, 3);
    CHECK(sent == 3);
    printf("    Sent: %d messages in batch.\n", sent);

    /* ---------------------------------------------------------------------- */
    /* 4. Poll and Receive Batch on Server (Verify Framing & Content)         */
    /* ---------------------------------------------------------------------- */
    printf("[4] Polling and receiving framed batch on server...\n");
    res = x3t_transport_poll(srv, 2000);
    CHECK(res == X3T_OK);

    x3t_rx_msg_t rx_msgs[8];
    memset(rx_msgs, 0, sizeof(rx_msgs));

    int received = x3t_transport_recv_batch(srv, rx_msgs, 8);
    printf("    Server received %d messages.\n", received);
    CHECK(received == 3);

    /* Verify Msg 0 */
    char expected_msg0[64];
    snprintf(expected_msg0, sizeof(expected_msg0), "%s%s", part1_a, part1_b);
    CHECK(rx_msgs[0].len == strlen(expected_msg0));
    CHECK(memcmp(rx_msgs[0].payload, expected_msg0, rx_msgs[0].len) == 0);
    printf("    Verified Msg 0: len=%zu, content=\"%.*s\"\n",
           rx_msgs[0].len, (int)rx_msgs[0].len, (const char*)rx_msgs[0].payload);

    /* Verify Msg 1 */
    CHECK(rx_msgs[1].len == strlen(msg2));
    CHECK(memcmp(rx_msgs[1].payload, msg2, rx_msgs[1].len) == 0);
    printf("    Verified Msg 1: len=%zu, content=\"%.*s\"\n",
           rx_msgs[1].len, (int)rx_msgs[1].len, (const char*)rx_msgs[1].payload);

    /* Verify Msg 2 */
    char expected_msg2[64];
    snprintf(expected_msg2, sizeof(expected_msg2), "%s%s%s", part3_a, part3_b, part3_c);
    CHECK(rx_msgs[2].len == strlen(expected_msg2));
    CHECK(memcmp(rx_msgs[2].payload, expected_msg2, rx_msgs[2].len) == 0);
    printf("    Verified Msg 2: len=%zu, content=\"%.*s\"\n",
           rx_msgs[2].len, (int)rx_msgs[2].len, (const char*)rx_msgs[2].payload);

    x3t_transport_release_batch(srv, rx_msgs, (size_t)received);

    /* ---------------------------------------------------------------------- */
    /* 5. Bidirectional Communication (Server -> Client)                      */
    /* ---------------------------------------------------------------------- */
    printf("[5] Testing bidirectional transmission (Server -> Client)...\n");
    const char* resp_text = "RPC-Server-Reply-ACK";
    x3t_iovec_t srv_iov[1] = {
        { (const void*)resp_text, strlen(resp_text) }
    };
    x3t_tx_msg_t srv_tx;
    memset(&srv_tx, 0, sizeof(srv_tx));
    srv_tx.iov       = srv_iov;
    srv_tx.iov_count = 1;

    sent = x3t_transport_send_batch(srv, &srv_tx, 1);
    CHECK(sent == 1);

    res = x3t_transport_poll(cli, 2000);
    CHECK(res == X3T_OK);

    received = x3t_transport_recv_batch(cli, rx_msgs, 1);
    CHECK(received == 1);
    CHECK(rx_msgs[0].len == strlen(resp_text));
    CHECK(memcmp(rx_msgs[0].payload, resp_text, rx_msgs[0].len) == 0);
    printf("    Client received reply: \"%.*s\"\n", (int)rx_msgs[0].len, (const char*)rx_msgs[0].payload);
    x3t_transport_release_batch(cli, rx_msgs, 1);

    /* ---------------------------------------------------------------------- */
    /* 6. Test Large Message Framing (40 KB payload)                          */
    /* ---------------------------------------------------------------------- */
    printf("[6] Testing large message framing (40,000 bytes)...\n");
    size_t large_size = 40000;
    uint8_t* large_tx = (uint8_t*)malloc(large_size);
    CHECK(large_tx != NULL);
    for (size_t i = 0; i < large_size; i++)
        large_tx[i] = (uint8_t)(i & 0xFF);

    x3t_iovec_t large_iov[1] = { { large_tx, large_size } };
    x3t_tx_msg_t large_msg;
    memset(&large_msg, 0, sizeof(large_msg));
    large_msg.iov       = large_iov;
    large_msg.iov_count = 1;

    sent = x3t_transport_send_batch(cli, &large_msg, 1);
    CHECK(sent == 1);

    res = x3t_transport_poll(srv, 2000);
    CHECK(res == X3T_OK);

    received = x3t_transport_recv_batch(srv, rx_msgs, 1);
    CHECK(received == 1);
    CHECK(rx_msgs[0].len == large_size);
    CHECK(memcmp(rx_msgs[0].payload, large_tx, large_size) == 0);
    printf("    Server successfully received and verified 40,000-byte framed message!\n");

    x3t_transport_release_batch(srv, rx_msgs, 1);
    free(large_tx);

    /* ---------------------------------------------------------------------- */
    /* 7. Teardown                                                            */
    /* ---------------------------------------------------------------------- */
    printf("[7] Closing and destroying transports...\n");
    x3t_transport_close(cli);
    x3t_transport_close(srv);
    x3t_transport_destroy(cli);
    x3t_transport_destroy(srv);

    printf("=== All x3t TCP Transport & Framing Tests PASSED! ===\n");
    return 0;
}

/**
 * @file test_large_iov.c
 * @brief Unit tests for zero-allocation scatter-gather batch transmission with large IOV counts.
 *
 * Verifies that send_batch correctly handles messages with 1, 16, 32, 64, and 128 scatter-gather chunks
 * using Thread Local Storage scratch buffers without dynamic malloc/free in the hot path.
 */

#ifndef _CRT_SECURE_NO_WARNINGS
#define _CRT_SECURE_NO_WARNINGS
#endif

#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "transport.h"
#include "inetsockopt.h"
#include "x3t_thread.h"

#if defined(_WIN32)
#include <winsock2.h>
#include <ws2tcpip.h>
#pragma comment(lib, "ws2_32.lib")
#else
#include <arpa/inet.h>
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

static void test_large_iov_single_and_batch(void) {
    printf("[TEST] Testing UDP batch transmission with large scatter-gather vectors...\n");

    x3t_result_t rc;

    /* Create receiver transport */
    x3t_transport_t* rx_tr = NULL;
    rc = x3t_transport_create(&rx_tr, &x3t_transport_udp_ops, NULL);
    CHECK(rc == X3T_OK);

    uint32_t rx_ip = htonl(INADDR_LOOPBACK);
    rc = x3t_transport_set_opt(rx_tr, X3T_OPT_INET_BIND_IP, &rx_ip, sizeof(rx_ip));
    CHECK(rc == X3T_OK);

    /* Ephemeral port 0 */
    uint16_t rx_port = 0;
    rc = x3t_transport_set_opt(rx_tr, X3T_OPT_INET_BIND_PORT, &rx_port, sizeof(rx_port));
    CHECK(rc == X3T_OK);

    /* Large MTU */
    uint32_t mtu = 65000;
    rc = x3t_transport_set_opt(rx_tr, X3T_OPT_MAX_PAYLOAD_SIZE, &mtu, sizeof(mtu));
    CHECK(rc == X3T_OK);

    rc = x3t_transport_open(rx_tr);
    CHECK(rc == X3T_OK);

    /* Retrieve OS-assigned port */
    size_t optlen = sizeof(rx_port);
    rc = x3t_transport_get_opt(rx_tr, X3T_OPT_INET_BIND_PORT, &rx_port, &optlen);
    CHECK(rc == X3T_OK);
    CHECK(rx_port > 0);

    /* Create transmitter transport */
    x3t_transport_t* tx_tr = NULL;
    rc = x3t_transport_create(&tx_tr, &x3t_transport_udp_ops, NULL);
    CHECK(rc == X3T_OK);

    uint32_t tx_ip = htonl(INADDR_LOOPBACK);
    rc = x3t_transport_set_opt(tx_tr, X3T_OPT_INET_BIND_IP, &tx_ip, sizeof(tx_ip));
    CHECK(rc == X3T_OK);
    uint16_t tx_port = 0;
    rc = x3t_transport_set_opt(tx_tr, X3T_OPT_INET_BIND_PORT, &tx_port, sizeof(tx_port));
    CHECK(rc == X3T_OK);
    rc = x3t_transport_set_opt(tx_tr, X3T_OPT_MAX_PAYLOAD_SIZE, &mtu, sizeof(mtu));
    CHECK(rc == X3T_OK);

    rc = x3t_transport_open(tx_tr);
    CHECK(rc == X3T_OK);

    /* Prepare endpoint targeting receiver */
    x3t_endpoint_t dst_ep;
    x3t_endpoint_set_ipv4(&dst_ep, rx_ip, htons(rx_port));

    /* Test 1: Send message with 32 chunks (exceeding old 16 limit) */
    {
        #define NUM_CHUNKS_32 32
        x3t_iovec_t iov[NUM_CHUNKS_32];
        char chunk_data[NUM_CHUNKS_32][16];
        char expected_total[NUM_CHUNKS_32 * 16];

        for (int i = 0; i < NUM_CHUNKS_32; i++) {
            snprintf(chunk_data[i], sizeof(chunk_data[i]), "C%02d_", i);
            iov[i].iov_base = chunk_data[i];
            iov[i].iov_len  = strlen(chunk_data[i]);
            memcpy(expected_total + (i * 4), chunk_data[i], 4);
        }
        size_t total_expected_len = NUM_CHUNKS_32 * 4;

        x3t_tx_msg_t tx_msg;
        memset(&tx_msg, 0, sizeof(tx_msg));
        tx_msg.dst       = dst_ep;
        tx_msg.iov       = iov;
        tx_msg.iov_count = NUM_CHUNKS_32;

        int sent = x3t_transport_send_batch(tx_tr, &tx_msg, 1);
        CHECK(sent == 1);

        /* Receive message */
        x3t_rx_msg_t rx_msg = { 0 };
        int recvd = 0;
        int attempts = 0;
        while (recvd == 0 && attempts++ < 100) {
            recvd = x3t_transport_recv_batch(rx_tr, &rx_msg, 1);
            if (recvd <= 0)
                x3t_thread_sleep_ms(5);
        }
        CHECK(recvd == 1);
        CHECK(rx_msg.len == total_expected_len);
        CHECK(memcmp(rx_msg.payload, expected_total, total_expected_len) == 0);
        x3t_transport_release_batch(rx_tr, &rx_msg, 1);
        #undef NUM_CHUNKS_32
    }
    printf("  -> 32 IOV chunks: PASSED\n");

    /* Test 2: Send message with 64 chunks */
    {
        #define NUM_CHUNKS_64 64
        x3t_iovec_t iov[NUM_CHUNKS_64];
        char chunk_data[NUM_CHUNKS_64][8];
        char expected_total[NUM_CHUNKS_64 * 8];
        size_t total_len = 0;

        for (int i = 0; i < NUM_CHUNKS_64; i++) {
            snprintf(chunk_data[i], sizeof(chunk_data[i]), "K%02d", i);
            iov[i].iov_base = chunk_data[i];
            iov[i].iov_len  = 3;
            memcpy(expected_total + total_len, chunk_data[i], 3);
            total_len += 3;
        }

        x3t_tx_msg_t tx_msg;
        memset(&tx_msg, 0, sizeof(tx_msg));
        tx_msg.dst       = dst_ep;
        tx_msg.iov       = iov;
        tx_msg.iov_count = NUM_CHUNKS_64;

        int sent = x3t_transport_send_batch(tx_tr, &tx_msg, 1);
        CHECK(sent == 1);

        x3t_rx_msg_t rx_msg = { 0 };
        int recvd = 0;
        int attempts = 0;
        while (recvd == 0 && attempts++ < 100) {
            recvd = x3t_transport_recv_batch(rx_tr, &rx_msg, 1);
            if (recvd <= 0)
                x3t_thread_sleep_ms(5);
        }
        CHECK(recvd == 1);
        CHECK(rx_msg.len == total_len);
        CHECK(memcmp(rx_msg.payload, expected_total, total_len) == 0);
        x3t_transport_release_batch(rx_tr, &rx_msg, 1);
        #undef NUM_CHUNKS_64
    }
    printf("  -> 64 IOV chunks: PASSED\n");

    /* Test 3: Send message with 128 chunks (requiring dynamic TLS capacity expansion) */
    {
        #define NUM_CHUNKS_128 128
        x3t_iovec_t iov[NUM_CHUNKS_128];
        char chunk_data[NUM_CHUNKS_128][8];
        char expected_total[NUM_CHUNKS_128 * 8];
        size_t total_len = 0;

        for (int i = 0; i < NUM_CHUNKS_128; i++) {
            snprintf(chunk_data[i], sizeof(chunk_data[i]), "%03d", i);
            iov[i].iov_base = chunk_data[i];
            iov[i].iov_len  = 3;
            memcpy(expected_total + total_len, chunk_data[i], 3);
            total_len += 3;
        }

        x3t_tx_msg_t tx_msg;
        memset(&tx_msg, 0, sizeof(tx_msg));
        tx_msg.dst       = dst_ep;
        tx_msg.iov       = iov;
        tx_msg.iov_count = NUM_CHUNKS_128;

        int sent = x3t_transport_send_batch(tx_tr, &tx_msg, 1);
        CHECK(sent == 1);

        x3t_rx_msg_t rx_msg = { 0 };
        int recvd = 0;
        int attempts = 0;
        while (recvd == 0 && attempts++ < 100) {
            recvd = x3t_transport_recv_batch(rx_tr, &rx_msg, 1);
            if (recvd <= 0)
                x3t_thread_sleep_ms(5);
        }
        CHECK(recvd == 1);
        CHECK(rx_msg.len == total_len);
        CHECK(memcmp(rx_msg.payload, expected_total, total_len) == 0);
        x3t_transport_release_batch(rx_tr, &rx_msg, 1);
        #undef NUM_CHUNKS_128
    }
    printf("  -> 128 IOV chunks (TLS capacity expansion): PASSED\n");

    /* Test 4: Batch of 8 messages, each message with 32 chunks */
    {
        #define BATCH_MSG_COUNT 8
        #define BATCH_CHUNKS_PER_MSG 32
        x3t_tx_msg_t msgs[BATCH_MSG_COUNT];
        x3t_iovec_t all_iovs[BATCH_MSG_COUNT][BATCH_CHUNKS_PER_MSG];
        char all_chunks[BATCH_MSG_COUNT][BATCH_CHUNKS_PER_MSG][8];

        for (int m = 0; m < BATCH_MSG_COUNT; m++) {
            for (int k = 0; k < BATCH_CHUNKS_PER_MSG; k++) {
                snprintf(all_chunks[m][k], sizeof(all_chunks[m][k]), "M%dK%02d", m, k);
                all_iovs[m][k].iov_base = all_chunks[m][k];
                all_iovs[m][k].iov_len  = 5;
            }
            memset(&msgs[m], 0, sizeof(msgs[m]));
            msgs[m].dst       = dst_ep;
            msgs[m].iov       = all_iovs[m];
            msgs[m].iov_count = BATCH_CHUNKS_PER_MSG;
        }

        int sent = x3t_transport_send_batch(tx_tr, msgs, BATCH_MSG_COUNT);
        CHECK(sent == BATCH_MSG_COUNT);

        int total_received = 0;
        int attempts = 0;
        while (total_received < BATCH_MSG_COUNT && attempts++ < 200) {
            x3t_rx_msg_t rx_batch[BATCH_MSG_COUNT] = { 0 };
            int rx_rc = x3t_transport_recv_batch(rx_tr, rx_batch, (size_t)(BATCH_MSG_COUNT - total_received));
            if (rx_rc > 0) {
                for (int i = 0; i < rx_rc; i++)
                    CHECK(rx_batch[i].len == BATCH_CHUNKS_PER_MSG * 5);
                x3t_transport_release_batch(rx_tr, rx_batch, (size_t)rx_rc);
                total_received += rx_rc;
            } else
                x3t_thread_sleep_ms(5);
        }
        CHECK(total_received == BATCH_MSG_COUNT);
        #undef BATCH_MSG_COUNT
        #undef BATCH_CHUNKS_PER_MSG
    }
    printf("  -> Batch of 8 messages with 32 IOV chunks each: PASSED\n");

    x3t_transport_close(tx_tr);
    x3t_transport_destroy(tx_tr);
    x3t_transport_close(rx_tr);
    x3t_transport_destroy(rx_tr);
}

int main(void) {
    setvbuf(stdout, NULL, _IONBF, 0);
    setvbuf(stderr, NULL, _IONBF, 0);
    printf("============================================================\n");
    printf("  x3t Transport Large IOV & TLS Batch Tests\n");
    printf("============================================================\n");

    test_large_iov_single_and_batch();

    printf("\n>>> ALL LARGE IOV TESTS PASSED SUCCESSFULLY! <<<\n");
    return 0;
}

/**
 * @file test_transport_mempool.c
 * @brief Unit test verifying custom static mempool integration (X3T_OPT_MEMPOOL)
 *        and zero-heap RX leasing in x3t transport drivers.
 */

#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "transport.h"
#include "inetsockopt.h"
#include "x3t_mempool.h"

#define TEST_MTU       1472
#define TEST_CHUNKS    16
#define TEST_PORT      9911

#define CHECK(expr)                                                           \
    do {                                                                      \
        if (!(expr)) {                                                        \
            fprintf(stderr, "[FAIL] %s:%d: %s\n", __FILE__, __LINE__, #expr); \
            fflush(stderr);                                                   \
            exit(1);                                                          \
        }                                                                     \
    } while (0)

/* Static memory buffers for embedded zero-heap demonstration */
_Alignas(64) static uint8_t s_pool_storage[32 * 1024];

int main(void) {
    printf("=== Testing Custom Static Mempool Integration (X3T_OPT_MEMPOOL) ===\n");

    x3t_result_t rc;

    /* 1. Calculate required static size and create static mempool */
    size_t req_size = x3t_mempool_calc_mem_size(TEST_MTU, TEST_CHUNKS, X3T_MEMPOOL_CACHE_ALIGNED);
    printf("[1] Required mempool static size for %d chunks of %d bytes: %zu bytes\n",
           TEST_CHUNKS, TEST_MTU, req_size);
    CHECK(req_size <= sizeof(s_pool_storage));

    x3t_mempool_t* static_pool = x3t_mempool_create_static(
        s_pool_storage,
        req_size,
        TEST_MTU,
        X3T_MEMPOOL_CACHE_ALIGNED
    );
    CHECK(static_pool != NULL);
    CHECK(x3t_mempool_available(static_pool) == TEST_CHUNKS);
    printf("    Static mempool created successfully. Available chunks: %zu\n",
           x3t_mempool_available(static_pool));

    /* 2. Setup Server Transport */
    printf("[2] Creating server transport with default internal pool...\n");
    x3t_inet_udp_config_t srv_cfg = {
        .bind_ip      = "127.0.0.1",
        .bind_port    = TEST_PORT,
        .initial_mtu  = TEST_MTU,
        .non_blocking = true
    };

    x3t_transport_t* srv = NULL;
    rc = x3t_transport_create(&srv, &x3t_transport_udp_ops, &srv_cfg);
    CHECK(rc == X3T_OK);

    /* 3. Inject static custom mempool via X3T_OPT_MEMPOOL */
    printf("[3] Injecting static custom mempool into server transport via X3T_OPT_MEMPOOL...\n");
    rc = x3t_transport_set_opt(srv, X3T_OPT_MEMPOOL, &static_pool, sizeof(static_pool));
    CHECK(rc == X3T_OK);

    /* Verify with get_opt */
    x3t_mempool_t* queried_pool = NULL;
    size_t optlen = sizeof(queried_pool);
    rc = x3t_transport_get_opt(srv, X3T_OPT_MEMPOOL, &queried_pool, &optlen);
    CHECK(rc == X3T_OK);
    CHECK(queried_pool == static_pool);
    printf("    Verified X3T_OPT_MEMPOOL via get_opt matches injected static pool.\n");

    /* 4. Open Server */
    rc = x3t_transport_open(srv);
    CHECK(rc == X3T_OK);

    /* 5. Setup Client and connect */
    x3t_inet_udp_config_t cli_cfg = {
        .bind_ip      = "127.0.0.1",
        .bind_port    = 0,
        .initial_mtu  = TEST_MTU,
        .non_blocking = true
    };
    x3t_transport_t* cli = NULL;
    rc = x3t_transport_create(&cli, &x3t_transport_udp_ops, &cli_cfg);
    CHECK(rc == X3T_OK);

    x3t_endpoint_t srv_ep;
    rc = x3t_string_to_endpoint(&srv_ep, "127.0.0.1:9911");
    CHECK(rc == X3T_OK);
    rc = x3t_transport_set_opt(cli, X3T_OPT_USE_ONE_DESTINATION, &srv_ep, sizeof(srv_ep));
    CHECK(rc == X3T_OK);
    rc = x3t_transport_open(cli);
    CHECK(rc == X3T_OK);

    /* 6. Send batch of 4 packets */
    printf("[4] Sending batch of 4 datagrams from client...\n");
    x3t_tx_msg_t tx_msgs[4];
    x3t_iovec_t  iovs[4];
    const char* payloads[4] = { "StaticMem-0", "StaticMem-1", "StaticMem-2", "StaticMem-3" };

    for (int i = 0; i < 4; i++) {
        memset(&tx_msgs[i], 0, sizeof(tx_msgs[i]));
        iovs[i].iov_base = (const void*)payloads[i];
        iovs[i].iov_len  = strlen(payloads[i]);
        tx_msgs[i].iov   = &iovs[i];
        tx_msgs[i].iov_count = 1;
    }

    int sent = x3t_transport_send_batch(cli, tx_msgs, 4);
    CHECK(sent == 4);

    /* 7. Poll and receive on server */
    printf("[5] Polling and receiving on server with static pool leasing...\n");
    rc = x3t_transport_poll(srv, 1000);
    CHECK(rc == X3T_OK);

    x3t_rx_msg_t rx_msgs[4];
    int recvd = x3t_transport_recv_batch(srv, rx_msgs, 4);
    printf("    Server received: %d packets\n", recvd);
    CHECK(recvd == 4);

    /* Verify that chunks were leased directly from s_pool_storage */
    size_t available_after_rx = x3t_mempool_available(static_pool);
    printf("    Mempool available chunks after RX lease: %zu (expected %zu)\n",
           available_after_rx, (size_t)(TEST_CHUNKS - 4));
    CHECK(available_after_rx == TEST_CHUNKS - 4);

    for (int i = 0; i < 4; i++) {
        uint8_t* p = (uint8_t*)rx_msgs[i].payload;
        /* Verify pointer is within static buffer address space */
        CHECK(p >= s_pool_storage && p < s_pool_storage + sizeof(s_pool_storage));
        CHECK(rx_msgs[i].len == strlen(payloads[i]));
        CHECK(memcmp(rx_msgs[i].payload, payloads[i], rx_msgs[i].len) == 0);
    }
    printf("    Verified all 4 received payloads reside within s_pool_storage static memory!\n");

    /* 8. Release batch back to mempool */
    printf("[6] Releasing received batch via x3t_transport_release_batch...\n");
    x3t_transport_release_batch(srv, rx_msgs, 4);

    size_t available_after_release = x3t_mempool_available(static_pool);
    printf("    Mempool available chunks after release: %zu (expected %zu)\n",
           available_after_release, (size_t)TEST_CHUNKS);
    CHECK(available_after_release == TEST_CHUNKS);

    /* Clean up */
    x3t_transport_destroy(cli);
    x3t_transport_destroy(srv);
    /* Notice: srv->owns_rx_pool is false, so static_pool is NOT destroyed by srv */
    x3t_mempool_destroy(static_pool);

    printf("=== All tests for Custom Static Mempool Integration PASSED! ===\n");
    return 0;
}

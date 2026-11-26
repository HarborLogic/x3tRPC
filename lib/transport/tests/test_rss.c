/**
 * @file test_rss.c
 * @brief Unit test verifying X3T_OPT_INET_RSS_INFO option for hardware Receive Side Scaling queries.
 */

#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "transport.h"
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
    printf("=== Testing X3T_OPT_INET_RSS_INFO Hardware Capabilities Query ===\n");

    x3t_result_t res;

    /* 1. Create UDP transport */
    printf("[1] Creating UDP transport...\n");
    x3t_inet_udp_config_t udp_cfg = {
        .bind_ip      = "0.0.0.0",
        .bind_port    = 0,
        .initial_mtu  = 1472,
        .non_blocking = true
    };
    x3t_transport_t* t_udp = NULL;
    res = x3t_transport_create(&t_udp, &x3t_transport_udp_ops, &udp_cfg);
    CHECK(res == X3T_OK);

    /* 2. Query full struct x3t_inet_rss_info_t */
    printf("[2] Querying X3T_OPT_INET_RSS_INFO with x3t_inet_rss_info_t struct...\n");
    x3t_inet_rss_info_t rss_info;
    memset(&rss_info, 0, sizeof(rss_info));
    size_t optlen = sizeof(rss_info);

    res = x3t_transport_get_opt(t_udp, X3T_OPT_INET_RSS_INFO, &rss_info, &optlen);
    CHECK(res == X3T_OK);
    CHECK(optlen == sizeof(x3t_inet_rss_info_t));

    printf("    RSS Supported       : %s\n", rss_info.supported ? "YES" : "NO");
    printf("    Active RX Queues    : %u\n", rss_info.rx_queue_count);
    printf("    Max Hardware Queues : %u\n", rss_info.max_rx_queues);
    CHECK(rss_info.rx_queue_count >= 1);
    CHECK(rss_info.max_rx_queues >= 1);

    /* 3. Query scalar queue count (uint32_t) */
    printf("[3] Querying X3T_OPT_INET_RSS_INFO with scalar uint32_t buffer...\n");
    uint32_t scalar_queues = 0;
    optlen = sizeof(scalar_queues);
    res = x3t_transport_get_opt(t_udp, X3T_OPT_INET_RSS_INFO, &scalar_queues, &optlen);
    CHECK(res == X3T_OK);
    CHECK(optlen == sizeof(uint32_t));
    CHECK(scalar_queues == rss_info.rx_queue_count);
    printf("    Scalar queue count matches: %u\n", scalar_queues);

    /* 4. Open UDP socket and query again to verify post-open stability */
    printf("[4] Opening socket and querying RSS again...\n");
    res = x3t_transport_open(t_udp);
    CHECK(res == X3T_OK);

    optlen = sizeof(rss_info);
    res = x3t_transport_get_opt(t_udp, X3T_OPT_INET_RSS_INFO, &rss_info, &optlen);
    CHECK(res == X3T_OK);
    CHECK(rss_info.rx_queue_count == scalar_queues);
    printf("    Post-open query verified successfully.\n");

    /* Teardown */
    x3t_transport_destroy(t_udp);

    printf("=== All X3T_OPT_INET_RSS_INFO tests PASSED! ===\n");
    return 0;
}

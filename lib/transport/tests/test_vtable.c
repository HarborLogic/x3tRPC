/**
 * @file test_vtable.c
 * @brief Unit tests for x3t transport Virtual Method Table (VTable) architecture,
 *        static embedded memory initialization, and multi-driver coexistence.
 */

#if defined(_WIN32)
  #ifndef _CRT_SECURE_NO_WARNINGS
    #define _CRT_SECURE_NO_WARNINGS
  #endif
  #ifndef WIN32_LEAN_AND_MEAN
    #define WIN32_LEAN_AND_MEAN
  #endif
#endif

#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <stdint.h>
#include <stddef.h>

#include "transport.h"
#include "transport_tcp.h"
#include "transport_shm.h"
#include "inetsockopt.h"

#if defined(_WIN32)
#include <winsock2.h>
#include <ws2tcpip.h>
#include <windows.h>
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

static uint32_t vtable_test_pid(void) {
#if defined(_WIN32)
    return (uint32_t)GetCurrentProcessId();
#else
    return (uint32_t)getpid();
#endif
}

static void test_vtable_metadata_and_caps(void) {
    printf("[1] Testing VTable metadata and driver identification...\n");

    /* Verify UDP ops registration */
    CHECK(x3t_transport_udp_ops.name != NULL);
    CHECK(strcmp(x3t_transport_udp_ops.name, "udp") == 0);
    CHECK(x3t_transport_udp_ops.storage_size >= sizeof(x3t_transport_t));
    CHECK(x3t_transport_udp_ops.create != NULL);
    CHECK(x3t_transport_udp_ops.init_static != NULL);
    CHECK(x3t_transport_udp_ops.destroy != NULL);
    CHECK(x3t_transport_udp_ops.open != NULL);
    CHECK(x3t_transport_udp_ops.close != NULL);
    CHECK(x3t_transport_udp_ops.send_batch != NULL);
    CHECK(x3t_transport_udp_ops.recv_batch != NULL);
    CHECK(x3t_transport_udp_ops.release_batch != NULL);
    CHECK(x3t_transport_udp_ops.get_caps != NULL);
    CHECK(x3t_transport_udp_ops.set_opt != NULL);
    CHECK(x3t_transport_udp_ops.get_opt != NULL);
    CHECK(x3t_transport_udp_ops.poll != NULL);

    /* Verify TCP ops registration */
    CHECK(x3t_transport_tcp_ops.name != NULL);
    CHECK(strcmp(x3t_transport_tcp_ops.name, "tcp") == 0);
    CHECK(x3t_transport_tcp_ops.storage_size >= sizeof(x3t_transport_t));
    CHECK(x3t_transport_tcp_ops.create != NULL);
    CHECK(x3t_transport_tcp_ops.init_static != NULL);
    CHECK(x3t_transport_tcp_ops.destroy != NULL);
    CHECK(x3t_transport_tcp_ops.open != NULL);
    CHECK(x3t_transport_tcp_ops.close != NULL);
    CHECK(x3t_transport_tcp_ops.send_batch != NULL);
    CHECK(x3t_transport_tcp_ops.recv_batch != NULL);
    CHECK(x3t_transport_tcp_ops.release_batch != NULL);
    CHECK(x3t_transport_tcp_ops.get_caps != NULL);
    CHECK(x3t_transport_tcp_ops.set_opt != NULL);
    CHECK(x3t_transport_tcp_ops.get_opt != NULL);
    CHECK(x3t_transport_tcp_ops.poll != NULL);

    /* Verify SHM ops registration */
    CHECK(x3t_transport_shm_ops.name != NULL);
    CHECK(strcmp(x3t_transport_shm_ops.name, "shm") == 0);
    CHECK(x3t_transport_shm_ops.storage_size >= sizeof(x3t_transport_t));
    CHECK(x3t_transport_shm_ops.create != NULL);
    CHECK(x3t_transport_shm_ops.init_static != NULL);
    CHECK(x3t_transport_shm_ops.destroy != NULL);
    CHECK(x3t_transport_shm_ops.open != NULL);
    CHECK(x3t_transport_shm_ops.close != NULL);
    CHECK(x3t_transport_shm_ops.send_batch != NULL);
    CHECK(x3t_transport_shm_ops.recv_batch != NULL);
    CHECK(x3t_transport_shm_ops.release_batch != NULL);
    CHECK(x3t_transport_shm_ops.get_caps != NULL);
    CHECK(x3t_transport_shm_ops.set_opt != NULL);
    CHECK(x3t_transport_shm_ops.get_opt != NULL);
    CHECK(x3t_transport_shm_ops.poll != NULL);

    printf("    UDP storage: %zu bytes, TCP storage: %zu bytes, SHM storage: %zu bytes\n",
           x3t_transport_udp_ops.storage_size,
           x3t_transport_tcp_ops.storage_size,
           x3t_transport_shm_ops.storage_size);
    printf("    PASS: VTable metadata verified.\n");
}

static void test_static_embedded_allocation(void) {
    printf("[2] Testing static embedded memory initialization (UDP, TCP, SHM)...\n");

    x3t_result_t rc;

    /* Stack memory buffer 8-byte aligned */
    uint64_t stack_udp_buf[128]; /* 1024 bytes */

    /* Test 1: Intentionally pass storage_size smaller than required */
    x3t_result_t err = x3t_transport_init_static((x3t_transport_t*)stack_udp_buf, 16, &x3t_transport_udp_ops, NULL);
    CHECK(err == X3T_ERR_NO_MEM);

    /* Test 2: Valid static initialization for UDP */
    x3t_inet_udp_config_t udp_cfg = {
        .bind_ip      = "127.0.0.1",
        .bind_port    = 0,
        .initial_mtu  = 1472,
        .non_blocking = true
    };
    x3t_result_t res = x3t_transport_init_static((x3t_transport_t*)stack_udp_buf, sizeof(stack_udp_buf), &x3t_transport_udp_ops, &udp_cfg);
    CHECK(res == X3T_OK);

    x3t_transport_t* tr = (x3t_transport_t*)stack_udp_buf;
    CHECK(tr->ops == &x3t_transport_udp_ops);
    CHECK(tr->is_static == true);
    CHECK(tr->max_payload_size == 1472);

    /* Open the statically-allocated transport */
    rc = x3t_transport_open(tr);
    CHECK(rc == X3T_OK);

    uint16_t port = 0;
    size_t optlen = sizeof(port);
    rc = x3t_transport_get_opt(tr, X3T_OPT_INET_BIND_PORT, &port, &optlen);
    CHECK(rc == X3T_OK);
    CHECK(port > 0);
    printf("    Static UDP transport successfully bound to ephemeral port: %u\n", port);

    /* Destroy must close socket and mempool but NOT invoke free() on stack memory */
    x3t_transport_destroy(tr);

    /* Test 3: Valid static initialization for TCP */
    uint64_t stack_tcp_buf[128]; /* 1024 bytes */
    x3t_inet_tcp_config_t tcp_cfg;
    memset(&tcp_cfg, 0, sizeof(tcp_cfg));
    tcp_cfg.bind_ip      = "127.0.0.1";
    tcp_cfg.bind_port    = 0;
    tcp_cfg.is_server    = true;
    tcp_cfg.non_blocking = true;

    res = x3t_transport_init_static((x3t_transport_t*)stack_tcp_buf, sizeof(stack_tcp_buf), &x3t_transport_tcp_ops, &tcp_cfg);
    CHECK(res == X3T_OK);

    x3t_transport_t* tcp_tr = (x3t_transport_t*)stack_tcp_buf;
    CHECK(tcp_tr->ops == &x3t_transport_tcp_ops);
    CHECK(tcp_tr->is_static == true);

    rc = x3t_transport_open(tcp_tr);
    CHECK(rc == X3T_OK);
    port = 0;
    optlen = sizeof(port);
    rc = x3t_transport_get_opt(tcp_tr, X3T_OPT_INET_BIND_PORT, &port, &optlen);
    CHECK(rc == X3T_OK);
    CHECK(port > 0);
    printf("    Static TCP transport successfully listening on ephemeral port: %u\n", port);

    x3t_transport_destroy(tcp_tr);

    /* Test 4: Static initialization for SHM */
    uint64_t stack_shm_buf[256]; /* 2048 bytes */
    CHECK(sizeof(stack_shm_buf) >= x3t_transport_shm_ops.storage_size);

    err = x3t_transport_init_static((x3t_transport_t*)stack_shm_buf, 16, &x3t_transport_shm_ops, NULL);
    CHECK(err == X3T_ERR_NO_MEM);

    char shm_chan[64];
    int cn = snprintf(shm_chan, sizeof(shm_chan), "x3t_vt_static_%lu", (unsigned long)vtable_test_pid());
    CHECK(cn > 0 && (size_t)cn < sizeof(shm_chan));

    x3t_shm_config_t shm_cfg;
    memset(&shm_cfg, 0, sizeof(shm_cfg));
    shm_cfg.channel_name = shm_chan;
    shm_cfg.is_server    = true;
    shm_cfg.ring_size    = X3T_SHM_MIN_RING_SIZE;
    shm_cfg.initial_mtu  = 4096u;
    shm_cfg.non_blocking = true;

    res = x3t_transport_init_static((x3t_transport_t*)stack_shm_buf, sizeof(stack_shm_buf), &x3t_transport_shm_ops, &shm_cfg);
    CHECK(res == X3T_OK);

    x3t_transport_t* shm_tr = (x3t_transport_t*)stack_shm_buf;
    CHECK(shm_tr->ops == &x3t_transport_shm_ops);
    CHECK(shm_tr->is_static == true);
    CHECK(shm_tr->max_payload_size == 4096u);

    rc = x3t_transport_open(shm_tr);
    CHECK(rc == X3T_OK);

    char got_chan[X3T_SHM_MAX_NAME_LEN];
    memset(got_chan, 0, sizeof(got_chan));
    optlen = sizeof(got_chan);
    rc = x3t_transport_get_opt(shm_tr, X3T_OPT_SHM_CHANNEL_NAME, got_chan, &optlen);
    CHECK(rc == X3T_OK);
    CHECK(strcmp(got_chan, shm_chan) == 0);
    printf("    Static SHM transport successfully opened channel: %s\n", got_chan);

    rc = x3t_transport_close(shm_tr);
    CHECK(rc == X3T_OK);
    x3t_transport_destroy(shm_tr);
    printf("    PASS: Static memory allocation and destruction verified.\n");
}

static void test_multi_driver_coexistence(void) {
    printf("[3] Testing 3-way multi-driver coexistence (UDP + TCP + SHM simultaneously)...\n");

    x3t_result_t rc;

    /* Create dynamic UDP transport */
    x3t_inet_udp_config_t udp_cfg = {
        .bind_ip      = "127.0.0.1",
        .bind_port    = 0,
        .initial_mtu  = 1472,
        .non_blocking = true
    };
    x3t_transport_t* udp_tr = NULL;
    rc = x3t_transport_create(&udp_tr, &x3t_transport_udp_ops, &udp_cfg);
    CHECK(rc == X3T_OK);
    CHECK(udp_tr->ops == &x3t_transport_udp_ops);
    CHECK(strcmp(udp_tr->ops->name, "udp") == 0);

    /* Create dynamic TCP transport */
    x3t_inet_tcp_config_t tcp_cfg;
    memset(&tcp_cfg, 0, sizeof(tcp_cfg));
    tcp_cfg.bind_ip      = "127.0.0.1";
    tcp_cfg.bind_port    = 0;
    tcp_cfg.is_server    = true;
    tcp_cfg.non_blocking = true;

    x3t_transport_t* tcp_tr = NULL;
    rc = x3t_transport_create(&tcp_tr, &x3t_transport_tcp_ops, &tcp_cfg);
    CHECK(rc == X3T_OK);
    CHECK(tcp_tr->ops == &x3t_transport_tcp_ops);
    CHECK(strcmp(tcp_tr->ops->name, "tcp") == 0);

    /* Create dynamic SHM transport */
    char shm_chan[64];
    int cn = snprintf(shm_chan, sizeof(shm_chan), "x3t_vt_coex_%lu", (unsigned long)vtable_test_pid());
    CHECK(cn > 0 && (size_t)cn < sizeof(shm_chan));

    x3t_shm_config_t shm_cfg;
    memset(&shm_cfg, 0, sizeof(shm_cfg));
    shm_cfg.channel_name = shm_chan;
    shm_cfg.is_server    = true;
    shm_cfg.ring_size    = X3T_SHM_MIN_RING_SIZE;
    shm_cfg.initial_mtu  = 8192u;
    shm_cfg.non_blocking = true;

    x3t_transport_t* shm_tr = NULL;
    rc = x3t_transport_create_shm(&shm_tr, &shm_cfg);
    CHECK(rc == X3T_OK);
    CHECK(shm_tr->ops == &x3t_transport_shm_ops);
    CHECK(strcmp(shm_tr->ops->name, "shm") == 0);

    /* Manage all 3 transport drivers polymorphically via base x3t_transport_t* pointers */
    x3t_transport_t* transports[3] = { udp_tr, tcp_tr, shm_tr };
    const char* expected_names[3]  = { "udp", "tcp", "shm" };

    for (size_t i = 0; i < 3; i++) {
        CHECK(strcmp(transports[i]->ops->name, expected_names[i]) == 0);
        rc = x3t_transport_open(transports[i]);
        CHECK(rc == X3T_OK);
    }

    /* Query hardware/driver caps polymorphically */
    for (size_t i = 0; i < 3; i++) {
        x3t_transport_caps_t caps;
        memset(&caps, 0, sizeof(caps));
        x3t_transport_get_caps(transports[i], &caps);
        CHECK(caps.max_batch_size > 0);
        CHECK(caps.max_payload_size > 0);
    }

    /* Polymorphically configure & read back standard options across all 3 */
    uint32_t new_timeout = 2500;
    for (size_t i = 0; i < 3; i++) {
        rc = x3t_transport_set_opt(transports[i], X3T_OPT_TIMEOUT_MS, &new_timeout, sizeof(new_timeout));
        CHECK(rc == X3T_OK);
        uint32_t read_timeout = 0;
        size_t optlen = sizeof(read_timeout);
        rc = x3t_transport_get_opt(transports[i], X3T_OPT_TIMEOUT_MS, &read_timeout, &optlen);
        CHECK(rc == X3T_OK);
        CHECK(read_timeout == 2500);

        /* Non-blocking idle poll across all 3 drivers */
        rc = x3t_transport_poll(transports[i], 0);
        CHECK(rc == X3T_ERR_WOULD_BLOCK);
    }

    /* Close & Destroy all 3 polymorphically */
    for (size_t i = 0; i < 3; i++) {
        rc = x3t_transport_close(transports[i]);
        CHECK(rc == X3T_OK);
        x3t_transport_destroy(transports[i]);
    }

    printf("    PASS: 3-way coexistence (UDP + TCP + SHM) and polymorphic calls verified.\n");
}

static void test_polymorphic_send_recv_loopback(void) {
    printf("[4] Testing polymorphic batch send/recv loopback...\n");

    x3t_result_t rc;

    /* Server */
    x3t_inet_udp_config_t srv_cfg = {
        .bind_ip      = "127.0.0.1",
        .bind_port    = 0,
        .initial_mtu  = 1472,
        .non_blocking = true
    };
    x3t_transport_t* srv = NULL;
    rc = x3t_transport_create(&srv, &x3t_transport_udp_ops, &srv_cfg);
    CHECK(rc == X3T_OK);
    rc = x3t_transport_open(srv);
    CHECK(rc == X3T_OK);

    uint16_t srv_port = 0;
    size_t optlen = sizeof(srv_port);
    rc = x3t_transport_get_opt(srv, X3T_OPT_INET_BIND_PORT, &srv_port, &optlen);
    CHECK(rc == X3T_OK);
    CHECK(srv_port > 0);

    /* Client */
    x3t_inet_udp_config_t cli_cfg = {
        .bind_ip      = "127.0.0.1",
        .bind_port    = 0,
        .initial_mtu  = 1472,
        .non_blocking = true
    };
    x3t_transport_t* cli = NULL;
    rc = x3t_transport_create(&cli, &x3t_transport_udp_ops, &cli_cfg);
    CHECK(rc == X3T_OK);
    rc = x3t_transport_open(cli);
    CHECK(rc == X3T_OK);

    /* Prepare target endpoint */
    x3t_endpoint_t dst_ep;
    memset(&dst_ep, 0, sizeof(dst_ep));
    dst_ep.type = X3T_EP_IPV4;
    dst_ep.len  = sizeof(struct sockaddr_in);
    int pton_rc = inet_pton(AF_INET, "127.0.0.1", &dst_ep.addr.ipv4.ip);
    CHECK(pton_rc == 1);
    dst_ep.addr.ipv4.port = htons(srv_port);

    /* Polymorphic batch transmission */
    const char* payload1 = "Packet #1 through VTable";
    const char* payload2 = "Packet #2 through VTable";

    x3t_iovec_t iov[2];
    iov[0].iov_base = payload1;
    iov[0].iov_len  = strlen(payload1);
    iov[1].iov_base = payload2;
    iov[1].iov_len  = strlen(payload2);

    x3t_tx_msg_t tx_msgs[2];
    tx_msgs[0].dst       = dst_ep;
    tx_msgs[0].iov       = &iov[0];
    tx_msgs[0].iov_count = 1;
    tx_msgs[0].flags     = 0;

    tx_msgs[1].dst       = dst_ep;
    tx_msgs[1].iov       = &iov[1];
    tx_msgs[1].iov_count = 1;
    tx_msgs[1].flags     = 0;

    int sent = x3t_transport_send_batch(cli, tx_msgs, 2);
    CHECK(sent == 2);

    /* Poll server transport */
    rc = x3t_transport_poll(srv, 1000);
    CHECK(rc == X3T_OK);

    /* Polymorphic batch reception */
    x3t_rx_msg_t rx_msgs[4];
    int recvd = x3t_transport_recv_batch(srv, rx_msgs, 4);
    CHECK(recvd >= 1);

    /* Verify payload */
    CHECK(memcmp(rx_msgs[0].payload, payload1, rx_msgs[0].len) == 0);

    /* Polymorphic batch release */
    x3t_transport_release_batch(srv, rx_msgs, (size_t)recvd);

    x3t_transport_destroy(cli);
    x3t_transport_destroy(srv);

    printf("    PASS: Polymorphic send/recv/release verified.\n");
}

int main(void) {
    printf("=================================================================\n");
    printf("        x3t Transport Virtual Method Table (VTable) Tests        \n");
    printf("=================================================================\n");

    test_vtable_metadata_and_caps();
    test_static_embedded_allocation();
    test_multi_driver_coexistence();
    test_polymorphic_send_recv_loopback();

    printf("=================================================================\n");
    printf("      ALL VTABLE AND MULTI-DRIVER ARCHITECTURE TESTS PASSED!     \n");
    printf("=================================================================\n");
    return 0;
}

#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include "transport.h"

#define CHECK(expr)                                                           \
    do {                                                                      \
        if (!(expr)) {                                                        \
            fprintf(stderr, "[FAIL] %s:%d: %s\n", __FILE__, __LINE__, #expr); \
            fflush(stderr);                                                   \
            exit(1);                                                          \
        }                                                                     \
    } while (0)

int main(void) {
    printf("=== Testing x3t_string_to_endpoint and x3t_endpoint_to_string ===\n");

    char buf[128];
    x3t_endpoint_t ep;
    x3t_result_t rc;

    /* 1. Test IPv4 with port */
    printf("[1] Testing IPv4 with port: \"127.0.0.1:9876\"...\n");
    rc = x3t_string_to_endpoint(&ep, "127.0.0.1:9876");
    CHECK(rc == X3T_OK);
    CHECK(ep.type == X3T_EP_IPV4);
    rc = x3t_endpoint_to_string(buf, sizeof(buf), &ep);
    CHECK(rc == X3T_OK);
    printf("    Formatted: %s\n", buf);
    CHECK(strcmp(buf, "127.0.0.1:9876") == 0);

    /* 2. Test IPv4 without port */
    printf("[2] Testing IPv4 without port: \"192.168.1.100\"...\n");
    rc = x3t_string_to_endpoint(&ep, "192.168.1.100");
    CHECK(rc == X3T_OK);
    CHECK(ep.type == X3T_EP_IPV4);
    rc = x3t_endpoint_to_string(buf, sizeof(buf), &ep);
    CHECK(rc == X3T_OK);
    printf("    Formatted: %s\n", buf);
    CHECK(strcmp(buf, "192.168.1.100:0") == 0);

    /* 3. Test IPv6 */
    printf("[3] Testing IPv6: \"[::1]:8080\"...\n");
    rc = x3t_string_to_endpoint(&ep, "[::1]:8080");
    CHECK(rc == X3T_OK);
    CHECK(ep.type == X3T_EP_IPV6);
    rc = x3t_endpoint_to_string(buf, sizeof(buf), &ep);
    CHECK(rc == X3T_OK);
    printf("    Formatted: %s\n", buf);
    CHECK(strcmp(buf, "[::1]:8080") == 0);

    /* 4. Test CAN */
    printf("[4] Testing CAN: \"can1:0x1ABC\"...\n");
    rc = x3t_string_to_endpoint(&ep, "can1:0x1ABC");
    CHECK(rc == X3T_OK);
    CHECK(ep.type == X3T_EP_CAN);
    CHECK(ep.addr.can.bus_id == 1);
    CHECK(ep.addr.can.can_id == 0x1ABC);
    rc = x3t_endpoint_to_string(buf, sizeof(buf), &ep);
    CHECK(rc == X3T_OK);
    printf("    Formatted: %s\n", buf);
    CHECK(strcmp(buf, "can1:0x1ABC") == 0);

    /* 5. Test Serial */
    printf("[5] Testing Serial: \"serial:42\"...\n");
    rc = x3t_string_to_endpoint(&ep, "serial:42");
    CHECK(rc == X3T_OK);
    CHECK(ep.type == X3T_EP_SERIAL);
    CHECK(ep.addr.serial.node_id == 42);
    rc = x3t_endpoint_to_string(buf, sizeof(buf), &ep);
    CHECK(rc == X3T_OK);
    printf("    Formatted: %s\n", buf);
    CHECK(strcmp(buf, "serial:42") == 0);

    /* 6. Test SHM with pid and slot_id */
    printf("[6] Testing SHM with pid and slot_id: \"shm:12345:7\"...\n");
    CHECK(sizeof(ep.addr.shm) <= sizeof(ep.addr.raw));
    rc = x3t_string_to_endpoint(&ep, "shm:12345:7");
    CHECK(rc == X3T_OK);
    CHECK(ep.type == X3T_EP_SHM);
    CHECK(ep.len == 8);
    CHECK(ep.addr.shm.pid == 12345u);
    CHECK(ep.addr.shm.slot_id == 7u);
    rc = x3t_endpoint_to_string(buf, sizeof(buf), &ep);
    CHECK(rc == X3T_OK);
    printf("    Formatted: %s\n", buf);
    CHECK(strcmp(buf, "shm:12345:7") == 0);

    /* 7. Test SHM with default slot_id (0) */
    printf("[7] Testing SHM without slot_id: \"shm:4242\"...\n");
    rc = x3t_string_to_endpoint(&ep, "shm:4242");
    CHECK(rc == X3T_OK);
    CHECK(ep.type == X3T_EP_SHM);
    CHECK(ep.len == 8);
    CHECK(ep.addr.shm.pid == 4242u);
    CHECK(ep.addr.shm.slot_id == 0u);
    rc = x3t_endpoint_to_string(buf, sizeof(buf), &ep);
    CHECK(rc == X3T_OK);
    printf("    Formatted: %s\n", buf);
    CHECK(strcmp(buf, "shm:4242:0") == 0);

    /* 8. Test SHM boundary values and helper setter */
    printf("[8] Testing SHM boundary values (0 and UINT32_MAX) and setter...\n");
    rc = x3t_string_to_endpoint(&ep, "shm:0");
    CHECK(rc == X3T_OK);
    CHECK(ep.type == X3T_EP_SHM && ep.addr.shm.pid == 0u && ep.addr.shm.slot_id == 0u);
    rc = x3t_endpoint_to_string(buf, sizeof(buf), &ep);
    CHECK(rc == X3T_OK);
    CHECK(strcmp(buf, "shm:0:0") == 0);

    rc = x3t_string_to_endpoint(&ep, "shm:4294967295:4294967295");
    CHECK(rc == X3T_OK);
    CHECK(ep.type == X3T_EP_SHM);
    CHECK(ep.addr.shm.pid == UINT32_MAX);
    CHECK(ep.addr.shm.slot_id == UINT32_MAX);
    rc = x3t_endpoint_to_string(buf, sizeof(buf), &ep);
    CHECK(rc == X3T_OK);
    printf("    Formatted max: %s\n", buf);
    CHECK(strcmp(buf, "shm:4294967295:4294967295") == 0);

    x3t_endpoint_set_shm(&ep, 9876u, 3u);
    CHECK(ep.type == X3T_EP_SHM && ep.len == 8 && ep.addr.shm.pid == 9876u && ep.addr.shm.slot_id == 3u);
    rc = x3t_endpoint_to_string(buf, sizeof(buf), &ep);
    CHECK(rc == X3T_OK);
    CHECK(strcmp(buf, "shm:9876:3") == 0);

    /* 9. Test strict IPv4/IPv6 port boundaries and x3t_endpoint_set_ipv6 */
    printf("[9] Testing IPv4/IPv6 port boundaries, x3t_endpoint_set_ipv6, and deterministic zero-padding...\n");
    rc = x3t_string_to_endpoint(&ep, "127.0.0.1:0");
    CHECK(rc == X3T_OK);
    CHECK(ep.type == X3T_EP_IPV4);
    rc = x3t_endpoint_to_string(buf, sizeof(buf), &ep);
    CHECK(rc == X3T_OK);
    CHECK(strcmp(buf, "127.0.0.1:0") == 0);

    rc = x3t_string_to_endpoint(&ep, "127.0.0.1:65535");
    CHECK(rc == X3T_OK);
    CHECK(ep.type == X3T_EP_IPV4);
    rc = x3t_endpoint_to_string(buf, sizeof(buf), &ep);
    CHECK(rc == X3T_OK);
    CHECK(strcmp(buf, "127.0.0.1:65535") == 0);

    rc = x3t_string_to_endpoint(&ep, "[::1]");
    CHECK(rc == X3T_OK);
    CHECK(ep.type == X3T_EP_IPV6 && ep.len == 18);
    rc = x3t_endpoint_to_string(buf, sizeof(buf), &ep);
    CHECK(rc == X3T_OK);
    CHECK(strcmp(buf, "[::1]:0") == 0);

    rc = x3t_string_to_endpoint(&ep, "[::1]:0");
    CHECK(rc == X3T_OK);
    CHECK(ep.type == X3T_EP_IPV6 && ep.len == 18);
    rc = x3t_endpoint_to_string(buf, sizeof(buf), &ep);
    CHECK(rc == X3T_OK);
    CHECK(strcmp(buf, "[::1]:0") == 0);

    rc = x3t_string_to_endpoint(&ep, "[::1]:65535");
    CHECK(rc == X3T_OK);
    CHECK(ep.type == X3T_EP_IPV6 && ep.len == 18);
    rc = x3t_endpoint_to_string(buf, sizeof(buf), &ep);
    CHECK(rc == X3T_OK);
    CHECK(strcmp(buf, "[::1]:65535") == 0);

    {
        /* Test x3t_endpoint_set_ipv6 and verify union padding is zeroed deterministically */
        const uint8_t loopback_v6[16] = {
            0, 0, 0, 0, 0, 0, 0, 0,
            0, 0, 0, 0, 0, 0, 0, 1
        };
        uint16_t port_8080_net = 0;
        ((uint8_t*)&port_8080_net)[0] = (uint8_t)(8080u >> 8);
        ((uint8_t*)&port_8080_net)[1] = (uint8_t)(8080u & 0xFFu);

        x3t_endpoint_t ep_a;
        x3t_endpoint_t ep_b;
        memset(&ep_a, 0xAA, sizeof(ep_a));
        memset(&ep_b, 0x55, sizeof(ep_b));
        x3t_endpoint_set_ipv6(&ep_a, loopback_v6, port_8080_net);
        x3t_endpoint_set_ipv6(&ep_b, loopback_v6, port_8080_net);
        CHECK(ep_a.type == X3T_EP_IPV6);
        CHECK(ep_a.len == 18);
        CHECK(memcmp(ep_a.addr.ipv6.ip, loopback_v6, 16) == 0);
        CHECK(ep_a.addr.ipv6.port == port_8080_net);
        CHECK(memcmp(&ep_a, &ep_b, sizeof(ep_a)) == 0);
        rc = x3t_endpoint_to_string(buf, sizeof(buf), &ep_a);
        CHECK(rc == X3T_OK);
        CHECK(strcmp(buf, "[::1]:8080") == 0);

        /* Verify deterministic zero-padding for ipv4, can, serial, shm setters */
        memset(&ep_a, 0xAA, sizeof(ep_a));
        memset(&ep_b, 0x55, sizeof(ep_b));
        x3t_endpoint_set_ipv4(&ep_a, 0x0100007Fu, port_8080_net);
        x3t_endpoint_set_ipv4(&ep_b, 0x0100007Fu, port_8080_net);
        CHECK(memcmp(&ep_a, &ep_b, sizeof(ep_a)) == 0);

        memset(&ep_a, 0xAA, sizeof(ep_a));
        memset(&ep_b, 0x55, sizeof(ep_b));
        x3t_endpoint_set_can(&ep_a, 0x123u, 2u);
        x3t_endpoint_set_can(&ep_b, 0x123u, 2u);
        CHECK(memcmp(&ep_a, &ep_b, sizeof(ep_a)) == 0);

        memset(&ep_a, 0xAA, sizeof(ep_a));
        memset(&ep_b, 0x55, sizeof(ep_b));
        x3t_endpoint_set_serial(&ep_a, 7u);
        x3t_endpoint_set_serial(&ep_b, 7u);
        CHECK(memcmp(&ep_a, &ep_b, sizeof(ep_a)) == 0);

        memset(&ep_a, 0xAA, sizeof(ep_a));
        memset(&ep_b, 0x55, sizeof(ep_b));
        x3t_endpoint_set_shm(&ep_a, 100u, 1u);
        x3t_endpoint_set_shm(&ep_b, 100u, 1u);
        CHECK(memcmp(&ep_a, &ep_b, sizeof(ep_a)) == 0);
    }

    /* 10. Test Error cases */
    printf("[10] Testing invalid strings and error handling...\n");
    CHECK(x3t_string_to_endpoint(&ep, "") == X3T_ERR_INVALID_ARG);
    CHECK(x3t_string_to_endpoint(&ep, "invalid_address") == X3T_ERR_INVALID_ARG);

    /* Strict IPv4 port rejection */
    CHECK(x3t_string_to_endpoint(&ep, "127.0.0.1:99999") == X3T_ERR_INVALID_ARG);
    CHECK(x3t_string_to_endpoint(&ep, "127.0.0.1:65536") == X3T_ERR_INVALID_ARG);
    CHECK(x3t_string_to_endpoint(&ep, "127.0.0.1:abc") == X3T_ERR_INVALID_ARG);
    CHECK(x3t_string_to_endpoint(&ep, "127.0.0.1:") == X3T_ERR_INVALID_ARG);
    CHECK(x3t_string_to_endpoint(&ep, "127.0.0.1:-1") == X3T_ERR_INVALID_ARG);
    CHECK(x3t_string_to_endpoint(&ep, "127.0.0.1:+80") == X3T_ERR_INVALID_ARG);
    CHECK(x3t_string_to_endpoint(&ep, "127.0.0.1: 80") == X3T_ERR_INVALID_ARG);
    CHECK(x3t_string_to_endpoint(&ep, "127.0.0.1:80abc") == X3T_ERR_INVALID_ARG);
    CHECK(x3t_string_to_endpoint(&ep, "127.0.0.1:80:90") == X3T_ERR_INVALID_ARG);
    CHECK(x3t_string_to_endpoint(&ep, ":8080") == X3T_ERR_INVALID_ARG);

    /* Strict IPv6 port rejection */
    CHECK(x3t_string_to_endpoint(&ep, "[::1]:70000") == X3T_ERR_INVALID_ARG);
    CHECK(x3t_string_to_endpoint(&ep, "[::1]:65536") == X3T_ERR_INVALID_ARG);
    CHECK(x3t_string_to_endpoint(&ep, "[::1]:abc") == X3T_ERR_INVALID_ARG);
    CHECK(x3t_string_to_endpoint(&ep, "[::1]:") == X3T_ERR_INVALID_ARG);
    CHECK(x3t_string_to_endpoint(&ep, "[::1]:-1") == X3T_ERR_INVALID_ARG);
    CHECK(x3t_string_to_endpoint(&ep, "[::1]:+80") == X3T_ERR_INVALID_ARG);
    CHECK(x3t_string_to_endpoint(&ep, "[::1]: 80") == X3T_ERR_INVALID_ARG);
    CHECK(x3t_string_to_endpoint(&ep, "[::1]:80xyz") == X3T_ERR_INVALID_ARG);
    CHECK(x3t_string_to_endpoint(&ep, "[::1]extra") == X3T_ERR_INVALID_ARG);
    CHECK(x3t_string_to_endpoint(&ep, "[]") == X3T_ERR_INVALID_ARG);

    /* Strict SHM rejection */
    CHECK(x3t_string_to_endpoint(&ep, "shm:") == X3T_ERR_INVALID_ARG);
    CHECK(x3t_string_to_endpoint(&ep, "shm:123:") == X3T_ERR_INVALID_ARG);
    CHECK(x3t_string_to_endpoint(&ep, "shm::0") == X3T_ERR_INVALID_ARG);
    CHECK(x3t_string_to_endpoint(&ep, "shm:-1") == X3T_ERR_INVALID_ARG);
    CHECK(x3t_string_to_endpoint(&ep, "shm:123:-1") == X3T_ERR_INVALID_ARG);
    CHECK(x3t_string_to_endpoint(&ep, "shm:+1") == X3T_ERR_INVALID_ARG);
    CHECK(x3t_string_to_endpoint(&ep, "shm: 123") == X3T_ERR_INVALID_ARG);
    CHECK(x3t_string_to_endpoint(&ep, "shm:4294967296") == X3T_ERR_INVALID_ARG);
    CHECK(x3t_string_to_endpoint(&ep, "shm:1:4294967296") == X3T_ERR_INVALID_ARG);
    CHECK(x3t_string_to_endpoint(&ep, "shm:99999999999999999999") == X3T_ERR_INVALID_ARG);
    CHECK(x3t_string_to_endpoint(&ep, "shm:123abc") == X3T_ERR_INVALID_ARG);
    CHECK(x3t_string_to_endpoint(&ep, "shm:123:456xyz") == X3T_ERR_INVALID_ARG);
    CHECK(x3t_string_to_endpoint(&ep, "shm:123:456:789") == X3T_ERR_INVALID_ARG);

    /* Test buffer too small for to_string */
    rc = x3t_string_to_endpoint(&ep, "127.0.0.1:8080");
    CHECK(rc == X3T_OK);
    char small_buf[5];
    CHECK(x3t_endpoint_to_string(small_buf, sizeof(small_buf), &ep) == X3T_ERR_NO_MEM);

    x3t_endpoint_set_shm(&ep, 12345u, 67u);
    char exact_shm_buf[13]; /* "shm:12345:67" + NUL */
    CHECK(x3t_endpoint_to_string(exact_shm_buf, 12, &ep) == X3T_ERR_NO_MEM);
    rc = x3t_endpoint_to_string(exact_shm_buf, sizeof(exact_shm_buf), &ep);
    CHECK(rc == X3T_OK);
    CHECK(strcmp(exact_shm_buf, "shm:12345:67") == 0);

    printf("=== All endpoint string conversion tests PASSED! ===\n");
    return 0;
}

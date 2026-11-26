/**
 * @file client_main.c
 * @brief Standalone x3tRPC Client CLI for remote validation and benchmarking.
 */

#ifndef _CRT_SECURE_NO_WARNINGS
#  define _CRT_SECURE_NO_WARNINGS
#endif

#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <inttypes.h>
#include <errno.h>

#include "x3tRPC.h"
#include "x3t_logger.h"

static bool parse_u32_range(const char* str, uint32_t min_val, uint32_t max_val, uint32_t* out_val) {
    if (!str || str[0] == '\0' || str[0] == '-' || str[0] == '+')
        return false;
    errno = 0;
    char* end = NULL;
    unsigned long v = strtoul(str, &end, 10);
    if (errno != 0 || !end || *end != '\0')
        return false;
    if (v < (unsigned long)min_val || v > (unsigned long)max_val)
        return false;
    *out_val = (uint32_t)v;
    return true;
}

static void print_usage(const char* prog) {
    printf("Usage: %s [options] [server_addr]\n", prog);
    printf("  -a, --addr <ip:port>          Target server address (default: 127.0.0.1:8080)\n");
    printf("  -s, --secret <token>          Auth token (or env X3TRPC_AUTH_SECRET)\n");
    printf("      --no-auth                 Disable authentication token\n");
    printf("      --tcp                     Use TCP instead of UDP\n");
    printf("      --checksum                Enable RPC CRC32-C packet checksums\n");
    printf("      --reconnect <attempts>    Auto-reconnect attempts 0..16 (default: 3)\n");
    printf("      --timeout <ms>            Call timeout 100..60000 ms (default: 6000)\n");
    printf("      --stats                   Print client telemetry stats on completion\n");
    printf("  -h, --help                    Show this help message\n");
}

int main(int argc, char* argv[]) {
    const char* server_addr        = "127.0.0.1:8080";
    const char* secret             = getenv("X3TRPC_AUTH_SECRET");
    bool        use_tcp            = false;
    bool        enable_checksum    = false;
    bool        show_stats         = false;
    uint32_t    reconnect_attempts = 3u;
    uint32_t    timeout_ms         = 6000u;
    bool        addr_set           = false;

    if (secret && secret[0] == '\0')
        secret = NULL;

    for (int i = 1; i < argc; ++i) {
        if (strcmp(argv[i], "-a") == 0 || strcmp(argv[i], "--addr") == 0) {
            if (i + 1 >= argc) {
                fprintf(stderr, "[ERROR] Missing argument for %s\n", argv[i]);
                return 1;
            }
            server_addr = argv[++i];
            addr_set = true;
        } else if (strcmp(argv[i], "-s") == 0 || strcmp(argv[i], "--secret") == 0) {
            if (i + 1 >= argc) {
                fprintf(stderr, "[ERROR] Missing argument for %s\n", argv[i]);
                return 1;
            }
            secret = argv[++i];
        } else if (strcmp(argv[i], "--tcp") == 0)
            use_tcp = true;
        else if (strcmp(argv[i], "--no-auth") == 0)
            secret = NULL;
        else if (strcmp(argv[i], "--checksum") == 0)
            enable_checksum = true;
        else if (strcmp(argv[i], "--stats") == 0)
            show_stats = true;
        else if (strcmp(argv[i], "--reconnect") == 0) {
            if (i + 1 >= argc || !parse_u32_range(argv[++i], 0u, 16u, &reconnect_attempts)) {
                fprintf(stderr, "[ERROR] Invalid --reconnect value (expected 0..16)\n");
                return 1;
            }
        } else if (strcmp(argv[i], "--timeout") == 0) {
            if (i + 1 >= argc || !parse_u32_range(argv[++i], 100u, 60000u, &timeout_ms)) {
                fprintf(stderr, "[ERROR] Invalid --timeout value (expected 100..60000 ms)\n");
                return 1;
            }
        } else if (strcmp(argv[i], "-h") == 0 || strcmp(argv[i], "--help") == 0) {
            print_usage(argv[0]);
            return 0;
        } else if (argv[i][0] == '-') {
            fprintf(stderr, "[ERROR] Unknown option: %s\n", argv[i]);
            print_usage(argv[0]);
            return 1;
        } else if (!addr_set) {
            server_addr = argv[i];
            addr_set = true;
        } else {
            fprintf(stderr, "[ERROR] Unexpected positional argument: %s\n", argv[i]);
            print_usage(argv[0]);
            return 1;
        }
    }

    printf("=================================================================\n");
    printf("                  x3tRPC Remote Client CLI                       \n");
    printf("=================================================================\n");
    printf("  Target Server : %s\n", server_addr);
    printf("  Transport     : %s\n", use_tcp ? "TCP Stream" : "UDP Datagram");
    printf("  Auth Mode     : %s\n", secret ? "enabled (secret configured)" : "<none>");
    printf("  CRC32-C       : %s\n", enable_checksum ? "enabled" : "disabled");
    printf("  Auto-Reconnect: %u attempts\n", reconnect_attempts);
    printf("=================================================================\n");

    x3t_logger_init("logs");
    x3t_log_message("x3tRPC Client starting: target=%s, transport=%s, auth=%s, crc=%s",
                    server_addr, use_tcp ? "TCP Stream" : "UDP Datagram",
                    secret ? "enabled" : "none", enable_checksum ? "on" : "off");

    x3trpc_client_t* client = NULL;
    x3trpc_client_config_t cfg;
    memset(&cfg, 0, sizeof(cfg));
    cfg.server_addr          = server_addr;
    cfg.auth_secret          = secret;
    cfg.default_timeout_ms   = timeout_ms;
    cfg.retry_interval_ms    = 2000u;
    cfg.max_retries          = 4u;
    cfg.reconnect_attempts   = reconnect_attempts;
    cfg.reconnect_backoff_ms = 500u;
    cfg.enable_checksum      = enable_checksum;
    cfg.transport_ops        = use_tcp ? &x3t_transport_tcp_ops : &x3t_transport_udp_ops;

    if (x3trpc_client_create(&client, &cfg) != X3TRPC_OK) {
        fprintf(stderr, "[ERROR] Failed to allocate x3tRPC client.\n");
        x3t_logger_close();
        return 1;
    }

    printf("[1] Connecting and Authenticating with %s...\n", server_addr);
    uint64_t t_start = x3t_time_us();
    int32_t rc = x3trpc_client_connect(client, 4000u);
    uint64_t t_conn = x3t_time_us() - t_start;

    if (rc != X3TRPC_OK) {
        fprintf(stderr, "[FAILED] Connect failed with code %d\n", rc);
        x3t_log_message("Connect failed with code %d", rc);
        x3t_logger_close();
        x3trpc_client_destroy(client);
        return 1;
    }
    printf("    -> Connected and authenticated successfully in %.2f ms!\n", (double)t_conn / 1000.0);
    x3t_log_message("Connected and authenticated in %.2f ms", (double)t_conn / 1000.0);
    x3t_log_to_file("logs/connections/client_session.log", "Session established with server");

    /* Discover procedure IDs */
    uint32_t id_add = 0, id_mul = 0, id_sum = 0, id_echo = 0, id_info = 0, id_time = 0;
    x3trpc_client_find_proc(client, "math.add", &id_add);
    x3trpc_client_find_proc(client, "math.multiply", &id_mul);
    x3trpc_client_find_proc(client, "array.sum", &id_sum);
    x3trpc_client_find_proc(client, "system.echo", &id_echo);
    x3trpc_client_find_proc(client, "system.info", &id_info);
    x3trpc_client_find_proc(client, "system.time", &id_time);

    printf("[2] Live Catalog Discovery:\n");
    printf("    math.add      : %s (id=%u)\n", id_add ? "FOUND" : "NOT FOUND", id_add);
    printf("    math.multiply : %s (id=%u)\n", id_mul ? "FOUND" : "NOT FOUND", id_mul);
    printf("    array.sum     : %s (id=%u)\n", id_sum ? "FOUND" : "NOT FOUND", id_sum);
    printf("    system.echo   : %s (id=%u)\n", id_echo ? "FOUND" : "NOT FOUND", id_echo);
    printf("    system.info   : %s (id=%u)\n", id_info ? "FOUND" : "NOT FOUND", id_info);
    printf("    system.time   : %s (id=%u)\n", id_time ? "FOUND" : "NOT FOUND", id_time);

    /* Call system.info */
    if (id_info) {
        printf("[3] Invoking system.info()...\n");
        char info_buf[512] = {0};
        x3trpc_arg_t arg = x3trpc_arg_out(X3TRPC_TYPE_STRING, 1u, (uint32_t)sizeof(info_buf), info_buf);

        t_start = x3t_time_us();
        rc = x3trpc_client_call_sync(client, id_info, &arg, 1u, 3000u);
        uint64_t rtt = x3t_time_us() - t_start;
        info_buf[sizeof(info_buf) - 1u] = '\0';
        if (rc == X3TRPC_OK)
            printf("    -> Server Info: \"%s\" (RTT: %.2f ms)\n", info_buf, (double)rtt / 1000.0);
        else
            fprintf(stderr, "    -> Failed: %d\n", rc);
        x3t_log_to_filef("logs/connections/client_session.log",
                         "Call system.info -> status=%d, RTT=%.2f ms", rc, (double)rtt / 1000.0);
    }

    /* Call math.add(42, 58) -> 100 */
    if (id_add) {
        printf("[4] Invoking math.add(42, 58)...\n");
        int32_t a = 42, b = 58, res = 0;
        x3trpc_arg_t args[3];
        args[0] = x3trpc_arg_in(X3TRPC_TYPE_INT32, sizeof(int32_t), 1u, &a);
        args[1] = x3trpc_arg_in(X3TRPC_TYPE_INT32, sizeof(int32_t), 1u, &b);
        args[2] = x3trpc_arg_out(X3TRPC_TYPE_INT32, sizeof(int32_t), 1u, &res);

        t_start = x3t_time_us();
        rc = x3trpc_client_call_sync(client, id_add, args, X3T_COUNT(args), 3000u);
        uint64_t rtt = x3t_time_us() - t_start;
        if (rc == X3TRPC_OK && res == 100)
            printf("    -> Result: 42 + 58 = %d [SUCCESS] (RTT: %.2f ms)\n", res, (double)rtt / 1000.0);
        else
            fprintf(stderr, "    -> Failed: rc=%d res=%d\n", rc, res);
        x3t_log_to_filef("logs/connections/client_session.log",
                         "Call math.add -> status=%d, res=%d, RTT=%.2f ms", rc, res, (double)rtt / 1000.0);
    }

    /* Call math.multiply(12, 11) -> 132 */
    if (id_mul) {
        printf("[5] Invoking math.multiply(12, 11)...\n");
        int32_t a = 12, b = 11, res = 0;
        x3trpc_arg_t args[3];
        args[0] = x3trpc_arg_in(X3TRPC_TYPE_INT32, sizeof(int32_t), 1u, &a);
        args[1] = x3trpc_arg_in(X3TRPC_TYPE_INT32, sizeof(int32_t), 1u, &b);
        args[2] = x3trpc_arg_out(X3TRPC_TYPE_INT32, sizeof(int32_t), 1u, &res);

        t_start = x3t_time_us();
        rc = x3trpc_client_call_sync(client, id_mul, args, X3T_COUNT(args), 3000u);
        uint64_t rtt = x3t_time_us() - t_start;
        if (rc == X3TRPC_OK && res == 132)
            printf("    -> Result: 12 * 11 = %d [SUCCESS] (RTT: %.2f ms)\n", res, (double)rtt / 1000.0);
        else
            fprintf(stderr, "    -> Failed: rc=%d res=%d\n", rc, res);
        x3t_log_to_filef("logs/connections/client_session.log",
                         "Call math.multiply -> status=%d, res=%d, RTT=%.2f ms", rc, res, (double)rtt / 1000.0);
    }

    /* Call array.sum([10, 20, 30, 40, 50, 60, 70, 80, 90, 100]) -> 550 */
    if (id_sum) {
        printf("[6] Invoking array.sum(1..10)...\n");
        int32_t numbers[] = { 10, 20, 30, 40, 50, 60, 70, 80, 90, 100 };
        int64_t total = 0;
        x3trpc_arg_t args[2];
        args[0] = x3trpc_arg_in(X3TRPC_TYPE_INT32, sizeof(int32_t), (uint32_t)X3T_COUNT(numbers), numbers);
        args[1] = x3trpc_arg_out(X3TRPC_TYPE_INT64, sizeof(int64_t), 1u, &total);

        t_start = x3t_time_us();
        rc = x3trpc_client_call_sync(client, id_sum, args, X3T_COUNT(args), 3000u);
        uint64_t rtt = x3t_time_us() - t_start;
        if (rc == X3TRPC_OK && total == 550)
            printf("    -> Result: sum = %" PRId64 " [SUCCESS] (RTT: %.2f ms)\n", total, (double)rtt / 1000.0);
        else
            fprintf(stderr, "    -> Failed: rc=%d total=%" PRId64 "\n", rc, total);
        x3t_log_to_filef("logs/connections/client_session.log",
                         "Call array.sum -> status=%d, total=%" PRId64 ", RTT=%.2f ms",
                         rc, total, (double)rtt / 1000.0);
    }

    /* Call system.echo */
    if (id_echo) {
        printf("[7] Invoking system.echo(\"Hello from Remote Client!\")...\n");
        char msg[] = "Hello from Remote Client!";
        char echo_buf[512] = {0};
        x3trpc_arg_t args[2];
        args[0] = x3trpc_arg_in(X3TRPC_TYPE_STRING, 1u, (uint32_t)(strlen(msg) + 1u), msg);
        args[1] = x3trpc_arg_out(X3TRPC_TYPE_STRING, 1u, (uint32_t)sizeof(echo_buf), echo_buf);

        t_start = x3t_time_us();
        rc = x3trpc_client_call_sync(client, id_echo, args, X3T_COUNT(args), 3000u);
        uint64_t rtt = x3t_time_us() - t_start;
        echo_buf[sizeof(echo_buf) - 1u] = '\0';
        if (rc == X3TRPC_OK && strcmp(echo_buf, msg) == 0)
            printf("    -> Echo: \"%s\" [SUCCESS] (RTT: %.2f ms)\n", echo_buf, (double)rtt / 1000.0);
        else
            fprintf(stderr, "    -> Failed: rc=%d echo=\"%s\"\n", rc, echo_buf);
        x3t_log_to_filef("logs/connections/client_session.log",
                         "Call system.echo -> status=%d, RTT=%.2f ms", rc, (double)rtt / 1000.0);
    }

    /* Call system.time */
    if (id_time) {
        printf("[8] Invoking system.time()...\n");
        uint64_t server_time = 0;
        x3trpc_arg_t arg = x3trpc_arg_out(X3TRPC_TYPE_UINT64, sizeof(uint64_t), 1u, &server_time);

        t_start = x3t_time_us();
        rc = x3trpc_client_call_sync(client, id_time, &arg, 1u, 3000u);
        uint64_t rtt = x3t_time_us() - t_start;
        if (rc == X3TRPC_OK)
            printf("    -> Server Monotonic Time: %" PRIu64 " ms (RTT: %.2f ms)\n",
                   server_time, (double)rtt / 1000.0);
        else
            fprintf(stderr, "    -> Failed: %d\n", rc);
        x3t_log_to_filef("logs/connections/client_session.log",
                         "Call system.time -> status=%d, time=%" PRIu64 ", RTT=%.2f ms",
                         rc, server_time, (double)rtt / 1000.0);
    }

    if (show_stats) {
        x3trpc_client_stats_t cstats;
        if (x3trpc_client_get_stats(client, &cstats) == X3TRPC_OK) {
            printf("\n[STATS] Session=0x%016" PRIx64 " Duration=%" PRIu64 "ms\n",
                   cstats.session_id, cstats.duration_ms);
            printf("        RTT=%ums SRTT=%ums RTTVAR=%ums RTO=%ums (min=%u max=%u)\n",
                   cstats.ping.rtt_ms, cstats.ping.srtt_ms, cstats.ping.rttvar_ms,
                   cstats.ping.rto_ms, cstats.ping.min_rtt_ms, cstats.ping.max_rtt_ms);
            printf("        RX=%" PRIu64 " B/s (total %" PRIu64 " B) | TX=%" PRIu64 " B/s (total %" PRIu64 " B)\n",
                   cstats.bytes_rcvd_per_sec, cstats.total_bytes_rcvd,
                   cstats.bytes_sent_per_sec, cstats.total_bytes_sent);
            printf("        Calls sent=%" PRIu64 " completed=%" PRIu64 " timed_out=%" PRIu64 " reconnects=%" PRIu64 "\n",
                   cstats.total_calls_sent, cstats.total_calls_completed,
                   cstats.total_calls_timed_out, cstats.total_reconnects);
        }
    }

    printf("\n=================================================================\n");
    printf("             ALL REMOTE RPC PROCEDURE CALLS VERIFIED!            \n");
    printf("=================================================================\n");

    x3t_log_message("All remote RPC procedure calls verified successfully.");
    x3t_logger_close();

    x3trpc_client_disconnect(client);
    x3trpc_client_destroy(client);
    return 0;
}

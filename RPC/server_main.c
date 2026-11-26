/**
 * @file server_main.c
 * @brief Production Standalone x3tRPC Server Daemon.
 */

#ifndef _CRT_SECURE_NO_WARNINGS
#  define _CRT_SECURE_NO_WARNINGS
#endif

#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <signal.h>
#include <inttypes.h>
#include <limits.h>
#include <errno.h>

#if defined(_WIN32)
#  ifndef WIN32_LEAN_AND_MEAN
#    define WIN32_LEAN_AND_MEAN
#  endif
#  include <windows.h>
#else
#  include <unistd.h>
#  include <sys/utsname.h>
#endif

#include "x3tRPC.h"
#include "x3t_logger.h"

static volatile sig_atomic_t g_running = 1;

#if defined(_WIN32)
static BOOL WINAPI console_handler(DWORD signal) {
    if (signal == CTRL_C_EVENT || signal == CTRL_BREAK_EVENT || signal == CTRL_CLOSE_EVENT) {
        g_running = 0;
        return TRUE;
    }
    return FALSE;
}
#else
static void sig_handler(int sig) {
    (void)sig;
    g_running = 0;
}
#endif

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

static size_t bounded_strlen(const char* s, size_t max_len) {
    size_t n = 0;
    if (!s)
        return 0;
    while (n < max_len && s[n] != '\0')
        n++;
    return n;
}

/* ========================================================================== */
/* RPC Procedures                                                             */
/* ========================================================================== */

static int32_t proc_math_add(x3trpc_server_t* server,
                             const x3trpc_call_info_t* call,
                             x3trpc_arg_t* args,
                             size_t arg_count,
                             void* userptr,
                             void* ctxptr) {
    (void)server; (void)call; (void)userptr; (void)ctxptr;
    if (arg_count < 3u || !args[0].data || !args[1].data || !args[2].data)
        return X3TRPC_ERR_INVALID_ARG;
    if (args[0].elem_size != sizeof(int32_t) || args[1].elem_size != sizeof(int32_t) ||
        args[2].elem_size != sizeof(int32_t) || args[0].count < 1u ||
        args[1].count < 1u || args[2].capacity < 1u)
        return X3TRPC_ERR_INVALID_ARG;

    int32_t a = *(const int32_t*)args[0].data;
    int32_t b = *(const int32_t*)args[1].data;
    int64_t sum = (int64_t)a + (int64_t)b;
    if (sum < (int64_t)INT32_MIN || sum > (int64_t)INT32_MAX)
        return X3TRPC_ERR_OVERFLOW;

    *(int32_t*)args[2].data = (int32_t)sum;
    args[2].count = 1u;
    return X3TRPC_OK;
}

static int32_t proc_math_multiply(x3trpc_server_t* server,
                                  const x3trpc_call_info_t* call,
                                  x3trpc_arg_t* args,
                                  size_t arg_count,
                                  void* userptr,
                                  void* ctxptr) {
    (void)server; (void)call; (void)userptr; (void)ctxptr;
    if (arg_count < 3u || !args[0].data || !args[1].data || !args[2].data)
        return X3TRPC_ERR_INVALID_ARG;
    if (args[0].elem_size != sizeof(int32_t) || args[1].elem_size != sizeof(int32_t) ||
        args[2].elem_size != sizeof(int32_t) || args[0].count < 1u ||
        args[1].count < 1u || args[2].capacity < 1u)
        return X3TRPC_ERR_INVALID_ARG;

    int32_t a = *(const int32_t*)args[0].data;
    int32_t b = *(const int32_t*)args[1].data;
    int64_t prod = (int64_t)a * (int64_t)b;
    if (prod < (int64_t)INT32_MIN || prod > (int64_t)INT32_MAX)
        return X3TRPC_ERR_OVERFLOW;

    *(int32_t*)args[2].data = (int32_t)prod;
    args[2].count = 1u;
    return X3TRPC_OK;
}

static int32_t proc_array_sum(x3trpc_server_t* server,
                              const x3trpc_call_info_t* call,
                              x3trpc_arg_t* args,
                              size_t arg_count,
                              void* userptr,
                              void* ctxptr) {
    (void)server; (void)call; (void)userptr; (void)ctxptr;
    if (arg_count < 2u || !args[1].data)
        return X3TRPC_ERR_INVALID_ARG;
    if (args[0].elem_size != sizeof(int32_t) || args[1].elem_size != sizeof(int64_t) ||
        args[1].capacity < 1u)
        return X3TRPC_ERR_INVALID_ARG;
    if (args[0].count > 0 && !args[0].data)
        return X3TRPC_ERR_INVALID_ARG;

    const int32_t* items = (const int32_t*)args[0].data;
    uint32_t count = args[0].count;
    int64_t total = 0;
    for (uint32_t i = 0; i < count; ++i)
        total += (int64_t)items[i];

    *(int64_t*)args[1].data = total;
    args[1].count = 1u;
    return X3TRPC_OK;
}

static int32_t proc_system_echo(x3trpc_server_t* server,
                                const x3trpc_call_info_t* call,
                                x3trpc_arg_t* args,
                                size_t arg_count,
                                void* userptr,
                                void* ctxptr) {
    (void)server; (void)call; (void)userptr; (void)ctxptr;
    if (arg_count < 2u || !args[1].data || args[1].capacity == 0)
        return X3TRPC_ERR_INVALID_ARG;
    if (args[0].elem_size != 1u || args[1].elem_size != 1u)
        return X3TRPC_ERR_INVALID_ARG;

    const char* in = (const char*)args[0].data;
    char* out = (char*)args[1].data;
    size_t in_len = (in && args[0].count > 0) ? bounded_strlen(in, (size_t)args[0].count) : 0u;
    size_t max_copy = (size_t)args[1].capacity - 1u;
    size_t copy_len = X3T_MIN(in_len, max_copy);
    if (copy_len > 0)
        memcpy(out, in, copy_len);
    out[copy_len] = '\0';
    args[1].count = (uint32_t)(copy_len + 1u);
    return X3TRPC_OK;
}

static int32_t proc_system_info(x3trpc_server_t* server,
                                const x3trpc_call_info_t* call,
                                x3trpc_arg_t* args,
                                size_t arg_count,
                                void* userptr,
                                void* ctxptr) {
    (void)server; (void)call; (void)userptr; (void)ctxptr;
    if (arg_count < 1u || !args[0].data || args[0].elem_size != 1u || args[0].capacity < 64u)
        return X3TRPC_ERR_INVALID_ARG;

    char* out = (char*)args[0].data;
#if defined(_WIN32)
    snprintf(out, (size_t)args[0].capacity, "Windows x3tRPC Server PID=%lu, Cores=%u",
             (unsigned long)GetCurrentProcessId(), x3t_hardware_concurrency());
#else
    struct utsname un;
    if (uname(&un) == 0)
        snprintf(out, (size_t)args[0].capacity,
                 "Linux x3tRPC Server host=%s sys=%s rel=%s arch=%s cores=%u",
                 un.nodename, un.sysname, un.release, un.machine, x3t_hardware_concurrency());
    else
        snprintf(out, (size_t)args[0].capacity, "Linux x3tRPC Server PID=%d cores=%u",
                 (int)getpid(), x3t_hardware_concurrency());
#endif
    out[args[0].capacity - 1u] = '\0';
    args[0].count = (uint32_t)(bounded_strlen(out, (size_t)args[0].capacity - 1u) + 1u);
    return X3TRPC_OK;
}

static int32_t proc_system_time(x3trpc_server_t* server,
                                const x3trpc_call_info_t* call,
                                x3trpc_arg_t* args,
                                size_t arg_count,
                                void* userptr,
                                void* ctxptr) {
    (void)server; (void)call; (void)userptr; (void)ctxptr;
    if (arg_count < 1u || !args[0].data || args[0].elem_size != sizeof(uint64_t) || args[0].capacity < 1u)
        return X3TRPC_ERR_INVALID_ARG;
    *(uint64_t*)args[0].data = x3t_time_ms();
    args[0].count = 1u;
    return X3TRPC_OK;
}

static bool print_session_cb(x3trpc_server_t* server, const x3trpc_conn_stats_t* conn, void* userptr) {
    (void)server; (void)userptr;
    char ep_buf[128] = {0};
    if (x3t_endpoint_to_string(ep_buf, sizeof(ep_buf), &conn->peer) != X3T_OK)
        snprintf(ep_buf, sizeof(ep_buf), "<unknown>");
    printf("  [SESSION] sid=0x%016" PRIx64 " peer=%s dur=%" PRIu64 "ms rtt=%ums rx=%" PRIu64 "B/s tx=%" PRIu64 "B/s\n",
           conn->session_id, ep_buf, conn->duration_ms, conn->ping.rtt_ms,
           conn->bytes_rcvd_per_sec, conn->bytes_sent_per_sec);
    return true;
}

static void print_usage(const char* prog) {
    printf("Usage: %s [options]\n", prog);
    printf("  -b, --bind <ip>               Bind IP address (default: 127.0.0.1)\n");
    printf("  -p, --port <port>             Bind Port 0..65535 (default: 8080)\n");
    printf("  -w, --workers <count>         Worker threads 1..64 (default: 4)\n");
    printf("  -s, --secret <token>          Auth token (or env X3TRPC_AUTH_SECRET)\n");
    printf("      --no-auth                 Disable authentication\n");
    printf("      --tcp                     Use TCP instead of UDP\n");
    printf("      --checksum                Require RPC CRC32-C packet checksums\n");
    printf("      --ban-ip-only             Key brute-force bans by IP only\n");
    printf("      --session-timeout <ms>    Session inactivity timeout (default: 5000)\n");
    printf("      --show-sessions           Print active sessions in status report\n");
    printf("  -h, --help                    Show this help message\n");
}

/* ========================================================================== */
/* Main Server Entry Point                                                    */
/* ========================================================================== */

int main(int argc, char* argv[]) {
    const char* bind_ip         = "127.0.0.1";
    uint16_t    bind_port       = 8080u;
    uint32_t    workers         = 4u;
    const char* secret          = getenv("X3TRPC_AUTH_SECRET");
    bool        use_tcp         = false;
    bool        enable_checksum = false;
    bool        ban_ip_only     = false;
    bool        show_sessions   = false;
    uint32_t    session_tmo_ms  = X3TRPC_DEFAULT_SESSION_TIMEOUT_MS;

    if (secret && secret[0] == '\0')
        secret = NULL;

    for (int i = 1; i < argc; ++i) {
        if (strcmp(argv[i], "-p") == 0 || strcmp(argv[i], "--port") == 0) {
            uint32_t parsed_port = 0;
            if (i + 1 >= argc || !parse_u32_range(argv[++i], 0u, 65535u, &parsed_port)) {
                fprintf(stderr, "[ERROR] Invalid --port value (expected 0..65535)\n");
                return 1;
            }
            bind_port = (uint16_t)parsed_port;
        } else if (strcmp(argv[i], "-b") == 0 || strcmp(argv[i], "--bind") == 0) {
            if (i + 1 >= argc) {
                fprintf(stderr, "[ERROR] Missing argument for %s\n", argv[i]);
                return 1;
            }
            bind_ip = argv[++i];
        } else if (strcmp(argv[i], "-w") == 0 || strcmp(argv[i], "--workers") == 0) {
            if (i + 1 >= argc || !parse_u32_range(argv[++i], 1u, 64u, &workers)) {
                fprintf(stderr, "[ERROR] Invalid --workers value (expected 1..64)\n");
                return 1;
            }
        } else if (strcmp(argv[i], "-s") == 0 || strcmp(argv[i], "--secret") == 0) {
            if (i + 1 >= argc || argv[i + 1][0] == '\0') {
                fprintf(stderr, "[ERROR] --secret requires a non-empty token\n");
                return 1;
            }
            secret = argv[++i];
        } else if (strcmp(argv[i], "--session-timeout") == 0) {
            if (i + 1 >= argc || !parse_u32_range(argv[++i], 100u, 3600000u, &session_tmo_ms)) {
                fprintf(stderr, "[ERROR] Invalid --session-timeout value (expected 100..3600000 ms)\n");
                return 1;
            }
        } else if (strcmp(argv[i], "--tcp") == 0)
            use_tcp = true;
        else if (strcmp(argv[i], "--no-auth") == 0)
            secret = NULL;
        else if (strcmp(argv[i], "--checksum") == 0)
            enable_checksum = true;
        else if (strcmp(argv[i], "--ban-ip-only") == 0)
            ban_ip_only = true;
        else if (strcmp(argv[i], "--show-sessions") == 0)
            show_sessions = true;
        else if (strcmp(argv[i], "-h") == 0 || strcmp(argv[i], "--help") == 0) {
            print_usage(argv[0]);
            return 0;
        } else {
            fprintf(stderr, "[ERROR] Unknown option: %s\n", argv[i]);
            print_usage(argv[0]);
            return 1;
        }
    }

#if defined(_WIN32)
    SetConsoleCtrlHandler(console_handler, TRUE);
#else
    signal(SIGINT, sig_handler);
    signal(SIGTERM, sig_handler);
    signal(SIGPIPE, SIG_IGN);
#endif

    printf("=================================================================\n");
    printf("                  x3tRPC Server Daemon                           \n");
    printf("=================================================================\n");
    printf("  Transport   : %s\n", use_tcp ? "TCP Stream" : "UDP Datagram");
    printf("  Bind Address: %s:%u\n", bind_ip, (unsigned)bind_port);
    printf("  Workers     : %u\n", workers);
    printf("  Auth Mode   : %s\n", secret ? "enabled (secret configured)" : "<disabled>");
    printf("  CRC32-C     : %s\n", enable_checksum ? "required" : "disabled");
    printf("  Ban Keying  : %s\n", ban_ip_only ? "IP-only" : "IP+port");
    printf("=================================================================\n");

    x3t_logger_init("logs");
    x3t_log_message("x3tRPC Server starting on %s:%u (transport=%s, workers=%u, auth=%s, crc=%s)",
                    bind_ip, (unsigned)bind_port, use_tcp ? "TCP Stream" : "UDP Datagram",
                    workers, secret ? "enabled" : "disabled", enable_checksum ? "on" : "off");

    x3trpc_server_t* server = NULL;
    x3trpc_server_config_t scfg;
    memset(&scfg, 0, sizeof(scfg));
    scfg.bind_ip                      = bind_ip;
    scfg.bind_port                    = bind_port;
    scfg.worker_count                 = workers;
    scfg.auth_secret                  = secret;
    scfg.session_timeout_ms           = session_tmo_ms;
    scfg.enable_checksum              = enable_checksum;
    scfg.ban_policy.enabled           = true;
    scfg.ban_policy.max_free_failures = 3u;
    scfg.ban_policy.initial_ban_ms    = 1000u;
    scfg.ban_policy.backoff_factor    = 2u;
    scfg.ban_policy.max_ban_ms        = 60000u;
    scfg.ban_policy.silent_drop       = true;
    scfg.ban_policy.ban_by_ip_only    = ban_ip_only;
    scfg.transport_ops                = use_tcp ? &x3t_transport_tcp_ops : &x3t_transport_udp_ops;

    if (x3trpc_server_create(&server, &scfg) != X3TRPC_OK) {
        fprintf(stderr, "[ERROR] Failed to create x3tRPC server.\n");
        x3t_logger_close();
        return 1;
    }

    proc_argd_t add_args[3] = {
        { X3TRPC_TYPE_INT32, X3TRPC_ARG_IN,  sizeof(int32_t), 1u, "a" },
        { X3TRPC_TYPE_INT32, X3TRPC_ARG_IN,  sizeof(int32_t), 1u, "b" },
        { X3TRPC_TYPE_INT32, X3TRPC_ARG_OUT, sizeof(int32_t), 1u, "result" }
    };
    x3trpc_proc_desc_t add_desc = {
        "math.add", 0u, 0u, add_args, X3T_COUNT(add_args), proc_math_add, NULL, NULL
    };
    uint32_t id_add = 0;
    x3trpc_server_register_proc(server, &add_desc, &id_add);

    proc_argd_t mul_args[3] = {
        { X3TRPC_TYPE_INT32, X3TRPC_ARG_IN,  sizeof(int32_t), 1u, "a" },
        { X3TRPC_TYPE_INT32, X3TRPC_ARG_IN,  sizeof(int32_t), 1u, "b" },
        { X3TRPC_TYPE_INT32, X3TRPC_ARG_OUT, sizeof(int32_t), 1u, "result" }
    };
    x3trpc_proc_desc_t mul_desc = {
        "math.multiply", 0u, 0u, mul_args, X3T_COUNT(mul_args), proc_math_multiply, NULL, NULL
    };
    uint32_t id_mul = 0;
    x3trpc_server_register_proc(server, &mul_desc, &id_mul);

    proc_argd_t sum_args[2] = {
        { X3TRPC_TYPE_INT32, X3TRPC_ARG_IN | X3TRPC_ARG_VARLEN, sizeof(int32_t), 256u, "items" },
        { X3TRPC_TYPE_INT64, X3TRPC_ARG_OUT, sizeof(int64_t), 1u, "total" }
    };
    x3trpc_proc_desc_t sum_desc = {
        "array.sum", 0u, 0u, sum_args, X3T_COUNT(sum_args), proc_array_sum, NULL, NULL
    };
    uint32_t id_sum = 0;
    x3trpc_server_register_proc(server, &sum_desc, &id_sum);

    proc_argd_t echo_args[2] = {
        { X3TRPC_TYPE_STRING, X3TRPC_ARG_IN,  1u, 512u, "in" },
        { X3TRPC_TYPE_STRING, X3TRPC_ARG_OUT, 1u, 512u, "out" }
    };
    x3trpc_proc_desc_t echo_desc = {
        "system.echo", X3TRPC_HIGHPRIOR, 0u, echo_args, X3T_COUNT(echo_args), proc_system_echo, NULL, NULL
    };
    uint32_t id_echo = 0;
    x3trpc_server_register_proc(server, &echo_desc, &id_echo);

    proc_argd_t info_args[1] = {
        { X3TRPC_TYPE_STRING, X3TRPC_ARG_OUT, 1u, 512u, "info" }
    };
    x3trpc_proc_desc_t info_desc = {
        "system.info", 0u, 0u, info_args, X3T_COUNT(info_args), proc_system_info, NULL, NULL
    };
    uint32_t id_info = 0;
    x3trpc_server_register_proc(server, &info_desc, &id_info);

    proc_argd_t time_args[1] = {
        { X3TRPC_TYPE_UINT64, X3TRPC_ARG_OUT, sizeof(uint64_t), 1u, "time_ms" }
    };
    x3trpc_proc_desc_t time_desc = {
        "system.time", 0u, 0u, time_args, X3T_COUNT(time_args), proc_system_time, NULL, NULL
    };
    uint32_t id_time = 0;
    x3trpc_server_register_proc(server, &time_desc, &id_time);

    if (x3trpc_server_start(server) != X3TRPC_OK) {
        fprintf(stderr, "[ERROR] Failed to start x3tRPC server.\n");
        x3trpc_server_destroy(server);
        x3t_logger_close();
        return 1;
    }

    x3t_endpoint_t ep;
    x3trpc_server_get_endpoint(server, &ep);
    char ep_str[128] = {0};
    if (x3t_endpoint_to_string(ep_str, sizeof(ep_str), &ep) != X3T_OK)
        snprintf(ep_str, sizeof(ep_str), "%s:%u", bind_ip, (unsigned)bind_port);

    printf("[x3tRPC] Server listening actively on %s\n", ep_str);
    printf("[x3tRPC] Registered procedures:\n");
    printf("         [id=%u] math.add(int32, int32) -> int32\n", id_add);
    printf("         [id=%u] math.multiply(int32, int32) -> int32\n", id_mul);
    printf("         [id=%u] array.sum(int32[]) -> int64\n", id_sum);
    printf("         [id=%u] system.echo(string) -> string (HIGHPRIOR)\n", id_echo);
    printf("         [id=%u] system.info() -> string\n", id_info);
    printf("         [id=%u] system.time() -> uint64\n", id_time);
    printf("[x3tRPC] Ready for client calls. Press Ctrl+C to terminate.\n\n");

    x3t_log_message("Server listening actively on %s", ep_str);
    x3t_log_message("Procedures: math.add(%u), math.multiply(%u), array.sum(%u), system.echo(%u), system.info(%u), system.time(%u)",
                    id_add, id_mul, id_sum, id_echo, id_info, id_time);

    uint64_t last_stat_time = x3t_time_ms();
    while (g_running) {
        x3t_thread_sleep_ms(500u);
        uint64_t now = x3t_time_ms();
        if (now >= last_stat_time && (now - last_stat_time) >= 10000ULL) {
            last_stat_time = now;
            x3trpc_server_stats_t stats;
            if (x3trpc_server_get_stats(server, &stats) == X3TRPC_OK) {
                printf("[STATUS] Req: %" PRIu64 " | Resp: %" PRIu64 " | HighPrior: %" PRIu64
                       " | Sessions: %" PRIu32 " | RX: %" PRIu64 " B/s | TX: %" PRIu64
                       " B/s | Corrupt: %" PRIu32 " | Drops: %" PRIu64 "\n",
                       stats.total_requests_recvd, stats.total_responses_sent,
                       stats.total_highprior_calls, stats.active_sessions,
                       stats.bytes_rcvd_per_sec, stats.bytes_sent_per_sec,
                       stats.total_corrupted_frags, stats.total_banned_drops);
                if (show_sessions)
                    x3trpc_server_enum_sessions(server, print_session_cb, NULL);
                fflush(stdout);

                x3t_log_to_filef("logs/server_activity.log",
                                 "STATUS Req=%" PRIu64 " | Resp=%" PRIu64 " | HighPrior=%" PRIu64
                                 " | Sessions=%" PRIu32 " | RX=%" PRIu64 "B/s | TX=%" PRIu64
                                 "B/s | Corrupt=%" PRIu32 " | Drops=%" PRIu64,
                                 stats.total_requests_recvd, stats.total_responses_sent,
                                 stats.total_highprior_calls, stats.active_sessions,
                                 stats.bytes_rcvd_per_sec, stats.bytes_sent_per_sec,
                                 stats.total_corrupted_frags, stats.total_banned_drops);
            }
        }
    }

    printf("\n[x3tRPC] Shutting down gracefully...\n");
    x3t_log_message("x3tRPC Server shutting down gracefully...");
    x3trpc_server_stop(server);
    x3trpc_server_destroy(server);
    x3t_log_message("x3tRPC Server stopped cleanly.");
    x3t_logger_close();
    printf("[x3tRPC] Server stopped cleanly.\n");

    return 0;
}

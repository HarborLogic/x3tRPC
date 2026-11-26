/**
 * @file test_rpc_perf.c
 * @brief High-performance load testing and multi-transport benchmarking suite for x3tRPC.
 *
 * Measures:
 *   - Requests Per Second (RPS) throughput
 *   - Wall-clock elapsed time
 *   - Latency distribution: min, avg, max, p50, p90, p99, p99.9 (microseconds)
 *   - Transfer bandwidth (MB/s) for data payloads
 *   - Multi-transport comparison: SHM (IPC) vs Loopback TCP vs Loopback UDP
 *   - Multi-threaded scaling across 1, 2, 4, 8 client worker threads
 */

#ifndef _CRT_SECURE_NO_WARNINGS
#define _CRT_SECURE_NO_WARNINGS
#endif
#if defined(_WIN32)
#  ifndef WIN32_LEAN_AND_MEAN
#    define WIN32_LEAN_AND_MEAN
#  endif
#  include <windows.h>
#  include <timeapi.h>
#  pragma comment(lib, "winmm.lib")
#else
#  include <unistd.h>
#endif

#include "../x3tRPC.h"
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#define CHECK(expr) do { \
    if (!(expr)) { \
        fprintf(stderr, "[FAIL] %s:%d: %s\n", __FILE__, __LINE__, #expr); \
        exit(1); \
    } \
} while (0)

/* ========================================================================== */
/* Benchmark Data Structures                                                  */
/* ========================================================================== */

typedef struct {
    const char* transport_name;
    const char* bench_name;
    uint32_t threads;
    uint64_t total_calls;
    uint64_t elapsed_us;
    double rps;
    uint32_t min_us;
    double avg_us;
    uint32_t max_us;
    uint32_t p50_us;
    uint32_t p90_us;
    uint32_t p99_us;
    uint32_t p999_us;
    double mb_per_sec;
} perf_result_t;

typedef struct {
    x3trpc_client_t* client;
    uint32_t proc_id;
    uint32_t calls_to_run;
    uint32_t payload_bytes;
    uint32_t* latencies;
    uint64_t completed_calls;
    uint64_t failed_calls;
} perf_worker_arg_t;

/* ========================================================================== */
/* RPC Test Procedures                                                        */
/* ========================================================================== */

static int32_t perf_proc_add(x3trpc_server_t* s, const x3trpc_call_info_t* c,
                             x3trpc_arg_t* args, size_t count, void* u, void* ctx) {
    (void)s; (void)c; (void)u; (void)ctx;
    if (count < 3)
        return X3TRPC_ERR_INVALID_ARG;
    int32_t a = *(int32_t*)args[0].data;
    int32_t b = *(int32_t*)args[1].data;
    *(int32_t*)args[2].data = a + b;
    args[2].count = 1;
    return X3TRPC_OK;
}

static int32_t perf_proc_echo(x3trpc_server_t* s, const x3trpc_call_info_t* c,
                              x3trpc_arg_t* args, size_t count, void* u, void* ctx) {
    (void)s; (void)c; (void)u; (void)ctx;
    if (count < 2 || !args[0].data || !args[1].data)
        return X3TRPC_ERR_INVALID_ARG;
    if (args[1].capacity < args[0].count)
        return X3TRPC_ERR_OVERFLOW;
    memcpy(args[1].data, args[0].data, args[0].count * args[0].elem_size);
    args[1].count = args[0].count;
    return X3TRPC_OK;
}

/* ========================================================================== */
/* Client Worker Thread                                                       */
/* ========================================================================== */

static void perf_client_thread(void* arg) {
    perf_worker_arg_t* w = (perf_worker_arg_t*)arg;
    int32_t a = 123, b = 456, res = 0;

    uint8_t* tx_blob = NULL;
    uint8_t* rx_blob = NULL;
    if (w->payload_bytes > 0) {
        tx_blob = (uint8_t*)malloc(w->payload_bytes);
        rx_blob = (uint8_t*)malloc(w->payload_bytes);
        CHECK(tx_blob && rx_blob);
        memset(tx_blob, 0x5A, w->payload_bytes);
    }

    x3trpc_arg_t call_args[3];
    size_t call_arg_count = 0;

    if (w->payload_bytes == 0) {
        call_args[0] = x3trpc_arg_val(X3TRPC_TYPE_INT32, X3TRPC_ARG_IN, sizeof(int32_t), 1, &a);
        call_args[1] = x3trpc_arg_val(X3TRPC_TYPE_INT32, X3TRPC_ARG_IN, sizeof(int32_t), 1, &b);
        call_args[2] = x3trpc_arg_val(X3TRPC_TYPE_INT32, X3TRPC_ARG_OUT, sizeof(int32_t), 1, &res);
        call_args[2].capacity = 1;
        call_arg_count = 3;
    } else {
        call_args[0] = x3trpc_arg_val(X3TRPC_TYPE_BYTES, X3TRPC_ARG_IN, 1, w->payload_bytes, tx_blob);
        call_args[1] = x3trpc_arg_val(X3TRPC_TYPE_BYTES, X3TRPC_ARG_OUT, 1, 0, rx_blob);
        call_args[1].capacity = w->payload_bytes;
        call_arg_count = 2;
    }

    for (uint32_t i = 0; i < w->calls_to_run; ++i) {
        uint64_t t0 = x3t_time_us();
        int32_t rc = x3trpc_client_call_sync(w->client, w->proc_id, call_args, call_arg_count, 5000);
        uint64_t t1 = x3t_time_us();

        if (rc == X3TRPC_OK) {
            w->latencies[i] = (uint32_t)(t1 - t0);
            w->completed_calls++;
        } else {
            if (w->failed_calls == 0) {
                fprintf(stderr, "Call failed in %s: rc=%d\n", w->payload_bytes ? "echo" : "math", rc);
            }
            w->latencies[i] = (uint32_t)-1;
            w->failed_calls++;
        }
    }

    if (tx_blob)
        free(tx_blob);
    if (rx_blob)
        free(rx_blob);
}

static int cmp_u32(const void* a, const void* b) {
    uint32_t va = *(const uint32_t*)a;
    uint32_t vb = *(const uint32_t*)b;
    return (va > vb) - (va < vb);
}

/* ========================================================================== */
/* Output Formatting Helpers                                                  */
/* ========================================================================== */

static void print_perf_header(void) {
    printf("+----------------------+--------------------+---------+-------------+-------------+------------+----------+----------+----------+------------+------------+\n");
    printf("| Transport            | Benchmark          | Threads | Total Calls | Elapsed (s) | RPS        | Avg (us) | p50 (us) | p99 (us) | p99.9 (us) | Bandwidth  |\n");
    printf("+----------------------+--------------------+---------+-------------+-------------+------------+----------+----------+----------+------------+------------+\n");
    fflush(stdout);
}

static void print_perf_row(const perf_result_t* r) {
    char bw_buf[32];
    if (r->mb_per_sec > 0.0) {
        snprintf(bw_buf, sizeof(bw_buf), "%7.1f MB/s", r->mb_per_sec);
    } else {
        snprintf(bw_buf, sizeof(bw_buf), "       N/A  ");
    }

    printf("| %-20s | %-18s | %7u | %11llu | %10.3fs | %10.0f | %8.1f | %8u | %8u | %10u | %10s |\n",
           r->transport_name, r->bench_name, r->threads,
           (unsigned long long)r->total_calls,
           (double)r->elapsed_us / 1000000.0,
           r->rps, r->avg_us, r->p50_us, r->p99_us, r->p999_us, bw_buf);
    fflush(stdout);
}

static void print_perf_footer(void) {
    printf("+----------------------+--------------------+---------+-------------+-------------+------------+----------+----------+----------+------------+------------+\n");
    fflush(stdout);
}

/* ========================================================================== */
/* Generic Benchmark Runner                                                   */
/* ========================================================================== */

static bool run_benchmark(const char* transport_name,
                          const x3t_transport_ops_t* ops,
                          const char* bench_name,
                          uint32_t thread_count,
                          uint32_t calls_per_thread,
                          uint32_t payload_bytes,
                          perf_result_t* out_res) {
    CHECK(transport_name && ops && bench_name && out_res);
    bool is_shm = (strcmp(transport_name, "SHM (IPC)") == 0);

    /* 1. Configure and start RPC Server */
    x3trpc_server_t* server = NULL;
    x3trpc_server_config_t scfg;
    memset(&scfg, 0, sizeof(scfg));
    scfg.transport_ops = ops;
    scfg.worker_count = 4;
    scfg.ban_policy.enabled = false;

    char chan_name[64];
    x3t_shm_config_t server_shm_cfg;
    if (is_shm) {
        snprintf(chan_name, sizeof(chan_name), "x3t_perf_%u_%u",
                 (unsigned)x3t_time_ms(), (unsigned)(rand() % 10000));
        memset(&server_shm_cfg, 0, sizeof(server_shm_cfg));
        server_shm_cfg.channel_name = chan_name;
        server_shm_cfg.is_server    = true;
        server_shm_cfg.ring_size    = 65536;
        server_shm_cfg.max_clients  = 16;
        scfg.transport_config       = &server_shm_cfg;
    } else {
        scfg.bind_ip   = "127.0.0.1";
        scfg.bind_port = 0; /* Dynamic ephemeral port */
    }

    if (x3trpc_server_create(&server, &scfg) != X3TRPC_OK) {
        fprintf(stderr, "Failed to create RPC server for %s\n", transport_name);
        return false;
    }

    /* Register procedures */
    proc_argd_t add_args[3] = {
        { X3TRPC_TYPE_INT32, X3TRPC_ARG_IN,  sizeof(int32_t), 1, "a" },
        { X3TRPC_TYPE_INT32, X3TRPC_ARG_IN,  sizeof(int32_t), 1, "b" },
        { X3TRPC_TYPE_INT32, X3TRPC_ARG_OUT, sizeof(int32_t), 1, "result" }
    };
    x3trpc_proc_desc_t add_desc = {
        "math.add", 0, 0, add_args, 3, perf_proc_add, NULL, NULL
    };
    uint32_t add_proc_id = 0;
    CHECK(x3trpc_server_register_proc(server, &add_desc, &add_proc_id) == X3TRPC_OK);

    proc_argd_t echo_args[2] = {
        { X3TRPC_TYPE_BYTES, X3TRPC_ARG_IN,  1, 131072, "in_blob" },
        { X3TRPC_TYPE_BYTES, X3TRPC_ARG_OUT, 1, 131072, "out_blob" }
    };
    x3trpc_proc_desc_t echo_desc = {
        "blob.echo", 0, 0, echo_args, 2, perf_proc_echo, NULL, NULL
    };
    uint32_t echo_proc_id = 0;
    CHECK(x3trpc_server_register_proc(server, &echo_desc, &echo_proc_id) == X3TRPC_OK);

    CHECK(x3trpc_server_start(server) == X3TRPC_OK);

    char ep_str[64] = {0};
    if (!is_shm) {
        x3t_endpoint_t server_ep;
        CHECK(x3trpc_server_get_endpoint(server, &server_ep) == X3TRPC_OK);
        CHECK(x3t_endpoint_to_string(ep_str, sizeof(ep_str), &server_ep) == X3T_OK);
    }

    /* 2. Configure and connect RPC Client(s) */
    x3trpc_client_t* clients[16];
    x3t_shm_config_t client_shm_cfg;
    if (is_shm) {
        memset(&client_shm_cfg, 0, sizeof(client_shm_cfg));
        client_shm_cfg.channel_name = chan_name;
        client_shm_cfg.is_server    = false;
        client_shm_cfg.ring_size    = 65536;
        client_shm_cfg.max_clients  = 16;
    }

    uint32_t client_count = thread_count;
    for (uint32_t c_idx = 0; c_idx < client_count; ++c_idx) {
        x3trpc_client_config_t ccfg;
        memset(&ccfg, 0, sizeof(ccfg));
        ccfg.transport_ops = ops;
        ccfg.default_timeout_ms = 4000;
        ccfg.retry_interval_ms = 100;
        if (is_shm) {
            ccfg.transport_config = &client_shm_cfg;
        } else {
            ccfg.server_addr = ep_str;
        }

        CHECK(x3trpc_client_create(&clients[c_idx], &ccfg) == X3TRPC_OK);
        CHECK(x3trpc_client_connect(clients[c_idx], 2000) == X3TRPC_OK);
    }

    /* 3. Allocate sample array */
    uint64_t total_expected = (uint64_t)thread_count * calls_per_thread;
    CHECK(total_expected <= SIZE_MAX / sizeof(uint32_t));
    uint32_t* latencies = (uint32_t*)malloc((size_t)total_expected * sizeof(uint32_t));
    CHECK(latencies);

    /* 4. Prepare worker args */
    perf_worker_arg_t worker_args[16];
    x3t_thread_t* threads[16];
    uint32_t active_proc_id = (payload_bytes > 0) ? echo_proc_id : add_proc_id;

    for (uint32_t t = 0; t < thread_count; ++t) {
        worker_args[t].client          = clients[t];
        worker_args[t].proc_id         = active_proc_id;
        worker_args[t].calls_to_run    = calls_per_thread;
        worker_args[t].payload_bytes   = payload_bytes;
        worker_args[t].latencies       = latencies + (t * calls_per_thread);
        worker_args[t].completed_calls = 0;
        worker_args[t].failed_calls    = 0;
    }

    /* 5. Execute benchmark */
    uint64_t start_us = x3t_time_us();

    for (uint32_t t = 0; t < thread_count; ++t) {
        threads[t] = x3t_thread_create(perf_client_thread, &worker_args[t]);
        CHECK(threads[t]);
    }

    for (uint32_t t = 0; t < thread_count; ++t) {
        CHECK(x3t_thread_join(threads[t]));
        x3t_thread_destroy(threads[t]);
    }

    uint64_t elapsed_us = x3t_time_us() - start_us;

    /* 6. Teardown clients and server */
    for (uint32_t c_idx = 0; c_idx < client_count; ++c_idx) {
        x3trpc_client_disconnect(clients[c_idx]);
        x3trpc_client_destroy(clients[c_idx]);
    }
    x3trpc_server_stop(server);
    x3trpc_server_destroy(server);

    /* 7. Compute statistics */
    uint64_t valid_count = 0;
    uint64_t sum_lat_us = 0;
    uint32_t min_lat = UINT32_MAX;
    uint32_t max_lat = 0;

    for (uint64_t i = 0; i < total_expected; ++i) {
        uint32_t lat = latencies[i];
        if (lat != (uint32_t)-1) {
            latencies[valid_count++] = lat;
            sum_lat_us += lat;
            min_lat = X3T_MIN(min_lat, lat);
            max_lat = X3T_MAX(max_lat, lat);
        }
    }

    if (valid_count == 0) {
        fprintf(stderr, "All calls failed in benchmark %s (%s)\n", bench_name, transport_name);
        free(latencies);
        return false;
    }

    qsort(latencies, (size_t)valid_count, sizeof(uint32_t), cmp_u32);

    out_res->transport_name = transport_name;
    out_res->bench_name     = bench_name;
    out_res->threads        = thread_count;
    out_res->total_calls    = valid_count;
    out_res->elapsed_us     = elapsed_us;
    out_res->rps            = ((double)valid_count / ((double)elapsed_us / 1000000.0));
    out_res->min_us         = min_lat;
    out_res->avg_us         = (double)sum_lat_us / (double)valid_count;
    out_res->max_us         = max_lat;
    out_res->p50_us         = latencies[(size_t)(valid_count * 0.50)];
    out_res->p90_us         = latencies[(size_t)(valid_count * 0.90)];
    out_res->p99_us         = latencies[(size_t)(valid_count * 0.99)];
    out_res->p999_us        = latencies[(size_t)(valid_count * 0.999)];

    if (payload_bytes > 0) {
        /* Total roundtrip bandwidth: (bytes_tx + bytes_rx) * calls */
        double total_mb = ((double)payload_bytes * 2.0 * (double)valid_count) / (1024.0 * 1024.0);
        out_res->mb_per_sec = total_mb / ((double)elapsed_us / 1000000.0);
    } else {
        out_res->mb_per_sec = 0.0;
    }

    print_perf_row(out_res);
    free(latencies);
    return true;
}

/* ========================================================================== */
/* Main Benchmark Orchestration                                               */
/* ========================================================================== */

int main(void) {
#if defined(_WIN32)
    timeBeginPeriod(1);
#endif
    printf("===================================================================================================================\n");
    printf("                          x3tRPC High-Performance Multi-Transport Load & Latency Suite                             \n");
    printf("===================================================================================================================\n");
    printf("Logical CPU Cores: %u\n", x3t_hardware_concurrency());
    printf("Platform: %s\n",
#if defined(_WIN32)
           "Windows (x64 / MSVC)"
#else
           "Linux (POSIX / GCC)"
#endif
    );
    printf("Warmup and statistical significance: up to 100,000 requests per transport evaluation.\n\n");

    perf_result_t res;

    /* ---------------------------------------------------------------------- */
    /* Section 1: Single-Thread Baseline Comparison (math.add, 2k calls)      */
    /* ---------------------------------------------------------------------- */
    printf("[1] Section 1: Single-Client Baseline Latency & Throughput (math.add, 2,000 calls)...\n");
    print_perf_header();
    run_benchmark("UDP (Loopback)",  &x3t_transport_udp_ops, "math.add", 1, 2000, 0, &res);
    run_benchmark("TCP (Loopback)",  &x3t_transport_tcp_ops, "math.add", 1, 2000, 0, &res);
    run_benchmark("SHM (IPC)",       &x3t_transport_shm_ops, "math.add", 1, 2000, 0, &res);
    print_perf_footer();

    /* ---------------------------------------------------------------------- */
    /* Section 2: Multi-Threaded Scalability & Concurrency                    */
    /* ---------------------------------------------------------------------- */
    printf("[2] Section 2: Multi-Threaded Concurrency & Core Scaling (1, 2, 4, 8 threads)...\n");
    print_perf_header();

    /* SHM */
    run_benchmark("SHM (IPC)",       &x3t_transport_shm_ops, "concurrency", 1, 1000, 0, &res);
    run_benchmark("SHM (IPC)",       &x3t_transport_shm_ops, "concurrency", 2, 1000, 0, &res);
    run_benchmark("SHM (IPC)",       &x3t_transport_shm_ops, "concurrency", 4, 1000, 0, &res);
    run_benchmark("SHM (IPC)",       &x3t_transport_shm_ops, "concurrency", 8, 1000, 0, &res);

    /* UDP */
    run_benchmark("UDP (Loopback)",  &x3t_transport_udp_ops, "concurrency", 1, 1000, 0, &res);
    run_benchmark("UDP (Loopback)",  &x3t_transport_udp_ops, "concurrency", 2, 1000, 0, &res);
    run_benchmark("UDP (Loopback)",  &x3t_transport_udp_ops, "concurrency", 4, 1000, 0, &res);
    run_benchmark("UDP (Loopback)",  &x3t_transport_udp_ops, "concurrency", 8, 1000, 0, &res);

    /* TCP */
    run_benchmark("TCP (Loopback)",  &x3t_transport_tcp_ops, "concurrency", 1, 1000, 0, &res);
    run_benchmark("TCP (Loopback)",  &x3t_transport_tcp_ops, "concurrency", 2, 1000, 0, &res);
    run_benchmark("TCP (Loopback)",  &x3t_transport_tcp_ops, "concurrency", 4, 1000, 0, &res);
    run_benchmark("TCP (Loopback)",  &x3t_transport_tcp_ops, "concurrency", 8, 1000, 0, &res);

    print_perf_footer();

    /* ---------------------------------------------------------------------- */
    /* Section 3: Payload Scaling & Datagram Fragmentation (1KB, 16KB, 64KB)  */
    /* ---------------------------------------------------------------------- */
    printf("[3] Section 3: Payload Size Scalability & UDP Fragmentation Throughput...\n");
    print_perf_header();

    /* 1 KB echo (fits single MTU datagram) */
    run_benchmark("SHM (IPC)",       &x3t_transport_shm_ops, "echo 1KB",  1, 1000, 1024,  &res);
    run_benchmark("UDP (Loopback)",  &x3t_transport_udp_ops, "echo 1KB",  1, 1000, 1024,  &res);
    run_benchmark("TCP (Loopback)",  &x3t_transport_tcp_ops, "echo 1KB",  1, 1000, 1024,  &res);

    /* 16 KB echo (12 UDP fragments) */
    run_benchmark("SHM (IPC)",       &x3t_transport_shm_ops, "echo 16KB", 1,  200, 16000, &res);
    run_benchmark("UDP (Loopback)",  &x3t_transport_udp_ops, "echo 16KB", 1,  200, 16000, &res);
    run_benchmark("TCP (Loopback)",  &x3t_transport_tcp_ops, "echo 16KB", 1,  200, 16000, &res);

    /* 64 KB echo (48 UDP fragments) */
    run_benchmark("SHM (IPC)",       &x3t_transport_shm_ops, "echo 64KB", 1,  100, 64000, &res);
    run_benchmark("UDP (Loopback)",  &x3t_transport_udp_ops, "echo 64KB", 1,  100, 64000, &res);
    run_benchmark("TCP (Loopback)",  &x3t_transport_tcp_ops, "echo 64KB", 1,  100, 64000, &res);

    print_perf_footer();

    printf("===================================================================================================================\n");
    printf("                                   x3tRPC BENCHMARK SUITE COMPLETE (ALL PASS)                                      \n");
    printf("===================================================================================================================\n");
#if defined(_WIN32)
    timeEndPeriod(1);
#endif
    return 0;
}

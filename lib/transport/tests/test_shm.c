/**
 * @file test_shm.c
 * @brief Comprehensive cross-platform and multi-process test suite for the
 *        x3t Shared Memory (SHM) IPC transport driver (Windows & POSIX).
 *
 * Supports real OS-level multi-process testing via self-spawning child modes:
 *   test_shm --child-echo <channel_name> <msg_count>
 *   test_shm --child-wrap <channel_name> <target_bytes>
 */

#if !defined(_WIN32)
  #ifndef _POSIX_C_SOURCE
    #define _POSIX_C_SOURCE 200809L
  #endif
#else
  #ifndef _CRT_SECURE_NO_WARNINGS
    #define _CRT_SECURE_NO_WARNINGS
  #endif
  #ifndef WIN32_LEAN_AND_MEAN
    #define WIN32_LEAN_AND_MEAN
  #endif
#endif

#include <stdio.h>
#include <stdlib.h>
#include <stdint.h>
#include <stddef.h>
#include <stdbool.h>
#include <string.h>

#if defined(_WIN32)
  #include <windows.h>
#else
  #include <unistd.h>
  #include <errno.h>
  #include <time.h>
  #include <signal.h>
  #include <sys/types.h>
  #include <sys/wait.h>
#endif

#include "transport.h"
#include "transport_shm.h"
#include "transport_shm_internal.h"
#include "x3t_mempool.h"
#include "x3t_thread.h"

/* ========================================================================== */
/* Test Assertion & Utility Helpers                                           */
/* ========================================================================== */

static const char* g_argv0 = NULL;

static void test_fail(const char* file, int line, const char* expr) {
    fprintf(stderr, "FAIL [%s:%d]: assertion failed: %s\n", file, line, expr);
    fflush(stderr);
    exit(1);
}

#define TEST_CHECK(cond) \
    ((cond) ? (void)0 : test_fail(__FILE__, __LINE__, #cond))

static uint32_t test_get_pid(void) {
#if defined(_WIN32)
    return (uint32_t)GetCurrentProcessId();
#else
    return (uint32_t)getpid();
#endif
}

static uint64_t test_now_us(void) {
#if defined(_WIN32)
    static LARGE_INTEGER s_freq = { 0 };
    LARGE_INTEGER now;
    if (s_freq.QuadPart == 0) {
        QueryPerformanceFrequency(&s_freq);
    }
    QueryPerformanceCounter(&now);
    uint64_t sec = (uint64_t)(now.QuadPart / s_freq.QuadPart);
    uint64_t rem = (uint64_t)(now.QuadPart % s_freq.QuadPart);
    return sec * 1000000ull + (rem * 1000000ull) / (uint64_t)s_freq.QuadPart;
#else
    struct timespec ts;
    TEST_CHECK(clock_gettime(CLOCK_MONOTONIC, &ts) == 0);
    return (uint64_t)ts.tv_sec * 1000000ull + (uint64_t)(ts.tv_nsec / 1000l);
#endif
}

static void test_make_channel_name(char* out, size_t out_len, const char* tag) {
    int n = snprintf(out, out_len, "x3t_%s_%lu", tag, (unsigned long)test_get_pid());
    TEST_CHECK(n > 0 && (size_t)n < out_len);
}

/* ========================================================================== */
/* Deterministic Payload Generation & Verification Helpers                    */
/* ========================================================================== */

#define TEST_REQ_SALT   (0x13579BDFu)
#define TEST_REPLY_SALT (0xA5A55A5Au)
#define TEST_HDR_BYTES  (12u)

static void write_u32_le(uint8_t* p, uint32_t v) {
    p[0] = (uint8_t)(v & 0xFFu);
    p[1] = (uint8_t)((v >> 8) & 0xFFu);
    p[2] = (uint8_t)((v >> 16) & 0xFFu);
    p[3] = (uint8_t)((v >> 24) & 0xFFu);
}

static uint32_t read_u32_le(const uint8_t* p) {
    return ((uint32_t)p[0]) |
           ((uint32_t)p[1] << 8) |
           ((uint32_t)p[2] << 16) |
           ((uint32_t)p[3] << 24);
}

static uint32_t compute_checksum(const uint8_t* body, size_t body_len, uint32_t seq, uint32_t salt) {
    uint32_t h = 2166136261u ^ seq ^ (salt * 16777619u);
    size_t i = 0u;
    while (i + 4u <= body_len) {
        uint32_t w = read_u32_le(body + i);
        h = (h ^ w) * 16777619u;
        i += 4u;
    }
    while (i < body_len) {
        h = (h ^ (uint32_t)body[i]) * 16777619u;
        i++;
    }
    return h;
}

static void fill_payload(uint8_t* buf, size_t len, uint32_t seq, uint32_t salt) {
    if (len == 0u) {
        return;
    }
    if (len < TEST_HDR_BYTES) {
        uint32_t s = seq * 2654435761u ^ salt;
        for (size_t i = 0u; i < len; i++) {
            s = s * 1664525u + 1013904223u;
            buf[i] = (uint8_t)((s >> 16) & 0xFFu);
        }
        return;
    }

    size_t body_len = len - TEST_HDR_BYTES;
    uint8_t* body = buf + TEST_HDR_BYTES;
    uint32_t state = (seq + 1u) * 2654435761u ^ salt;
    size_t i = 0u;
    while (i + 4u <= body_len) {
        state = state * 1664525u + 1013904223u;
        write_u32_le(body + i, state);
        i += 4u;
    }
    while (i < body_len) {
        state = state * 1664525u + 1013904223u;
        body[i] = (uint8_t)((state >> 16) & 0xFFu);
        i++;
    }

    uint32_t csum = compute_checksum(body, body_len, seq, salt);
    write_u32_le(buf + 0u, seq);
    write_u32_le(buf + 4u, salt);
    write_u32_le(buf + 8u, csum);
}

static bool verify_payload(const uint8_t* buf, size_t len, uint32_t expected_seq, uint32_t expected_salt) {
    if (len == 0u) {
        return true;
    }
    if (!buf) {
        return false;
    }
    if (len < TEST_HDR_BYTES) {
        uint32_t s = expected_seq * 2654435761u ^ expected_salt;
        for (size_t i = 0u; i < len; i++) {
            s = s * 1664525u + 1013904223u;
            if (buf[i] != (uint8_t)((s >> 16) & 0xFFu)) {
                return false;
            }
        }
        return true;
    }

    uint32_t got_seq  = read_u32_le(buf + 0u);
    uint32_t got_salt = read_u32_le(buf + 4u);
    uint32_t got_csum = read_u32_le(buf + 8u);
    if (got_seq != expected_seq || got_salt != expected_salt) {
        return false;
    }

    const uint8_t* body = buf + TEST_HDR_BYTES;
    size_t body_len = len - TEST_HDR_BYTES;
    uint32_t calc_csum = compute_checksum(body, body_len, expected_seq, expected_salt);
    if (got_csum != calc_csum) {
        return false;
    }

    uint32_t state = (expected_seq + 1u) * 2654435761u ^ expected_salt;
    size_t i = 0u;
    while (i + 4u <= body_len) {
        state = state * 1664525u + 1013904223u;
        if (read_u32_le(body + i) != state) {
            return false;
        }
        i += 4u;
    }
    while (i < body_len) {
        state = state * 1664525u + 1013904223u;
        if (body[i] != (uint8_t)((state >> 16) & 0xFFu)) {
            return false;
        }
        i++;
    }
    return true;
}

/* ========================================================================== */
/* Cross-Platform Child Process Spawn / Wait Helpers                          */
/* ========================================================================== */

typedef struct test_child_proc {
#if defined(_WIN32)
    HANDLE   h_process;
#else
    pid_t    pid;
#endif
    uint32_t pid_u32;
} test_child_proc_t;

static void test_spawn_child(test_child_proc_t* out_child,
                             const char* mode_flag,
                             const char* channel_name,
                             const char* arg3) {
    TEST_CHECK(out_child != NULL);
    TEST_CHECK(mode_flag != NULL && channel_name != NULL && arg3 != NULL);
    memset(out_child, 0, sizeof(*out_child));

    fflush(stdout);
    fflush(stderr);

#if defined(_WIN32)
    char exe_path[MAX_PATH];
    DWORD exe_len = GetModuleFileNameA(NULL, exe_path, (DWORD)sizeof(exe_path));
    TEST_CHECK(exe_len > 0u && exe_len < (DWORD)sizeof(exe_path));

    char cmdline[1024];
    int n = snprintf(cmdline, sizeof(cmdline), "\"%s\" %s %s %s",
                     exe_path, mode_flag, channel_name, arg3);
    TEST_CHECK(n > 0 && (size_t)n < sizeof(cmdline));

    STARTUPINFOA si;
    PROCESS_INFORMATION pi;
    memset(&si, 0, sizeof(si));
    memset(&pi, 0, sizeof(pi));
    si.cb = (DWORD)sizeof(si);

    BOOL ok = CreateProcessA(
        exe_path,
        cmdline,
        NULL,
        NULL,
        FALSE,
        0,
        NULL,
        NULL,
        &si,
        &pi
    );
    if (!ok) {
        fprintf(stderr, "CreateProcessA failed (err=%lu) cmdline=%s\n",
                (unsigned long)GetLastError(), cmdline);
        TEST_CHECK(ok != FALSE);
    }

    CloseHandle(pi.hThread);
    out_child->h_process = pi.hProcess;
    out_child->pid_u32   = (uint32_t)pi.dwProcessId;
#else
    char exe_path[1024];
    ssize_t rl = readlink("/proc/self/exe", exe_path, sizeof(exe_path) - 1u);
    if (rl > 0) {
        exe_path[(size_t)rl] = '\0';
    } else {
        TEST_CHECK(g_argv0 != NULL);
        int n = snprintf(exe_path, sizeof(exe_path), "%s", g_argv0);
        TEST_CHECK(n > 0 && (size_t)n < sizeof(exe_path));
    }

    pid_t pid = fork();
    TEST_CHECK(pid >= 0);
    if (pid == 0) {
        char* child_argv[5];
        child_argv[0] = exe_path;
        child_argv[1] = (char*)mode_flag;
        child_argv[2] = (char*)channel_name;
        child_argv[3] = (char*)arg3;
        child_argv[4] = NULL;
        execv(exe_path, child_argv);
        fprintf(stderr, "execv(%s) failed: errno=%d\n", exe_path, errno);
        _exit(127);
    }

    out_child->pid     = pid;
    out_child->pid_u32 = (uint32_t)pid;
#endif
}

static int test_wait_child(test_child_proc_t* child, uint32_t timeout_ms) {
    TEST_CHECK(child != NULL);

#if defined(_WIN32)
    DWORD w = WaitForSingleObject(child->h_process, (DWORD)timeout_ms);
    if (w != WAIT_OBJECT_0) {
        fprintf(stderr, "Child PID %u timed out after %u ms (wait=%lu), terminating.\n",
                child->pid_u32, timeout_ms, (unsigned long)w);
        TerminateProcess(child->h_process, 1u);
        WaitForSingleObject(child->h_process, 5000u);
        CloseHandle(child->h_process);
        child->h_process = NULL;
        return -1;
    }

    DWORD exit_code = 1u;
    BOOL ok = GetExitCodeProcess(child->h_process, &exit_code);
    CloseHandle(child->h_process);
    child->h_process = NULL;
    TEST_CHECK(ok != FALSE);
    return (int)exit_code;
#else
    uint64_t deadline_us = test_now_us() + (uint64_t)timeout_ms * 1000ull;
    int status = 0;
    for (;;) {
        pid_t rc = waitpid(child->pid, &status, WNOHANG);
        if (rc == child->pid) {
            if (WIFEXITED(status)) {
                return WEXITSTATUS(status);
            }
            if (WIFSIGNALED(status)) {
                fprintf(stderr, "Child PID %u terminated by signal %d\n",
                        child->pid_u32, WTERMSIG(status));
                return -1;
            }
            return -1;
        }
        if (rc < 0) {
            if (errno == EINTR) {
                continue;
            }
            return -1;
        }
        if (test_now_us() >= deadline_us) {
            fprintf(stderr, "Child PID %u timed out after %u ms, killing.\n",
                    child->pid_u32, timeout_ms);
            kill(child->pid, SIGKILL);
            (void)waitpid(child->pid, &status, 0);
            return -1;
        }
        x3t_thread_sleep_ms(1u);
    }
#endif
}

static bool test_child_is_alive(const test_child_proc_t* child) {
#if defined(_WIN32)
    DWORD code = 0;
    if (!GetExitCodeProcess(child->h_process, &code)) {
        return false;
    }
    return code == STILL_ACTIVE;
#else
    return kill(child->pid, 0) == 0;
#endif
}

/* ========================================================================== */
/* Test 1: Options, Validation, Clamping & Lifecycle                          */
/* ========================================================================== */

static void test_shm_options_and_lifecycle(void) {
    printf("[1] Testing SHM options, validation, clamping, static init, and lifecycle...\n");

    /* 1a. Null output argument rejected */
    TEST_CHECK(x3t_transport_create_shm(NULL, NULL) == X3T_ERR_INVALID_ARG);

    /* 1b. Invalid channel names rejected on create_shm */
    const char* bad_names[] = {
        "",
        "bad/slash",
        "bad\\backslash",
        "bad..dots",
        "..",
        ".",
        "bad space",
        "bad:colon"
    };
    for (size_t i = 0u; i < sizeof(bad_names) / sizeof(bad_names[0]); i++) {
        x3t_shm_config_t bad_cfg;
        memset(&bad_cfg, 0, sizeof(bad_cfg));
        bad_cfg.channel_name = bad_names[i];
        bad_cfg.is_server    = true;
        x3t_transport_t* bad_tr = NULL;
        TEST_CHECK(x3t_transport_create_shm(&bad_tr, &bad_cfg) == X3T_ERR_INVALID_ARG);
        TEST_CHECK(bad_tr == NULL);
    }

    /* Overlong channel name (>= X3T_SHM_MAX_NAME_LEN) rejected */
    char long_name[X3T_SHM_MAX_NAME_LEN + 8u];
    memset(long_name, 'a', sizeof(long_name) - 1u);
    long_name[sizeof(long_name) - 1u] = '\0';
    {
        x3t_shm_config_t bad_cfg;
        memset(&bad_cfg, 0, sizeof(bad_cfg));
        bad_cfg.channel_name = long_name;
        bad_cfg.is_server    = true;
        x3t_transport_t* bad_tr = NULL;
        TEST_CHECK(x3t_transport_create_shm(&bad_tr, &bad_cfg) == X3T_ERR_INVALID_ARG);
        TEST_CHECK(bad_tr == NULL);
    }

    /* 1c. Static initialization validation */
    uint64_t static_buf[256]; /* 2048 bytes, 8-byte aligned */
    TEST_CHECK(sizeof(static_buf) >= x3t_transport_shm_ops.storage_size);
    TEST_CHECK(x3t_transport_init_static(NULL, sizeof(static_buf), &x3t_transport_shm_ops, NULL) == X3T_ERR_INVALID_ARG);
    TEST_CHECK(x3t_transport_init_static((x3t_transport_t*)static_buf, 16u, &x3t_transport_shm_ops, NULL) == X3T_ERR_NO_MEM);
    TEST_CHECK(x3t_transport_init_static((x3t_transport_t*)static_buf,
                                         x3t_transport_shm_ops.storage_size - 1u,
                                         &x3t_transport_shm_ops, NULL) == X3T_ERR_NO_MEM);

    char static_chan[64];
    test_make_channel_name(static_chan, sizeof(static_chan), "t1_static");
    x3t_shm_config_t st_cfg;
    memset(&st_cfg, 0, sizeof(st_cfg));
    st_cfg.channel_name = static_chan;
    st_cfg.is_server    = true;
    st_cfg.ring_size    = X3T_SHM_MIN_RING_SIZE;
    st_cfg.initial_mtu  = 4096u;
    st_cfg.non_blocking = true;

    TEST_CHECK(x3t_transport_init_static((x3t_transport_t*)static_buf,
                                         sizeof(static_buf),
                                         &x3t_transport_shm_ops,
                                         &st_cfg) == X3T_OK);
    x3t_transport_t* st_tr = (x3t_transport_t*)static_buf;
    TEST_CHECK(st_tr->ops == &x3t_transport_shm_ops);
    TEST_CHECK(st_tr->is_static == true);
    TEST_CHECK(st_tr->max_payload_size == 4096u);
    TEST_CHECK(x3t_transport_open(st_tr) == X3T_OK);
    TEST_CHECK(x3t_transport_close(st_tr) == X3T_OK);
    x3t_transport_destroy(st_tr);

    /* 1d. Dynamic instance options & clamping */
    x3t_transport_t* tr = NULL;
    TEST_CHECK(x3t_transport_create_shm(&tr, NULL) == X3T_OK && tr != NULL);

    /* Opening without channel_name must fail with X3T_ERR_INVALID_ARG */
    TEST_CHECK(x3t_transport_open(tr) == X3T_ERR_INVALID_ARG);

    /* Invalid channel names via set_opt rejected */
    for (size_t i = 0u; i < sizeof(bad_names) / sizeof(bad_names[0]); i++) {
        char tmp[64];
        size_t len = strlen(bad_names[i]) + 1u;
        memcpy(tmp, bad_names[i], len);
        TEST_CHECK(x3t_transport_set_opt(tr, X3T_OPT_SHM_CHANNEL_NAME, tmp, len) == X3T_ERR_INVALID_ARG);
    }

    /* Valid channel name set_opt / get_opt parity */
    char chan[64];
    test_make_channel_name(chan, sizeof(chan), "t1_opts");
    TEST_CHECK(x3t_transport_set_opt(tr, X3T_OPT_SHM_CHANNEL_NAME, chan, strlen(chan) + 1u) == X3T_OK);

    char got_chan[X3T_SHM_MAX_NAME_LEN];
    memset(got_chan, 0, sizeof(got_chan));
    size_t optlen = sizeof(got_chan);
    TEST_CHECK(x3t_transport_get_opt(tr, X3T_OPT_SHM_CHANNEL_NAME, got_chan, &optlen) == X3T_OK);
    TEST_CHECK(strcmp(got_chan, chan) == 0);
    TEST_CHECK(optlen == strlen(chan) + 1u);

    /* IS_SERVER set_opt / get_opt parity */
    uint32_t u32_val = 1u;
    TEST_CHECK(x3t_transport_set_opt(tr, X3T_OPT_SHM_IS_SERVER, &u32_val, sizeof(u32_val)) == X3T_OK);
    u32_val = 0u;
    optlen = sizeof(u32_val);
    TEST_CHECK(x3t_transport_get_opt(tr, X3T_OPT_SHM_IS_SERVER, &u32_val, &optlen) == X3T_OK);
    TEST_CHECK(u32_val == 1u);

    /* RING_SIZE power-of-2 rounding and clamping */
    uint32_t ring_sz = 100000u; /* Not power of 2 -> rounds up to 131072 (128 KB) */
    TEST_CHECK(x3t_transport_set_opt(tr, X3T_OPT_SHM_RING_SIZE, &ring_sz, sizeof(ring_sz)) == X3T_OK_CLAMPED);
    TEST_CHECK(ring_sz == 131072u);

    ring_sz = 1024u; /* Below min -> clamps to X3T_SHM_MIN_RING_SIZE */
    TEST_CHECK(x3t_transport_set_opt(tr, X3T_OPT_SHM_RING_SIZE, &ring_sz, sizeof(ring_sz)) == X3T_OK_CLAMPED);
    TEST_CHECK(ring_sz == X3T_SHM_MIN_RING_SIZE);

    ring_sz = X3T_SHM_MAX_RING_SIZE + 4096u; /* Above max -> clamps to X3T_SHM_MAX_RING_SIZE */
    TEST_CHECK(x3t_transport_set_opt(tr, X3T_OPT_SHM_RING_SIZE, &ring_sz, sizeof(ring_sz)) == X3T_OK_CLAMPED);
    TEST_CHECK(ring_sz == X3T_SHM_MAX_RING_SIZE);

    ring_sz = 262144u; /* Exact power of 2 in range */
    TEST_CHECK(x3t_transport_set_opt(tr, X3T_OPT_SHM_RING_SIZE, &ring_sz, sizeof(ring_sz)) == X3T_OK);
    u32_val = 0u;
    optlen = sizeof(u32_val);
    TEST_CHECK(x3t_transport_get_opt(tr, X3T_OPT_SHM_RING_SIZE, &u32_val, &optlen) == X3T_OK);
    TEST_CHECK(u32_val == 262144u);

    /* MTU clamping: request > X3T_SHM_MAX_PAYLOAD -> clamps with X3T_OK_CLAMPED */
    uint32_t mtu_val = X3T_SHM_MAX_PAYLOAD + 4096u;
    TEST_CHECK(x3t_transport_set_opt(tr, X3T_OPT_MAX_PAYLOAD_SIZE, &mtu_val, sizeof(mtu_val)) == X3T_OK_CLAMPED);
    TEST_CHECK(mtu_val == X3T_SHM_MAX_PAYLOAD);
    u32_val = 0u;
    optlen = sizeof(u32_val);
    TEST_CHECK(x3t_transport_get_opt(tr, X3T_OPT_MAX_PAYLOAD_SIZE, &u32_val, &optlen) == X3T_OK);
    TEST_CHECK(u32_val == X3T_SHM_MAX_PAYLOAD);

    /* Restore modest MTU for opening */
    mtu_val = 8192u;
    TEST_CHECK(x3t_transport_set_opt(tr, X3T_OPT_MAX_PAYLOAD_SIZE, &mtu_val, sizeof(mtu_val)) == X3T_OK);
    x3t_transport_caps_t caps;
    memset(&caps, 0, sizeof(caps));
    x3t_transport_get_caps(tr, &caps);
    TEST_CHECK(caps.max_payload_size == 8192u);
    TEST_CHECK(caps.max_batch_size > 0u);

    /* SPIN_COUNT, NONBLOCKING, TIMEOUT_MS parity */
    u32_val = 512u;
    TEST_CHECK(x3t_transport_set_opt(tr, X3T_OPT_SHM_SPIN_COUNT, &u32_val, sizeof(u32_val)) == X3T_OK);
    u32_val = 0u;
    optlen = sizeof(u32_val);
    TEST_CHECK(x3t_transport_get_opt(tr, X3T_OPT_SHM_SPIN_COUNT, &u32_val, &optlen) == X3T_OK);
    TEST_CHECK(u32_val == 512u);

    u32_val = 1u;
    TEST_CHECK(x3t_transport_set_opt(tr, X3T_OPT_NONBLOCKING, &u32_val, sizeof(u32_val)) == X3T_OK);
    u32_val = 0u;
    optlen = sizeof(u32_val);
    TEST_CHECK(x3t_transport_get_opt(tr, X3T_OPT_NONBLOCKING, &u32_val, &optlen) == X3T_OK);
    TEST_CHECK(u32_val == 1u);

    u32_val = 777u;
    TEST_CHECK(x3t_transport_set_opt(tr, X3T_OPT_TIMEOUT_MS, &u32_val, sizeof(u32_val)) == X3T_OK);
    u32_val = 0u;
    optlen = sizeof(u32_val);
    TEST_CHECK(x3t_transport_get_opt(tr, X3T_OPT_TIMEOUT_MS, &u32_val, &optlen) == X3T_OK);
    TEST_CHECK(u32_val == 777u);

    /* PEER_CONNECTED before open must be 0, and set_opt must fail */
    u32_val = 99u;
    optlen = sizeof(u32_val);
    TEST_CHECK(x3t_transport_get_opt(tr, X3T_OPT_SHM_PEER_CONNECTED, &u32_val, &optlen) == X3T_OK);
    TEST_CHECK(u32_val == 0u);
    TEST_CHECK(x3t_transport_set_opt(tr, X3T_OPT_SHM_PEER_CONNECTED, &u32_val, sizeof(u32_val)) < 0);

    /* BROADCAST unsupported */
    u32_val = 1u;
    TEST_CHECK(x3t_transport_set_opt(tr, X3T_OPT_BROADCAST, &u32_val, sizeof(u32_val)) == X3T_ERR_UNSUPPORTED);

    /* I/O before open returns X3T_ERR_NOT_READY */
    x3t_rx_msg_t dummy_rx;
    TEST_CHECK(x3t_transport_recv_batch(tr, &dummy_rx, 1u) == X3T_ERR_NOT_READY);
    TEST_CHECK(x3t_transport_poll(tr, 0u) == X3T_ERR_NOT_READY);

    /* 1e. Open and verify mutation rejections while open */
    TEST_CHECK(x3t_transport_open(tr) == X3T_OK);
    TEST_CHECK(x3t_transport_open(tr) == X3T_OK); /* Idempotent re-open */

    u32_val = 99u;
    optlen = sizeof(u32_val);
    TEST_CHECK(x3t_transport_get_opt(tr, X3T_OPT_SHM_PEER_CONNECTED, &u32_val, &optlen) == X3T_OK);
    TEST_CHECK(u32_val == 0u);

    mtu_val = 4096u;
    TEST_CHECK(x3t_transport_set_opt(tr, X3T_OPT_MAX_PAYLOAD_SIZE, &mtu_val, sizeof(mtu_val)) == X3T_ERR_NOT_READY);
    ring_sz = 131072u;
    TEST_CHECK(x3t_transport_set_opt(tr, X3T_OPT_SHM_RING_SIZE, &ring_sz, sizeof(ring_sz)) == X3T_ERR_NOT_READY);
    u32_val = 0u;
    TEST_CHECK(x3t_transport_set_opt(tr, X3T_OPT_SHM_IS_SERVER, &u32_val, sizeof(u32_val)) == X3T_ERR_NOT_READY);
    char alt_chan[32] = "x3t_alt_chan";
    TEST_CHECK(x3t_transport_set_opt(tr, X3T_OPT_SHM_CHANNEL_NAME, alt_chan, strlen(alt_chan) + 1u) == X3T_ERR_NOT_READY);
    x3t_mempool_t* null_pool = NULL;
    TEST_CHECK(x3t_transport_set_opt(tr, X3T_OPT_MEMPOOL, &null_pool, sizeof(null_pool)) == X3T_ERR_NOT_READY);

    /* Dynamic options allowed while open */
    u32_val = 128u;
    TEST_CHECK(x3t_transport_set_opt(tr, X3T_OPT_SHM_SPIN_COUNT, &u32_val, sizeof(u32_val)) == X3T_OK);
    u32_val = 0u;
    TEST_CHECK(x3t_transport_set_opt(tr, X3T_OPT_NONBLOCKING, &u32_val, sizeof(u32_val)) == X3T_OK);
    u32_val = 250u;
    TEST_CHECK(x3t_transport_set_opt(tr, X3T_OPT_TIMEOUT_MS, &u32_val, sizeof(u32_val)) == X3T_OK);

    TEST_CHECK(x3t_transport_close(tr) == X3T_OK);
    x3t_transport_destroy(tr);

    printf("    PASS: Options, clamping, static init, and lifecycle verified.\n");
}

/* ========================================================================== */
/* Test 2: Same-Process Bidirectional Batch Scatter-Gather                    */
/* ========================================================================== */

static void test_shm_same_process_bidirectional_batch(void) {
    printf("[2] Testing same-process bidirectional 32-msg scatter-gather batch I/O...\n");

    char chan[64];
    test_make_channel_name(chan, sizeof(chan), "t2_bidir");

    x3t_shm_config_t srv_cfg;
    memset(&srv_cfg, 0, sizeof(srv_cfg));
    srv_cfg.channel_name = chan;
    srv_cfg.is_server    = true;
    srv_cfg.ring_size    = 256u * 1024u;
    srv_cfg.initial_mtu  = 4096u;
    srv_cfg.non_blocking = true;

    x3t_shm_config_t cli_cfg = srv_cfg;
    cli_cfg.is_server = false;

    x3t_transport_t* srv = NULL;
    x3t_transport_t* cli = NULL;
    TEST_CHECK(x3t_transport_create_shm(&srv, &srv_cfg) == X3T_OK);
    TEST_CHECK(x3t_transport_create_shm(&cli, &cli_cfg) == X3T_OK);
    TEST_CHECK(x3t_transport_open(srv) == X3T_OK);
    TEST_CHECK(x3t_transport_open(cli) == X3T_OK);

    uint32_t my_pid = test_get_pid();
    uint32_t connected = 0u;
    size_t optlen = sizeof(connected);
    TEST_CHECK(x3t_transport_get_opt(srv, X3T_OPT_SHM_PEER_CONNECTED, &connected, &optlen) == X3T_OK);
    TEST_CHECK(connected == 1u);
    connected = 0u;
    optlen = sizeof(connected);
    TEST_CHECK(x3t_transport_get_opt(cli, X3T_OPT_SHM_PEER_CONNECTED, &connected, &optlen) == X3T_OK);
    TEST_CHECK(connected == 1u);

    enum { BATCH_N = 32, MAX_LEN = 2048 };
    uint8_t* tx_storage = (uint8_t*)malloc((size_t)BATCH_N * (size_t)MAX_LEN);
    TEST_CHECK(tx_storage != NULL);

    x3t_iovec_t  iovs[BATCH_N][4];
    x3t_tx_msg_t tx_msgs[BATCH_N];
    size_t       msg_lens[BATCH_N];
    x3t_rx_msg_t rx_msgs[BATCH_N];

    for (int dir = 0; dir < 2; dir++) {
        x3t_transport_t* sender   = (dir == 0) ? cli : srv;
        x3t_transport_t* receiver = (dir == 0) ? srv : cli;
        uint32_t expected_slot    = (dir == 0) ? 1u : 0u;
        uint32_t salt             = (dir == 0) ? TEST_REQ_SALT : TEST_REPLY_SALT;

        for (size_t i = 0u; i < BATCH_N; i++) {
            size_t len = 32u + (i * 59u) % (MAX_LEN - 64u);
            msg_lens[i] = len;
            uint8_t* buf = tx_storage + i * (size_t)MAX_LEN;
            fill_payload(buf, len, (uint32_t)i, salt);

            /* Split across 2, 3, or 4 scatter-gather chunks (including 0-len segment) */
            size_t c0 = len / 3u;
            size_t c1 = len / 4u;
            size_t c2 = len - c0 - c1;

            iovs[i][0].iov_base = buf;
            iovs[i][0].iov_len  = c0;
            iovs[i][1].iov_base = buf + c0;
            iovs[i][1].iov_len  = 0u; /* Zero-length middle chunk */
            iovs[i][2].iov_base = buf + c0;
            iovs[i][2].iov_len  = c1;
            iovs[i][3].iov_base = buf + c0 + c1;
            iovs[i][3].iov_len  = c2;

            memset(&tx_msgs[i], 0, sizeof(tx_msgs[i]));
            tx_msgs[i].iov       = iovs[i];
            tx_msgs[i].iov_count = 4u;
            tx_msgs[i].flags     = (uint32_t)(i + 1u);
        }

        int sent = x3t_transport_send_batch(sender, tx_msgs, BATCH_N);
        TEST_CHECK(sent == BATCH_N);

        memset(rx_msgs, 0, sizeof(rx_msgs));
        int recvd = x3t_transport_recv_batch(receiver, rx_msgs, BATCH_N);
        TEST_CHECK(recvd == BATCH_N);

        for (size_t i = 0u; i < BATCH_N; i++) {
            TEST_CHECK(rx_msgs[i].src.type == X3T_EP_SHM);
            TEST_CHECK(rx_msgs[i].src.len == 8u);
            TEST_CHECK(rx_msgs[i].src.addr.shm.pid == my_pid);
            TEST_CHECK(rx_msgs[i].src.addr.shm.slot_id == expected_slot);
            TEST_CHECK(rx_msgs[i].len == msg_lens[i]);
            TEST_CHECK(verify_payload((const uint8_t*)rx_msgs[i].payload,
                                      rx_msgs[i].len, (uint32_t)i, salt));
            TEST_CHECK(memcmp(rx_msgs[i].payload,
                              tx_storage + i * (size_t)MAX_LEN,
                              msg_lens[i]) == 0);
        }

        x3t_transport_release_batch(receiver, rx_msgs, (size_t)recvd);
        TEST_CHECK(x3t_transport_recv_batch(receiver, rx_msgs, 4u) == X3T_ERR_WOULD_BLOCK);
    }

    free(tx_storage);
    TEST_CHECK(x3t_transport_close(cli) == X3T_OK);
    TEST_CHECK(x3t_transport_close(srv) == X3T_OK);
    x3t_transport_destroy(cli);
    x3t_transport_destroy(srv);

    printf("    PASS: Bidirectional 32-message scatter-gather batch verified.\n");
}

/* ========================================================================== */
/* Test 3: Zero-Byte Payloads & MTU Boundaries                                */
/* ========================================================================== */

static void test_shm_zero_byte_and_mtu_bounds(void) {
    printf("[3] Testing 0-byte payloads and exact MTU / MTU+1 boundaries...\n");

    const uint32_t test_mtu = 4096u;
    char chan[64];
    test_make_channel_name(chan, sizeof(chan), "t3_bounds");

    x3t_shm_config_t srv_cfg;
    memset(&srv_cfg, 0, sizeof(srv_cfg));
    srv_cfg.channel_name = chan;
    srv_cfg.is_server    = true;
    srv_cfg.ring_size    = X3T_SHM_MIN_RING_SIZE;
    srv_cfg.initial_mtu  = test_mtu;
    srv_cfg.non_blocking = true;

    x3t_shm_config_t cli_cfg = srv_cfg;
    cli_cfg.is_server   = false;
    cli_cfg.initial_mtu = 0u; /* Client should adopt server MTU */

    x3t_transport_t* srv = NULL;
    x3t_transport_t* cli = NULL;
    TEST_CHECK(x3t_transport_create_shm(&srv, &srv_cfg) == X3T_OK);
    TEST_CHECK(x3t_transport_create_shm(&cli, &cli_cfg) == X3T_OK);
    TEST_CHECK(x3t_transport_open(srv) == X3T_OK);
    TEST_CHECK(x3t_transport_open(cli) == X3T_OK);

    /* Verify client adopted server MTU */
    uint32_t cli_mtu = 0u;
    size_t optlen = sizeof(cli_mtu);
    TEST_CHECK(x3t_transport_get_opt(cli, X3T_OPT_MAX_PAYLOAD_SIZE, &cli_mtu, &optlen) == X3T_OK);
    TEST_CHECK(cli_mtu == test_mtu);

    /* 3a. 0-byte messages: iov_count == 0 and iov_len == 0 */
    uint8_t dummy_byte = 0x42u;
    x3t_iovec_t zero_iov1 = { &dummy_byte, 0u };
    x3t_iovec_t zero_iov2[2] = { { NULL, 0u }, { &dummy_byte, 0u } };

    x3t_tx_msg_t zero_tx[3];
    memset(zero_tx, 0, sizeof(zero_tx));
    zero_tx[0].iov       = NULL;
    zero_tx[0].iov_count = 0u;
    zero_tx[1].iov       = &zero_iov1;
    zero_tx[1].iov_count = 1u;
    zero_tx[2].iov       = zero_iov2;
    zero_tx[2].iov_count = 2u;

    TEST_CHECK(x3t_transport_send_batch(cli, zero_tx, 3u) == 3);

    x3t_rx_msg_t rx[4];
    int recvd = x3t_transport_recv_batch(srv, rx, 4u);
    TEST_CHECK(recvd == 3);
    for (int i = 0; i < 3; i++) {
        TEST_CHECK(rx[i].len == 0u);
        TEST_CHECK(rx[i].src.type == X3T_EP_SHM);
        TEST_CHECK(rx[i].src.addr.shm.pid == test_get_pid());
    }
    x3t_transport_release_batch(srv, rx, (size_t)recvd);

    /* 3b. Exact max MTU payload (single chunk + multi-IOV) succeeds */
    uint8_t* mtu_buf = (uint8_t*)malloc((size_t)test_mtu + 16u);
    TEST_CHECK(mtu_buf != NULL);
    fill_payload(mtu_buf, test_mtu, 77u, TEST_REQ_SALT);

    x3t_iovec_t exact_single = { mtu_buf, test_mtu };
    x3t_iovec_t exact_split[2] = {
        { mtu_buf, 1500u },
        { mtu_buf + 1500u, (size_t)test_mtu - 1500u }
    };

    x3t_tx_msg_t exact_tx[2];
    memset(exact_tx, 0, sizeof(exact_tx));
    exact_tx[0].iov       = &exact_single;
    exact_tx[0].iov_count = 1u;
    exact_tx[1].iov       = exact_split;
    exact_tx[1].iov_count = 2u;

    TEST_CHECK(x3t_transport_send_batch(cli, exact_tx, 2u) == 2);

    recvd = x3t_transport_recv_batch(srv, rx, 4u);
    TEST_CHECK(recvd == 2);
    for (int i = 0; i < 2; i++) {
        TEST_CHECK(rx[i].len == test_mtu);
        TEST_CHECK(memcmp(rx[i].payload, mtu_buf, test_mtu) == 0);
    }
    x3t_transport_release_batch(srv, rx, (size_t)recvd);

    /* 3c. MTU + 1 rejected with X3T_ERR_INVALID_ARG (single & split) */
    x3t_iovec_t over_single = { mtu_buf, (size_t)test_mtu + 1u };
    x3t_tx_msg_t over_tx;
    memset(&over_tx, 0, sizeof(over_tx));
    over_tx.iov       = &over_single;
    over_tx.iov_count = 1u;
    TEST_CHECK(x3t_transport_send_batch(cli, &over_tx, 1u) == X3T_ERR_INVALID_ARG);

    x3t_iovec_t over_split[2] = {
        { mtu_buf, 2048u },
        { mtu_buf + 2048u, (size_t)test_mtu - 2048u + 1u }
    };
    over_tx.iov       = over_split;
    over_tx.iov_count = 2u;
    TEST_CHECK(x3t_transport_send_batch(cli, &over_tx, 1u) == X3T_ERR_INVALID_ARG);

    /* 3d. Malformed IOV pointers rejected with X3T_ERR_INVALID_ARG */
    over_tx.iov       = NULL;
    over_tx.iov_count = 1u;
    TEST_CHECK(x3t_transport_send_batch(cli, &over_tx, 1u) == X3T_ERR_INVALID_ARG);

    x3t_iovec_t bad_iov = { NULL, 16u };
    over_tx.iov       = &bad_iov;
    over_tx.iov_count = 1u;
    TEST_CHECK(x3t_transport_send_batch(cli, &over_tx, 1u) == X3T_ERR_INVALID_ARG);

    /* 3e. Partial batch [valid, MTU+1] sends valid prefix cleanly */
    x3t_tx_msg_t mixed_tx[2];
    memset(mixed_tx, 0, sizeof(mixed_tx));
    mixed_tx[0].iov       = &exact_single;
    mixed_tx[0].iov_count = 1u;
    mixed_tx[1].iov       = &over_single;
    mixed_tx[1].iov_count = 1u;
    TEST_CHECK(x3t_transport_send_batch(cli, mixed_tx, 2u) == 1);

    recvd = x3t_transport_recv_batch(srv, rx, 4u);
    TEST_CHECK(recvd == 1);
    TEST_CHECK(rx[0].len == test_mtu);
    TEST_CHECK(memcmp(rx[0].payload, mtu_buf, test_mtu) == 0);
    x3t_transport_release_batch(srv, rx, 1u);

    free(mtu_buf);
    TEST_CHECK(x3t_transport_close(cli) == X3T_OK);
    TEST_CHECK(x3t_transport_close(srv) == X3T_OK);
    x3t_transport_destroy(cli);
    x3t_transport_destroy(srv);

    printf("    PASS: 0-byte payloads and MTU bounds verified.\n");
}

/* ========================================================================== */
/* Test 4: Backpressure & Multi-Megabyte Ring Wrap-Around                     */
/* ========================================================================== */

static size_t wrap_msg_size_for_seq(uint32_t seq) {
    static const size_t k_sizes[] = {
        0u, 1u, 7u, 13u, 15u, 16u, 17u, 63u, 64u, 65u,
        253u, 509u, 1021u, 2039u, 3511u, 4096u
    };
    return k_sizes[seq % (sizeof(k_sizes) / sizeof(k_sizes[0]))];
}

static void test_shm_backpressure_and_wraparound(void) {
    printf("[4] Testing 64 KB ring backpressure (WOULD_BLOCK) and >1 MB wrap-around...\n");

    char chan[64];
    test_make_channel_name(chan, sizeof(chan), "t4_wrap");

    x3t_shm_config_t srv_cfg;
    memset(&srv_cfg, 0, sizeof(srv_cfg));
    srv_cfg.channel_name = chan;
    srv_cfg.is_server    = true;
    srv_cfg.ring_size    = X3T_SHM_MIN_RING_SIZE; /* 64 KB */
    srv_cfg.initial_mtu  = 4096u;
    srv_cfg.non_blocking = true;

    x3t_shm_config_t cli_cfg = srv_cfg;
    cli_cfg.is_server = false;

    x3t_transport_t* srv = NULL;
    x3t_transport_t* cli = NULL;
    TEST_CHECK(x3t_transport_create_shm(&srv, &srv_cfg) == X3T_OK);
    TEST_CHECK(x3t_transport_create_shm(&cli, &cli_cfg) == X3T_OK);
    TEST_CHECK(x3t_transport_open(srv) == X3T_OK);
    TEST_CHECK(x3t_transport_open(cli) == X3T_OK);

    /* Phase A: Fill 64 KB ring completely with 1000-byte payloads (1024B records -> 64 msgs) */
    uint8_t msg_buf[4096];
    uint32_t filled = 0u;
    for (;;) {
        fill_payload(msg_buf, 1000u, filled, TEST_REQ_SALT);
        x3t_iovec_t iov = { msg_buf, 1000u };
        x3t_tx_msg_t tx;
        memset(&tx, 0, sizeof(tx));
        tx.iov       = &iov;
        tx.iov_count = 1u;

        int rc = x3t_transport_send_batch(cli, &tx, 1u);
        if (rc == X3T_ERR_WOULD_BLOCK) {
            break;
        }
        TEST_CHECK(rc == 1);
        filled++;
        TEST_CHECK(filled <= 128u);
    }
    TEST_CHECK(filled == 64u);

    /* Drain 5 messages -> verify partial batch send of 10 accepts exactly 5 */
    x3t_rx_msg_t rx[16];
    int recvd = x3t_transport_recv_batch(srv, rx, 5u);
    TEST_CHECK(recvd == 5);
    for (int i = 0; i < recvd; i++) {
        TEST_CHECK(rx[i].len == 1000u);
        TEST_CHECK(verify_payload((const uint8_t*)rx[i].payload, rx[i].len, (uint32_t)i, TEST_REQ_SALT));
    }
    x3t_transport_release_batch(srv, rx, (size_t)recvd);

    uint8_t* batch_buf = (uint8_t*)malloc(10u * 1000u);
    TEST_CHECK(batch_buf != NULL);
    x3t_iovec_t  b_iov[10];
    x3t_tx_msg_t b_tx[10];
    for (uint32_t k = 0u; k < 10u; k++) {
        fill_payload(batch_buf + k * 1000u, 1000u, filled + k, TEST_REQ_SALT);
        b_iov[k].iov_base = batch_buf + k * 1000u;
        b_iov[k].iov_len  = 1000u;
        memset(&b_tx[k], 0, sizeof(b_tx[k]));
        b_tx[k].iov       = &b_iov[k];
        b_tx[k].iov_count = 1u;
    }
    int partial_sent = x3t_transport_send_batch(cli, b_tx, 10u);
    TEST_CHECK(partial_sent == 5);
    TEST_CHECK(x3t_transport_send_batch(cli, &b_tx[5], 5u) == X3T_ERR_WOULD_BLOCK);
    free(batch_buf);

    /* Drain all remaining 64 messages and verify sequence 5..68 */
    uint32_t expect_seq = 5u;
    while (expect_seq < filled + 5u) {
        int r = x3t_transport_recv_batch(srv, rx, 16u);
        TEST_CHECK(r > 0);
        for (int i = 0; i < r; i++) {
            TEST_CHECK(rx[i].len == 1000u);
            TEST_CHECK(verify_payload((const uint8_t*)rx[i].payload, rx[i].len, expect_seq, TEST_REQ_SALT));
            expect_seq++;
        }
        x3t_transport_release_batch(srv, rx, (size_t)r);
    }
    TEST_CHECK(x3t_transport_recv_batch(srv, rx, 4u) == X3T_ERR_WOULD_BLOCK);

    /* Phase B: Pump > 1.5 MB (> 24x 64 KB ring wrap-around!) of variable-length messages */
    const uint64_t target_bytes = 1536ull * 1024ull; /* 1.5 MB > 1 MB */
    uint64_t bytes_sent = 0ull;
    uint64_t bytes_rcvd = 0ull;
    uint32_t tx_seq = 0u;
    uint32_t rx_seq = 0u;

    uint8_t* pump_bufs = (uint8_t*)malloc(8u * 4096u);
    TEST_CHECK(pump_bufs != NULL);

    while (bytes_sent < target_bytes || rx_seq < tx_seq) {
        if (bytes_sent < target_bytes) {
            x3t_iovec_t  p_iov[8];
            x3t_tx_msg_t p_tx[8];
            size_t       p_len[8];
            size_t       n_build = 0u;
            uint64_t     pending_bytes = 0ull;

            while (n_build < 8u && (bytes_sent + pending_bytes) < target_bytes) {
                uint32_t seq = tx_seq + (uint32_t)n_build;
                size_t len = wrap_msg_size_for_seq(seq);
                p_len[n_build] = len;
                uint8_t* ptr = pump_bufs + n_build * 4096u;
                fill_payload(ptr, len, seq, TEST_REQ_SALT);

                p_iov[n_build].iov_base = (len > 0u) ? (const void*)ptr : NULL;
                p_iov[n_build].iov_len  = len;
                memset(&p_tx[n_build], 0, sizeof(p_tx[n_build]));
                p_tx[n_build].iov       = (len > 0u) ? &p_iov[n_build] : NULL;
                p_tx[n_build].iov_count = (len > 0u) ? 1u : 0u;
                pending_bytes += (uint64_t)len;
                n_build++;
            }

            int s = x3t_transport_send_batch(cli, p_tx, n_build);
            if (s > 0) {
                for (int k = 0; k < s; k++) {
                    bytes_sent += (uint64_t)p_len[k];
                }
                tx_seq += (uint32_t)s;
            } else {
                TEST_CHECK(s == X3T_ERR_WOULD_BLOCK);
            }
        }

        int r = x3t_transport_recv_batch(srv, rx, 16u);
        if (r > 0) {
            for (int k = 0; k < r; k++) {
                size_t exp_len = wrap_msg_size_for_seq(rx_seq);
                TEST_CHECK(rx[k].len == exp_len);
                TEST_CHECK(verify_payload((const uint8_t*)rx[k].payload,
                                          rx[k].len, rx_seq, TEST_REQ_SALT));
                bytes_rcvd += (uint64_t)rx[k].len;
                rx_seq++;
            }
            x3t_transport_release_batch(srv, rx, (size_t)r);
        } else {
            TEST_CHECK(r == X3T_ERR_WOULD_BLOCK);
        }
    }

    TEST_CHECK(rx_seq == tx_seq);
    TEST_CHECK(bytes_rcvd == bytes_sent);
    TEST_CHECK(bytes_rcvd >= target_bytes);
    printf("    Pumped %u variable-length msgs (%llu bytes = %.1fx ring wrap-around).\n",
           rx_seq,
           (unsigned long long)bytes_rcvd,
           (double)bytes_rcvd / (double)X3T_SHM_MIN_RING_SIZE);

    free(pump_bufs);
    TEST_CHECK(x3t_transport_close(cli) == X3T_OK);
    TEST_CHECK(x3t_transport_close(srv) == X3T_OK);
    x3t_transport_destroy(cli);
    x3t_transport_destroy(srv);

    printf("    PASS: Backpressure and ring wrap-around verified.\n");
}

/* ========================================================================== */
/* Test 5: Blocking Poll, Timeout & Cross-Thread Wakeup                       */
/* ========================================================================== */

typedef struct poll_worker_ctx {
    x3t_transport_t* srv;
    const char*      expected_msg;
    volatile int     started;
    x3t_result_t     poll_res;
    uint64_t         elapsed_ms;
    bool             recv_ok;
} poll_worker_ctx_t;

static void poll_worker_fn(void* arg) {
    poll_worker_ctx_t* ctx = (poll_worker_ctx_t*)arg;
    ctx->started = 1;

    uint64_t t0 = test_now_us();
    ctx->poll_res = x3t_transport_poll(ctx->srv, 2000u);
    ctx->elapsed_ms = (test_now_us() - t0) / 1000ull;

    if (ctx->poll_res == X3T_OK) {
        x3t_rx_msg_t rx;
        memset(&rx, 0, sizeof(rx));
        int r = x3t_transport_recv_batch(ctx->srv, &rx, 1u);
        if (r == 1 &&
            rx.len == strlen(ctx->expected_msg) &&
            memcmp(rx.payload, ctx->expected_msg, rx.len) == 0) {
            ctx->recv_ok = true;
        }
        if (r > 0) {
            x3t_transport_release_batch(ctx->srv, &rx, (size_t)r);
        }
    }
}

static void test_shm_blocking_poll_and_wakeup(void) {
    printf("[5] Testing blocking poll timeout and prompt OS wakeup...\n");

    char chan[64];
    test_make_channel_name(chan, sizeof(chan), "t5_poll");

    x3t_shm_config_t srv_cfg;
    memset(&srv_cfg, 0, sizeof(srv_cfg));
    srv_cfg.channel_name   = chan;
    srv_cfg.is_server      = true;
    srv_cfg.ring_size      = X3T_SHM_MIN_RING_SIZE;
    srv_cfg.initial_mtu    = 4096u;
    srv_cfg.spin_count     = 16u; /* Short spin so OS sleep/wakeup path is exercised */
    srv_cfg.use_spin_count = true;
    srv_cfg.non_blocking   = false;

    x3t_shm_config_t cli_cfg = srv_cfg;
    cli_cfg.is_server = false;

    x3t_transport_t* srv = NULL;
    x3t_transport_t* cli = NULL;
    TEST_CHECK(x3t_transport_create_shm(&srv, &srv_cfg) == X3T_OK);
    TEST_CHECK(x3t_transport_create_shm(&cli, &cli_cfg) == X3T_OK);
    TEST_CHECK(x3t_transport_open(srv) == X3T_OK);
    TEST_CHECK(x3t_transport_open(cli) == X3T_OK);

    /* 5a. Immediate poll(0) on idle channel returns X3T_ERR_WOULD_BLOCK */
    TEST_CHECK(x3t_transport_poll(srv, 0u) == X3T_ERR_WOULD_BLOCK);

    /* 5b. Timed poll(40) on idle channel times out cleanly with X3T_ERR_WOULD_BLOCK */
    uint64_t t0 = test_now_us();
    x3t_result_t idle_rc = x3t_transport_poll(srv, 40u);
    uint64_t idle_ms = (test_now_us() - t0) / 1000ull;
    TEST_CHECK(idle_rc == X3T_ERR_WOULD_BLOCK);
    TEST_CHECK(idle_ms >= 20ull && idle_ms < 500ull);
    printf("    Idle poll(40 ms) returned WOULD_BLOCK in %llu ms.\n",
           (unsigned long long)idle_ms);

    /* 5c. Blocking recv_batch with X3T_OPT_TIMEOUT_MS = 40 times out cleanly */
    uint32_t rx_timeout = 40u;
    TEST_CHECK(x3t_transport_set_opt(srv, X3T_OPT_TIMEOUT_MS, &rx_timeout, sizeof(rx_timeout)) == X3T_OK);
    x3t_rx_msg_t dummy_rx;
    t0 = test_now_us();
    int rx_to_rc = x3t_transport_recv_batch(srv, &dummy_rx, 1u);
    uint64_t rx_to_ms = (test_now_us() - t0) / 1000ull;
    TEST_CHECK(rx_to_rc == X3T_ERR_WOULD_BLOCK);
    TEST_CHECK(rx_to_ms >= 20ull && rx_to_ms < 500ull);

    /* 5d. Worker blocks in poll(2000); client sleeps 50 ms then sends -> prompt wakeup */
    poll_worker_ctx_t ctx;
    memset(&ctx, 0, sizeof(ctx));
    ctx.srv          = srv;
    ctx.expected_msg = "Wakeup-SHM-Dekker-Signal-Payload";
    ctx.poll_res     = X3T_ERR_GENERIC;

    x3t_thread_t* worker = x3t_thread_create(poll_worker_fn, &ctx);
    TEST_CHECK(worker != NULL);

    while (!ctx.started) {
        x3t_thread_yield();
    }
    x3t_thread_sleep_ms(50u);

    x3t_iovec_t wake_iov = { ctx.expected_msg, strlen(ctx.expected_msg) };
    x3t_tx_msg_t wake_tx;
    memset(&wake_tx, 0, sizeof(wake_tx));
    wake_tx.iov       = &wake_iov;
    wake_tx.iov_count = 1u;
    TEST_CHECK(x3t_transport_send_batch(cli, &wake_tx, 1u) == 1);

    TEST_CHECK(x3t_thread_join(worker) == true);
    x3t_thread_destroy(worker);

    TEST_CHECK(ctx.poll_res == X3T_OK);
    TEST_CHECK(ctx.recv_ok == true);
    TEST_CHECK(ctx.elapsed_ms < 1000ull); /* Must wake promptly, nowhere near 2000 ms */
    printf("    Worker poll(2000 ms) woke promptly in %llu ms and verified payload.\n",
           (unsigned long long)ctx.elapsed_ms);

    TEST_CHECK(x3t_transport_close(cli) == X3T_OK);
    TEST_CHECK(x3t_transport_close(srv) == X3T_OK);
    x3t_transport_destroy(cli);
    x3t_transport_destroy(srv);

    printf("    PASS: Blocking poll timeout and OS wakeup verified.\n");
}

/* ========================================================================== */
/* Test 6: Custom Static Mempool Injection (X3T_OPT_MEMPOOL)                  */
/* ========================================================================== */

#if defined(__STDC_VERSION__) && (__STDC_VERSION__ >= 201112L)
  #define TEST_ALIGNAS(n) _Alignas(n)
#elif defined(_MSC_VER)
  #define TEST_ALIGNAS(n) __declspec(align(n))
#elif defined(__GNUC__) || defined(__clang__)
  #define TEST_ALIGNAS(n) __attribute__((aligned(n)))
#else
  #define TEST_ALIGNAS(n)
#endif

TEST_ALIGNAS(64) static uint8_t s_custom_pool_storage[64u * 1024u];

static void test_shm_custom_static_mempool(void) {
    printf("[6] Testing custom static mempool injection (X3T_OPT_MEMPOOL)...\n");

    const size_t pool_mtu    = 2048u;
    const size_t pool_chunks = 16u;

    size_t req_size = x3t_mempool_calc_mem_size(pool_mtu, pool_chunks, X3T_MEMPOOL_CACHE_ALIGNED);
    TEST_CHECK(req_size <= sizeof(s_custom_pool_storage));

    x3t_mempool_t* pool = x3t_mempool_create_static(
        s_custom_pool_storage, req_size, pool_mtu, X3T_MEMPOOL_CACHE_ALIGNED
    );
    TEST_CHECK(pool != NULL);
    TEST_CHECK(x3t_mempool_capacity(pool) == pool_chunks);
    TEST_CHECK(x3t_mempool_available(pool) == pool_chunks);

    char chan[64];
    test_make_channel_name(chan, sizeof(chan), "t6_pool");

    x3t_shm_config_t srv_cfg;
    memset(&srv_cfg, 0, sizeof(srv_cfg));
    srv_cfg.channel_name = chan;
    srv_cfg.is_server    = true;
    srv_cfg.ring_size    = X3T_SHM_MIN_RING_SIZE;
    srv_cfg.initial_mtu  = (uint32_t)pool_mtu;
    srv_cfg.non_blocking = true;

    x3t_shm_config_t cli_cfg = srv_cfg;
    cli_cfg.is_server = false;

    x3t_transport_t* srv = NULL;
    x3t_transport_t* cli = NULL;
    TEST_CHECK(x3t_transport_create_shm(&srv, &srv_cfg) == X3T_OK);
    TEST_CHECK(x3t_transport_create_shm(&cli, &cli_cfg) == X3T_OK);

    /* Inject caller-owned static pool before open */
    TEST_CHECK(x3t_transport_set_opt(srv, X3T_OPT_MEMPOOL, &pool, sizeof(pool)) == X3T_OK);
    x3t_mempool_t* got_pool = NULL;
    size_t optlen = sizeof(got_pool);
    TEST_CHECK(x3t_transport_get_opt(srv, X3T_OPT_MEMPOOL, &got_pool, &optlen) == X3T_OK);
    TEST_CHECK(got_pool == pool);

    TEST_CHECK(x3t_transport_open(srv) == X3T_OK);
    TEST_CHECK(x3t_transport_open(cli) == X3T_OK);

    /* Send 10 messages -> verify pool ownership & chunk count decrement */
    uint8_t tx_buf[18][256];
    x3t_iovec_t  iovs[18];
    x3t_tx_msg_t txs[18];
    for (uint32_t i = 0u; i < 18u; i++) {
        fill_payload(tx_buf[i], 256u, i, TEST_REQ_SALT);
        iovs[i].iov_base = tx_buf[i];
        iovs[i].iov_len  = 256u;
        memset(&txs[i], 0, sizeof(txs[i]));
        txs[i].iov       = &iovs[i];
        txs[i].iov_count = 1u;
    }

    TEST_CHECK(x3t_transport_send_batch(cli, txs, 10u) == 10);

    x3t_rx_msg_t rx1[10];
    int r1 = x3t_transport_recv_batch(srv, rx1, 10u);
    TEST_CHECK(r1 == 10);
    TEST_CHECK(x3t_mempool_available(pool) == pool_chunks - 10u);
    for (uint32_t i = 0u; i < 10u; i++) {
        TEST_CHECK(x3t_mempool_owns(pool, rx1[i].payload) == true);
        TEST_CHECK(rx1[i].len == 256u);
        TEST_CHECK(verify_payload((const uint8_t*)rx1[i].payload, 256u, i, TEST_REQ_SALT));
    }

    /* Send 8 more while holding 10 -> only 6 chunks left; verify clean exhaustion without ring corruption */
    TEST_CHECK(x3t_transport_send_batch(cli, &txs[10], 8u) == 8);

    x3t_rx_msg_t rx2[8];
    int r2 = x3t_transport_recv_batch(srv, rx2, 8u);
    TEST_CHECK(r2 == 6);
    TEST_CHECK(x3t_mempool_available(pool) == 0u);
    for (uint32_t i = 0u; i < 6u; i++) {
        TEST_CHECK(x3t_mempool_owns(pool, rx2[i].payload) == true);
        TEST_CHECK(verify_payload((const uint8_t*)rx2[i].payload, 256u, 10u + i, TEST_REQ_SALT));
    }

    /* Pool completely exhausted -> next recv must return X3T_ERR_NO_MEM and preserve ring tail */
    x3t_rx_msg_t rx_oom;
    TEST_CHECK(x3t_transport_recv_batch(srv, &rx_oom, 1u) == X3T_ERR_NO_MEM);

    /* Release all 16 chunks -> verify 100% return to pool */
    x3t_transport_release_batch(srv, rx1, 10u);
    x3t_transport_release_batch(srv, rx2, 6u);
    TEST_CHECK(x3t_mempool_available(pool) == pool_chunks);

    /* Remaining 2 messages must still be intact in ring */
    x3t_rx_msg_t rx3[4];
    int r3 = x3t_transport_recv_batch(srv, rx3, 4u);
    TEST_CHECK(r3 == 2);
    for (uint32_t i = 0u; i < 2u; i++) {
        TEST_CHECK(x3t_mempool_owns(pool, rx3[i].payload) == true);
        TEST_CHECK(verify_payload((const uint8_t*)rx3[i].payload, 256u, 16u + i, TEST_REQ_SALT));
    }
    x3t_transport_release_batch(srv, rx3, 2u);
    TEST_CHECK(x3t_mempool_available(pool) == pool_chunks);

    /* Destroy transports: caller-owned static pool must remain valid and intact */
    TEST_CHECK(x3t_transport_close(cli) == X3T_OK);
    TEST_CHECK(x3t_transport_close(srv) == X3T_OK);
    x3t_transport_destroy(cli);
    x3t_transport_destroy(srv);

    TEST_CHECK(x3t_mempool_available(pool) == pool_chunks);
    x3t_mempool_destroy(pool);

    printf("    PASS: Custom static mempool ownership, exhaustion safety, and 100%% release verified.\n");
}

/* ========================================================================== */
/* Test 7: Peer Disconnect, Reconnect & Server Shutdown EOF                   */
/* ========================================================================== */

static void test_shm_disconnect_and_reconnect(void) {
    printf("[7] Testing peer disconnect, client reconnect, and server shutdown EOF...\n");

    char chan[64];
    test_make_channel_name(chan, sizeof(chan), "t7_reconn");

    x3t_shm_config_t srv_cfg;
    memset(&srv_cfg, 0, sizeof(srv_cfg));
    srv_cfg.channel_name = chan;
    srv_cfg.is_server    = true;
    srv_cfg.ring_size    = X3T_SHM_MIN_RING_SIZE;
    srv_cfg.initial_mtu  = 4096u;
    srv_cfg.non_blocking = true;

    x3t_shm_config_t cli_cfg = srv_cfg;
    cli_cfg.is_server = false;

    /* 7a. Open server (no peer connected yet) */
    x3t_transport_t* srv = NULL;
    TEST_CHECK(x3t_transport_create_shm(&srv, &srv_cfg) == X3T_OK);
    TEST_CHECK(x3t_transport_open(srv) == X3T_OK);

    uint32_t connected = 1u;
    size_t optlen = sizeof(connected);
    TEST_CHECK(x3t_transport_get_opt(srv, X3T_OPT_SHM_PEER_CONNECTED, &connected, &optlen) == X3T_OK);
    TEST_CHECK(connected == 0u);

    /* 7b. Client 1 connects -> exchanges messages -> closes cleanly */
    x3t_transport_t* cli1 = NULL;
    TEST_CHECK(x3t_transport_create_shm(&cli1, &cli_cfg) == X3T_OK);
    TEST_CHECK(x3t_transport_open(cli1) == X3T_OK);

    connected = 0u;
    optlen = sizeof(connected);
    TEST_CHECK(x3t_transport_get_opt(srv, X3T_OPT_SHM_PEER_CONNECTED, &connected, &optlen) == X3T_OK);
    TEST_CHECK(connected == 1u);

    const char* msg_c1 = "Hello-From-Client-1";
    const char* msg_s1 = "Reply-To-Client-1";
    x3t_iovec_t iov_c1 = { msg_c1, strlen(msg_c1) };
    x3t_iovec_t iov_s1 = { msg_s1, strlen(msg_s1) };
    x3t_tx_msg_t tx;
    x3t_rx_msg_t rx;

    memset(&tx, 0, sizeof(tx));
    tx.iov       = &iov_c1;
    tx.iov_count = 1u;
    TEST_CHECK(x3t_transport_send_batch(cli1, &tx, 1u) == 1);
    TEST_CHECK(x3t_transport_recv_batch(srv, &rx, 1u) == 1);
    TEST_CHECK(rx.len == strlen(msg_c1) && memcmp(rx.payload, msg_c1, rx.len) == 0);
    x3t_transport_release_batch(srv, &rx, 1u);

    tx.iov       = &iov_s1;
    tx.iov_count = 1u;
    TEST_CHECK(x3t_transport_send_batch(srv, &tx, 1u) == 1);
    TEST_CHECK(x3t_transport_recv_batch(cli1, &rx, 1u) == 1);
    TEST_CHECK(rx.len == strlen(msg_s1) && memcmp(rx.payload, msg_s1, rx.len) == 0);
    x3t_transport_release_batch(cli1, &rx, 1u);

    /* Client 1 closes cleanly -> server sees PEER_CONNECTED == 0 */
    TEST_CHECK(x3t_transport_close(cli1) == X3T_OK);
    x3t_transport_destroy(cli1);

    connected = 1u;
    optlen = sizeof(connected);
    TEST_CHECK(x3t_transport_get_opt(srv, X3T_OPT_SHM_PEER_CONNECTED, &connected, &optlen) == X3T_OK);
    TEST_CHECK(connected == 0u);

    /* 7c. Client 2 connects to same Server -> exchanges messages cleanly */
    x3t_transport_t* cli2 = NULL;
    TEST_CHECK(x3t_transport_create_shm(&cli2, &cli_cfg) == X3T_OK);
    TEST_CHECK(x3t_transport_open(cli2) == X3T_OK);

    connected = 0u;
    optlen = sizeof(connected);
    TEST_CHECK(x3t_transport_get_opt(srv, X3T_OPT_SHM_PEER_CONNECTED, &connected, &optlen) == X3T_OK);
    TEST_CHECK(connected == 1u);

    const char* msg_c2 = "Hello-From-Client-2-Reconnected";
    const char* msg_s2 = "Final-Buffered-Before-Server-Close";
    x3t_iovec_t iov_c2 = { msg_c2, strlen(msg_c2) };
    x3t_iovec_t iov_s2 = { msg_s2, strlen(msg_s2) };

    tx.iov       = &iov_c2;
    tx.iov_count = 1u;
    TEST_CHECK(x3t_transport_send_batch(cli2, &tx, 1u) == 1);
    TEST_CHECK(x3t_transport_recv_batch(srv, &rx, 1u) == 1);
    TEST_CHECK(rx.len == strlen(msg_c2) && memcmp(rx.payload, msg_c2, rx.len) == 0);
    x3t_transport_release_batch(srv, &rx, 1u);

    /* Buffer one final message from Server -> Client 2, then close Server */
    tx.iov       = &iov_s2;
    tx.iov_count = 1u;
    TEST_CHECK(x3t_transport_send_batch(srv, &tx, 1u) == 1);

    TEST_CHECK(x3t_transport_close(srv) == X3T_OK);
    x3t_transport_destroy(srv);

    /* Client 2 sees PEER_CONNECTED == 0 */
    connected = 1u;
    optlen = sizeof(connected);
    TEST_CHECK(x3t_transport_get_opt(cli2, X3T_OPT_SHM_PEER_CONNECTED, &connected, &optlen) == X3T_OK);
    TEST_CHECK(connected == 0u);

    /* Client 2 drains buffered message first */
    TEST_CHECK(x3t_transport_recv_batch(cli2, &rx, 1u) == 1);
    TEST_CHECK(rx.len == strlen(msg_s2) && memcmp(rx.payload, msg_s2, rx.len) == 0);
    x3t_transport_release_batch(cli2, &rx, 1u);

    /* After draining, poll signals readiness immediately and recv/send return X3T_ERR_NOT_READY */
    TEST_CHECK(x3t_transport_poll(cli2, 100u) == X3T_OK);
    TEST_CHECK(x3t_transport_recv_batch(cli2, &rx, 1u) == X3T_ERR_NOT_READY);
    tx.iov       = &iov_c2;
    tx.iov_count = 1u;
    TEST_CHECK(x3t_transport_send_batch(cli2, &tx, 1u) == X3T_ERR_NOT_READY);

    TEST_CHECK(x3t_transport_close(cli2) == X3T_OK);
    x3t_transport_destroy(cli2);

    printf("    PASS: Disconnect, client reconnect, and server shutdown EOF verified.\n");
}

/* ========================================================================== */
/* Test 8: Multi-Process IPC (--child-echo & --child-wrap)                    */
/* ========================================================================== */

static size_t mp_echo_size_for_seq(uint32_t seq) {
    static const size_t k_sizes[5] = { 0u, 17u, 1024u, 8192u, 32768u };
    return k_sizes[seq % 5u];
}

static int run_child_echo(const char* channel_name, uint32_t msg_count) {
    x3t_shm_config_t cfg;
    memset(&cfg, 0, sizeof(cfg));
    cfg.channel_name = channel_name;
    cfg.is_server    = false;
    cfg.non_blocking = true;

    x3t_transport_t* cli = NULL;
    TEST_CHECK(x3t_transport_create_shm(&cli, &cfg) == X3T_OK);

    /* Open client (retry briefly if server is still finalizing) */
    x3t_result_t open_rc = X3T_ERR_NOT_READY;
    for (int attempt = 0; attempt < 200; attempt++) {
        open_rc = x3t_transport_open(cli);
        if (open_rc == X3T_OK) {
            break;
        }
        x3t_thread_sleep_ms(5u);
    }
    TEST_CHECK(open_rc == X3T_OK);

    enum { CHILD_BATCH = 16, MAX_PAYLOAD = 32768 };
    uint8_t* reply_bufs = (uint8_t*)malloc((size_t)CHILD_BATCH * (size_t)MAX_PAYLOAD);
    TEST_CHECK(reply_bufs != NULL);

    uint32_t my_pid = test_get_pid();
    uint32_t processed = 0u;
    uint64_t deadline_us = test_now_us() + 30000000ull; /* 30 s watchdog */

    x3t_rx_msg_t rx_msgs[CHILD_BATCH];
    x3t_tx_msg_t tx_msgs[CHILD_BATCH];
    x3t_iovec_t  tx_iovs[CHILD_BATCH][3];

    while (processed < msg_count) {
        TEST_CHECK(test_now_us() < deadline_us);

        int recvd = x3t_transport_recv_batch(cli, rx_msgs, CHILD_BATCH);
        if (recvd == X3T_ERR_WOULD_BLOCK) {
            (void)x3t_transport_poll(cli, 10u);
            continue;
        }
        TEST_CHECK(recvd > 0);

        /* Verify every incoming message and prepare modified echo replies */
        for (int i = 0; i < recvd; i++) {
            uint32_t seq = processed + (uint32_t)i;
            size_t exp_len = mp_echo_size_for_seq(seq);

            TEST_CHECK(rx_msgs[i].src.type == X3T_EP_SHM);
            TEST_CHECK(rx_msgs[i].src.addr.shm.pid != 0u);
            TEST_CHECK(rx_msgs[i].src.addr.shm.pid != my_pid);
            TEST_CHECK(rx_msgs[i].src.addr.shm.slot_id == 0u);
            TEST_CHECK(rx_msgs[i].len == exp_len);
            TEST_CHECK(verify_payload((const uint8_t*)rx_msgs[i].payload,
                                      rx_msgs[i].len, seq, TEST_REQ_SALT));

            uint8_t* rep = reply_bufs + (size_t)i * (size_t)MAX_PAYLOAD;
            fill_payload(rep, exp_len, seq, TEST_REPLY_SALT);

            memset(&tx_msgs[i], 0, sizeof(tx_msgs[i]));
            if (exp_len == 0u) {
                tx_msgs[i].iov       = NULL;
                tx_msgs[i].iov_count = 0u;
            } else if ((seq % 2u) == 1u && exp_len >= 16u) {
                /* Scatter-gather reply across 3 chunks */
                size_t c0 = exp_len / 3u;
                size_t c1 = exp_len / 3u;
                size_t c2 = exp_len - c0 - c1;
                tx_iovs[i][0].iov_base = rep;
                tx_iovs[i][0].iov_len  = c0;
                tx_iovs[i][1].iov_base = rep + c0;
                tx_iovs[i][1].iov_len  = c1;
                tx_iovs[i][2].iov_base = rep + c0 + c1;
                tx_iovs[i][2].iov_len  = c2;
                tx_msgs[i].iov       = tx_iovs[i];
                tx_msgs[i].iov_count = 3u;
            } else {
                tx_iovs[i][0].iov_base = rep;
                tx_iovs[i][0].iov_len  = exp_len;
                tx_msgs[i].iov       = &tx_iovs[i][0];
                tx_msgs[i].iov_count = 1u;
            }
        }

        x3t_transport_release_batch(cli, rx_msgs, (size_t)recvd);

        /* Echo all replies in batch (retrying on backpressure) */
        int sent_total = 0;
        while (sent_total < recvd) {
            TEST_CHECK(test_now_us() < deadline_us);
            int s = x3t_transport_send_batch(cli, &tx_msgs[sent_total], (size_t)(recvd - sent_total));
            if (s > 0) {
                sent_total += s;
            } else {
                TEST_CHECK(s == X3T_ERR_WOULD_BLOCK);
                x3t_thread_yield();
            }
        }

        processed += (uint32_t)recvd;
    }

    free(reply_bufs);
    TEST_CHECK(x3t_transport_close(cli) == X3T_OK);
    x3t_transport_destroy(cli);
    return 0;
}

static int run_child_wrap(const char* channel_name, uint32_t target_bytes) {
    x3t_shm_config_t cfg;
    memset(&cfg, 0, sizeof(cfg));
    cfg.channel_name = channel_name;
    cfg.is_server    = false;
    cfg.non_blocking = true;

    x3t_transport_t* cli = NULL;
    TEST_CHECK(x3t_transport_create_shm(&cli, &cfg) == X3T_OK);

    x3t_result_t open_rc = X3T_ERR_NOT_READY;
    for (int attempt = 0; attempt < 200; attempt++) {
        open_rc = x3t_transport_open(cli);
        if (open_rc == X3T_OK) {
            break;
        }
        x3t_thread_sleep_ms(5u);
    }
    TEST_CHECK(open_rc == X3T_OK);

    uint32_t my_pid = test_get_pid();
    uint32_t seq = 0u;
    uint64_t total_bytes = 0ull;
    uint64_t deadline_us = test_now_us() + 30000000ull;

    x3t_rx_msg_t rx[16];
    while (total_bytes < (uint64_t)target_bytes) {
        TEST_CHECK(test_now_us() < deadline_us);
        int r = x3t_transport_recv_batch(cli, rx, 16u);
        if (r == X3T_ERR_WOULD_BLOCK) {
            (void)x3t_transport_poll(cli, 10u);
            continue;
        }
        TEST_CHECK(r > 0);
        for (int i = 0; i < r; i++) {
            size_t exp_len = wrap_msg_size_for_seq(seq);
            TEST_CHECK(rx[i].src.type == X3T_EP_SHM);
            TEST_CHECK(rx[i].src.addr.shm.pid != my_pid);
            TEST_CHECK(rx[i].len == exp_len);
            TEST_CHECK(verify_payload((const uint8_t*)rx[i].payload, rx[i].len, seq, TEST_REQ_SALT));
            total_bytes += (uint64_t)rx[i].len;
            seq++;
        }
        x3t_transport_release_batch(cli, rx, (size_t)r);
    }

    /* Send summary ACK back to parent: { seq, low32(total_bytes), high32(total_bytes) } */
    uint8_t ack[12];
    write_u32_le(ack + 0u, seq);
    write_u32_le(ack + 4u, (uint32_t)(total_bytes & 0xFFFFFFFFull));
    write_u32_le(ack + 8u, (uint32_t)(total_bytes >> 32));

    x3t_iovec_t ack_iov = { ack, sizeof(ack) };
    x3t_tx_msg_t ack_tx;
    memset(&ack_tx, 0, sizeof(ack_tx));
    ack_tx.iov       = &ack_iov;
    ack_tx.iov_count = 1u;

    for (;;) {
        TEST_CHECK(test_now_us() < deadline_us);
        int s = x3t_transport_send_batch(cli, &ack_tx, 1u);
        if (s == 1) {
            break;
        }
        TEST_CHECK(s == X3T_ERR_WOULD_BLOCK);
        x3t_thread_yield();
    }

    TEST_CHECK(x3t_transport_close(cli) == X3T_OK);
    x3t_transport_destroy(cli);
    return 0;
}

static void test_shm_multiprocess_ipc(void) {
    printf("[8] Testing REAL OS-level multi-process SHM IPC (2,000 msgs + wrap-around)...\n");

    const uint32_t parent_pid = test_get_pid();
    const uint32_t total_msgs = 2000u;

    /* ---------------------------------------------------------------------- */
    /* Phase A: 2,000-message bidirectional echo with varied sizes & multi-IOV */
    /* ---------------------------------------------------------------------- */
    char chan[64];
    int cn = snprintf(chan, sizeof(chan), "x3t_mp_test_%lu", (unsigned long)parent_pid);
    TEST_CHECK(cn > 0 && (size_t)cn < sizeof(chan));

    x3t_shm_config_t srv_cfg;
    memset(&srv_cfg, 0, sizeof(srv_cfg));
    srv_cfg.channel_name = chan;
    srv_cfg.is_server    = true;
    srv_cfg.ring_size    = 256u * 1024u; /* 256 KB */
    srv_cfg.initial_mtu  = 65536u;       /* 64 KB */
    srv_cfg.non_blocking = true;

    x3t_transport_t* srv = NULL;
    TEST_CHECK(x3t_transport_create_shm(&srv, &srv_cfg) == X3T_OK);
    TEST_CHECK(x3t_transport_open(srv) == X3T_OK);

    char count_str[32];
    snprintf(count_str, sizeof(count_str), "%u", total_msgs);

    test_child_proc_t child;
    test_spawn_child(&child, "--child-echo", chan, count_str);
    TEST_CHECK(child.pid_u32 != 0u && child.pid_u32 != parent_pid);
    printf("    Parent PID=%u spawned echo Child PID=%u on channel '%s'\n",
           parent_pid, child.pid_u32, chan);

    /* Wait for child process to attach */
    uint64_t attach_deadline = test_now_us() + 10000000ull;
    uint32_t connected = 0u;
    while (connected == 0u) {
        TEST_CHECK(test_now_us() < attach_deadline);
        TEST_CHECK(test_child_is_alive(&child));
        size_t optlen = sizeof(connected);
        TEST_CHECK(x3t_transport_get_opt(srv, X3T_OPT_SHM_PEER_CONNECTED, &connected, &optlen) == X3T_OK);
        if (connected == 0u) {
            x3t_thread_sleep_ms(1u);
        }
    }

    enum { MP_BATCH = 16, MAX_MSG_LEN = 32768 };
    uint8_t* tx_bufs = (uint8_t*)malloc((size_t)MP_BATCH * (size_t)MAX_MSG_LEN);
    TEST_CHECK(tx_bufs != NULL);

    x3t_tx_msg_t tx_msgs[MP_BATCH];
    x3t_iovec_t  tx_iovs[MP_BATCH][3];
    size_t       tx_lens[MP_BATCH];
    x3t_rx_msg_t rx_msgs[MP_BATCH];

    uint32_t tx_seq = 0u;
    uint32_t rx_seq = 0u;
    uint64_t total_payload_bytes = 0ull;
    uint64_t t_start = test_now_us();
    uint64_t deadline_us = t_start + 30000000ull;

    while (rx_seq < total_msgs) {
        TEST_CHECK(test_now_us() < deadline_us);
        bool progressed = false;

        /* Submit a batch of outgoing messages */
        if (tx_seq < total_msgs) {
            uint32_t rem = total_msgs - tx_seq;
            size_t batch_n = (rem < (uint32_t)MP_BATCH) ? (size_t)rem : (size_t)MP_BATCH;

            for (size_t i = 0u; i < batch_n; i++) {
                uint32_t seq = tx_seq + (uint32_t)i;
                size_t len = mp_echo_size_for_seq(seq);
                tx_lens[i] = len;

                uint8_t* ptr = tx_bufs + i * (size_t)MAX_MSG_LEN;
                fill_payload(ptr, len, seq, TEST_REQ_SALT);

                memset(&tx_msgs[i], 0, sizeof(tx_msgs[i]));
                if (len == 0u) {
                    tx_msgs[i].iov       = NULL;
                    tx_msgs[i].iov_count = 0u;
                } else if ((seq % 2u) == 0u && len >= 16u) {
                    /* Multi-IOV scatter-gather (3 chunks) */
                    size_t c0 = len / 4u;
                    size_t c1 = len / 2u;
                    size_t c2 = len - c0 - c1;
                    tx_iovs[i][0].iov_base = ptr;
                    tx_iovs[i][0].iov_len  = c0;
                    tx_iovs[i][1].iov_base = ptr + c0;
                    tx_iovs[i][1].iov_len  = c1;
                    tx_iovs[i][2].iov_base = ptr + c0 + c1;
                    tx_iovs[i][2].iov_len  = c2;
                    tx_msgs[i].iov       = tx_iovs[i];
                    tx_msgs[i].iov_count = 3u;
                } else {
                    tx_iovs[i][0].iov_base = ptr;
                    tx_iovs[i][0].iov_len  = len;
                    tx_msgs[i].iov       = &tx_iovs[i][0];
                    tx_msgs[i].iov_count = 1u;
                }
            }

            int sent = x3t_transport_send_batch(srv, tx_msgs, batch_n);
            if (sent > 0) {
                for (int k = 0; k < sent; k++) {
                    total_payload_bytes += (uint64_t)tx_lens[k];
                }
                tx_seq += (uint32_t)sent;
                progressed = true;
            } else {
                TEST_CHECK(sent == X3T_ERR_WOULD_BLOCK);
            }
        }

        /* Drain echoed replies from child */
        int recvd = x3t_transport_recv_batch(srv, rx_msgs, MP_BATCH);
        if (recvd > 0) {
            for (int k = 0; k < recvd; k++) {
                size_t exp_len = mp_echo_size_for_seq(rx_seq);
                TEST_CHECK(rx_msgs[k].src.type == X3T_EP_SHM);
                TEST_CHECK(rx_msgs[k].src.addr.shm.pid != parent_pid);
                TEST_CHECK(rx_msgs[k].src.addr.shm.pid == child.pid_u32);
                TEST_CHECK(rx_msgs[k].src.addr.shm.slot_id == 1u);
                TEST_CHECK(rx_msgs[k].len == exp_len);
                TEST_CHECK(verify_payload((const uint8_t*)rx_msgs[k].payload,
                                          rx_msgs[k].len, rx_seq, TEST_REPLY_SALT));
                total_payload_bytes += (uint64_t)rx_msgs[k].len;
                rx_seq++;
            }
            x3t_transport_release_batch(srv, rx_msgs, (size_t)recvd);
            progressed = true;
        } else {
            TEST_CHECK(recvd == X3T_ERR_WOULD_BLOCK);
        }

        if (!progressed) {
            (void)x3t_transport_poll(srv, 5u);
        }
    }

    uint64_t elapsed_us = test_now_us() - t_start;
    if (elapsed_us == 0ull) {
        elapsed_us = 1ull;
    }

    int child_rc = test_wait_child(&child, 10000u);
    TEST_CHECK(child_rc == 0);

    double elapsed_sec   = (double)elapsed_us / 1000000.0;
    double total_msgs_io = (double)(total_msgs * 2u); /* 2000 TX + 2000 RX */
    double msgs_per_sec  = total_msgs_io / elapsed_sec;
    double mb_per_sec    = ((double)total_payload_bytes / (1024.0 * 1024.0)) / elapsed_sec;

    printf("    Echo IPC complete: %u round-trips (%u msgs, %.2f MB total) in %.2f ms\n",
           total_msgs,
           total_msgs * 2u,
           (double)total_payload_bytes / (1024.0 * 1024.0),
           elapsed_sec * 1000.0);
    printf("    Cross-process throughput: %.0f msgs/sec, %.2f MB/sec (verified child PID=%u)\n",
           msgs_per_sec, mb_per_sec, child.pid_u32);

    free(tx_bufs);
    TEST_CHECK(x3t_transport_close(srv) == X3T_OK);
    x3t_transport_destroy(srv);

    /* ---------------------------------------------------------------------- */
    /* Phase B: Real cross-process 64 KB ring wrap-around (--child-wrap)      */
    /* ---------------------------------------------------------------------- */
    char wrap_chan[64];
    int wn = snprintf(wrap_chan, sizeof(wrap_chan), "x3t_mp_wrap_%lu", (unsigned long)parent_pid);
    TEST_CHECK(wn > 0 && (size_t)wn < sizeof(wrap_chan));

    x3t_shm_config_t wrap_cfg;
    memset(&wrap_cfg, 0, sizeof(wrap_cfg));
    wrap_cfg.channel_name = wrap_chan;
    wrap_cfg.is_server    = true;
    wrap_cfg.ring_size    = X3T_SHM_MIN_RING_SIZE; /* 64 KB */
    wrap_cfg.initial_mtu  = 4096u;
    wrap_cfg.non_blocking = true;

    x3t_transport_t* wrap_srv = NULL;
    TEST_CHECK(x3t_transport_create_shm(&wrap_srv, &wrap_cfg) == X3T_OK);
    TEST_CHECK(x3t_transport_open(wrap_srv) == X3T_OK);

    const uint32_t wrap_target = 1024u * 1024u; /* 1 MB = 16x ring wrap-around */
    char target_str[32];
    snprintf(target_str, sizeof(target_str), "%u", wrap_target);

    test_child_proc_t wrap_child;
    test_spawn_child(&wrap_child, "--child-wrap", wrap_chan, target_str);
    TEST_CHECK(wrap_child.pid_u32 != 0u && wrap_child.pid_u32 != parent_pid);

    /* Wait for wrap child to attach */
    uint64_t wrap_attach_deadline = test_now_us() + 10000000ull;
    uint32_t wrap_connected = 0u;
    while (wrap_connected == 0u) {
        TEST_CHECK(test_now_us() < wrap_attach_deadline);
        TEST_CHECK(test_child_is_alive(&wrap_child));
        size_t optlen = sizeof(wrap_connected);
        TEST_CHECK(x3t_transport_get_opt(wrap_srv, X3T_OPT_SHM_PEER_CONNECTED, &wrap_connected, &optlen) == X3T_OK);
        if (wrap_connected == 0u) {
            x3t_thread_sleep_ms(1u);
        }
    }

    uint8_t* wrap_bufs = (uint8_t*)malloc(8u * 4096u);
    TEST_CHECK(wrap_bufs != NULL);

    uint32_t w_seq = 0u;
    uint64_t w_sent_bytes = 0ull;
    uint64_t w_deadline = test_now_us() + 30000000ull;

    while (w_sent_bytes < (uint64_t)wrap_target) {
        TEST_CHECK(test_now_us() < w_deadline);
        x3t_iovec_t  w_iov[8];
        x3t_tx_msg_t w_tx[8];
        size_t       w_len[8];
        size_t       n_build = 0u;
        uint64_t     pending_bytes = 0ull;

        while (n_build < 8u && (w_sent_bytes + pending_bytes) < (uint64_t)wrap_target) {
            uint32_t seq = w_seq + (uint32_t)n_build;
            size_t len = wrap_msg_size_for_seq(seq);
            w_len[n_build] = len;
            uint8_t* ptr = wrap_bufs + n_build * 4096u;
            fill_payload(ptr, len, seq, TEST_REQ_SALT);

            w_iov[n_build].iov_base = (len > 0u) ? (const void*)ptr : NULL;
            w_iov[n_build].iov_len  = len;
            memset(&w_tx[n_build], 0, sizeof(w_tx[n_build]));
            w_tx[n_build].iov       = (len > 0u) ? &w_iov[n_build] : NULL;
            w_tx[n_build].iov_count = (len > 0u) ? 1u : 0u;
            pending_bytes += (uint64_t)len;
            n_build++;
        }

        int s = x3t_transport_send_batch(wrap_srv, w_tx, n_build);
        if (s > 0) {
            for (int k = 0; k < s; k++) {
                w_sent_bytes += (uint64_t)w_len[k];
            }
            w_seq += (uint32_t)s;
        } else {
            TEST_CHECK(s == X3T_ERR_WOULD_BLOCK);
            x3t_thread_yield();
        }
    }

    /* Wait for child's summary ACK */
    TEST_CHECK(x3t_transport_poll(wrap_srv, 10000u) == X3T_OK);
    x3t_rx_msg_t ack_rx;
    memset(&ack_rx, 0, sizeof(ack_rx));
    TEST_CHECK(x3t_transport_recv_batch(wrap_srv, &ack_rx, 1u) == 1);
    TEST_CHECK(ack_rx.src.type == X3T_EP_SHM);
    TEST_CHECK(ack_rx.src.addr.shm.pid == wrap_child.pid_u32);
    TEST_CHECK(ack_rx.len == 12u);

    const uint8_t* ack_p = (const uint8_t*)ack_rx.payload;
    uint32_t child_seq   = read_u32_le(ack_p + 0u);
    uint64_t child_bytes = (uint64_t)read_u32_le(ack_p + 4u) |
                           ((uint64_t)read_u32_le(ack_p + 8u) << 32);
    TEST_CHECK(child_seq == w_seq);
    TEST_CHECK(child_bytes == w_sent_bytes);
    x3t_transport_release_batch(wrap_srv, &ack_rx, 1u);

    int wrap_rc = test_wait_child(&wrap_child, 10000u);
    TEST_CHECK(wrap_rc == 0);
    printf("    Cross-process wrap-around complete: %u msgs (%llu bytes = %.1fx 64 KB ring) verified by Child PID=%u\n",
           child_seq,
           (unsigned long long)child_bytes,
           (double)child_bytes / (double)X3T_SHM_MIN_RING_SIZE,
           wrap_child.pid_u32);

    free(wrap_bufs);
    TEST_CHECK(x3t_transport_close(wrap_srv) == X3T_OK);
    x3t_transport_destroy(wrap_srv);

    printf("    PASS: Real multi-process OS IPC verified.\n");
}

/* ========================================================================== */
/* Test 9: Ring Bounds, Sender-PID Spoof Rejection & Guard Isolation (H-40)   */
/* ========================================================================== */

static void test_shm_ring_hardening_and_isolation(void) {
    printf("[9] Testing SHM ring runtime bounds, sender_pid verification & slot guards (C-08/C-10/H-18/H-21)...\n");

    x3t_shm_ring_ctrl_t rc_ctrl;
    _Alignas(64) uint8_t ring_data[256];
    const uint64_t cap = sizeof(ring_data);
    const char payload[] = "shm-hardening-check";
    x3t_iovec_t iov = { payload, strlen(payload) };

    /* 1. Unaligned head (cap - 1) must return X3T_ERR_IO without 15-byte OOB write (C-10) */
    memset(&rc_ctrl, 0, sizeof(rc_ctrl));
    memset(ring_data, 0xCC, sizeof(ring_data));
    uint64_t bad_head = cap - 1ull;
    rc_ctrl.tail = bad_head;
    int wr = x3t_shm_ring_write_msg(&rc_ctrl, ring_data, cap, &bad_head, &iov, 1u,
                                    (uint32_t)iov.iov_len, 1234u, 0u, NULL, NULL);
    TEST_CHECK(wr == X3T_ERR_IO);

    /* Non-power-of-two / zero capacity & corrupted peer tail must return X3T_ERR_IO */
    uint64_t good_head = 0ull;
    memset(&rc_ctrl, 0, sizeof(rc_ctrl));
    TEST_CHECK(x3t_shm_ring_write_msg(&rc_ctrl, ring_data, 0u, &good_head, &iov, 1u,
                                      (uint32_t)iov.iov_len, 1234u, 0u, NULL, NULL) == X3T_ERR_IO);
    TEST_CHECK(x3t_shm_ring_write_msg(&rc_ctrl, ring_data, 100u, &good_head, &iov, 1u,
                                      (uint32_t)iov.iov_len, 1234u, 0u, NULL, NULL) == X3T_ERR_IO);
    rc_ctrl.tail = 3ull; /* unaligned peer tail */
    TEST_CHECK(x3t_shm_ring_write_msg(&rc_ctrl, ring_data, cap, &good_head, &iov, 1u,
                                      (uint32_t)iov.iov_len, 1234u, 0u, NULL, NULL) == X3T_ERR_IO);
    rc_ctrl.tail = (uint64_t)(-(int64_t)512); /* head - tail > cap */
    TEST_CHECK(x3t_shm_ring_write_msg(&rc_ctrl, ring_data, cap, &good_head, &iov, 1u,
                                      (uint32_t)iov.iov_len, 1234u, 0u, NULL, NULL) == X3T_ERR_IO);

    /* 2. Slot write guard rejects detached or reclaimed slot without publishing head (H-21) */
    memset(&rc_ctrl, 0, sizeof(rc_ctrl));
    good_head = 0ull;
    volatile uint32_t attached = 0u;
    volatile uint32_t slot_gen = 7u;
    volatile uint32_t slot_pid = 1234u;
    x3t_shm_write_guard_t wguard = { &attached, &slot_gen, &slot_pid, 7u, 1234u };
    TEST_CHECK(x3t_shm_ring_write_msg(&rc_ctrl, ring_data, cap, &good_head, &iov, 1u,
                                      (uint32_t)iov.iov_len, 1234u, 0u, &wguard, NULL) == X3T_ERR_NOT_READY);
    TEST_CHECK(rc_ctrl.head == 0ull && good_head == 0ull);

    attached = 1u;
    slot_gen = 8u; /* generation mismatch */
    TEST_CHECK(x3t_shm_ring_write_msg(&rc_ctrl, ring_data, cap, &good_head, &iov, 1u,
                                      (uint32_t)iov.iov_len, 1234u, 0u, &wguard, NULL) == X3T_ERR_NOT_READY);
    TEST_CHECK(rc_ctrl.head == 0ull && good_head == 0ull);

    /* 3. Valid write followed by sender_pid spoof check & read guard check (H-21 / M-11) */
    slot_gen = 7u;
    TEST_CHECK(x3t_shm_ring_write_msg(&rc_ctrl, ring_data, cap, &good_head, &iov, 1u,
                                      (uint32_t)iov.iov_len, 1234u, 0u, &wguard, NULL) == 1);
    TEST_CHECK(rc_ctrl.head == good_head && good_head > 0ull);

    uint64_t local_tail = 0ull;
    x3t_rx_msg_t rx;
    memset(&rx, 0, sizeof(rx));

    /* Invalid expected_sender_pid (0 and > INT32_MAX) rejected */
    TEST_CHECK(x3t_shm_ring_read_msg(&rc_ctrl, ring_data, cap, &local_tail, 128u, NULL,
                                     &rx, 0u, 1u, NULL, NULL) == X3T_ERR_IO);
    TEST_CHECK(x3t_shm_ring_read_msg(&rc_ctrl, ring_data, cap, &local_tail, 128u, NULL,
                                     &rx, 0xFFFFFFFFu, 1u, NULL, NULL) == X3T_ERR_IO);

    /* Mismatched sender_pid (spoofed header PID != slot expected PID) rejected without advancing tail */
    TEST_CHECK(x3t_shm_ring_read_msg(&rc_ctrl, ring_data, cap, &local_tail, 128u, NULL,
                                     &rx, 5678u, 1u, NULL, NULL) == X3T_ERR_IO);
    TEST_CHECK(local_tail == 0ull);

    /* Read guard rejects stale generation */
    volatile uint32_t cgen = 1u;
    volatile uint32_t rgen = 9u;
    x3t_shm_read_guard_t rguard = { &cgen, &rgen, 1u, 7u };
    TEST_CHECK(x3t_shm_ring_read_msg(&rc_ctrl, ring_data, cap, &local_tail, 128u, NULL,
                                     &rx, 1234u, 1u, &rguard, NULL) == X3T_ERR_NOT_READY);
    TEST_CHECK(local_tail == 0ull);

    /* Matching expected_sender_pid and generation succeeds and sets authoritative src.pid */
    rgen = 7u;
    TEST_CHECK(x3t_shm_ring_read_msg(&rc_ctrl, ring_data, cap, &local_tail, 128u, NULL,
                                     &rx, 1234u, 3u, &rguard, NULL) == 1);
    TEST_CHECK(rx.src.type == X3T_EP_SHM);
    TEST_CHECK(rx.src.addr.shm.pid == 1234u);
    TEST_CHECK(rx.src.addr.shm.slot_id == 3u);
    TEST_CHECK(rx.len == strlen(payload));
    TEST_CHECK(memcmp(rx.payload, payload, rx.len) == 0);
    free(rx.payload);

    /* Corrupt peer head (unaligned / out-of-range) rejected cleanly */
    rc_ctrl.head = local_tail + 7ull;
    TEST_CHECK(x3t_shm_ring_read_msg(&rc_ctrl, ring_data, cap, &local_tail, 128u, NULL,
                                     &rx, 1234u, 3u, NULL, NULL) == X3T_ERR_IO);

    printf("    PASS: SHM ring runtime bounds, PID verification, and slot guards verified.\n");
}

/* ========================================================================== */
/* Main Entrypoint (Parent Test Runner & Self-Spawned Child Modes)            */
/* ========================================================================== */

int main(int argc, char** argv) {
    g_argv0 = (argc > 0) ? argv[0] : "test_shm";

    if (argc >= 4 && strcmp(argv[1], "--child-echo") == 0) {
        unsigned long cnt = strtoul(argv[3], NULL, 10);
        TEST_CHECK(cnt > 0ul && cnt <= 1000000ul);
        return run_child_echo(argv[2], (uint32_t)cnt);
    }

    if (argc >= 3 && strcmp(argv[1], "--child-wrap") == 0) {
        uint32_t target = 1024u * 1024u;
        if (argc >= 4) {
            unsigned long v = strtoul(argv[3], NULL, 10);
            TEST_CHECK(v > 0ul);
            target = (uint32_t)v;
        }
        return run_child_wrap(argv[2], target);
    }

    printf("=================================================================\n");
    printf("       x3t Shared Memory (SHM) IPC Transport Test Suite          \n");
    printf("=================================================================\n");

    test_shm_options_and_lifecycle();
    test_shm_same_process_bidirectional_batch();
    test_shm_zero_byte_and_mtu_bounds();
    test_shm_backpressure_and_wraparound();
    test_shm_blocking_poll_and_wakeup();
    test_shm_custom_static_mempool();
    test_shm_disconnect_and_reconnect();
    test_shm_multiprocess_ipc();
    test_shm_ring_hardening_and_isolation();

    printf("=================================================================\n");
    printf("        ALL 9 SHM IPC TRANSPORT TESTS PASSED SUCCESSFULLY!       \n");
    printf("=================================================================\n");
    return 0;
}

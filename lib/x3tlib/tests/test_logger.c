/**
 * @file test_logger.c
 * @brief Unit tests for x3t_logger subsystem.
 */

#ifndef _CRT_SECURE_NO_WARNINGS
#define _CRT_SECURE_NO_WARNINGS
#endif

#include "x3t_logger.h"
#include "x3t_thread.h"
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#define CHECK(expr)                                                           \
    do {                                                                      \
        if (!(expr)) {                                                        \
            fprintf(stderr, "[FAIL] %s:%d: %s\n", __FILE__, __LINE__, #expr); \
            fflush(stderr);                                                   \
            exit(1);                                                          \
        }                                                                     \
    } while (0)

static void test_general_logger(void) {
    bool ok = x3t_logger_init("test_logs_dir");
    CHECK(ok);
    CHECK(x3t_logger_is_active());

    const char* p = x3t_logger_get_general_path();
    CHECK(p != NULL);
    CHECK(strstr(p, "test_logs_dir/L") != NULL);
    char path[1024];
    strncpy(path, p, sizeof(path) - 1);
    path[sizeof(path) - 1] = '\0';

    x3t_log_message("Server starting up on port %u", 8080);
    x3t_log_message("Client connected: %s", "127.0.0.1:54321");
    x3t_log_message("Single unformatted message");

    x3t_logger_close();
    CHECK(!x3t_logger_is_active());

    /* Verify file content */
    FILE* fp = fopen(path, "r");
    CHECK(fp != NULL);

    char buf[1024];
    bool found_start = false, found_msg1 = false, found_close = false;
    while (fgets(buf, sizeof(buf), fp)) {
        if (strstr(buf, "=== LOG STARTED:"))
            found_start = true;
        if (strstr(buf, "Server starting up on port 8080"))
            found_msg1 = true;
        if (strstr(buf, "=== LOG CLOSED:"))
            found_close = true;
    }
    fclose(fp);

    CHECK(found_start);
    CHECK(found_msg1);
    CHECK(found_close);

    printf("PASS: test_general_logger\n");
}

static void test_file_logger_and_auto_mkdir(void) {
    const char* dedicated_path = "test_logs_dir/nested/sessions/client_001.log";

    /* Logging to custom path with recursive directory creation */
    bool ok = x3t_log_to_file(dedicated_path, "Raw connection handshake initiated");
    CHECK(ok);

    ok = x3t_log_to_filef(dedicated_path, "Processed request call_id=%u duration_ms=%.2f", 42, 12.34);
    CHECK(ok);

    /* Close all open loggers */
    x3t_logger_close();

    /* Verify file content */
    FILE* fp = fopen(dedicated_path, "r");
    CHECK(fp != NULL);

    char buf[1024];
    bool found_start = false, found_raw = false, found_formatted = false, found_close = false;
    while (fgets(buf, sizeof(buf), fp)) {
        if (strstr(buf, "=== LOG STARTED:"))
            found_start = true;
        if (strstr(buf, "Raw connection handshake initiated"))
            found_raw = true;
        if (strstr(buf, "Processed request call_id=42 duration_ms=12.34"))
            found_formatted = true;
        if (strstr(buf, "=== LOG CLOSED:"))
            found_close = true;
    }
    fclose(fp);

    CHECK(found_start);
    CHECK(found_raw);
    CHECK(found_formatted);
    CHECK(found_close);

    printf("PASS: test_file_logger_and_auto_mkdir\n");
}

#define THREAD_COUNT 4
#define MSGS_PER_THREAD 50

static void thread_worker(void* arg) {
    int id = (int)(intptr_t)arg;
    char path[128];
    snprintf(path, sizeof(path), "test_logs_dir/threads/th_%d.log", id);

    for (int i = 0; i < MSGS_PER_THREAD; ++i) {
        x3t_log_message("Thread %d msg %d to general", id, i);
        x3t_log_to_filef(path, "Worker %d iteration %d", id, i);
    }
}

static void test_multithreaded_logging(void) {
    bool ok = x3t_logger_init("test_logs_dir");
    CHECK(ok);

    x3t_thread_t* threads[THREAD_COUNT];
    for (int i = 0; i < THREAD_COUNT; ++i) {
        threads[i] = x3t_thread_create(thread_worker, (void*)(intptr_t)i);
        CHECK(threads[i] != NULL);
    }

    for (int i = 0; i < THREAD_COUNT; ++i) {
        bool joined = x3t_thread_join(threads[i]);
        CHECK(joined);
        x3t_thread_destroy(threads[i]);
    }

    x3t_logger_close();
    printf("PASS: test_multithreaded_logging\n");
}

int main(void) {
    printf("=== Running x3t_logger Unit Tests ===\n");
    test_general_logger();
    test_file_logger_and_auto_mkdir();
    test_multithreaded_logging();
    printf("=== All x3t_logger Unit Tests PASSED! ===\n");
    return 0;
}

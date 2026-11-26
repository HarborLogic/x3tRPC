/**
 * @file x3t_logger.c
 * @brief High-performance Thread-Safe Logging Subsystem implementation with
 *        one-time mutex initialization, LRU-bounded FD cache, path-traversal protection,
 *        consistent wall-clock timestamps, and CRLF log-injection sanitization.
 */

#if !defined(_WIN32) && !defined(_GNU_SOURCE)
#define _GNU_SOURCE
#endif

#ifndef _CRT_SECURE_NO_WARNINGS
#define _CRT_SECURE_NO_WARNINGS
#endif

#include "x3t_logger.h"
#include "x3t_ht.h"
#include "x3t_thread.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>
#include <errno.h>
#include <assert.h>
#include <sys/stat.h>

#if defined(_WIN32)
#  ifndef WIN32_LEAN_AND_MEAN
#    define WIN32_LEAN_AND_MEAN
#  endif
#  include <windows.h>
#  include <direct.h>
#  include <io.h>
#else
#  include <pthread.h>
#  include <unistd.h>
#  include <sys/types.h>
#endif

/* ========================================================================== */
/* Internal LRU File Handle Node & Global Logger State                        */
/* ========================================================================== */

typedef struct x3t_log_file_node {
    FILE*                     fp;
    char*                     path;
    struct x3t_log_file_node* prev;
    struct x3t_log_file_node* next;
} x3t_log_file_node_t;

static x3t_mutex_t          g_log_mutex;
static bool                 g_log_active       = false;
static FILE*                g_general_fp       = NULL;
static char                 g_general_path[1024] = {0};
static x3t_ht_t*            g_file_table       = NULL;
static x3t_log_file_node_t* g_lru_head         = NULL;
static x3t_log_file_node_t* g_lru_tail         = NULL;
static size_t               g_open_file_count  = 0u;
static size_t               g_max_open_files   = X3T_LOGGER_DEFAULT_MAX_OPEN_FILES;

#if defined(_WIN32)
static INIT_ONCE g_log_mutex_once = INIT_ONCE_STATIC_INIT;

static BOOL CALLBACK x3t_log_init_mutex_cb(PINIT_ONCE once, PVOID param, PVOID* ctx) {
    (void)once;
    (void)param;
    (void)ctx;
    x3t_mutex_init(&g_log_mutex);
    return TRUE;
}

static void x3t_log_ensure_mutex(void) {
    InitOnceExecuteOnce(&g_log_mutex_once, x3t_log_init_mutex_cb, NULL, NULL);
}
#else
static pthread_once_t g_log_mutex_once = PTHREAD_ONCE_INIT;

static void x3t_log_init_mutex_cb(void) {
    x3t_mutex_init(&g_log_mutex);
}

static void x3t_log_ensure_mutex(void) {
    pthread_once(&g_log_mutex_once, x3t_log_init_mutex_cb);
}
#endif

/* ========================================================================== */
/* Timestamps, Path Validation & Sanitization                                 */
/* ========================================================================== */

static void x3t_logger_format_timestamp(char* buf, size_t buflen) {
    assert(buf && buflen > 0 && "buf must be valid with buflen > 0 (contract violation)");
    if (!buf || buflen == 0)
        return;

    int written = -1;
#if defined(_WIN32)
    SYSTEMTIME st;
    GetLocalTime(&st);
    written = snprintf(buf, buflen, "%04u-%02u-%02u %02u:%02u:%02u.%03u",
                       (unsigned)st.wYear, (unsigned)st.wMonth, (unsigned)st.wDay,
                       (unsigned)st.wHour, (unsigned)st.wMinute, (unsigned)st.wSecond,
                       (unsigned)st.wMilliseconds);
#else
    struct timespec ts;
    memset(&ts, 0, sizeof(ts));
    struct tm tm_info;
    memset(&tm_info, 0, sizeof(tm_info));
    if (clock_gettime(CLOCK_REALTIME, &ts) == 0 && localtime_r(&ts.tv_sec, &tm_info) != NULL) {
        unsigned ms = (unsigned)(ts.tv_nsec / 1000000L);
        written = snprintf(buf, buflen, "%04d-%02d-%02d %02d:%02d:%02d.%03u",
                           tm_info.tm_year + 1900, tm_info.tm_mon + 1, tm_info.tm_mday,
                           tm_info.tm_hour, tm_info.tm_min, tm_info.tm_sec, ms);
    }
#endif
    if (written < 0 || (size_t)written >= buflen)
        snprintf(buf, buflen, "0000-00-00 00:00:00.000");
}

static bool x3t_logger_path_is_safe(const char* path) {
    if (!path || !*path)
        return false;

    const char* p = path;
    while (*p) {
        unsigned char c = (unsigned char)*p;
        if (c < 0x20u || c == 0x7Fu)
            return false;
        p++;
    }

    /* Reject any exact ".." path segment separated by '/' or '\\' */
    p = path;
    while (*p) {
        while (*p == '/' || *p == '\\')
            p++;
        if (!*p)
            break;
        const char* seg_start = p;
        while (*p && *p != '/' && *p != '\\')
            p++;
        size_t seg_len = (size_t)(p - seg_start);
        if (seg_len == 2u && seg_start[0] == '.' && seg_start[1] == '.')
            return false;
    }

    return true;
}

static bool x3t_mkdir_single(const char* dir) {
    if (!dir || !*dir)
        return true;
#if defined(_WIN32)
    if (_mkdir(dir) == 0)
        return true;
    if (errno == EEXIST) {
        struct _stat st;
        if (_stat(dir, &st) == 0 && (st.st_mode & _S_IFDIR) != 0)
            return true;
    }
    return false;
#else
    if (mkdir(dir, 0755) == 0)
        return true;
    if (errno == EEXIST) {
        struct stat st;
        if (stat(dir, &st) == 0 && S_ISDIR(st.st_mode))
            return true;
    }
    return false;
#endif
}

bool x3t_mkdir_recursive(const char* path, bool is_file_path) {
    if (!x3t_logger_path_is_safe(path))
        return false;

    char tmp[1024];
    size_t len = strlen(path);
    if (len >= sizeof(tmp))
        return false;
    memcpy(tmp, path, len + 1u);

    /* Normalize directory separators */
    for (size_t i = 0; i < len; ++i) {
        if (tmp[i] == '\\')
            tmp[i] = '/';
    }

    /* Omit the last filename segment if is_file_path == true */
    if (is_file_path) {
        char* last_slash = strrchr(tmp, '/');
        if (!last_slash)
            return true; /* File in current directory */
        *last_slash = '\0';
        len = strlen(tmp);
    }

    /* Strip trailing slashes (except root "/" or drive root "X:") */
    while (len > 1u && tmp[len - 1u] == '/') {
        if (len == 3u && tmp[1] == ':')
            break;
        tmp[--len] = '\0';
    }

    if (len == 0u || (len == 1u && tmp[0] == '/') ||
        (len == 2u && tmp[1] == ':') ||
        (len == 3u && tmp[1] == ':' && tmp[2] == '/'))
        return true;

    for (size_t i = 1u; i < len; ++i) {
        if (tmp[i] == '/') {
            tmp[i] = '\0';
            /* Skip Windows drive specification like "C:" and duplicate slashes */
            if (tmp[0] != '\0' && !(i == 2u && tmp[1] == ':')) {
                if (!x3t_mkdir_single(tmp))
                    return false;
            }
            tmp[i] = '/';
        }
    }

    return x3t_mkdir_single(tmp);
}

static void x3t_logger_write_sanitized_line(FILE* fp, const char* time_str, const char* msg, size_t len) {
    assert(fp && "fp must not be NULL (contract violation)");
    assert(time_str && "time_str must not be NULL (contract violation)");

    /* Trim at most one trailing newline (and preceding CR) since we always terminate with '\n' */
    if (len > 0u && msg[len - 1u] == '\n') {
        len--;
        if (len > 0u && msg[len - 1u] == '\r')
            len--;
    }

    fprintf(fp, "[%s] ", time_str);

    size_t chunk_start = 0u;
    for (size_t i = 0u; i < len; ++i) {
        unsigned char c = (unsigned char)msg[i];
        bool needs_escape = (c < 0x20u && c != '\t') || c == 0x7Fu;
        if (!needs_escape)
            continue;

        if (i > chunk_start)
            fwrite(msg + chunk_start, 1u, i - chunk_start, fp);

        if (c == '\n')
            fputs("\\n", fp);
        else if (c == '\r')
            fputs("\\r", fp);
        else
            fprintf(fp, "\\x%02X", (unsigned)c);

        chunk_start = i + 1u;
    }

    if (len > chunk_start)
        fwrite(msg + chunk_start, 1u, len - chunk_start, fp);

    fputc('\n', fp);
    fflush(fp);
}

static bool x3t_logger_write_vformatted(FILE* fp, const char* time_str, const char* format, va_list args) {
    char stack_buf[2048];
    va_list args_copy;
    va_copy(args_copy, args);
    int needed = vsnprintf(stack_buf, sizeof(stack_buf), format, args);
    if (needed < 0) {
        va_end(args_copy);
        return false;
    }

    if ((size_t)needed < sizeof(stack_buf)) {
        va_end(args_copy);
        x3t_logger_write_sanitized_line(fp, time_str, stack_buf, (size_t)needed);
        return true;
    }

    size_t alloc_sz = (size_t)needed + 1u;
    char* dyn_buf = (char*)malloc(alloc_sz);
    if (!dyn_buf) {
        va_end(args_copy);
        /* Fallback to truncated stack buffer rather than losing log completely */
        x3t_logger_write_sanitized_line(fp, time_str, stack_buf, sizeof(stack_buf) - 1u);
        return true;
    }

    int actual = vsnprintf(dyn_buf, alloc_sz, format, args_copy);
    va_end(args_copy);
    if (actual >= 0) {
        size_t out_len = ((size_t)actual < alloc_sz) ? (size_t)actual : (alloc_sz - 1u);
        x3t_logger_write_sanitized_line(fp, time_str, dyn_buf, out_len);
    }
    free(dyn_buf);
    return actual >= 0;
}

/* ========================================================================== */
/* LRU List Management (Caller Must Hold g_log_mutex)                         */
/* ========================================================================== */

static void x3t_logger_lru_unlink(x3t_log_file_node_t* node) {
    assert(node && "node must not be NULL (contract violation)");
    if (node->prev)
        node->prev->next = node->next;
    else
        g_lru_head = node->next;

    if (node->next)
        node->next->prev = node->prev;
    else
        g_lru_tail = node->prev;

    node->prev = NULL;
    node->next = NULL;
}

static void x3t_logger_lru_push_front(x3t_log_file_node_t* node) {
    assert(node && "node must not be NULL (contract violation)");
    node->prev = NULL;
    node->next = g_lru_head;
    if (g_lru_head)
        g_lru_head->prev = node;
    else
        g_lru_tail = node;
    g_lru_head = node;
}

static void x3t_logger_lru_move_front(x3t_log_file_node_t* node) {
    if (node == g_lru_head)
        return;
    x3t_logger_lru_unlink(node);
    x3t_logger_lru_push_front(node);
}

static void x3t_logger_close_node_locked(x3t_log_file_node_t* node, const char* time_str, bool remove_from_ht) {
    assert(node && "node must not be NULL (contract violation)");
    x3t_logger_lru_unlink(node);
    if (remove_from_ht && g_file_table && node->path)
        x3t_ht_remove(g_file_table, node->path);
    if (node->fp) {
        if (time_str)
            fprintf(node->fp, "=== LOG CLOSED: %s ===\n", time_str);
        fflush(node->fp);
        fclose(node->fp);
        node->fp = NULL;
    }
    free(node->path);
    free(node);
    if (g_open_file_count > 0u)
        g_open_file_count--;
}

static void x3t_logger_evict_to_limit_locked(size_t max_remaining) {
    char time_str[64];
    bool have_ts = false;
    while (g_open_file_count > max_remaining && g_lru_tail) {
        if (!have_ts) {
            x3t_logger_format_timestamp(time_str, sizeof(time_str));
            have_ts = true;
        }
        x3t_logger_close_node_locked(g_lru_tail, time_str, true);
    }
}

/* ========================================================================== */
/* Internal Locked Helpers                                                    */
/* ========================================================================== */

static bool x3t_logger_init_locked(const char* base_dir) {
    if (g_log_active && g_general_fp)
        return true; /* Already active */

    const char* dir = (base_dir && *base_dir) ? base_dir : "logs";
    if (!x3t_logger_path_is_safe(dir))
        return false;

    if (!x3t_mkdir_recursive(dir, false))
        return false;

    /* Copy dir without redundant trailing slash */
    char clean_dir[960];
    size_t dlen = strlen(dir);
    if (dlen >= sizeof(clean_dir))
        return false;
    memcpy(clean_dir, dir, dlen + 1u);
    while (dlen > 1u && (clean_dir[dlen - 1u] == '/' || clean_dir[dlen - 1u] == '\\')) {
        if (dlen == 3u && clean_dir[1] == ':')
            break;
        clean_dir[--dlen] = '\0';
    }

    /* Format general log filename: L<DDMMYYYY_HHMMSS>.txt */
    int n = -1;
#if defined(_WIN32)
    SYSTEMTIME st;
    GetLocalTime(&st);
    n = snprintf(g_general_path, sizeof(g_general_path), "%s/L%02u%02u%04u_%02u%02u%02u.txt",
                 clean_dir, (unsigned)st.wDay, (unsigned)st.wMonth, (unsigned)st.wYear,
                 (unsigned)st.wHour, (unsigned)st.wMinute, (unsigned)st.wSecond);
#else
    time_t t = time(NULL);
    struct tm tm_info;
    memset(&tm_info, 0, sizeof(tm_info));
    if (!localtime_r(&t, &tm_info))
        return false;
    n = snprintf(g_general_path, sizeof(g_general_path), "%s/L%02d%02d%04d_%02d%02d%02d.txt",
                 clean_dir, tm_info.tm_mday, tm_info.tm_mon + 1, tm_info.tm_year + 1900,
                 tm_info.tm_hour, tm_info.tm_min, tm_info.tm_sec);
#endif

    if (n < 0 || (size_t)n >= sizeof(g_general_path)) {
        g_general_path[0] = '\0';
        return false;
    }

    g_general_fp = fopen(g_general_path, "a");
    if (!g_general_fp) {
        g_general_path[0] = '\0';
        return false;
    }

    if (!g_file_table) {
        g_file_table = x3t_ht_create(32u);
        if (!g_file_table) {
            fclose(g_general_fp);
            g_general_fp = NULL;
            g_general_path[0] = '\0';
            return false;
        }
    }

    g_log_active = true;

    /* Write start marker */
    char time_str[64];
    x3t_logger_format_timestamp(time_str, sizeof(time_str));
    fprintf(g_general_fp, "=== LOG STARTED: %s ===\n", time_str);
    fflush(g_general_fp);
    return true;
}

static FILE* x3t_logger_get_or_open_file_locked(const char* path) {
    if (!x3t_logger_path_is_safe(path))
        return NULL;

    if (!g_file_table) {
        g_file_table = x3t_ht_create(32u);
        if (!g_file_table)
            return NULL;
    }

    x3t_log_file_node_t* existing = (x3t_log_file_node_t*)x3t_ht_get(g_file_table, path);
    if (existing) {
        x3t_logger_lru_move_front(existing);
        return existing->fp;
    }

    /* Enforce open file limit via LRU eviction before opening a new descriptor */
    x3t_logger_evict_to_limit_locked(g_max_open_files - 1u);

    /* File not yet open: create parent directories and open */
    if (!x3t_mkdir_recursive(path, true))
        return NULL;

    FILE* fp = fopen(path, "a");
    if (!fp)
        return NULL;

    size_t plen = strlen(path);
    char* path_copy = (char*)malloc(plen + 1u);
    x3t_log_file_node_t* node = (x3t_log_file_node_t*)calloc(1, sizeof(x3t_log_file_node_t));
    if (!path_copy || !node) {
        free(path_copy);
        free(node);
        fclose(fp);
        return NULL;
    }
    memcpy(path_copy, path, plen + 1u);
    node->fp = fp;
    node->path = path_copy;

    /* Write start marker to newly opened dedicated file */
    char time_str[64];
    x3t_logger_format_timestamp(time_str, sizeof(time_str));
    fprintf(fp, "=== LOG STARTED: %s ===\n", time_str);
    fflush(fp);

    if (!x3t_ht_set(g_file_table, path_copy, node)) {
        fclose(fp);
        free(path_copy);
        free(node);
        return NULL;
    }

    x3t_logger_lru_push_front(node);
    g_open_file_count++;
    return fp;
}

/* ========================================================================== */
/* Public API                                                                 */
/* ========================================================================== */

bool x3t_logger_init(const char* base_dir) {
    x3t_log_ensure_mutex();
    x3t_mutex_lock(&g_log_mutex);
    bool ok = x3t_logger_init_locked(base_dir);
    x3t_mutex_unlock(&g_log_mutex);
    return ok;
}

void x3t_logger_close(void) {
    x3t_log_ensure_mutex();
    x3t_mutex_lock(&g_log_mutex);

    if (!g_log_active && !g_general_fp && !g_file_table && !g_lru_head) {
        x3t_mutex_unlock(&g_log_mutex);
        return;
    }

    char time_str[64];
    x3t_logger_format_timestamp(time_str, sizeof(time_str));

    /* Close general log */
    if (g_general_fp) {
        fprintf(g_general_fp, "=== LOG CLOSED: %s ===\n", time_str);
        fflush(g_general_fp);
        fclose(g_general_fp);
        g_general_fp = NULL;
    }

    /* Close all open per-file handles via LRU list */
    while (g_lru_head)
        x3t_logger_close_node_locked(g_lru_head, time_str, false);

    if (g_file_table) {
        x3t_ht_destroy(g_file_table);
        g_file_table = NULL;
    }

    g_open_file_count = 0u;
    g_log_active = false;
    g_general_path[0] = '\0';

    x3t_mutex_unlock(&g_log_mutex);
}

bool x3t_logger_is_active(void) {
    x3t_log_ensure_mutex();
    x3t_mutex_lock(&g_log_mutex);
    bool active = g_log_active;
    x3t_mutex_unlock(&g_log_mutex);
    return active;
}

const char* x3t_logger_get_general_path(void) {
    static X3T_THREAD_LOCAL char tls_path[1024];

    x3t_log_ensure_mutex();
    x3t_mutex_lock(&g_log_mutex);
    if (!g_log_active || g_general_path[0] == '\0') {
        x3t_mutex_unlock(&g_log_mutex);
        return NULL;
    }
    memcpy(tls_path, g_general_path, sizeof(tls_path));
    tls_path[sizeof(tls_path) - 1u] = '\0';
    x3t_mutex_unlock(&g_log_mutex);
    return tls_path;
}

bool x3t_logger_copy_general_path(char* dst, size_t dst_size) {
    if (!dst || dst_size == 0u)
        return false;

    dst[0] = '\0';
    x3t_log_ensure_mutex();
    x3t_mutex_lock(&g_log_mutex);
    if (!g_log_active || g_general_path[0] == '\0') {
        x3t_mutex_unlock(&g_log_mutex);
        return false;
    }

    size_t len = strlen(g_general_path);
    if (len >= dst_size) {
        x3t_mutex_unlock(&g_log_mutex);
        return false;
    }
    memcpy(dst, g_general_path, len + 1u);
    x3t_mutex_unlock(&g_log_mutex);
    return true;
}

void x3t_logger_set_max_open_files(size_t max_files) {
    if (max_files == 0u)
        max_files = 1u;

    x3t_log_ensure_mutex();
    x3t_mutex_lock(&g_log_mutex);
    g_max_open_files = max_files;
    x3t_logger_evict_to_limit_locked(g_max_open_files);
    x3t_mutex_unlock(&g_log_mutex);
}

bool x3t_logger_close_file(const char* path) {
    if (!path || !*path)
        return false;

    x3t_log_ensure_mutex();
    x3t_mutex_lock(&g_log_mutex);
    if (!g_file_table) {
        x3t_mutex_unlock(&g_log_mutex);
        return false;
    }

    x3t_log_file_node_t* node = (x3t_log_file_node_t*)x3t_ht_get(g_file_table, path);
    if (!node) {
        x3t_mutex_unlock(&g_log_mutex);
        return false;
    }

    char time_str[64];
    x3t_logger_format_timestamp(time_str, sizeof(time_str));
    x3t_logger_close_node_locked(node, time_str, true);

    x3t_mutex_unlock(&g_log_mutex);
    return true;
}

void x3t_log_message(X3T_FMT_STR const char* format, ...) {
    if (!format)
        return;

    char time_str[64];
    x3t_logger_format_timestamp(time_str, sizeof(time_str));

    x3t_log_ensure_mutex();
    x3t_mutex_lock(&g_log_mutex);
    if (!g_log_active || !g_general_fp) {
        if (!x3t_logger_init_locked("logs")) {
            x3t_mutex_unlock(&g_log_mutex);
            return;
        }
    }

    if (g_general_fp) {
        va_list args;
        va_start(args, format);
        (void)x3t_logger_write_vformatted(g_general_fp, time_str, format, args);
        va_end(args);
    }
    x3t_mutex_unlock(&g_log_mutex);
}

bool x3t_log_to_file(const char* path, const char* str) {
    if (!path || !str)
        return false;

    char time_str[64];
    x3t_logger_format_timestamp(time_str, sizeof(time_str));

    x3t_log_ensure_mutex();
    x3t_mutex_lock(&g_log_mutex);
    FILE* fp = x3t_logger_get_or_open_file_locked(path);
    if (!fp) {
        x3t_mutex_unlock(&g_log_mutex);
        return false;
    }

    x3t_logger_write_sanitized_line(fp, time_str, str, strlen(str));
    x3t_mutex_unlock(&g_log_mutex);
    return true;
}

bool x3t_log_to_filef(const char* path, X3T_FMT_STR const char* format, ...) {
    if (!path || !format)
        return false;

    char time_str[64];
    x3t_logger_format_timestamp(time_str, sizeof(time_str));

    x3t_log_ensure_mutex();
    x3t_mutex_lock(&g_log_mutex);
    FILE* fp = x3t_logger_get_or_open_file_locked(path);
    if (!fp) {
        x3t_mutex_unlock(&g_log_mutex);
        return false;
    }

    va_list args;
    va_start(args, format);
    bool ok = x3t_logger_write_vformatted(fp, time_str, format, args);
    va_end(args);

    x3t_mutex_unlock(&g_log_mutex);
    return ok;
}

void x3t_logger_flush_all(void) {
    x3t_log_ensure_mutex();
    x3t_mutex_lock(&g_log_mutex);
    if (g_general_fp)
        fflush(g_general_fp);
    for (x3t_log_file_node_t* node = g_lru_head; node != NULL; node = node->next) {
        if (node->fp)
            fflush(node->fp);
    }
    x3t_mutex_unlock(&g_log_mutex);
}

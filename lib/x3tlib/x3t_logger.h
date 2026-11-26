/**
 * @file x3t_logger.h
 * @brief High-performance Thread-Safe Logging Subsystem for x3tlib.
 *
 * Provides:
 * - General System Log:
 *   Automatically creates 'logs/' directory and rotates into 'L<DDMMYYYY_HHMMSS>.txt' files.
 *   Writes start and end markers with consistent wall-clock timestamps.
 * - Dedicated Per-File / Per-Connection Loggers:
 *   High-speed O(1) file descriptor lookup via x3t_ht hash table with bounded LRU eviction
 *   to prevent file descriptor exhaustion (default max 64 open handles).
 *   Automatic parent directory creation with path-traversal ('..') rejection.
 *   Formatted (x3t_log_to_filef) and raw fast-path (x3t_log_to_file) logging with
 *   CRLF / control-character sanitization against log injection.
 * - Cross-Platform Thread Safety:
 *   One-time atomic mutex initialization and full synchronization via x3t_mutex_t.
 */

#ifndef X3T_LOGGER_H
#define X3T_LOGGER_H

#include <stddef.h>
#include <stdbool.h>
#include <stdarg.h>

#if defined(_MSC_VER)
#  include <sal.h>
#endif

#ifndef X3T_PRINTF_FMT
#  if defined(__GNUC__) || defined(__clang__)
#    define X3T_PRINTF_FMT(fmt_idx, arg_idx) __attribute__((format(printf, fmt_idx, arg_idx)))
#  else
#    define X3T_PRINTF_FMT(fmt_idx, arg_idx)
#  endif
#endif

#ifndef X3T_FMT_STR
#  if defined(_MSC_VER)
#    define X3T_FMT_STR _Printf_format_string_
#  else
#    define X3T_FMT_STR
#  endif
#endif

#ifdef __cplusplus
extern "C" {
#endif

/**
 * @brief Default maximum number of simultaneously cached per-file log handles.
 */
#define X3T_LOGGER_DEFAULT_MAX_OPEN_FILES 64u

/**
 * @brief Initializes the logging subsystem and creates the general log file.
 *        Generates a file named 'L<DDMMYYYY_HHMMSS>.txt' inside base_dir.
 *        If base_dir does not exist, it is created automatically.
 * @param base_dir Base directory for general logs (e.g. "logs").
 *                 If NULL, defaults to "logs". Rejects '..' path traversal components.
 * @return true on success, false if the directory or file could not be created.
 */
bool x3t_logger_init(const char* base_dir);

/**
 * @brief Flushes and closes all open log files (both general log and all connection log files),
 *        writing closing markers and releasing all allocated descriptor table resources.
 */
void x3t_logger_close(void);

/**
 * @brief Checks if the logger has been initialized and is currently active.
 * @return true if logger is active, false otherwise.
 */
bool x3t_logger_is_active(void);

/**
 * @brief Returns a thread-local copy of the active general log file path.
 * @return Null-terminated path string (valid in calling thread until next call),
 *         or NULL if logger is not active.
 */
const char* x3t_logger_get_general_path(void);

/**
 * @brief Copies the active general log file path into a caller-supplied buffer.
 * @param dst Destination buffer.
 * @param dst_size Capacity of dst in bytes.
 * @return true if logger is active and path fit into dst, false otherwise.
 */
bool x3t_logger_copy_general_path(char* dst, size_t dst_size);

/**
 * @brief Sets the maximum number of simultaneously cached per-file log handles.
 *        When exceeded, least-recently-used handles are flushed and closed automatically.
 * @param max_files Maximum cached open file handles (clamped to >= 1; default 64).
 */
void x3t_logger_set_max_open_files(size_t max_files);

/**
 * @brief Flushes, closes, and removes a single cached per-file log handle by path.
 * @param path Target log file path previously used with x3t_log_to_file*().
 * @return true if the handle was open and closed, false if not found or invalid path.
 */
bool x3t_logger_close_file(const char* path);

/**
 * @brief Logs a formatted message to the general log file with an automatic wall-clock timestamp.
 *        Safe to call from multiple threads. Control characters / embedded CRLF are escaped.
 * @param format Printf-style format string.
 * @param ... Additional format arguments.
 */
void x3t_log_message(X3T_FMT_STR const char* format, ...) X3T_PRINTF_FMT(1, 2);

/**
 * @brief Fast-path raw string logging to a dedicated file specified by path.
 *        The file descriptor is cached in an LRU-bounded hash table (x3t_ht) for O(1) lookup.
 *        If the file is not yet opened, it is opened in append mode and parent
 *        directories are automatically created as needed. Rejects '..' path traversal.
 * @param path Target log file path (e.g. "logs/connections/conn_127.0.0.1.log").
 * @param str Message string to log (timestamp is automatically prepended).
 * @return true on success, false on invalid path, traversal attempt, or I/O failure.
 */
bool x3t_log_to_file(const char* path, const char* str);

/**
 * @brief Formatted logging to a dedicated file specified by path.
 *        Uses the internal LRU-bounded hash table to look up the cached file descriptor.
 * @param path Target log file path (rejects '..' traversal).
 * @param format Printf-style format string.
 * @param ... Additional format arguments.
 * @return true on success, false on invalid path, traversal attempt, or I/O failure.
 */
bool x3t_log_to_filef(const char* path, X3T_FMT_STR const char* format, ...) X3T_PRINTF_FMT(2, 3);

/**
 * @brief Flushes all buffered log data across all active log files to disk.
 */
void x3t_logger_flush_all(void);

/**
 * @brief Recursively creates all missing directories for a given file or directory path.
 *        Rejects paths containing '..' traversal components or control characters, and
 *        verifies directory creation errors.
 * @param path Filesystem path.
 * @param is_file_path If true, the last component (filename) is omitted from directory creation.
 * @return true if directories exist or were created successfully, false on error.
 */
bool x3t_mkdir_recursive(const char* path, bool is_file_path);

#ifdef __cplusplus
}
#endif

#endif /* X3T_LOGGER_H */

/**
 * @file x3t_time.h
 * @brief High-resolution monotonic clock time utilities for x3tlib and subsystems.
 *
 * Implementations live in x3t_thread.c so public headers stay completely free of
 * platform/OS headers and macro pollution.
 */

#ifndef X3T_TIME_H
#define X3T_TIME_H

#include <stdint.h>
#include <stddef.h>
#include <stdbool.h>

#ifdef __cplusplus
extern "C" {
#endif

/**
 * @brief Returns monotonic clock time in microseconds.
 *
 * High-resolution monotonic time suitable for profiling and latency measurements.
 *
 * @return Current monotonic time in microseconds, or 0 if the OS clock query fails.
 */
uint64_t x3t_time_us(void);

/**
 * @brief Returns monotonic clock time in milliseconds.
 *
 * Guaranteed non-decreasing monotonic time suitable for deadlines and timers.
 *
 * @return Current monotonic time in milliseconds, or 0 if the OS clock query fails.
 */
uint64_t x3t_time_ms(void);

#ifdef __cplusplus
}
#endif

#endif /* X3T_TIME_H */

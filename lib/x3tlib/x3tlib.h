/**
 * @file x3tlib.h
 * @brief High-performance utility library for x3tTransport and x3tRPC:
 *        Lock-free queues, circular ring buffers, slab memory pools, and thread pools.
 */

#ifndef X3TLIB_H
#define X3TLIB_H
#ifndef _X3TLIB_H_
#define _X3TLIB_H_
#endif

/**
 * @brief Computes the number of elements in a static array.
 */
#ifndef X3T_COUNT
#define X3T_COUNT(x) (sizeof(x) / sizeof((x)[0]))
#endif

/**
 * @brief Utility macros for min, max, and clamping values.
 */
#ifndef X3T_MIN
#define X3T_MIN(a, b) (((a) < (b)) ? (a) : (b))
#endif

#ifndef X3T_MAX
#define X3T_MAX(a, b) (((a) > (b)) ? (a) : (b))
#endif

#ifndef X3T_CLAMP
#define X3T_CLAMP(val, min_val, max_val) (((val) < (min_val)) ? (min_val) : (((val) > (max_val)) ? (max_val) : (val)))
#endif

#include "x3t_rb.h"
#include "x3t_mempool.h"
#include "x3t_spsc_queue.h"
#include "x3t_thread.h"
#include "x3t_thread_pool.h"
#include "x3t_byteswap.h"
#include "x3t_time.h"
#include "x3t_bytebuf.h"
#include "x3t_ht.h"
#include "x3t_logger.h"
#include "x3t_rbp.h"
#include "x3t_crypto.h"

#endif /* _X3TLIB_H_ */

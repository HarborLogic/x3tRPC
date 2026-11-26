/**
 * @file x3t_cpp.hpp
 * @brief Umbrella header including all header-only C++17+ RAII wrappers for x3t.
 */

#ifndef X3T_CPP_UMBRELLA_HPP
#define X3T_CPP_UMBRELLA_HPP

#if (!defined(_MSVC_LANG) && __cplusplus < 201703L) || (defined(_MSVC_LANG) && _MSVC_LANG < 201703L)
#error "x3t C++ wrappers require C++17 or newer"
#endif

#include "x3t_ring_buffer.hpp"
#include "x3t_mempool.hpp"
#include "x3t_spsc_queue.hpp"
#include "x3t_thread.hpp"
#include "x3t_transport.hpp"
#if defined(X3T_ENABLE_RPC)
#include "x3t_rpc.hpp"
#endif

#endif /* X3T_CPP_UMBRELLA_HPP */

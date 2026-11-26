/**
 * @file transport_win32.h
 * @brief Windows (Winsock2 UDP) transport driver definitions.
 *
 * Common IP socket options and configurations are defined in inetsockopt.h.
 */

#ifndef _X3T_TRANSPORT_WIN32_H_
#define _X3T_TRANSPORT_WIN32_H_

#include "transport.h"
#include "inetsockopt.h"

_X3T_BEGIN_EXTERN_C()

/** @brief Backward compatibility alias for the unified UDP configuration structure. */
typedef x3t_inet_udp_config_t x3t_win32_udp_config_t;

/* Backward compatibility aliases */
#define X3T_OPT_WIN32_REUSEADDR      X3T_OPT_INET_REUSEADDR
#define X3T_OPT_WIN32_BIND_PORT      X3T_OPT_INET_BIND_PORT
#define X3T_OPT_WIN32_BIND_IP        X3T_OPT_INET_BIND_IP
#define X3T_OPT_WIN32_SOCKET_HANDLE  X3T_OPT_INET_SOCKET_HANDLE
#define X3T_OPT_WIN32_BROADCAST      X3T_OPT_BROADCAST

_X3T_END_EXTERN_C()

#endif /* _X3T_TRANSPORT_WIN32_H_ */

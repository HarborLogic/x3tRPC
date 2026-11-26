/**
 * @file sockdrvcommon.c
 * @brief Common implementations and framing definitions shared across socket transport drivers.
 */

#ifndef _X3T_SOCKDRVCOMMON_C_
#define _X3T_SOCKDRVCOMMON_C_

#ifndef _CRT_SECURE_NO_WARNINGS
#  define _CRT_SECURE_NO_WARNINGS
#endif

#if defined(_WIN32)
#define WIN32_LEAN_AND_MEAN
#include <windows.h>
#include <winsock2.h>
#include <ws2tcpip.h>
#pragma comment(lib, "ws2_32.lib")
#else
#ifndef _GNU_SOURCE
#define _GNU_SOURCE
#endif
#include <sys/types.h>
#include <sys/socket.h>
#include <netinet/in.h>
#include <arpa/inet.h>
#include <fcntl.h>
#include <unistd.h>
#endif

#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <stdbool.h>
#include <stdint.h>
#include <assert.h>

#include "transport.h"
#include "inetsockopt.h"
#include "transport_tcp.h"
#include "x3t_mempool.h"
#include "sockdrvcommon.h"

/* ========================================================================== */
/* TLS Scratch Buffer Shared State                                            */
/* ========================================================================== */

X3T_THREAD_LOCAL x3t_thread_iov_ctx_t* tls_p_iov_ctx = NULL;
x3t_tls_key_t g_sockdrv_tls_key = X3T_TLS_INVALID_KEY;

#if defined(_WIN32)
INIT_ONCE g_tls_init_once = INIT_ONCE_STATIC_INIT;
#else
pthread_once_t g_tls_init_once = PTHREAD_ONCE_INIT;
#endif

/* ========================================================================== */
/* Capabilities Query                                                         */
/* ========================================================================== */

void x3t_sockdrv_get_caps(const x3t_transport_t* t, x3t_transport_caps_t* out_caps) {
    assert(t && "t must not be NULL (contract violation)");
    assert(out_caps && "out_caps must not be NULL (contract violation)");
    if (!t || !out_caps)
        return;

    out_caps->max_payload_size = t->max_payload_size;
    out_caps->max_batch_size   = t->max_batch_size;
    out_caps->flags            = 0;
}

/* ========================================================================== */
/* Buffer Release                                                             */
/* ========================================================================== */

void x3t_sockdrv_release_batch(x3t_transport_t* t, x3t_rx_msg_t* msgs, size_t count) {
    assert(t && "t must not be NULL (contract violation)");
    if (!t || !count)
        return;
    assert(msgs && "msgs must not be NULL (contract violation)");
    if (!msgs)
        return;

    if (t->rx_pool) {
        for (size_t i = 0; i < count; i++) {
            if (msgs[i].driver_priv) {
                x3t_mempool_free(t->rx_pool, msgs[i].driver_priv);
                msgs[i].driver_priv = NULL;
                msgs[i].payload     = NULL;
                msgs[i].len         = 0;
            }
        }
    } else {
        for (size_t i = 0; i < count; i++) {
            if (msgs[i].driver_priv) {
                free(msgs[i].driver_priv);
                msgs[i].driver_priv = NULL;
                msgs[i].payload     = NULL;
                msgs[i].len         = 0;
            }
        }
    }
}

/* ========================================================================== */
/* Endpoint String Serialization and Parsing                                  */
/* ========================================================================== */

static bool x3t_parse_u32_strict(const char* str, const char** out_end, uint32_t* out_val) {
    assert(str && "str must not be NULL (contract violation)");
    assert(out_val && "out_val must not be NULL (contract violation)");
    if (!str || !out_val)
        return false;
    if (str[0] < '0' || str[0] > '9')
        return false;

    uint64_t acc = 0;
    const char* p = str;
    while (*p >= '0' && *p <= '9') {
        acc = acc * 10u + (uint64_t)(*p - '0');
        if (acc > UINT32_MAX)
            return false;
        p++;
    }

    *out_val = (uint32_t)acc;
    if (out_end)
        *out_end = p;
    return true;
}

static bool x3t_parse_hex_u32_strict(const char* str, const char** out_end, uint32_t* out_val) {
    assert(str && "str must not be NULL (contract violation)");
    assert(out_val && "out_val must not be NULL (contract violation)");
    if (!str || !out_val)
        return false;

    uint64_t acc = 0;
    const char* p = str;
    size_t digits = 0;
    while (*p != '\0') {
        unsigned int d;
        if (*p >= '0' && *p <= '9')
            d = (unsigned int)(*p - '0');
        else if (*p >= 'a' && *p <= 'f')
            d = 10u + (unsigned int)(*p - 'a');
        else if (*p >= 'A' && *p <= 'F')
            d = 10u + (unsigned int)(*p - 'A');
        else
            break;

        acc = (acc << 4u) | (uint64_t)d;
        if (acc > UINT32_MAX)
            return false;
        digits++;
        p++;
    }

    if (digits == 0u)
        return false;

    *out_val = (uint32_t)acc;
    if (out_end)
        *out_end = p;
    return true;
}

static bool x3t_parse_u16_strict(const char* str, uint16_t* out_val) {
    assert(str && "str must not be NULL (contract violation)");
    assert(out_val && "out_val must not be NULL (contract violation)");
    if (!str || !out_val)
        return false;
    const char* end = NULL;
    uint32_t val = 0;
    if (!x3t_parse_u32_strict(str, &end, &val) || *end != '\0' || val > UINT16_MAX)
        return false;
    *out_val = (uint16_t)val;
    return true;
}

x3t_result_t x3t_endpoint_to_string(char* dst, size_t dstlen, const x3t_endpoint_t* ep) {
    assert(dst && "dst must not be NULL (contract violation)");
    assert(ep && "ep must not be NULL (contract violation)");
    if (!dst || !ep || !dstlen)
        return X3T_ERR_INVALID_ARG;

    switch (ep->type) {
        case X3T_EP_IPV4: {
            const uint8_t* ip = (const uint8_t*)&ep->addr.ipv4.ip;
            uint16_t port = ntohs(ep->addr.ipv4.port);
            int written = snprintf(dst, dstlen, "%u.%u.%u.%u:%u", ip[0], ip[1], ip[2], ip[3], port);
            if (written < 0 || (size_t)written >= dstlen)
                return X3T_ERR_NO_MEM;
            return X3T_OK;
        }

        case X3T_EP_IPV6: {
            char ip_str[INET6_ADDRSTRLEN] = {0};
            if (!inet_ntop(AF_INET6, (const void*)ep->addr.ipv6.ip, ip_str, sizeof(ip_str)))
                return X3T_ERR_GENERIC;
            uint16_t port = ntohs(ep->addr.ipv6.port);
            int written = snprintf(dst, dstlen, "[%s]:%u", ip_str, port);
            if (written < 0 || (size_t)written >= dstlen)
                return X3T_ERR_NO_MEM;
            return X3T_OK;
        }

        case X3T_EP_CAN: {
            int written = snprintf(dst, dstlen, "can%u:0x%X", (unsigned)ep->addr.can.bus_id, (unsigned)ep->addr.can.can_id);
            if (written < 0 || (size_t)written >= dstlen)
                return X3T_ERR_NO_MEM;
            return X3T_OK;
        }

        case X3T_EP_SERIAL: {
            int written = snprintf(dst, dstlen, "serial:%u", (unsigned)ep->addr.serial.node_id);
            if (written < 0 || (size_t)written >= dstlen)
                return X3T_ERR_NO_MEM;
            return X3T_OK;
        }

        case X3T_EP_SHM: {
            int written = snprintf(dst, dstlen, "shm:%lu:%lu",
                                   (unsigned long)ep->addr.shm.pid,
                                   (unsigned long)ep->addr.shm.slot_id);
            if (written < 0 || (size_t)written >= dstlen)
                return X3T_ERR_NO_MEM;
            return X3T_OK;
        }

        default:
            return X3T_ERR_UNSUPPORTED;
    }
}

x3t_result_t x3t_string_to_endpoint(x3t_endpoint_t* ep, const char* src) {
    assert(ep && "ep must not be NULL (contract violation)");
    assert(src && "src must not be NULL (contract violation)");
    if (!ep || !src || src[0] == '\0')
        return X3T_ERR_INVALID_ARG;

    memset(ep, 0, sizeof(*ep));

    /* Check for Shared Memory IPC: e.g. "shm:1234:0" or "shm:1234" */
    if (strncmp(src, "shm:", 4) == 0) {
        const char* p = src + 4;
        const char* end = NULL;
        uint32_t pid = 0;
        uint32_t slot_id = 0;

        if (!x3t_parse_u32_strict(p, &end, &pid))
            return X3T_ERR_INVALID_ARG;
        if (*end == ':') {
            p = end + 1;
            if (!x3t_parse_u32_strict(p, &end, &slot_id) || *end != '\0')
                return X3T_ERR_INVALID_ARG;
        } else if (*end != '\0')
            return X3T_ERR_INVALID_ARG;

        x3t_endpoint_set_shm(ep, pid, slot_id);
        return X3T_OK;
    }

    /* Check for CAN: e.g. "can0:0x123" or "can1:100" (bus_id <= 255, 29-bit CAN ID <= 0x1FFFFFFF) */
    if (strncmp(src, "can", 3) == 0 && (src[3] >= '0' && src[3] <= '9')) {
        const char* end = NULL;
        uint32_t bus_id = 0;
        uint32_t can_id = 0;

        if (!x3t_parse_u32_strict(src + 3, &end, &bus_id) || bus_id > 255u || *end != ':')
            return X3T_ERR_INVALID_ARG;

        const char* id_str = end + 1;
        if (id_str[0] == '0' && (id_str[1] == 'x' || id_str[1] == 'X')) {
            if (!x3t_parse_hex_u32_strict(id_str + 2, &end, &can_id))
                return X3T_ERR_INVALID_ARG;
        } else if (!x3t_parse_u32_strict(id_str, &end, &can_id))
            return X3T_ERR_INVALID_ARG;

        if (*end != '\0' || can_id > 0x1FFFFFFFu)
            return X3T_ERR_INVALID_ARG;

        x3t_endpoint_set_can(ep, can_id, (uint8_t)bus_id);
        return X3T_OK;
    }

    /* Check for Serial: e.g. "serial:42" (node_id <= 65535) */
    if (strncmp(src, "serial:", 7) == 0) {
        uint16_t node_id = 0;
        if (!x3t_parse_u16_strict(src + 7, &node_id))
            return X3T_ERR_INVALID_ARG;
        x3t_endpoint_set_serial(ep, node_id);
        return X3T_OK;
    }

    /* Check for IPv6: e.g. "[::1]:8080" or "[::1]" */
    if (src[0] == '[') {
        const char* closing = strchr(src, ']');
        if (!closing)
            return X3T_ERR_INVALID_ARG;

        size_t ip_len = (size_t)(closing - (src + 1));
        if (ip_len == 0u || ip_len >= INET6_ADDRSTRLEN)
            return X3T_ERR_INVALID_ARG;

        char ip_buf[INET6_ADDRSTRLEN] = {0};
        memcpy(ip_buf, src + 1, ip_len);

        struct in6_addr in6;
        if (inet_pton(AF_INET6, ip_buf, &in6) != 1)
            return X3T_ERR_INVALID_ARG;

        uint16_t port = 0;
        if (*(closing + 1) == ':') {
            if (!x3t_parse_u16_strict(closing + 2, &port))
                return X3T_ERR_INVALID_ARG;
        } else if (*(closing + 1) != '\0')
            return X3T_ERR_INVALID_ARG;

        x3t_endpoint_set_ipv6(ep, (const uint8_t*)&in6, htons(port));
        return X3T_OK;
    }

    /* Check for IPv4: e.g. "127.0.0.1:8080" or "127.0.0.1" */
    {
        char ip_buf[64] = {0};
        uint16_t port = 0;

        const char* colon = strchr(src, ':');
        if (colon) {
            size_t ip_len = (size_t)(colon - src);
            if (ip_len == 0u || ip_len >= sizeof(ip_buf))
                return X3T_ERR_INVALID_ARG;
            memcpy(ip_buf, src, ip_len);
            if (!x3t_parse_u16_strict(colon + 1, &port))
                return X3T_ERR_INVALID_ARG;
        } else {
            size_t src_len = strlen(src);
            if (src_len >= sizeof(ip_buf))
                return X3T_ERR_INVALID_ARG;
            memcpy(ip_buf, src, src_len + 1u);
        }

        struct in_addr in;
        if (inet_pton(AF_INET, ip_buf, &in) == 1) {
            x3t_endpoint_set_ipv4(ep, in.s_addr, htons(port));
            return X3T_OK;
        }
    }

    return X3T_ERR_INVALID_ARG;
}

/* ========================================================================== */
/* Hardware RSS (Receive Side Scaling) Query                                  */
/* ========================================================================== */

#if defined(_WIN32)
#include <iphlpapi.h>
#include <winioctl.h>
#include <ntddndis.h>
#pragma comment(lib, "iphlpapi.lib")

x3t_result_t x3t_sockdrv_query_rss_info(uint32_t bind_ip, x3t_inet_rss_info_t* out_rss) {
    assert(out_rss && "out_rss must not be NULL (contract violation)");
    if (!out_rss)
        return X3T_ERR_INVALID_ARG;
    memset(out_rss, 0, sizeof(*out_rss));
    out_rss->rx_queue_count = 1;
    out_rss->max_rx_queues  = 1;

    /* Loopback IPv4 (127.0.0.0/8) has no hardware RSS queues (parity with Linux lo). */
    if ((ntohl(bind_ip) & 0xFF000000u) == 0x7F000000u)
        return X3T_OK;

    ULONG outLen = 16384;
    PIP_ADAPTER_ADDRESSES pAddrs = (PIP_ADAPTER_ADDRESSES)malloc(outLen);
    if (!pAddrs)
        return X3T_ERR_NO_MEM;

    DWORD ret = GetAdaptersAddresses(AF_INET, GAA_FLAG_INCLUDE_ALL_INTERFACES, NULL, pAddrs, &outLen);
    if (ret == ERROR_BUFFER_OVERFLOW) {
        free(pAddrs);
        pAddrs = (PIP_ADAPTER_ADDRESSES)malloc(outLen);
        if (!pAddrs)
            return X3T_ERR_NO_MEM;
        ret = GetAdaptersAddresses(AF_INET, GAA_FLAG_INCLUDE_ALL_INTERFACES, NULL, pAddrs, &outLen);
    }
    if (ret != NO_ERROR) {
        free(pAddrs);
        return X3T_ERR_IO;
    }

    if (bind_ip != 0 && bind_ip != htonl(INADDR_ANY)) {
        PIP_ADAPTER_ADDRESSES matched = NULL;
        for (PIP_ADAPTER_ADDRESSES cur = pAddrs; cur != NULL; cur = cur->Next) {
            if (cur->IfType == IF_TYPE_SOFTWARE_LOOPBACK)
                continue;
            for (PIP_ADAPTER_UNICAST_ADDRESS u = cur->FirstUnicastAddress; u != NULL; u = u->Next) {
                if (u->Address.lpSockaddr && u->Address.lpSockaddr->sa_family == AF_INET) {
                    struct sockaddr_in* sin = (struct sockaddr_in*)u->Address.lpSockaddr;
                    if (sin->sin_addr.s_addr == bind_ip) {
                        matched = cur;
                        break;
                    }
                }
            }
            if (matched)
                break;
        }

        if (matched) {
            char devPath[256];
            snprintf(devPath, sizeof(devPath), "\\\\.\\%s", matched->AdapterName);
            HANDLE hDev = CreateFileA(devPath, GENERIC_READ, FILE_SHARE_READ | FILE_SHARE_WRITE, NULL, OPEN_EXISTING, 0, NULL);
            if (hDev != INVALID_HANDLE_VALUE) {
                ULONG oid = OID_GEN_RECEIVE_SCALE_CAPABILITIES;
                NDIS_RECEIVE_SCALE_CAPABILITIES rssCaps;
                memset(&rssCaps, 0, sizeof(rssCaps));
                DWORD bytesRet = 0;
                if (DeviceIoControl(hDev, IOCTL_NDIS_QUERY_GLOBAL_STATS, &oid, sizeof(oid), &rssCaps, sizeof(rssCaps), &bytesRet, NULL)) {
                    if (rssCaps.NumberOfReceiveQueues > 1) {
                        out_rss->supported      = 1;
                        out_rss->rx_queue_count = rssCaps.NumberOfReceiveQueues;
                        out_rss->max_rx_queues  = rssCaps.NumberOfReceiveQueues;
                    }
                }
                CloseHandle(hDev);
            }
        }
    } else {
        /* INADDR_ANY: query all non-loopback, non-tunnel adapters to find max RSS capability */
        for (PIP_ADAPTER_ADDRESSES cur = pAddrs; cur != NULL; cur = cur->Next) {
            if (cur->IfType == IF_TYPE_SOFTWARE_LOOPBACK)
                continue;
            if (cur->IfType == IF_TYPE_TUNNEL || cur->IfType == IF_TYPE_PPP)
                continue;

            char devPath[256];
            snprintf(devPath, sizeof(devPath), "\\\\.\\%s", cur->AdapterName);
            HANDLE hDev = CreateFileA(devPath, GENERIC_READ, FILE_SHARE_READ | FILE_SHARE_WRITE, NULL, OPEN_EXISTING, 0, NULL);
            if (hDev != INVALID_HANDLE_VALUE) {
                ULONG oid = OID_GEN_RECEIVE_SCALE_CAPABILITIES;
                NDIS_RECEIVE_SCALE_CAPABILITIES rssCaps;
                memset(&rssCaps, 0, sizeof(rssCaps));
                DWORD bytesRet = 0;
                if (DeviceIoControl(hDev, IOCTL_NDIS_QUERY_GLOBAL_STATS, &oid, sizeof(oid), &rssCaps, sizeof(rssCaps), &bytesRet, NULL)) {
                    if (rssCaps.NumberOfReceiveQueues > out_rss->rx_queue_count) {
                        out_rss->supported      = 1;
                        out_rss->rx_queue_count = rssCaps.NumberOfReceiveQueues;
                        out_rss->max_rx_queues  = rssCaps.NumberOfReceiveQueues;
                    }
                }
                CloseHandle(hDev);
            }
        }
    }

    free(pAddrs);
    return X3T_OK;
}
#else
#include <ifaddrs.h>
#include <net/if.h>
#include <linux/ethtool.h>
#include <linux/sockios.h>
#include <sys/ioctl.h>
#include <dirent.h>

static void x3t_linux_query_iface_rss(const char* ifname, x3t_inet_rss_info_t* out_rss) {
    if (!ifname || ifname[0] == '\0')
        return;

    /* 1. Try ethtool ETHTOOL_GCHANNELS */
#ifdef SOCK_CLOEXEC
    int s = socket(AF_INET, SOCK_DGRAM | SOCK_CLOEXEC, 0);
#else
    int s = socket(AF_INET, SOCK_DGRAM, 0);
    if (s >= 0) {
        int fd_flags = fcntl(s, F_GETFD, 0);
        if (fd_flags >= 0)
            fcntl(s, F_SETFD, fd_flags | FD_CLOEXEC);
    }
#endif
    if (s >= 0) {
        struct ifreq ifr;
        memset(&ifr, 0, sizeof(ifr));
        strncpy(ifr.ifr_name, ifname, sizeof(ifr.ifr_name) - 1);

        struct ethtool_channels ch;
        memset(&ch, 0, sizeof(ch));
        ch.cmd = ETHTOOL_GCHANNELS;
        ifr.ifr_data = (char*)&ch;

        if (ioctl(s, SIOCETHTOOL, &ifr) == 0) {
            uint32_t active = ch.combined_count ? ch.combined_count : ch.rx_count;
            uint32_t max_ch = ch.max_combined ? ch.max_combined : ch.max_rx;
            if (active > out_rss->rx_queue_count) {
                out_rss->rx_queue_count = active;
                out_rss->max_rx_queues  = max_ch ? max_ch : active;
                out_rss->supported      = (active > 1 || max_ch > 1) ? 1 : 0;
            }
        }
        close(s);
    }

    /* 2. Fallback / augment via sysfs /sys/class/net/<ifname>/queues/rx-* */
    char qpath[256];
    snprintf(qpath, sizeof(qpath), "/sys/class/net/%s/queues", ifname);
    DIR* dir = opendir(qpath);
    if (dir) {
        struct dirent* de;
        uint32_t count = 0;
        while ((de = readdir(dir)) != NULL) {
            if (strncmp(de->d_name, "rx-", 3) == 0)
                count++;
        }
        closedir(dir);
        if (count > out_rss->rx_queue_count) {
            out_rss->rx_queue_count = count;
            if (out_rss->max_rx_queues < count)
                out_rss->max_rx_queues = count;
            out_rss->supported = (count > 1) ? 1 : 0;
        }
    }
}

x3t_result_t x3t_sockdrv_query_rss_info(uint32_t bind_ip, x3t_inet_rss_info_t* out_rss) {
    assert(out_rss && "out_rss must not be NULL (contract violation)");
    if (!out_rss)
        return X3T_ERR_INVALID_ARG;
    memset(out_rss, 0, sizeof(*out_rss));
    out_rss->rx_queue_count = 1;
    out_rss->max_rx_queues  = 1;

    struct ifaddrs* ifaddr = NULL;
    if (getifaddrs(&ifaddr) != 0)
        return X3T_OK;

    if (bind_ip != 0 && bind_ip != htonl(INADDR_ANY)) {
        for (struct ifaddrs* ifa = ifaddr; ifa != NULL; ifa = ifa->ifa_next) {
            if (!ifa->ifa_addr || ifa->ifa_addr->sa_family != AF_INET)
                continue;
            struct sockaddr_in* sin = (struct sockaddr_in*)ifa->ifa_addr;
            if (sin->sin_addr.s_addr == bind_ip) {
                x3t_linux_query_iface_rss(ifa->ifa_name, out_rss);
                break;
            }
        }
    } else {
        /* INADDR_ANY: iterate all non-loopback interfaces and discover RSS capability */
        for (struct ifaddrs* ifa = ifaddr; ifa != NULL; ifa = ifa->ifa_next) {
            if (!ifa->ifa_addr || ifa->ifa_addr->sa_family != AF_INET)
                continue;
            if (ifa->ifa_flags & IFF_LOOPBACK)
                continue;
            x3t_linux_query_iface_rss(ifa->ifa_name, out_rss);
        }
    }

    freeifaddrs(ifaddr);
    return X3T_OK;
}
#endif

#endif /* _X3T_SOCKDRVCOMMON_C_ */

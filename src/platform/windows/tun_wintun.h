// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2026 mp0rta and mqvpn contributors

/*
 * tun_wintun.h — Wintun-based TUN device for Windows
 *
 * The event loop borrows packets directly from the Wintun ring.
 */

#ifndef MQVPN_TUN_WINTUN_H
#define MQVPN_TUN_WINTUN_H

#ifdef _WIN32

#  include <winsock2.h>
#  include <windows.h>
#  include <ws2tcpip.h>
#  include <iphlpapi.h>
#  include <stdint.h>
#  include <stddef.h>

#  include <event2/util.h>

#  include "libmqvpn.h"
#  include "config.h" /* MQVPN_CONFIG_IFNAME_MAX */

/* An adapter name as the engine keeps it (UTF-8, NUL included): the path
 * slots, the configured TUN name and the created TUN's name. */
#  define MQVPN_WIN_IFNAME_MAX MQVPN_CONFIG_IFNAME_MAX

/* Forward-declare Wintun opaque handle types (same as wintun.h) */
typedef struct _WINTUN_ADAPTER *WINTUN_ADAPTER_HANDLE;
typedef struct _TUN_SESSION *WINTUN_SESSION_HANDLE;

/* mqvpn_tun_win_write() returns this when the ring is full. */
#  define MQVPN_TUN_EAGAIN (-2)

typedef struct {
    /* Wintun handles */
    WINTUN_ADAPTER_HANDLE adapter;
    WINTUN_SESSION_HANDLE session;
    HANDLE read_event;

    /* Adapter identification */
    NET_LUID luid;
    DWORD if_index;
    char name[MQVPN_WIN_IFNAME_MAX];
    int mtu;

    /* One outstanding byte keeps libevent readable until the ring is empty. */
    PTP_WAIT wait;
    evutil_socket_t wake_rd;
    evutil_socket_t wake_wr;

    /* Address state */
    struct in_addr addr;
    struct in_addr peer_addr;
    struct in6_addr addr6;
    int has_v6;
} mqvpn_tun_win_t;

/* Load wintun.dll and resolve function pointers. Call once at startup. */
int mqvpn_wintun_load(void);

/* Create a Wintun adapter and start a session. */
int mqvpn_tun_win_create(mqvpn_tun_win_t *tun, const char *dev_name);

/* Assign IPv4 point-to-point address. */
int mqvpn_tun_win_set_addr(mqvpn_tun_win_t *tun, const char *addr, const char *peer_addr,
                           int prefix_len);

/* Assign IPv6 address. */
int mqvpn_tun_win_set_addr6(mqvpn_tun_win_t *tun, const char *addr6, int prefix_len);

/* Set MTU on the adapter (IPv6 too once an IPv6 address is set; setting the
 * IPv6 address applies the current MTU to IPv6). */
int mqvpn_tun_win_set_mtu(mqvpn_tun_win_t *tun, int mtu);

/* Pin the adapter's interface metric (automatic metric off), IPv4 and, once
 * an IPv6 address is set, IPv6. Lives and dies with the adapter. */
int mqvpn_tun_win_set_metric(mqvpn_tun_win_t *tun, ULONG metric);

/* Bridge Wintun readiness to the socket-based event loop. */
int mqvpn_tun_win_start_wait(mqvpn_tun_win_t *tun);

/* Called on the tick thread when wake_rd is readable. */
void mqvpn_tun_win_drain(mqvpn_tun_win_t *tun, mqvpn_client_t *client, int budget);

/* Write a single IP packet to Wintun (called from main thread). */
int mqvpn_tun_win_write(mqvpn_tun_win_t *tun, const uint8_t *buf, size_t len);

/* Cancel the wait before releasing the session and adapter. */
void mqvpn_tun_win_destroy(mqvpn_tun_win_t *tun);

#endif /* _WIN32 */
#endif /* MQVPN_TUN_WINTUN_H */

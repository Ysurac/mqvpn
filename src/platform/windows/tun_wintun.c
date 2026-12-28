// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2026 mp0rta and mqvpn contributors

/*
 * tun_wintun.c — Wintun TUN device implementation for Windows
 *
 * Dynamically loads wintun.dll and provides TUN create/read/write/destroy.
 */

#ifdef _WIN32

#  include "tun_wintun.h"
#  include "log.h"
#  include "mgmt_win_charset.h"
#  include "wintun.h"

#  include <stdio.h>
#  include <stdlib.h>
#  include <string.h>

/* ── Wintun function pointers (resolved at runtime) ── */

static WINTUN_CREATE_ADAPTER_FUNC *WintunCreateAdapter;
static WINTUN_CLOSE_ADAPTER_FUNC *WintunCloseAdapter;
static WINTUN_GET_ADAPTER_LUID_FUNC *WintunGetAdapterLUID;
static WINTUN_START_SESSION_FUNC *WintunStartSession;
static WINTUN_END_SESSION_FUNC *WintunEndSession;
static WINTUN_GET_READ_WAIT_EVENT_FUNC *WintunGetReadWaitEvent;
static WINTUN_RECEIVE_PACKET_FUNC *WintunReceivePacket;
static WINTUN_RELEASE_RECEIVE_PACKET_FUNC *WintunReleaseReceivePacket;
static WINTUN_ALLOCATE_SEND_PACKET_FUNC *WintunAllocateSendPacket;
static WINTUN_SEND_PACKET_FUNC *WintunSendPacket;

static HMODULE g_wintun_dll = NULL;

int
mqvpn_wintun_load(void)
{
    if (g_wintun_dll) return 0;

    g_wintun_dll = LoadLibraryA("wintun.dll");
    if (!g_wintun_dll) {
        LOG_ERR("failed to load wintun.dll (error %lu)", GetLastError());
        return -1;
    }

#  define LOAD(name)                                               \
      do {                                                         \
          *(FARPROC *)&name = GetProcAddress(g_wintun_dll, #name); \
          if (!name) {                                             \
              LOG_ERR("wintun.dll missing: " #name);               \
              return -1;                                           \
          }                                                        \
      } while (0)

    LOAD(WintunCreateAdapter);
    LOAD(WintunCloseAdapter);
    LOAD(WintunGetAdapterLUID);
    LOAD(WintunStartSession);
    LOAD(WintunEndSession);
    LOAD(WintunGetReadWaitEvent);
    LOAD(WintunReceivePacket);
    LOAD(WintunReleaseReceivePacket);
    LOAD(WintunAllocateSendPacket);
    LOAD(WintunSendPacket);
#  undef LOAD

    return 0;
}

/* ── Adapter creation ── */

int
mqvpn_tun_win_create(mqvpn_tun_win_t *tun, const char *dev_name)
{
    memset(tun, 0, sizeof(*tun));
    tun->mtu = 1400;

    if (mqvpn_wintun_load() < 0) return -1;

    /* The name is UTF-8; Wintun takes up to MAX_ADAPTER_NAME - 1 characters. */
    const char *name = dev_name ? dev_name : "mqvpn0";
    snprintf(tun->name, sizeof(tun->name), "%s", name);

    WCHAR wname[MAX_ADAPTER_NAME];
    if (mgmt_win_utf8_to_wide(name, wname, sizeof(wname) / sizeof(wname[0])) < 0) {
        LOG_ERR("tunnel name '%s' is not UTF-8 or longer than %d characters", name,
                MAX_ADAPTER_NAME - 1);
        return -1;
    }

    /* Create adapter */
    GUID guid;
    CoCreateGuid(&guid);
    tun->adapter = WintunCreateAdapter(wname, L"mqvpn", &guid);
    if (!tun->adapter) {
        DWORD err = GetLastError();
        const char *hint = "";
        if (err == ERROR_ACCESS_DENIED) {
            hint = " — run as Administrator (right-click PowerShell -> Run as "
                   "Administrator)";
        }
        LOG_ERR("WintunCreateAdapter failed (error %lu)%s", err, hint);
        return -1;
    }

    /* Get LUID and interface index */
    WintunGetAdapterLUID(tun->adapter, &tun->luid);
    ConvertInterfaceLuidToIndex(&tun->luid, &tun->if_index);

    /* Start session (ring capacity = 8 MB) */
    tun->session = WintunStartSession(tun->adapter, 0x800000);
    if (!tun->session) {
        LOG_ERR("WintunStartSession failed (error %lu)", GetLastError());
        WintunCloseAdapter(tun->adapter);
        tun->adapter = NULL;
        return -1;
    }

    tun->read_event = WintunGetReadWaitEvent(tun->session);

    LOG_INF("TUN %s created (if_index=%lu)", tun->name, (unsigned long)tun->if_index);
    return 0;
}

/* ── IP address configuration ── */

static int set_iface_mtu(const NET_LUID *luid, ADDRESS_FAMILY family, ULONG mtu);

int
mqvpn_tun_win_set_addr(mqvpn_tun_win_t *tun, const char *addr, const char *peer_addr,
                       int prefix_len)
{
    MIB_UNICASTIPADDRESS_ROW row;
    InitializeUnicastIpAddressEntry(&row);
    row.InterfaceLuid = tun->luid;
    row.Address.Ipv4.sin_family = AF_INET;
    inet_pton(AF_INET, addr, &row.Address.Ipv4.sin_addr);
    row.OnLinkPrefixLength = (UINT8)prefix_len;
    row.DadState = IpDadStatePreferred;

    DWORD err = CreateUnicastIpAddressEntry(&row);
    if (err != NO_ERROR && err != ERROR_OBJECT_ALREADY_EXISTS) {
        LOG_ERR("CreateUnicastIpAddressEntry(%s): error %lu", addr, err);
        return -1;
    }

    inet_pton(AF_INET, addr, &tun->addr);
    inet_pton(AF_INET, peer_addr, &tun->peer_addr);

    LOG_INF("TUN %s addr: %s → %s /%d", tun->name, addr, peer_addr, prefix_len);
    return 0;
}

int
mqvpn_tun_win_set_addr6(mqvpn_tun_win_t *tun, const char *addr6, int prefix_len)
{
    MIB_UNICASTIPADDRESS_ROW row;
    InitializeUnicastIpAddressEntry(&row);
    row.InterfaceLuid = tun->luid;
    row.Address.Ipv6.sin6_family = AF_INET6;
    inet_pton(AF_INET6, addr6, &row.Address.Ipv6.sin6_addr);
    row.OnLinkPrefixLength = (UINT8)prefix_len;
    row.DadState = IpDadStatePreferred;

    DWORD err = CreateUnicastIpAddressEntry(&row);
    if (err != NO_ERROR && err != ERROR_OBJECT_ALREADY_EXISTS) {
        LOG_ERR("CreateUnicastIpAddressEntry(%s): error %lu", addr6, err);
        return -1;
    }

    inet_pton(AF_INET6, addr6, &tun->addr6);
    tun->has_v6 = 1;

    /* The IPv6 interface MTU: mqvpn_tun_win_set_mtu skips v6 until has_v6
     * is set, and the platform sets the MTU before the v6 address, so apply
     * the current one here or v6 keeps the adapter default. */
    if (set_iface_mtu(&tun->luid, AF_INET6, (ULONG)tun->mtu) < 0)
        LOG_WRN("IPv6 MTU set failed, continuing with default");
    return 0;
}

/* Helper: set MTU for one address family via IPHLPAPI */
static int
set_iface_mtu(const NET_LUID *luid, ADDRESS_FAMILY family, ULONG mtu)
{
    MIB_IPINTERFACE_ROW row;
    InitializeIpInterfaceEntry(&row);
    row.InterfaceLuid = *luid;
    row.Family = family;

    DWORD err = GetIpInterfaceEntry(&row);
    if (err != NO_ERROR) {
        LOG_WRN("GetIpInterfaceEntry(%s): error %lu", family == AF_INET ? "v4" : "v6",
                err);
        return -1;
    }

    row.NlMtu = mtu;
    row.SitePrefixLength = 0; /* required: avoids ERROR_INVALID_PARAMETER */

    err = SetIpInterfaceEntry(&row);
    if (err != NO_ERROR) {
        LOG_WRN("SetIpInterfaceEntry(%s, mtu=%lu): error %lu",
                family == AF_INET ? "v4" : "v6", mtu, err);
        return -1;
    }
    return 0;
}

/* Helper: pin one address family's interface metric */
static int
set_iface_metric(const NET_LUID *luid, ADDRESS_FAMILY family, ULONG metric)
{
    MIB_IPINTERFACE_ROW row;
    InitializeIpInterfaceEntry(&row);
    row.InterfaceLuid = *luid;
    row.Family = family;

    DWORD err = GetIpInterfaceEntry(&row);
    if (err != NO_ERROR) {
        LOG_WRN("GetIpInterfaceEntry(%s): error %lu", family == AF_INET ? "v4" : "v6",
                err);
        return -1;
    }

    row.UseAutomaticMetric = FALSE;
    row.Metric = metric;
    row.SitePrefixLength = 0; /* required: avoids ERROR_INVALID_PARAMETER */

    err = SetIpInterfaceEntry(&row);
    if (err != NO_ERROR) {
        LOG_WRN("SetIpInterfaceEntry(%s, metric=%lu): error %lu",
                family == AF_INET ? "v4" : "v6", metric, err);
        return -1;
    }
    return 0;
}

int
mqvpn_tun_win_set_metric(mqvpn_tun_win_t *tun, ULONG metric)
{
    int rc = set_iface_metric(&tun->luid, AF_INET, metric);
    if (tun->has_v6 && set_iface_metric(&tun->luid, AF_INET6, metric) < 0) rc = -1;
    return rc;
}

int
mqvpn_tun_win_set_mtu(mqvpn_tun_win_t *tun, int mtu)
{
    if (set_iface_mtu(&tun->luid, AF_INET, (ULONG)mtu) < 0)
        LOG_WRN("IPv4 MTU set failed, continuing with default");

    if (tun->has_v6) {
        if (set_iface_mtu(&tun->luid, AF_INET6, (ULONG)mtu) < 0)
            LOG_WRN("IPv6 MTU set failed, continuing with default");
    }

    tun->mtu = mtu;
    return 0;
}

/* The thread pool only signals readiness. One wait fires once, and only
 * the event loop rearms it, so there is at most one byte in flight. */
static void CALLBACK
on_ring_ready(PTP_CALLBACK_INSTANCE instance, void *ctx, PTP_WAIT wait,
              TP_WAIT_RESULT result)
{
    (void)instance;
    (void)wait;
    (void)result;
    mqvpn_tun_win_t *tun = ctx;
    send(tun->wake_wr, "x", 1, 0);
}

int
mqvpn_tun_win_start_wait(mqvpn_tun_win_t *tun)
{
    evutil_socket_t pair[2];
    if (evutil_socketpair(AF_INET, SOCK_STREAM, 0, pair) < 0) {
        LOG_ERR("evutil_socketpair failed");
        return -1;
    }
    tun->wake_rd = pair[0];
    tun->wake_wr = pair[1];
    /* A second burst must not wait for a delayed ACK of the first byte. */
    int one = 1;
    setsockopt(tun->wake_wr, IPPROTO_TCP, TCP_NODELAY, (const char *)&one, sizeof(one));
    tun->wait = CreateThreadpoolWait(on_ring_ready, tun, NULL);
    if (!tun->wait) {
        LOG_ERR("CreateThreadpoolWait failed (%lu)", GetLastError());
        evutil_closesocket(tun->wake_rd);
        evutil_closesocket(tun->wake_wr);
        return -1;
    }
    /* Probe packets already queued during adapter setup before waiting. */
    send(tun->wake_wr, "x", 1, 0);
    return 0;
}

void
mqvpn_tun_win_drain(mqvpn_tun_win_t *tun, mqvpn_client_t *client, int budget)
{
    for (int i = 0; i < budget; i++) {
        DWORD len;
        BYTE *pkt = WintunReceivePacket(tun->session, &len);
        if (!pkt) {
            char wake;
            recv(tun->wake_rd, &wake, 1, 0);
            SetThreadpoolWait(tun->wait, tun->read_event, NULL);
            return;
        }
        int rc = mqvpn_client_on_tun_packet(client, pkt, len);
        WintunReleaseReceivePacket(tun->session, pkt);
        if (rc == MQVPN_ERR_AGAIN) break;
    }
    /* Keep the byte on budget exhaustion or backpressure. The next turn
     * (after tun_readable resumes) needs no new arrival to make progress. */
}

/* ── Write (DL direction — main thread) ── */

int
mqvpn_tun_win_write(mqvpn_tun_win_t *tun, const uint8_t *buf, size_t len)
{
    if (!tun->session || len == 0 || len > 65535) return -1;

    BYTE *pkt = WintunAllocateSendPacket(tun->session, (DWORD)len);
    if (!pkt) return MQVPN_TUN_EAGAIN;

    memcpy(pkt, buf, len);
    WintunSendPacket(tun->session, pkt);
    return (int)len;
}

/* ── Cleanup ── */

void
mqvpn_tun_win_destroy(mqvpn_tun_win_t *tun)
{
    if (tun->wait) {
        SetThreadpoolWait(tun->wait, NULL, NULL);
        WaitForThreadpoolWaitCallbacks(tun->wait, TRUE);
        CloseThreadpoolWait(tun->wait);
        tun->wait = NULL;
        evutil_closesocket(tun->wake_rd);
        evutil_closesocket(tun->wake_wr);
    }

    if (tun->session) {
        WintunEndSession(tun->session);
        tun->session = NULL;
    }

    if (tun->adapter) {
        WintunCloseAdapter(tun->adapter);
        tun->adapter = NULL;
    }

    LOG_INF("TUN %s destroyed", tun->name);
}

#endif /* _WIN32 */

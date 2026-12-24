// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2026 mp0rta and mqvpn contributors

/*
 * net_mon.c — Windows path recovery accelerator (sibling of Linux
 * netlink_mon.c)
 *
 * Poll-only: no link/address event source is wired up on Windows, so the
 * RECOVER_INTERVAL_SEC timer makes the drop / reactivate / re-add decisions
 * that Linux takes from netlink events, using GetIfEntry2 /
 * GetAdaptersAddresses / GetBestRoute2. The layout follows
 * src/platform/posix/netmon_common.c; with no event source (Layer A) the
 * sections start at B.
 *
 * Since the poll is the only drop source, reconcile_all() checks for drops
 * before the failure-limit gate.
 */

#ifdef _WIN32

#  include "net_mon.h"
#  include "platform_internal_win.h"
#  include "compat/socket_compat.h"
#  include "platform/path_readd.h"
#  include "utf8_trunc.h"
#  include "log.h"
#  include "session_ctl.h"

#  include <winsock2.h>
#  include <ws2tcpip.h>
#  include <iphlpapi.h>
#  include <netioapi.h>
#  include <string.h>
#  include <stdlib.h>

/* ================================================================
 *  Layer B — path drop/teardown (sibling of the POSIX netmon_common.c)
 * ================================================================ */

/* Same wording as the POSIX monitors (no Windows e2e greps it). */
static const char *
drop_reason_str(mqvpn_platform_reason_t reason)
{
    switch (reason) {
    case MQVPN_PLATFORM_REASON_RTM_DELLINK: return "removed";
    case MQVPN_PLATFORM_REASON_CARRIER_LOST: return "carrier lost";
    case MQVPN_PLATFORM_REASON_ADMIN_DOWN: return "admin down";
    case MQVPN_PLATFORM_REASON_ADDR_REMOVED: return "address removed";
    default: return "dropped";
    }
}

/* The library refused a release right after our own drop or remove, which
 * should be impossible. It still holds a transport whose socket is closed
 * (and whose handle value may be reused), so stop the process (exit 1);
 * client_destroy finalises the ctx. */
static void
fatal_stop(platform_win_ctx_t *p)
{
    p->fatal_error = PLATFORM_FATAL_PATH_RELEASE;
    session_ctl_request_exit(p->sctl); /* closes the session and breaks the loop */
}

/* Close the slot's socket, then report the release so the library
 * finalises the ctx. The only place a drop or rollback hands a transport
 * back. */
static void
release_transport(platform_win_ctx_t *p, platform_path_t *s)
{
    platform_path_close_socket(s);
    int rc = mqvpn_client_on_platform_path_released(p->client, s->handle);
    if (rc == MQVPN_OK) {
        s->bind_ctx = NULL; /* finalised by the library */
        return;
    }
    LOG_ERR("netmon: path_released for %s returned %s; transport stays "
            "library-owned",
            s->iface, mqvpn_error_string(rc));
    fatal_stop(p);
}

/* Drop a path the platform found unusable; `reason` goes to the log and
 * the public event. Keeps the iface name for re-add. */
static void
remove_path_by_slot(platform_win_ctx_t *p, platform_path_t *s,
                    mqvpn_platform_reason_t reason)
{
    if (s->sock == INVALID_SOCKET) return; /* already removed */

    LOG_WRN("netmon: interface %s %s, closing path %d", s->iface, drop_reason_str(reason),
            platform_path_index(s));

    mqvpn_platform_path_event_info_t info = {0};
    mqvpn_utf8_copy_trunc(info.iface, sizeof(info.iface), s->iface);
    info.reason = reason;
    mqvpn_client_on_platform_path_dropped(p->client, s->handle, &info);

    release_transport(p, s);
}

/* Drop every tracked path on `ifname`. Returns the number matched
 * (dropped or already gone). */
static int
drop_paths_by_ifname(platform_win_ctx_t *p, const char *ifname,
                     mqvpn_platform_reason_t reason)
{
    int matched = 0;
    for (int i = 0; i < p->n_paths; i++) {
        if (strcmp(p->paths[i].iface, ifname) == 0) {
            remove_path_by_slot(p, &p->paths[i], reason);
            matched++;
        }
    }
    return matched;
}

/* ================================================================
 *  Layer C — Windows iface/route probes
 * ================================================================ */

/* UTF-8 FriendlyName to NET_LUID. Returns NO_ERROR or the API's error. The
 * not-found code is undocumented, so callers take both ERROR_FILE_NOT_FOUND
 * and ERROR_NOT_FOUND as "adapter gone"; anything else is a probe failure. */
static DWORD
resolve_iface_luid(const char *ifname, NET_LUID *luid)
{
    wchar_t wname[IF_MAX_STRING_SIZE + 1];
    if (mgmt_win_utf8_to_wide(ifname, wname, sizeof(wname) / sizeof(wname[0])) < 0)
        return ERROR_INVALID_PARAMETER;

    return ConvertInterfaceAliasToLuid(wname, luid);
}

/* Operational state via GetIfEntry2. Tri-state, so an API hiccup never
 * causes a drop:
 *   1  — up (and media connected, when reported);
 *   0  — confirmed not up, or the adapter is gone;
 *  -1  — other API error, or OperStatus Unknown. Never drop on -1. */
static int
iface_is_up_and_running(const char *ifname)
{
    NET_LUID luid;
    DWORD err = resolve_iface_luid(ifname, &luid);
    if (err == ERROR_FILE_NOT_FOUND || err == ERROR_NOT_FOUND) return 0;
    if (err != NO_ERROR) return -1;

    MIB_IF_ROW2 row;
    memset(&row, 0, sizeof(row));
    row.InterfaceLuid = luid;
    err = GetIfEntry2(&row);
    if (err == ERROR_FILE_NOT_FOUND || err == ERROR_NOT_FOUND) return 0;
    if (err != NO_ERROR) return -1;

    /* Unknown is not down: Linux keeps IFF_RUNNING for operstate UNKNOWN. */
    if (row.OperStatus == IfOperStatusUnknown) return -1;
    if (row.OperStatus != IfOperStatusUp) return 0;
    if (row.MediaConnectState != MediaConnectStateUnknown &&
        row.MediaConnectState != MediaConnectStateConnected)
        return 0;

    return 1;
}

/* Does `ifname` have a unicast address of `af` that can reach the server
 * (not link-local)? Returns 1 = yes, 0 = enumerated and none, -1 = probe
 * failure. Drop needs a definite 0, re-add / reactivate a definite 1. */
static int
iface_has_usable_ip(const char *ifname, ADDRESS_FAMILY af)
{
    NET_LUID luid;
    DWORD err = resolve_iface_luid(ifname, &luid);
    if (err == ERROR_FILE_NOT_FOUND || err == ERROR_NOT_FOUND) return 0;
    if (err != NO_ERROR) return -1;

    ULONG flags =
        GAA_FLAG_SKIP_ANYCAST | GAA_FLAG_SKIP_MULTICAST | GAA_FLAG_SKIP_DNS_SERVER;
    ULONG bufsize = 15000;
    IP_ADAPTER_ADDRESSES *addrs = (IP_ADAPTER_ADDRESSES *)malloc(bufsize);
    if (!addrs) return -1;

    err = GetAdaptersAddresses(af, flags, NULL, addrs, &bufsize);
    if (err == ERROR_BUFFER_OVERFLOW) {
        IP_ADAPTER_ADDRESSES *bigger = (IP_ADAPTER_ADDRESSES *)realloc(addrs, bufsize);
        if (!bigger) {
            free(addrs);
            return -1;
        }
        addrs = bigger;
        err = GetAdaptersAddresses(af, flags, NULL, addrs, &bufsize);
    }
    if (err == ERROR_NO_DATA) {
        /* No address of this family on the whole system. */
        free(addrs);
        return 0;
    }
    if (err != NO_ERROR) {
        free(addrs);
        return -1;
    }

    int found = 0;
    for (IP_ADAPTER_ADDRESSES *a = addrs; a; a = a->Next) {
        if (memcmp(&a->Luid, &luid, sizeof(NET_LUID)) != 0) continue;

        for (IP_ADAPTER_UNICAST_ADDRESS *ua = a->FirstUnicastAddress; ua; ua = ua->Next) {
            const struct sockaddr *sa = ua->Address.lpSockaddr;
            if (!sa || sa->sa_family != af) continue;

            if (af == AF_INET) {
                const struct sockaddr_in *s4 =
                    (const struct sockaddr_in *)(const void *)sa;
                if ((ntohl(s4->sin_addr.s_addr) & 0xFFFF0000UL) == 0xA9FE0000UL)
                    continue; /* 169.254/16 */
            } else if (af == AF_INET6) {
                const struct sockaddr_in6 *s6 =
                    (const struct sockaddr_in6 *)(const void *)sa;
                if (IN6_IS_ADDR_LINKLOCAL(&s6->sin6_addr)) continue;
            }

            found = 1;
            break;
        }
        break;
    }

    free(addrs);
    return found;
}

/* Does `ifname` have a route to the server? GetBestRoute2 is constrained
 * to this interface's LUID: the unconstrained form answers which interface
 * is best system-wide, which would always block a non-preferred NIC.
 * Returns 1 = route, 0 = unreachable or interface gone, -1 = probe failure
 * (fail open). */
static int
iface_has_route_to_server(const char *ifname, const struct sockaddr_storage *server_addr)
{
    NET_LUID luid;
    DWORD err = resolve_iface_luid(ifname, &luid);
    if (err == ERROR_FILE_NOT_FOUND || err == ERROR_NOT_FOUND) return 0;
    if (err != NO_ERROR) return -1;

    SOCKADDR_INET dest_addr;
    memset(&dest_addr, 0, sizeof(dest_addr));
    if (server_addr->ss_family == AF_INET) {
        dest_addr.Ipv4 = *(const struct sockaddr_in *)(const void *)server_addr;
    } else if (server_addr->ss_family == AF_INET6) {
        dest_addr.Ipv6 = *(const struct sockaddr_in6 *)(const void *)server_addr;
    } else {
        return -1;
    }

    MIB_IPFORWARD_ROW2 best;
    SOCKADDR_INET best_src;
    memset(&best, 0, sizeof(best));
    memset(&best_src, 0, sizeof(best_src));

    err = GetBestRoute2(&luid, 0, NULL, &dest_addr, 0, &best, &best_src);
    if (err == NO_ERROR) return 1;
    /* ERROR_NOT_FOUND is what "no matching route" returns in practice. */
    if (err == ERROR_NETWORK_UNREACHABLE || err == ERROR_HOST_UNREACHABLE ||
        err == ERROR_FILE_NOT_FOUND || err == ERROR_NOT_FOUND)
        return 0;
    return -1;
}

static void
try_reactivate_by_ifname(platform_win_ctx_t *p, const char *ifname)
{
    if (iface_has_route_to_server(ifname, &p->server_addr) == 0) return;

    /* The library accepts a reactivate in DEGRADED, CREATE_WAIT and
     * CLOSED_RECOVERABLE (reactivate_slot_eligible), publicly DEGRADED,
     * PENDING and CLOSED. PENDING is skipped: it is validating or waits for
     * the library's own retry. Other states get INVALID_STATE, ignored. */
    mqvpn_path_info_t pinfo[MQVPN_MAX_PATHS];
    pinfo[0].struct_size = sizeof(pinfo[0]); /* array stride */
    int n = 0;
    if (mqvpn_client_get_paths(p->client, pinfo, MQVPN_MAX_PATHS, &n) != MQVPN_OK) return;

    for (int i = 0; i < p->n_paths; i++) {
        platform_path_t *s = &p->paths[i];
        if (strcmp(s->iface, ifname) != 0) continue;
        /* Reactivate reuses the slot's own socket; a slot without one is the
         * re-add path's (path_readd.h). */
        if (s->sock == INVALID_SOCKET) continue;
        mqvpn_path_handle_t h = s->handle;
        if (h < 0) continue;

        int found = 0;
        mqvpn_path_status_t st = MQVPN_PATH_PENDING;
        for (int j = 0; j < n; j++) {
            if (pinfo[j].handle == h) {
                found = 1;
                st = pinfo[j].status;
                break;
            }
        }
        if (!found) continue;
        if (st != MQVPN_PATH_DEGRADED && st != MQVPN_PATH_CLOSED) continue;

        /* IP_UNICAST_IF stores the ifindex, which a disable/re-enable can
         * change: re-pin (after the route gate, to keep the poll cheap),
         * and skip the reactivate if that fails. */
        if (win_pin_socket_to_iface(s->sock, ifname, p->server_addr.ss_family) < 0) {
            LOG_WRN("netmon: re-pin %s before reactivate failed, skipping", ifname);
            continue;
        }

        int ret = mqvpn_client_reactivate_path(p->client, h);
        if (ret == MQVPN_OK) {
            LOG_INF("netmon: reactivated path %s", ifname);
        } else if (ret == MQVPN_ERR_INVALID_STATE) {
            /* not in a reactivatable state (e.g. already validating) */
        } else {
            LOG_WRN("netmon: reactivate %s failed: %s", ifname, mqvpn_error_string(ret));
        }
    }
}

/* ================================================================
 *  Layer B — recovery socket create / register / rollback
 *  (sibling of the POSIX netmon_common.c)
 * ================================================================ */

/* Open the slot's replacement socket, commit it to the slot, and pin it to
 * ifname (after bind, as at startup). The transport ctx sets the buffers.
 * Returns 0, or -1 (logged; a committed socket is closed again). */
static int
readd_open_socket(platform_win_ctx_t *p, platform_path_t *s, const char *ifname)
{
    ADDRESS_FAMILY af = p->server_addr.ss_family;
    int step = 0;
    SOCKET sock = platform_path_socket_open(af, &step);
    if (sock == INVALID_SOCKET) {
        if (step == PLATFORM_PATH_STEP_SOCKET)
            LOG_WRN("netmon: socket() for re-add %s: %s", ifname,
                    mqvpn_socket_strerror());
        else if (step == PLATFORM_PATH_STEP_NONBLOCK)
            LOG_WRN("netmon: set_nonblock() for re-add %s: %s", ifname,
                    mqvpn_socket_strerror());
        else
            LOG_WRN("netmon: bind() for re-add %s: %s", ifname, mqvpn_socket_strerror());
        return -1;
    }
    s->sock = sock; /* committed: from here only platform_path_close_socket() closes it */

    if (win_pin_socket_to_iface(sock, ifname, af) < 0) {
        LOG_WRN("netmon: iface pin for re-add %s failed", ifname);
        platform_path_close_socket(s);
        return -1;
    }
    return 0;
}

/* The same Winsock transport ctx the startup loop builds. NULL on failure
 * (logged). Caller-owned until add_path succeeds. */
static void *
recovery_transport_create(platform_win_ctx_t *p, SOCKET sock, const char *ifname)
{
    mqvpn_bind_winsock_opts_t bopts = {0};
    bopts.struct_size = sizeof(bopts);
    bopts.socket_buf_bytes = 0;
    mqvpn_utf8_copy_trunc(bopts.tag, sizeof(bopts.tag), ifname);
    bopts.dont_fragment = mqvpn_client_pmtud_enabled(p->client);
    void *ctx = NULL;
    if (mqvpn_bind_winsock_path_new(sock, &bopts, &ctx) != MQVPN_OK) {
        LOG_WRN("netmon: transport setup for re-add %s failed", ifname);
        return NULL;
    }
    return ctx;
}

/* add_path the new ctx. Returns the handle and the activation *outcome;
 * -1 if no handle (logged): the ctx stays the caller's and the slot keeps
 * its old handle. */
static mqvpn_path_handle_t
recovery_register_with_lib(platform_win_ctx_t *p, platform_path_t *s, void *tctx,
                           const char *ifname, mqvpn_add_path_outcome_t *outcome)
{
    mqvpn_path_desc_t desc;
    platform_path_fill_desc(p, s, &desc);

    p->adding_iface = s->iface;
    mqvpn_path_handle_t handle = mqvpn_client_add_path(
        p->client, &desc, mqvpn_bind_winsock_path_ops(), tctx, outcome);
    p->adding_iface = NULL;
    if (handle < 0) {
        LOG_WRN("netmon: add_path() for re-add %s failed", ifname);
        return -1;
    }
    s->handle = handle;
    s->bind_ctx = tctx; /* library-owned from here */
    return handle;
}

/* Roll back a failed re-add: remove_path(), then release_transport().
 * The release report is what lets CLOSED_DROPPED become CLOSED_FREE. After
 * a failed activation xquic holds no path, so remove_path() sends no
 * PATH_ABANDON and xquic never touches this socket. */
static void
recovery_rollback(platform_win_ctx_t *p, platform_path_t *s,
                  mqvpn_add_path_outcome_t outcome)
{
    const char *ifname = s->iface;

    mqvpn_client_remove_path(p->client, s->handle);
    release_transport(p, s);

    if (outcome == MQVPN_ADD_PATH_PERMANENT_FAIL) {
        /* Skip this slot until a reconnect resets the counter. */
        s->recover_failures = PATH_RECOVER_FAILURE_LIMIT;
        LOG_WRN("netmon: path %s recovery abandoned (xquic budget exhausted; "
                "reconnect required)",
                ifname);
        return;
    }

    /* Transient: count it, so the timer gives up after the limit. */
    s->recover_failures++;
    if (s->recover_failures >= PATH_RECOVER_FAILURE_LIMIT) {
        LOG_WRN("netmon: path %s recovery abandoned after %d consecutive "
                "failures (will resume on reconnect)",
                ifname, PATH_RECOVER_FAILURE_LIMIT);
    } else {
        LOG_WRN("netmon: re-add %s not activated, will retry (%d/%d)", ifname,
                s->recover_failures, PATH_RECOVER_FAILURE_LIMIT);
    }
}

/* Re-add slots on ifname that have no socket and whose previous library
 * incarnation is gone: CLOSED, or no longer listed (path_readd.h). add_path
 * reuses only a CLOSED_FREE library slot and appends otherwise, so this can
 * succeed while the old incarnation drains; it fails only at
 * MQVPN_MAX_PATHS. Called from reconcile_all(). */
static int
try_readd_removed_path(platform_win_ctx_t *p, const char *ifname)
{
    /* Only on an up link with a usable address. reconcile_all() checks
     * this too; kept so the function stands on its own. */
    if (iface_is_up_and_running(ifname) != 1)
        return 0; /* tri-state: 0 and -1 both not-up-for-recovery */
    if (iface_has_usable_ip(ifname, p->server_addr.ss_family) != 1) return 0;

    mqvpn_path_info_t pinfo[MQVPN_MAX_PATHS];

    pinfo[0].struct_size = sizeof(pinfo[0]); /* array stride */
    int n = 0;
    if (mqvpn_client_get_paths(p->client, pinfo, MQVPN_MAX_PATHS, &n) != MQVPN_OK)
        return 0;

    for (int i = 0; i < p->n_paths; i++) {
        platform_path_t *s = &p->paths[i];
        if (strcmp(s->iface, ifname) != 0) continue;
        if (!path_readd_candidate(s->sock != INVALID_SOCKET, s->recover_failures,
                                  PATH_RECOVER_FAILURE_LIMIT, s->handle, pinfo, n))
            continue;

        /* No route via this iface: the pinned challenge would vanish into
         * an on-link ARP blackhole (sendto succeeds, nothing is sent). -1
         * passes (fail open). */
        if (iface_has_route_to_server(ifname, &p->server_addr) == 0) return 0;

        if (readd_open_socket(p, s, ifname) < 0) return 0;

        void *tctx = recovery_transport_create(p, s->sock, ifname);
        if (!tctx) {
            platform_path_close_socket(s);
            return 0;
        }

        mqvpn_add_path_outcome_t outcome = MQVPN_ADD_PATH_OK;
        mqvpn_path_handle_t new_h =
            recovery_register_with_lib(p, s, tctx, ifname, &outcome);
        if (new_h < 0) {
            mqvpn_bind_winsock_path_free(tctx); /* add failed: still ours */
            platform_path_close_socket(s);
            return 0;
        }

        if (outcome != MQVPN_ADD_PATH_OK) {
            recovery_rollback(p, s, outcome);
            return 0;
        }

        /* Without a read event the path would have no RX: roll it back. */
        if (platform_path_arm(s) < 0) {
            LOG_WRN("netmon: read event setup failed on %s; path rolled back", ifname);
            mqvpn_client_remove_path(p->client, s->handle);
            release_transport(p, s);
            s->recover_failures++;
            return 0;
        }

        s->recover_failures = 0; /* success resets the budget */
        LOG_INF("netmon: path %s re-added (handle=%lld)", ifname, (long long)new_h);
        return 1;
    }
    return 0;
}

/* ================================================================
 *  Reconciler — poll body (sibling of the POSIX netmon_common.c's
 *  recover_dropped_paths_cb steps 1-3)
 * ================================================================ */

/* Drop dead paths and re-add/reactivate recovered ones. Keeps no lifecycle
 * state: it reads mqvpn_client_get_paths() each time. recover_failures only
 * bounds retries on transient errors. */
static void
reconcile_all(platform_win_ctx_t *p)
{
    mqvpn_path_info_t pinfo[MQVPN_MAX_PATHS];
    pinfo[0].struct_size = sizeof(pinfo[0]); /* array stride */
    int n = 0;
    if (mqvpn_client_get_paths(p->client, pinfo, MQVPN_MAX_PATHS, &n) != MQVPN_OK) return;

    for (int i = 0; i < p->n_paths; i++) {
        platform_path_t *s = &p->paths[i];
        /* Drop check before the failure-limit gate: a slot out of retries
         * on a dead adapter must still be dropped, or it black-holes. */
        if (s->sock != INVALID_SOCKET) {
            int lib_alive = 0;
            for (int j = 0; j < n; j++) {
                if (pinfo[j].handle == s->handle) {
                    lib_alive = (pinfo[j].status != MQVPN_PATH_CLOSED);
                    break;
                }
            }
            if (lib_alive) {
                const char *ifn = s->iface;
                int up = iface_is_up_and_running(ifn); /* tri-state */
                int ip =
                    iface_has_usable_ip(ifn, p->server_addr.ss_family); /* tri-state */
                if (up == 0 || ip == 0) { /* -1 (probe failure) => do NOT drop */
                    /* up == 0 covers gone, down and disabled alike. */
                    drop_paths_by_ifname(p, ifn,
                                         up == 0 ? MQVPN_PLATFORM_REASON_CARRIER_LOST
                                                 : MQVPN_PLATFORM_REASON_ADDR_REMOVED);
                    continue;
                }
            }
        }

        /* recovery backpressure gate — reactivate/re-add ONLY */
        if (s->recover_failures >= PATH_RECOVER_FAILURE_LIMIT) continue;
        if (s->sock != INVALID_SOCKET) {
            /* A CLOSED slot with a socket is reactivated here (no event
             * source would do it). Idempotent: the library rejects wrong
             * states. */
            for (int j = 0; j < n; j++) {
                if (pinfo[j].handle == s->handle &&
                    pinfo[j].status == MQVPN_PATH_CLOSED) {
                    const char *rifname = s->iface;
                    /* route gate runs inside try_reactivate_by_ifname */
                    if (iface_is_up_and_running(rifname) ==
                            1 && /* tri-state: only ==1 counts as up */
                        iface_has_usable_ip(rifname, p->server_addr.ss_family) == 1)
                        try_reactivate_by_ifname(p, rifname);
                    break;
                }
            }
            continue;
        }

        /* path_readd.h: an unlisted handle (recycled) is a candidate too. */
        if (!path_readd_candidate(0, s->recover_failures, PATH_RECOVER_FAILURE_LIMIT,
                                  s->handle, pinfo, n))
            continue;

        const char *ifname = s->iface;
        if (iface_is_up_and_running(ifname) != 1)
            continue; /* tri-state: 0 and -1 both not-up-for-recovery */
        if (iface_has_usable_ip(ifname, p->server_addr.ss_family) != 1) continue;
        if (iface_has_route_to_server(ifname, &p->server_addr) == 0) {
            /* First time, then every 10th (~30 s). No e2e greps this line. */
            if (s->route_gate_blocked++ % 10 == 0)
                LOG_WRN("netmon: %s has a usable address but no route to "
                        "the server — re-add deferred until a route appears",
                        ifname);
            continue;
        }
        s->route_gate_blocked = 0;

        /* Only failures after add_path() returned a handle count toward
         * the limit; earlier exits (gates, socket, pin, ctx) do not. */
        if (try_readd_removed_path(p, ifname))
            LOG_INF("netmon: timer re-added path %s after carrier-up failure", ifname);
    }

    /* A re-add may have queued a PATH_CHALLENGE: drive the engine now
     * rather than at an unrelated timer. */
    mqvpn_client_tick(p->client);
    schedule_next_tick(p);
}

/* Poll timer: reconcile, then re-arm. */
void
recover_dropped_paths_cb(evutil_socket_t fd, short what, void *arg)
{
    (void)fd;
    (void)what;
    platform_win_ctx_t *p = (platform_win_ctx_t *)arg;

    reconcile_all(p);

    if (p->ev_recover) {
        struct timeval tv = {.tv_sec = RECOVER_INTERVAL_SEC};
        event_add(p->ev_recover, &tv);
    }
}

#endif /* _WIN32 */

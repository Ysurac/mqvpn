// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2026 mp0rta and mqvpn contributors

/*
 * netmon_common.h — shared core of the POSIX network-path monitors
 *
 * The drop / reactivate / re-add decisions ("Layer B") for Linux
 * netlink_mon.c and Darwin route_mon.c. Those keep only the kernel layer
 * ("Layer A": netlink or PF_ROUTE parsing, carrier probes, socket pinning,
 * the transport ctx) and define the adapters below; the slot mechanics are in
 * path_table.c. Windows net_mon.c is not a consumer: it keys paths by
 * interface LUID on its own ctx type.
 */

#ifndef MQVPN_PLATFORM_NETMON_COMMON_H
#define MQVPN_PLATFORM_NETMON_COMMON_H

#include "platform_internal.h"

/* Re-add timer period: backstops a carrier-up event that fires once while
 * the re-add fails (see recover_dropped_paths_cb). */
#define RECOVER_INTERVAL_SEC       3
#define PATH_RECOVER_FAILURE_LIMIT 5

/* ── Adapter contract ──────────────────────────────────────────────────
 * Each platform monitor defines these at link time (one platform per binary). */

/* Log tag of every shared-layer message ("netlink" / "routemon"); e2e
 * scripts grep the rendered lines. */
extern const char *const netmon_log_tag;

/* Pin a freshly-created re-add socket to its interface. Returns 0/-1.
 * Linux: SO_BINDTODEVICE (af unused); Darwin: IP_BOUND_IF/IPV6_BOUND_IF. */
int netmon_platform_pin_socket(int fd, const char *ifname, sa_family_t af);

/* The POSIX bind ctx for a re-add socket, configured as at startup (Linux
 * also logs its "udp-gro: " line). NULL on failure, already logged.
 * Caller-owned until add_path succeeds. */
void *netmon_platform_transport_create(platform_ctx_t *p, int fd, const char *ifname);

/* Before a re-add creates its socket. Darwin: restores the interface's
 * scoped server pin so the first PATH_CHALLENGE does not get ENETUNREACH.
 * Linux: no-op. */
void netmon_platform_pre_readd(platform_ctx_t *p, const char *ifname);

/* Before mqvpn_client_reactivate_path() for a slot that passed the shared
 * gate. 0 = proceed, -1 = skip silently (the adapter logs its reason).
 * Darwin: re-applies the iface pin (the ifindex may have changed) and the
 * scoped server pin. Linux: always 0; the library rejects ineligible slots. */
int netmon_platform_pre_reactivate(platform_ctx_t *p, platform_path_t *s,
                                   const char *ifname);

/* First step of recover_dropped_paths_cb. Nonzero if it may have dropped
 * paths: the engine is then driven even if the path query fails, so queued
 * PATH_ABANDONs do not wait. Darwin: route_resync every Nth tick (xnu's
 * routing socket has no overflow signal), returns 1. Linux: 0. */
int netmon_platform_pre_scan(platform_ctx_t *p);

/* ── Shared Layer B API (implemented in netmon_common.c) ──────────────── */

/* Log wording per reason. Frozen: e2e scripts grep these exact strings
 * ("interface <if> <reason>, closing path"). */
const char *netmon_drop_reason_str(mqvpn_platform_reason_t reason);

/* Drop every tracked path on `ifname` (PLATFORM_DROP + socket close + lib
 * notify; a refused release stops the process). Returns the number of
 * paths matched. */
int netmon_drop_paths_by_ifname(platform_ctx_t *p, const char *ifname,
                                mqvpn_platform_reason_t reason);

/* IFF_UP && IFF_RUNNING probe. */
int netmon_iface_is_up_and_running(const char *ifname);

/* Usable-source-address probe. 1 = present, 0 = definitely none,
 * -1 = getifaddrs failed (callers fail safe — see netmon_common.c). */
int netmon_iface_has_usable_ip(const char *ifname, sa_family_t af);

/* Reactivate DEGRADED/CLOSED slots on `ifname` that still own a socket. */
void netmon_try_reactivate_by_ifname(platform_ctx_t *p, const char *ifname);

/* Re-add slots on `ifname` without a socket whose library incarnation is
 * gone (path_readd.h). Returns 1 if a path was re-added. */
int netmon_try_readd_removed_path(platform_ctx_t *p, const char *ifname);

/* Remove a path on request (control API remove_path): REMOVE_API to the
 * library and the transport handed back (a refused release stops the
 * process, as for a drop), then the slot is marked removed so neither the
 * re-add nor the reactivate path brings it back. A slot already dropped by
 * the monitor holds no transport and is only marked. */
void netmon_remove_path_on_request(platform_ctx_t *p, platform_path_t *s);

/* Shared decision tail of the DELADDR handlers: drop `ifname`'s paths as
 * ADDR_REMOVED iff it is tracked, still up-and-running (a link event owns
 * the drop otherwise) and definitely has no usable address left. */
void netmon_on_addr_removed(platform_ctx_t *p, const char *ifname, sa_family_t af);

/* Periodic re-add/reactivate timer callback (p->ev_recover). */
void recover_dropped_paths_cb(evutil_socket_t fd, short what, void *arg);

#endif /* MQVPN_PLATFORM_NETMON_COMMON_H */

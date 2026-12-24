// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2026 mp0rta and mqvpn contributors

/*
 * netmon_common.c — shared core of the POSIX network-path monitors
 *
 * See netmon_common.h for the layer split and the adapter contract. Also the
 * startup slots (platform_paths_open) and the release tail
 * (release_transport) for both platforms.
 */

#include "netmon_common.h"
#include "mqvpn_bind_posix.h"
#include "platform/path_readd.h"
#include "log.h"
#include "session_ctl.h"
#include "compat/socket_compat.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>
#include <errno.h>
#include <fcntl.h>
#include <sys/socket.h>
#include <sys/ioctl.h>
#ifdef __APPLE__
#  include <sys/sockio.h> /* SIOCGIFFLAGS lives here on Darwin */
#endif
#include <net/if.h>
#include <ifaddrs.h>
#include <netinet/in.h>

/* Log wording per reason. Frozen: e2e scripts grep these exact strings
 * ("interface <if> <reason>, closing path"). */
const char *
netmon_drop_reason_str(mqvpn_platform_reason_t reason)
{
    switch (reason) {
    case MQVPN_PLATFORM_REASON_RTM_DELLINK: return "removed";
    case MQVPN_PLATFORM_REASON_CARRIER_LOST: return "carrier lost";
    case MQVPN_PLATFORM_REASON_ADMIN_DOWN: return "admin down";
    case MQVPN_PLATFORM_REASON_ADDR_REMOVED: return "address removed";
    default: return "dropped";
    }
}

/* Contract in platform_internal.h. Shared: the counters live in the POSIX
 * bind, which every POSIX platform uses. */
void
platform_read_rx_stats(const platform_path_t *s, uint64_t *receives, uint64_t *datagrams,
                       uint64_t *queue_drops)
{
    *receives = 0;
    *datagrams = 0;
    *queue_drops = 0;
    if (!s->bind_ctx) return;
    mqvpn_bind_posix_stats_t st = {.struct_size = sizeof(st)};
    mqvpn_bind_posix_path_get_stats(s->bind_ctx, &st);
    *receives = st.rx_receives;
    *datagrams = st.rx_datagrams;
    *queue_drops = st.rx_queue_drops;
}

/* A release refused right after our own drop or remove should be impossible.
 * If it happens, the library holds a transport whose socket is closed (a send
 * could go out on a reused fd number), so exit 1 as for a failed tunnel
 * setup; client_destroy finalises the ctx on the way out. */
static void
fatal_stop(platform_ctx_t *p)
{
    p->fatal_error = PLATFORM_FATAL_PATH_RELEASE;
    session_ctl_request_exit(p->sctl); /* closes the session and breaks the loop */
}

/* The one place a drop or rollback hands a transport back: close the socket,
 * then report the release so the library finalises the ctx. RX counters are
 * read before (the ctx dies inside it) and added only on success. */
static void
release_transport(platform_ctx_t *p, platform_path_t *s)
{
    uint64_t rx_r, rx_d, rx_q;
    platform_read_rx_stats(s, &rx_r, &rx_d, &rx_q);

    platform_path_close_socket(s);
    int rc = mqvpn_client_on_platform_path_released(p->client, s->handle);
    if (rc == MQVPN_OK) {
        s->bind_ctx = NULL; /* finalised by the library */
        p->gro_receives += rx_r;
        p->gro_datagrams += rx_d;
        p->rx_queue_drops += rx_q;
        return;
    }
    LOG_ERR("%s: path_released for %s returned %s; transport stays library-owned",
            netmon_log_tag, s->iface, mqvpn_error_string(rc));
    fatal_stop(p);
}

/* Drop a path the kernel says is unusable (interface gone, carrier lost,
 * admin down, no usable address); the reason goes into the log and the
 * public event. Keeps the iface name for the re-add. */
static void
remove_path_by_slot(platform_ctx_t *p, platform_path_t *s, mqvpn_platform_reason_t reason)
{
    if (s->fd < 0) return; /* already removed */

    LOG_WRN("%s: interface %s %s, closing path %d", netmon_log_tag, s->iface,
            netmon_drop_reason_str(reason), platform_path_index(s));

    /* The library moves the slot to CLOSED_DROPPED. */
    mqvpn_platform_path_event_info_t info = {0};
    snprintf(info.iface, sizeof(info.iface), "%s", s->iface);
    info.reason = reason;
    mqvpn_client_on_platform_path_dropped(p->client, s->handle, &info);

    release_transport(p, s);
}

void
netmon_remove_path_on_request(platform_ctx_t *p, platform_path_t *s)
{
    if (s->fd >= 0) {
        mqvpn_client_remove_path(p->client, s->handle);
        release_transport(p, s);
    }
    s->removed = 1;
}

/* Drop every tracked path on `ifname`. Shared by the address-removed /
 * link-gone / link-state drop branches so slot matching stays in one
 * place. Returns the number of paths matched (dropped or already gone). */
int
netmon_drop_paths_by_ifname(platform_ctx_t *p, const char *ifname,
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

int
netmon_iface_is_up_and_running(const char *ifname)
{
#ifdef SOCK_CLOEXEC
    int s = socket(AF_INET, SOCK_DGRAM | SOCK_CLOEXEC, 0);
    if (s < 0) return 0;
#else
    /* Darwin has no SOCK_CLOEXEC. */
    int s = socket(AF_INET, SOCK_DGRAM, 0);
    if (s < 0) return 0;
    fcntl(s, F_SETFD, FD_CLOEXEC);
#endif
    struct ifreq ifr;
    memset(&ifr, 0, sizeof(ifr));
    snprintf(ifr.ifr_name, sizeof(ifr.ifr_name), "%s", ifname);
    int ok = 0;
    if (ioctl(s, SIOCGIFFLAGS, &ifr) == 0)
        ok = (ifr.ifr_flags & IFF_UP) && (ifr.ifr_flags & IFF_RUNNING);
    close(s);
    return ok;
}

/* Usable source address of family af: IPv4 other than 169.254/16, IPv6 other
 * than link-local. Challenging from an interface without one makes the
 * kernel borrow another interface's source address, which poisons the
 * server's path 4-tuple.
 *
 * Returns 1 = present, 0 = none, -1 = getifaddrs() failed. The drop needs a
 * definite 0 and the re-add a definite 1, so a failure does neither. */
int
netmon_iface_has_usable_ip(const char *ifname, sa_family_t af)
{
    struct ifaddrs *ifa_list = NULL, *ifa;
    int found = 0;
    if (getifaddrs(&ifa_list) < 0) return -1;
    for (ifa = ifa_list; ifa; ifa = ifa->ifa_next) {
        if (!ifa->ifa_addr) continue;
        if (strcmp(ifa->ifa_name, ifname) != 0) continue;
        if (ifa->ifa_addr->sa_family != af) continue;
        if (af == AF_INET6) {
            const struct sockaddr_in6 *s6 =
                (const struct sockaddr_in6 *)(const void *)ifa->ifa_addr;
            if (IN6_IS_ADDR_LINKLOCAL(&s6->sin6_addr)) continue;
        }
        if (af == AF_INET) {
            const struct sockaddr_in *s4 =
                (const struct sockaddr_in *)(const void *)ifa->ifa_addr;
            /* 169.254/16 (IPv4LL): no DHCP address yet */
            if ((ntohl(s4->sin_addr.s_addr) & 0xFFFF0000UL) == 0xA9FE0000UL) continue;
        }
        found = 1;
        break;
    }
    freeifaddrs(ifa_list);
    return found;
}

void
netmon_try_reactivate_by_ifname(platform_ctx_t *p, const char *ifname)
{
    if (iface_has_route_to_server(ifname, &p->server_addr) == 0) return;

    /* The library accepts a reactivate for public DEGRADED, PENDING and
     * CLOSED (reactivate_slot_eligible). Only DEGRADED and CLOSED are tried:
     * a PENDING path is validating or waits for the library's retry timer.
     * MQVPN_ERR_INVALID_STATE is ignored. */
    mqvpn_path_info_t pinfo[MQVPN_MAX_PATHS];
    pinfo[0].struct_size = sizeof(pinfo[0]); /* array stride */
    int n = 0;
    if (mqvpn_client_get_paths(p->client, pinfo, MQVPN_MAX_PATHS, &n) != MQVPN_OK) return;

    for (int i = 0; i < p->n_paths; i++) {
        platform_path_t *s = &p->paths[i];
        if (strcmp(s->iface, ifname) != 0) continue;
        /* Reactivate reuses the slot's own socket; a slot without one is the
         * re-add path's (path_readd.h). */
        if (s->fd < 0) continue;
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

        if (netmon_platform_pre_reactivate(p, s, ifname) < 0) continue;

        int ret = mqvpn_client_reactivate_path(p->client, h);
        if (ret == MQVPN_OK) {
            LOG_INF("%s: reactivated path %s", netmon_log_tag, ifname);
        } else if (ret == MQVPN_ERR_INVALID_STATE) {
            /* not in a reactivatable state (e.g. already validating) */
        } else {
            LOG_WRN("%s: reactivate %s failed: %s", netmon_log_tag, ifname,
                    mqvpn_error_string(ret));
        }
    }
}

/* A path socket, with DF set when PMTUD is on: without it a fragmented
 * probe could be acknowledged and raise the size beyond what the path
 * carries, so a socket that cannot have it is closed again. -1 and *step
 * on failure, errno set. */
static int
path_socket_open(platform_ctx_t *p, sa_family_t af, int *step)
{
    int fd = platform_path_socket_open(af, step);
    if (fd >= 0 && p->pmtud && mqvpn_socket_set_dontfrag(fd, af) < 0) {
        int e = errno;
        close(fd);
        errno = e;
        *step = PLATFORM_PATH_STEP_DONTFRAG;
        return -1;
    }
    return fd;
}

/* The startup slots: one per configured interface, or one "any" slot, each
 * with its socket. The "path_mgr:" log label is a compatibility surface. */
int
platform_paths_open(platform_ctx_t *p, int n_ifaces, const char *const *ifaces,
                    const int *backup)
{
    int want = n_ifaces > 0 ? n_ifaces : 1;
    for (int i = 0; i < want; i++) {
        const char *iface = n_ifaces > 0 ? ifaces[i] : NULL;
        platform_path_t *s = platform_path_append(p, iface);
        if (s) s->backup = n_ifaces > 0 && backup && backup[i];
        if (!s) {
            LOG_ERR("path_mgr: max paths (%d) reached", MQVPN_MAX_PATHS);
        } else {
            int step = 0;
            s->fd = path_socket_open(p, p->server_addr.ss_family, &step);
            if (s->fd < 0) {
                if (step == PLATFORM_PATH_STEP_DONTFRAG)
                    LOG_ERR("path_mgr: cannot set DF, which PMTUD needs: %s",
                            strerror(errno));
                else if (step == PLATFORM_PATH_STEP_SOCKET)
                    LOG_ERR("path_mgr: socket: %s", strerror(errno));
                else if (step == PLATFORM_PATH_STEP_NONBLOCK)
                    LOG_ERR("path_mgr: set_nonblock: %s", strerror(errno));
                else
                    LOG_ERR("path_mgr: bind(%s): %s", iface ? iface : "any",
                            strerror(errno));
            } else {
                LOG_INF("path_mgr: path[%d] created on %s (fd=%d)", i,
                        iface ? iface : "(any)", s->fd);
                continue;
            }
        }
        if (n_ifaces > 0)
            LOG_ERR("failed to create UDP socket for path[%d] '%s'", i, iface);
        else
            LOG_ERR("failed to create UDP socket");
        return -1;
    }
    return 0;
}

/* Open the slot's replacement socket, commit it to the slot and pin it to
 * ifname (after bind, as at startup). 0, or -1 (logged; the socket is closed
 * again). The caller builds the transport ctx. */
static int
readd_open_socket(platform_ctx_t *p, platform_path_t *s, const char *ifname)
{
    sa_family_t af = p->server_addr.ss_family;
    int step = 0;
    int fd = path_socket_open(p, af, &step);
    if (fd < 0) {
        if (step == PLATFORM_PATH_STEP_DONTFRAG)
            LOG_WRN("%s: cannot set DF for re-add %s, which PMTUD needs: %s",
                    netmon_log_tag, ifname, strerror(errno));
        else if (step == PLATFORM_PATH_STEP_SOCKET)
            LOG_WRN("%s: socket() for re-add %s: %s", netmon_log_tag, ifname,
                    strerror(errno));
        else if (step == PLATFORM_PATH_STEP_NONBLOCK)
            LOG_WRN("%s: fcntl() for re-add %s: %s", netmon_log_tag, ifname,
                    strerror(errno));
        else
            LOG_WRN("%s: bind() for re-add %s: %s", netmon_log_tag, ifname,
                    strerror(errno));
        return -1;
    }
    s->fd = fd; /* committed: from here only platform_path_close_socket() closes it */

    if (netmon_platform_pin_socket(fd, ifname, af) < 0) {
        LOG_WRN("%s: iface pin for re-add %s failed", netmon_log_tag, ifname);
        platform_path_close_socket(s);
        return -1;
    }
    return 0;
}

/* add_path for a new transport ctx. Returns the handle and *outcome, or -1
 * (logged): the ctx stays caller-owned and the slot keeps its old handle. */
static mqvpn_path_handle_t
recovery_register_with_lib(platform_ctx_t *p, platform_path_t *s, void *tctx,
                           const char *ifname, mqvpn_add_path_outcome_t *outcome)
{
    mqvpn_path_desc_t desc;
    platform_path_fill_desc(p, s, &desc);

    p->adding_iface = s->iface;
    mqvpn_path_handle_t handle = mqvpn_client_add_path(
        p->client, &desc, mqvpn_bind_posix_path_ops(), tctx, outcome);
    p->adding_iface = NULL;
    if (handle < 0) {
        LOG_WRN("%s: add_path() for re-add %s failed", netmon_log_tag, ifname);
        return -1;
    }
    s->handle = handle;
    s->bind_ctx = tctx; /* library-owned from here */
    return handle;
}

/* Roll back a failed re-add: remove_path() (to CLOSED_DROPPED), close the
 * socket, report the release; without the release the slot never reaches
 * CLOSED_FREE. After a failed activation xquic_path_live is 0, so no
 * PATH_ABANDON is sent and xquic never touches the socket. */
static void
recovery_rollback(platform_ctx_t *p, platform_path_t *s, mqvpn_add_path_outcome_t outcome)
{
    const char *ifname = s->iface;

    mqvpn_client_remove_path(p->client, s->handle);
    release_transport(p, s);

    if (outcome == MQVPN_ADD_PATH_PERMANENT_FAIL) {
        /* The timer skips the slot until a reconnect resets the counter. */
        s->recover_failures = PATH_RECOVER_FAILURE_LIMIT;
        LOG_WRN("%s: path %s recovery abandoned (xquic budget exhausted; "
                "reconnect required)",
                netmon_log_tag, ifname);
        return;
    }

    /* Transient: after enough in a row the timer waits for a reconnect. */
    s->recover_failures++;
    if (s->recover_failures >= PATH_RECOVER_FAILURE_LIMIT) {
        LOG_WRN("%s: path %s recovery abandoned after %d consecutive "
                "failures (will resume on reconnect)",
                netmon_log_tag, ifname, PATH_RECOVER_FAILURE_LIMIT);
    } else {
        LOG_WRN("%s: re-add %s not activated, will retry (%d/%d)", netmon_log_tag, ifname,
                s->recover_failures, PATH_RECOVER_FAILURE_LIMIT);
    }
}

/* Re-add the slots on ifname that path_readd_candidate() accepts. add_path
 * takes the first CLOSED_FREE library slot or appends one, so under rapid
 * flapping the library's slot count grows until drained slots free up; the
 * re-add fails only at MQVPN_MAX_PATHS. */
int
netmon_try_readd_removed_path(platform_ctx_t *p, const char *ifname)
{
    /* Never on a down link or without a usable address. Most callers check
     * this already; the address-gained handler does not. */
    if (!netmon_iface_is_up_and_running(ifname)) return 0;
    if (netmon_iface_has_usable_ip(ifname, p->server_addr.ss_family) != 1) return 0;

    mqvpn_path_info_t pinfo[MQVPN_MAX_PATHS];

    pinfo[0].struct_size = sizeof(pinfo[0]); /* array stride */
    int n = 0;
    if (mqvpn_client_get_paths(p->client, pinfo, MQVPN_MAX_PATHS, &n) != MQVPN_OK)
        return 0;

    for (int i = 0; i < p->n_paths; i++) {
        platform_path_t *s = &p->paths[i];
        if (strcmp(s->iface, ifname) != 0) continue;
        if (s->removed) continue; /* removed through the control API */
        if (!path_readd_candidate(s->fd >= 0, s->recover_failures,
                                  PATH_RECOVER_FAILURE_LIMIT, s->handle, pinfo, n))
            continue;

        /* No route: the challenge would vanish into the assume-on-link
         * blackhole (see iface_has_route_to_server); the timer retries. */
        if (iface_has_route_to_server(ifname, &p->server_addr) == 0) return 0;

        netmon_platform_pre_readd(p, ifname);

        if (readd_open_socket(p, s, ifname) < 0) return 0;

        void *tctx = netmon_platform_transport_create(p, s->fd, ifname);
        if (!tctx) {
            platform_path_close_socket(s);
            return 0;
        }

        mqvpn_add_path_outcome_t outcome = MQVPN_ADD_PATH_OK;
        mqvpn_path_handle_t new_h =
            recovery_register_with_lib(p, s, tctx, ifname, &outcome);
        if (new_h < 0) {
            mqvpn_bind_posix_path_free(tctx); /* add failed: still ours */
            platform_path_close_socket(s);
            return 0;
        }

        if (outcome != MQVPN_ADD_PATH_OK) {
            recovery_rollback(p, s, outcome);
            return 0;
        }

        /* Without a read event the path would have no RX: give it back. */
        if (platform_path_arm(s) < 0) {
            LOG_WRN("%s: read event setup failed on %s; path rolled back", netmon_log_tag,
                    ifname);
            mqvpn_client_remove_path(p->client, s->handle);
            release_transport(p, s);
            s->recover_failures++;
            return 0;
        }

        s->recover_failures = 0; /* success resets the budget */
        LOG_INF("%s: path %s re-added (handle=%lld)", netmon_log_tag, ifname,
                (long long)new_h);
        return 1;
    }
    return 0;
}

/* Contract in netmon_common.h. */
void
netmon_on_addr_removed(platform_ctx_t *p, const char *ifname, sa_family_t af)
{
    /* Cheap match first: container/veth churn sends many unrelated DELADDRs. */
    int tracked = 0;
    for (int i = 0; i < p->n_paths; i++) {
        if (strcmp(p->paths[i].iface, ifname) == 0) {
            tracked = 1;
            break;
        }
    }
    if (!tracked) return;

    if (!netmon_iface_is_up_and_running(ifname)) return; /* link event owns the drop */
    if (netmon_iface_has_usable_ip(ifname, af) != 0) return;
    netmon_drop_paths_by_ifname(p, ifname, MQVPN_PLATFORM_REASON_ADDR_REMOVED);
}

/* Every RECOVER_INTERVAL_SEC: re-add the slots path_readd_candidate()
 * accepts once their interface is up, and retry reactivating CLOSED slots
 * that still own a socket. Holds no lifecycle state: it reads the library's
 * path list each time; recover_failures only bounds retries.
 *
 * Needed because carrier restore is a single link event: if the re-add it
 * triggers fails (no route yet, old slot not drained), nothing retries, and
 * the library's retry timer does not service CLOSED_DROPPED. */
void
recover_dropped_paths_cb(evutil_socket_t fd, short what, void *arg)
{
    (void)fd;
    (void)what;
    platform_ctx_t *p = (platform_ctx_t *)arg;

    /* Darwin's resync may drop paths; it must land before the scan below. */
    int pre_scan_dropped = netmon_platform_pre_scan(p);

    mqvpn_path_info_t pinfo[MQVPN_MAX_PATHS];

    pinfo[0].struct_size = sizeof(pinfo[0]); /* array stride */
    int n = 0;
    if (mqvpn_client_get_paths(p->client, pinfo, MQVPN_MAX_PATHS, &n) != MQVPN_OK) {
        /* Send the PATH_ABANDONs the pre-scan may have queued. */
        if (pre_scan_dropped) {
            mqvpn_client_tick(p->client);
            schedule_next_tick(p);
        }
        goto rearm;
    }

    for (int i = 0; i < p->n_paths; i++) {
        platform_path_t *s = &p->paths[i];
        if (s->removed) continue; /* removed through the control API */
        if (s->recover_failures >= PATH_RECOVER_FAILURE_LIMIT) continue;
        if (s->fd >= 0) {
            /* A CLOSED slot with a socket is normally reactivated by an
             * address or link event, but a new route emits neither and the
             * route gate may have eaten the event, so retry here too. */
            for (int j = 0; j < n; j++) {
                if (pinfo[j].handle == s->handle &&
                    pinfo[j].status == MQVPN_PATH_CLOSED) {
                    const char *rifname = s->iface;
                    /* route gate runs inside netmon_try_reactivate_by_ifname */
                    if (netmon_iface_is_up_and_running(rifname) &&
                        netmon_iface_has_usable_ip(rifname, p->server_addr.ss_family) ==
                            1)
                        netmon_try_reactivate_by_ifname(p, rifname);
                    break;
                }
            }
            continue;
        }

        if (!path_readd_candidate(0, s->recover_failures, PATH_RECOVER_FAILURE_LIMIT,
                                  s->handle, pinfo, n))
            continue;

        const char *ifname = s->iface;
        if (!netmon_iface_is_up_and_running(ifname)) continue;
        if (netmon_iface_has_usable_ip(ifname, p->server_addr.ss_family) != 1) continue;
        if (iface_has_route_to_server(ifname, &p->server_addr) == 0) {
            /* First block, then every 10th (about 30 s). e2e marker:
             * run_route_gate_test.sh and run_readd_recycled_slot_test.sh
             * need the first block's line (Linux "netlink:" rendering). */
            if (s->route_gate_blocked++ % 10 == 0)
                LOG_WRN("%s: %s has a usable address but no route to "
                        "the server — re-add deferred until a route appears",
                        netmon_log_tag, ifname);
            continue;
        }
        s->route_gate_blocked = 0;

        /* Only failures after add_path() returned a handle count toward the
         * limit (recovery_rollback, a failed read-event arm); earlier exits
         * never exhaust it. */
        if (netmon_try_readd_removed_path(p, ifname))
            LOG_INF("%s: timer re-added path %s after carrier-up failure", netmon_log_tag,
                    ifname);
    }

    /* A re-add queues a PATH_CHALLENGE: tick now, as on_socket_read does. */
    mqvpn_client_tick(p->client);
    schedule_next_tick(p);

rearm:
    if (p->ev_recover) {
        struct timeval tv = {.tv_sec = RECOVER_INTERVAL_SEC};
        event_add(p->ev_recover, &tv);
    }
}

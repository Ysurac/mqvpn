// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2026 mp0rta and mqvpn contributors

/*
 * route_mon.c — PF_ROUTE link/address monitor (Darwin Layer A)
 *
 * The PF_ROUTE side: RTM_* parsing, the SIOCGIFMEDIA carrier probe, the
 * timer-driven resync (xnu's routing socket has no overflow signal), the
 * scoped route probes, and the adapters netmon_common.c calls. The drop /
 * reactivate / re-add decisions live in netmon_common.c.
 */

#ifdef __APPLE__

#  include "platform_internal.h"
#  include "route_mon.h"
#  include "netmon_common.h"
#  include "log.h"
#  include "mqvpn_bind_posix.h"
#  include "compat/socket_compat.h"

#  include <stdio.h>
#  include <stdint.h> /* uint32_t for ROUTE_SA_ROUNDUP, uint8_t for sa_len */
#  include <stddef.h> /* offsetof for the sockaddr_dl name clamp */
#  include <stdlib.h>
#  include <string.h>
#  include <unistd.h>
#  include <errno.h>
#  include <fcntl.h>
#  include <sys/socket.h>
#  include <sys/time.h> /* struct timeval for the probe's SO_RCVTIMEO */
#  include <sys/ioctl.h>
#  include <sys/sockio.h> /* SIOCGIFFLAGS lives here on Darwin */
#  include <net/if.h>
#  include <net/if_dl.h>
#  include <net/if_media.h> /* IFM_AVALID / IFM_ACTIVE for the carrier probe */
#  include <net/route.h>
/* struct if_data (inside if_msghdr); net/if.h usually pulls it in. */
#  include <net/if_var.h>
#  include <ifaddrs.h>
#  include <netinet/in.h>

/* ================================================================
 *  Platform adapters for the shared monitor core (netmon_common.h)
 * ================================================================ */

const char *const netmon_log_tag = "routemon";

/* IP_BOUND_IF / IPV6_BOUND_IF pin by index, per family. Applied after
 * bind(), as in client_session_start. */
int
netmon_platform_pin_socket(int fd, const char *ifname, sa_family_t af)
{
    return darwin_pin_socket_to_iface(fd, ifname, af);
}

/* The same ctx the startup loop builds (platform_darwin.c): the POSIX bind
 * with the library-default buffers; udp_gso/udp_gro are Linux-only and stay
 * 0. The ctx is caller-owned until add_path succeeds. */
void *
netmon_platform_transport_create(platform_ctx_t *p, int fd, const char *ifname)
{
    (void)p;
    mqvpn_bind_posix_opts_t bopts = {0};
    bopts.struct_size = sizeof(bopts);
    bopts.socket_buf_bytes = 0;
    snprintf(bopts.tag, sizeof(bopts.tag), "%s", ifname);
    void *ctx = NULL;
    if (mqvpn_bind_posix_path_new(fd, &bopts, &ctx) != MQVPN_OK) {
        LOG_WRN("%s: transport setup for re-add %s failed", netmon_log_tag, ifname);
        return NULL;
    }
    return ctx;
}

/* The flap that dropped this path also flushed its scoped server pin:
 * restore it before the first PATH_CHALLENGE, or that fails with
 * ENETUNREACH (see darwin_scoped_server_pin). Best effort: xquic's
 * retransmits cover a failure. */
void
netmon_platform_pre_readd(platform_ctx_t *p, const char *ifname)
{
    if (p->routing_configured) (void)darwin_scoped_server_pin(p, ifname);
}

int
netmon_platform_pre_reactivate(platform_ctx_t *p, platform_path_t *s, const char *ifname)
{
    /* Re-enabling an interface can change its index, and the pin is by
     * index: re-pin, or the fd sends out the wrong interface. On failure
     * skip; the recovery timer retries. */
    sa_family_t af = (sa_family_t)p->server_addr.ss_family;
    if (darwin_pin_socket_to_iface(s->fd, ifname, af) < 0) {
        LOG_WRN("routemon: reactivate %s skipped: iface pin failed", ifname);
        return -1;
    }

    /* As in netmon_platform_pre_readd. */
    if (p->routing_configured) (void)darwin_scoped_server_pin(p, ifname);
    return 0;
}

/* Runs route_resync every RESYNC_EVERY_N_TICKS, before the shared re-add
 * scan: drops must land first, or the scan could reactivate a slot whose
 * carrier is gone (IFF_RUNNING does not track carrier reliably on Darwin).
 * Returns 1 because the resync may have queued PATH_ABANDONs that the
 * engine must send. */
static void route_resync(platform_ctx_t *p); /* defined with the Layer A parsers */

int
netmon_platform_pre_scan(platform_ctx_t *p)
{
    static unsigned int resync_tick;
    if (resync_tick++ % RESYNC_EVERY_N_TICKS == 0) route_resync(p);
    return 1;
}

/* Check whether `ifname`'s link-layer carrier is definitely down.
 *
 * Darwin's if_data has no ifi_link_state field (that is a FreeBSD-ism);
 * SIOCGIFMEDIA is the native carrier signal. IFM_AVALID gates whether
 * IFM_ACTIVE is meaningful — media-less virtual interfaces (utun, ...)
 * and drivers that don't implement media status leave it clear.
 *
 * Returns 1 = carrier definitely down, 0 = present, -1 = unknown. Never
 * drop a path on -1. Per-driver reporting is unverified on hardware. */
static int
iface_carrier_down(const char *ifname)
{
    /* No SOCK_CLOEXEC on Darwin. */
    int s = socket(AF_INET, SOCK_DGRAM, 0);
    if (s < 0) return -1;
    fcntl(s, F_SETFD, FD_CLOEXEC);
    struct ifmediareq ifmr;
    memset(&ifmr, 0, sizeof(ifmr));
    snprintf(ifmr.ifm_name, sizeof(ifmr.ifm_name), "%s", ifname);
    int ret = -1;
    if (ioctl(s, SIOCGIFMEDIA, &ifmr) == 0 && (ifmr.ifm_status & IFM_AVALID))
        ret = (ifmr.ifm_status & IFM_ACTIVE) ? 0 : 1;
    close(s);
    return ret;
}

/* ================================================================
 *  Layer A: PF_ROUTE message parsing + reactor (canon: netlink_mon.c event layer)
 * ================================================================ */

/* xnu aligns routing-socket sockaddrs to 4 bytes (not 8). sa_len 0 still
 * advances 4, so a bad message cannot loop forever. */
#  define ROUTE_SA_ROUNDUP(a) \
      ((a) > 0 ? (1 + (((a) - 1) | (sizeof(uint32_t) - 1))) : sizeof(uint32_t))

/* Walk the sockaddrs after a routing-socket header: bit i of the addrs mask
 * means a sockaddr for RTAX_i follows, in RTAX order (route(4)). Returns
 * the one for `want_idx` if present and wholly inside [addrs, end), else
 * NULL. */
static const struct sockaddr *
route_msg_get_addr(const char *addrs, const char *end, int addrs_mask, int want_idx)
{
    const char *cp = addrs;
    for (int i = 0; i < RTAX_MAX && cp < end; i++) {
        if (!(addrs_mask & (1 << i))) continue;
        if ((size_t)(end - cp) < 2) break; /* not enough room for sa_len/sa_family */
        const struct sockaddr *sa = (const struct sockaddr *)(const void *)cp;
        size_t step = ROUTE_SA_ROUNDUP((int)sa->sa_len);
        if (i == want_idx) return ((size_t)(end - cp) >= (size_t)sa->sa_len) ? sa : NULL;
        cp += step;
    }
    return NULL;
}

/* The RTAX_IFP sockaddr_dl (it carries the interface name), or NULL. */
static const struct sockaddr_dl *
route_msg_get_ifp(const char *addrs, const char *end, int addrs_mask)
{
    const struct sockaddr *sa = route_msg_get_addr(addrs, end, addrs_mask, RTAX_IFP);
    if (!sa || sa->sa_family != AF_LINK) return NULL;
    return (const struct sockaddr_dl *)(const void *)sa;
}

/* Interface name for a routing-socket message: the RTAX_IFP name (still
 * valid after the interface is gone), else if_indextoname(). Darwin has no
 * RTM_IFANNOUNCE, so this is where a vanished interface is noticed: if
 * both fail, drop every tracked slot whose interface no longer exists and
 * return 0. Returns 1 with ifname filled otherwise. */
static int
route_resolve_ifname(platform_ctx_t *p, const struct sockaddr_dl *sdl, unsigned int index,
                     char *ifname, size_t ifname_size)
{
    if (sdl && sdl->sdl_nlen > 0 &&
        sdl->sdl_len >= offsetof(struct sockaddr_dl, sdl_data)) {
        /* sdl_data is not NUL-terminated: clamp by sdl_nlen and sdl_len. */
        size_t avail = sdl->sdl_len - offsetof(struct sockaddr_dl, sdl_data);
        size_t n = sdl->sdl_nlen;
        if (n > avail) n = avail;
        if (n >= ifname_size) n = ifname_size - 1;
        if (n > 0) {
            memcpy(ifname, sdl->sdl_data, n);
            ifname[n] = '\0';
            return 1;
        }
    }
    if (index != 0 && if_indextoname(index, ifname)) return 1;

    for (int i = 0; i < p->n_paths; i++) {
        const char *tracked_ifname = p->paths[i].iface;
        if (tracked_ifname[0] == '\0') continue;
        /* Only ENXIO means gone: if_nametoindex can also fail for resource
         * reasons (ENOMEM), for every slot at once. That xnu reports ENXIO
         * here is unverified on hardware. */
        errno = 0;
        if (if_nametoindex(tracked_ifname) == 0 && errno == ENXIO)
            netmon_drop_paths_by_ifname(p, tracked_ifname,
                                        MQVPN_PLATFORM_REASON_RTM_DELLINK);
    }
    return 0;
}

/* RTM_NEWADDR: an interface gained an IP address.
 * Try re-add first because RTM_DELLINK invalidates the fd; only fall back
 * to reactivate if this slot wasn't fully dropped (fd still valid). */
static void
handle_rtm_newaddr(platform_ctx_t *p, const struct ifa_msghdr *ifam, const char *addrs,
                   const char *addrs_end)
{
    char ifname[IFNAMSIZ];
    const struct sockaddr_dl *sdl = route_msg_get_ifp(addrs, addrs_end, ifam->ifam_addrs);
    if (!route_resolve_ifname(p, sdl, ifam->ifam_index, ifname, sizeof(ifname))) return;

    if (!netmon_try_readd_removed_path(p, ifname))
        netmon_try_reactivate_by_ifname(p, ifname);
}

/* RTM_DELADDR: an address went away while the link stayed up (e.g. DHCP
 * lease expiry). No link event fires and sends black-hole, so drop the path
 * if no usable address of the server's family is left; RTM_NEWADDR re-adds
 * it. netmon_on_addr_removed acts only while the link is up and running,
 * so an admin-down or teardown keeps its own drop reason. */
static void
handle_rtm_deladdr(platform_ctx_t *p, const struct ifa_msghdr *ifam, const char *addrs,
                   const char *addrs_end)
{
    const struct sockaddr *ifa_sa =
        route_msg_get_addr(addrs, addrs_end, ifam->ifam_addrs, RTAX_IFA);
    if (!ifa_sa) return; /* family unknown, can't apply the filter below: skip */
    if (ifa_sa->sa_family != p->server_addr.ss_family) return;

    char ifname[IFNAMSIZ];
    const struct sockaddr_dl *sdl = route_msg_get_ifp(addrs, addrs_end, ifam->ifam_addrs);
    if (!route_resolve_ifname(p, sdl, ifam->ifam_index, ifname, sizeof(ifname))) return;

    netmon_on_addr_removed(p, ifname, ifa_sa->sa_family);
}

/* RTM_IFINFO: admin flags or carrier changed. PF_ROUTE has no
 * RTM_DELLINK (a removed interface is caught in route_resolve_ifname), and
 * the message carries no link state, so carrier is queried with
 * SIOCGIFMEDIA. */
static void
handle_rtm_ifinfo(platform_ctx_t *p, const struct if_msghdr *ifm, const char *addrs,
                  const char *addrs_end)
{
    char ifname[IFNAMSIZ];
    const struct sockaddr_dl *sdl = route_msg_get_ifp(addrs, addrs_end, ifm->ifm_addrs);
    if (!route_resolve_ifname(p, sdl, ifm->ifm_index, ifname, sizeof(ifname))) return;

    int admin_down = !(ifm->ifm_flags & IFF_UP);
    if (admin_down) {
        netmon_drop_paths_by_ifname(p, ifname, MQVPN_PLATFORM_REASON_ADMIN_DOWN);
        return;
    }
    /* Whether xnu sends RTM_IFINFO on a pure carrier change is unverified;
     * if not, route_resync catches it. -1 (e.g. utun) never drops. */
    if (iface_carrier_down(ifname) == 1) {
        netmon_drop_paths_by_ifname(p, ifname, MQVPN_PLATFORM_REASON_CARRIER_LOST);
        return;
    }

    if (!(ifm->ifm_flags & IFF_RUNNING)) return;
    if (netmon_iface_has_usable_ip(ifname, p->server_addr.ss_family) != 1) return;

    /* First: try to re-add paths removed by RTM_DELLINK (dead fd).
     * Otherwise: reactivate degraded/closed paths (fd still valid). */
    if (netmon_try_readd_removed_path(p, ifname)) return;
    netmon_try_reactivate_by_ifname(p, ifname);
}

/* Periodic drop-only resync (see netmon_platform_pre_scan). xnu silently
 * discards routing messages on a full receive buffer, with no error to
 * react to, so missed events are caught here. Per tracked slot, once:
 * interface gone, admin down, carrier down, or no usable address. Re-add
 * is left to the scan that follows. */
static void
route_resync(platform_ctx_t *p)
{
    struct ifaddrs *ifa_list = NULL;
    if (getifaddrs(&ifa_list) < 0) {
        /* Skip this round; the next resync covers it. */
        LOG_WRN("routemon: resync skipped: getifaddrs: %s", strerror(errno));
        return;
    }

    for (int i = 0; i < p->n_paths; i++) {
        const char *ifname = p->paths[i].iface;
        if (ifname[0] == '\0') continue;

        /* Presence + admin state from the one snapshot. */
        int present = 0;
        int admin_down = 0;
        for (struct ifaddrs *ifa = ifa_list; ifa; ifa = ifa->ifa_next) {
            if (strcmp(ifa->ifa_name, ifname) != 0) continue;
            present = 1;
            if (ifa->ifa_addr && ifa->ifa_addr->sa_family == AF_LINK) {
                admin_down = !(ifa->ifa_flags & IFF_UP);
                break; /* one AF_LINK entry per interface */
            }
        }
        if (!present) {
            netmon_drop_paths_by_ifname(p, ifname, MQVPN_PLATFORM_REASON_RTM_DELLINK);
            continue;
        }
        if (admin_down) {
            netmon_drop_paths_by_ifname(p, ifname, MQVPN_PLATFORM_REASON_ADMIN_DOWN);
            continue;
        }
        if (iface_carrier_down(ifname) == 1) {
            netmon_drop_paths_by_ifname(p, ifname, MQVPN_PLATFORM_REASON_CARRIER_LOST);
            continue;
        }
        if (netmon_iface_has_usable_ip(ifname, p->server_addr.ss_family) == 0)
            netmon_drop_paths_by_ifname(p, ifname, MQVPN_PLATFORM_REASON_ADDR_REMOVED);
    }

    freeifaddrs(ifa_list);
}

static void
on_route_event(evutil_socket_t fd, short what, void *arg)
{
    (void)what;
    platform_ctx_t *p = (platform_ctx_t *)arg;
    union {
        struct rt_msghdr rtm;
        char raw[ROUTE_BUF_SIZE];
    } rbuf;

    for (;;) {
        ssize_t len = recv(fd, rbuf.raw, sizeof(rbuf.raw), MSG_DONTWAIT);
        if (len < 0 && errno == EINTR) continue;
        if (len <= 0) {
            if (len < 0 && (errno == EAGAIN || errno == EWOULDBLOCK))
                break; /* drained — the normal exit */
            if (len < 0 && errno == ENOBUFS) {
                /* xnu is not known to report ENOBUFS here; if it ever
                 * does, resync now instead of within ~15 s. */
                LOG_WRN("routemon: ENOBUFS on route socket, running full resync");
                route_resync(p);
                break;
            }
            /* EOF or unexpected errno: should not happen. Throttled, as
             * EV_PERSIST re-fires. */
            static unsigned int recv_err_throttle;
            if (recv_err_throttle++ % 10 == 0)
                LOG_WRN("routemon: route socket recv failed: %s (len=%zd)",
                        len < 0 ? strerror(errno) : "EOF", len);
            break;
        }

        const char *cp = rbuf.raw;
        const char *end = rbuf.raw + len;
        while (cp < end) {
            if ((size_t)(end - cp) < sizeof(struct rt_msghdr)) break; /* truncated tail */
            const struct rt_msghdr *rtm = (const struct rt_msghdr *)(const void *)cp;
            if (rtm->rtm_msglen == 0) break;       /* guard against an infinite loop */
            if (cp + rtm->rtm_msglen > end) break; /* truncated tail */
            if (rtm->rtm_version != RTM_VERSION) {
                cp += rtm->rtm_msglen;
                continue;
            }

            switch (rtm->rtm_type) {
            case RTM_NEWADDR:
            case RTM_DELADDR: {
                if (rtm->rtm_msglen < sizeof(struct ifa_msghdr)) break; /* short: skip */
                const struct ifa_msghdr *ifam =
                    (const struct ifa_msghdr *)(const void *)cp;
                LOG_DBG("routemon: RTM type=%d index=%u", rtm->rtm_type,
                        (unsigned)ifam->ifam_index);
                if (rtm->rtm_type == RTM_NEWADDR)
                    handle_rtm_newaddr(p, ifam, cp + sizeof(*ifam), cp + rtm->rtm_msglen);
                else
                    handle_rtm_deladdr(p, ifam, cp + sizeof(*ifam), cp + rtm->rtm_msglen);
                break;
            }
            case RTM_IFINFO: {
                if (rtm->rtm_msglen < sizeof(struct if_msghdr)) break; /* short: skip */
                const struct if_msghdr *ifm = (const struct if_msghdr *)(const void *)cp;
                LOG_DBG("routemon: RTM type=%d index=%u", rtm->rtm_type,
                        (unsigned)ifm->ifm_index);
                handle_rtm_ifinfo(p, ifm, cp + sizeof(*ifm), cp + rtm->rtm_msglen);
                break;
            }
            default: break;
            }
            cp += rtm->rtm_msglen;
        }
    }

    /* The handlers may have queued frames (PATH_CHALLENGE): drive the
     * engine now rather than at an unrelated timer. */
    mqvpn_client_tick(p->client);
    schedule_next_tick(p);
}

int
setup_route_socket(platform_ctx_t *p)
{
    p->rt_fd = socket(PF_ROUTE, SOCK_RAW, 0);
    if (p->rt_fd < 0) {
        LOG_WRN("routemon: socket failed: %s (path recovery via timer only)",
                strerror(errno));
        return -1;
    }
    fcntl(p->rt_fd, F_SETFD, FD_CLOEXEC);

    /* Fewer lost messages in a flap storm; route_resync catches the rest. */
    int bufsize = 256 * 1024;
    if (setsockopt(p->rt_fd, SOL_SOCKET, SO_RCVBUF, &bufsize, sizeof(bufsize)) < 0)
        LOG_WRN("routemon: SO_RCVBUF failed: %s (overflow mitigation weakened)",
                strerror(errno));

    if (mqvpn_socket_set_nonblock(p->rt_fd) < 0) {
        LOG_WRN("routemon: fcntl failed: %s (path recovery via timer only)",
                strerror(errno));
        close(p->rt_fd);
        p->rt_fd = -1;
        return -1;
    }

    /* PF_ROUTE delivers every RTM_* to every reader: nothing to subscribe. */
    p->ev_route = event_new(p->eb, p->rt_fd, EV_READ | EV_PERSIST, on_route_event, p);
    if (!p->ev_route) {
        LOG_WRN("routemon: event_new failed (OOM?)");
        close(p->rt_fd);
        p->rt_fd = -1;
        return -1;
    }
    event_add(p->ev_route, NULL);
    LOG_INF("routemon: path recovery accelerator active");
    return 0;
}

/* One scoped RTM_GET (RTF_IFSCOPE + rtm_index): is there a route to `dst`
 * via `ifindex`? An unscoped lookup would answer for whatever interface
 * the kernel picks, not this one. Returns 1 = route, 0 = definitely none,
 * -1 = probe failed (callers fail open).
 *
 * want_default: add an all-zero RTA_NETMASK for a network lookup that
 * matches the scoped default route; a host lookup of 0.0.0.0 matches
 * nothing. Same message as `route -nv get -ifscope <if> default`. */
static int
darwin_scoped_route_probe(unsigned int ifindex, const struct sockaddr_storage *dst,
                          int want_default)
{
    /* Own socket: the reply must not mix with on_route_event's stream. */
    int fd = socket(PF_ROUTE, SOCK_RAW, 0);
    if (fd < 0) return -1;
    fcntl(fd, F_SETFD, FD_CLOEXEC);

    /* xnu can drop the reply silently: bound the wait (timeout = -1). */
    struct timeval rcv_to = {0, 200000};
    (void)setsockopt(fd, SOL_SOCKET, SO_RCVTIMEO, &rcv_to, sizeof(rcv_to));

    struct {
        struct rt_msghdr rtm;
        char space[512];
    } req;
    memset(&req, 0, sizeof(req));

    socklen_t salen = (dst->ss_family == AF_INET6) ? sizeof(struct sockaddr_in6)
                                                   : sizeof(struct sockaddr_in);
    memcpy(req.space, dst, salen);
    /* The resolver's literal-IP fast paths may leave ss_len zero; the
     * routing socket walks appended sockaddrs by sa_len, so set it. */
    ((struct sockaddr *)(void *)req.space)->sa_len = (uint8_t)salen;

    /* Non-atomic: the run loop is single-threaded. */
    static unsigned int seq_counter = 0;
    int seq = (int)++seq_counter;
    pid_t pid = getpid();

    size_t msglen = sizeof(struct rt_msghdr) + ROUTE_SA_ROUNDUP((int)salen);
    int addrs = RTA_DST;
    if (want_default) {
        /* All-zero netmask after DST (zeroed by the memset). */
        struct sockaddr *nm =
            (struct sockaddr *)(void *)(req.space + ROUTE_SA_ROUNDUP((int)salen));
        nm->sa_len = (uint8_t)salen;
        nm->sa_family = dst->ss_family;
        addrs |= RTA_NETMASK;
        msglen += ROUTE_SA_ROUNDUP((int)salen);
    }

    req.rtm.rtm_msglen = (u_short)msglen;
    req.rtm.rtm_version = RTM_VERSION;
    req.rtm.rtm_type = RTM_GET;
    req.rtm.rtm_addrs = addrs;
    req.rtm.rtm_flags = RTF_UP | RTF_IFSCOPE;
    req.rtm.rtm_index = (unsigned short)ifindex;
    req.rtm.rtm_pid = pid;
    req.rtm.rtm_seq = seq;

    ssize_t wn = write(fd, &req, req.rtm.rtm_msglen);
    if (wn < 0) {
        int err = errno;
        close(fd);
        /* "No route" usually comes back as the write() errno. */
        if (err == ESRCH || err == ENETUNREACH || err == EHOSTUNREACH) return 0;
        LOG_DBG("routemon: RTM_GET write errno=%d — treating as unknown "
                "(fail open)",
                err);
        return -1;
    }
    if (wn != (ssize_t)req.rtm.rtm_msglen) {
        /* Short write: errno is stale, so fail open. */
        close(fd);
        return -1;
    }

    int ret = -1;
    union {
        struct rt_msghdr rtm;
        char raw[ROUTE_BUF_SIZE];
    } rbuf;
    /* The socket also sees other processes' messages: match type+pid+seq,
     * a bounded number of times. A timeout leaves ret == -1. */
    for (int i = 0; i < 8; i++) {
        ssize_t len = read(fd, rbuf.raw, sizeof(rbuf.raw));
        if (len < (ssize_t)sizeof(struct rt_msghdr)) break;
        const struct rt_msghdr *rtm = &rbuf.rtm;
        if (rtm->rtm_type != RTM_GET) continue;
        if (rtm->rtm_pid != pid || rtm->rtm_seq != seq) continue;
        if (rtm->rtm_errno == 0) {
            ret = 1;
        } else if (rtm->rtm_errno == ESRCH || rtm->rtm_errno == ENETUNREACH ||
                   rtm->rtm_errno == EHOSTUNREACH) {
            ret = 0;
        } else {
            LOG_DBG("routemon: RTM_GET rtm_errno=%d — treating as unknown "
                    "(fail open)",
                    rtm->rtm_errno);
        }
        break;
    }
    close(fd);
    return ret;
}

/* Route gate for netmon_common.c's re-add / reactivate. Returns 1 = this
 * iface can reach the server, 0 = definitely not, -1 = probe failed
 * (callers fail open, so recovery is never blocked by a broken probe). */
int
iface_has_route_to_server(const char *ifname, const struct sockaddr_storage *server)
{
    unsigned int ifindex = if_nametoindex(ifname);
    if (ifindex == 0) return 0; /* iface gone: definitely unusable */

    int r = darwin_scoped_route_probe(ifindex, server, 0);
    if (r != 0) return r; /* 1 = route to server exists; -1 = probe failed (fail open) */

    /* The server /32 is pinned to one gateway, so a scoped lookup of the
     * server via any other interface says ESRCH. A path socket bound to
     * this interface uses its own default route, so accept a scoped
     * default instead (verified on macOS 26, Wi-Fi + USB tether). */
    struct sockaddr_storage any;
    memset(&any, 0, sizeof(any));
    any.ss_family = server->ss_family;
    return (darwin_scoped_route_probe(ifindex, &any, 1) == 1) ? 1 : 0;
}

#endif /* __APPLE__ */

// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2026 mp0rta and mqvpn contributors

/*
 * route_check.c — RTM_GETROUTE probes, one netlink round trip each.
 *
 * iface_has_route_to_server(): FIB-level "does this iface have a route to
 * the server" probe, used by the path re-add / reactivate gates.
 *
 * RTM_F_FIB_MATCH, not a plain lookup: an oif-bound lookup (path sockets use
 * SO_BINDTODEVICE) with no FIB match falls back to "assume on link"
 * (net/ipv4/route.c), so it succeeds and the packet is ARP-blackholed. The
 * fibmatch query fails (ENETUNREACH/EHOSTUNREACH) exactly when no real route
 * exists through the interface.
 *
 * Returns 1 = route exists, 0 = no route via this iface, -1 = the query
 * failed (socket error, kernel < 4.13). Callers treat -1 as a pass, so a
 * probe that cannot run never blocks path recovery.
 *
 * route_dst_is_local(): would a packet to dst be delivered to this host
 * (the route the kernel picks is of type local)? That covers every
 * address on any interface, secondary ones included, and AnyIP "local"
 * routes, and follows address changes at once. The server's
 * egress_dst_is_local answer. Returns 1 / 0, or -1 when it cannot tell
 * (the server then refuses the destination).
 */

/* Not platform_internal.h: it pulls <event2/event.h>, and the unit test target
 * has no libevent include path. */
#include "log.h"

#include <errno.h>
#include <stdint.h>
#include <string.h>
#include <unistd.h>
#include <net/if.h>
#include <netinet/in.h>
#include <sys/socket.h>
#include <linux/netlink.h>
#include <linux/rtnetlink.h>

int iface_has_route_to_server(const char *ifname, const struct sockaddr_storage *server);
int route_dst_is_local(const struct sockaddr_storage *dst);
int route_local_answer(int r, unsigned char rtm_type, int err);

/* One RTM_GETROUTE for dst (oif 0: any). The kernel answers inside send(),
 * so the reply is read with MSG_DONTWAIT and never waited for. Returns 1
 * with the route type in *rtm_type, 0 with the kernel's errno in *err, or
 * -1 if the query itself failed (socket, ENOBUFS, no or short reply), with
 * the local errno in *err (EBADMSG for a reply it could not read).
 * Limit: only RTA_DST (and RTA_OIF) is sent, so policy rules keyed on
 * protocol, port or mark, an OUTPUT-chain DNAT, or a VRF can route the real
 * TCP connect() differently from this answer. */
static int
getroute(const struct sockaddr_storage *dst, unsigned int oif, unsigned int rtm_flags,
         unsigned char *rtm_type, int *err)
{
    int fd = socket(AF_NETLINK, SOCK_RAW | SOCK_CLOEXEC, NETLINK_ROUTE);
    if (fd < 0) {
        *err = errno;
        return -1;
    }

    struct {
        struct nlmsghdr nh;
        struct rtmsg rt;
        char attrs[64];
    } req;
    memset(&req, 0, sizeof(req));
    req.nh.nlmsg_len = NLMSG_LENGTH(sizeof(struct rtmsg));
    req.nh.nlmsg_type = RTM_GETROUTE;
    req.nh.nlmsg_flags = NLM_F_REQUEST;
    req.rt.rtm_family = dst->ss_family;
    req.rt.rtm_flags = rtm_flags;

    struct rtattr *rta = (struct rtattr *)((char *)&req + NLMSG_ALIGN(req.nh.nlmsg_len));
    rta->rta_type = RTA_DST;
    if (dst->ss_family == AF_INET6) {
        const struct sockaddr_in6 *s6 = (const struct sockaddr_in6 *)dst;
        rta->rta_len = RTA_LENGTH(sizeof(s6->sin6_addr));
        memcpy(RTA_DATA(rta), &s6->sin6_addr, sizeof(s6->sin6_addr));
        req.rt.rtm_dst_len = 128;
    } else {
        const struct sockaddr_in *s4 = (const struct sockaddr_in *)dst;
        rta->rta_len = RTA_LENGTH(sizeof(s4->sin_addr));
        memcpy(RTA_DATA(rta), &s4->sin_addr, sizeof(s4->sin_addr));
        req.rt.rtm_dst_len = 32;
    }
    req.nh.nlmsg_len = NLMSG_ALIGN(req.nh.nlmsg_len) + RTA_ALIGN(rta->rta_len);

    if (oif) {
        rta = (struct rtattr *)((char *)&req + NLMSG_ALIGN(req.nh.nlmsg_len));
        rta->rta_type = RTA_OIF;
        rta->rta_len = RTA_LENGTH(sizeof(uint32_t));
        memcpy(RTA_DATA(rta), &oif, sizeof(uint32_t));
        req.nh.nlmsg_len = NLMSG_ALIGN(req.nh.nlmsg_len) + RTA_ALIGN(rta->rta_len);
    }

    int ret = -1;
    *err = EBADMSG;
    ssize_t sent = send(fd, &req, req.nh.nlmsg_len, 0);
    if (sent < 0) {
        *err = errno;
    } else if (sent == (ssize_t)req.nh.nlmsg_len) {
        char buf[4096];
        ssize_t len = recv(fd, buf, sizeof(buf), MSG_DONTWAIT);
        const struct nlmsghdr *nh = (const struct nlmsghdr *)buf;
        if (len < 0) *err = errno;
        if (len > 0 && NLMSG_OK(nh, len)) {
            if (nh->nlmsg_type == RTM_NEWROUTE &&
                nh->nlmsg_len >= NLMSG_LENGTH(sizeof(struct rtmsg))) {
                *rtm_type = ((const struct rtmsg *)NLMSG_DATA(nh))->rtm_type;
                ret = 1;
            } else if (nh->nlmsg_type == NLMSG_ERROR &&
                       nh->nlmsg_len >= NLMSG_LENGTH(sizeof(struct nlmsgerr))) {
                *err = -((const struct nlmsgerr *)NLMSG_DATA(nh))->error;
                ret = 0;
            }
        }
    }
    close(fd);
    return ret;
}

/* The kernel's "no route" answers. */
static int
no_route(int err)
{
    return err == ENETUNREACH || err == EHOSTUNREACH || err == ESRCH;
}

int
iface_has_route_to_server(const char *ifname, const struct sockaddr_storage *server)
{
    unsigned int ifindex = if_nametoindex(ifname);
    if (ifindex == 0) return 0; /* iface gone: definitely unusable */

    unsigned char type;
    int err = 0;
    int r = getroute(server, ifindex, RTM_F_FIB_MATCH, &type, &err);
    if (r == 1) return 1;
    if (r == 0) {
        if (no_route(err)) return 0;
        LOG_DBG("route_check: RTM_GETROUTE(fibmatch) errno=%d "
                "— treating as unknown (fail open)",
                err);
    }
    return -1;
}

/* route_dst_is_local's answer for one getroute() result; on its own so the
 * no-route case is testable on a host that has a default route. */
int
route_local_answer(int r, unsigned char rtm_type, int err)
{
    if (r == 1) return rtm_type == RTN_LOCAL;
    if (r == 0 && no_route(err)) return 0; /* not delivered anywhere, so not here */
    return -1;
}

int
route_dst_is_local(const struct sockaddr_storage *dst)
{
    unsigned char type = 0;
    int err = 0;
    int r = getroute(dst, 0, 0, &type, &err);
    int answer = route_local_answer(r, type, err);
    /* Debug only: this runs once per connect-tcp request. */
    if (answer < 0)
        LOG_DBG("route_check: RTM_GETROUTE %s (errno=%d) — cannot tell whether "
                "the egress destination is local; it is refused",
                r < 0 ? "failed" : "returned an error", err);
    return answer;
}

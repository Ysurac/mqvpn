// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2026 mp0rta and mqvpn contributors

/* Server side of connect-tcp (`:protocol == "mqvpn-tcp"`): auth, the egress
 * ACL, non-blocking connect() with a timeout, the response status, the
 * relay, and teardown that runs exactly once (see svr_tcp_egress_abort). */

#include "hybrid/tcp_egress.h"

#include "compat/socket_compat.h"

#include <arpa/inet.h>
#include <assert.h>
#include <errno.h>
#include <ifaddrs.h>
#include <netinet/in.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <unistd.h>

/* Compile-time test hooks for the two xquic sends that can run the engine
 * (and so re-enter this file) when called outside an engine callback.
 * tests/test_tcp_egress.c #include's this file with its own definitions to
 * inject a re-entrant teardown; production expands to the real calls. */
#ifndef MQVPN_TCP_EGRESS_H3_SEND_HEADERS
#  define MQVPN_TCP_EGRESS_H3_SEND_HEADERS(req, hdrs, fin) \
      xqc_h3_request_send_headers((req), (hdrs), (fin))
#endif
#ifndef MQVPN_TCP_EGRESS_H3_SEND_BODY
#  define MQVPN_TCP_EGRESS_H3_SEND_BODY(req, data, len, fin) \
      xqc_h3_request_send_body((req), (data), (len), (fin))
#endif

/* "/.well-known/mqvpn/tcp/" — byte-for-byte the prefix mqvpn_client.c's
 * connect-tcp request builder emits (snprintf("/.well-known/mqvpn/tcp/"
 * "%u.%u.%u.%u/%u/", ...)). */
#define TCP_EGRESS_PATH_PREFIX     "/.well-known/mqvpn/tcp/"
#define TCP_EGRESS_PATH_PREFIX_LEN (sizeof(TCP_EGRESS_PATH_PREFIX) - 1)

/* Relay chunk for both directions, and the size of each stash buffer.
 * It also sets send batching: each send_body of a chunk ends in a short
 * packet that a GSO run cannot span. Outer-UDP batching factor measured
 * downlink, netns, 8 flows:
 *
 *     chunk    outer-UDP batching factor
 *      4096    3.40
 *      8192   19.64
 *     16384   20.75      <- here
 *     32768   22.58
 *
 * Only 4096 is bad; above it something else (pacing, cwnd) limits. 8192 has
 * 5x the run-to-run spread; 32768 gains ~9% for twice the memory. Re-tune
 * with benchmarks/bench_stream_gso.sh (IPERF_EXTRA=-R).
 * Up to three chunk buffers can be on the stack at once (see the assert). */
#define TCP_EGRESS_RELAY_CHUNK 16384

/* Nesting: relay_ready -> drain_body -> on_relay_error's flush -> engine ->
 * drain_body of another flow; the engine's re-entrancy guard stops it
 * there. Keep 3 chunks within 3/8 of a 128 KiB musl thread stack, in case
 * the relay ever moves off the main thread. A coarse guard. */
_Static_assert(3 * TCP_EGRESS_RELAY_CHUNK <= 48 * 1024,
               "relay chunk frames must stay within a small-thread stack budget");

/* The budget is reasoned about in whole chunks (tcp_egress.h). */
_Static_assert(TCP_EGRESS_RELAY_BUDGET >= TCP_EGRESS_RELAY_CHUNK &&
                   TCP_EGRESS_RELAY_BUDGET % TCP_EGRESS_RELAY_CHUNK == 0,
               "relay budget must be a whole number of relay chunks");

/* Most request body a flow may receive while CONNECTING (before the
 * egress connect() completes and the 200 goes out). The client's TCP lane
 * buffers uplink bytes locally until it sees the 2xx (tcp_lane_uplink.c,
 * PENDING_STREAM), so a conforming client sends nothing here; the bound
 * exists because the body has nowhere to go yet and xquic does not stop
 * accepting it (see svr_tcp_egress_discard_body). Body received in this
 * state is held in the downlink stash and relayed first once connected; a
 * flow that exceeds the bound is reset. Same magnitude as the client's
 * pre-2xx high-water (MQVPN_TCP_LANE_BP_HIGH_WATER, 256 KiB). */
#define TCP_EGRESS_CONNECTING_BODY_CAP (256 * 1024)
_Static_assert(TCP_EGRESS_CONNECTING_BODY_CAP >= TCP_EGRESS_RELAY_CHUNK,
               "the CONNECTING hold buffer doubles as the downlink stash");

int
svr_tcp_egress_parse_path(const char *path, size_t path_len, char *out_host,
                          size_t out_host_cap, uint16_t *out_port)
{
    if (!path || !out_host || !out_port || out_host_cap == 0) return -1;
    if (path_len <= TCP_EGRESS_PATH_PREFIX_LEN) return -1;
    if (memcmp(path, TCP_EGRESS_PATH_PREFIX, TCP_EGRESS_PATH_PREFIX_LEN) != 0) return -1;

    const char *p = path + TCP_EGRESS_PATH_PREFIX_LEN;
    const char *end = path + path_len;

    /* Host: up to the next '/'; rejected, not truncated, if too long. */
    const void *slash1_v = memchr(p, '/', (size_t)(end - p));
    if (!slash1_v) return -1;
    const char *slash1 = (const char *)slash1_v;
    size_t host_len = (size_t)(slash1 - p);
    if (host_len == 0 || host_len >= out_host_cap) return -1;
    memcpy(out_host, p, host_len);
    out_host[host_len] = '\0';

    /* Port: digits, then one '/' that must be the last byte. slash1 < end,
     * so port_start <= end. */
    const char *port_start = slash1 + 1;
    const void *slash2_v = memchr(port_start, '/', (size_t)(end - port_start));
    if (!slash2_v) return -1;
    const char *slash2 = (const char *)slash2_v;
    if (slash2 + 1 != end) return -1;

    size_t port_len = (size_t)(slash2 - port_start);
    if (port_len == 0 || port_len > 5) return -1;

    uint32_t port = 0;
    for (size_t i = 0; i < port_len; i++) {
        char c = port_start[i];
        if (c < '0' || c > '9') return -1;
        port = port * 10 + (uint32_t)(c - '0');
        if (port > 65535) return -1;
    }
    if (port < 1) return -1;

    *out_port = (uint16_t)port;
    return 0;
}

/* Built-in IPv4 deny set; only egress_allow opens it (precedence in
 * svr_tcp_egress_acl_decide's doc). */
static const mqvpn_cidr_entry_t DEFAULT_DENY_V4[] = {
    /* On Linux connect() to 0.0.0.0 reaches localhost (RFC 1122 §3.2.1.3). */
    {4, 8, {0}},         /* this-network 0.0.0.0/8 */
    {4, 8, {127}},       /* loopback 127.0.0.0/8 */
    {4, 8, {10}},        /* rfc1918 10.0.0.0/8 */
    {4, 12, {172, 16}},  /* rfc1918 172.16.0.0/12 */
    {4, 16, {192, 168}}, /* rfc1918 192.168.0.0/16 */
    {4, 16, {169, 254}}, /* link-local 169.254.0.0/16 */
    {4, 10, {100, 64}},  /* cgnat 100.64.0.0/10 */
    {4, 4, {224}},       /* multicast 224.0.0.0/4 */
    /* Covers broadcast too; that row stays for clarity. */
    {4, 4, {240}},                 /* reserved 240.0.0.0/4 */
    {4, 32, {255, 255, 255, 255}}, /* broadcast 255.255.255.255/32 */
};

/* Built-in IPv6 deny set, as DEFAULT_DENY_V4. */
static const mqvpn_cidr_entry_t DEFAULT_DENY_V6[] = {
    {6, 128, {[15] = 1}},  /* loopback ::1/128 */
    {6, 10, {0xfe, 0x80}}, /* link-local fe80::/10 */
    /* ULA fc00::/7: both fc00::/8 and fd00::/8 (RFC 4193). */
    {6, 7, {0xfc}},
    {6, 8, {0xff}}, /* multicast ff00::/8 */
    {6, 128, {0}},  /* unspecified ::/128 */
    /* v4-mapped ::ffff:0:0/96: the v4 rows never see these. EgressAllow
     * (e.g. ::/0) can open it; IPV6_V6ONLY in svr_tcp_egress_start_connect
     * then still stops the connect reaching IPv4. */
    {6, 96, {[10] = 0xff, [11] = 0xff}},
    /* Teredo 2001::/32 (RFC 4380): tunnels to an IPv4 relay/peer whose
     * address is only recoverable obfuscated from the suffix — no sane
     * connect-tcp target, so blocked outright rather than decoded. */
    {6, 32, {0x20, 0x01}},
    /* NAT64 local-use 64:ff9b:1::/48 (RFC 8215): the embedded IPv4
     * position depends on an operator-chosen prefix length, so it cannot
     * be checked against DEFAULT_DENY_V4 — blocked outright. The
     * well-known 64:ff9b::/96 and 6to4 2002::/16 carry the IPv4 address
     * at a fixed position and are checked through it instead
     * (svr_tcp_egress_embedded_v4). */
    {6, 48, {0x00, 0x64, 0xff, 0x9b, 0x00, 0x01}},
};

/* IPv6 forms that carry an IPv4 destination at a fixed position and reach
 * it through a translator or relay: the NAT64 well-known prefix
 * 64:ff9b::/96 (RFC 6052, address in the last 32 bits) and 6to4
 * 2002::/16 (RFC 3056, address in bits 16..47). Evaluating only the IPv6
 * form would let e.g. 64:ff9b::7f00:1 or 2002:7f00:1:: reach 127.0.0.1 on a
 * server with such a translator on its path. Returns 1 and fills `v4` (4
 * bytes, network order) for those forms, 0 otherwise. */
static int
svr_tcp_egress_embedded_v4(const uint8_t addr[16], uint8_t v4[4])
{
    static const uint8_t nat64_wkp[12] = {0x00, 0x64, 0xff, 0x9b};
    if (memcmp(addr, nat64_wkp, sizeof(nat64_wkp)) == 0) {
        memcpy(v4, addr + 12, 4);
        return 1;
    }
    if (addr[0] == 0x20 && addr[1] == 0x02) {
        memcpy(v4, addr + 2, 4);
        return 1;
    }
    return 0;
}

/* ── The server's own addresses ──
 *
 * A destination equal to one of the server's own interface addresses
 * reaches services listening on the server itself (its control API bound
 * to a public address, an admin panel, ...) — the classic SSRF target that
 * the private-range table cannot catch for a public address. Such targets
 * are denied unless an EgressAllow entry covers them. The list comes from
 * getifaddrs(), cached process-wide and refreshed at most every
 * TCP_EGRESS_LOCAL_ADDR_REFRESH_US on lookup, so an address added later
 * (DHCP renew, a new IPv6 prefix) is picked up within that window. If
 * getifaddrs() fails the previous list is kept. */
#define TCP_EGRESS_LOCAL_ADDR_MAX        256
#define TCP_EGRESS_LOCAL_ADDR_REFRESH_US (30ULL * 1000000ULL)

typedef struct {
    uint8_t family; /* 4 or 6 */
    uint8_t addr[16];
} svr_tcp_egress_local_addr_t;

static svr_tcp_egress_local_addr_t s_local_addrs[TCP_EGRESS_LOCAL_ADDR_MAX];
static int s_n_local_addrs;
static int s_local_addrs_loaded;
static uint64_t s_local_addrs_at_us;

static void
svr_tcp_egress_local_addrs_refresh(uint64_t now_us)
{
    struct ifaddrs *ifa_list = NULL;
    s_local_addrs_at_us = now_us;
    s_local_addrs_loaded = 1;
    if (getifaddrs(&ifa_list) != 0) return; /* keep the previous list */
    int n = 0;
    for (struct ifaddrs *ifa = ifa_list; ifa && n < TCP_EGRESS_LOCAL_ADDR_MAX;
         ifa = ifa->ifa_next) {
        if (!ifa->ifa_addr) continue;
        if (ifa->ifa_addr->sa_family == AF_INET) {
            const struct sockaddr_in *sin = (const struct sockaddr_in *)ifa->ifa_addr;
            memset(&s_local_addrs[n], 0, sizeof(s_local_addrs[n]));
            s_local_addrs[n].family = 4;
            memcpy(s_local_addrs[n].addr, &sin->sin_addr.s_addr, 4);
            n++;
        } else if (ifa->ifa_addr->sa_family == AF_INET6) {
            const struct sockaddr_in6 *sin6 = (const struct sockaddr_in6 *)ifa->ifa_addr;
            s_local_addrs[n].family = 6;
            memcpy(s_local_addrs[n].addr, sin6->sin6_addr.s6_addr, 16);
            n++;
        }
    }
    s_n_local_addrs = n;
    freeifaddrs(ifa_list);
}

/* 1 if (family, addr) is one of the server's own interface addresses. */
static int
svr_tcp_egress_is_local_addr(uint8_t family, const uint8_t addr[16])
{
    uint64_t now = svr_now_us();
    if (!s_local_addrs_loaded || now < s_local_addrs_at_us ||
        now - s_local_addrs_at_us >= TCP_EGRESS_LOCAL_ADDR_REFRESH_US)
        svr_tcp_egress_local_addrs_refresh(now);
    size_t len = family == 6 ? 16 : 4;
    for (int i = 0; i < s_n_local_addrs; i++) {
        if (s_local_addrs[i].family == family &&
            memcmp(s_local_addrs[i].addr, addr, len) == 0)
            return 1;
    }
    return 0;
}

int
svr_tcp_egress_acl_decide(uint8_t family, const uint8_t addr[16],
                          const mqvpn_cidr_entry_t *allow, int n_allow,
                          const mqvpn_cidr_entry_t *deny, int n_deny,
                          const mqvpn_cidr_entry_t *tunnel)
{
    if (mqvpn_cidr_match(tunnel, family, addr)) return 0;

    for (int i = 0; i < n_allow; i++) {
        if (mqvpn_cidr_match(&allow[i], family, addr)) return 1;
    }

    /* Take the table and its length from the same branch. */
    const mqvpn_cidr_entry_t *default_deny;
    size_t n_default_deny;
    if (family == 6) {
        default_deny = DEFAULT_DENY_V6;
        n_default_deny = sizeof(DEFAULT_DENY_V6) / sizeof(DEFAULT_DENY_V6[0]);
    } else {
        default_deny = DEFAULT_DENY_V4;
        n_default_deny = sizeof(DEFAULT_DENY_V4) / sizeof(DEFAULT_DENY_V4[0]);
    }
    for (size_t i = 0; i < n_default_deny; i++) {
        if (mqvpn_cidr_match(&default_deny[i], family, addr)) return 0;
    }

    for (int i = 0; i < n_deny; i++) {
        if (mqvpn_cidr_match(&deny[i], family, addr)) return 0;
    }

    /* An IPv6 form that reaches an embedded IPv4 destination is also judged
     * as that IPv4 address (allow/default-deny/deny), so a translated
     * literal cannot reach space the v4 table blocks. The v4 tunnel subnet
     * is not known here; svr_tcp_egress_acl_allowed checks it. */
    uint8_t v4[16] = {0};
    if (family == 6 && svr_tcp_egress_embedded_v4(addr, v4)) {
        static const mqvpn_cidr_entry_t no_tunnel = {0};
        return svr_tcp_egress_acl_decide(4, v4, allow, n_allow, deny, n_deny, &no_tunnel);
    }

    return 1;
}

/* One destination: svr_tcp_egress_acl_decide, then the server's own address
 * as one more built-in deny that only egress_allow opens. Either way the
 * tunnel subnet, checked first in acl_decide, stays refused. */
static int
svr_tcp_egress_dest_allowed(uint8_t family, const uint8_t addr[16],
                            const mqvpn_cidr_entry_t *allow, int n_allow,
                            const mqvpn_cidr_entry_t *deny, int n_deny,
                            const mqvpn_cidr_entry_t *tunnel, uint8_t is_local)
{
    if (!svr_tcp_egress_acl_decide(family, addr, allow, n_allow, deny, n_deny, tunnel))
        return 0;
    if (!is_local) return 1;
    for (int i = 0; i < n_allow; i++) {
        if (mqvpn_cidr_match(&allow[i], family, addr)) return 1;
    }
    return 0;
}

int
svr_tcp_egress_acl_decide_target(uint8_t family, const uint8_t addr[16],
                                 const mqvpn_cidr_entry_t *allow, int n_allow,
                                 const mqvpn_cidr_entry_t *deny, int n_deny,
                                 const mqvpn_cidr_entry_t tunnels[2],
                                 const uint8_t is_local[2])
{
    if (!svr_tcp_egress_dest_allowed(family, addr, allow, n_allow, deny, n_deny,
                                     &tunnels[family == 6 ? 1 : 0], is_local[0]))
        return 0;
    uint8_t v4[16];
    if (family != 6 || !mqvpn_embedded_v4(addr, v4)) return 1;
    return svr_tcp_egress_dest_allowed(4, v4, allow, n_allow, deny, n_deny, &tunnels[0],
                                       is_local[1]);
}

/* This file logs only through svr_log (mqvpn_server_internal.h). */
#define TLOG_W(server, ...) svr_log((server), MQVPN_LOG_WARN, __VA_ARGS__)
#define TLOG_I(server, ...) svr_log((server), MQVPN_LOG_INFO, __VA_ARGS__)

/* Apply svr_tcp_egress_acl_decide_target with the server's policy and the
 * platform's own-address answers, and log a refusal. A ':' means IPv6
 * (targets are never bracketed). The refusal is logged at INFO, once per
 * request, with the target printed from the parsed bytes, never the
 * client's text. */
static int
svr_tcp_egress_acl_allowed(mqvpn_server_t *server, const char *target_host,
                           uint16_t target_port, const char *username)
{
    uint8_t addr_bytes[16];
    memset(addr_bytes, 0, sizeof(addr_bytes));
    uint8_t family;
    int parsed;

    if (strchr(target_host, ':')) {
        family = 6;
        parsed = inet_pton(AF_INET6, target_host, addr_bytes) == 1;
    } else {
        family = 4;
        parsed = inet_pton(AF_INET, target_host, addr_bytes) == 1; /* network order */
    }

    /* An unparseable target is refused: closed, not open. */
    char peer[INET6_ADDRSTRLEN + 8] = "an unparseable target";
    const char *why = "";
    if (parsed) {
        const mqvpn_cidr_entry_t *allow = NULL, *deny = NULL;
        int n_allow = 0, n_deny = 0;
        mqvpn_cidr_entry_t tunnels[2]; /* [0]=v4, [1]=v6 (family=0 unless has_v6) */
        svr_get_egress_policy(server, &allow, &n_allow, &deny, &n_deny, tunnels);
        /* The platform's answer for each destination the target reaches;
         * "cannot tell" (< 0) counts as local, so it fails closed. */
        int answer[2] = {0, 0};
        uint8_t v4[16];
        answer[0] = svr_egress_dst_is_local(server, family, addr_bytes);
        if (family == 6 && mqvpn_embedded_v4(addr_bytes, v4))
            answer[1] = svr_egress_dst_is_local(server, 4, v4);
        /* Dev: the server's own interface addresses count as local even
         * without the platform's callback (svr_tcp_egress_is_local_addr). */
        if (answer[0] == 0 && svr_tcp_egress_is_local_addr(family, addr_bytes))
            answer[0] = 1;
        if (family == 6 && answer[1] == 0 && mqvpn_embedded_v4(addr_bytes, v4) &&
            svr_tcp_egress_is_local_addr(4, v4))
            answer[1] = 1;
        const uint8_t is_local[2] = {answer[0] != 0, answer[1] != 0};
        if (svr_tcp_egress_acl_decide_target(family, addr_bytes, allow, n_allow, deny,
                                             n_deny, tunnels, is_local))
            return 1;

        /* Refused only by the own-address rule: say whether the platform
         * answered "local" or could not tell. */
        static const uint8_t not_local[2] = {0, 0};
        const uint8_t sure_local[2] = {answer[0] > 0, answer[1] > 0};
        if (svr_tcp_egress_acl_decide_target(family, addr_bytes, allow, n_allow, deny,
                                             n_deny, tunnels, not_local))
            why = svr_tcp_egress_acl_decide_target(family, addr_bytes, allow, n_allow,
                                                   deny, n_deny, tunnels, sure_local)
                      ? " (could not check whether it is the server's own address)"
                      : " (server's own address)";

        char ip[INET6_ADDRSTRLEN];
        inet_ntop(family == 6 ? AF_INET6 : AF_INET, addr_bytes, ip, sizeof(ip));
        snprintf(peer, sizeof(peer), family == 6 ? "[%s]:%u" : "%s:%u", ip,
                 (unsigned)target_port);
    }
    TLOG_I(server, "connect-tcp: flow to %s (user %s) refused by the egress ACL%s", peer,
           username, why);
    return 0;
}

/* Send a status-only response. fin=1 ends the stream (every 4xx/5xx);
 * fin=0 keeps it open for the relay (the 200). Always returns 0. */
static int
svr_tcp_egress_respond(xqc_h3_request_t *h3_request, int status, uint8_t fin)
{
    /* status must have 3 digits (iov_len is 3). */
    char status_str[4];
    snprintf(status_str, sizeof(status_str), "%03d", status);

    xqc_http_header_t resp[] = {
        {.name = {.iov_base = ":status", .iov_len = 7},
         .value = {.iov_base = status_str, .iov_len = 3},
         .flags = 0},
    };
    xqc_http_headers_t resp_hdrs = {.headers = resp, .count = 1, .capacity = 1};
    /* Send-failure deliberately not escalated: returning an error from the
     * H3 read-notify path would kill the whole H3 connection. */
    MQVPN_TCP_EGRESS_H3_SEND_HEADERS(h3_request, &resp_hdrs, fin);
    return 0;
}

/* Read and drop whatever request body xquic holds for a stream no flow
 * will ever relay (rejected at request time, or its connect failed).
 * Left unread, the body would sit in xquic until the stream closes: up to
 * MQVPN_STREAM_BODY_BUF_BYTES in the h3 buffer, then the rest held in
 * the QUIC stream with the client stalled on flow control. Draining keeps
 * the memory flat and lets the client finish; the bytes are discarded.
 * Never runs the engine. */
static void
svr_tcp_egress_discard_body(xqc_h3_request_t *h3_request)
{
    uint8_t drain[4096];
    uint8_t fin = 0;
    while (xqc_h3_request_recv_body(h3_request, drain, sizeof(drain), &fin) > 0) {}
}

/* Final 4xx/5xx for a request that gets no flow: the response (fin=1),
 * then the request body is discarded — the read notify for body arriving
 * later lands in svr_tcp_egress_on_body's no-flow branch, which discards
 * too. Only called from the request-header notify (inside the engine), so
 * neither call can re-enter. */
static int
svr_tcp_egress_reject(xqc_h3_request_t *h3_request, int status)
{
    svr_tcp_egress_respond(h3_request, status, 1);
    svr_tcp_egress_discard_body(h3_request);
    return 0;
}

/* ── Per-flow state ──
 *
 * Opaque (void*) outside this file. prev/next link every flow on the list
 * svr_tcp_egress_tick walks; its head is in mqvpn_server_t
 * (svr_get_tcp_egress_ctx). */
typedef enum {
    EGRESS_FLOW_CONNECTING = 0,
    EGRESS_FLOW_ACTIVE,
} svr_tcp_egress_flow_state_t;

typedef struct svr_tcp_egress_flow_s {
    int fd;
    xqc_h3_request_t *h3_request;
    void *stream; /* svr_stream_t*, opaque; use mqvpn_server.c's accessors */
    svr_tcp_egress_flow_state_t state;
    uint64_t connect_deadline_us; /* CONNECTING only */
    uint64_t last_activity_us;    /* ACTIVE only: last time bytes moved in
                                   * either direction. A notify that moves
                                   * nothing does not refresh it, so a flow
                                   * stuck on a client that stopped reading
                                   * is still idle-evicted. */
    char username[64];            /* svr_auth_check's size; for log lines */

    /* ── Relay state ──
     *
     * Plain booleans, not the client's high/low-water byte-count scheme
     * (tcp_lane.h's MQVPN_TCP_LANE_BP_*_WATER): the server relays between
     * two syscalls through a fixed TCP_EGRESS_RELAY_CHUNK stack buffer with
     * no accumulation phase, so there is nothing to hysteresis over —
     * withhold on ANY EWOULDBLOCK/-XQC_EAGAIN, resume on the very next
     * writable/write-ready signal. Stash buffers are lazily malloc'd (first
     * pause) and freed only in svr_tcp_egress_flow_destroy, matching the
     * client's downlink_stash precedent. Memory bound:
     * 2 * TCP_EGRESS_RELAY_CHUNK (32 KiB at the current 16384) per flow that
     * has EVER paused in either direction, times the global egress fd budget
     * — bounded by egress_fd_budget, not tcp_max_flows, since that's the
     * true worst case (every admitted flow pauses once). At the 4096-flow
     * ceiling that is ~128 MiB, which is why the chunk's own comment treats
     * its size as a deployment-visible number and not an implementation
     * detail. A flow whose client sent body while it was still CONNECTING
     * holds that body in the downlink stash, up to
     * TCP_EGRESS_CONNECTING_BODY_CAP (256 KiB) — conforming clients send
     * none (they gate on the 2xx).
     *
     * Once ACTIVE, a downlink pause (egress socket full) stops reading
     * recv_body, and that is what pushes back on the client: when
     * MQVPN_STREAM_BODY_BUF_BYTES of body sits unread in xquic's h3
     * buffer (max_body_buf_per_stream, set in mqvpn_conn_settings.c), xquic stops
     * reading the QUIC stream, returns no more flow-control credit, and the
     * client stalls instead of server memory growing for as long as the
     * pause lasts. The resume path (writable -> flush_downlink_retry ->
     * drain_body) calls recv_body again, and taking the buffer below the
     * mark is what makes xquic read the stream again. */
    int downlink_paused; /* send()-side backpressure: downlink_stash holds
                          * one unsent chunk pulled out of xquic's body_buf
                          * (already destructively consumed — cannot be
                          * re-fetched, so it must live somewhere). */
    uint8_t *downlink_stash;
    size_t downlink_stash_len;
    size_t downlink_stash_cap;  /* allocated bytes; >= TCP_EGRESS_RELAY_CHUNK
                                 * once allocated (stash_downlink copies up
                                 * to one chunk into it). Larger only when
                                 * body that arrived while CONNECTING is held
                                 * here, bounded by
                                 * TCP_EGRESS_CONNECTING_BODY_CAP. */
    int fin_received_from_h3;   /* client fin observed (recv_body's *fin) —
                                 * latched once; shutdown(fd, SHUT_WR) may
                                 * still be DEFERRED if downlink_paused. */
    int downlink_shutdown_done; /* shutdown(fd, SHUT_WR) actually issued —
                                 * separate from fin_received_from_h3 so the
                                 * deferred-during-pause case retries exactly
                                 * once when the stash finally drains. */

    int uplink_withheld; /* xquic send-side backpressure (-XQC_EAGAIN or a
                          * partial accept): uplink_stash holds one unsent
                          * chunk already pulled out of the egress socket
                          * via recv() (same "already consumed" hazard as
                          * the downlink direction). want_read is dropped
                          * while this is set — see
                          * svr_tcp_egress_update_fd_interest. */
    uint8_t *uplink_stash;
    size_t uplink_stash_len;
    int egress_eof_seen; /* recv() returned 0; want_read stays off for good,
                          * since EOF stays readable */
    uint64_t serial;     /* unique per flow (flows_total_opened at creation),
                          * so on_relay_error can tell ef from a new flow
                          * reusing its address */
    int uplink_fin_sent; /* FIN sent to H3; see svr_tcp_egress_try_uplink_fin */

    /* Re-entrancy guard. xqc_h3_request_send_headers/_send_body (and
     * xqc_h3_request_close) can run xqc_engine_conn_logic when called from
     * outside an engine callback (the fd-ready reactor, the tick sweep), and
     * that engine run delivers read/write/close notifies — possibly for this
     * very flow, whose teardown would then free it under the outer frame.
     * Every entry point holds the flow (depth++) for its duration;
     * svr_tcp_egress_flow_destroy on a held flow does all the bookkeeping
     * immediately (fd closed, unlinked, counters, stream slot NULLed) but
     * only marks it doomed, and the outermost frame frees it on release.
     * Code that made a call which can run the engine checks `doomed`
     * before touching the flow again. */
    unsigned depth;
    int doomed;

    /* Interest last handed to svr_egress_fd_register (-1 = none yet), so
     * svr_tcp_egress_update_fd_interest only calls into the platform when
     * it actually changes — it runs on every relay event. */
    int reg_want_read, reg_want_write;

    struct svr_tcp_egress_flow_s *prev, *next;
} svr_tcp_egress_flow_t;

/* Take the head slot so each entry point fetches the ctx only once. */
static void
svr_tcp_egress_list_insert(svr_tcp_egress_flow_t **head, svr_tcp_egress_flow_t *ef)
{
    ef->prev = NULL;
    ef->next = *head;
    if (ef->next) ef->next->prev = ef;
    *head = ef;
}

static void
svr_tcp_egress_list_remove(svr_tcp_egress_flow_t **head, svr_tcp_egress_flow_t *ef)
{
    if (ef->prev) {
        ef->prev->next = ef->next;
    } else {
        *head = ef->next;
    }
    if (ef->next) ef->next->prev = ef->prev;
    ef->prev = NULL;
    ef->next = NULL;
}

static void
svr_tcp_egress_flow_free(svr_tcp_egress_flow_t *ef)
{
    free(ef->downlink_stash);
    free(ef->uplink_stash);
    free(ef);
}

/* Re-entrancy guard (see the depth/doomed field comment). hold/release
 * bracket every entry point's use of a flow; release frees a flow that was
 * destroyed while held, once the outermost holder lets go. */
static void
svr_tcp_egress_hold(svr_tcp_egress_flow_t *ef)
{
    ef->depth++;
}

static void
svr_tcp_egress_release(svr_tcp_egress_flow_t *ef)
{
    assert(ef->depth > 0);
    if (--ef->depth == 0 && ef->doomed) svr_tcp_egress_flow_free(ef);
}

/* The ONLY teardown path for a flow (see the docstring in tcp_egress.h for
 * why every call site funnels through here). Bookkeeping invariant: every
 * live flow was counted exactly once, unconditionally, right after it was
 * linked in svr_tcp_egress_start_connect — BEFORE the connect() syscall,
 * regardless of whether that call turns out to complete synchronously,
 * return EINPROGRESS, or fail outright. Because destroy() is only ever
 * reachable after that increment (nothing calls it on the "flow never got
 * created" paths — admission-cap 503s and a failed socket()/calloc()),
 * decrementing here unconditionally is always paired 1:1 with a prior
 * increment. No separate "counted" flag needed. */
void
svr_tcp_egress_flow_destroy(mqvpn_server_t *server, void *flow)
{
    svr_tcp_egress_flow_t *ef = (svr_tcp_egress_flow_t *)flow;
    if (!server || !ef) return;
    /* Already torn down while held: the bookkeeping below ran once, the
     * memory is only waiting for the outermost frame to release it. */
    if (ef->doomed) return;

    /* Unregister before close(): the reactor keys on the fd number.
     * Unregistering an unknown fd is a no-op. */
    svr_egress_fd_unregister(server, ef->fd);
    close(ef->fd);

    svr_tcp_egress_srv_ctx_t ctx;
    svr_get_tcp_egress_ctx(server, &ctx);
    svr_tcp_egress_list_remove(ctx.flow_list_head, ef);

    /* conn_count keeps a NULL guard for Release builds. */
    int *conn_count = svr_conn_tcp_flow_count_ptr(ef->stream);
    assert(conn_count != NULL); /* live flow always has stream->conn */
    if (conn_count) {
        assert(*conn_count > 0);
        (*conn_count)--;
    }
    assert(*ctx.global_fd_count > 0);
    (*ctx.global_fd_count)--;

    void **stream_slot = svr_stream_tcp_egress_flow_ptr(ef->stream);
    if (stream_slot) *stream_slot = NULL;

    if (ef->depth > 0) {
        /* A frame up the stack still holds ef: it will see `doomed` and
         * stop, and the outermost one frees it (svr_tcp_egress_release).
         * The request and stream may be gone by then — forget them. */
        ef->doomed = 1;
        ef->fd = -1;
        ef->h3_request = NULL;
        ef->stream = NULL;
        return;
    }
    svr_tcp_egress_flow_free(ef);
}

/* ETIMEDOUT (also our own connect timeout) -> 504; any other errno -> 502. */
int
svr_tcp_egress_errno_to_status(int err)
{
    switch (err) {
    case ECONNREFUSED: return 502;
    case ETIMEDOUT: return 504;
    case ENETUNREACH:
    case EHOSTUNREACH: return 502;
    default: return 502;
    }
}

/* ── Relay and close mapping ──
 *
 * Naming is relative to the server: "downlink" is H3 body -> send() to the
 * egress socket; "uplink" is recv() from it -> send_body() to the client.
 *
 * (1) The reset completes asynchronously (RESET_STREAM has to reach the
 *     client and be answered before the close notify fires). A flow left
 *     alive until then keeps its fd interest armed, and a downlink-paused
 *     flow holds want_write — on a RST'd socket that is level-triggered
 *     writable forever, so the reactor would re-run flush_downlink_retry
 *     -> send() EPIPE -> on_relay_error on every pass until the notify
 *     arrived (observed on the test server as ~64k "relay I/O error
 *     (errno=32)" lines in under two seconds; pinned by test_tcp_egress.c's
 *     mqvpn_tcp_relay_error_stops_fd_dispatch).
 * (2) xqc_h3_request_close can synchronously re-enter the close-notify
 *     callback (verified: xqc_h3_stream_close destroys the h3 stream
 *     immediately, inline, when its transport stream already carries
 *     XQC_HTTP3_STREAM_FLAG_CLOSED — third_party/xquic/src/http3/
 *     xqc_h3_stream.c). With the slot already NULL, mqvpn_server.c's
 *     close/closing-notify funnel is a no-op — the same exactly-once
 *     guard svr_tcp_egress_fail_connect has always relied on.
 *
 * Either way `ef` is gone when these functions return — freed, or, while an
 * entry point holds it (svr_tcp_egress_hold), doomed and freed by the
 * outermost svr_tcp_egress_release — so every call site
 * of on_relay_error in this file is its LAST statement before an
 * unconditional `return`/`break` out of the enclosing function, exactly
 * like the client's tcp_lane_flow_status_t discipline (tcp_lane.c), just
 * collapsed to a simpler "did I just free `ef`? then stop touching it"
 * contract since the server has only one relay-error outcome (no
 * clean-close / abort distinction to track). */
static void
svr_tcp_egress_abort(mqvpn_server_t *server, svr_tcp_egress_flow_t *ef)
{
    xqc_h3_request_t *req = ef->h3_request;
    svr_tcp_egress_flow_destroy(server, ef);
    if (req) xqc_h3_request_close(req);
}

static void
svr_tcp_egress_on_relay_error(mqvpn_server_t *server, svr_tcp_egress_flow_t *ef, int err)
{
    TLOG_W(server, "connect-tcp: relay I/O error (errno=%d) — closing stream (user=%s)",
           err, ef->username);

    /* Flush first: with defer_send_flush, xqc_h3_request_close drops queued
     * STREAM data before RESET_STREAM (see xquic.h). Inside an engine
     * callback the flush is a no-op and that loss remains.
     * The flush can destroy flows, this one included, and a new flow can
     * reuse its address, so re-find ef by pointer and serial; if it is gone
     * the stream is already closed. */
    uint64_t serial = ef->serial;
    svr_flush_deferred_sends(server);
    svr_tcp_egress_srv_ctx_t ctx;
    svr_get_tcp_egress_ctx(server, &ctx);
    svr_tcp_egress_flow_t *live = *ctx.flow_list_head;
    while (live && !(live == ef && live->serial == serial))
        live = live->next;
    if (!live) return; /* flushed teardown already destroyed the flow */

    svr_tcp_egress_abort(server, ef);
}

/* Idle eviction of an ACTIVE flow; ef is freed on return. Plain idleness is
 * INFO. A flow stuck because the client stopped reading (uplink_withheld;
 * this sweep is its only way out) is WARN, worded differently. */
static void
svr_tcp_egress_on_idle_evict(mqvpn_server_t *server, svr_tcp_egress_flow_t *ef,
                             uint32_t idle_timeout_sec)
{
    char peer[64] = "?";
    struct sockaddr_storage sa;
    socklen_t sl = sizeof(sa);
    if (getpeername(ef->fd, (struct sockaddr *)&sa, &sl) == 0) {
        if (sa.ss_family == AF_INET) {
            struct sockaddr_in *sa4 = (struct sockaddr_in *)&sa;
            char ip[INET_ADDRSTRLEN];
            if (inet_ntop(AF_INET, &sa4->sin_addr, ip, sizeof(ip)))
                snprintf(peer, sizeof(peer), "%s:%u", ip, (unsigned)ntohs(sa4->sin_port));
        } else if (sa.ss_family == AF_INET6) {
            struct sockaddr_in6 *sa6 = (struct sockaddr_in6 *)&sa;
            char ip[INET6_ADDRSTRLEN];
            /* Brackets: "2001:db8::1:80" would be ambiguous. */
            if (inet_ntop(AF_INET6, &sa6->sin6_addr, ip, sizeof(ip)))
                snprintf(peer, sizeof(peer), "[%s]:%u", ip,
                         (unsigned)ntohs(sa6->sin6_port));
        }
    }
    if (ef->uplink_withheld) {
        TLOG_W(server,
               "connect-tcp: flow to %s (user %s) parked by client backpressure "
               "(client stopped reading) for over %u s — closing stream",
               peer, ef->username, idle_timeout_sec);
    } else {
        TLOG_I(server,
               "connect-tcp: flow to %s (user %s) idle for over %u s — "
               "closing stream",
               peer, ef->username, idle_timeout_sec);
    }
    svr_tcp_egress_abort(server, ef);
}

/* The ONE place fd interest is computed from flow state (per this task's
 * design note: hand-written (want_read, want_write) pairs at every call
 * site WILL drift). Safe to call liberally/redundantly — every caller here
 * only reaches it with `ef` still alive, and an unchanged interest is not
 * re-registered (reg_want_read/reg_want_write cache the last one). No-ops for a
 * CONNECTING flow: that stage manages its own single want_write=1 "connect signal"
 * registration directly (svr_tcp_egress_start_connect) and this helper must not clobber
 * it before the flow reaches ACTIVE. */
static void
svr_tcp_egress_update_fd_interest(mqvpn_server_t *server, svr_tcp_egress_flow_t *ef)
{
    if (ef->state != EGRESS_FLOW_ACTIVE) return;
    int want_write = ef->downlink_paused ? 1 : 0;
    int want_read = (!ef->uplink_withheld && !ef->egress_eof_seen) ? 1 : 0;
    if (want_read == ef->reg_want_read && want_write == ef->reg_want_write) return;
    if (svr_egress_fd_register(server, ef->fd, want_read, want_write, ef) == 0) {
        ef->reg_want_read = want_read;
        ef->reg_want_write = want_write;
    } else {
        ef->reg_want_read = ef->reg_want_write = -1; /* retry on the next call */
    }
}

/* shutdown(SHUT_WR) once the client's FIN has arrived and the stash is
 * empty; stashed bytes must not land after the FIN. Runs once. */
static void
svr_tcp_egress_maybe_shutdown_downlink(svr_tcp_egress_flow_t *ef)
{
    if (!ef->fin_received_from_h3 || ef->downlink_paused || ef->downlink_shutdown_done)
        return;
    shutdown(ef->fd, SHUT_WR);
    ef->downlink_shutdown_done = 1;
}

/* Stash a chunk already read from H3 (it cannot be read again) and pause.
 * Allocation failure fails the flow. Returns 1 if ef is alive, 0 if freed.
 * len <= TCP_EGRESS_RELAY_CHUNK. */
static int
svr_tcp_egress_stash_downlink(mqvpn_server_t *server, svr_tcp_egress_flow_t *ef,
                              const uint8_t *buf, size_t len)
{
    if (!ef->downlink_stash) {
        ef->downlink_stash = malloc(TCP_EGRESS_RELAY_CHUNK);
        if (!ef->downlink_stash) {
            svr_tcp_egress_on_relay_error(server, ef, ENOMEM);
            return 0;
        }
        ef->downlink_stash_cap = TCP_EGRESS_RELAY_CHUNK;
    }
    memcpy(ef->downlink_stash, buf, len);
    ef->downlink_stash_len = len;
    ef->downlink_paused = 1;
    svr_tcp_egress_update_fd_interest(server, ef);
    return 1;
}

/* Drain the H3 body into the egress socket until H3 has nothing more or
 * send() would block (stash the rest and pause). Returns 1 if ef is alive,
 * 0 if freed. Also called after a stash flush and on connect, because the
 * body notify does not fire again for data that is already buffered. */
static int
svr_tcp_egress_drain_body(mqvpn_server_t *server, svr_tcp_egress_flow_t *ef)
{
    if (ef->downlink_paused) return 1;

    /* Stamp last_activity_us once at the exits where ef is alive. */
    size_t moved = 0;
    uint8_t buf[TCP_EGRESS_RELAY_CHUNK];
    for (;;) {
        uint8_t fin = 0;
        ssize_t n = xqc_h3_request_recv_body(ef->h3_request, buf, sizeof(buf), &fin);
        if (n == -XQC_EAGAIN) break; /* drained for now */
        if (n < 0) {
            svr_tcp_egress_on_relay_error(server, ef, 0);
            return 0;
        }

        if (n > 0) {
            size_t off = 0;
            while (off < (size_t)n) {
                ssize_t sent;
                do {
                    /* No SIGPIPE: the library installs no signal handlers
                     * (socket_compat.h). EPIPE comes back as errno. */
                    sent = send(ef->fd, buf + off, (size_t)n - off,
                                MSG_DONTWAIT | MQVPN_MSG_NOSIGNAL);
                } while (sent < 0 && errno == EINTR);
                if (sent < 0 && (errno == EAGAIN || errno == EWOULDBLOCK)) {
                    if (!svr_tcp_egress_stash_downlink(server, ef, buf + off,
                                                       (size_t)n - off)) {
                        return 0;
                    }
                    if (moved) ef->last_activity_us = svr_now_us();
                    return 1;
                }
                if (sent <= 0) {
                    /* Error, or a 0-byte send (would spin). */
                    svr_tcp_egress_on_relay_error(server, ef, sent < 0 ? errno : 0);
                    return 0;
                }
                moved += (size_t)sent;
                off += (size_t)sent;
            }
        }

        if (fin) {
            ef->fin_received_from_h3 = 1;
            svr_tcp_egress_maybe_shutdown_downlink(ef);
            break;
        }
        if (n == 0) break; /* n == 0 should imply fin */
    }
    if (moved) ef->last_activity_us = svr_now_us();
    return 1;
}

/* Send the stash when the fd is writable. Once empty: unpause, do a
 * deferred SHUT_WR, and drain body that arrived meanwhile. Returns 1 if ef
 * is alive, 0 if freed. */
static int
svr_tcp_egress_flush_downlink_retry(mqvpn_server_t *server, svr_tcp_egress_flow_t *ef)
{
    size_t off = 0;
    while (off < ef->downlink_stash_len) {
        ssize_t sent;
        do {
            sent = send(ef->fd, ef->downlink_stash + off, ef->downlink_stash_len - off,
                        MSG_DONTWAIT | MQVPN_MSG_NOSIGNAL);
        } while (sent < 0 && errno == EINTR);
        if (sent < 0 && (errno == EAGAIN || errno == EWOULDBLOCK)) break;
        if (sent <= 0) {
            svr_tcp_egress_on_relay_error(server, ef, sent < 0 ? errno : 0);
            return 0;
        }
        off += (size_t)sent;
    }
    if (off == 0) return 1; /* no progress: no activity stamp */
    ef->last_activity_us = svr_now_us();
    if (off < ef->downlink_stash_len) {
        memmove(ef->downlink_stash, ef->downlink_stash + off,
                ef->downlink_stash_len - off);
        ef->downlink_stash_len -= off;
        return 1; /* still paused */
    }

    ef->downlink_stash_len = 0;
    if (ef->downlink_stash_cap > TCP_EGRESS_RELAY_CHUNK) {
        /* Drained a CONNECTING-phase body: drop the up-to-256 KiB buffer so
         * the per-flow bound stays one chunk; stash_downlink re-mallocs. */
        free(ef->downlink_stash);
        ef->downlink_stash = NULL;
        ef->downlink_stash_cap = 0;
    }
    ef->downlink_paused = 0;
    svr_tcp_egress_maybe_shutdown_downlink(ef);
    svr_tcp_egress_update_fd_interest(server, ef);
    return svr_tcp_egress_drain_body(server, ef);
}

/* Send the FIN to H3 after egress EOF. xquic keeps nothing from a fin-only
 * send that returned -XQC_EAGAIN, so svr_tcp_egress_on_h3_writable retries
 * until uplink_fin_sent. */
static void
svr_tcp_egress_try_uplink_fin(mqvpn_server_t *server, svr_tcp_egress_flow_t *ef)
{
    if (ef->uplink_fin_sent) return;
    ssize_t r = MQVPN_TCP_EGRESS_H3_SEND_BODY(ef->h3_request, NULL, 0, 1);
    /* A fin-only send runs xqc_engine_conn_logic (xqc_h3_stream_send_finish)
     * — outside an engine callback that can tear this flow down. */
    if (ef->doomed) return;
    if (r == -XQC_EAGAIN) return; /* retried on the next H3-writable notify */
    if (r < 0) {
        svr_tcp_egress_on_relay_error(server, ef, 0);
        return;
    }
    ef->uplink_fin_sent = 1;
}

/* Stash the part of a recv()'d chunk that send_body did not accept and
 * stop reading the socket, so TCP backpressures the far end. send_body
 * stalls because the client caps read-ahead (max_body_buf_per_stream).
 * Returns 1 if ef is alive, 0 if freed. */
static int
svr_tcp_egress_stash_uplink(mqvpn_server_t *server, svr_tcp_egress_flow_t *ef,
                            const uint8_t *buf, size_t len)
{
    if (!ef->uplink_stash) {
        ef->uplink_stash = malloc(TCP_EGRESS_RELAY_CHUNK);
        if (!ef->uplink_stash) {
            svr_tcp_egress_on_relay_error(server, ef, ENOMEM);
            return 0;
        }
    }
    memcpy(ef->uplink_stash, buf, len);
    ef->uplink_stash_len = len;
    ef->uplink_withheld = 1;
    svr_tcp_egress_update_fd_interest(server, ef);
    return 1;
}

/* H3-writable notify dispatch (mqvpn_server.c's cb_request_write delegates
 * here for SVR_STREAM_ROLE_CONNECT_TCP streams — one entry point, per this
 * task's boundary rule, rather than mqvpn_server.c poking flow fields it
 * can't even see the layout of). Flushes the uplink retry stash (FIFO of
 * one chunk; stops at the first -XQC_EAGAIN, idempotent under repeated
 * writable notifies) and, once drained, re-arms want_read; then retries the
 * pending uplink FIN if the egress side has already hit EOF. `stream` is
 * the opaque svr_stream_t* the H3 callback was invoked with. No-ops on an
 * unknown/already-gone flow (stream_slot NULL or already-destroyed). */
static void svr_tcp_egress_flush_uplink(mqvpn_server_t *server,
                                        svr_tcp_egress_flow_t *ef);

void
svr_tcp_egress_on_h3_writable(mqvpn_server_t *server, void *stream)
{
    void **slot = svr_stream_tcp_egress_flow_ptr(stream);
    svr_tcp_egress_flow_t *ef = slot ? (svr_tcp_egress_flow_t *)*slot : NULL;
    if (!ef) return;

    svr_tcp_egress_hold(ef);
    svr_tcp_egress_flush_uplink(server, ef);
    svr_tcp_egress_release(ef);
}

/* Body of svr_tcp_egress_on_h3_writable, run with `ef` held. */
static void
svr_tcp_egress_flush_uplink(mqvpn_server_t *server, svr_tcp_egress_flow_t *ef)
{
    if (ef->uplink_withheld) {
        size_t off = 0;
        while (off < ef->uplink_stash_len) {
            ssize_t sent = MQVPN_TCP_EGRESS_H3_SEND_BODY(
                ef->h3_request, ef->uplink_stash + off, ef->uplink_stash_len - off, 0);
            if (ef->doomed) return; /* torn down by an engine run inside the send */
            if (sent == -XQC_EAGAIN) break;
            if (sent < 0) {
                svr_tcp_egress_on_relay_error(server, ef, 0);
                return;
            }
            off += (size_t)sent;
        }
        /* Stamp only on progress. */
        if (off > 0) ef->last_activity_us = svr_now_us();
        if (off < ef->uplink_stash_len) {
            memmove(ef->uplink_stash, ef->uplink_stash + off, ef->uplink_stash_len - off);
            ef->uplink_stash_len -= off;
            return; /* retried on the next notify */
        }
        ef->uplink_stash_len = 0;
        ef->uplink_withheld = 0;
        svr_tcp_egress_update_fd_interest(server, ef);
    }

    if (ef->egress_eof_seen && !ef->uplink_fin_sent) {
        svr_tcp_egress_try_uplink_fin(server, ef);
    }
}

/* Body read notify while CONNECTING: move what xquic holds into the
 * downlink stash (grown up to TCP_EGRESS_CONNECTING_BODY_CAP), so the
 * amount is known and bounded instead of accumulating in xquic's body_buf.
 * svr_tcp_egress_on_connected relays it first. Over the bound the flow is
 * reset. Returns 1 if `ef` is still alive, 0 if it was torn down. */
static int
svr_tcp_egress_hold_connecting_body(mqvpn_server_t *server, svr_tcp_egress_flow_t *ef)
{
    for (;;) {
        if (ef->downlink_stash_len == ef->downlink_stash_cap) {
            size_t ncap = ef->downlink_stash_cap ? ef->downlink_stash_cap * 2
                                                 : (size_t)TCP_EGRESS_RELAY_CHUNK;
            if (ef->downlink_stash_cap >= TCP_EGRESS_CONNECTING_BODY_CAP) {
                TLOG_W(server,
                       "connect-tcp: client sent %u bytes before the connection was "
                       "established — closing stream (user=%s)",
                       (unsigned)TCP_EGRESS_CONNECTING_BODY_CAP, ef->username);
                svr_tcp_egress_abort(server, ef);
                return 0;
            }
            if (ncap > TCP_EGRESS_CONNECTING_BODY_CAP)
                ncap = TCP_EGRESS_CONNECTING_BODY_CAP;
            uint8_t *nb = realloc(ef->downlink_stash, ncap);
            if (!nb) {
                svr_tcp_egress_on_relay_error(server, ef, ENOMEM);
                return 0;
            }
            ef->downlink_stash = nb;
            ef->downlink_stash_cap = ncap;
        }
        uint8_t fin = 0;
        ssize_t n = xqc_h3_request_recv_body(
            ef->h3_request, ef->downlink_stash + ef->downlink_stash_len,
            ef->downlink_stash_cap - ef->downlink_stash_len, &fin);
        if (n == -XQC_EAGAIN) return 1;
        if (n < 0) {
            svr_tcp_egress_on_relay_error(server, ef, 0);
            return 0;
        }
        ef->downlink_stash_len += (size_t)n;
        /* A fin seen here is re-reported by recv_body on the post-connect
         * drain (level-triggered), which performs the deferred shutdown. */
        if (fin || n == 0) return 1;
    }
}

/* Flips a CONNECTING flow to ACTIVE and arms real read interest — the
 * relay stage (above) can now actually consume data, so want_read=1 is
 * correct here (an earlier task's interim registered (0,0): no relay yet,
 * and arming want_read against a no-op stub would busy-loop a
 * level-triggered reactor on a server-speaks-first upstream or an upstream
 * EOF). Sends the real 200 with fin=0 (stream stays open, relay traffic
 * rides it), then drains anything the client already sent before the 200
 * went out — legal per RFC 9114 (the client may speak before the response
 * arrives), and NOT guaranteed to be re-delivered by a later data-notify:
 * verified against xqc_h3_request_on_recv_body (third_party/xquic), the
 * read-notify callback only fires when NEW body data is appended to
 * body_buf, not merely because body_buf is non-empty — a body chunk that
 * arrived while svr_tcp_egress_on_body was a no-op (state != ACTIVE, so it
 * never called recv_body) would sit undrained forever if the client never
 * sends anything further before waiting for the response. */
static void
svr_tcp_egress_on_connected(mqvpn_server_t *server, svr_tcp_egress_flow_t *ef)
{
    ef->state = EGRESS_FLOW_ACTIVE;
    ef->last_activity_us = svr_now_us();
    svr_tcp_egress_update_fd_interest(server, ef);
    svr_tcp_egress_respond(ef->h3_request, 200, 0);
    /* send_headers can run the engine (from the fd-ready reactor or the
     * tick), whose notifies may already have torn this flow down. */
    if (ef->doomed) return;
    if (ef->downlink_stash_len > 0) {
        /* Body that arrived while CONNECTING was held in the stash
         * (svr_tcp_egress_hold_connecting_body) — it goes out first, through
         * the same retry path a send()-paused chunk takes; a full flush
         * resumes the normal drain. */
        ef->downlink_paused = 1;
        svr_tcp_egress_update_fd_interest(server, ef); /* want_write for the retry */
        (void)svr_tcp_egress_flush_downlink_retry(server, ef);
        return;
    }
    svr_tcp_egress_drain_body(server, ef);
}

/* Failed connect (SO_ERROR, or ETIMEDOUT from the tick): respond, destroy. */
static void
svr_tcp_egress_fail_connect(mqvpn_server_t *server, svr_tcp_egress_flow_t *ef, int err)
{
    svr_tcp_egress_respond(ef->h3_request, svr_tcp_egress_errno_to_status(err), 1);
    if (ef->doomed) return; /* torn down by an engine run inside the send */
    /* No flow will read this request's body any more: discard what is
     * buffered now (later arrivals are discarded by svr_tcp_egress_on_body's
     * no-flow branch), or it would sit in xquic until the stream closes. */
    svr_tcp_egress_discard_body(ef->h3_request);
    svr_tcp_egress_flow_destroy(server, ef);
}

/* Admit against the caps, open a non-blocking socket and connect(). Errors
 * respond at once; after EINPROGRESS the response waits for
 * svr_tcp_egress_fd_ready or the connect timeout in svr_tcp_egress_tick. */
static int
svr_tcp_egress_start_connect(mqvpn_server_t *server, void *stream,
                             xqc_h3_request_t *h3_request, const char *target_host,
                             uint16_t target_port, const char *username)
{
    /* No egress callbacks: 503 (libmqvpn.h), before using any fd. Not a
     * cap rejection, so flows_rejected_cap is not counted. */
    if (!svr_egress_fd_register_is_set(server)) {
        return svr_tcp_egress_reject(h3_request, 503);
    }

    svr_tcp_egress_srv_ctx_t ctx;
    svr_get_tcp_egress_ctx(server, &ctx);
    if (*ctx.global_fd_count >= ctx.global_fd_budget) {
        (*ctx.flows_rejected_cap)++; /* whole-server cap 503 */
        return svr_tcp_egress_reject(h3_request, 503);
    }

    int *conn_count = svr_conn_tcp_flow_count_ptr(stream);
    if (conn_count && (uint32_t)*conn_count >= ctx.tcp_max_flows) {
        (*ctx.flows_rejected_cap)++; /* per-session tcp_max_flows cap 503 */
        return svr_tcp_egress_reject(h3_request, 503);
    }

    /* ':' means IPv6, as in svr_tcp_egress_acl_allowed. */
    int is_v6 = strchr(target_host, ':') != NULL;
    int fd = mqvpn_socket_tcp_nonblock_new(is_v6 ? AF_INET6 : AF_INET);
    if (fd < 0) {
        return svr_tcp_egress_reject(h3_request, 500);
    }

    struct sockaddr_storage dst;
    socklen_t dst_len;
    memset(&dst, 0, sizeof(dst));
    if (is_v6) {
        struct sockaddr_in6 *dst6 = (struct sockaddr_in6 *)&dst;
        dst6->sin6_family = AF_INET6;
        dst6->sin6_port = htons(target_port);
        if (inet_pton(AF_INET6, target_host, &dst6->sin6_addr) != 1) {
            /* Unreachable: the ACL already parsed this string. */
            close(fd);
            return svr_tcp_egress_reject(h3_request, 500);
        }
        /* Required, not defense in depth: an EgressAllow such as ::/0 lets a
         * v4-mapped target past the ACL, and without IPV6_V6ONLY connecting
         * to ::ffff:127.0.0.1 reaches 127.0.0.1, skipping every IPv4 rule.
         * Fail closed if it cannot be set. */
        int v6only = 1;
        if (setsockopt(fd, IPPROTO_IPV6, IPV6_V6ONLY, &v6only, sizeof(v6only)) != 0) {
            close(fd);
            return svr_tcp_egress_reject(h3_request, 500);
        }
        dst_len = sizeof(*dst6);
    } else {
        struct sockaddr_in *dst4 = (struct sockaddr_in *)&dst;
        dst4->sin_family = AF_INET;
        dst4->sin_port = htons(target_port);
        if (inet_pton(AF_INET, target_host, &dst4->sin_addr) != 1) {
            /* Unreachable: the ACL already parsed this string. */
            close(fd);
            return svr_tcp_egress_reject(h3_request, 500);
        }
        dst_len = sizeof(*dst4);
    }

    svr_tcp_egress_flow_t *ef = calloc(1, sizeof(*ef));
    if (!ef) {
        close(fd);
        return svr_tcp_egress_reject(h3_request, 500);
    }
    ef->fd = fd;
    ef->h3_request = h3_request;
    ef->stream = stream;
    ef->state = EGRESS_FLOW_CONNECTING;
    ef->reg_want_read = ef->reg_want_write = -1;
    ef->connect_deadline_us =
        svr_now_us() + (uint64_t)ctx.tcp_connect_timeout_sec * 1000000ULL;
    /* Reset again by svr_tcp_egress_on_connected; avoids a 0 stamp. */
    ef->last_activity_us = svr_now_us();
    snprintf(ef->username, sizeof(ef->username), "%s", username ? username : "");

    void **stream_slot = svr_stream_tcp_egress_flow_ptr(stream);
    if (stream_slot) *stream_slot = ef; /* the only place this is set */
    svr_tcp_egress_list_insert(ctx.flow_list_head, ef);

    /* Count once, before connect() (see svr_tcp_egress_flow_destroy).
     * flows_total_opened is cumulative. */
    if (conn_count) (*conn_count)++;
    (*ctx.global_fd_count)++;
    (*ctx.flows_total_opened)++;
    ef->serial = *ctx.flows_total_opened;

    int r = connect(fd, (struct sockaddr *)&dst, dst_len);
    if (r == 0) {
        /* Rare: loopback/already-routed targets can complete synchronously. */
        svr_tcp_egress_hold(ef);
        svr_tcp_egress_on_connected(server, ef);
        svr_tcp_egress_release(ef);
        return 0;
    }
    if (errno != EINPROGRESS) {
        int err = errno;
        TLOG_W(server, "connect-tcp: connect() failed synchronously (errno=%d) (user=%s)",
               err, ef->username);
        svr_tcp_egress_hold(ef);
        svr_tcp_egress_fail_connect(server, ef, err);
        svr_tcp_egress_release(ef);
        return 0;
    }

    if (svr_egress_fd_register(server, fd, 0, 1 /* want_write = connect signal */, ef) ==
        0) {
        ef->reg_want_read = 0;
        ef->reg_want_write = 1;
    } else {
        TLOG_W(server,
               "egress_fd_register callback unset — connect-tcp flow will stall "
               "until the connect timeout fires (user=%s)",
               ef->username);
    }
    return 0; /* response deferred until connect completes or times out */
}

int
svr_tcp_egress_on_request(mqvpn_server_t *server, void *stream,
                          xqc_h3_request_t *h3_request, const svr_req_headers_t *hdrs)
{
    /* Auth is required exactly when CONNECT-IP requires it (PSK or users
     * configured). */
    char username[64] = "(global)";
    if (svr_auth_required(server) &&
        svr_auth_check(server, hdrs->auth_token, hdrs->auth_token_len, username,
                       sizeof(username)) != 0) {
        return svr_tcp_egress_reject(h3_request, 403);
    }

    /* The egress ACL applies even on an open server. */
    char target_host[INET6_ADDRSTRLEN];
    uint16_t target_port;
    if (svr_tcp_egress_parse_path(hdrs->path, hdrs->path_len, target_host,
                                  sizeof(target_host), &target_port) != 0) {
        return svr_tcp_egress_reject(h3_request, 400);
    }

    if (!svr_tcp_egress_acl_allowed(server, target_host, target_port, username)) {
        return svr_tcp_egress_reject(h3_request, 403);
    }

    return svr_tcp_egress_start_connect(server, stream, h3_request, target_host,
                                        target_port, username);
}

/* H3 body notify. Always returns 0: a negative return would kill the whole
 * connection, so errors close only this stream. h3_request is unused (the
 * flow keeps its own). */
int
svr_tcp_egress_on_body(mqvpn_server_t *server, void *stream, xqc_h3_request_t *h3_request)
{
    void **slot = svr_stream_tcp_egress_flow_ptr(stream);
    svr_tcp_egress_flow_t *ef = slot ? (svr_tcp_egress_flow_t *)*slot : NULL;
    if (!ef) {
        /* role==CONNECT_TCP but no flow: rejected at request time, its
         * connect failed, or it was already torn down. Nothing will relay
         * this body — discard it rather than let xquic buffer it for as
         * long as the peer keeps sending (svr_tcp_egress_discard_body). */
        if (h3_request) svr_tcp_egress_discard_body(h3_request);
        return 0;
    }

    svr_tcp_egress_hold(ef);
    if (ef->state != EGRESS_FLOW_ACTIVE) {
        /* CONNECTING: the client is legally allowed to send body before our
         * 200 arrives, but there is no egress socket yet to send() it to.
         * Hold it (bounded) — svr_tcp_egress_on_connected relays it once the
         * flow goes ACTIVE. Leaving it in xquic instead is unbounded: xquic
         * keeps accepting body regardless (see svr_tcp_egress_discard_body). */
        (void)svr_tcp_egress_hold_connecting_body(server, ef);
    } else {
        (void)svr_tcp_egress_drain_body(server, ef);
    }
    svr_tcp_egress_release(ef);
    return 0;
}

/* fd ready on an ACTIVE flow. readable / writable are level-triggered. */
static void
svr_tcp_egress_on_relay_ready(mqvpn_server_t *server, svr_tcp_egress_flow_t *ef,
                              int readable, int writable)
{
    if (writable && ef->downlink_paused) {
        if (!svr_tcp_egress_flush_downlink_retry(server, ef)) return;
    }

    /* want_read is already off while withheld; guard a stale event. */
    if (readable && !ef->uplink_withheld) {
        uint8_t buf[TCP_EGRESS_RELAY_CHUNK];
        size_t relayed = 0;
        ssize_t n;
        for (;;) {
            /* relayed < budget here, so want >= 1 (a 0-byte read would look
             * like EOF). */
            size_t want = TCP_EGRESS_RELAY_BUDGET - relayed;
            if (want > sizeof(buf)) want = sizeof(buf);
            do {
                n = recv(ef->fd, buf, want, MSG_DONTWAIT);
            } while (n < 0 && errno == EINTR);
            if (n <= 0) break;
            /* Bytes arrived: activity, even if they end up stashed. */
            ef->last_activity_us = svr_now_us();
            ssize_t sent =
                MQVPN_TCP_EGRESS_H3_SEND_BODY(ef->h3_request, buf, (size_t)n, 0);
            /* Called from the reactor, outside any engine callback: the send
             * can run the engine, whose notifies may tear this flow down. */
            if (ef->doomed) return;
            if (sent == -XQC_EAGAIN) sent = 0; /* normalize: nothing accepted */
            if (sent < 0) {
                svr_tcp_egress_on_relay_error(server, ef, 0);
                return;
            }
            if ((size_t)sent < (size_t)n) {
                /* Return either way, so the status is not needed. */
                (void)svr_tcp_egress_stash_uplink(server, ef, buf + sent,
                                                  (size_t)n - (size_t)sent);
                return;
            }
            /* Yield after TCP_EGRESS_RELAY_BUDGET so other flows get a turn
             * (see tcp_egress.h). want_read stays set and readable is
             * level-triggered, so the rest is read on the next pass. */
            relayed += (size_t)sent;
            if (relayed >= TCP_EGRESS_RELAY_BUDGET) break;
        }
        if (n == 0) {
            /* EOF stays readable: drop want_read for good. */
            ef->egress_eof_seen = 1;
            svr_tcp_egress_update_fd_interest(server, ef);
            svr_tcp_egress_try_uplink_fin(server, ef);
            return;
        }
        if (n < 0 && errno != EAGAIN && errno != EWOULDBLOCK) {
            svr_tcp_egress_on_relay_error(server, ef, errno);
            return;
        }
    }

    svr_tcp_egress_update_fd_interest(server, ef);
}

void
svr_tcp_egress_fd_ready(mqvpn_server_t *server, int fd, void *fd_ctx, int readable,
                        int writable)
{
    svr_tcp_egress_flow_t *ef = (svr_tcp_egress_flow_t *)fd_ctx;
    if (!server || !ef) return;

    /* ef->fd is authoritative; fd is only checked. */
    assert(fd == ef->fd);
    (void)fd;

    svr_tcp_egress_hold(ef);
    if (ef->state == EGRESS_FLOW_CONNECTING && writable) {
        int soerr = 0;
        socklen_t len = sizeof(soerr);
        if (getsockopt(ef->fd, SOL_SOCKET, SO_ERROR, &soerr, &len) != 0) soerr = errno;
        if (soerr != 0) {
            svr_tcp_egress_fail_connect(server, ef, soerr);
        } else {
            svr_tcp_egress_on_connected(server, ef);
        }
    } else {
        svr_tcp_egress_on_relay_ready(server, ef, readable, writable);
    }
    svr_tcp_egress_release(ef);
}

void
svr_tcp_egress_tick(mqvpn_server_t *server, uint64_t now_us)
{
    if (!server) return;

    svr_tcp_egress_srv_ctx_t ctx;
    svr_get_tcp_egress_ctx(server, &ctx);
    /* tcp_idle_timeout_sec 0 = never evict. */
    int idle_evict_enabled = ctx.tcp_idle_timeout_sec != 0;
    uint64_t idle_us = (uint64_t)ctx.tcp_idle_timeout_sec * 1000000ULL;
    svr_tcp_egress_flow_t *ef = *ctx.flow_list_head;
    if (ef) svr_tcp_egress_hold(ef);
    while (ef) {
        /* Save next before possibly destroying ef — fail_connect() and
         * on_idle_evict() both unlink it (see the destroy-ownership note
         * above svr_tcp_egress_abort). Both also send on, or close, the
         * request from outside any engine callback, which can run the engine
         * and tear down OTHER flows too — including `next`. Holding `next`
         * keeps it allocated until this loop moves past it; a doomed `next`
         * was unlinked (next->next == NULL), which just ends this pass early,
         * and the rest is swept on the next tick. */
        svr_tcp_egress_flow_t *next = ef->next;
        if (next) svr_tcp_egress_hold(next);
        if (ef->doomed) {
            /* torn down by an earlier iteration's engine run */
        } else if (ef->state == EGRESS_FLOW_CONNECTING) {
            /* CONNECTING flows are never idle-evicted: they use
             * connect_deadline_us, not last_activity_us (which isn't even
             * meaningful yet — see that field's comment). */
            if (now_us >= ef->connect_deadline_us) {
                svr_tcp_egress_fail_connect(server, ef, ETIMEDOUT);
            }
        } else if (idle_evict_enabled && now_us > ef->last_activity_us &&
                   now_us - ef->last_activity_us > idle_us) {
            svr_tcp_egress_on_idle_evict(server, ef, ctx.tcp_idle_timeout_sec);
        }
        svr_tcp_egress_release(ef);
        ef = next;
    }
}

/* See tcp_egress.h. */
void
svr_tcp_egress_destroy_all(mqvpn_server_t *server)
{
    if (!server) return;

    svr_tcp_egress_srv_ctx_t ctx;
    svr_get_tcp_egress_ctx(server, &ctx);
    svr_tcp_egress_flow_t *ef = *ctx.flow_list_head;
    while (ef) {
        svr_tcp_egress_flow_t *next = ef->next;
        svr_tcp_egress_flow_destroy(server, ef);
        ef = next;
    }
}

// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2026 mp0rta and mqvpn contributors

/* Hybrid-mode ingress classifier (H1). Pure functions only — no
 * allocation, no state, no lwIP types may leak out of src/hybrid/. */
#ifndef MQVPN_HYBRID_CLASSIFIER_H
#define MQVPN_HYBRID_CLASSIFIER_H

#include <ctype.h>
#include <stddef.h>
#include <stdint.h>
#include <stdlib.h>
#include <string.h>
#ifdef _WIN32
#  include <winsock2.h>
#  include <ws2tcpip.h>
#else
#  include <arpa/inet.h>
#  include <netinet/in.h>
#endif
#include "ip_prefix.h" /* mqvpn_cidr_entry_t and its helpers */
#include "reorder.h"   /* mqvpn_flow_key_t, mqvpn_parse_l3l4 */

typedef enum {
    MQVPN_LANE_TCP,   /* IPv4/IPv6 TCP, hybrid enabled, tcp mode != raw */
    MQVPN_LANE_DGRAM, /* parseable UDP — reorder engine decides profile */
    MQVPN_LANE_RAW,   /* everything else — existing CONNECT-IP RAW */
} mqvpn_hybrid_lane_t;

typedef enum {
    MQVPN_HYBRID_TCP_STREAM = 0,
    MQVPN_HYBRID_TCP_RAW,
    MQVPN_HYBRID_TCP_AUTO,
} mqvpn_hybrid_tcp_mode_t;

/* Max entries in each of [Hybrid] EgressAllow / EgressDeny (server-only
 * connect-tcp egress ACL). Checked once per request, not per packet. */
#define MQVPN_EGRESS_ACL_MAX 32

/* Learn the client's IPv4 tunnel subnet from a CONNECT-IP ADDRESS_ASSIGN
 * (address in network order). The server assigns this client's own /32, so
 * a prefix narrower than /24 is widened to /24, the same assumption as the
 * client's "server IP is .1 in the same subnet"; /24 or wider is kept.
 * A prefix <= 0 leaves *out zeroed (family 0 = not learned, never matches).
 * Here rather than in mqvpn_client.c so the widening is unit-testable. */
static inline void
mqvpn_tunnel_subnet_learn(const uint8_t ip[4], int assigned_prefix,
                          mqvpn_cidr_entry_t *out)
{
    memset(out, 0, sizeof(*out));
    if (assigned_prefix <= 0) return; /* family stays 0: not learned */

    int plen = assigned_prefix < 24 ? assigned_prefix : 24;
    out->family = 4;
    out->prefix_len = (uint8_t)plen;
    out->net[0] = ip[0];
    out->net[1] = ip[1];
    out->net[2] = ip[2];
    out->net[3] = ip[3];
    mqvpn_cidr_premask(out->net, plen);
}

/* ADDRESS_ASSIGN IPv6 prefix (the server sends this client's own /128,
 * RFC 9484 §4.7.1) → width for the TUN address and the tunnel-subnet
 * carve-out: /113../128 becomes /112, like the v4 /32 → /24 rule above;
 * <= /112 is kept (older servers send the pool prefix). > 128 passes through
 * so an invalid value stays invalid (mqvpn_tunnel_subnet_learn_v6 rejects it). */
static inline int
mqvpn_tunnel_prefix6_effective(int capsule_prefix)
{
    return (capsule_prefix > 112 && capsule_prefix <= 128) ? 112 : capsule_prefix;
}

/* IPv6 counterpart of mqvpn_tunnel_subnet_learn, widened by
 * mqvpn_tunnel_prefix6_effective. A prefix <= 0 or > 128 leaves *out zeroed. */
static inline void
mqvpn_tunnel_subnet_learn_v6(const uint8_t ip6[16], int assigned_prefix,
                             mqvpn_cidr_entry_t *out)
{
    memset(out, 0, sizeof(*out));
    if (assigned_prefix <= 0 || assigned_prefix > 128) return;

    int plen = mqvpn_tunnel_prefix6_effective(assigned_prefix);
    out->family = 6;
    out->prefix_len = (uint8_t)plen;
    memcpy(out->net, ip6, 16);
    mqvpn_cidr_premask(out->net, plen);
}

/* Extract the IPv4 address embedded in a NAT64 or 6to4 IPv6 address into
 * v4 ([0..3], rest zero: the mqvpn_cidr_entry_t layout); returns 0 for any
 * other address, including v4-mapped. A NAT64 on an operator-chosen prefix
 * is not recognised.
 *  - NAT64 64:ff9b::/96 (RFC 6052 §2.1): IPv4 in the last 32 bits (§2.2).
 *  - 6to4 2002::/16 (RFC 3056 §2): packets go IPv6-in-IPv4 to the router at
 *    bits 16-47. RFC 3056 §9 says to drop a private, loopback, broadcast or
 *    multicast V4ADDR; Linux sit does not. */
static inline int
mqvpn_embedded_v4(const uint8_t addr[16], uint8_t v4[16])
{
    static const uint8_t nat64_wkp[12] = {0x00, 0x64, 0xff, 0x9b};
    const uint8_t *src;
    if (memcmp(addr, nat64_wkp, sizeof(nat64_wkp)) == 0)
        src = addr + 12;
    else if (addr[0] == 0x20 && addr[1] == 0x02)
        src = addr + 2;
    else
        return 0;
    memset(v4, 0, 16);
    memcpy(v4, src, 4);
    return 1;
}

/* Learn the server address the client dialed (network order, 4 or 16 bytes
 * by `family`) into out[2] (client_server_addr layout: /32 at [0], /128 at
 * [1]). Both entries are rewritten every call; an unknown family clears both.
 * A v4-mapped address is learned as IPv4. A NAT64 or 6to4 address (DNS64 on
 * an IPv6-only network) also fills [0] with its embedded IPv4, which is how
 * apps in the tunnel reach the server; a wrong guess only costs the lane. */
static inline void
mqvpn_dialed_server_learn(uint8_t family, const uint8_t *addr, mqvpn_cidr_entry_t out[2])
{
    static const uint8_t v4mapped[12] = {[10] = 0xff, [11] = 0xff};
    memset(out, 0, 2 * sizeof(out[0]));
    if (family == 6 && memcmp(addr, v4mapped, sizeof(v4mapped)) == 0) {
        family = 4;
        addr += sizeof(v4mapped);
    }
    if (family != 4 && family != 6) return;
    mqvpn_cidr_entry_t *e = &out[family == 6 ? 1 : 0];
    e->family = family;
    e->prefix_len = family == 6 ? 128 : 32;
    memcpy(e->net, addr, family == 6 ? 16 : 4);
    if (family == 6 && mqvpn_embedded_v4(addr, out[0].net)) {
        out[0].family = 4;
        out[0].prefix_len = 32;
    }
}

/* Static per-session policy. The tcp=auto per-flow verdict is made in
 * tcp_lane.c at flow creation; classify() applies only the static gates. */
typedef struct {
    int enabled;
    mqvpn_hybrid_tcp_mode_t tcp_mode;
    uint32_t tcp_max_flows;           /* consumed by tcp_lane.c */
    uint32_t tcp_idle_timeout_sec;    /* both sides (tcp_lane.c, svr_tcp_egress_tick):
                                       * evict a flow idle this long; 0 = never. */
    uint32_t tcp_connect_timeout_sec; /* server: egress connect() timeout */
    uint32_t tcp_max_global_flows;    /* server: cap on egress TCP fds across all
                                       * sessions (tcp_max_flows is per session);
                                       * svr_compute_egress_fd_budget may lower it. */

    /* Server-only egress ACL (connect-tcp destination policy).
     * egress_allow punches holes through the mandatory default-deny;
     * egress_deny adds extra blocks. Ignored by client-side classify(). */
    mqvpn_cidr_entry_t egress_allow[MQVPN_EGRESS_ACL_MAX];
    int n_egress_allow;
    mqvpn_cidr_entry_t egress_deny[MQVPN_EGRESS_ACL_MAX];
    int n_egress_deny;

    /* Client-only, learned at ADDRESS_ASSIGN, not a config key: the tunnel
     * subnet ([0] IPv4, [1] IPv6; family 0 = not learned). classify() keeps
     * TCP to it on the RAW lane: the server's egress ACL always denies the
     * tunnel subnet (svr_tcp_egress_acl_decide), so the TCP lane would only
     * reset it, while RAW works as with hybrid off. */
    mqvpn_cidr_entry_t client_tunnel_subnet[2];

    /* Client-only, runtime-learned, not a config key: the server address
     * this client dialed ([0] /32, [1] /128), set by
     * mqvpn_client_set_server_addr via mqvpn_dialed_server_learn. classify()
     * keeps TCP to it on the RAW lane: the server refuses its own addresses
     * on the TCP lane, while RAW reaches it as with hybrid off. The server's
     * other addresses are unknown here. */
    mqvpn_cidr_entry_t client_server_addr[2];
} mqvpn_hybrid_config_t;

/* Default for tcp_max_global_flows; the budget is min(this, rlimit headroom)
 * (svr_compute_egress_fd_budget). */
#define MQVPN_TCP_MAX_GLOBAL_FLOWS_DEFAULT 4096

/* Shared by mqvpn_hybrid_config_default and mqvpn_hybrid_config_sanitize. */
#define MQVPN_TCP_MAX_FLOWS_DEFAULT           256
#define MQVPN_TCP_CONNECT_TIMEOUT_SEC_DEFAULT 10

/* static inline: config sources call these and some test targets link them
 * without mqvpn_lib. */
static inline void
mqvpn_hybrid_config_default(mqvpn_hybrid_config_t *cfg)
{
    memset(cfg, 0, sizeof(*cfg));
    cfg->enabled = 0;
    cfg->tcp_mode = MQVPN_HYBRID_TCP_AUTO;
    cfg->tcp_max_flows = MQVPN_TCP_MAX_FLOWS_DEFAULT;
    cfg->tcp_idle_timeout_sec = 300;
    cfg->tcp_connect_timeout_sec = MQVPN_TCP_CONNECT_TIMEOUT_SEC_DEFAULT;
    cfg->tcp_max_global_flows = MQVPN_TCP_MAX_GLOBAL_FLOWS_DEFAULT;
    /* n_egress_allow / n_egress_deny already 0 from the memset above. */
}

static inline int
mqvpn_hybrid_config_validate(const mqvpn_hybrid_config_t *cfg)
{
    if (!cfg) return -1;
    if (cfg->tcp_mode > MQVPN_HYBRID_TCP_AUTO) return -1;
    if (cfg->tcp_max_flows == 0) return -1;
    if (cfg->tcp_connect_timeout_sec == 0) return -1;
    /* 0 would admit no flows: a misconfiguration, not an "off" switch. */
    if (cfg->tcp_max_global_flows == 0) return -1;
    return 0;
}

/* Reset each field validate would reject to its default, and only that
 * field: resetting the whole block would drop an operator's EgressDeny over
 * an unrelated typo. Returns the number of fields reset; names[] receives
 * their INI key names (up to max_names) so the caller can log them. */
static inline int
mqvpn_hybrid_config_sanitize(mqvpn_hybrid_config_t *cfg, const char **names,
                             int max_names)
{
    int n = 0;
    if (!cfg) return 0;
    if (cfg->tcp_mode > MQVPN_HYBRID_TCP_AUTO) {
        cfg->tcp_mode = MQVPN_HYBRID_TCP_AUTO;
        if (names && n < max_names) names[n] = "Tcp";
        n++;
    }
    if (cfg->tcp_max_flows == 0) {
        cfg->tcp_max_flows = MQVPN_TCP_MAX_FLOWS_DEFAULT;
        if (names && n < max_names) names[n] = "TcpMaxFlows";
        n++;
    }
    if (cfg->tcp_connect_timeout_sec == 0) {
        cfg->tcp_connect_timeout_sec = MQVPN_TCP_CONNECT_TIMEOUT_SEC_DEFAULT;
        if (names && n < max_names) names[n] = "TcpConnectTimeoutSec";
        n++;
    }
    if (cfg->tcp_max_global_flows == 0) {
        cfg->tcp_max_global_flows = MQVPN_TCP_MAX_GLOBAL_FLOWS_DEFAULT;
        if (names && n < max_names) names[n] = "TcpMaxGlobalFlows";
        n++;
    }
    /* A sanitized config must pass validate: keep the two in lockstep. */
    return n;
}

/* Classify one inner IP packet from TUN; fills *out_key (nullable) for TCP
 * and UDP. UDP → DGRAM. TCP → TCP lane iff enabled, tcp_mode != RAW, dst is
 * outside client_tunnel_subnet and not client_server_addr, and for IPv6 the
 * base Next Header is TCP and the addresses are ones lwIP accepts. Fragments,
 * ICMP, other and malformed → RAW. */
mqvpn_hybrid_lane_t mqvpn_hybrid_classify(const uint8_t *pkt, size_t len,
                                          const mqvpn_hybrid_config_t *pol,
                                          mqvpn_flow_key_t *out_key);

#endif

// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2026 mp0rta and mqvpn contributors

#include "classifier.h"

/* ::ffff:0:0/96 v4-mapped (RFC 4291 §2.5.5.2). */
static int
is_v4mapped(const uint8_t addr[16])
{
    for (int i = 0; i < 10; i++) {
        if (addr[i] != 0) return 0;
    }
    return addr[10] == 0xff && addr[11] == 0xff;
}

/* ff00::/8 multicast (RFC 4291 §2.7). */
static int
is_v6_multicast(const uint8_t addr[16])
{
    return addr[0] == 0xff;
}

/* :: unspecified (RFC 4291 §2.5.2). */
static int
is_unspecified(const uint8_t addr[16])
{
    for (int i = 0; i < 16; i++) {
        if (addr[i] != 0) return 0;
    }
    return 1;
}

/* IPv6 TCP addresses lwIP drops before accept, so they go RAW: v4-mapped
 * src or dst, multicast src or dst, and a :: source. A :: destination stays
 * eligible on purpose (pinned by test). */
static int
v6_lane_ineligible(const mqvpn_flow_key_t *key)
{
    return is_v4mapped(key->dst_ip) || is_v4mapped(key->src_ip) ||
           is_v6_multicast(key->src_ip) || is_v6_multicast(key->dst_ip) ||
           is_unspecified(key->src_ip);
}

/* v4 counterpart: a multicast or limited-broadcast address on either side.
 * lwIP drops such a segment before any pcb sees it — tcp_input refuses a
 * broadcast/multicast destination, ip4_input a broadcast/multicast source
 * (RFC 1122 3.2.1.3) — so a SYN laned here would park a PENDING_ACCEPT slot
 * that no accept ever claims. Route it RAW instead. */
static int
v4_addr_is_mcast_or_bcast(const uint8_t a[4])
{
    return (a[0] & 0xf0) == 0xe0 ||
           (a[0] == 0xff && a[1] == 0xff && a[2] == 0xff && a[3] == 0xff);
}

static int
v4_lane_ineligible(const mqvpn_flow_key_t *key)
{
    return v4_addr_is_mcast_or_bcast(key->dst_ip) ||
           v4_addr_is_mcast_or_bcast(key->src_ip);
}

mqvpn_hybrid_lane_t
mqvpn_hybrid_classify(const uint8_t *pkt, size_t len, const mqvpn_hybrid_config_t *pol,
                      mqvpn_flow_key_t *out_key)
{
    mqvpn_flow_key_t local;
    mqvpn_flow_key_t *key = out_key ? out_key : &local;

    switch (mqvpn_parse_l3l4(pkt, len, key)) {
    case MQVPN_L4_UDP: return MQVPN_LANE_DGRAM;
    case MQVPN_L4_TCP:
        if (!pol || !pol->enabled || pol->tcp_mode == MQVPN_HYBRID_TCP_RAW)
            return MQVPN_LANE_RAW;
        /* mqvpn_parse_l3l4 walks v6 extension headers, but lwIP drops TCP
         * behind one, so require the base Next Header to be TCP. The parser
         * already checked len >= 40. */
        if (key->ip_version == 6 && pkt[6] != MQVPN_IPPROTO_TCP) return MQVPN_LANE_RAW;
        if (key->ip_version == 6 && v6_lane_ineligible(key)) return MQVPN_LANE_RAW;
        if (key->ip_version == 4 && v4_lane_ineligible(key)) return MQVPN_LANE_RAW;
        /* Tunnel-subnet destinations stay RAW: the server-side connect-tcp
         * egress ACL rejects the tunnel subnet unconditionally (its check
         * precedes EgressAllow — svr_tcp_egress_acl_decide), so laning
         * such a flow guarantees a RESET where RAW keeps intra-VPN TCP
         * working exactly as with hybrid off. dst_ip is already network-
         * order bytes (same layout mqvpn_cidr_match expects), and an unset
         * subnet (family == 0 — not learned, or not a client) always
         * misses, so no separate gate is needed here. Matched against
         * whichever family this flow is: index 0 is the v4 entry, index 1
         * the v6 entry (mqvpn_hybrid_config_t.client_tunnel_subnet's
         * docstring). */
        if (mqvpn_cidr_match(&pol->client_tunnel_subnet[key->ip_version == 6 ? 1 : 0],
                             key->ip_version, key->dst_ip))
            return MQVPN_LANE_RAW;
        if (mqvpn_cidr_match(&pol->client_server_addr[key->ip_version == 6 ? 1 : 0],
                             key->ip_version, key->dst_ip))
            return MQVPN_LANE_RAW;
        return MQVPN_LANE_TCP;
    case MQVPN_L4_FRAGMENT:
    case MQVPN_L4_OTHER:
    case MQVPN_L4_MALFORMED:
    default: return MQVPN_LANE_RAW;
    }
}

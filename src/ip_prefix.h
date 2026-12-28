// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2026 mp0rta and mqvpn contributors

/* IP prefixes (CIDR ranges): parse, match, well-formedness. Pure functions,
 * no logging and no allocation. */
#ifndef MQVPN_IP_PREFIX_H
#define MQVPN_IP_PREFIX_H

#include <ctype.h>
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

/* RFC 9484 §4.7.1: a prefix length is at most the address length, and no
 * address bit beyond it is set. */
static inline int
mqvpn_ip_prefix_wellformed(uint8_t ip_ver, const uint8_t *addr, uint8_t prefix)
{
    unsigned bits = ip_ver == 4 ? 32 : 128;
    if (prefix > bits) return 0;
    for (unsigned bit = prefix; bit < bits; bit++)
        if (addr[bit / 8] & (0x80u >> (bit % 8))) return 0;
    return 1;
}

/* One parsed CIDR range (v4 or v6), network-byte-order, net pre-masked
 * (bits beyond prefix_len are zeroed) so a match test is a fixed bit-prefix
 * compare against the SAME byte layout the flow key uses (mqvpn_flow_key_t's
 * src_ip/dst_ip in reorder.h: v4 in [0..3], rest zero) — no host-order
 * conversion needed at the classifier gate. family 0 is the "unset"
 * sentinel (replaces the old mask==0 dual-use: a real 0.0.0.0/0 or ::/0 ACL
 * row now has its own family+prefix_len==0 shape, distinct from "never
 * learned"). */
typedef struct {
    uint8_t family;     /* 4 or 6; 0 = unset sentinel */
    uint8_t prefix_len; /* 0..32 (v4) or 0..128 (v6) */
    uint8_t net[16];    /* network-order, pre-masked; v4 in [0..3], rest zero */
} mqvpn_cidr_entry_t;

/* Zero any net[] bits beyond prefix_len (route-table convention: a
 * caller-supplied host part, e.g. "10.1.2.3/8", is silently normalized the
 * way route tables normally are). Shared by mqvpn_parse_cidr and
 * mqvpn_tunnel_subnet_learn{,_v6} so the masking logic can't drift between
 * them. prefix_len must already be validated into [0,128] by the caller. */
static inline void
mqvpn_cidr_premask(uint8_t net[16], int prefix_len)
{
    int full = prefix_len / 8;
    int rem = prefix_len % 8;
    if (rem) {
        uint8_t m = (uint8_t)(0xFF << (8 - rem));
        net[full] = (uint8_t)(net[full] & m);
        full++;
    }
    for (int i = full; i < 16; i++)
        net[i] = 0;
}

/* Single-site CIDR membership test, shared by the classifier's tunnel-
 * subnet gate and the server egress ACL's tunnel/allow/deny walks
 * (svr_tcp_egress_acl_decide). addr is network byte order, 16 bytes, v4 in
 * [0..3] — same layout as mqvpn_flow_key_t's src_ip/dst_ip, so callers never
 * need a host-order round trip. A family mismatch (including the e->family
 * == 0 unset sentinel) always misses; a real "match everything" row is
 * family + prefix_len == 0 (e.g. a parsed "0.0.0.0/0"), NOT the unset
 * sentinel — the two are no longer the same bit pattern, so no caller-side
 * gate is needed on top of this function anymore. Precondition (same as
 * mqvpn_cidr_premask): prefix_len is in [0,128]; every producer here
 * (mqvpn_parse_cidr, mqvpn_tunnel_subnet_learn{,_v6}, svr_get_egress_policy)
 * enforces it, but a prefix_len > 128 would drive full > 16 and over-read
 * addr[]/net[], so a careless future caller is fenced off with an explicit
 * guard rather than left to corrupt memory. */
static inline int
mqvpn_cidr_match(const mqvpn_cidr_entry_t *e, uint8_t family, const uint8_t addr[16])
{
    if (e->family == 0 || e->family != family) return 0;
    if (e->prefix_len > 128) return 0; /* malformed entry: fail closed, no over-read */

    int nbits = e->prefix_len;
    int full = nbits / 8;
    int rem = nbits % 8;
    for (int i = 0; i < full; i++) {
        if (addr[i] != e->net[i]) return 0;
    }
    if (rem) {
        uint8_t m = (uint8_t)(0xFF << (8 - rem));
        if ((addr[full] & m) != (e->net[full] & m)) return 0;
    }
    return 1;
}

/* Parse "a.b.c.d/n" (n = 0..32) or "x:x::.../n" (n = 0..128) into *out,
 * network-byte-order, net pre-masked so a caller-supplied host part (e.g.
 * "10.1.2.3/8") is quietly normalized the way route tables normally are.
 * Family is auto-detected by the presence of ':' in the address part
 * (bare-address/implicit-prefix forms are not accepted for either family,
 * and neither is surrounding whitespace). Returns 0 on success, -1 on
 * malformed input — this header has no logging dependency on purpose
 * (config.h pulls it in), so callers decide how/whether to log a failure.
 * static inline for the same reason mqvpn_hybrid_config_default is: src/
 * config.c, src/mqvpn_config.c, and test binaries that skip mqvpn_lib all
 * need this, and an out-of-line definition would need a .c home in every
 * one of those link sets. buf is sized for the longest valid full-form v6
 * literal ("xxxx:" x8 = 39 chars) plus the "/128" suffix and slack. */
static inline int
mqvpn_parse_cidr(const char *s, mqvpn_cidr_entry_t *out)
{
    if (!s || !out) return -1;

    char buf[INET6_ADDRSTRLEN + 8];
    size_t len = strlen(s);
    if (len == 0 || len >= sizeof(buf)) return -1;
    memcpy(buf, s, len + 1);

    char *slash = strchr(buf, '/');
    if (!slash) return -1;
    *slash = '\0';

    int is_v6 = strchr(buf, ':') != NULL;
    int max_prefix = is_v6 ? 128 : 32;

    uint8_t net[16];
    memset(net, 0, sizeof(net));
    if (is_v6) {
        if (inet_pton(AF_INET6, buf, net) != 1) return -1;
    } else {
        struct in_addr addr;
        if (inet_pton(AF_INET, buf, &addr) != 1) return -1;
        uint32_t hip = ntohl(addr.s_addr);
        net[0] = (uint8_t)(hip >> 24);
        net[1] = (uint8_t)(hip >> 16);
        net[2] = (uint8_t)(hip >> 8);
        net[3] = (uint8_t)(hip);
    }

    const char *prefix_str = slash + 1;
    if (!isdigit((unsigned char)*prefix_str)) return -1;
    char *end = NULL;
    long prefix = strtol(prefix_str, &end, 10);
    if (*end != '\0' || prefix < 0 || prefix > max_prefix) return -1;

    mqvpn_cidr_premask(net, (int)prefix);

    out->family = is_v6 ? 6 : 4;
    out->prefix_len = (uint8_t)prefix;
    memcpy(out->net, net, sizeof(net));
    return 0;
}

#endif /* MQVPN_IP_PREFIX_H */

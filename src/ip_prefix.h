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

/* One parsed CIDR range in the byte layout of mqvpn_flow_key_t's addresses
 * (network order, v4 in [0..3]), so matching needs no conversion. family 0
 * means unset; 0.0.0.0/0 is family 4 with prefix_len 0. */
typedef struct {
    uint8_t family;     /* 4 or 6; 0 = unset sentinel */
    uint8_t prefix_len; /* 0..32 (v4) or 0..128 (v6) */
    uint8_t net[16];    /* network-order, pre-masked; v4 in [0..3], rest zero */
} mqvpn_cidr_entry_t;

/* Zero the net[] bits beyond prefix_len, so "10.1.2.3/8" becomes 10.0.0.0/8
 * as in a route table. prefix_len must be in [0,128]. */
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

/* 1 when addr (layout of mqvpn_cidr_entry_t.net) is inside e. An unset
 * entry (family 0) or another family never matches; prefix_len 0 matches
 * every address of its family. An entry with prefix_len > 128 never
 * matches, rather than reading past net[]. */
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
 * pre-masked by mqvpn_cidr_premask. A ':' selects IPv6. The "/n" is
 * required and whitespace is rejected. Returns 0, or -1 on malformed input;
 * the caller logs. static inline because config.c, mqvpn_config.c and tests
 * that do not link mqvpn_lib all use it. */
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

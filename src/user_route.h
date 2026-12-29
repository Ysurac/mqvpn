// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2026 mp0rta and mqvpn contributors

#ifndef MQVPN_USER_ROUTE_H
#define MQVPN_USER_ROUTE_H

/* Prefixes routed to a user's tunnel (routed mode, a router's LAN): parsing
 * and matching, shared by the config setter and the server's route table. */

#include <stdint.h>
#include <stdio.h>
#include <string.h>
#ifdef _WIN32
#  include <winsock2.h>
#  include <ws2tcpip.h>
#else
#  include <arpa/inet.h>
#  include <sys/socket.h>
#endif

typedef struct {
    int af;           /* AF_INET or AF_INET6 */
    uint8_t addr[16]; /* network address, host bits cleared */
    int plen;
} mqvpn_prefix_t;

/* The shortest prefixes taken: a LAN, never a default route. */
#define MQVPN_ROUTE_MIN_PLEN4 8
#define MQVPN_ROUTE_MIN_PLEN6 16

/* 1 when the first plen bits of a and b are equal. */
static inline int
mqvpn_prefix_bits_eq(const uint8_t *a, const uint8_t *b, int plen)
{
    int full = plen / 8, rest = plen % 8;
    if (memcmp(a, b, (size_t)full) != 0) return 0;
    if (!rest) return 1;
    uint8_t mask = (uint8_t)(0xff00u >> rest);
    return (a[full] & mask) == (b[full] & mask);
}

/* "192.168.100.0/24" or "fd00:1::/64"; without a length, a host route. Host
 * bits are cleared. 0, or -1 for anything else or a prefix that is too short. */
static inline int
mqvpn_prefix_parse(const char *s, mqvpn_prefix_t *out)
{
    char buf[64];
    if (!s || !out || strlen(s) >= sizeof(buf)) return -1;
    snprintf(buf, sizeof(buf), "%s", s);
    int plen = -1;
    char *slash = strchr(buf, '/');
    if (slash) {
        *slash = '\0';
        const char *p = slash + 1;
        if (*p == '\0' || strlen(p) > 3) return -1;
        plen = 0;
        for (; *p; p++) {
            if (*p < '0' || *p > '9') return -1;
            plen = plen * 10 + (*p - '0');
        }
    }
    memset(out, 0, sizeof(*out));
    int max;
    if (inet_pton(AF_INET, buf, out->addr) == 1) {
        out->af = AF_INET;
        max = 32;
    } else if (inet_pton(AF_INET6, buf, out->addr) == 1) {
        out->af = AF_INET6;
        max = 128;
    } else {
        return -1;
    }
    if (plen < 0) plen = max;
    if (plen > max ||
        plen < (out->af == AF_INET ? MQVPN_ROUTE_MIN_PLEN4 : MQVPN_ROUTE_MIN_PLEN6))
        return -1;
    out->plen = plen;
    for (int bit = plen; bit < max; bit++)
        out->addr[bit / 8] &= (uint8_t) ~(0x80u >> (bit % 8));
    return 0;
}

/* 1 when addr (4 or 16 bytes of family af) is in p. */
static inline int
mqvpn_prefix_contains(const mqvpn_prefix_t *p, int af, const uint8_t *addr)
{
    return p->af == af && mqvpn_prefix_bits_eq(p->addr, addr, p->plen);
}

/* 1 when the two prefixes share an address. */
static inline int
mqvpn_prefix_overlaps(const mqvpn_prefix_t *a, const mqvpn_prefix_t *b)
{
    return a->af == b->af &&
           mqvpn_prefix_bits_eq(a->addr, b->addr, a->plen < b->plen ? a->plen : b->plen);
}

static inline int
mqvpn_prefix_equal(const mqvpn_prefix_t *a, const mqvpn_prefix_t *b)
{
    return a->af == b->af && a->plen == b->plen && memcmp(a->addr, b->addr, 16) == 0;
}

#endif /* MQVPN_USER_ROUTE_H */

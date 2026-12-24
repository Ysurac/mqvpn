// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2026 mp0rta and mqvpn contributors

#ifndef MQVPN_REORDER_H
#define MQVPN_REORDER_H

/*
 * reorder.h — foundation types for the flow-aware reorder-only datagram
 * delivery shim (design spec v2.5).
 *
 * This header is header-only (static inline) and dependency-light so it can be
 * unit-tested and linked into both the library and platform layers.
 *
 *   - wire header codec
 *   - flow identity: 5-tuple key, compare, and keyed hash
 *   - phase-1 config struct, defaults, and validation
 */

#include <stddef.h>
#include <stdint.h>
#include <string.h>

/* Public ABI enums (mqvpn_reorder_mode_t, mqvpn_reorder_profile_t) are owned by
 * the public header so config setters can take them. Do not redefine here. */
#include "libmqvpn.h"

/* ─────────────────────────── wire format ──────────────────────────────────
 *
 *  0                   1                   2                   3
 *  0 1 2 3 4 5 6 7 8 9 0 1 2 3 4 5 6 7 8 9 0 1 2 3 4 5 6 7 8 9 0 1
 * +-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
 * |     Flags     |            Sequence Number  (hi)               |
 * +-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
 * |                  Sequence Number (lo, 32 bits)                |
 * +-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
 *
 * Flags (1B): bits other than FLOW_RESET are written as 0 and ignored
 * Seq   (6B): 48-bit per-flow sequence number, big-endian
 * header = 7 bytes; inner IP packet follows at offset 7. It travels in a
 * CONNECT-IP datagram with Context ID MQVPN_CTX_REORDER (dgram_ctx.h), so
 * the receiver dispatches on the Context ID, not on the first payload byte.
 */

#define MQVPN_REORDER_FLAG_RESET 0x01 /* bit 0: FLOW_RESET */
#define MQVPN_REORDER_HDR_LEN    7    /* fixed header length */

/*
 * Encode a 7-byte reorder header into out7; only the low 48 bits of seq are
 * written.
 *
 * Invariant: a flow sends fewer than 2^48 packets. RX does not reconstruct
 * the seq mod 2^48, so a wrap would late-drop everything after it. That takes
 * years of saturation on one 5-tuple; add windowed seq reconstruction on RX if
 * that ever becomes real.
 */
static inline void
mqvpn_reorder_wire_encode(uint8_t *out7, uint8_t flags, uint64_t seq)
{
    out7[0] = flags;
    out7[1] = (uint8_t)(seq >> 40);
    out7[2] = (uint8_t)(seq >> 32);
    out7[3] = (uint8_t)(seq >> 24);
    out7[4] = (uint8_t)(seq >> 16);
    out7[5] = (uint8_t)(seq >> 8);
    out7[6] = (uint8_t)(seq);
}

/*
 * Decode a 7-byte reorder header. Returns 0 on success, -1 if len < 7
 * ("datagram length < header"). seq is the 48-bit big-endian value (high 16
 * bits of the uint64_t are always 0).
 */
static inline int
mqvpn_reorder_wire_decode(const uint8_t *in, size_t len, uint8_t *flags, uint64_t *seq)
{
    if (len < MQVPN_REORDER_HDR_LEN) {
        return -1;
    }
    *flags = in[0];
    *seq = ((uint64_t)in[1] << 40) | ((uint64_t)in[2] << 32) | ((uint64_t)in[3] << 24) |
           ((uint64_t)in[4] << 16) | ((uint64_t)in[5] << 8) | ((uint64_t)in[6]);
    return 0;
}

/* ─────────────────── capability negotiation (mqvpn-reorder) ────────────────
 *
 * The capability is advertised as an HTTP header on the CONNECT-IP
 * exchange. Wire name is lowercase "mqvpn-reorder" with value "v2". The client
 * sends it in its request when reorder is locally enabled; the server echoes it
 * in its 200 response only when it also has reorder enabled AND the client
 * advertised. A sender MUST observe the peer's advertisement before it
 * stamps any datagram (pre-negotiation traffic is RAW).
 */
#define MQVPN_REORDER_HDR_NAME  "mqvpn-reorder"
#define MQVPN_REORDER_HDR_VALUE "v2"

/* Returns 1 iff name[0..name_len) is the lowercase header name "mqvpn-reorder". */
static inline int
mqvpn_reorder_header_name_match(const void *name, size_t name_len)
{
    const size_t n = sizeof(MQVPN_REORDER_HDR_NAME) - 1;
    return name_len == n && memcmp(name, MQVPN_REORDER_HDR_NAME, n) == 0;
}

/* Returns 1 iff (name, value) is the mqvpn-reorder header with value
 * MQVPN_REORDER_HDR_VALUE. Shared by the client and server parsers. */
static inline int
mqvpn_reorder_header_match(const void *name, size_t name_len, const void *value,
                           size_t value_len)
{
    const size_t v = sizeof(MQVPN_REORDER_HDR_VALUE) - 1;
    return mqvpn_reorder_header_name_match(name, name_len) && value_len == v &&
           memcmp(value, MQVPN_REORDER_HDR_VALUE, v) == 0;
}

/* Advertise or echo mqvpn-reorder only when this side can receive
 * reordered packets. Without an rx engine (bad config, OOM) the peer would stamp
 * packets we then drop, so both ends fall back to RAW instead.
 * `rx_engine` is the opaque mqvpn_reorder_rx_t *. */
static inline int
mqvpn_reorder_should_advertise(mqvpn_reorder_mode_t mode, const void *rx_engine)
{
    return mode != MQVPN_REORDER_OFF && rx_engine != NULL;
}

/* ─────────────────────────── flow identity ────────────────────────────────
 *
 * Flow identity is the inner 5-tuple. Addresses/ports are NOT
 * normalized: forward and reverse directions are distinct flows, and IPv4 and
 * IPv6 are distinct flows. The key is never put on the wire; each
 * endpoint keys its local hash table by the full 5-tuple and may mix in a
 * per-process random seed for hash-flooding resistance (the seed need not
 * match the peer's).
 *
 * ports are stored in host byte order. IPv4 addresses use the first 4 bytes of
 * the 16-byte arrays with the remainder zeroed.
 */
typedef struct {
    uint8_t ip_version; /* 4 or 6 */
    uint8_t proto;      /* L4 protocol (UDP = 17) */
    uint16_t src_port;  /* host order */
    uint16_t dst_port;  /* host order */
    uint8_t src_ip[16]; /* v4 in [0..3], rest zero */
    uint8_t dst_ip[16];
} mqvpn_flow_key_t;

/* mqvpn_flow_key_hash() hashes the raw struct bytes, so the struct must have
 * no padding (1 + 1 + 2 + 2 + 16 + 16 = 38). */
_Static_assert(
    sizeof(mqvpn_flow_key_t) == 38,
    "mqvpn_flow_key_t must be padding-free: flow_key_hash reads raw struct bytes");

/* Returns 1 if the two 5-tuples are identical, 0 otherwise (logical flow
 * distinction is a full 5-tuple compare). */
static inline int
mqvpn_flow_key_eq(const mqvpn_flow_key_t *a, const mqvpn_flow_key_t *b)
{
    return a->ip_version == b->ip_version && a->proto == b->proto &&
           a->src_port == b->src_port && a->dst_port == b->dst_port &&
           memcmp(a->src_ip, b->src_ip, sizeof(a->src_ip)) == 0 &&
           memcmp(a->dst_ip, b->dst_ip, sizeof(a->dst_ip)) == 0;
}

/*
 * Keyed hash over the 5-tuple with a per-process seed: FNV-1a over the
 * raw struct bytes, which relies on the padding-free layout asserted above.
 * SipHash would be stronger against hash flooding.
 */
static inline uint64_t
mqvpn_flow_key_hash(const mqvpn_flow_key_t *k, uint64_t seed)
{
    const uint64_t fnv_prime = 1099511628211ULL;
    uint64_t h = 14695981039346656037ULL ^ seed;
    const uint8_t *p = (const uint8_t *)k;
    for (size_t i = 0; i < sizeof(*k); i++) {
        h ^= p[i];
        h *= fnv_prime;
    }
    return h;
}

/* ─────────────────── inner-IP L3/L4 parser ─────────────────────────────────
 *
 * mqvpn_parse_l3l4() walks a bare inner IP packet once and classifies it;
 * mqvpn_reorder_parse_5tuple() wraps it for the reorder TX gating path
 * and RX dispatch: 0 only for a parseable, non-fragmented UDP packet;
 * -1 for anything that must be sent RAW.
 */
#define MQVPN_IPPROTO_UDP 17
#define MQVPN_IPPROTO_TCP 6

/* IPv6 extension headers we walk through to reach the UDP/TCP header. */
#define MQVPN_IP6_HOPOPTS  0  /* Hop-by-Hop Options */
#define MQVPN_IP6_ROUTING  43 /* Routing */
#define MQVPN_IP6_FRAGMENT 44 /* Fragment → not eligible */
#define MQVPN_IP6_DSTOPTS  60 /* Destination Options */

/* Inner L3/L4 parse verdict. Reorder uses it through
 * mqvpn_reorder_parse_5tuple(); the hybrid classifier reads it directly.
 * *out is written only for the UDP/TCP verdicts. */
typedef enum {
    MQVPN_L4_UDP,
    MQVPN_L4_TCP,
    MQVPN_L4_FRAGMENT,  /* IPv4 MF/offset or IPv6 fragment ext header */
    MQVPN_L4_OTHER,     /* other L4 (ICMP, ...) or unwalkable v6 chain */
    MQVPN_L4_MALFORMED, /* truncated / not IPv4/IPv6 */
} mqvpn_l4_verdict_t;

static inline mqvpn_l4_verdict_t
mqvpn_parse_l3l4(const uint8_t *pkt, size_t len, mqvpn_flow_key_t *out)
{
    if (len < 1) {
        return MQVPN_L4_MALFORMED;
    }
    uint8_t version = (uint8_t)(pkt[0] >> 4);

    if (version == 4) {
        /* IPv4: need at least the 20-byte fixed header. */
        if (len < 20) {
            return MQVPN_L4_MALFORMED;
        }
        uint8_t ihl = (uint8_t)(pkt[0] & 0x0f);
        size_t hdr_len = (size_t)ihl * 4;
        if (ihl < 5 || len < hdr_len) {
            return MQVPN_L4_MALFORMED;
        }
        /* MF (0x2000) or a non-zero offset (low 13 bits) → FRAGMENT.
         * Checked before the protocol so a fragmented TCP/UDP packet is never
         * a TCP/UDP verdict. */
        uint16_t frag = (uint16_t)((pkt[6] << 8) | pkt[7]);
        if (frag & 0x3fff) {
            return MQVPN_L4_FRAGMENT;
        }
        uint8_t proto = pkt[9];
        if (proto != MQVPN_IPPROTO_UDP && proto != MQVPN_IPPROTO_TCP) {
            return MQVPN_L4_OTHER;
        }
        /* The UDP header (8 bytes) or the full fixed TCP header (20 bytes)
         * must fit after the IP header. */
        size_t l4_min = proto == MQVPN_IPPROTO_TCP ? 20 : 8;
        if (len < hdr_len + l4_min) {
            return MQVPN_L4_MALFORMED;
        }
        memset(out, 0, sizeof(*out));
        out->ip_version = 4;
        out->proto = proto;
        memcpy(out->src_ip, pkt + 12, 4);
        memcpy(out->dst_ip, pkt + 16, 4);
        out->src_port = (uint16_t)((pkt[hdr_len] << 8) | pkt[hdr_len + 1]);
        out->dst_port = (uint16_t)((pkt[hdr_len + 2] << 8) | pkt[hdr_len + 3]);
        return proto == MQVPN_IPPROTO_TCP ? MQVPN_L4_TCP : MQVPN_L4_UDP;
    }

    if (version == 6) {
        /* IPv6: 40-byte fixed header, then walk the extension-header chain. */
        if (len < 40) {
            return MQVPN_L4_MALFORMED;
        }
        uint8_t next = pkt[6];
        size_t off = 40;
        /* Cap the extension-header walk. */
        for (int i = 0; i < 16; i++) {
            if (next == MQVPN_IPPROTO_UDP || next == MQVPN_IPPROTO_TCP) {
                /* Same L4 length rule as IPv4. */
                size_t l4_min = next == MQVPN_IPPROTO_TCP ? 20 : 8;
                if (len < off + l4_min) {
                    return MQVPN_L4_MALFORMED;
                }
                memset(out, 0, sizeof(*out));
                out->ip_version = 6;
                out->proto = next;
                memcpy(out->src_ip, pkt + 8, 16);
                memcpy(out->dst_ip, pkt + 24, 16);
                out->src_port = (uint16_t)((pkt[off] << 8) | pkt[off + 1]);
                out->dst_port = (uint16_t)((pkt[off + 2] << 8) | pkt[off + 3]);
                return next == MQVPN_IPPROTO_TCP ? MQVPN_L4_TCP : MQVPN_L4_UDP;
            }
            if (next == MQVPN_IP6_FRAGMENT) {
                return MQVPN_L4_FRAGMENT; /* fragmented */
            }
            if (next == MQVPN_IP6_HOPOPTS || next == MQVPN_IP6_ROUTING ||
                next == MQVPN_IP6_DSTOPTS) {
                /* next(1) + hdr_ext_len(1, 8-octet units beyond the first 8) */
                if (len < off + 2) {
                    return MQVPN_L4_MALFORMED;
                }
                uint8_t hdr_ext_len = pkt[off + 1];
                size_t ext_bytes = (size_t)(hdr_ext_len + 1) * 8;
                next = pkt[off];
                off += ext_bytes;
                if (off > len) {
                    return MQVPN_L4_MALFORMED;
                }
                continue;
            }
            /* Unknown / unsupported next-header (e.g. ICMPv6). */
            return MQVPN_L4_OTHER;
        }
        return MQVPN_L4_OTHER; /* chain too long */
    }

    return MQVPN_L4_MALFORMED; /* not IPv4 or IPv6 */
}

/* 0 only for a parseable, non-fragmented UDP packet; -1 otherwise. */
static inline int
mqvpn_reorder_parse_5tuple(const uint8_t *pkt, size_t len, mqvpn_flow_key_t *out)
{
    return mqvpn_parse_l3l4(pkt, len, out) == MQVPN_L4_UDP ? 0 : -1;
}

/* ───────────────────────────── config ─────────────────────────────────────
 *
 * The builder API, INI and JSON
 * surfaces all translate into this struct.
 */

#define MQVPN_REORDER_MAX_RULES 16

/* A single port/protocol → profile rule (repeated [ReorderRule]). */
typedef struct {
    uint8_t proto; /* L4 protocol (UDP = 17) */
    uint16_t port; /* matched against src or dst (host order) */
    mqvpn_reorder_profile_t profile;
    uint32_t explicit_wait_ms; /* per-rule override; 0 = unset */
    uint32_t explicit_cap;     /* per-rule override; 0 = unset */
    uint32_t resolved_wait_ms; /* filled by finalize */
    uint32_t resolved_cap;     /* filled by finalize */
} mqvpn_reorder_rule_t;

/* Map a profile to its (wait_ms, cap) preset. Returns 1 and writes both outputs
 * when the profile carries a preset; returns 0 and leaves outputs untouched for
 * profiles with no preset (low_latency / default_udp). */
static inline int
mqvpn_reorder_profile_preset(mqvpn_reorder_profile_t profile, uint32_t *wait_ms,
                             uint32_t *cap)
{
    switch (profile) {
    case MQVPN_RPROF_QUIC_BULK:
    case MQVPN_RPROF_CELLULAR_BOND:
        *wait_ms = 50;
        *cap = 1024;
        return 1;
    case MQVPN_RPROF_FIBER_LTE:
        *wait_ms = 50;
        *cap = 2048;
        return 1;
    default: return 0; /* low_latency / default_udp: no preset */
    }
}

typedef struct {
    mqvpn_reorder_mode_t mode; /* master gate (enabled) */

    /* receiver-side */
    uint32_t max_wait_ms;               /* v1 fixed gap wait */
    uint32_t cap_packets_per_flow;      /* ring.cap, must be power of two */
    uint64_t max_buffer_bytes_per_flow; /* per-flow byte limit */
    uint16_t classify_window; /* ACK-direction classify window; 0 = demotion disabled */
    uint16_t ack_demote_max_large_packets; /* demote threshold (count) */
    uint32_t small_packet_threshold_bytes; /* inner UDP payload small/large split */

    /* sender + receiver reset coordination */
    uint32_t reset_mark_packets;  /* K: FLOW_RESET marks on new flow */
    uint32_t reset_idle_grace_ms; /* honor FLOW_RESET when idle > this */

    /* table + pool limits */
    uint32_t max_flows;                /* per-table cap (both sides) */
    uint64_t global_max_buffer_bytes;  /* shared pool limit */
    uint32_t ingress_idle_timeout_sec; /* inbound (receiver) idle eviction */
    uint32_t egress_idle_timeout_sec;  /* outbound (sender) idle eviction */

    /* internal/test knob — not exposed via any public setter */
    int eval_force_no_demotion;

    /* set when MaxWaitMs/CapPackets was given explicitly, so the global value
     * overrides a profile preset (see mqvpn_reorder_config_finalize). */
    uint8_t has_explicit_wait;
    uint8_t has_explicit_cap;

    mqvpn_reorder_rule_t rules[MQVPN_REORDER_MAX_RULES];
    int n_rules;
} mqvpn_reorder_config_t;

/* First rule whose proto matches and port == src or dst; NULL if none. Shared by
 * TX (eligibility) and RX (per-flow wait/cap) so the match is identical. */
static inline const mqvpn_reorder_rule_t *
mqvpn_reorder_match_rule(const mqvpn_reorder_config_t *cfg, const mqvpn_flow_key_t *key)
{
    for (int i = 0; i < cfg->n_rules; i++) {
        const mqvpn_reorder_rule_t *r = &cfg->rules[i];
        if (r->proto != key->proto) continue;
        if (r->port == key->src_port || r->port == key->dst_port) return r;
    }
    return NULL;
}

/* A per-flow ring cap must be a non-zero power of two (ring index masking). */
static inline int
mqvpn_reorder_cap_is_valid(uint32_t cap)
{
    return cap != 0 && (cap & (cap - 1)) == 0;
}

/* Largest per-flow ring cap the receiver uses (a power of two). The slot array
 * of a flow costs up to 32 bytes per slot at full span (2 MiB at this cap), so the RX
 * engine clamps a larger configured cap to it. */
#define MQVPN_REORDER_CAP_MAX 65536u

/* Resolve each rule's effective (wait,cap): rule-explicit > global-explicit >
 * profile-preset > builtin. Idempotent. Run AFTER full config parse (rule- and
 * global-explicit arrive in separate sections). Tiers 2 & 4 intentionally read
 * the same storage (cfg->max_wait_ms holds the builtin default when not explicit;
 * has_explicit_* only lets a global value punch through a preset). resolved_cap
 * is forced to a non-zero power of two (defends against a bad explicit cap that
 * slipped parse). */
static inline void
mqvpn_reorder_config_finalize(mqvpn_reorder_config_t *cfg)
{
    for (int i = 0; i < cfg->n_rules; i++) {
        mqvpn_reorder_rule_t *r = &cfg->rules[i];
        uint32_t pw = 0, pc = 0;
        int has_preset = mqvpn_reorder_profile_preset(r->profile, &pw, &pc);
        r->resolved_wait_ms =
            /* default_udp never reorders (TX never stamps it); wait 0 makes RX
             * pass it through without a ring, and no explicit wait overrides it. */
            r->profile == MQVPN_RPROF_DEFAULT_UDP ? 0u
            : r->explicit_wait_ms                 ? r->explicit_wait_ms
            : cfg->has_explicit_wait              ? cfg->max_wait_ms
            : has_preset                          ? pw
                                                  : cfg->max_wait_ms;
        /* An invalid per-rule cap counts as unset, so the global tier still applies. */
        uint32_t rcap = r->explicit_cap;
        if (!mqvpn_reorder_cap_is_valid(rcap)) rcap = 0;
        uint32_t cap = rcap                    ? rcap
                       : cfg->has_explicit_cap ? cfg->cap_packets_per_flow
                       : has_preset            ? pc
                                               : cfg->cap_packets_per_flow;
        /* Every tier is already a power of two; fall back to builtin if not. */
        if (!mqvpn_reorder_cap_is_valid(cap)) cap = 1024;
        r->resolved_cap = cap;
    }
}

/* ─────────────────────────── RX statistics ────────────────────────────────
 *
 * Receiver counters, returned by mqvpn_reorder_rx_get_stats. One wait
 * period is one run of the gap timer: it starts when the buffer goes
 * non-empty, or restarts when a period ends with packets still buffered, and
 * covers every gap below the reordering mark at that moment. Each period ends
 * in exactly one of filled / timeout / overflow / demote / reset:
 *
 *   gap_count = gap_filled_count + gap_timeout_count + gap_overflow_count
 *             + gap_demote_count  + gap_reset_count
 */

/* added-latency histogram: smallest i with residence_us <= bound[i].
 * bucket[0] == residence 0 (in-order pass-through). bucket[11] == overflow (>512ms). */
#define MQVPN_REORDER_LAT_BUCKETS 12

typedef struct {
    uint64_t delivered_count;
    uint64_t too_late_drop_count;
    uint64_t too_far_ahead_drop_count; /* always 0: see window_slide_count */
    uint64_t duplicate_drop_count;
    uint64_t per_flow_limit_drop_count;
    uint64_t pool_drop_count;
    uint64_t reset_discard_count; /* old-epoch buffered packets discarded on reset */
    uint64_t gap_count;           /* wait periods started (arm or restart) */
    uint64_t gap_filled_count;    /* periods ended by in-order delivery to the mark */
    uint64_t gap_timeout_count;   /* periods ended by timeout skip */
    uint64_t gap_overflow_count;  /* periods ended by overflow_flush
                                   * or by a window slide */
    uint64_t gap_demote_count;    /* periods ended by ACK demote flush */
    uint64_t gap_reset_count;     /* periods ended by FLOW_RESET discard */
    uint64_t ack_demote_count;    /* flows demoted to pass-through */
    uint64_t residence_bucket[MQVPN_REORDER_LAT_BUCKETS]; /* added-latency histogram */
    uint64_t residence_max_us;                            /* exact max residence */
    /* Arrivals at or beyond expected + cap, each of which slid the window.
     * Counts arrivals, not losses: one outage adds up to cap. Steady
     * growth under load means the window is too small for rate x hold time
     * (raise CapPackets and MaxBytesPerFlow). Kept last in the struct. */
    uint64_t window_slide_count;
} mqvpn_reorder_stats_t;

/* Layout fingerprint of mqvpn_reorder_stats_t: sizeof plus the offsets of the
 * counters other modules read. A consumer built separately (the iOS extension)
 * compares it with mqvpn_reorder_stats_layout_id() and refuses to read the
 * struct on mismatch. */
#define MQVPN_REORDER_STATS_LAYOUT_ID                                       \
    (((uint64_t)sizeof(mqvpn_reorder_stats_t) << 0) ^                       \
     ((uint64_t)offsetof(mqvpn_reorder_stats_t, delivered_count) << 8) ^    \
     ((uint64_t)offsetof(mqvpn_reorder_stats_t, gap_count) << 16) ^         \
     ((uint64_t)offsetof(mqvpn_reorder_stats_t, gap_filled_count) << 24) ^  \
     ((uint64_t)offsetof(mqvpn_reorder_stats_t, gap_timeout_count) << 32) ^ \
     ((uint64_t)offsetof(mqvpn_reorder_stats_t, ack_demote_count) << 40))

/* Returns MQVPN_REORDER_STATS_LAYOUT_ID as compiled into THIS library, so a
 * consumer can detect a stale/mismatched libmqvpn.a at runtime. */
uint64_t mqvpn_reorder_stats_layout_id(void);

/* Added-latency percentiles over the residence histogram (non-static so the
 * control API can link them). _percentile spans all buckets (includes the
 * residence-0 in-order packets); _buffered_percentile starts at bucket 1 so it
 * reflects only packets that actually waited in the reorder buffer. Both return
 * milliseconds. */
double mqvpn_reorder_latency_percentile(const mqvpn_reorder_stats_t *st, double q);
double mqvpn_reorder_latency_buffered_percentile(const mqvpn_reorder_stats_t *st,
                                                 double q);

/* Fold every counter of `src`, histogram and max included, into `dst`. The
 * server's cross-connection totals use it so a new field is never missed. */
void mqvpn_reorder_stats_accumulate(mqvpn_reorder_stats_t *dst,
                                    const mqvpn_reorder_stats_t *src);

/* Populate cfg with the default values. */
static inline void
mqvpn_reorder_config_default(mqvpn_reorder_config_t *cfg)
{
    memset(cfg, 0, sizeof(*cfg));
    cfg->mode = MQVPN_REORDER_OFF;
    cfg->max_wait_ms = 30;
    cfg->cap_packets_per_flow = 1024;
    cfg->max_buffer_bytes_per_flow = 1572864ULL;
    cfg->classify_window = 64;
    cfg->ack_demote_max_large_packets = 3;
    cfg->small_packet_threshold_bytes = 200;
    cfg->reset_mark_packets = 8;
    cfg->reset_idle_grace_ms = 10000;
    cfg->max_flows = 65536;
    cfg->global_max_buffer_bytes = 67108864ULL;
    cfg->ingress_idle_timeout_sec = 30;
    cfg->egress_idle_timeout_sec = 300;
    cfg->eval_force_no_demotion = 0;
    cfg->has_explicit_wait = 0;
    cfg->has_explicit_cap = 0;
    cfg->n_rules = 0;
}

/*
 * Validate cross-side invariants. Returns 0 if valid, -1 otherwise.
 *   - ingress_idle must be strictly less than egress_idle (receiver idle
 *     eviction must fire before the sender's, so the reset backstop holds).
 *   - cap_packets_per_flow must be a non-zero power of two (ring index).
 */
static inline int
mqvpn_reorder_config_validate(const mqvpn_reorder_config_t *cfg)
{
    if (cfg->ingress_idle_timeout_sec >= cfg->egress_idle_timeout_sec) {
        return -1;
    }
    if (!mqvpn_reorder_cap_is_valid(cfg->cap_packets_per_flow)) {
        return -1;
    }
    return 0;
}

#endif /* MQVPN_REORDER_H */

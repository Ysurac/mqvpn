// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2026 mp0rta and mqvpn contributors

#ifndef MQVPN_REORDER_GATE_H
#define MQVPN_REORDER_GATE_H

/*
 * reorder_gate.h — TUN-ingress reorder gating (STAMP / RAW / DROP_MTU)
 * and the rate-limited ICMP Packet-Too-Big it calls for, shared by the client
 * and server. Header-only with no xquic headers. Callers pass in the clocks
 * and the PTB source address, the parts that differ between them.
 */

#include <stddef.h>
#include <stdint.h>
#include <string.h>

#include "dgram_ctx.h"  /* MQVPN_CTX_IP, MQVPN_CTX_REORDER */
#include "icmp.h"       /* mqvpn_icmp_send_v4/_v6, mqvpn_ptb_bucket_t */
#include "reorder_tx.h" /* mqvpn_reorder_tx_peek, MQVPN_REORDER_HDR_LEN */

#ifdef __cplusplus
extern "C" {
#endif

/* ───────────────────────── reorder-TX gate decision ────────────────────────
 *
 * Until the peer advertises mqvpn-reorder everything stays RAW.
 * udp_mss is the largest inner packet that fits the DATAGRAM without the
 * reorder header; a STAMP spends MQVPN_REORDER_HDR_LEN of it.
 */
typedef enum {
    MQVPN_RGATE_STAMP, /* peek->hdr filled: caller stamps and sends */
    MQVPN_RGATE_RAW,   /* proceed RAW (no header prepended) */
    /* Both DROP verdicts: drop and consider a PTB via mqvpn_rgate_send_ptb()
     * with *out_mtu. Split only so callers can log them differently. */
    MQVPN_RGATE_DROP_REORDER_MTU, /* stamped form would exceed the DATAGRAM
                                   * budget; out_mtu = reorder-reduced
                                   * effective MTU (udp_mss - HDR_LEN) */
    MQVPN_RGATE_DROP_RAW_MTU,     /* RAW packet exceeds tunnel capacity;
                                   * out_mtu = udp_mss */
} mqvpn_rgate_verdict_t;

/*
 * Decide STAMP / RAW / DROP for one inner packet read from TUN. reorder_tx may
 * be NULL. peek is written whenever the reorder branch runs, but hdr/flow are
 * meaningful only on STAMP. *out_mtu is written only on the DROP verdicts.
 */
static inline mqvpn_rgate_verdict_t
mqvpn_rgate_decide(mqvpn_reorder_tx_t *reorder_tx, int peer_reorder_supported,
                   mqvpn_reorder_mode_t reorder_mode, const uint8_t *pkt, size_t len,
                   uint64_t now_us, uint32_t udp_mss, mqvpn_reorder_tx_peek_t *peek,
                   size_t *out_mtu)
{
    if (reorder_tx && peer_reorder_supported && reorder_mode != MQVPN_REORDER_OFF &&
        udp_mss > 0) {
        mqvpn_reorder_tx_action_t act =
            mqvpn_reorder_tx_peek(reorder_tx, pkt, len, now_us, udp_mss, peek);
        if (act == MQVPN_REORDER_TX_STAMP) {
            return MQVPN_RGATE_STAMP;
        } else if (act == MQVPN_REORDER_TX_DROP_MTU) {
            /* Advertise the MTU reduced by the reorder header. */
            *out_mtu =
                udp_mss > MQVPN_REORDER_HDR_LEN ? udp_mss - MQVPN_REORDER_HDR_LEN : 0;
            return MQVPN_RGATE_DROP_REORDER_MTU;
        }
        /* MQVPN_REORDER_TX_RAW falls through to the RAW/oversize check. */
    }

    /* A RAW packet that exceeds the tunnel. */
    if (udp_mss > 0 && len > udp_mss) {
        *out_mtu = udp_mss;
        return MQVPN_RGATE_DROP_RAW_MTU;
    }

    return MQVPN_RGATE_RAW;
}

/*
 * A framed packet leaves the datagram queue (dgram_fq.h): give it its reorder
 * sequence now, so a packet the queue dropped leaves no gap for the receiver
 * to wait on. off is where the reorder header was framed, the inner packet
 * follows it. Verdicts as mqvpn_rgate_decide:
 *   STAMP: the header is written into the frame, *out is frame.
 *   RAW (its send_flow is gone and the table is full): *out is the frame
 *        without the header, made by moving what precedes it. On a refused
 *        send, mqvpn_rgate_unmove() puts the frame back for the next try.
 *   DROP_*: the packet no longer fits.
 * The caller commits the peek once the send was accepted.
 */
static inline mqvpn_rgate_verdict_t
mqvpn_rgate_restamp(mqvpn_reorder_tx_t *reorder_tx, int peer_reorder_supported,
                    mqvpn_reorder_mode_t reorder_mode, uint8_t *frame, size_t len,
                    size_t off, uint64_t now_us, uint32_t udp_mss,
                    mqvpn_reorder_tx_peek_t *peek, uint8_t **out, size_t *out_len)
{
    size_t mtu = 0;
    size_t inner = off + MQVPN_REORDER_HDR_LEN;
    mqvpn_rgate_verdict_t rv =
        mqvpn_rgate_decide(reorder_tx, peer_reorder_supported, reorder_mode,
                           frame + inner, len - inner, now_us, udp_mss, peek, &mtu);
    *out = frame;
    *out_len = len;
    if (rv == MQVPN_RGATE_STAMP) {
        memcpy(frame + off, peek->hdr, MQVPN_REORDER_HDR_LEN);
    } else if (rv == MQVPN_RGATE_RAW) {
        mqvpn_dgram_strip_ext(frame, len, off, MQVPN_REORDER_HDR_LEN, out, out_len);
    }
    return rv;
}

static inline void
mqvpn_rgate_unmove(uint8_t *frame, size_t off)
{
    mqvpn_dgram_unstrip_ext(frame, off, MQVPN_REORDER_HDR_LEN, MQVPN_CTX_REORDER);
}

/*
 * Send a rate-limited ICMP(v6) Packet-Too-Big for a dropped packet. `addr_ok`
 * says whether the caller has a usable source address of that family; when
 * false, or when the packet may draw no ICMP error (see icmp.h), no token is
 * spent. `src_ip` is 4 or 16 bytes per `ip_ver`. A v4 mtu above 16 bits
 * clamps to 0xFFFF. Returns 1 if the ICMP was sent.
 */
static inline int
mqvpn_rgate_send_ptb(mqvpn_ptb_bucket_t *bucket, int64_t now_ms, uint8_t ip_ver,
                     int addr_ok, const uint8_t *src_ip, size_t mtu,
                     mqvpn_tun_output_fn tun_output, void *user_ctx, const uint8_t *pkt,
                     size_t len)
{
    if (!addr_ok) return 0;
    mqvpn_icmp_result_t r =
        ip_ver == 4
            ? mqvpn_icmp_send_v4(tun_output, user_ctx, bucket, now_ms, src_ip, 3, 4,
                                 (mtu > 0xFFFF) ? 0xFFFF : (uint16_t)mtu, pkt, len)
            : mqvpn_icmp_send_v6(tun_output, user_ctx, bucket, now_ms, src_ip, 2, 0,
                                 (uint32_t)mtu, pkt, len);
    return r == MQVPN_ICMP_SENT;
}

#ifdef __cplusplus
}
#endif

#endif /* MQVPN_REORDER_GATE_H */

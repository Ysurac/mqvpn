// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2026 mp0rta and mqvpn contributors

#include "dgram_tx.h"

#include <inttypes.h>
#include <stdarg.h>
#include <stdbool.h>
#include <stdio.h>
#include <stdlib.h>

#include "dgram_ctx.h"
#include "dgram_frame.h"
#include "flow_sched.h"
#include "icmp.h"
#include "mqvpn_path_stats.h"
#include "mqvpn_scheduler.h"
#include "reorder_gate.h"

#if defined(__GNUC__) || defined(__clang__)
static void tx_log(mqvpn_dgram_tx_t *tx, mqvpn_log_level_t level, const char *fmt, ...)
    __attribute__((format(printf, 3, 4)));
#endif

static void
tx_log(mqvpn_dgram_tx_t *tx, mqvpn_log_level_t level, const char *fmt, ...)
{
    char buf[256];
    va_list ap;
    va_start(ap, fmt);
    vsnprintf(buf, sizeof(buf), fmt, ap);
    va_end(ap);
    tx->ops->log(tx->owner, level, buf);
}

void
mqvpn_dgram_tx_init(mqvpn_dgram_tx_t *tx, const mqvpn_dgram_tx_ops_t *ops, void *owner,
                    uint64_t *sent_total, mqvpn_scheduler_t sched,
                    mqvpn_reorder_mode_t reorder_mode, int dec_ttl)
{
    tx->ops = ops;
    tx->owner = owner;
    tx->sent_total = sent_total;
    tx->sched = sched;
    tx->reorder_mode = reorder_mode;
    tx->dec_ttl = dec_ttl;
}

/* The datagram capacity for an inner packet, 0 while xquic has reported none. */
static size_t
tx_udp_mss(const mqvpn_dgram_tx_t *tx)
{
    if (tx->dgram_mss == 0) return 0;
    return xqc_h3_ext_masque_udp_mss(tx->dgram_mss, tx->masque_stream_id, MQVPN_CTX_IP);
}

static int
tx_fq_waiting(const mqvpn_dgram_tx_t *tx)
{
    return tx->dgram_fq && !mqvpn_dgram_fq_empty(tx->dgram_fq);
}

/* One xquic datagram send. path_id UINT64_MAX = the ordinary scheduled send
 * (with the flow-hash hint), anything else pins the copy to that xquic path.
 * tx->test_send (tests only) replaces both. */
static xqc_int_t
tx_xqc_send(mqvpn_dgram_tx_t *tx, const uint8_t *buf, size_t n, uint64_t *dgram_id,
            uint32_t flow_hash, uint64_t path_id)
{
    if (tx->test_send) return tx->test_send(tx->test_send_ud, path_id, buf, n, dgram_id);
    if (path_id != UINT64_MAX)
        return xqc_h3_ext_datagram_send_on_path(tx->h3_conn, (void *)buf, n, dgram_id,
                                                mqvpn_dgram_qos_level(tx->sched),
                                                path_id);
    xqc_conn_set_dgram_flow_hash(xqc_h3_conn_get_xqc_conn(tx->h3_conn), flow_hash);
    return xqc_h3_ext_datagram_send(tx->h3_conn, (void *)buf, n, dgram_id,
                                    mqvpn_dgram_qos_level(tx->sched));
}

/* A queued frame carrying the dedup header leaves the queue. While dedup is
 * on it takes its number now (written in place; tx_fq_send takes it once the
 * send is accepted), so a packet the queue dropped leaves no gap for the
 * receiver's window. Once dedup is off the frame is made a plain one, as
 * mqvpn_rgate_restamp does for reorder. Returns -1 for a packet the capacity
 * no longer holds: dropped with a Packet Too Big. */
static int
tx_fq_dedup_prepare(mqvpn_dgram_tx_t *tx, uint8_t *frame, size_t off, size_t udp_mss,
                    uint8_t **out, size_t *len)
{
    const size_t inner_len = *len - off - MQVPN_DEDUP_HDR_LEN;
    /* the header counts against the packet only while it is sent */
    size_t room = udp_mss;
    if (tx->dedup_on)
        room = udp_mss > MQVPN_DEDUP_HDR_LEN ? udp_mss - MQVPN_DEDUP_HDR_LEN : 0;
    if (udp_mss > 0 && inner_len > room) {
        const uint8_t *inner = frame + off + MQVPN_DEDUP_HDR_LEN;
        tx->ops->send_ptb(tx->owner, inner[0] >> 4, room, inner, inner_len);
        return -1;
    }
    if (tx->dedup_on) {
        mqvpn_dedup_put_seq(frame + off, tx->dedup_next_seq);
    } else {
        mqvpn_dgram_strip_ext(frame, *len, off, MQVPN_DEDUP_HDR_LEN, out, len);
    }
    return 0;
}

static int
tx_fq_send(void *ctx, uint32_t flow_hash, size_t stamp_off, uint8_t *frame, size_t len)
{
    mqvpn_dgram_tx_t *tx = ctx;
    const uint64_t now = tx->drain_now;
    const uint32_t gen = tx->gen;
    uint64_t dgram_id;
    uint8_t *out = frame;
    mqvpn_rgate_verdict_t rv = MQVPN_RGATE_RAW;
    mqvpn_reorder_tx_peek_t peek = {0};
    /* the Context ID byte before the header says which header it is */
    const int is_dedup = stamp_off && frame[stamp_off - 1] == MQVPN_CTX_DEDUP;
    if (stamp_off) {
        size_t udp_mss = tx_udp_mss(tx);
        if (is_dedup) {
            if (tx_fq_dedup_prepare(tx, frame, stamp_off, udp_mss, &out, &len) < 0)
                return -1;
        } else {
            rv = mqvpn_rgate_restamp(tx->reorder_tx, tx->peer_reorder_supported,
                                     tx->reorder_mode, frame, len, stamp_off, now,
                                     (uint32_t)udp_mss, &peek, &out, &len);
            if (rv != MQVPN_RGATE_STAMP && rv != MQVPN_RGATE_RAW) return -1;
        }
    }
    /* dedup header kept on the wire, not stripped to a plain frame */
    const int stamped = is_dedup && out == frame;
    xqc_int_t xret = tx_xqc_send(tx, out, len, &dgram_id, flow_hash, UINT64_MAX);
    if (xret == -XQC_EAGAIN) {
        if (out != frame) {
            if (is_dedup)
                mqvpn_dgram_unstrip_ext(frame, stamp_off, MQVPN_DEDUP_HDR_LEN,
                                        MQVPN_CTX_DEDUP);
            else
                mqvpn_rgate_unmove(frame, stamp_off);
        }
        return MQVPN_DGRAM_FQ_AGAIN;
    }
    if (xret < 0) {
        tx_log(tx, MQVPN_LOG_DEBUG, "queued datagram send failed: xret=%d", xret);
        return -1;
    }
    if (rv == MQVPN_RGATE_STAMP && tx->gen == gen)
        mqvpn_reorder_tx_commit(tx->reorder_tx, &peek, now);
    if (stamped) tx->dedup_next_seq++;
    (*tx->sent_total)++;
    return 0;
}

void
mqvpn_dgram_tx_drain(mqvpn_dgram_tx_t *tx, uint64_t now)
{
    if (!tx_fq_waiting(tx)) return;
    tx->drain_now = now;
    mqvpn_dgram_fq_drain(tx->dgram_fq, now, tx_fq_send, tx);
}

/* Usable slots for a redundant copy into out[] (count returned), each slot's
 * xquic path id into path_id[]; also keeps the tracker's slot bindings in
 * step (the owner's FSM owns liveness, so this is the one place it is read). */
static int
tx_usable_paths(mqvpn_dgram_tx_t *tx, int *out, uint64_t *path_id)
{
    int live[MQVPN_MAX_PATHS];
    int n_slots = tx->ops->paths(tx->owner, path_id, live);
    int n = 0;
    for (int i = 0; i < n_slots; i++) {
        if (live[i]) {
            mqvpn_redundant_tx_bind_path(tx->redundant_tx, i, path_id[i]);
            out[n++] = i;
        } else {
            mqvpn_redundant_tx_detach_path(tx->redundant_tx, i);
        }
    }
    return n;
}

/* Send one framed redundant packet on every selected path. Returns 1 when at
 * least one copy was accepted (counted), -1 when xquic took none and there is
 * no queue, 0 to fall back to the ordinary send. */
static int
tx_send_redundant(mqvpn_dgram_tx_t *tx, const uint8_t *frame, size_t n, uint64_t now)
{
    int usable[MQVPN_MAX_PATHS], sel[MQVPN_MAX_PATHS], paths[MQVPN_MAX_PATHS];
    uint64_t ids[MQVPN_MAX_PATHS], path_id[MQVPN_MAX_PATHS];
    int nu = tx_usable_paths(tx, usable, path_id);
    /* overload mode: one ordinary send, still counted toward the stream rate */
    if (nu && mqvpn_redundant_tx_overload_bypass(tx->redundant_tx, now)) return 0;
    int k = nu ? mqvpn_redundant_tx_select(tx->redundant_tx, usable, nu, sel, now) : 0;
    if (nu && !k) { /* a usable path always yields a pick unless the tables are full */
        if (!tx->redundant_full_warned)
            tx_log(tx, MQVPN_LOG_WARN,
                   "redundant mode: tracking table full; sending without redundancy");
        tx->redundant_full_warned = 1;
    } else if (k) {
        tx->redundant_full_warned = 0;
    }
    int accepted = 0, eagain = 0;
    for (int j = 0; j < k; j++) {
        uint64_t id = 0;
        xqc_int_t r = tx_xqc_send(tx, frame, n, &id, 0, path_id[sel[j]]);
        if (r >= 0) {
            ids[accepted] = id;
            paths[accepted++] = sel[j];
        } else if (r == -XQC_EAGAIN) {
            eagain++;
        }
    }
    mqvpn_redundant_tx_commit(tx->redundant_tx, ids, paths, accepted, now, n);
    if (accepted) {
        (*tx->sent_total)++;
        return 1;
    }
    /* With the datagram queue the ordinary send queues it; stopping the
     * input here would hold up every other flow. */
    if (eagain && !tx->dgram_fq) return -1; /* as the ordinary send: dropped */
    return 0;
}

int
mqvpn_dgram_tx_send(mqvpn_dgram_tx_t *tx, const uint8_t *pkt, size_t len,
                    mqvpn_reorder_tx_peek_t *stamp, int redundant, uint64_t now)
{
    /* With a stamp, the reorder header goes between the MASQUE header
     * (Context ID 2) and the inner IP packet; a redundant copy with dedup
     * carries the dedup header there instead (ID 4); otherwise the bare
     * packet is framed (ID 0). */
    if (stamp && len > PACKET_BUF_SIZE) return MQVPN_ERR_INVALID_ARG;

    /* MASQUE frame (one copy of pkt; see dgram_frame.h) */
    uint8_t stack_buf[MQVPN_DGRAM_STACK_BUF];
    uint8_t *frame_buf = stack_buf;
    /* A redundant copy carries the next dedup number in every send of this
     * frame (each path, the single fallback send), peeked here and taken once
     * a send is accepted. A frame that waits in the queue takes it at the
     * exit (tx_fq_send). */
    const int dedup = redundant && tx->dedup_on;
    uint8_t dedup_hdr[MQVPN_DEDUP_HDR_LEN];
    uint64_t ctx = MQVPN_CTX_IP;
    const uint8_t *ext = NULL;
    size_t ext_len = 0;
    if (stamp) {
        ctx = MQVPN_CTX_REORDER;
        ext = stamp->hdr;
        ext_len = MQVPN_REORDER_HDR_LEN;
    } else if (dedup) {
        mqvpn_dedup_put_seq(dedup_hdr, tx->dedup_next_seq);
        ctx = MQVPN_CTX_DEDUP;
        ext = dedup_hdr;
        ext_len = sizeof(dedup_hdr);
    }
    size_t cap = mqvpn_dgram_frame_cap(len, ext_len);
    if (cap > MASQUE_FRAME_BUF) cap = MASQUE_FRAME_BUF; /* larger never framed */
    if (cap > sizeof(stack_buf)) {
        frame_buf = malloc(cap);
        if (!frame_buf) return MQVPN_ERR_NO_MEMORY;
    } else {
        cap = sizeof(stack_buf);
    }
    size_t frame_written = 0;
    xqc_int_t xret = mqvpn_dgram_frame(frame_buf, cap, tx->masque_stream_id, ctx, ext,
                                       ext_len, pkt, len, &frame_written);
    if (xret != XQC_OK) {
        if (frame_buf != stack_buf) free(frame_buf);
        tx_log(tx, MQVPN_LOG_WARN, "masque frame failed: xret=%d", xret);
        return MQVPN_ERR_ENGINE;
    }
    /* in the frame's copy: pkt is the caller's */
    if (tx->dec_ttl) mqvpn_ip_dec_ttl(frame_buf + frame_written - len, pkt[0] >> 4);

    /* behind packets already queued, a redundant copy would overtake them */
    if (redundant && !tx_fq_waiting(tx)) {
        int rr = tx_send_redundant(tx, frame_buf, frame_written, now);
        if (rr != 0) {
            if (frame_buf != stack_buf) free(frame_buf);
            if (rr > 0 && dedup) tx->dedup_next_seq++;
            return rr > 0 ? MQVPN_OK : MQVPN_ERR_AGAIN;
        }
        /* nothing accepted and no backpressure: one ordinary, untracked send */
    }

    uint64_t dgram_id;
    const uint32_t gen = tx->gen;
    uint32_t fh = flow_hash_pkt(pkt, (int)len, tx->sched == MQVPN_SCHED_WLB_UDP_PIN);
    if (tx_fq_waiting(tx)) {
        xret = -XQC_EAGAIN; /* wait behind the packets already queued */
    } else {
        xret = tx_xqc_send(tx, frame_buf, frame_written, &dgram_id, fh, UINT64_MAX);
    }
    if (xret == -XQC_EAGAIN && tx->dgram_fq) {
        /* Queue it in its flow's FIFO instead of dropping it, so a flow
         * sending more than the paths carry only loses its own packets. The
         * key hashes every UDP flow apart, whatever the scheduler (fh leaves
         * UDP unpinned outside wlb_udp_pin). Its reorder or dedup sequence
         * number is taken when it leaves the queue (tx_fq_send), so one
         * dropped from the queue leaves no gap. */
        uint32_t key = flow_hash_pkt(pkt, (int)len, true);
        size_t stamp_off = ext_len ? frame_written - len - ext_len : 0;
        mqvpn_dgram_fq_enqueue(tx->dgram_fq, now, key, fh, stamp_off, frame_buf,
                               frame_written);
        if (frame_buf != stack_buf) free(frame_buf);
        uint64_t dropped = mqvpn_dgram_fq_dropped(tx->dgram_fq);
        if (dropped >= tx->dgram_fq_dropped_logged + 1024 ||
            (dropped && !tx->dgram_fq_dropped_logged)) {
            tx_log(tx, MQVPN_LOG_INFO,
                   "datagram queue full, dropped from the largest flow: dropped=%" PRIu64,
                   dropped);
            tx->dgram_fq_dropped_logged = dropped;
        }
        mqvpn_dgram_tx_drain(tx, now);
        return MQVPN_OK;
    }
    if (frame_buf != stack_buf) free(frame_buf);

    if (xret == -XQC_EAGAIN) {
        /* xquic returns -XQC_EAGAIN before writing any datagram frame
         * (xqc_datagram.c bails ahead of xqc_write_datagram_frame_to_packet),
         * so nothing was sent and it is not counted. The caller drops it. */
        return MQVPN_ERR_AGAIN;
    }
    if (xret < 0) {
        tx_log(tx, MQVPN_LOG_WARN, "datagram send failed: xret=%d", xret);
        return MQVPN_ERR_ENGINE;
    }

    /* Only advance the send_flow sequence on a successful datagram. */
    if (stamp && tx->gen == gen) mqvpn_reorder_tx_commit(tx->reorder_tx, stamp, now);
    if (dedup) tx->dedup_next_seq++;

    (*tx->sent_total)++;
    return MQVPN_OK;
}

int
mqvpn_dgram_tx_on_ack(mqvpn_dgram_tx_t *tx, uint64_t id, int acked)
{
    if (!tx->redundant_tx) return 1;
    int r = acked ? mqvpn_redundant_tx_on_acked(tx->redundant_tx, id)
                  : mqvpn_redundant_tx_on_lost(tx->redundant_tx, id);
    return r == 1 || r == -1;
}

int
mqvpn_dgram_tx_refresh(mqvpn_dgram_tx_t *tx, xqc_engine_t *engine, const xqc_cid_t *cid,
                       uint64_t now)
{
    if (!tx->redundant_tx) return 0;
    if (tx->redundant_refresh_us && now - tx->redundant_refresh_us < 100000) return 0;
    tx->redundant_refresh_us = now ? now : 1;

    int usable[MQVPN_MAX_PATHS];
    uint64_t path_id[MQVPN_MAX_PATHS];
    int nu = tx_usable_paths(tx, usable, path_id);
    if (nu == 0 || !engine) return 0;

    xqc_conn_stats_t st = xqc_conn_get_stats(engine, cid);
    for (int j = 0; j < nu; j++) {
        const xqc_path_metrics_t *pm = xqc_find_path_metrics(&st, path_id[usable[j]]);
        if (pm)
            mqvpn_redundant_tx_set_path_metrics(tx->redundant_tx, usable[j],
                                                pm->path_min_rtt, pm->path_est_bw,
                                                pm->path_bytes_in_flight);
    }
    free(st.paths_info);

    return mqvpn_redundant_tx_update_mode(tx->redundant_tx, usable, nu, now);
}

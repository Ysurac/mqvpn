// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2026 mp0rta and mqvpn contributors

/*
 * Client-side TCP-lane uplink relay (lwIP recv -> H3 send_body): queue,
 * send, flush and FIN. The rest of the lane is in tcp_lane.c; shared types
 * are in tcp_lane_internal.h.
 */

#include "hybrid/tcp_lane_internal.h"

#include <stdlib.h>

/* tcp_recved takes a u16_t; the deferred resume total can exceed 65535
 * (bounded by TCP_WND, 512 KiB on the non-iOS profile), so re-open the
 * window in u16-sized steps. */
void
tcp_lane_recved(struct tcp_pcb *pcb, uint32_t len)
{
    while (len > 0) {
        u16_t chunk = (len > 0xFFFFu) ? (u16_t)0xFFFFu : (u16_t)len;
        MQVPN_TCP_LANE_TEST_RECVED(pcb, chunk);
        len -= chunk;
    }
}

/* Small deliveries are copied into a shared coalescing buffer instead of
 * being queued one pbuf each: an ingress pbuf is a whole PBUF_RAM packet
 * allocation (lwip_glue.c), so a stream of 1-byte segments would otherwise
 * cost ~100x its payload in queued memory. */
#define TCP_LANE_UPLINK_COALESCE_MAX 256u  /* deliveries up to this are copied */
#define TCP_LANE_UPLINK_COALESCE_CAP 4096u /* capacity of one coalescing buffer */

/* Memory one queued pbuf (chain element) costs beyond its payload: the pbuf
 * header plus the IP/TCP header bytes and allocator slack its PBUF_RAM
 * packet allocation still carries. */
#define TCP_LANE_UPLINK_PBUF_OVERHEAD (LWIP_MEM_ALIGN_SIZE(sizeof(struct pbuf)) + 64u)

uint32_t
tcp_lane_uplink_backlog(const mqvpn_tcp_flow_t *f)
{
    return f->uplink_queued_bytes + f->uplink_queued_overhead;
}

void
tcp_lane_uplink_queue_free(mqvpn_tcp_flow_t *f)
{
    mqvpn_tcp_uplink_node_t *n = f->uplink_q_head;
    while (n) {
        mqvpn_tcp_uplink_node_t *next = n->next;
        pbuf_free(n->p);
        free(n);
        n = next;
    }
    f->uplink_q_head = NULL;
    f->uplink_q_tail = NULL;
    f->uplink_queued_bytes = 0;
    f->uplink_queued_overhead = 0;
}

/* Hand p's bytes [offset, tot_len) to the H3 stream. Returns the new offset
 * (== tot_len when fully accepted, < tot_len on EAGAIN/partial-accept
 * backpressure), -1 on a fatal send error, or TCP_LANE_SEND_GONE when the
 * send ran the engine and that tore the flow down (tcp_lane_flow_gone —
 * the caller must stop touching f's relay state, and p if it is queued). A contiguous
 * pbuf is sent straight from its payload (no copy); a CHAINED pbuf (ooseq coalescing can
 * hand chains whose tot_len exceeds any single segment) is flattened through
 * a TCP_MSS-sized stack slice via pbuf_copy_partial — the loop slices until
 * done, never truncates. Partial accepts advance offset by exactly the
 * accepted byte count so nothing is ever resent. */
#define TCP_LANE_SEND_GONE (-2)

static int32_t
tcp_lane_uplink_send_from(mqvpn_tcp_flow_t *f, struct pbuf *p, uint16_t offset)
{
    uint8_t slice[TCP_MSS];

    while (offset < p->tot_len) {
        const uint8_t *ptr;
        uint16_t chunk;
        if (p->next == NULL) {
            ptr = (const uint8_t *)p->payload + offset;
            chunk = (uint16_t)(p->tot_len - offset);
        } else {
            uint16_t want = (uint16_t)(p->tot_len - offset);
            if (want > sizeof(slice)) {
                want = (uint16_t)sizeof(slice);
            }
            chunk = pbuf_copy_partial(p, slice, want, offset);
            if (chunk == 0) {
                return -1; /* offset out of range: a bug */
            }
            ptr = slice;
        }
        ssize_t sent = cli_tcp_lane_h3_send(f->h3_request, ptr, chunk, 0);
        if (tcp_lane_flow_gone(f)) {
            return TCP_LANE_SEND_GONE;
        }
        if (sent == MQVPN_TCP_LANE_H3_SEND_AGAIN) {
            break;
        }
        if (sent < 0) {
            return -1;
        }
        offset = (uint16_t)(offset + (uint16_t)sent);
        if ((size_t)sent < (size_t)chunk) {
            break; /* partial accept: backpressure */
        }
    }
    return (int32_t)offset;
}

/* Append a (possibly partially sent) delivery to the flow's uplink queue.
 * Takes ownership of p on success; on failure the caller still owns p.
 * A small remainder is copied into the tail coalescing buffer (or a new
 * one) and p freed — see TCP_LANE_UPLINK_COALESCE_MAX. */
static int
tcp_lane_uplink_stash(mqvpn_tcp_flow_t *f, struct pbuf *p, uint16_t offset)
{
    uint16_t want = (uint16_t)(p->tot_len - offset);
    mqvpn_tcp_uplink_node_t *t = f->uplink_q_tail;
    if (want <= TCP_LANE_UPLINK_COALESCE_MAX && t && t->cap &&
        (uint32_t)t->p->tot_len + want <= t->cap) {
        pbuf_copy_partial(p, (uint8_t *)t->p->payload + t->p->tot_len, want, offset);
        t->p->len = (u16_t)(t->p->len + want);
        t->p->tot_len = (u16_t)(t->p->tot_len + want);
        f->uplink_queued_bytes += want;
        pbuf_free(p);
        return 0;
    }
    uint16_t cap = 0;
    if (want <= TCP_LANE_UPLINK_COALESCE_MAX) {
        struct pbuf *c =
            pbuf_alloc(PBUF_RAW, (u16_t)TCP_LANE_UPLINK_COALESCE_CAP, PBUF_RAM);
        if (c) {
            pbuf_copy_partial(p, c->payload, want, offset);
            c->len = c->tot_len = want; /* grows as deliveries are appended */
            pbuf_free(p);
            p = c;
            offset = 0;
            cap = (uint16_t)TCP_LANE_UPLINK_COALESCE_CAP;
        }
        /* allocation failure: queue p itself, uncoalesced */
    }
    mqvpn_tcp_uplink_node_t *n = malloc(sizeof(*n));
    if (!n) {
        if (cap) {
            pbuf_free(p); /* the copy; the caller's p was already freed */
            return -2;
        }
        return -1;
    }
    n->p = p;
    n->offset = offset;
    n->cap = cap;
    n->overhead = (uint16_t)(sizeof(*n) + pbuf_clen(p) * TCP_LANE_UPLINK_PBUF_OVERHEAD);
    n->next = NULL;
    if (f->uplink_q_tail) {
        f->uplink_q_tail->next = n;
    } else {
        f->uplink_q_head = n;
    }
    f->uplink_q_tail = n;
    f->uplink_queued_bytes += (uint32_t)(p->tot_len - offset);
    f->uplink_queued_overhead += n->overhead;
    return 0;
}

/* Inner FIN: once the queue is empty, send an empty H3 body with fin=1.
 * tcp_fin_seen && !fin_sent_to_h3 is the pending state, retried by every
 * flush; the retry is needed because xquic keeps nothing from a 1-RTT send
 * that returned EAGAIN. Returns LIVE, ABORTED on a fatal error, or GONE if
 * this completed a clean two-way close; on non-LIVE do not touch f. */
static tcp_lane_flow_status_t
tcp_lane_uplink_maybe_fin(mqvpn_tcp_flow_t *f)
{
    if (f->state != TCP_FLOW_ACTIVE || !f->h3_request || !f->tcp_fin_seen ||
        f->fin_sent_to_h3 || f->uplink_q_head) {
        return TCP_LANE_FLOW_LIVE;
    }
    ssize_t r = cli_tcp_lane_h3_send(f->h3_request, NULL, 0, 1);
    /* A fin-only send always runs the engine (xqc_h3_stream_send_finish). */
    if (tcp_lane_flow_gone(f)) {
        return tcp_lane_gone_status(f);
    }
    if (r == MQVPN_TCP_LANE_H3_SEND_ERR) {
        return mqvpn_tcp_lane_on_relay_error(f);
    }
    if (r >= 0) {
        f->fin_sent_to_h3 = 1;
        if (f->fin_received_from_h3) {
            /* Downlink FIN already given to the pcb: both directions closed. */
            tcp_lane_finish_clean_close(f);
            return TCP_LANE_FLOW_GONE;
        }
    }
    /* AGAIN: retried by the next flush. */
    return TCP_LANE_FLOW_LIVE;
}

/* Drain the uplink queue in order, stopping at the first backpressure.
 * Then send a pending FIN, and below low-water re-open the withheld lwIP
 * receive window. Returns LIVE, or a teardown status (do not touch f). */
tcp_lane_flow_status_t
tcp_lane_uplink_flush(mqvpn_tcp_flow_t *f)
{
    if (f->state != TCP_FLOW_ACTIVE || !f->h3_request) {
        return TCP_LANE_FLOW_LIVE;
    }
    while (f->uplink_q_head) {
        mqvpn_tcp_uplink_node_t *n = f->uplink_q_head;
        int32_t off = tcp_lane_uplink_send_from(f, n->p, n->offset);
        if (off == TCP_LANE_SEND_GONE) {
            return tcp_lane_gone_status(f); /* n may be freed with f — hands off */
        }
        if (off < 0) {
            return mqvpn_tcp_lane_on_relay_error(f);
        }
        f->uplink_queued_bytes -= ((uint32_t)off - n->offset);
        n->offset = (uint16_t)off;
        if (n->offset < n->p->tot_len) {
            break; /* backpressure: resume here next time */
        }
        f->uplink_q_head = n->next;
        if (!f->uplink_q_head) {
            f->uplink_q_tail = NULL;
        }
        f->uplink_queued_overhead -= n->overhead;
        pbuf_free(n->p);
        free(n);
    }

    /* Re-open the withheld window BEFORE the FIN step: maybe_fin can
     * complete a clean close (tcp_lane_finish_clean_close -> tcp_close),
     * and lwIP's tcp_close RSTs an ESTABLISHED/CLOSE_WAIT pcb whose receive
     * window is not fully re-opened (the downlink FIN may still be pending,
     * TF_CLOSEPEND) — discarding downlink data not yet delivered. */
    if (f->uplink_withheld && tcp_lane_uplink_backlog(f) < MQVPN_TCP_LANE_BP_LOW_WATER) {
        f->uplink_withheld = 0;
        if (f->uplink_withheld_recved > 0 && f->pcb) {
            tcp_lane_recved(f->pcb, f->uplink_withheld_recved);
        }
        f->uplink_withheld_recved = 0;
    }

    return tcp_lane_uplink_maybe_fin(f); /* LIVE, or torn down / clean-closed */
}

/* Relay one data pbuf from lwIP (flow is ACTIVE or PENDING_STREAM); takes
 * ownership of p in all cases. Sends directly only when ACTIVE with an
 * empty queue; otherwise queues behind the backlog (before the 2xx nothing
 * may be sent). Returns LIVE, or ABORTED on a fatal error. */
tcp_lane_flow_status_t
tcp_lane_uplink_deliver(mqvpn_tcp_flow_t *f, struct pbuf *p)
{
    uint16_t tot = p->tot_len;
    uint16_t off = 0;

    if (f->state == TCP_FLOW_ACTIVE && !f->uplink_q_head && f->h3_request) {
        int32_t r = tcp_lane_uplink_send_from(f, p, 0);
        if (r == TCP_LANE_SEND_GONE) {
            pbuf_free(p); /* never queued — still ours */
            return tcp_lane_gone_status(f);
        }
        if (r < 0) {
            pbuf_free(p);
            return mqvpn_tcp_lane_on_relay_error(f);
        }
        off = (uint16_t)r;
    }

    if (off == tot) {
        pbuf_free(p);
        tcp_lane_recved(f->pcb, tot);
        return TCP_LANE_FLOW_LIVE;
    }

    /* Withhold/pre-2xx buffer — the SAME queue (one code path, not two). */
    int sr = tcp_lane_uplink_stash(f, p, off);
    if (sr < 0) {
        /* Alloc failure: these bytes are already ACKed at the TCP level —
         * dropping them would silently corrupt the relayed stream. Fail the
         * flow instead. (-2: the stash already freed p.) */
        if (sr == -1) {
            pbuf_free(p);
        }
        return mqvpn_tcp_lane_on_relay_error(f);
    }

    /* Withhold tcp_recved when ACTIVE (xquic pushed back) or, before the
     * 2xx, above high-water. flush() releases it below low-water. */
    if (f->state == TCP_FLOW_ACTIVE ||
        tcp_lane_uplink_backlog(f) >= MQVPN_TCP_LANE_BP_HIGH_WATER) {
        f->uplink_withheld = 1;
    }
    if (f->uplink_withheld) {
        f->uplink_withheld_recved += tot;
    } else {
        tcp_lane_recved(f->pcb, tot);
    }
    return TCP_LANE_FLOW_LIVE;
}

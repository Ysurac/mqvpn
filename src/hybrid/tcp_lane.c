// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2026 mp0rta and mqvpn contributors

/*
 * Client-side TCP-lane flow table: sticky-lane lookup, SYN-time commit and
 * cap, the lwIP accept callback, the downlink relay (H3 recv_body -> lwIP
 * tcp_write), and close/error mapping. The uplink relay is in
 * tcp_lane_uplink.c; shared types are in tcp_lane_internal.h.
 */

#include "hybrid/tcp_lane_internal.h"

#include <assert.h>
#include <stdlib.h>
#include <string.h>

#include "lwip/priv/tcp_priv.h" /* TCP_MSL */

/* Sticky-RAW markers have their own cap, not tcp_max_flows: they are never
 * idle-evicted (only replaced by a new SYN with a different ISN, see
 * mqvpn_tcp_lane_on_syn), so counting them would let a single-path tcp=auto
 * client fill the TCP lane with markers. The cap only bounds memory (~0.8 MB
 * at 4096); on a hit the flow stays unsticky and is re-decided per SYN.
 * #ifndef so tests can shrink it. */
#ifndef TCP_LANE_RAW_MARKER_CAP
#  define TCP_LANE_RAW_MARKER_CAP 4096u
#endif

/* Memory bound on CLOSING markers (no pcb, H3 request or stash: ~0.8 MB at
 * 4096). On overflow tcp_lane_mark_closing evicts the oldest; its stray
 * post-close packets then go RAW early. Not a flows_rejected_* event.
 * #ifndef so tests can shrink it. */
#ifndef TCP_LANE_CLOSING_CAP
#  define TCP_LANE_CLOSING_CAP 4096u
#endif

/* How long a CLOSING marker stays: 2*TCP_MSL (120 s), the TIME_WAIT hold,
 * which also covers LAST_ACK FIN retransmits, so late inner packets still
 * find the flow. */
#define TCP_LANE_CLOSING_GRACE_US ((uint64_t)(2 * TCP_MSL) * 1000ULL)

/* A PENDING_ACCEPT entry (SYN committed, lwIP accept callback not yet run)
 * older than this, for which lwIP holds no SYN_RCVD pcb, belongs to a SYN
 * lwIP dropped (bad checksum, an address class it refuses, pool
 * exhaustion, ...): no accept will ever claim it, so the sweep frees it
 * instead of letting it hold a tcp_max_flows slot until the idle timeout.
 * While a SYN_RCVD pcb exists the entry is kept (lwIP's own
 * TCP_SYN_RCVD_TIMEOUT bounds that); a later SYN retransmit simply commits
 * a fresh entry. Short next to the 300 s idle default, long next to a
 * handshake round trip. */
#ifndef TCP_LANE_PENDING_ACCEPT_TIMEOUT_US
#  define TCP_LANE_PENDING_ACCEPT_TIMEOUT_US (5ULL * 1000000ULL)
#endif

/* Is there a half-open (SYN_RCVD) lwIP pcb for this flow key? lwIP has
 * created one for every SYN it accepted that has not completed the
 * handshake (its accept callback runs on the final ACK). */
/* Does this pcb carry the flow key's 4-tuple (key: inner src -> inner dst;
 * pcb: local = original dst, remote = inner src — wildcard intercept)? */
static int
tcp_lane_pcb_matches(const struct tcp_pcb *pcb, const mqvpn_flow_key_t *key)
{
    if (pcb->local_port != key->dst_port || pcb->remote_port != key->src_port) return 0;
    if (key->ip_version == 6) {
        return IP_IS_V6(&pcb->local_ip) &&
               memcmp(ip_2_ip6(&pcb->local_ip)->addr, key->dst_ip, 16) == 0 &&
               memcmp(ip_2_ip6(&pcb->remote_ip)->addr, key->src_ip, 16) == 0;
    }
    return !IP_IS_V6(&pcb->local_ip) &&
           memcmp(&ip_2_ip4(&pcb->local_ip)->addr, key->dst_ip, 4) == 0 &&
           memcmp(&ip_2_ip4(&pcb->remote_ip)->addr, key->src_ip, 4) == 0;
}

static int
tcp_lane_half_open_exists(const mqvpn_flow_key_t *key)
{
    for (struct tcp_pcb *pcb = tcp_active_pcbs; pcb; pcb = pcb->next) {
        if (pcb->state == SYN_RCVD && tcp_lane_pcb_matches(pcb, key)) return 1;
    }
    return 0;
}

/* A fresh SYN is about to be fed to lwIP for a 4-tuple whose previous
 * connection lwIP may still hold: a TIME_WAIT pcb (2*TCP_MSL after a clean
 * close), or a clean-closed pcb still finishing its FIN exchange (detached
 * by tcp_lane_finish_clean_close, so callback_arg == NULL). lwIP demuxes the
 * SYN to that old pcb, which answers with an RST or an ACK, never an
 * accept — the new connection would fail (and its PENDING_ACCEPT entry
 * linger) until TIME_WAIT expired. The inner OS reusing the tuple means it
 * is done with the old connection: drop the old pcb silently (no RST — it
 * would land on the new connection's tuple). Runs from the TUN ingress
 * path, never inside a lwIP callback. */
static void
tcp_lane_retire_stale_pcb(const mqvpn_flow_key_t *key)
{
    for (struct tcp_pcb *pcb = tcp_tw_pcbs; pcb; pcb = pcb->next) {
        if (tcp_lane_pcb_matches(pcb, key)) {
            MQVPN_TCP_LANE_TCP_ABANDON(pcb);
            return; /* a 4-tuple has at most one pcb */
        }
    }
    for (struct tcp_pcb *pcb = tcp_active_pcbs; pcb; pcb = pcb->next) {
        if (pcb->callback_arg == NULL &&
            (pcb->state == FIN_WAIT_1 || pcb->state == FIN_WAIT_2 ||
             pcb->state == CLOSING || pcb->state == LAST_ACK) &&
            tcp_lane_pcb_matches(pcb, key)) {
            MQVPN_TCP_LANE_TCP_ABANDON(pcb);
            return;
        }
    }
}

struct mqvpn_tcp_lane {
    mqvpn_hybrid_config_t cfg;
    uint64_t hash_seed;
    void *client_ctx;
    mqvpn_lwip_clock_fn clock_fn; /* nullable; last_activity_us stays 0 then */
    void *clock_ctx;
    mqvpn_tcp_flow_t **buckets;
    uint32_t n_buckets;
    uint32_t n_tcp_flows;   /* to_tcp=1 entries; capped by cfg.tcp_max_flows */
    uint32_t n_raw_markers; /* sticky-RAW entries; capped by
                             * TCP_LANE_RAW_MARKER_CAP */
    uint32_t n_closing;     /* TCP_FLOW_CLOSING markers, not in n_tcp_flows;
                             * capped by TCP_LANE_CLOSING_CAP */
    uint64_t last_sweep_us; /* mqvpn_tcp_lane_tick's 1 s gate */
    mqvpn_tcp_lane_stats_t stats;
    /* Flows whose f->stream is set; see flow_set_stream. */
    mqvpn_tcp_flow_t *bound_head;
};

static void tcp_lane_downlink_stash_free(mqvpn_tcp_flow_t *f);
static mqvpn_tcp_flow_t *find_flow_by_stream(mqvpn_tcp_lane_t *lane, void *stream);
static tcp_lane_flow_status_t tcp_lane_downlink_stash_retry(mqvpn_tcp_flow_t *f);
static tcp_lane_flow_status_t tcp_lane_downlink_drain(mqvpn_tcp_flow_t *f);
static int tcp_lane_silent_abort_pcb(mqvpn_tcp_flow_t *f);
static void tcp_lane_remove_flow(mqvpn_tcp_lane_t *lane, mqvpn_tcp_flow_t *f);
static void tcp_lane_close_h3(mqvpn_tcp_flow_t *f);
static tcp_lane_flow_status_t tcp_lane_teardown_flow(mqvpn_tcp_flow_t *f, int close_h3);

/* The only place f->stream changes, so every flow with a stream is on
 * lane->bound_head (what find_flow_by_stream walks). Markers never get a
 * stream, so their NULL f->lane is never used here. */
static void
flow_set_stream(mqvpn_tcp_lane_t *lane, mqvpn_tcp_flow_t *f, void *stream)
{
    if (stream && !f->stream) {
        f->bound_prev = NULL;
        f->bound_next = lane->bound_head;
        if (lane->bound_head) lane->bound_head->bound_prev = f;
        lane->bound_head = f;
    } else if (!stream && f->stream) {
        if (f->bound_prev)
            f->bound_prev->bound_next = f->bound_next;
        else
            lane->bound_head = f->bound_next;
        if (f->bound_next) f->bound_next->bound_prev = f->bound_prev;
        f->bound_prev = f->bound_next = NULL;
    }
    f->stream = stream;
}
static err_t mqvpn_tcp_lane_on_lwip_recv(void *arg, struct tcp_pcb *pcb, struct pbuf *p,
                                         err_t err);

/* Power-of-two bucket count (load factor ~1), at most 2^20. Same as
 * reorder_tx.c's pick_buckets. */
static uint32_t
pick_buckets(uint32_t max_flows)
{
    uint32_t n = 16;
    while (n < max_flows && n < (1u << 20)) {
        n <<= 1;
    }
    return n;
}

mqvpn_tcp_lane_t *
mqvpn_tcp_lane_new(const mqvpn_hybrid_config_t *cfg, uint64_t hash_seed, void *client_ctx,
                   mqvpn_lwip_clock_fn clock_fn, void *clock_ctx)
{
    if (!cfg) {
        return NULL;
    }
    mqvpn_tcp_lane_t *lane = calloc(1, sizeof(*lane));
    if (!lane) {
        return NULL;
    }
    lane->cfg = *cfg;
    /* Clamp to half the pcb pool. The cap check in on_syn (which falls back
     * to RAW before lwIP sees the SYN) only works while lwIP can still
     * allocate pcbs, and the pool also holds the TIME_WAIT / LAST_ACK /
     * CLOSING pcbs the table no longer counts. A dry pool makes tcp_alloc()
     * kill live ESTABLISHED pcbs (tcp_kill_prio). Per profile: desktop 4096,
     * Android 256, iOS 64 (below the default 256). Callers can compare
     * mqvpn_tcp_lane_effective_max_flows() with their configured value. */
    if (lane->cfg.tcp_max_flows > MEMP_NUM_TCP_PCB / 2) {
        lane->cfg.tcp_max_flows = MEMP_NUM_TCP_PCB / 2;
    }
    lane->hash_seed = hash_seed;
    lane->client_ctx = client_ctx;
    lane->clock_fn = clock_fn;
    lane->clock_ctx = clock_ctx;
    /* Size for flows plus sticky-RAW markers (default 256 + 4096 -> 8192
     * buckets). Use the clamped value: the raw one could allocate 2^20
     * buckets or wrap the sum. */
    lane->n_buckets = pick_buckets(lane->cfg.tcp_max_flows + TCP_LANE_RAW_MARKER_CAP);
    lane->buckets = calloc(lane->n_buckets, sizeof(*lane->buckets));
    if (!lane->buckets) {
        free(lane);
        return NULL;
    }
    return lane;
}

void
mqvpn_tcp_lane_free(mqvpn_tcp_lane_t *lane)
{
    if (!lane) {
        return;
    }
    for (uint32_t i = 0; i < lane->n_buckets; i++) {
        mqvpn_tcp_flow_t *f = lane->buckets[i];
        while (f) {
            mqvpn_tcp_flow_t *next = f->next;
            /* Abort every pcb before the caller frees the lwIP ctx: pcb
             * lists are process-global, so a survivor would reach the next
             * ctx with a dangling arg. H3 is left alone; the caller closes
             * the whole connection. */
            tcp_lane_silent_abort_pcb(f);
            tcp_lane_uplink_queue_free(f);
            tcp_lane_downlink_stash_free(f);
            free(f);
            f = next;
        }
    }
    free(lane->buckets);
    free(lane);
}

static mqvpn_tcp_flow_t *
find_flow(mqvpn_tcp_lane_t *lane, const mqvpn_flow_key_t *key, uint32_t *bucket_out)
{
    uint32_t b =
        (uint32_t)(mqvpn_flow_key_hash(key, lane->hash_seed) & (lane->n_buckets - 1));
    if (bucket_out) {
        *bucket_out = b;
    }
    for (mqvpn_tcp_flow_t *f = lane->buckets[b]; f; f = f->next) {
        if (mqvpn_flow_key_eq(&f->key, key)) {
            return f;
        }
    }
    return NULL;
}

int
mqvpn_tcp_lane_lookup(mqvpn_tcp_lane_t *lane, const mqvpn_flow_key_t *key, int *out_raw,
                      int *out_closing)
{
    if (!lane || !key) {
        return 0;
    }
    mqvpn_tcp_flow_t *f = find_flow(lane, key, NULL);
    if (!f) {
        return 0;
    }
    if (out_raw) {
        *out_raw = (f->state == TCP_FLOW_STICKY_RAW) ? 1 : 0;
    }
    if (out_closing) {
        *out_closing = (f->state == TCP_FLOW_CLOSING) ? 1 : 0;
    }
    return 1;
}

uint32_t
mqvpn_tcp_lane_marker_isn(mqvpn_tcp_lane_t *lane, const mqvpn_flow_key_t *key)
{
    if (!lane || !key) {
        return 0;
    }
    mqvpn_tcp_flow_t *f = find_flow(lane, key, NULL);
    if (!f || f->state != TCP_FLOW_STICKY_RAW) {
        return 0;
    }
    return f->syn_isn;
}

int
mqvpn_tcp_lane_on_syn(mqvpn_tcp_lane_t *lane, const mqvpn_flow_key_t *key, int to_tcp,
                      uint32_t syn_isn)
{
    if (!lane || !key) {
        return -1;
    }

    /* Replace a stale entry before the cap checks. The caller
     * (tun_decide_lane) has already checked this is a pure SYN and, for a
     * sticky-RAW marker, that its ISN differs (a retransmitted SYN stays RAW
     * and never gets here). Either way the old connection is over. */
    uint32_t bucket;
    mqvpn_tcp_flow_t *existing = find_flow(lane, key, &bucket);
    if (existing) {
        if (existing->state == TCP_FLOW_CLOSING ||
            existing->state == TCP_FLOW_STICKY_RAW) {
            tcp_lane_remove_flow(lane, existing);
            existing = NULL;
        } else {
            /* Caller bug (callers look up first); refuse, do not shadow. */
            lane->stats.flows_rejected_other++;
            return -1;
        }
    }

    if (to_tcp) {
        /* Runs before lwIP sees the SYN, so the caller can still go RAW. */
        if (lane->n_tcp_flows >= lane->cfg.tcp_max_flows) {
            lane->stats.flows_rejected_cap++;
            return -1;
        }
        tcp_lane_retire_stale_pcb(key);
    } else {
        /* Not a rejection: the flow stays unsticky, re-decided per SYN. */
        if (lane->n_raw_markers >= TCP_LANE_RAW_MARKER_CAP) {
            return -1;
        }
    }
    mqvpn_tcp_flow_t *f = calloc(1, sizeof(*f));
    if (!f) {
        lane->stats.flows_rejected_other++;
        return -1;
    }
    f->key = *key;
    f->state = to_tcp ? TCP_FLOW_PENDING_ACCEPT : TCP_FLOW_STICKY_RAW;
    f->syn_isn = syn_isn; /* used by markers only */
    /* Stamp now, or a PENDING_ACCEPT flow (0 from calloc) would be evicted by
     * the first idle sweep. */
    f->last_activity_us = lane->clock_fn ? lane->clock_fn(lane->clock_ctx) : 0;
    if (to_tcp) {
        /* The idle sweep can tear down a PENDING_ACCEPT flow, and teardown
         * needs f->lane. Markers keep f->lane NULL (they never reach
         * teardown). */
        f->lane = lane;
    }

    f->next = lane->buckets[bucket];
    lane->buckets[bucket] = f;
    lane->stats.flows_total++;
    if (to_tcp) {
        lane->n_tcp_flows++;
    } else {
        lane->n_raw_markers++;
    }
    return 0;
}

/* One bucket walk for the idle eviction, the CLOSING grace sweep and the
 * paused-downlink retry. Called from mqvpn_client_tick, not a lwIP frame,
 * so teardown statuses are discarded. tcp_idle_timeout_sec == 0 turns off
 * only idle eviction; the CLOSING sweep always runs. With it off, a
 * PENDING_ACCEPT flow whose accept never comes keeps its slot for the whole
 * connection. */
void
mqvpn_tcp_lane_tick(mqvpn_tcp_lane_t *lane, uint64_t now_us)
{
    if (!lane) {
        return;
    }
    /* Nothing evictable by EITHER sweep: markers (STICKY_RAW) are excluded
     * from both regardless of population, so an idle lane with no
     * TCP-lane flows and no CLOSING residency has no work — skip the
     * bucket walk entirely. Checked before the cadence gate so a fully
     * idle lane never even consumes a last_sweep_us update.
     *
     * Doc note: PENDING_ACCEPT flows whose SYN lwIP dropped are reaped by
     * this sweep after TCP_LANE_PENDING_ACCEPT_TIMEOUT_US, regardless of
     * cfg.tcp_idle_timeout_sec (they hold no relay resource, only a
     * tcp_max_flows slot). */
    if (lane->n_tcp_flows == 0 && lane->n_closing == 0) {
        return;
    }
    /* At most once per second: tick runs per event-loop pass, and the walk
     * touches every bucket. A backwards clock just runs the sweep early. */
    if (now_us - lane->last_sweep_us < 1000000ULL) {
        return;
    }
    lane->last_sweep_us = now_us;
    int idle_evict_enabled = lane->cfg.tcp_idle_timeout_sec != 0;
    uint64_t idle_us = (uint64_t)lane->cfg.tcp_idle_timeout_sec * 1000000ULL;
    for (uint32_t b = 0; b < lane->n_buckets; b++) {
        mqvpn_tcp_flow_t *f = lane->buckets[b];
        while (f) {
            /* Teardown frees f: save next first. */
            mqvpn_tcp_flow_t *next = f->next;
            if (f->state == TCP_FLOW_CLOSING) {
                /* No pcb or H3 side left: plain removal. */
                if (now_us > f->last_activity_us &&
                    now_us - f->last_activity_us > TCP_LANE_CLOSING_GRACE_US) {
                    tcp_lane_remove_flow(lane, f);
                }
            } else if (f->state == TCP_FLOW_PENDING_ACCEPT &&
                       now_us > f->last_activity_us &&
                       now_us - f->last_activity_us >
                           TCP_LANE_PENDING_ACCEPT_TIMEOUT_US &&
                       !tcp_lane_half_open_exists(&f->key)) {
                /* A SYN lwIP dropped (see TCP_LANE_PENDING_ACCEPT_TIMEOUT_US):
                 * no pcb, no H3 side — plain unlink + free, independent of
                 * the idle-eviction opt-out. Counted as an idle eviction
                 * (the flow never did anything). */
                lane->stats.flows_idle_evicted++;
                tcp_lane_remove_flow(lane, f);
            } else if (idle_evict_enabled && f->state != TCP_FLOW_STICKY_RAW &&
                       now_us > f->last_activity_us &&
                       now_us - f->last_activity_us > idle_us) {
                /* Markers are never idle-evicted (TCP_LANE_RAW_MARKER_CAP).
                 * now_us > last_activity_us guards a backwards clock. */
                lane->stats.flows_idle_evicted++; /* before teardown frees f */
                (void)tcp_lane_teardown_flow(f, /*close_h3=*/1);
                /* The H3 close can run the engine (xqc_stream_close ->
                 * xqc_engine_conn_logic), whose notifies may free OTHER
                 * flows — `next` included. Restart the bucket, same as the
                 * paused branch below does after a non-LIVE status. */
                f = lane->buckets[b];
                continue;
            } else if (f->downlink_paused) {
                /* Fallback retry for a paused downlink. The other two
                 * drivers (a sent notify, a new READ_BODY notify) can both
                 * stop: nothing left in flight to ACK, and the H3 stream
                 * window full because we stopped reading. */
                tcp_lane_flow_status_t st = tcp_lane_downlink_stash_retry(f);
                if (st == TCP_LANE_FLOW_LIVE && !f->downlink_paused &&
                    f->state == TCP_FLOW_ACTIVE && f->h3_request && f->pcb) {
                    /* Stash flushed: resume draining recv_body. */
                    st = tcp_lane_downlink_drain(f);
                }
                if (st != TCP_LANE_FLOW_LIVE) {
                    /* f was freed or became CLOSING. Becoming CLOSING can
                     * evict the oldest CLOSING flow, which may be `next`, so
                     * restart this bucket instead of trusting `next`. Flows
                     * already handled no longer match a branch. */
                    f = lane->buckets[b];
                    continue;
                }
            }
            f = next;
        }
    }
}

void
mqvpn_tcp_lane_get_stats(const mqvpn_tcp_lane_t *lane, mqvpn_tcp_lane_stats_t *out)
{
    if (!lane || !out) {
        return;
    }
    *out = lane->stats;
    /* Gauges come from the live counters so they cannot drift. */
    out->flows_active = lane->n_tcp_flows;
    out->raw_markers_active = lane->n_raw_markers;
}

uint32_t
mqvpn_tcp_lane_effective_max_flows(const mqvpn_tcp_lane_t *lane)
{
    return lane ? lane->cfg.tcp_max_flows : 0;
}

uint32_t
mqvpn_tcp_lane_pool_flow_bound(void)
{
    return MEMP_NUM_TCP_PCB / 2;
}

/* ─── Downlink relay: H3 recv_body → lwIP tcp_write ─── */

/* Save one chunk read from H3 that lwIP cannot take yet. The slot is
 * allocated once per flow. -1 on malloc failure is fatal for the flow: the
 * bytes are already out of xquic and cannot be read again. */
static int
tcp_lane_downlink_stash(mqvpn_tcp_flow_t *f, const uint8_t *buf, uint16_t len)
{
    if (!f->downlink_stash) {
        f->downlink_stash = malloc(TCP_MSS);
        if (!f->downlink_stash) {
            return -1;
        }
    }
    memcpy(f->downlink_stash, buf, len);
    f->downlink_stash_len = len;
    return 0;
}

static void
tcp_lane_downlink_stash_free(mqvpn_tcp_flow_t *f)
{
    free(f->downlink_stash);
    f->downlink_stash = NULL;
    f->downlink_stash_len = 0;
}

/* H3 delivered FIN: half-close the pcb's send side (once, guarded by
 * fin_received_from_h3). On ERR_MEM lwIP defers the FIN itself
 * (TF_CLOSEPEND, retried by tcp_tmr), so any error here is fatal.
 * Returns LIVE; ABORTED if the flow was torn down; GONE if this completed a
 * clean two-way close (tcp_lane_finish_clean_close). */
static tcp_lane_flow_status_t
tcp_lane_downlink_maybe_shutdown(mqvpn_tcp_flow_t *f)
{
    if (f->fin_received_from_h3) {
        return TCP_LANE_FLOW_LIVE;
    }
    f->fin_received_from_h3 = 1;
    err_t err = MQVPN_TCP_LANE_TCP_SHUTDOWN(f->pcb, 0, 1);
    if (err != ERR_OK) {
        return mqvpn_tcp_lane_on_relay_error(f);
    }
    if (f->fin_sent_to_h3) {
        /* Uplink FIN already sent to H3: both directions are closed. */
        tcp_lane_finish_clean_close(f);
        return TCP_LANE_FLOW_GONE;
    }
    return TCP_LANE_FLOW_LIVE;
}

/* Drain the H3 response body into lwIP until H3 has nothing more (AGAIN) or
 * lwIP is full (stash the chunk, set downlink_paused). On non-LIVE do not
 * touch f again. tcp_output once at the end: tcp_write
 * only queues, and tcp_tmr would otherwise hold the data up to 250 ms. */
static tcp_lane_flow_status_t
tcp_lane_downlink_drain(mqvpn_tcp_flow_t *f)
{
    uint8_t buf[TCP_MSS];
    int wrote_any = 0;

    for (;;) {
        int fin = 0;
        ssize_t n = cli_tcp_lane_h3_recv(f->h3_request, buf, sizeof(buf), &fin);
        if (n == MQVPN_TCP_LANE_H3_RECV_AGAIN) {
            break;
        }
        if (n == MQVPN_TCP_LANE_H3_RECV_ERR) {
            return mqvpn_tcp_lane_on_relay_error(f);
        }
        /* 0 bytes without fin breaks the H3_RECV contract and would spin
         * this loop; tear the flow down (an assert would vanish in Release). */
        if (n <= 0 && !fin) {
            return mqvpn_tcp_lane_on_relay_error(f);
        }
        if (n > 0) {
            if ((size_t)MQVPN_TCP_LANE_TCP_SNDBUF(f->pcb) < (size_t)n) {
                if (tcp_lane_downlink_stash(f, buf, (uint16_t)n) < 0) {
                    return mqvpn_tcp_lane_on_relay_error(f);
                }
                f->downlink_paused = 1;
                break;
            }
            err_t werr =
                MQVPN_TCP_LANE_TCP_WRITE(f->pcb, buf, (uint16_t)n, TCP_WRITE_FLAG_COPY);
            if (werr == ERR_MEM) {
                /* Transient (e.g. queue length): stash and pause. */
                if (tcp_lane_downlink_stash(f, buf, (uint16_t)n) < 0) {
                    return mqvpn_tcp_lane_on_relay_error(f);
                }
                f->downlink_paused = 1;
                break;
            }
            if (werr != ERR_OK) {
                return mqvpn_tcp_lane_on_relay_error(f);
            }
            wrote_any = 1;
        }
        if (fin) {
            tcp_lane_flow_status_t st = tcp_lane_downlink_maybe_shutdown(f);
            if (st != TCP_LANE_FLOW_LIVE) {
                return st;
            }
            break; /* response fully consumed */
        }
    }

    if (wrote_any) {
        MQVPN_TCP_LANE_TCP_OUTPUT(f->pcb);
    }
    return TCP_LANE_FLOW_LIVE;
}

/* Try to write the stashed chunk; call only while downlink_paused. Returns
 * LIVE (downlink_paused cleared on success, still set if there is no room)
 * or ABORTED on a fatal write error. Shared by the sent notify, the pump
 * and the tick, since a sent notify alone may never come. */
static tcp_lane_flow_status_t
tcp_lane_downlink_stash_retry(mqvpn_tcp_flow_t *f)
{
    if ((size_t)MQVPN_TCP_LANE_TCP_SNDBUF(f->pcb) < (size_t)f->downlink_stash_len) {
        return TCP_LANE_FLOW_LIVE; /* no room yet */
    }
    err_t werr = MQVPN_TCP_LANE_TCP_WRITE(f->pcb, f->downlink_stash,
                                          f->downlink_stash_len, TCP_WRITE_FLAG_COPY);
    if (werr == ERR_MEM) {
        return TCP_LANE_FLOW_LIVE; /* transient; retry later */
    }
    if (werr != ERR_OK) {
        return mqvpn_tcp_lane_on_relay_error(f);
    }
    MQVPN_TCP_LANE_TCP_OUTPUT(f->pcb);
    f->downlink_stash_len = 0;
    f->downlink_paused = 0;
    return TCP_LANE_FLOW_LIVE;
}

/* Status-returning pump core. The public mqvpn_tcp_lane_downlink_pump
 * below collapses this to its documented 0/-1 contract for xquic-context
 * callers; mqvpn_tcp_lane_on_lwip_sent calls THIS directly because a lwIP
 * frame needs the ABORTED/GONE distinction (ERR_ABRT vs ERR_OK — see
 * tcp_lane_flow_status_t). */
static tcp_lane_flow_status_t tcp_lane_downlink_pump_held(mqvpn_tcp_flow_t *f);

static tcp_lane_flow_status_t
tcp_lane_downlink_pump_status(mqvpn_tcp_lane_t *lane, void *stream)
{
    if (!lane || !stream) {
        return TCP_LANE_FLOW_LIVE;
    }
    mqvpn_tcp_flow_t *f = find_flow_by_stream(lane, stream);
    if (!f) {
        return TCP_LANE_FLOW_LIVE;
    }
    /* Guard only: a CLOSING flow has no stream, so it cannot be found. */
    if (f->state == TCP_FLOW_CLOSING) {
        return TCP_LANE_FLOW_LIVE;
    }
    tcp_lane_flow_hold(f);
    tcp_lane_flow_status_t st = tcp_lane_downlink_pump_held(f);
    tcp_lane_flow_release(f);
    return st;
}

/* Body of tcp_lane_downlink_pump_status, run with `f` held. */
static tcp_lane_flow_status_t
tcp_lane_downlink_pump_held(mqvpn_tcp_flow_t *f)
{
    if (tcp_lane_flow_gone(f)) {
        return tcp_lane_gone_status(f);
    }
    /* Paused: this entry point is called from BOTH xquic-context notifies
     * (READ_BODY/EMPTY_FIN — more response body became available upstream,
     * independent of any TCP-side event) and the lwIP sent-notify resume
     * path below. Attempt the stash retry inline here too (guarded —
     * calls tcp_lane_downlink_stash_retry directly, never recurses back
     * into this function) rather than only reacting to sent-notifies: an
     * ERR_MEM'd retry must not be stranded until a sent-notify that may
     * never come (nothing further gets ACKed, hence no further tcp_sent
     * fires, if nothing further was ever written while paused). */
    if (f->downlink_paused) {
        tcp_lane_flow_status_t st = tcp_lane_downlink_stash_retry(f);
        if (st != TCP_LANE_FLOW_LIVE) {
            return st; /* f torn down (fatal write error) */
        }
        if (f->downlink_paused) {
            /* Still no room. Nothing is lost: H3 flow control holds the
             * server back (max_body_buf_per_stream caps read-ahead). A FIN
             * read with the stashed chunk is dropped by the drain, but recv
             * reports fin again on the next call (MQVPN_TCP_LANE_H3_RECV_*
             * in tcp_lane.h). */
            return TCP_LANE_FLOW_LIVE;
        }
        /* Stash flushed: resume draining below. */
    }
    if (f->state != TCP_FLOW_ACTIVE || !f->h3_request || !f->pcb) {
        return TCP_LANE_FLOW_LIVE;
    }
    return tcp_lane_downlink_drain(f);
}

int
mqvpn_tcp_lane_downlink_pump(mqvpn_tcp_lane_t *lane, void *stream)
{
    return tcp_lane_downlink_pump_status(lane, stream) == TCP_LANE_FLOW_LIVE ? 0 : -1;
}

/* lwIP sent callback: ACKed data freed sndbuf, so retry the stash and
 * resume the drain. Returns ERR_ABRT if the pcb was aborted, else ERR_OK
 * (tcp_lane_flow_status_t). */
static err_t
mqvpn_tcp_lane_on_lwip_sent(void *arg, struct tcp_pcb *pcb, u16_t len)
{
    (void)len;
    mqvpn_tcp_flow_t *f = (mqvpn_tcp_flow_t *)arg;
    if (!f) {
        return ERR_OK;
    }
    (void)pcb; /* same as f->pcb */

    /* Counts as activity for the idle sweep. */
    if (f->lane && f->lane->clock_fn) {
        f->last_activity_us = f->lane->clock_fn(f->lane->clock_ctx);
    }

    if (!f->downlink_paused) {
        return ERR_OK;
    }
    /* Held across the retry and the resumed drain: a teardown of f from
     * any nested frame defers the free, and f->pcb_aborted afterwards is
     * the one source of truth for ERR_ABRT (tcp_lane_flow_status_t). */
    tcp_lane_flow_hold(f);
    /* The retry itself is shared with tcp_lane_downlink_pump_status's
     * paused branch (tcp_lane_downlink_stash_retry) — this frame is the
     * ORIGINAL driver of that retry (a sent-notify is the one real signal
     * that sndbuf room may have opened up). */
    tcp_lane_flow_status_t rst = tcp_lane_downlink_stash_retry(f);
    if (rst == TCP_LANE_FLOW_LIVE && !f->downlink_paused) {
        /* Resume draining recv_body via the pump core (same single "pump
         * the downlink" code path as the public entry point). */
        (void)tcp_lane_downlink_pump_held(f);
    }
    /* else: torn down by a fatal retry write, or still not enough room —
     * wait for the next sent notify. */
    err_t ret = f->pcb_aborted ? ERR_ABRT : ERR_OK;
    tcp_lane_flow_release(f);
    return ret;
}

/* ─── Close/error mapping + flow removal ───
 *
 * Local kills go through tcp_lane_teardown_flow, clean two-way closes
 * through tcp_lane_finish_clean_close; mqvpn_tcp_lane_on_lwip_err handles a
 * pcb lwIP already freed. tcp_abort calls the err callback synchronously,
 * so every local kill detaches the callbacks first. */

/* Returns 1 if a pcb was aborted (a lwIP frame must return ERR_ABRT), 0 if
 * there was none. */
static int
tcp_lane_silent_abort_pcb(mqvpn_tcp_flow_t *f)
{
    if (!f->pcb) {
        return 0;
    }
    tcp_arg(f->pcb, NULL);
    tcp_recv(f->pcb, NULL);
    tcp_sent(f->pcb, NULL);
    tcp_err(f->pcb, NULL);
    MQVPN_TCP_LANE_TCP_ABORT(f->pcb);
    f->pcb = NULL;
    f->pcb_aborted = 1;
    return 1;
}

/* RST the H3 side (best-effort — the caller has already decided the flow is
 * dead regardless of the outcome) and guard against a double-close: once
 * called, f->h3_request/f->stream are cleared so a later teardown call on
 * the same (about-to-be-removed) flow is a no-op here.
 *
 * KNOWN LIMITATION (defer_send_flush): with the batched send path engaged,
 * body bytes send_body() accepted earlier in the same invocation may still
 * be queued, and the close drops them before RESET_STREAM (the
 * write-then-abort limitation documented on defer_send_flush in xquic.h) —
 * up to one uplink chunk the local application already handed to the
 * tunnel. The server egress twin (svr_tcp_egress_on_relay_error) flushes
 * before its close; here that is NOT safe by construction: this funnel is
 * reached from inside lwIP callback frames (tcp_input err/recv/sent), and
 * driving the engine there can re-enter lwIP through the downlink
 * notifies — lwIP is not re-entrant. The exposure is the abort path only
 * (peer sees RESET_STREAM, truncation is visible), and inner-TCP RST
 * semantics never promised delivery of buffered data. A systemic fix
 * belongs in the fork (keep queued STREAM data ahead of RESET instead of
 * dropping it), not here.
 *
 * The pointers are cleared BEFORE the close call, not after: xquic can
 * destroy the request synchronously inside xqc_h3_request_close (the
 * transport stream already closed, xqc_h3_stream_close), which fires
 * cb_request_close -> mqvpn_tcp_lane_on_h3_closing for this same stream.
 * With f->stream still set that lookup would find f and free it, and the
 * caller would then keep using (and free again) the freed flow. Same order
 * as the server's svr_tcp_egress_abort (destroy first, close second). */
static void
tcp_lane_close_h3(mqvpn_tcp_flow_t *f)
{
    void *req = f->h3_request;
    if (!req) return;
    /* Unbind first: xquic can run the close notify inside the close call,
     * and that notify must not find (and free) this flow. */
    f->h3_request = NULL;
    flow_set_stream(f->lane, f, NULL);
    cli_tcp_lane_h3_close(req);
}

/* Kill a flow locally: RST the H3 request (close_h3=1) or just drop the
 * pointers (close_h3=0: xquic or the caller closes it), abort the pcb, free
 * the flow. Returns ABORTED if a pcb was aborted, else GONE. */
static tcp_lane_flow_status_t
tcp_lane_teardown_flow(mqvpn_tcp_flow_t *f, int close_h3)
{
    if (close_h3) {
        tcp_lane_close_h3(f);
    } else {
        f->h3_request = NULL;
        flow_set_stream(f->lane, f, NULL);
    }
    int aborted = tcp_lane_silent_abort_pcb(f);
    tcp_lane_remove_flow(f->lane, f);
    return aborted ? TCP_LANE_FLOW_ABORTED : TCP_LANE_FLOW_GONE;
}

/* Unlink and free f with its queue and stash, and decrement its counter.
 * f->pcb must already be NULL. A removed flow is unreachable afterwards
 * (tcp_arg cleared, stream unbound), so a later event just misses it.
 * Markers get here only from mqvpn_tcp_lane_on_syn's replacement. */
static void
tcp_lane_remove_flow(mqvpn_tcp_lane_t *lane, mqvpn_tcp_flow_t *f)
{
    /* NULL lane means teardown of a flow that never got f->lane (set in
     * on_syn and accept); returning would leak f and skew the counters. */
    assert(lane != NULL);
    assert(f != NULL);
    if (f->doomed) {
        return; /* already unlinked + counted out; freed on final release */
    }
    uint32_t b =
        (uint32_t)(mqvpn_flow_key_hash(&f->key, lane->hash_seed) & (lane->n_buckets - 1));
    mqvpn_tcp_flow_t **pp = &lane->buckets[b];
    while (*pp && *pp != f) {
        pp = &(*pp)->next;
    }
    if (*pp == f) {
        *pp = f->next;
    }
    if (f->state == TCP_FLOW_STICKY_RAW) {
        lane->n_raw_markers--;
    } else if (f->state == TCP_FLOW_CLOSING) {
        /* Left n_tcp_flows in tcp_lane_mark_closing. */
        lane->n_closing--;
    } else {
        lane->n_tcp_flows--;
    }
    flow_set_stream(lane, f, NULL); /* normally already cleared */
    if (f->depth > 0) {
        /* A frame up the stack still holds f (an engine run inside one of
         * its xquic calls delivered this teardown): it sees
         * tcp_lane_flow_gone() and stops; the outermost release frees f,
         * queue and stash included (an outer uplink flush may still hold a
         * pointer into the queue). */
        f->doomed = 1;
        f->h3_request = NULL;
        return;
    }
    tcp_lane_uplink_queue_free(f);
    tcp_lane_downlink_stash_free(f);
    free(f);
}

void
tcp_lane_flow_hold(mqvpn_tcp_flow_t *f)
{
    f->depth++;
}

void
tcp_lane_flow_release(mqvpn_tcp_flow_t *f)
{
    assert(f->depth > 0);
    if (--f->depth == 0 && f->doomed) {
        tcp_lane_uplink_queue_free(f);
        tcp_lane_downlink_stash_free(f);
        free(f);
    }
}

/* C1: evict the single OLDEST CLOSING routing marker (smallest
 * last_activity_us) to make room under TCP_LANE_CLOSING_CAP. A full
 * bucket walk is acceptable here — this only runs at cap-overflow
 * frequency (churn bound by TCP_LANE_CLOSING_CAP itself), not per-packet
 * or per-tick. Never called when n_closing == 0 (see the only call site,
 * tcp_lane_mark_closing), so `oldest` is always found. */
static void
tcp_lane_evict_oldest_closing(mqvpn_tcp_lane_t *lane)
{
    mqvpn_tcp_flow_t *oldest = NULL;
    for (uint32_t b = 0; b < lane->n_buckets; b++) {
        for (mqvpn_tcp_flow_t *f = lane->buckets[b]; f; f = f->next) {
            if (f->state == TCP_FLOW_CLOSING &&
                (!oldest || f->last_activity_us < oldest->last_activity_us)) {
                oldest = f;
            }
        }
    }
    if (oldest) {
        tcp_lane_remove_flow(lane, oldest);
    }
}

/* Turn a detached flow into a CLOSING marker: moves it from n_tcp_flows to
 * n_closing and stamps it for the grace sweep. Frees the stash buffer now so
 * a marker stays cheap for its 120 s; it is empty, since the H3 FIN is only
 * read while the downlink is not paused. */
static void
tcp_lane_mark_closing(mqvpn_tcp_flow_t *f)
{
    mqvpn_tcp_lane_t *lane = f->lane;
    if (lane->n_closing >= TCP_LANE_CLOSING_CAP) {
        tcp_lane_evict_oldest_closing(lane);
    }
    lane->n_tcp_flows--;
    lane->n_closing++;
    f->state = TCP_FLOW_CLOSING;
    f->last_activity_us = lane->clock_fn ? lane->clock_fn(lane->clock_ctx) : 0;
    tcp_lane_downlink_stash_free(f);
}

tcp_lane_flow_status_t
mqvpn_tcp_lane_on_relay_error(mqvpn_tcp_flow_t *f)
{
    /* Fatal relay error (H3 or pcb I/O, or an allocation failure that would
     * lose already-ACKed bytes): RST both sides and free the flow. Callers
     * pass the status up so a lwIP frame can return ERR_ABRT. */
    return tcp_lane_teardown_flow(f, /*close_h3=*/1);
}

void
tcp_lane_finish_clean_close(mqvpn_tcp_flow_t *f)
{
    /* Both FINs are done, so the pcb is already past CLOSE_WAIT (FIN_WAIT_1
     * or LAST_ACK) and tcp_close() sends no RST; it only sets TF_RXCLOSED.
     * lwIP's timers finish the pcb with our callbacks detached.
     * No H3 close: the stream ended with FIN both ways and xquic closes it
     * itself; tcp_lane_close_h3 would send a spurious RESET_STREAM.
     * f stays as a CLOSING marker so late packets on this 5-tuple (the
     * final ACK, TIME_WAIT duplicates) still go to lwIP, not out as RAW. */
    if (f->pcb) {
        /* Window fully re-opened first: if the downlink FIN is still
         * pending (tcp_shutdown deferred it on ERR_MEM, TF_CLOSEPEND) the
         * pcb is still ESTABLISHED/CLOSE_WAIT, and tcp_close RSTs such a pcb
         * when rcv_wnd is not at its maximum — truncating the downlink data
         * it still holds. With the window whole, tcp_close keeps the queued
         * data and lets lwIP's timer send the pending FIN behind it. */
        if (f->uplink_withheld_recved > 0) {
            tcp_lane_recved(f->pcb, f->uplink_withheld_recved);
            f->uplink_withheld_recved = 0;
            f->uplink_withheld = 0;
        }
        tcp_arg(f->pcb, NULL);
        tcp_recv(f->pcb, NULL);
        tcp_sent(f->pcb, NULL);
        tcp_err(f->pcb, NULL);
        MQVPN_TCP_LANE_TCP_CLOSE(f->pcb);
        f->pcb = NULL;
    }
    f->h3_request = NULL;
    flow_set_stream(f->lane, f, NULL);
    tcp_lane_mark_closing(f);
}

/* lwIP killed the connection (peer RST, retransmit timeout, other error). */
static void
mqvpn_tcp_lane_on_lwip_err(void *arg, err_t err)
{
    (void)err; /* every cause means the same: the connection is dead */
    mqvpn_tcp_flow_t *f = (mqvpn_tcp_flow_t *)arg;
    if (!f) {
        return;
    }
    /* lwIP already freed the pcb (tcp_abandon); just forget it. */
    f->pcb = NULL;
    tcp_lane_close_h3(f);
    tcp_lane_remove_flow(f->lane, f);
}

/* Linear walk of the stream-bound flows (at most tcp_max_flows). Runs on
 * every H3 event, so it must not walk all buckets; doing that cost up to 7%
 * CPU at 100 flows. */
static mqvpn_tcp_flow_t *
find_flow_by_stream(mqvpn_tcp_lane_t *lane, void *stream)
{
    for (mqvpn_tcp_flow_t *f = lane->bound_head; f; f = f->bound_next) {
        if (f->stream == stream) {
            return f;
        }
    }
    return NULL;
}

void
mqvpn_tcp_lane_bind_h3_request(void *flow_handle, void *h3_request, void *stream)
{
    mqvpn_tcp_flow_t *f = (mqvpn_tcp_flow_t *)flow_handle;
    f->h3_request = h3_request;
    flow_set_stream(f->lane, f, stream);
    /* Stays PENDING_STREAM until on_stream_established / _rejected. */
}

int
mqvpn_tcp_lane_abort_pending(void *flow_handle)
{
    mqvpn_tcp_flow_t *f = (mqvpn_tcp_flow_t *)flow_handle;
    if (!f) {
        return 0;
    }
    /* No H3 close: the caller, cli_tcp_lane_open_stream, has no request yet
     * or closes it itself. Returns 1 if the pcb was aborted, so the accept
     * callback returns ERR_ABRT. */
    return tcp_lane_teardown_flow(f, /*close_h3=*/0) == TCP_LANE_FLOW_ABORTED ? 1 : 0;
}

void
mqvpn_tcp_lane_on_stream_established(mqvpn_tcp_lane_t *lane, void *stream)
{
    if (!lane || !stream) {
        return;
    }
    mqvpn_tcp_flow_t *f = find_flow_by_stream(lane, stream);
    if (!f) {
        /* Flow already gone. */
        return;
    }
    f->state = TCP_FLOW_ACTIVE;
    f->last_activity_us = lane->clock_fn ? lane->clock_fn(lane->clock_ctx) : 0;
    tcp_lane_flow_hold(f);
    /* Flush the uplink bytes buffered while the flow sat in PENDING_STREAM
     * waiting for the 2xx gate to open — same queue + flush the writable
     * notify uses (pre-2xx buffering and EAGAIN retry are ONE mechanism),
     * including a FIN the inner app already sent. Status discarded:
     * xquic-context frame (response-headers notify), not a lwIP callback —
     * f just must not be touched after a non-LIVE return (it isn't). */
    (void)tcp_lane_uplink_flush(f);
    tcp_lane_flow_release(f);
}

void
mqvpn_tcp_lane_on_stream_rejected(mqvpn_tcp_lane_t *lane, void *stream)
{
    if (!lane || !stream) {
        return;
    }
    mqvpn_tcp_flow_t *f = find_flow_by_stream(lane, stream);
    if (!f) {
        return;
    }
    /* Non-2xx: RST the pcb and the H3 request (we will not read its body).
     * Not a lwIP frame, so the status is dropped. */
    (void)tcp_lane_teardown_flow(f, /*close_h3=*/1);
}

/* H3 closing notify, which xquic fires only when it receives RESET_STREAM
 * (not for STOP_SENDING alone, nor a clean FIN close). RST the pcb; do not
 * close the H3 request, which is already being reset. */
void
mqvpn_tcp_lane_on_h3_closing(mqvpn_tcp_lane_t *lane, void *stream)
{
    if (!lane || !stream) {
        return;
    }
    mqvpn_tcp_flow_t *f = find_flow_by_stream(lane, stream);
    if (!f) {
        return; /* already gone */
    }
    (void)tcp_lane_teardown_flow(f, /*close_h3=*/0);
}

int
mqvpn_tcp_lane_on_h3_writable(mqvpn_tcp_lane_t *lane, void *stream)
{
    if (!lane || !stream) {
        return 0;
    }
    mqvpn_tcp_flow_t *f = find_flow_by_stream(lane, stream);
    if (!f) {
        return 0;
    }
    /* Retry-queue drain + low-water recved resume + pending-FIN send all
     * live in flush (see its comment). Status discarded: xquic-context
     * frame (write notify), not a lwIP callback. */
    tcp_lane_flow_hold(f);
    (void)tcp_lane_uplink_flush(f);
    tcp_lane_flow_release(f);
    return 0;
}

err_t
mqvpn_tcp_lane_lwip_accept(void *arg, struct tcp_pcb *newpcb, err_t err)
{
    mqvpn_tcp_lane_t *lane = (mqvpn_tcp_lane_t *)arg;

    /* pcb pool exhausted: lwIP calls with (NULL, ERR_MEM) and ignores the
     * return. The flow stays PENDING_ACCEPT and the SYN retransmit retries. */
    if (!newpcb || err != ERR_OK) {
        return ERR_MEM;
    }

    /* Rebuild the SYN's flow key from the pcb (local = original dst). It
     * must match mqvpn_hybrid_classify's key byte for byte (pinned by
     * test_tcp_lane): pcb ports are host order like the key's; addresses
     * are network order, copied per family because ip_addr_t is a tagged
     * union. */
    mqvpn_flow_key_t key;
    memset(&key, 0, sizeof(key));
    key.proto = MQVPN_IPPROTO_TCP;
    key.src_port = newpcb->remote_port;
    key.dst_port = newpcb->local_port;
    if (IP_IS_V6(&newpcb->local_ip)) {
        key.ip_version = 6;
        memcpy(key.src_ip, ip_2_ip6(&newpcb->remote_ip)->addr, 16);
        memcpy(key.dst_ip, ip_2_ip6(&newpcb->local_ip)->addr, 16);
    } else {
        key.ip_version = 4;
        memcpy(key.src_ip, &ip_2_ip4(&newpcb->remote_ip)->addr, 4);
        memcpy(key.dst_ip, &ip_2_ip4(&newpcb->local_ip)->addr, 4);
    }

    mqvpn_tcp_flow_t *f = find_flow(lane, &key, NULL);
    if (!f || f->state != TCP_FLOW_PENDING_ACCEPT) {
        /* Should not happen: every SYN fed to lwIP went through on_syn.
         * Too late for RAW. A non-ERR_OK, non-ERR_ABRT return makes lwIP
         * abort the pcb itself. */
        return ERR_VAL;
    }

    if (lane->n_tcp_flows > lane->cfg.tcp_max_flows) {
        /* Defense only; on_syn enforces the cap and already counted this
         * flow (hence >). f->pcb is still NULL. lwIP aborts the pcb. */
        lane->stats.flows_rejected_cap++;
        tcp_lane_remove_flow(lane, f);
        return ERR_MEM;
    }

    f->pcb = newpcb;
    f->target_ip = newpcb->local_ip; /* family + address */
    f->target_port = newpcb->local_port;
    f->state = TCP_FLOW_PENDING_STREAM;
    f->last_activity_us = lane->clock_fn ? lane->clock_fn(lane->clock_ctx) : 0;
    /* Already set by on_syn; the lwIP callbacks get only f. */
    f->lane = lane;

    tcp_arg(newpcb, f);
    tcp_recv(newpcb, mqvpn_tcp_lane_on_lwip_recv);
    tcp_sent(newpcb, mqvpn_tcp_lane_on_lwip_sent);
    tcp_err(newpcb, mqvpn_tcp_lane_on_lwip_err);

    /* Direct .c-to-.c call — see the prototype's comment in tcp_lane.h.
     * Nonzero means a failure path inside already tcp_abort()ed newpcb
     * (via mqvpn_tcp_lane_abort_pending): this accept frame must then
     * return ERR_ABRT — on ERR_OK, tcp_process's SYN_RCVD path proceeds to
     * tcp_receive(pcb) on the freed pcb, and any other non-ERR_OK value
     * makes it tcp_abort() the already-freed pcb a second time (vendored
     * tcp_in.c, TCP_EVENT_ACCEPT error handling). */
    tcp_lane_flow_hold(f);
    int open_rc = cli_tcp_lane_open_stream(lane->client_ctx, f, &key);
    /* send_headers inside open_stream can run the engine; a teardown it
     * delivers for f aborts newpcb too, which this frame must report. */
    err_t ret = (open_rc != 0 || f->pcb_aborted) ? ERR_ABRT : ERR_OK;
    tcp_lane_flow_release(f);
    return ret;
}

/* lwIP recv callback; the uplink work is in tcp_lane_uplink.c. Returns
 * ERR_ABRT if the pcb was aborted (tcp_lane_flow_status_t), also on the data
 * path where deliver already consumed the pbuf. */
static err_t
mqvpn_tcp_lane_on_lwip_recv(void *arg, struct tcp_pcb *pcb, struct pbuf *p, err_t err)
{
    mqvpn_tcp_flow_t *f = (mqvpn_tcp_flow_t *)arg;
    (void)pcb;
    (void)err;

    /* Data or FIN both count as activity. */
    if (f->lane && f->lane->clock_fn) {
        f->last_activity_us = f->lane->clock_fn(f->lane->clock_ctx);
    }

    if (!p) {
        /* Inner FIN: flush sends it after queued data; before the 2xx it
         * waits for mqvpn_tcp_lane_on_stream_established. */
        f->tcp_fin_seen = 1;
        tcp_lane_flow_hold(f);
        (void)tcp_lane_uplink_flush(f);
        err_t ret = f->pcb_aborted ? ERR_ABRT : ERR_OK;
        tcp_lane_flow_release(f);
        return ret;
    }

    if (f->state != TCP_FLOW_ACTIVE && f->state != TCP_FLOW_PENDING_STREAM) {
        /* Guard only: CLOSING flows have tcp_recv detached, and markers
         * and PENDING_ACCEPT flows never get it. */
        pbuf_free(p);
        return ERR_OK;
    }

    /* Held: the send inside deliver can run the engine, whose notifies may
     * tear f down (and abort this very pcb) underneath this frame. */
    tcp_lane_flow_hold(f);
    (void)tcp_lane_uplink_deliver(f, p);
    err_t ret = f->pcb_aborted ? ERR_ABRT : ERR_OK;
    tcp_lane_flow_release(f);
    return ret;
}

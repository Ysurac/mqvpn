// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2026 mp0rta and mqvpn contributors

#ifndef MQVPN_HYBRID_TCP_LANE_H
#define MQVPN_HYBRID_TCP_LANE_H

#include <stdint.h>
#include <stdio.h> /* snprintf (mqvpn_tcp_lane_format_connect_path) */
#ifdef _MSC_VER
/* MSVC has no ssize_t. Must match xquic's own typedef (__int64 on Win64),
 * since mqvpn_client.c sees both; 32-bit Windows is unsupported. */
#  include <basetsd.h> /* SSIZE_T */
typedef SSIZE_T ssize_t;
#else
#  include <sys/types.h> /* ssize_t (cli_tcp_lane_h3_send) */
#endif
#include "reorder.h"           /* mqvpn_flow_key_t, mqvpn_flow_key_hash/eq */
#include "hybrid/classifier.h" /* mqvpn_hybrid_config_t */
#include "hybrid/lwip_glue.h"  /* err_t, opaque struct tcp_pcb, clock_fn */

/* This lane is scheduled by MinRTT, not WLB [DD §7]. Lane bytes are STREAM
 * frames, and xquic sets po_flow_hash only for datagrams, so WLB falls back
 * to MinRTT: the lowest-SRTT path with cwnd room, spilling to another only
 * while it is cwnd-blocked. Stream reassembly absorbs cross-path reordering,
 * so WLB pinning would only cap a flow at one path, and WRR would add
 * reassembly delay. So aggregation appears only when one path cannot carry
 * the load; all traffic on one fast path is correct. */
typedef struct mqvpn_tcp_lane mqvpn_tcp_lane_t;

/* 1 if pkt is a pure SYN (SYN set, ACK clear), else 0 (also for truncated
 * packets or an unknown IP version). pkt must already be classified
 * MQVPN_LANE_TCP: for IPv6 that guarantees the TCP header is at offset 40.
 * SYN|ACK is not flow-starting: on TUN ingress it answers an inbound
 * connection that came over RAW, and lwIP would RST it. */
static inline int
mqvpn_tcp_syn_flag(const uint8_t *pkt, size_t len)
{
    if (len < 1) {
        return 0;
    }
    size_t tcp_off;
    if ((pkt[0] >> 4) == 4) {
        if (len < 20) {
            return 0;
        }
        tcp_off = (size_t)(pkt[0] & 0x0F) * 4;
        if (tcp_off < 20) {
            return 0;
        }
    } else if ((pkt[0] >> 4) == 6) {
        tcp_off = 40;
    } else {
        return 0;
    }
    if (len < tcp_off + 14) {
        return 0;
    }
    uint8_t flags = pkt[tcp_off + 13];
    return (flags & 0x12) == 0x02; /* SYN set, ACK clear */
}

/* ISN of a SYN. Call only after mqvpn_tcp_syn_flag returned 1 for this
 * packet; that check covers the bounds and the IP version. */
static inline uint32_t
mqvpn_tcp_syn_isn(const uint8_t *pkt, size_t len)
{
    (void)len;
    const uint8_t *seq;
    if ((pkt[0] >> 4) == 6) {
        seq = pkt + 40 + 4;
    } else {
        size_t ihl = (size_t)(pkt[0] & 0x0F) * 4;
        seq = pkt + ihl + 4;
    }
    return ((uint32_t)seq[0] << 24) | ((uint32_t)seq[1] << 16) | ((uint32_t)seq[2] << 8) |
           (uint32_t)seq[3];
}

typedef struct {
    uint64_t flows_active; /* gauge */
    uint64_t flows_total;
    uint64_t flows_rejected_cap;
    uint64_t flows_rejected_other;
    uint64_t flows_idle_evicted;
    uint64_t raw_markers_active; /* gauge: sticky-RAW markers */
} mqvpn_tcp_lane_stats_t;

/* client_ctx is passed through to cli_tcp_lane_open_stream. clock_fn is the
 * microsecond clock for idle stamps; with a NULL clock set
 * tcp_idle_timeout_sec = 0, or flows (stamped 0) are evicted early. */
mqvpn_tcp_lane_t *mqvpn_tcp_lane_new(const mqvpn_hybrid_config_t *cfg, uint64_t hash_seed,
                                     void *client_ctx, mqvpn_lwip_clock_fn clock_fn,
                                     void *clock_ctx);
void mqvpn_tcp_lane_free(mqvpn_tcp_lane_t *lane);

/* lwIP accept callback (an mqvpn_lwip_accept_fn; register with lane as arg).
 * Finds the PENDING_ACCEPT flow, wires the pcb callbacks and opens the H3
 * stream. Rejections here come after the SYN-ACK, so the pcb is aborted,
 * never sent RAW. Returns ERR_ABRT if newpcb was already aborted, another
 * error for lwIP to abort it, else ERR_OK. */
err_t mqvpn_tcp_lane_lwip_accept(void *arg, struct tcp_pcb *newpcb, err_t err);

/* Attach the H3 request and stream (opaque xqc_h3_request_t* and
 * cli_stream_t*) opened by cli_tcp_lane_open_stream. The flow stays
 * PENDING_STREAM until on_stream_established (ACTIVE) or _rejected (torn
 * down). */
void mqvpn_tcp_lane_bind_h3_request(void *flow_handle, void *h3_request, void *stream);

/* Tear down a flow whose H3 stream failed to open after lwIP accepted it:
 * abort the pcb (too late for RAW) and free the flow. Does not close the H3
 * request; cli_tcp_lane_open_stream handles that. Returns 1 if the pcb was
 * aborted, so the accept callback can return ERR_ABRT. */
int mqvpn_tcp_lane_abort_pending(void *flow_handle);

/* The stream callbacks below find the flow by its f->stream (a walk over
 * the stream-bound flows) instead of caching a flow pointer in cli_stream_t,
 * so a removed flow is simply not found. An unknown stream is a no-op. */

/* 2xx received: PENDING_STREAM -> ACTIVE, and flush the uplink bytes
 * queued before it. */
void mqvpn_tcp_lane_on_stream_established(mqvpn_tcp_lane_t *lane, void *stream);

/* Non-2xx received: RST the pcb and the H3 request, remove the flow. */
void mqvpn_tcp_lane_on_stream_rejected(mqvpn_tcp_lane_t *lane, void *stream);

/* H3 closing notify (xquic fires it only on a received RESET_STREAM): RST
 * the pcb and remove the flow, without closing the H3 request again. */
void mqvpn_tcp_lane_on_h3_closing(mqvpn_tcp_lane_t *lane, void *stream);

/* H3 stream writable again: flush the uplink queue and, below low-water,
 * re-open the withheld lwIP receive window. Returns 0. */
int mqvpn_tcp_lane_on_h3_writable(mqvpn_tcp_lane_t *lane, void *stream);

/* H3 body / EMPTY_FIN notify: drain the response body into lwIP as far as
 * tcp_sndbuf allows. A paused flow first retries its stash; if there is
 * still no room it stays paused and H3 flow control holds the server back.
 * Returns 0, or -1 if the flow was torn down or finished a clean close.
 * Never report -1 to xquic as an error (see cli_connect_tcp_on_body). */
int mqvpn_tcp_lane_downlink_pump(mqvpn_tcp_lane_t *lane, void *stream);

/* ─── Uplink backpressure watermarks (internal, not config) ───
 *
 * Hysteresis for withholding tcp_recved, not memory caps: delivered bytes
 * are already ACKed and must be queued, and the peer can still fill the
 * window already advertised. The real per-flow bound is TCP_WND
 * (docs/hybrid_h2_memory_budget.md). */
#include "lwip_port/mqvpn_lwip_profile.h"

#ifdef MQVPN_LWIP_IOS_PROFILE
/* HIGH = TCP_WND/2, LOW = TCP_WND/8, from the same scale as lwipopts.h. */
#  define MQVPN_TCP_LANE_BP_HIGH_WATER ((65535u << MQVPN_LWIP_IOS_RCV_SCALE) / 2)
#  define MQVPN_TCP_LANE_BP_LOW_WATER  ((65535u << MQVPN_LWIP_IOS_RCV_SCALE) / 8)
/* #ifndef: tests/test_tcp_lane.c defines both caps first. */
#  ifndef TCP_LANE_RAW_MARKER_CAP
#    define TCP_LANE_RAW_MARKER_CAP 256u
#  endif
#  ifndef TCP_LANE_CLOSING_CAP
#    define TCP_LANE_CLOSING_CAP 256u
#  endif
#endif

/* Fixed values; at the default 512 KiB window they equal TCP_WND/2 and /8,
 * like iOS. mqvpn_lwip_profile.h rejects a scale that puts TCP_WND at or
 * below HIGH. */
#ifndef MQVPN_TCP_LANE_BP_HIGH_WATER
#  define MQVPN_TCP_LANE_BP_HIGH_WATER                                         \
      (262144u) /* 256 KiB — pre-2xx buffering withholds recved beyond this; \
                 * above mqproxy's 64 KiB minimum, at half the window. */
#endif
#ifndef MQVPN_TCP_LANE_BP_LOW_WATER
#  define MQVPN_TCP_LANE_BP_LOW_WATER                                       \
      (65536u) /* 64 KiB — recved resumes only                            \
                * once the unsent queue drains below this; the gap prevents \
                * withhold/resume flapping. */
#endif

/* cli_tcp_lane_h3_send results (xquic error codes are mapped here, since
 * tcp_lane.c does not include xquic). */
#define MQVPN_TCP_LANE_H3_SEND_AGAIN                                        \
    (-1)                                /* stream not writable — retry on \
                                         * the next writable notify */
#define MQVPN_TCP_LANE_H3_SEND_ERR (-2) /* fatal stream error */

/* cli_tcp_lane_h3_recv results. fin comes either with the last data
 * (n > 0) or alone (n == 0); *fin is valid only when n >= 0.
 * fin is level-triggered: once the FIN has arrived, every later call
 * reports *fin = 1 again (xqc_h3_request_recv_body). The downlink stash path
 * relies on this, so test doubles must model it. */
#define MQVPN_TCP_LANE_H3_RECV_AGAIN                                       \
    (-1) /* drained for now (would-block) — retry on the next READ_BODY/ \
          * EMPTY_FIN notify */
#define MQVPN_TCP_LANE_H3_RECV_ERR (-2) /* fatal stream error */

/* connect-tcp :path prefix; must equal TCP_EGRESS_PATH_PREFIX (tcp_egress.c). */
#define MQVPN_TCP_CONNECT_PATH_PREFIX "/.well-known/mqvpn/tcp/"

/* Buffer size for mqvpn_tcp_lane_format_connect_path: 23 (prefix) + 45 (v6
 * literal) + 7 ("/port/") + 1 (NUL) = 76, rounded to 80. */
#define MQVPN_TCP_CONNECT_PATH_CAP 80

/* Write "/.well-known/mqvpn/tcp/<dst>/<port>/" into out and return
 * snprintf's result (>= cap means truncated; never with
 * MQVPN_TCP_CONNECT_PATH_CAP), or -1 if inet_ntop fails. IPv6 is the plain
 * inet_ntop form, no brackets or percent-encoding, because the server passes
 * the segment straight to inet_pton. Inline here so test_tcp_lane.c can test
 * it. */
static inline int
mqvpn_tcp_lane_format_connect_path(char *out, size_t cap, const mqvpn_flow_key_t *key)
{
    if (key->ip_version == 6) {
        char ipbuf[INET6_ADDRSTRLEN];
        if (!inet_ntop(AF_INET6, key->dst_ip, ipbuf, sizeof(ipbuf))) {
            return -1;
        }
        return snprintf(out, cap, MQVPN_TCP_CONNECT_PATH_PREFIX "%s/%u/", ipbuf,
                        (unsigned)key->dst_port);
    }
    return snprintf(out, cap, MQVPN_TCP_CONNECT_PATH_PREFIX "%u.%u.%u.%u/%u/",
                    key->dst_ip[0], key->dst_ip[1], key->dst_ip[2], key->dst_ip[3],
                    (unsigned)key->dst_port);
}

/* Implemented in mqvpn_client.c, which owns xquic. flow_handle is a
 * mqvpn_tcp_flow_t*, handed back via mqvpn_tcp_lane_bind_h3_request or
 * mqvpn_tcp_lane_abort_pending. Returns 1 if a failure aborted the pcb
 * (abort_pending's result; the accept callback then returns ERR_ABRT),
 * else 0. */
int cli_tcp_lane_open_stream(void *client_ctx, void *flow_handle,
                             const mqvpn_flow_key_t *key);

/* Send body bytes (or a bare FIN: len 0, fin 1). Returns the bytes accepted
 * (possibly fewer than len; resume from there), MQVPN_TCP_LANE_H3_SEND_AGAIN
 * or MQVPN_TCP_LANE_H3_SEND_ERR. buf may be NULL only when len == 0. */
ssize_t cli_tcp_lane_h3_send(void *h3_request, const uint8_t *buf, size_t len, int fin);

/* Read body bytes. Returns bytes read (0 with *fin = 1 for a fin-only
 * read), MQVPN_TCP_LANE_H3_RECV_AGAIN or MQVPN_TCP_LANE_H3_RECV_ERR; see
 * MQVPN_TCP_LANE_H3_RECV_* for fin. */
ssize_t cli_tcp_lane_h3_recv(void *h3_request, uint8_t *buf, size_t len, int *fin);

/* Reset the H3 request (xqc_h3_request_close). Best-effort; later close
 * notifies find no flow and do nothing. */
void cli_tcp_lane_h3_close(void *h3_request);

/* Returns 1 if key has an entry, 0 if new (the caller decides and commits
 * with mqvpn_tcp_lane_on_syn). *out_raw: 1 for a sticky-RAW marker.
 * *out_closing (nullable): 1 for a TCP_FLOW_CLOSING marker, whose late
 * packets still go to lwIP. */
int mqvpn_tcp_lane_lookup(mqvpn_tcp_lane_t *lane, const mqvpn_flow_key_t *key,
                          int *out_raw, int *out_closing);

/* Commit a new flow's lane at SYN time: to_tcp=0 records a sticky-RAW
 * marker, to_tcp=1 a PENDING_ACCEPT flow (then feed the SYN to lwIP).
 * Returns 0, or -1 on a cap hit, NULL args, allocation failure or a live
 * duplicate key (the last two count as flows_rejected_other).
 *  - to_tcp=1 is capped by tcp_max_flows (flows_rejected_cap). lwIP has not
 *    seen the SYN yet, so on -1 the caller may still send the flow RAW;
 *    after this point a rejection must abort instead.
 *  - to_tcp=0 is capped by TCP_LANE_RAW_MARKER_CAP, not counted as a
 *    rejection; the flow just stays unsticky.
 * An existing CLOSING entry, or a sticky-RAW marker with a different ISN,
 * is replaced; the caller must already have checked this is a pure SYN.
 * syn_isn is used by markers only; pass it anyway (or 0). */
int mqvpn_tcp_lane_on_syn(mqvpn_tcp_lane_t *lane, const mqvpn_flow_key_t *key, int to_tcp,
                          uint32_t syn_isn);

/* ISN stored on the sticky-RAW marker at key, or 0 if there is none. A pure
 * SYN with the same ISN is a retransmit and stays RAW; a different ISN is a
 * new connection for mqvpn_tcp_lane_on_syn. */
uint32_t mqvpn_tcp_lane_marker_isn(mqvpn_tcp_lane_t *lane, const mqvpn_flow_key_t *key);

/* Idle, CLOSING and paused-downlink sweeps; call from tick(). */
void mqvpn_tcp_lane_tick(mqvpn_tcp_lane_t *lane, uint64_t now_us);
void mqvpn_tcp_lane_get_stats(const mqvpn_tcp_lane_t *lane, mqvpn_tcp_lane_stats_t *out);

/* tcp_max_flows after mqvpn_tcp_lane_new's pool clamp, so the caller can
 * warn when it was lowered. 0 if lane is NULL. */
uint32_t mqvpn_tcp_lane_effective_max_flows(const mqvpn_tcp_lane_t *lane);

/* Largest tcp_max_flows the lane honors (half the pcb pool), for warning at
 * config load before any lane exists. */
uint32_t mqvpn_tcp_lane_pool_flow_bound(void);

#endif

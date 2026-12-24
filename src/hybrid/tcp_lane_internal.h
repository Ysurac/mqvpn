// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2026 mp0rta and mqvpn contributors

#ifndef MQVPN_HYBRID_TCP_LANE_INTERNAL_H
#define MQVPN_HYBRID_TCP_LANE_INTERNAL_H

/*
 * Shared internals of tcp_lane.c and tcp_lane_uplink.c, one module in two
 * files: the flow structs, the lwIP test-double hooks and the cross-file
 * functions. test_tcp_lane.c includes both .c files after defining the
 * hooks.
 */

#include "hybrid/tcp_lane.h"

#include <stdint.h>

/* Full lwIP types here; tcp_lane.h stays lwIP-opaque. */
#include "lwip/ip_addr.h"
#include "lwip/tcp.h"

typedef enum {
    TCP_FLOW_STICKY_RAW,     /* SYN-time verdict was RAW; later packets on
                              * this 5-tuple stay RAW. */
    TCP_FLOW_PENDING_ACCEPT, /* to_tcp verdict recorded; lwIP has not yet
                              * accepted the SYN. */
    TCP_FLOW_PENDING_STREAM, /* lwIP accepted; H3 CONNECT-TCP stream not
                              * yet open. */
    TCP_FLOW_ACTIVE,         /* pcb + h3 stream both live, relaying. */
    TCP_FLOW_CLOSING,        /* Clean close done (tcp_lane_finish_clean_close):
                              * no pcb, H3 request or callbacks; a routing
                              * marker only, so late packets on the 5-tuple
                              * (final ACK, TIME_WAIT strays) still reach
                              * lwIP's own pcb instead of leaking out RAW.
                              * Counted in n_closing, not n_tcp_flows.
                              * Removed after TCP_LANE_CLOSING_GRACE_US, on
                              * TCP_LANE_CLOSING_CAP overflow, or by a new
                              * SYN on the same 5-tuple. */
} mqvpn_tcp_flow_state_t;

/* Result of any helper a lwIP callback (accept/recv/sent) can reach. lwIP
 * requires a callback that aborted its pcb to return ERR_ABRT, or it keeps
 * using the freed pcb; returning ERR_ABRT without aborting is also wrong.
 * So ABORTED must stay distinct from GONE. On either, do not touch f again.
 * Only lwIP frames map ABORTED to ERR_ABRT; xquic callbacks ignore it. */
typedef enum {
    TCP_LANE_FLOW_LIVE = 0,    /* flow still in the table */
    TCP_LANE_FLOW_GONE = 1,    /* freed, or now a CLOSING marker; pcb not
                                * aborted (closed cleanly, or none) */
    TCP_LANE_FLOW_ABORTED = 2, /* freed and its pcb aborted: a lwIP frame
                                * must return ERR_ABRT */
} tcp_lane_flow_status_t;

/* One queued uplink pbuf. A separate node because p may be a chain and
 * p->next belongs to it. */
typedef struct mqvpn_tcp_uplink_node {
    struct pbuf *p;    /* owned; freed when fully sent (or on queue teardown) */
    uint16_t offset;   /* bytes of p already handed to H3; < p->tot_len */
    uint16_t cap;      /* nonzero: p is a lane-allocated coalescing buffer
                        * of this capacity that small deliveries are
                        * appended to (tcp_lane_uplink_stash) */
    uint16_t overhead; /* bookkeeping bytes this node costs beyond its
                        * payload (node + pbuf headers), counted in
                        * uplink_queued_overhead */
    struct mqvpn_tcp_uplink_node *next;
} mqvpn_tcp_uplink_node_t;

typedef struct mqvpn_tcp_flow {
    mqvpn_flow_key_t key;
    mqvpn_tcp_flow_state_t state;
    uint64_t last_activity_us;

    /* ISN of the creating SYN; used by sticky-RAW markers only. A pure SYN
     * with a different ISN is a new connection (port reuse) and replaces
     * the marker (mqvpn_tcp_lane_marker_isn). */
    uint32_t syn_isn;

    struct tcp_pcb *pcb;  /* set by the lwIP accept callback */
    ip_addr_t target_ip;  /* original inner dst (pcb->local_ip at accept) */
    uint16_t target_port; /* host order, same as the flow key's ports */
    void *h3_request;     /* opaque xqc_h3_request_t*; set by bind_h3_request */
    void *stream;         /* opaque cli_stream_t*; set by bind_h3_request */

    /* Uplink queue — ONE mechanism serving both pre-2xx buffering
     * (PENDING_STREAM: nothing may be sent before the gate opens) and
     * EAGAIN/partial-accept retry (ACTIVE: xquic backpressure). FIFO; flushed
     * by the writable notify and by the 2xx transition. uplink_queued_bytes
     * counts UNSENT bytes only (sum of tot_len - offset): what xquic has
     * not yet taken from us. The watermark metric is that plus
     * uplink_queued_overhead (tcp_lane_uplink_backlog).
     * (An earlier uplink_inflight_bytes field was reserved here; it was never
     * decremented anywhere and its "accepted by xquic" meaning
     * has no completion signal to drive it, so it is replaced by
     * uplink_queued_bytes — see tcp_lane.h's watermark comment.) */
    mqvpn_tcp_uplink_node_t *uplink_q_head;
    mqvpn_tcp_uplink_node_t *uplink_q_tail;
    uint32_t uplink_queued_bytes;    /* unsent bytes across the queue */
    uint32_t uplink_queued_overhead; /* per-node bookkeeping memory across the
                                      * queue (sum of node->overhead) — the
                                      * watermarks compare payload PLUS this,
                                      * so a flood of tiny segments, which
                                      * costs far more memory than payload,
                                      * withholds the window just as early
                                      * (tcp_lane_uplink_backlog) */
    uint32_t uplink_withheld_recved; /* delivered bytes whose tcp_recved is
                                      * deferred until the low-water resume */
    int uplink_withheld;
    int downlink_paused;
    int fin_sent_to_h3;
    int fin_received_from_h3;
    int tcp_fin_seen;

    /* The one chunk read from H3 that tcp_write could not take yet. One slot
     * suffices: the drain stops at the first refused write. Allocated on
     * first use; freed when the flow is removed or becomes CLOSING. */
    uint8_t *downlink_stash;
    uint16_t downlink_stash_len;

    /* Owning lane, set in mqvpn_tcp_lane_on_syn: lwIP callbacks get only f.
     * NULL for sticky-RAW markers, which never reach code that uses it. */
    mqvpn_tcp_lane_t *lane;

    /* Re-entrancy guard. cli_tcp_lane_h3_send / _h3_close /
     * cli_tcp_lane_open_stream can run xqc_engine_conn_logic when called
     * outside an engine callback — i.e. from the lwIP callbacks and the tick
     * — and that engine run delivers notifies that can tear down this very
     * flow while an outer frame is still using it. Entry points hold the
     * flow (tcp_lane_flow_hold); tcp_lane_remove_flow on a held flow unlinks
     * it and fixes the counters at once but only marks it `doomed`, and the
     * outermost tcp_lane_flow_release frees it. Code that made one of those
     * calls checks tcp_lane_flow_gone() before touching the flow again.
     * pcb_aborted records that the flow's pcb was tcp_abort()ed (by any
     * frame), which is what decides ERR_ABRT for the lwIP frame on top. */
    uint8_t depth;
    uint8_t doomed;
    uint8_t pcb_aborted;

    struct mqvpn_tcp_flow *next; /* hash chain */
    /* The lane's list of flows bound to an H3 stream (f->stream != NULL),
     * which find_flow_by_stream walks instead of the whole table. */
    struct mqvpn_tcp_flow *bound_prev, *bound_next;
} mqvpn_tcp_flow_t;

/* True once the flow left the relay — torn down (doomed, still held) or
 * turned into a CLOSING routing marker — inside a call that can run the
 * engine. */
static inline int
tcp_lane_flow_gone(const mqvpn_tcp_flow_t *f)
{
    return f->doomed || f->state == TCP_FLOW_CLOSING;
}

/* The tcp_lane_flow_status_t a caller reports for a gone flow. */
static inline tcp_lane_flow_status_t
tcp_lane_gone_status(const mqvpn_tcp_flow_t *f)
{
    return f->pcb_aborted ? TCP_LANE_FLOW_ABORTED : TCP_LANE_FLOW_GONE;
}

/* ─── Compile-time test-double hooks ───
 *
 * The pcb calls below are macros so test_tcp_lane.c can replace them: its
 * fake stack pcbs are not in lwIP's pools, and the real calls would corrupt
 * them. Production gets the real call. */

#ifndef MQVPN_TCP_LANE_TEST_RECVED
#  define MQVPN_TCP_LANE_TEST_RECVED(pcb, len) tcp_recved((pcb), (len))
#endif

/* Downlink relay. tcp_sndbuf is hooked too so tests can script it. */
#ifndef MQVPN_TCP_LANE_TCP_WRITE
#  define MQVPN_TCP_LANE_TCP_WRITE(pcb, buf, len, flags) \
      tcp_write((pcb), (buf), (len), (flags))
#endif
#ifndef MQVPN_TCP_LANE_TCP_SNDBUF
#  define MQVPN_TCP_LANE_TCP_SNDBUF(pcb) tcp_sndbuf(pcb)
#endif
#ifndef MQVPN_TCP_LANE_TCP_SHUTDOWN
#  define MQVPN_TCP_LANE_TCP_SHUTDOWN(pcb, rx, tx) tcp_shutdown((pcb), (rx), (tx))
#endif
#ifndef MQVPN_TCP_LANE_TCP_OUTPUT
#  define MQVPN_TCP_LANE_TCP_OUTPUT(pcb) tcp_output(pcb)
#endif

/* Teardown. tcp_abort frees the pcb, which a fake pcb cannot survive;
 * tcp_close is hooked so tests can count it. */
#ifndef MQVPN_TCP_LANE_TCP_ABORT
#  define MQVPN_TCP_LANE_TCP_ABORT(pcb) tcp_abort(pcb)
#endif
#ifndef MQVPN_TCP_LANE_TCP_CLOSE
#  define MQVPN_TCP_LANE_TCP_CLOSE(pcb) tcp_close(pcb)
#endif
/* tcp_abandon(pcb, 0): silently drop a stale pcb of a reused 4-tuple
 * (tcp_lane_retire_stale_pcb) — frees it like tcp_abort, without the RST. */
#ifndef MQVPN_TCP_LANE_TCP_ABANDON
#  define MQVPN_TCP_LANE_TCP_ABANDON(pcb) tcp_abandon((pcb), 0)
#endif

/* ─── Cross-file functions (tcp_lane.c <-> tcp_lane_uplink.c) ─── */

/* Defined in tcp_lane.c — the re-entrancy guard (see the depth/doomed
 * field comment). release frees a flow torn down while held. */
void tcp_lane_flow_hold(mqvpn_tcp_flow_t *f);
void tcp_lane_flow_release(mqvpn_tcp_flow_t *f);

/* Defined in tcp_lane_uplink.c. tcp_recved() for a 32-bit length (in
 * u16_t steps). */
void tcp_lane_recved(struct tcp_pcb *pcb, uint32_t len);

/* Defined in tcp_lane_uplink.c. The uplink queue's memory-weighted backlog
 * (unsent payload + per-node overhead) that the BP watermarks compare. */
uint32_t tcp_lane_uplink_backlog(const mqvpn_tcp_flow_t *f);

/* Defined in tcp_lane_uplink.c. Frees every queued node + its owned pbuf;
 * idempotent on an already-empty queue. Called from tcp_lane.c's
 * mqvpn_tcp_lane_free teardown loop and tcp_lane_remove_flow. */
void tcp_lane_uplink_queue_free(mqvpn_tcp_flow_t *f);

/* tcp_lane_uplink.c: send the queue, then a pending FIN, then release
 * withheld tcp_recved below low-water. */
tcp_lane_flow_status_t tcp_lane_uplink_flush(mqvpn_tcp_flow_t *f);

/* tcp_lane_uplink.c: relay one data pbuf from lwIP; always takes
 * ownership of p. Returns LIVE or ABORTED. */
tcp_lane_flow_status_t tcp_lane_uplink_deliver(mqvpn_tcp_flow_t *f, struct pbuf *p);

/* tcp_lane.c: fatal relay error; RSTs both sides and frees f. Return the
 * status to the caller and do not touch f again. */
tcp_lane_flow_status_t mqvpn_tcp_lane_on_relay_error(mqvpn_tcp_flow_t *f);

/* tcp_lane.c: both FINs are done; close the pcb cleanly and turn f into a
 * TCP_FLOW_CLOSING marker. The caller treats this as GONE (no ERR_ABRT)
 * and must not touch f again. */
void tcp_lane_finish_clean_close(mqvpn_tcp_flow_t *f);

#endif /* MQVPN_HYBRID_TCP_LANE_INTERNAL_H */

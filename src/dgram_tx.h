// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2026 mp0rta and mqvpn contributors

#ifndef MQVPN_DGRAM_TX_H
#define MQVPN_DGRAM_TX_H

/*
 * dgram_tx.h — the send half of the DATAGRAM lane, after the lane decision:
 * MASQUE framing, the reorder or dedup header, redundant copies on every
 * path, the per-flow queue for what xquic cannot take yet, and the reorder
 * and dedup sequence numbers, taken only once a send is accepted.
 *
 * One mqvpn_dgram_tx_t is embedded in each tunnel connection. What depends on
 * the owner (which paths are usable, the Packet Too Big, the log) goes
 * through ops; the xquic sends are direct calls, so an ordinary packet costs
 * no indirect call.
 */

#include <stddef.h>
#include <stdint.h>

#include <xquic/xquic.h>
#include <xquic/xqc_http3.h>

#include "mqvpn_internal.h" /* mqvpn_test_send_fn, mqvpn_log_level_t, MQVPN_MAX_PATHS */
#include "reorder.h"
#include "reorder_tx.h"
#include "redundant_tx.h"
#include "dgram_fq.h"

/* paths and send_ptb serve redundant copies only: an owner that never sends
 * one (redundant always 0, no mqvpn_dgram_tx_refresh) may leave them NULL. */
typedef struct mqvpn_dgram_tx_ops_s {
    /* Fills xqc_path_id[i] and live[i] for each path slot (live: a redundant
     * copy may use it) and returns the slot count. Called for redundant
     * packets and the refresh only. */
    int (*paths)(void *owner, uint64_t *xqc_path_id, int *live);
    /* A queued packet no longer fits the capacity: answer it with a Packet
     * Too Big carrying mtu. */
    void (*send_ptb)(void *owner, uint8_t ip_ver, size_t mtu, const uint8_t *pkt,
                     size_t len);
    void (*log)(void *owner, mqvpn_log_level_t level, const char *msg);
} mqvpn_dgram_tx_ops_t;

typedef struct mqvpn_dgram_tx_s {
    const mqvpn_dgram_tx_ops_t *ops;
    void *owner;
    uint64_t *sent_total; /* the owner's count of datagrams sent */
    /* Bumped by the owner when a tunnel ends (the client never does). A send
     * can run the connection logic and end the tunnel, freeing the reorder
     * engine it took a number from, so the number is committed only while gen
     * stays the same. */
    uint32_t gen;
    /* The owner forwards: decrement the inner TTL / hop limit in the frame
     * (the owner has checked that it is above 1). */
    int dec_ttl;
    mqvpn_scheduler_t sched; /* QoS level and UDP pinning; the owner may swap it */
    mqvpn_reorder_mode_t reorder_mode;

    xqc_h3_conn_t *h3_conn;
    uint64_t masque_stream_id;
    size_t dgram_mss; /* 0 until xquic reports one */

    /* Reorder stamping (§5): reorder_tx is NULL when reorder is off; stamps
     * go out only once the peer advertised mqvpn-reorder. */
    mqvpn_reorder_tx_t *reorder_tx;
    int peer_reorder_supported;

    /* Redundant copies (NULL: none). While dedup_on, a copy carries the
     * next number (Context ID 4), taken when a send is accepted, so a
     * refused or dropped packet leaves no gap. */
    mqvpn_redundant_tx_t *redundant_tx;
    uint64_t redundant_refresh_us; /* last 100 ms metrics/slot refresh */
    int redundant_full_warned; /* "tracking table full" logged, until select recovers */
    int dedup_on;
    uint32_t dedup_next_seq;

    /* Datagrams xquic could not take yet, one FIFO per flow (dgram_fq.h);
     * NULL: mqvpn_dgram_tx_send returns MQVPN_ERR_AGAIN instead. */
    mqvpn_dgram_fq_t *dgram_fq;
    uint64_t dgram_fq_dropped_logged;
    uint64_t drain_now; /* the clock of the drain in progress */

    /* Test seam: NULL in production (the real xquic sends). */
    mqvpn_test_send_fn test_send;
    void *test_send_ud;
} mqvpn_dgram_tx_t;

/* Sets the fields the owner supplies; the rest start zero (the struct is part
 * of a calloc'd connection). */
void mqvpn_dgram_tx_init(mqvpn_dgram_tx_t *tx, const mqvpn_dgram_tx_ops_t *ops,
                         void *owner, uint64_t *sent_total, mqvpn_scheduler_t sched,
                         mqvpn_reorder_mode_t reorder_mode, int dec_ttl);

/* Frames pkt and sends it. stamp: the reorder header to carry (NULL: none),
 * committed once the send is accepted. redundant (needs redundant_tx, and
 * stamp NULL: a redundant packet is never stamped): send a copy on every
 * usable path (with the dedup header while dedup_on). A packet xquic
 * cannot take waits in the queue. Returns MQVPN_OK; MQVPN_ERR_AGAIN when xquic cannot
 * take it and there is no queue (the packet is dropped, not counted); MQVPN_ERR_ENGINE,
 * MQVPN_ERR_NO_MEMORY or MQVPN_ERR_INVALID_ARG on failure. */
int mqvpn_dgram_tx_send(mqvpn_dgram_tx_t *tx, const uint8_t *pkt, size_t len,
                        mqvpn_reorder_tx_peek_t *stamp, int redundant, uint64_t now);

/* Sends what waits in the queue until xquic stops taking it. */
void mqvpn_dgram_tx_drain(mqvpn_dgram_tx_t *tx, uint64_t now);

/* xquic acked or lost datagram id. Returns 1 when it counts as a packet
 * acked or lost: always without redundant copies; with them, on the first
 * ack or the last loss of an original. */
int mqvpn_dgram_tx_on_ack(mqvpn_dgram_tx_t *tx, uint64_t id, int acked);

/* Redundant mode, every 100 ms: re-sync the tracker's slot bindings; while
 * some path is usable and engine is non-NULL, feed it each usable path's
 * minimum RTT (base of its queue) and load from cid's stats, and update
 * overload mode. Returns the mode change as mqvpn_redundant_tx_update_mode
 * does (>0 copies stop, <0 resume, 0 none). */
int mqvpn_dgram_tx_refresh(mqvpn_dgram_tx_t *tx, xqc_engine_t *engine,
                           const xqc_cid_t *cid, uint64_t now);

#endif /* MQVPN_DGRAM_TX_H */

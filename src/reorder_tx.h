// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2026 mp0rta and mqvpn contributors

#ifndef MQVPN_REORDER_TX_H
#define MQVPN_REORDER_TX_H

/*
 * reorder_tx.h — sender side of the reorder shim: a
 * 5-tuple-keyed send_flow table that stamps eligible UDP packets. No buffer and
 * no timer; the caller drives it with peek/commit. Shares only reorder.h with
 * the RX side; do not include an rx header here.
 */

#include <stddef.h>
#include <stdint.h>

#include "reorder.h" /* wire codec, flow_key, config, 5-tuple parser */

/* Opaque sender state. */
typedef struct mqvpn_reorder_tx mqvpn_reorder_tx_t;

/* Gating outcome for a single TUN-read packet. */
typedef enum {
    MQVPN_REORDER_TX_STAMP,    /* eligible: send hdr || pkt on MQVPN_CTX_REORDER */
    MQVPN_REORDER_TX_RAW,      /* send the bare inner IP packet (no header) */
    MQVPN_REORDER_TX_DROP_MTU, /* HDR_LEN+len exceeds DATAGRAM payload; emit ICMP PTB */
} mqvpn_reorder_tx_action_t;

/* Result of a peek. On STAMP, hdr holds the 7-byte header to prepend and
 * flow points at the send_flow that a later commit advances. For RAW/DROP_MTU,
 * hdr is unspecified and flow may be NULL. */
typedef struct {
    mqvpn_reorder_tx_action_t action;
    uint8_t hdr[MQVPN_REORDER_HDR_LEN];
    void *flow; /* opaque send_flow*; pass the same peek to commit */
} mqvpn_reorder_tx_peek_t;

/* TX-owned statistics. Separate from the RX stats struct. */
typedef struct {
    uint64_t forced_evict_count; /* always 0: never evicts active flows */
    uint64_t flows_created;
    uint64_t idle_evict_count; /* idle>egress_idle send_flow evicted on full */
    uint64_t table_full_raw;   /* full + no idle victim → new flow sent RAW */
} mqvpn_reorder_tx_stats_t;

/* Create/destroy. cfg is copied; hash_seed seeds the keyed flow hash. */
mqvpn_reorder_tx_t *mqvpn_reorder_tx_new(const mqvpn_reorder_config_t *cfg,
                                         uint64_t hash_seed);
void mqvpn_reorder_tx_free(mqvpn_reorder_tx_t *tx);

/*
 * Gating for the bare inner IP packet `pkt[0..len)`:
 *   - mode OFF / parse fail / fragment / non-UDP      → RAW
 *   - flow not eligible                               → RAW
 *   - table full and no idle victim                   → RAW
 *   - HDR_LEN + len > max_inner_without_reorder       → DROP_MTU
 *   - else                                            → STAMP, out->hdr filled
 *
 * peek does not advance the flow; commit does, after the send.
 * Returns out->action.
 */
mqvpn_reorder_tx_action_t mqvpn_reorder_tx_peek(mqvpn_reorder_tx_t *tx,
                                                const uint8_t *pkt, size_t len,
                                                uint64_t now_us,
                                                uint32_t max_inner_without_reorder,
                                                mqvpn_reorder_tx_peek_t *out);

/* Advance the flow after a STAMP peek whose datagram went out. No-op
 * for any other peek. */
void mqvpn_reorder_tx_commit(mqvpn_reorder_tx_t *tx, mqvpn_reorder_tx_peek_t *peek,
                             uint64_t now_us);

/* Read-only stats accessor. */
const mqvpn_reorder_tx_stats_t *mqvpn_reorder_tx_stats(const mqvpn_reorder_tx_t *tx);

/* Test/introspection helper: reset_marks_left of a send_flow handle. */
uint32_t mqvpn_reorder_tx_flow_reset_marks_left(const void *flow);

#endif /* MQVPN_REORDER_TX_H */

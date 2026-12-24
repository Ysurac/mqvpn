// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2026 mp0rta and mqvpn contributors

#ifndef MQVPN_REORDER_RX_H
#define MQVPN_REORDER_RX_H

/*
 * reorder_rx.h — receiver side of the reorder shim.
 *
 * Packets leave through the injected `deliver` callback, never TUN directly.
 * Shares only reorder.h with the TX side; do not include a tx header here.
 * Time is passed in as `now_us` (no clock reads inside); timeouts and eviction
 * run from mqvpn_reorder_rx_tick().
 */

#include <stddef.h>
#include <stdint.h>

#include "reorder.h" /* wire codec, flow_key, config, 5-tuple parser */

/* Opaque receiver state. */
typedef struct mqvpn_reorder_rx mqvpn_reorder_rx_t;

/* Deliver callback: hands one in-order inner IP packet to the platform (TUN).
 * `pkt[0..len)` is the bare inner IP packet (no reorder header). */
typedef void (*mqvpn_reorder_deliver_fn)(const uint8_t *pkt, size_t len, void *ctx);

/*
 * Create/destroy. cfg is copied; hash_seed seeds the keyed flow hash.
 * `deliver` is invoked for every in-order delivery with `deliver_ctx`.
 * Returns NULL on allocation failure or invalid config.
 */
mqvpn_reorder_rx_t *mqvpn_reorder_rx_new(const mqvpn_reorder_config_t *cfg,
                                         uint64_t hash_seed,
                                         mqvpn_reorder_deliver_fn deliver,
                                         void *deliver_ctx);
/* Safe from inside a deliver (a deliver can end the owner's session): the
 * engine then delivers nothing more and is released when the on_packet or tick
 * call returns. */
void mqvpn_reorder_rx_free(mqvpn_reorder_rx_t *rx);

/*
 * Receive one MQVPN_CTX_REORDER payload, [flags][seq48][inner IP], and run the
 * Dispatch on its flow. Drops a payload shorter than the header, an empty
 * or oversized inner packet, and an inner packet that is not parseable UDP.
 */
void mqvpn_reorder_rx_on_packet(mqvpn_reorder_rx_t *rx, const uint8_t *payload,
                                size_t len, uint64_t now_us);

/*
 * Periodic driver: fires gap timeouts whose deadline is <= now_us (§12.1) and
 * evicts flows idle longer than ingress_idle_timeout_sec (§14). Maintains the
 * §11.1 invariant.
 */
void mqvpn_reorder_rx_tick(mqvpn_reorder_rx_t *rx, uint64_t now_us);

/*
 * Earliest armed gap deadline, in the now_us clock the caller passes to
 * on_packet/tick, or UINT64_MAX when no gap timer is armed (or rx is NULL).
 * O(1). The value may be earlier than the true deadline (a timer stopped since
 * the last tick), never later, so a platform that schedules its next tick at
 * this time never fires a gap timeout late; tick() recomputes it exactly.
 */
uint64_t mqvpn_reorder_rx_next_deadline_us(const mqvpn_reorder_rx_t *rx);

/* Lifetime counters over every flow, evicted ones included. No-op if rx or
 * out is NULL. */
void mqvpn_reorder_rx_get_stats(const mqvpn_reorder_rx_t *rx, mqvpn_reorder_stats_t *out);

/* Internal eval knob: never demote a flow. Not public API or config. */
void mqvpn_reorder_rx_set_force_no_demotion(mqvpn_reorder_rx_t *rx, int force);

#endif /* MQVPN_REORDER_RX_H */

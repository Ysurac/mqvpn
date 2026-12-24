// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2026 mp0rta and mqvpn contributors

/* Hybrid TCP lane: NO_SYS=1 lwIP driver. lwIP types must not leak into the
 * public libmqvpn headers. */
#ifndef MQVPN_HYBRID_LWIP_GLUE_H
#define MQVPN_HYBRID_LWIP_GLUE_H

#include <stddef.h>
#include <stdint.h>

/* Only err_t, for tcp_accept_fn's exact signature; struct tcp_pcb stays
 * opaque. */
#include "lwip/err.h"
struct tcp_pcb;

typedef struct mqvpn_lwip_ctx mqvpn_lwip_ctx_t;

/* Returns microseconds; sys_now() converts to milliseconds. */
typedef uint64_t (*mqvpn_lwip_clock_fn)(void *clock_ctx);

/* Receives every packet lwIP sends (SYN-ACK, ACKs, data) for delivery to the
 * TUN: the reverse of mqvpn_lwip_input(). Same signature as
 * mqvpn_tun_output_fn. */
typedef void (*mqvpn_lwip_output_fn)(const uint8_t *pkt, size_t len, void *output_ctx);

/* Bring up lwIP: one pretend netif (heiher fork wildcard TCP intercept) and
 * one wildcard listener. One ctx per process; a second returns NULL.
 * tun_mtu sets netif->mtu, from which lwIP derives each pcb's MSS at accept
 * time (clamped to 576..9216). */
mqvpn_lwip_ctx_t *mqvpn_lwip_ctx_new(mqvpn_lwip_clock_fn clock_fn, void *clock_ctx,
                                     mqvpn_lwip_output_fn output_fn, void *output_ctx,
                                     int tun_mtu);

/* Close the listener, remove the netif and free ctx. The tcp_lane must
 * abort every accepted pcb first, or they would point at a removed netif. */
void mqvpn_lwip_ctx_free(mqvpn_lwip_ctx_t *ctx);

/* Feed one TCP packet (classified MQVPN_LANE_TCP) into the netif as is; the
 * accepted pcb's local_ip/local_port are the original destination. Returns
 * 0, or <0 on a bad length, pbuf alloc failure or input error (caller
 * drops the packet). */
int mqvpn_lwip_input(mqvpn_lwip_ctx_t *ctx, const uint8_t *pkt, size_t len);

/* Register the accept callback and its arg on the wildcard listener. Same
 * signature as lwIP's tcp_accept_fn. */
typedef err_t (*mqvpn_lwip_accept_fn)(void *arg, struct tcp_pcb *newpcb, err_t err);
void mqvpn_lwip_ctx_set_accept_cb(mqvpn_lwip_ctx_t *ctx, mqvpn_lwip_accept_fn cb,
                                  void *arg);

/* Drive lwIP's timers (LWIP_TIMERS=0). Call every tick(). */
void mqvpn_lwip_tick(mqvpn_lwip_ctx_t *ctx);

/* Milliseconds until mqvpn_lwip_tick() next needs to run, or -1 when idle
 * (then the caller must not schedule a wakeup for lwIP). */
int mqvpn_lwip_next_timeout_ms(mqvpn_lwip_ctx_t *ctx);

#endif /* MQVPN_HYBRID_LWIP_GLUE_H */

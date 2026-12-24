// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2026 mp0rta and mqvpn contributors

#ifndef MQVPN_BRIDGING_H
#define MQVPN_BRIDGING_H
#include <libmqvpn.h>
#include <mqvpn_bind_posix.h>
#include "mqvpn_clock_shim.h"
#include "platform/mobile/reactor.h"
#include "platform/mobile/utun_fd.h"

// Global library log sink (src/log.h, internal but linkable from the static
// archive). Set once per process, before any client exists. The sink runs on
// whichever thread logged, must not call mqvpn_log itself, and gets the
// message without prefix or trailing newline.
void mqvpn_log_set_sink(mqvpn_log_fn fn, void *user_ctx);

// Internal reorder stats API, declared here to keep the bridged surface
// minimal (reorder.h supplies the struct and percentile helpers).
#include "reorder.h"
int mqvpn_client_get_reorder_stats(const mqvpn_client_t *c, mqvpn_reorder_stats_t *out);

// Internal negotiation result, the same way: mqvpn_negotiated.h supplies
// mqvpn_negotiated_t, the same definition the library is built with.
#include "mqvpn_negotiated.h"
int mqvpn_client_get_negotiated(const mqvpn_client_t *c, mqvpn_negotiated_t *out);

// Extension-side layout fingerprint (reorder_layout_shim.c).
uint64_t mqvpn_ext_reorder_layout_id(void);
// Residence-histogram bucket i (0 when out of range); reorder_layout_shim.c.
uint64_t mqvpn_shim_reorder_bucket(const mqvpn_reorder_stats_t *s, int i);

#endif

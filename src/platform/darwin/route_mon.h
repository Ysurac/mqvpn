// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2026 mp0rta and mqvpn contributors

/*
 * route_mon.h — PF_ROUTE link/address monitor + path recovery accelerator
 *
 * Internal to the Darwin platform layer. platform_darwin.c calls
 * setup_route_socket() once from the client run loop and arms the periodic
 * recovery timer with recover_dropped_paths_cb. The PF_ROUTE event layer
 * lives in route_mon.c; the shared drop/reactivate/re-add decisions it
 * dispatches into live in src/platform/posix/netmon_common.c.
 */

#ifndef MQVPN_PLATFORM_ROUTE_MON_H
#define MQVPN_PLATFORM_ROUTE_MON_H

#include "platform_internal.h"
#include "netmon_common.h" /* shared decision layer + RECOVER_INTERVAL_SEC /
                            * PATH_RECOVER_FAILURE_LIMIT / recover_dropped_paths_cb */

/* Read buffer for on_route_event and the route probe. */
#define ROUTE_BUF_SIZE 8192
/* route_resync runs every Nth recovery tick (~15 s); see route_resync. */
#define RESYNC_EVERY_N_TICKS 5

/* Open the PF_ROUTE socket and register its read event on p->eb. Returns
 * -1 if that fails (p->rt_fd stays -1; recovery then relies on the timer). */
int setup_route_socket(platform_ctx_t *p);

#endif /* MQVPN_PLATFORM_ROUTE_MON_H */

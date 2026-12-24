// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2026 mp0rta and mqvpn contributors

/* tests/fake_xquic.h — driver-facing controls of the scripted fake xquic
 * (tests/fake_xquic.c). One engine and one connection at a time.
 *
 * Scripts are one-shot and apply to the next call only; an unscripted call
 * succeeds (create_path then hands out the next unused id). Observation
 * calls (get_stats, recv_headers, recv_body, get_mss) answer from the fake's
 * current state and never consume a script. */
#ifndef MQVPN_FAKE_XQUIC_H
#define MQVPN_FAKE_XQUIC_H

#include <stdint.h>

/* Forget every connection, path, request, script and recorded command.
 * multipath_negotiated = 0: ready_to_create_path is never delivered. */
void fake_xqc_reset(int multipath_negotiated);
/* next xqc_h3_connect */
void fake_xqc_script_connect(int ok);
/* next create_path: xqc_ret 0 OK, -XQC_EMP_CREATE_PATH, or -1 */
void fake_xqc_script_create_path(int xqc_ret, uint64_t id);
/* next close_path. Unlike xquic, an unscripted close_path always succeeds:
 * the fake neither refuses the connection's only ACTIVE path
 * (-XQC_EMP_NO_ACTIVE_PATH) nor a closing connection (-XQC_CLOSING), and a
 * scripted refusal returns -XQC_ECONN_NFOUND. */
void fake_xqc_script_close_path(int ok);
/* next xqc_conn_mark_path_standby */
void fake_xqc_script_mark_standby(int ok);
/* n < 0: unlimited (the default after fake_xqc_reset). With n == 0 an
 * unscripted create_path returns -XQC_EMP_NO_AVAIL_PATH_ID and arms the
 * ready notification; a successful one uses one. */
void fake_xqc_set_path_id_budget(int n);
/* Add n path IDs (an unlimited budget stays unlimited). Delivers
 * ready_to_create_path once, and disarms, only if the notification is
 * armed, multipath was negotiated and the budget is not 0 afterwards.
 * Returns 1 if it delivered. */
int fake_xqc_grant_path_ids(int n);
/* Armed by a create_path refused for want of a path ID, as xquic's
 * XQC_CONN_FLAG_MP_WAIT_MP_READY is, and by xqc_h3_connect: xquic arms it
 * when the handshake enables multipath, which the fake folds into the
 * connect. */
int fake_xqc_notify_armed(void);
/* xquic's current app status of a live path: 1 STANDBY, 0 AVAILABLE */
int fake_xqc_path_standby(uint64_t id);
/* 1: the path validated (ACTIVE); 0: not yet, so get_stats leaves it out
 * as xquic does. No effect once the path is closing. 0 also takes an
 * ACTIVE path back to VALIDATING, which xquic never does. */
void fake_xqc_set_path_active(uint64_t id, int active);
/* poll-id probe: listed FIRST in paths_info; ~0 clears */
void fake_xqc_set_decoy_active_path(uint64_t id);
void fake_xqc_fire_handshake_finished(void);
/* Unconditional (the generated traces decide when it comes); disarms. */
void fake_xqc_fire_ready_to_create_path(void);
/* read notify: header 200 + ADDRESS_ASSIGN body + fin */
void fake_xqc_fire_tunnel_response(void);
/* stream close notifies, then h3_conn_close_notify */
void fake_xqc_fire_peer_close(void);
void fake_xqc_fire_path_removed(uint64_t id);
/* xquic abandoned a VALIDATING path on its own: xqc_timer_path_idle_timeout
 * (validation deadline) calls xqc_path_request_abandon. The path is CLOSING
 * and still listed; the removal comes later from xqc_path_closed, at the
 * draining timeout (fake_xqc_fire_path_removed). Needs multipath; asserts
 * unless the path is a VALIDATING secondary, never the initial path. */
void fake_xqc_abandon_path(uint64_t id);

typedef struct {
    unsigned h3_connect, conn_close, h3_conn_close, create_path, close_path;
    unsigned mark_standby;
    int last_path_status;
    uint64_t last_close_path_id;
} fake_xqc_cmds_t;
extern fake_xqc_cmds_t fake_xqc_cmds; /* zeroed by the driver before each step */

#endif /* MQVPN_FAKE_XQUIC_H */

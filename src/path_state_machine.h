// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2026 mp0rta and mqvpn contributors

/*
 * path_state_machine.h — internal path lifecycle state machine.
 *
 * Re-exports path_entry_t, so only mqvpn_client.c, path_state_machine.c,
 * tests/test_path_state_machine.c and formal/oracle/oracle_abs.h may include
 * it (scripts/lint/check_lifecycle_field_writes.sh).
 *
 * Transitions go through path_on_event(); path_invariant_check() enforces the
 * per-state field constraints and status == path_public_status_from_lifecycle(state).
 */

#ifndef MQVPN_PATH_STATE_MACHINE_H
#define MQVPN_PATH_STATE_MACHINE_H

#include "mqvpn_internal.h"
#include "path_entry_internal.h"
#include <stdint.h>

/* path_on_event() picks the next state, updates the
 * lifecycle fields, logs the transition and fires the public path_event
 * callback. Lifecycle fields are not assigned outside path_state_machine.c
 * (lint-enforced).
 */
typedef enum {
    PATH_EVENT_ACTIVATE_REQUESTED = 0,
    PATH_EVENT_RETRY_TIMER,
    PATH_EVENT_VALIDATION_OK,
    PATH_EVENT_XQUIC_REMOVED,
    PATH_EVENT_MANUAL_REACTIVATE,
    PATH_EVENT_PLATFORM_DROP,
    PATH_EVENT_REMOVE_API,
    PATH_EVENT_ADD,
    PATH_EVENT_CONN_RESET,
    PATH_EVENT_TRANSPORT_RELEASED, /* platform stopped I/O; ctx finalised by the caller */
} path_event_t;

/* Activation attempt classification. */
typedef enum {
    ACTIVATE_OK = 0,
    ACTIVATE_TRANSIENT_FAIL, /* retry counter consumed */
    ACTIVATE_PERMANENT_FAIL, /* CLOSED_RECOVERABLE direct, retries unchanged */
} activate_result_t;

/* Per-event context. Members valid by event type:
 *   ACTIVATE_REQUESTED / RETRY_TIMER / MANUAL_REACTIVATE:
 *     result, new_xqc_path_id (OK only), now_us
 *   VALIDATION_OK:
 *     validated_target (ACTIVE or STANDBY per initial_app_status), now_us
 *   XQUIC_REMOVED / PLATFORM_DROP / REMOVE_API / ADD / TRANSPORT_RELEASED / CONN_RESET:
 *     now_us only
 *
 * Caller MUST always populate now_us: handlers arm their timers from it.
 * The one clock read inside the FSM is the transition timestamp
 * (state_entered_at_us), taken by set_path_state_with_log() through
 * client_now_us(), which honors the injected clock as well. */
typedef struct {
    activate_result_t result;
    uint64_t new_xqc_path_id;
    path_lifecycle_t validated_target;
    uint64_t now_us;
} path_event_ctx_t;

struct mqvpn_client_s; /* forward decl - full type lives in mqvpn_client.c */

MQVPN_INTERNAL void path_on_event(struct mqvpn_client_s *c, path_entry_t *p,
                                  path_event_t ev, const path_event_ctx_t *ctx);

MQVPN_INTERNAL const char *path_event_name(path_event_t ev);

/* Break the build when a state or event is added, so every switch on them
 * gets revisited. ASCII-only messages for MSVC. */
_Static_assert(PATH_LC_CLOSED_FREE == 8,
               "path_lifecycle_t shape changed - review all FSM switches");
_Static_assert(PATH_EVENT_CONN_RESET == 8,
               "path_event_t shape changed - review path_on_event dispatch");
_Static_assert(PATH_EVENT_TRANSPORT_RELEASED == 9,
               "path_event_t shape changed - review path_on_event dispatch + "
               "path_on_transport_released handler");

/* Reason tag for transition logs. */
typedef enum {
    PATH_REASON_ADD = 0,
    PATH_REASON_ACTIVATE_OK,
    PATH_REASON_ACTIVATE_FAILED,
    PATH_REASON_XQUIC_REMOVED,
    PATH_REASON_PLATFORM_DROPPED,
    PATH_REASON_REMOVE_API,
    PATH_REASON_REACTIVATE,
    PATH_REASON_CONN_RESET,
    PATH_REASON_RETRY_RESET,
    PATH_REASON_TRANSPORT_RELEASED, /* symmetric with PATH_REASON_XQUIC_REMOVED */
} path_transition_reason_t;

/* Lifecycle helpers. path_lifecycle_t lives in path_entry_internal.h because
 * path_entry_t holds one. */

/* Map the 9-state lifecycle to the public 5-state status. */
MQVPN_INTERNAL mqvpn_path_status_t path_public_status_from_lifecycle(path_lifecycle_t s);

/* Human-readable name (for logs). */
MQVPN_INTERNAL const char *path_lifecycle_name(path_lifecycle_t s);

/* Debug builds: assert the slot's lifecycle fields are legal for its state and
 * status matches state. No-op in release builds. */
MQVPN_INTERNAL void path_invariant_check(const path_entry_t *p);

/* Human-readable name of an mqvpn_path_status_t value. */
MQVPN_INTERNAL const char *mqvpn_path_status_name(mqvpn_path_status_t s);

/* Reason tag → string. */
MQVPN_INTERNAL const char *mqvpn_path_transition_reason_name(path_transition_reason_t r);

/* The same check keyed on the public 5-state status (used by tests). Call
 * only after a transition is complete. No-op in release builds. */
MQVPN_INTERNAL void path_invariant_check_legacy(const path_entry_t *p);

/* Restart the residence timer; call after every real transition. */
MQVPN_INTERNAL void path_mark_state_entry(path_entry_t *p, uint64_t now_us);

/* Should the residence warning fire for `p` now? No side effects; the caller
 * in mqvpn_client.c logs it. */
MQVPN_INTERNAL int path_should_warn_residence(const path_entry_t *p, uint64_t now_us);

/* 1 if `old` -> `new_status` is a real transition, 0 for a self-loop to
 * suppress. A slot whose state_entered_at_us is still 0 has never been entered,
 * so its first entry counts as real. set_path_state_with_log applies the same
 * rule to the lifecycle pair; this status form is unit-tested. */
MQVPN_INTERNAL int path_is_real_transition(mqvpn_path_status_t old,
                                           mqvpn_path_status_t new_status,
                                           uint64_t state_entered_at_us);

/* Path retry and stability timing. */
#define PATH_RECREATE_DELAY_US     (5ULL * 1000000)  /* 5 sec initial */
#define PATH_RECREATE_MAX_DELAY_US (60ULL * 1000000) /* 60 sec max backoff */
#define PATH_RECREATE_MAX_RETRIES  6                 /* max consecutive failures */
#define PATH_STABLE_THRESHOLD_US   (30ULL * 1000000) /* 30 sec to confirm stable */

/* Shared by path_on_event() and the client call sites that log their own
 * reason tags. */
MQVPN_INTERNAL void set_path_state_with_log(struct mqvpn_client_s *c, path_entry_t *p,
                                            path_lifecycle_t new_state,
                                            path_transition_reason_t reason);
MQVPN_INTERNAL void path_log_state_change(struct mqvpn_client_s *c, const path_entry_t *p,
                                          path_lifecycle_t old,
                                          path_transition_reason_t reason);
MQVPN_INTERNAL uint64_t path_recreate_backoff(int retries);
MQVPN_INTERNAL void path_entry_init(path_entry_t *p);

/* Residence thresholds (microseconds). */
#define PATH_RESIDENCE_PENDING_WARN_US   ((uint64_t)30 * 1000 * 1000)
#define PATH_RESIDENCE_DEGRADED_GRACE_US ((uint64_t)60 * 1000 * 1000)

/* Client accessors the FSM calls back into; defined in mqvpn_client.c and
 * hidden from the shared library's exports (MQVPN_INTERNAL). */
MQVPN_INTERNAL uint64_t client_now_us(const struct mqvpn_client_s *c);
MQVPN_INTERNAL void client_log(struct mqvpn_client_s *c, mqvpn_log_level_t level,
                               const char *fmt, ...);
MQVPN_INTERNAL void path_fsm_fire_path_event(struct mqvpn_client_s *c,
                                             const path_entry_t *p);

/* Per-tick retry-budget reset for a stable path, called per slot from
 * tick_path_recovery. Lives here because it writes lifecycle fields. */
MQVPN_INTERNAL void path_fsm_tick_confirm_stable(struct mqvpn_client_s *c,
                                                 path_entry_t *p, uint64_t now_us);

#endif /* MQVPN_PATH_STATE_MACHINE_H */

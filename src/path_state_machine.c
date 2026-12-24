// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2026 mp0rta and mqvpn contributors

/* src/path_state_machine.c — path lifecycle state machine and its helpers. */

#include "path_state_machine.h"
#include <assert.h>
#include <string.h>

const char *
mqvpn_path_status_name(mqvpn_path_status_t s)
{
    switch (s) {
    case MQVPN_PATH_PENDING: return "PENDING";
    case MQVPN_PATH_ACTIVE: return "ACTIVE";
    case MQVPN_PATH_STANDBY: return "STANDBY";
    case MQVPN_PATH_DEGRADED: return "DEGRADED";
    case MQVPN_PATH_CLOSED: return "CLOSED";
    }
    return "UNKNOWN";
}

const char *
mqvpn_path_transition_reason_name(path_transition_reason_t r)
{
    switch (r) {
    case PATH_REASON_ADD: return "ADD";
    case PATH_REASON_ACTIVATE_OK: return "ACTIVATE_OK";
    case PATH_REASON_ACTIVATE_FAILED: return "ACTIVATE_FAILED";
    case PATH_REASON_XQUIC_REMOVED: return "XQUIC_REMOVED";
    case PATH_REASON_PLATFORM_DROPPED: return "PLATFORM_DROPPED";
    case PATH_REASON_REMOVE_API: return "REMOVE_API";
    case PATH_REASON_REACTIVATE: return "REACTIVATE";
    case PATH_REASON_CONN_RESET: return "CONN_RESET";
    case PATH_REASON_RETRY_RESET: return "RETRY_RESET";
    case PATH_REASON_TRANSPORT_RELEASED: return "TRANSPORT_RELEASED";
    }
    return "UNKNOWN";
}

void
path_invariant_check_legacy(const path_entry_t *p)
{
#ifndef NDEBUG
    int attached_ok = (p->transport_attached == 1 && p->transport_released == 0);
    switch (p->status) {
    case MQVPN_PATH_PENDING:
        assert(p->transport_attached == 1);
        assert(p->xquic_path_live == 0);
        assert(attached_ok);
        assert(p->xqc_path_id == 0);
        assert(p->recreate_after_us == 0); /* PENDING is not retry-armed */
        assert(p->path_stable_since_us == 0);
        break;
    case MQVPN_PATH_ACTIVE:
    case MQVPN_PATH_STANDBY:
        assert(p->transport_attached == 1);
        assert(p->xquic_path_live == 1);
        assert(attached_ok);
        /* xqc_path_id may be 0: the primary path keeps id 0 and no slot
         * flag marks it. */
        assert(p->recreate_after_us == 0); /* usable states have no pending retry */
        break;
    case MQVPN_PATH_DEGRADED:
        assert(p->transport_attached == 1);
        assert(p->xquic_path_live == 0);
        assert(attached_ok);
        assert(p->xqc_path_id == 0);
        assert(p->recreate_after_us != 0); /* DEGRADED MUST be retry-armed */
        assert(p->path_stable_since_us == 0);
        break;
    case MQVPN_PATH_CLOSED:
        /* Recoverable or dropped, told apart by transport_attached. */
        if (p->transport_attached == 1) {
            /* CLOSED_RECOVERABLE: retry exhausted, transport still attached */
            assert(p->xquic_path_live == 0);
            assert(attached_ok);
            assert(p->xqc_path_id == 0);
            assert(p->recreate_after_us == 0); /* retry NOT re-armed */
            assert(p->path_stable_since_us == 0);
        } else {
            /* CLOSED_DROPPED: cleanup may be lazy */
            assert(p->recreate_after_us == 0);
            assert(p->path_stable_since_us == 0);
        }
        break;
    }
#else
    (void)p;
#endif
}

void
path_mark_state_entry(path_entry_t *p, uint64_t now_us)
{
    p->state_entered_at_us = now_us;
    p->last_residence_warn_at_us = 0; /* clear residence warn debounce */
}

int
path_is_real_transition(mqvpn_path_status_t old, mqvpn_path_status_t new_status,
                        uint64_t state_entered_at_us)
{
    if (old != new_status) return 1;
    if (state_entered_at_us == 0) return 1; /* first entry of a fresh slot */
    return 0;
}

mqvpn_path_status_t
path_public_status_from_lifecycle(path_lifecycle_t s)
{
    switch (s) {
    case PATH_LC_PENDING:
    case PATH_LC_CREATE_WAIT:
    case PATH_LC_VALIDATING: return MQVPN_PATH_PENDING;
    case PATH_LC_ACTIVE: return MQVPN_PATH_ACTIVE;
    case PATH_LC_STANDBY: return MQVPN_PATH_STANDBY;
    case PATH_LC_DEGRADED: return MQVPN_PATH_DEGRADED;
    case PATH_LC_CLOSED_RECOVERABLE:
    case PATH_LC_CLOSED_DROPPED:
    case PATH_LC_CLOSED_FREE: return MQVPN_PATH_CLOSED;
    }
    /* unreachable; keep the compiler happy */
    return MQVPN_PATH_CLOSED;
}

void
path_invariant_check(const path_entry_t *p)
{
#ifndef NDEBUG
    /* status is always the public projection of state. */
    assert(p->status == path_public_status_from_lifecycle(p->state));

    int attached_ok = (p->transport_attached == 1 && p->transport_released == 0);

    switch (p->state) {
    case PATH_LC_PENDING:
        assert(p->transport_attached == 1);
        assert(p->xquic_path_live == 0);
        assert(attached_ok);
        assert(p->xqc_path_id == 0);
        assert(p->recreate_after_us == 0);
        assert(p->path_stable_since_us == 0);
        break;
    case PATH_LC_CREATE_WAIT:
        assert(p->transport_attached == 1);
        assert(!p->xquic_path_live);
        assert(attached_ok);
        /* xqc_path_id not asserted: the primary path may still carry id 0
         * (as in VALIDATING and ACTIVE/STANDBY). */
        assert(p->recreate_after_us != 0);
        break;
    case PATH_LC_VALIDATING:
        assert(p->transport_attached == 1);
        assert(p->xquic_path_live == 1);
        assert(attached_ok);
        /* xqc_path_id not asserted: the primary path keeps id 0. */
        assert(p->recreate_after_us == 0);
        break;
    case PATH_LC_ACTIVE:
    case PATH_LC_STANDBY:
        assert(p->transport_attached == 1);
        assert(p->xquic_path_live == 1);
        assert(attached_ok);
        /* xqc_path_id may be 0: the primary path keeps id 0 and no slot
         * flag marks it. */
        assert(p->recreate_after_us == 0);
        break;
    case PATH_LC_DEGRADED:
        assert(p->transport_attached == 1);
        assert(p->xquic_path_live == 0);
        assert(attached_ok);
        assert(p->xqc_path_id == 0);
        assert(p->recreate_after_us != 0);
        assert(p->path_stable_since_us == 0);
        break;
    case PATH_LC_CLOSED_RECOVERABLE:
        assert(p->transport_attached == 1);
        assert(p->xquic_path_live == 0);
        assert(attached_ok);
        assert(p->xqc_path_id == 0);
        assert(p->recreate_after_us == 0);
        assert(p->path_stable_since_us == 0);
        break;
    case PATH_LC_CLOSED_DROPPED:
        /* Other fields clear lazily as the xquic-removed and
         * transport-released events arrive. */
        assert(p->transport_attached == 0);
        assert(p->recreate_after_us == 0);
        assert(p->path_stable_since_us == 0);
        break;
    case PATH_LC_CLOSED_FREE:
        /* transport_released is the evidence; empty ops and a NULL ctx
         * follow from it (a stateless transport has a NULL ctx while
         * attached, so ctx alone proves nothing). */
        assert(p->transport_attached == 0);
        assert(p->transport_released == 1);
        assert(p->xquic_path_live == 0);
        assert(p->xqc_path_id == 0);
        assert(p->ops.send == NULL);
        assert(p->transport_ctx == NULL);
        assert(p->recreate_after_us == 0);
        assert(p->path_stable_since_us == 0);
        break;
    }
#else
    (void)p;
#endif
}

const char *
path_lifecycle_name(path_lifecycle_t s)
{
    switch (s) {
    case PATH_LC_PENDING: return "PENDING";
    case PATH_LC_CREATE_WAIT: return "CREATE_WAIT";
    case PATH_LC_VALIDATING: return "VALIDATING";
    case PATH_LC_ACTIVE: return "ACTIVE";
    case PATH_LC_STANDBY: return "STANDBY";
    case PATH_LC_DEGRADED: return "DEGRADED";
    case PATH_LC_CLOSED_RECOVERABLE: return "CLOSED_RECOVERABLE";
    case PATH_LC_CLOSED_DROPPED: return "CLOSED_DROPPED";
    case PATH_LC_CLOSED_FREE: return "CLOSED_FREE";
    }
    return "UNKNOWN";
}

int
path_should_warn_residence(const path_entry_t *p, uint64_t now_us)
{
    if (p->state_entered_at_us == 0) return 0;

    uint64_t anchor = p->last_residence_warn_at_us != 0 ? p->last_residence_warn_at_us
                                                        : p->state_entered_at_us;
    /* Saturating: an injected clock that steps back reads as "just entered",
     * never as a huge residence. */
    uint64_t since_anchor = now_us > anchor ? now_us - anchor : 0;

    switch (p->status) {
    case MQVPN_PATH_PENDING: return since_anchor > PATH_RESIDENCE_PENDING_WARN_US;
    case MQVPN_PATH_DEGRADED:
        return p->recreate_after_us != 0 &&
               now_us > p->recreate_after_us + PATH_RESIDENCE_DEGRADED_GRACE_US &&
               since_anchor > PATH_RESIDENCE_DEGRADED_GRACE_US;
    default: return 0;
    }
}

const char *
path_event_name(path_event_t ev)
{
    switch (ev) {
    case PATH_EVENT_ACTIVATE_REQUESTED: return "ACTIVATE_REQUESTED";
    case PATH_EVENT_RETRY_TIMER: return "RETRY_TIMER";
    case PATH_EVENT_VALIDATION_OK: return "VALIDATION_OK";
    case PATH_EVENT_XQUIC_REMOVED: return "XQUIC_REMOVED";
    case PATH_EVENT_MANUAL_REACTIVATE: return "MANUAL_REACTIVATE";
    case PATH_EVENT_PLATFORM_DROP: return "PLATFORM_DROP";
    case PATH_EVENT_REMOVE_API: return "REMOVE_API";
    case PATH_EVENT_ADD: return "ADD";
    case PATH_EVENT_CONN_RESET: return "CONN_RESET";
    case PATH_EVENT_TRANSPORT_RELEASED: return "TRANSPORT_RELEASED";
    }
    return "?";
}

/* ─── transition helpers + path_on_event() ─── */

/* Transition log line, with the 9-state names. */
void
path_log_state_change(mqvpn_client_t *c, const path_entry_t *p,
                      path_lifecycle_t old_state, path_transition_reason_t reason)
{
    client_log(c, MQVPN_LOG_DEBUG,
               "path[handle=%lld name=%s] %s -> %s reason=%s "
               "retries=%d attached=%d released=%d xqc_path_id=%llu",
               (long long)p->handle, p->name, path_lifecycle_name(old_state),
               path_lifecycle_name(p->state), mqvpn_path_transition_reason_name(reason),
               p->recreate_retries, p->transport_attached, p->transport_released,
               (unsigned long long)p->xqc_path_id);
}

/* Set `state` and `status` together. Self-loops are detected on the lifecycle
 * pair, not the public status, so CLOSED_RECOVERABLE -> CLOSED_DROPPED still
 * logs and restarts the residence timer. */
void
set_path_state_with_log(mqvpn_client_t *c, path_entry_t *p, path_lifecycle_t new_state,
                        path_transition_reason_t reason)
{
    path_lifecycle_t old_state = p->state;
    int real = (old_state != new_state) || (p->state_entered_at_us == 0);

    if (!real) return; /* self-loop: both fields already correct, skip timer+log */
    /* a path that came up has no failure to report (before path.active fires) */
    if (new_state == PATH_LC_ACTIVE || new_state == PATH_LC_STANDBY)
        p->fail = MQVPN_PATH_FAIL_NONE;
    p->status = path_public_status_from_lifecycle(new_state);
    p->state = new_state;
    path_mark_state_entry(p, client_now_us(c));
    path_log_state_change(c, p, old_state, reason);
}

/* Exponential backoff, capped at PATH_RECREATE_MAX_DELAY_US. */
uint64_t
path_recreate_backoff(int retries)
{
    uint64_t delay = PATH_RECREATE_DELAY_US;
    for (int r = 1; r < retries && delay < PATH_RECREATE_MAX_DELAY_US; r++)
        delay *= 2;
    if (delay > PATH_RECREATE_MAX_DELAY_US) delay = PATH_RECREATE_MAX_DELAY_US;
    return delay;
}

/* Zero a slot into CLOSED_FREE, ready for PATH_EVENT_ADD. */
void
path_entry_init(path_entry_t *p)
{
    memset(p, 0, sizeof(*p));
    p->transport_released = 1; /* nothing is owed a release on a fresh slot */
    p->state = PATH_LC_CLOSED_FREE;
    p->status = path_public_status_from_lifecycle(PATH_LC_CLOSED_FREE);
}

/* Count a transient failure and move to `retry_target` (CREATE_WAIT if never
 * validated, DEGRADED if it was) with backoff, or to CLOSED_RECOVERABLE once
 * retries reach the max. */
static void
apply_failure_with_retry_check(mqvpn_client_t *c, path_entry_t *p,
                               path_lifecycle_t retry_target,
                               path_transition_reason_t reason, uint64_t now_us)
{
    p->xquic_path_live = 0;
    p->xqc_path_id = 0;
    p->path_stable_since_us = 0;

    p->recreate_retries++;
    if (p->recreate_retries >= PATH_RECREATE_MAX_RETRIES) {
        p->recreate_after_us = 0;
        set_path_state_with_log(c, p, PATH_LC_CLOSED_RECOVERABLE, reason);
    } else {
        p->recreate_after_us = now_us + path_recreate_backoff(p->recreate_retries);
        set_path_state_with_log(c, p, retry_target, reason);
    }
}

static void path_on_activate_requested(mqvpn_client_t *, path_entry_t *,
                                       const path_event_ctx_t *);
static void path_on_retry_timer(mqvpn_client_t *, path_entry_t *,
                                const path_event_ctx_t *);
static void path_on_validation_ok(mqvpn_client_t *, path_entry_t *,
                                  const path_event_ctx_t *);
static void path_on_xquic_removed(mqvpn_client_t *, path_entry_t *,
                                  const path_event_ctx_t *);
static void path_on_manual_reactivate(mqvpn_client_t *, path_entry_t *,
                                      const path_event_ctx_t *);
static void path_on_platform_drop(mqvpn_client_t *, path_entry_t *,
                                  const path_event_ctx_t *);
static void path_on_remove_api(mqvpn_client_t *, path_entry_t *,
                               const path_event_ctx_t *);
static void path_on_add(mqvpn_client_t *, path_entry_t *, const path_event_ctx_t *);
static void path_on_conn_reset(mqvpn_client_t *, path_entry_t *,
                               const path_event_ctx_t *);
static void path_on_transport_released(mqvpn_client_t *, path_entry_t *,
                                       const path_event_ctx_t *);
static void maybe_transition_dropped_to_free(mqvpn_client_t *, path_entry_t *,
                                             path_transition_reason_t);

void
path_on_event(mqvpn_client_t *c, path_entry_t *p, path_event_t ev,
              const path_event_ctx_t *ctx)
{
    if (!ctx) {
        client_log(c, MQVPN_LOG_ERROR, "path[%s] path_on_event: NULL ctx for event=%s",
                   p->name, path_event_name(ev));
        return;
    }

    path_lifecycle_t prior = p->state;

    switch (ev) {
    case PATH_EVENT_ACTIVATE_REQUESTED: path_on_activate_requested(c, p, ctx); break;
    case PATH_EVENT_RETRY_TIMER: path_on_retry_timer(c, p, ctx); break;
    case PATH_EVENT_VALIDATION_OK: path_on_validation_ok(c, p, ctx); break;
    case PATH_EVENT_XQUIC_REMOVED: path_on_xquic_removed(c, p, ctx); break;
    case PATH_EVENT_MANUAL_REACTIVATE: path_on_manual_reactivate(c, p, ctx); break;
    case PATH_EVENT_PLATFORM_DROP: path_on_platform_drop(c, p, ctx); break;
    case PATH_EVENT_REMOVE_API: path_on_remove_api(c, p, ctx); break;
    case PATH_EVENT_ADD: path_on_add(c, p, ctx); break;
    case PATH_EVENT_CONN_RESET: path_on_conn_reset(c, p, ctx); break;
    case PATH_EVENT_TRANSPORT_RELEASED: path_on_transport_released(c, p, ctx); break;
    }

    /* Single invariant + path_event emission point.
     * ADD → PENDING is a library-internal registration; the user has no
     * connection yet, so there is no meaningful status to report. The event
     * fires later when the path is actually activated (ACTIVE/DEGRADED/etc.). */
    path_invariant_check(p);
    if (prior != p->state && ev != PATH_EVENT_ADD) path_fsm_fire_path_event(c, p);
}

static void
path_on_activate_requested(mqvpn_client_t *c, path_entry_t *p,
                           const path_event_ctx_t *ctx)
{
    if (p->state != PATH_LC_PENDING) {
        client_log(c, MQVPN_LOG_WARN,
                   "path[%s] ACTIVATE_REQUESTED in unexpected state %s", p->name,
                   path_lifecycle_name(p->state));
        return;
    }
    switch (ctx->result) {
    case ACTIVATE_OK:
        p->xqc_path_id = ctx->new_xqc_path_id;
        p->xquic_path_live = 1;
        p->recreate_after_us = 0;
        set_path_state_with_log(c, p, PATH_LC_VALIDATING, PATH_REASON_ACTIVATE_OK);
        break;
    case ACTIVATE_TRANSIENT_FAIL:
        apply_failure_with_retry_check(c, p, PATH_LC_CREATE_WAIT,
                                       PATH_REASON_ACTIVATE_FAILED, ctx->now_us);
        break;
    case ACTIVATE_PERMANENT_FAIL:
        p->xquic_path_live = 0;
        p->xqc_path_id = 0;
        p->path_stable_since_us = 0;
        p->recreate_after_us = 0;
        set_path_state_with_log(c, p, PATH_LC_CLOSED_RECOVERABLE,
                                PATH_REASON_ACTIVATE_FAILED);
        break;
    }
}

static void
path_on_retry_timer(mqvpn_client_t *c, path_entry_t *p, const path_event_ctx_t *ctx)
{
    /* CREATE_WAIT and DEGRADED share the retry timer; a transient failure
     * retries from the same state. */
    if (p->state != PATH_LC_CREATE_WAIT && p->state != PATH_LC_DEGRADED) {
        client_log(c, MQVPN_LOG_WARN, "path[%s] RETRY_TIMER in unexpected state %s",
                   p->name, path_lifecycle_name(p->state));
        return;
    }
    path_lifecycle_t retry_target = p->state;
    switch (ctx->result) {
    case ACTIVATE_OK:
        p->xqc_path_id = ctx->new_xqc_path_id;
        p->xquic_path_live = 1;
        p->recreate_after_us = 0;
        set_path_state_with_log(c, p, PATH_LC_VALIDATING, PATH_REASON_ACTIVATE_OK);
        break;
    case ACTIVATE_TRANSIENT_FAIL:
        apply_failure_with_retry_check(c, p, retry_target, PATH_REASON_ACTIVATE_FAILED,
                                       ctx->now_us);
        break;
    case ACTIVATE_PERMANENT_FAIL:
        p->xquic_path_live = 0;
        p->xqc_path_id = 0;
        p->path_stable_since_us = 0;
        p->recreate_after_us = 0;
        set_path_state_with_log(c, p, PATH_LC_CLOSED_RECOVERABLE,
                                PATH_REASON_ACTIVATE_FAILED);
        break;
    }
}

static void
path_on_validation_ok(mqvpn_client_t *c, path_entry_t *p, const path_event_ctx_t *ctx)
{
    if (p->state != PATH_LC_VALIDATING) {
        /* late async — slot was REMOVE_API'd between dispatch and arrival */
        client_log(c, MQVPN_LOG_DEBUG,
                   "path[%s] VALIDATION_OK (late) in state %s, ignoring", p->name,
                   path_lifecycle_name(p->state));
        return;
    }
    /* validated_target is ACTIVE or STANDBY. */
    p->path_stable_since_us = ctx->now_us;
    set_path_state_with_log(c, p, ctx->validated_target, PATH_REASON_ACTIVATE_OK);
}

static void
path_on_xquic_removed(mqvpn_client_t *c, path_entry_t *p, const path_event_ctx_t *ctx)
{
    /* VALIDATING retries via CREATE_WAIT, ACTIVE/STANDBY via
     * DEGRADED; in CLOSED_DROPPED this is part of the cleanup. */
    switch (p->state) {
    case PATH_LC_VALIDATING:
        apply_failure_with_retry_check(c, p, PATH_LC_CREATE_WAIT,
                                       PATH_REASON_XQUIC_REMOVED, ctx->now_us);
        break;
    case PATH_LC_ACTIVE:
    case PATH_LC_STANDBY:
        apply_failure_with_retry_check(c, p, PATH_LC_DEGRADED, PATH_REASON_XQUIC_REMOVED,
                                       ctx->now_us);
        break;
    case PATH_LC_CLOSED_DROPPED:
        p->xquic_path_live = 0;
        p->xqc_path_id = 0;
        maybe_transition_dropped_to_free(c, p, PATH_REASON_XQUIC_REMOVED);
        break;
    default:
        client_log(c, MQVPN_LOG_WARN, "path[%s] XQUIC_REMOVED in unexpected state %s",
                   p->name, path_lifecycle_name(p->state));
        break;
    }
}

static void
path_on_manual_reactivate(mqvpn_client_t *c, path_entry_t *p, const path_event_ctx_t *ctx)
{
    /* Reactivation is allowed from CLOSED_RECOVERABLE,
     * CREATE_WAIT and DEGRADED. reactivate_slot_eligible() in mqvpn_client.c
     * gates the API, so any other state here is a caller bug. */
    if (p->state != PATH_LC_CLOSED_RECOVERABLE && p->state != PATH_LC_CREATE_WAIT &&
        p->state != PATH_LC_DEGRADED) {
        client_log(c, MQVPN_LOG_WARN,
                   "path[%s] MANUAL_REACTIVATE in unexpected state %s "
                   "(API gate bug — reactivate_slot_eligible should have rejected)",
                   p->name, path_lifecycle_name(p->state));
        return;
    }
    /* The retry counter is left unchanged. */
    switch (ctx->result) {
    case ACTIVATE_OK:
        p->xqc_path_id = ctx->new_xqc_path_id;
        p->xquic_path_live = 1;
        p->recreate_after_us = 0; /* consume any pending auto retry */
        set_path_state_with_log(c, p, PATH_LC_VALIDATING, PATH_REASON_REACTIVATE);
        break;
    case ACTIVATE_TRANSIENT_FAIL:
    case ACTIVATE_PERMANENT_FAIL:
        /* No state change; an armed auto-retry timer keeps running. */
        client_log(c, MQVPN_LOG_INFO,
                   "path[%s] MANUAL_REACTIVATE fail (%s) from %s, no state change",
                   p->name,
                   ctx->result == ACTIVATE_PERMANENT_FAIL ? "PERMANENT" : "TRANSIENT",
                   path_lifecycle_name(p->state));
        break;
    }
}

static void
path_on_platform_drop(mqvpn_client_t *c, path_entry_t *p, const path_event_ctx_t *ctx)
{
    (void)ctx;
    /* CLOSED_DROPPED: transport_attached=0 strict, lazy xquic clear */
    if (p->state == PATH_LC_CLOSED_DROPPED) return; /* idempotent */
    if (p->state == PATH_LC_CLOSED_FREE) return;    /* idempotent */
    p->transport_attached = 0;
    p->recreate_after_us = 0;
    p->path_stable_since_us = 0;
    /* The caller emitted PATH_ABANDON before this event. */
    set_path_state_with_log(c, p, PATH_LC_CLOSED_DROPPED, PATH_REASON_PLATFORM_DROPPED);
}

static void
path_on_remove_api(mqvpn_client_t *c, path_entry_t *p, const path_event_ctx_t *ctx)
{
    (void)ctx;
    /* The caller already called xqc_conn_close_path(). */
    if (p->state == PATH_LC_CLOSED_DROPPED) return;
    if (p->state == PATH_LC_CLOSED_FREE) return;
    p->transport_attached = 0;
    p->recreate_after_us = 0;
    p->path_stable_since_us = 0;
    set_path_state_with_log(c, p, PATH_LC_CLOSED_DROPPED, PATH_REASON_REMOVE_API);
}

static void
path_on_add(mqvpn_client_t *c, path_entry_t *p, const path_event_ctx_t *ctx)
{
    (void)ctx;
    if (p->state != PATH_LC_CLOSED_FREE) {
        client_log(c, MQVPN_LOG_WARN,
                   "path[%s] ADD in unexpected state %s (expected CLOSED_FREE)", p->name,
                   path_lifecycle_name(p->state));
        return;
    }
    p->transport_attached = 1;
    p->transport_released = 0;
    set_path_state_with_log(c, p, PATH_LC_PENDING, PATH_REASON_ADD);
}

static void
path_on_conn_reset(mqvpn_client_t *c, path_entry_t *p, const path_event_ctx_t *ctx)
{
    (void)ctx;
    p->xquic_path_live = 0;
    p->xqc_path_id = 0;
    p->recreate_after_us = 0;
    p->recreate_retries = 0;
    p->path_stable_since_us = 0;

    if (p->transport_attached) {
        set_path_state_with_log(c, p, PATH_LC_PENDING, PATH_REASON_CONN_RESET);
    } else {
        maybe_transition_dropped_to_free(c, p, PATH_REASON_CONN_RESET);
    }
}

static void
path_on_transport_released(mqvpn_client_t *c, path_entry_t *p,
                           const path_event_ctx_t *ctx)
{
    (void)ctx;
    /* Only reachable from CLOSED_DROPPED: mqvpn_client_on_platform_path_released
     * refuses every other state before finalising the ctx and dispatching. */
    if (p->state != PATH_LC_CLOSED_DROPPED) {
        client_log(c, MQVPN_LOG_DEBUG,
                   "path[%s] TRANSPORT_RELEASED (late) in state %s, ignoring", p->name,
                   path_lifecycle_name(p->state));
        return;
    }
    p->transport_ctx = NULL;
    p->transport_released = 1;
    maybe_transition_dropped_to_free(c, p, PATH_REASON_TRANSPORT_RELEASED);
}

static void
maybe_transition_dropped_to_free(mqvpn_client_t *c, path_entry_t *p,
                                 path_transition_reason_t reason)
{
    if (p->state != PATH_LC_CLOSED_DROPPED) return;
    if (!p->transport_released) return;
    if (p->xquic_path_live) return;
    if (p->xqc_path_id != 0) return;
    set_path_state_with_log(c, p, PATH_LC_CLOSED_FREE, reason);
}

/* After a reset, restart the window at now rather than 0 (which
 * would disarm it until the path revalidates), so the budget resets every 30 s
 * while the path stays up. */
void
path_fsm_tick_confirm_stable(mqvpn_client_t *c, path_entry_t *p, uint64_t now)
{
    if (p->state != PATH_LC_ACTIVE && p->state != PATH_LC_STANDBY) return;
    /* now < path_stable_since_us (a clock stepping back) is "not yet stable",
     * not an unsigned wrap that would reset the budget at once. */
    if (p->path_stable_since_us == 0 || !p->xquic_path_live ||
        now < p->path_stable_since_us ||
        now - p->path_stable_since_us < PATH_STABLE_THRESHOLD_US)
        return;

    /* The window re-arms every 30s for as long as the path is up, so only a
     * reset that undoes earlier retries is worth an INFO line. */
    client_log(c, p->recreate_retries > 0 ? MQVPN_LOG_INFO : MQVPN_LOG_DEBUG,
               "path %s: stable for 30s, resetting retry budget", p->name);
    p->recreate_retries = 0;
    p->path_stable_since_us = now;
}

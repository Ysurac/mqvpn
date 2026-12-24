// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2026 mp0rta and mqvpn contributors

/* tests/test_path_state_machine.c */

/* Keep assert() live even in Release builds: CI runs ctest on Release too,
 * where NDEBUG would silently no-op every assertion in this file. */
#undef NDEBUG
#include <assert.h>

#include "path_entry_internal.h"
#include "path_state_machine.h"
#include "libmqvpn.h"
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <assert.h>

/* Stubs for the three client accessors path_state_machine.c calls, so this
 * test links without mqvpn_client.c. They ignore the opaque client. */
struct mqvpn_client_s;
uint64_t
client_now_us(const struct mqvpn_client_s *c)
{
    (void)c;
    return 0;
}
void
client_log(struct mqvpn_client_s *c, mqvpn_log_level_t level, const char *fmt, ...)
{
    (void)c;
    (void)level;
    (void)fmt;
}
/* What the last path event saw: the platform reads the cause from it. */
static int g_fired;
static mqvpn_path_fail_t g_fired_fail;
void
path_fsm_fire_path_event(struct mqvpn_client_s *c, const path_entry_t *p)
{
    (void)c;
    g_fired++;
    g_fired_fail = p->fail;
}

/* A slot that still owes an ops.release(). Callers that need it attached set
 * transport_attached themselves. */
static path_entry_t
make_slot(void)
{
    path_entry_t p = {0};
    p.transport_released = 0;
    return p;
}

static void
test_status_name_known(void)
{
    assert(strcmp(mqvpn_path_status_name(MQVPN_PATH_PENDING), "PENDING") == 0);
    assert(strcmp(mqvpn_path_status_name(MQVPN_PATH_ACTIVE), "ACTIVE") == 0);
    assert(strcmp(mqvpn_path_status_name(MQVPN_PATH_DEGRADED), "DEGRADED") == 0);
    assert(strcmp(mqvpn_path_status_name(MQVPN_PATH_STANDBY), "STANDBY") == 0);
    assert(strcmp(mqvpn_path_status_name(MQVPN_PATH_CLOSED), "CLOSED") == 0);
}

static void
test_status_name_unknown(void)
{
    /* Out-of-range value should return non-NULL "UNKNOWN" or similar. */
    const char *s = mqvpn_path_status_name((mqvpn_path_status_t)999);
    assert(s != NULL);
    assert(strlen(s) > 0);
}

static void
test_reason_name_known(void)
{
    assert(strcmp(mqvpn_path_transition_reason_name(PATH_REASON_ADD), "ADD") == 0);
    assert(strcmp(mqvpn_path_transition_reason_name(PATH_REASON_ACTIVATE_OK),
                  "ACTIVATE_OK") == 0);
    assert(strcmp(mqvpn_path_transition_reason_name(PATH_REASON_RETRY_RESET),
                  "RETRY_RESET") == 0);
}

static void
test_reason_name_full_table(void)
{
    /* Pin every reason → string mapping so a future enum addition that
     * forgets to update the switch in path_state_machine.c is caught here. */
    assert(strcmp(mqvpn_path_transition_reason_name(PATH_REASON_ACTIVATE_FAILED),
                  "ACTIVATE_FAILED") == 0);
    assert(strcmp(mqvpn_path_transition_reason_name(PATH_REASON_XQUIC_REMOVED),
                  "XQUIC_REMOVED") == 0);
    assert(strcmp(mqvpn_path_transition_reason_name(PATH_REASON_PLATFORM_DROPPED),
                  "PLATFORM_DROPPED") == 0);
    assert(strcmp(mqvpn_path_transition_reason_name(PATH_REASON_REMOVE_API),
                  "REMOVE_API") == 0);
    assert(strcmp(mqvpn_path_transition_reason_name(PATH_REASON_REACTIVATE),
                  "REACTIVATE") == 0);
    assert(strcmp(mqvpn_path_transition_reason_name(PATH_REASON_CONN_RESET),
                  "CONN_RESET") == 0);
    assert(strcmp(mqvpn_path_transition_reason_name(PATH_REASON_TRANSPORT_RELEASED),
                  "TRANSPORT_RELEASED") == 0);
}

static void
test_reason_name_unknown(void)
{
    /* Out-of-range reason should still return a non-NULL non-empty string. */
    const char *s = mqvpn_path_transition_reason_name((path_transition_reason_t)999);
    assert(s != NULL);
    assert(strlen(s) > 0);
}

/* ─── Invariant tests (legacy 5-state) ─── */

static void
test_invariant_pending_legal(void)
{
    path_entry_t p = make_slot();
    p.status = MQVPN_PATH_PENDING;
    p.transport_attached = 1;
    p.xquic_path_live = 0;
    p.xqc_path_id = 0;
    p.recreate_after_us = 0;
    p.path_stable_since_us = 0;
    path_invariant_check_legacy(&p); /* must not abort */
}

static void
test_invariant_active_legal(void)
{
    path_entry_t p = make_slot();
    p.status = MQVPN_PATH_ACTIVE;
    p.transport_attached = 1;
    p.xquic_path_live = 1;
    p.xqc_path_id = 42;
    p.recreate_after_us = 0;
    /* path_stable_since_us is (any) for ACTIVE — leave 0 */
    path_invariant_check_legacy(&p);
}

static void
test_invariant_standby_legal(void)
{
    path_entry_t p = make_slot();
    p.status = MQVPN_PATH_STANDBY;
    p.transport_attached = 1;
    p.xquic_path_live = 1;
    p.xqc_path_id = 99;
    p.recreate_after_us = 0;
    path_invariant_check_legacy(&p);
}

static void
test_invariant_degraded_legal(void)
{
    path_entry_t p = make_slot();
    p.status = MQVPN_PATH_DEGRADED;
    p.transport_attached = 1;
    p.xquic_path_live = 0;
    p.xqc_path_id = 0;
    p.recreate_after_us = 1000; /* MUST be != 0 */
    p.path_stable_since_us = 0;
    path_invariant_check_legacy(&p);
}

static void
test_invariant_closed_recoverable_legal(void)
{
    path_entry_t p = make_slot();
    p.status = MQVPN_PATH_CLOSED;
    p.transport_attached = 1;
    p.xquic_path_live = 0;
    p.xqc_path_id = 0;
    p.recreate_after_us = 0;
    p.path_stable_since_us = 0;
    path_invariant_check_legacy(&p);
}

static void
test_invariant_closed_dropped_legal(void)
{
    path_entry_t p = {0};
    p.transport_released = 1;
    p.status = MQVPN_PATH_CLOSED;
    p.transport_attached = 0;
    /* recreate_after_us = path_stable_since_us = 0 by zero-init.
     * xquic_path_live / xqc_path_id may be lazy — leave 0. */
    path_invariant_check_legacy(&p);
}

/* ─── B7: path_mark_state_entry ─── */

static void
test_mark_state_entry_records_time(void)
{
    path_entry_t p = make_slot();
    p.state_entered_at_us = 0;
    p.last_residence_warn_at_us = 999; /* dirty; expect reset */
    path_mark_state_entry(&p, 12345);
    assert(p.state_entered_at_us == 12345);
    assert(p.last_residence_warn_at_us == 0);
}

/* ─── B11: path_should_warn_residence ─── */

static void
test_should_warn_pending_below_threshold(void)
{
    path_entry_t p = make_slot();
    p.status = MQVPN_PATH_PENDING;
    p.transport_attached = 1;
    p.state_entered_at_us = 1000;
    assert(path_should_warn_residence(&p, 1000 + 10ULL * 1000000) == 0);
}

static void
test_should_warn_pending_at_threshold_exact(void)
{
    /* The condition is strict (`since_anchor > PATH_RESIDENCE_PENDING_WARN_US`):
     * exactly at the threshold stays silent. */
    path_entry_t p = make_slot();
    p.status = MQVPN_PATH_PENDING;
    p.transport_attached = 1;
    p.state_entered_at_us = 1000;
    assert(path_should_warn_residence(&p, 1000 + PATH_RESIDENCE_PENDING_WARN_US) == 0);
}

static void
test_should_warn_pending_above_threshold(void)
{
    path_entry_t p = make_slot();
    p.status = MQVPN_PATH_PENDING;
    p.transport_attached = 1;
    p.state_entered_at_us = 1000;
    assert(path_should_warn_residence(&p, 1000 + 31ULL * 1000000) == 1);
}

static void
test_should_warn_clock_step_back_saturates(void)
{
    /* A clock stepping back behind the state-entry anchor is "just entered",
     * not an unsigned wrap read as an enormous residence. */
    path_entry_t p = make_slot();
    p.status = MQVPN_PATH_PENDING;
    p.transport_attached = 1;
    p.state_entered_at_us = 100ULL * 1000000;
    assert(path_should_warn_residence(&p, 1000) == 0);
}

static void
test_should_warn_pending_debounce(void)
{
    path_entry_t p = make_slot();
    p.status = MQVPN_PATH_PENDING;
    p.transport_attached = 1;
    p.state_entered_at_us = 1000;
    p.last_residence_warn_at_us = 1000 + 31ULL * 1000000;
    assert(path_should_warn_residence(&p, 1000 + 36ULL * 1000000) == 0);
}

static void
test_should_warn_active_never(void)
{
    path_entry_t p = make_slot();
    p.status = MQVPN_PATH_ACTIVE;
    p.transport_attached = 1;
    p.xquic_path_live = 1;
    p.xqc_path_id = 42;
    p.state_entered_at_us = 1000;
    assert(path_should_warn_residence(&p, 1000 + 3600ULL * 1000000) == 0);
}

static void
test_should_warn_standby_never(void)
{
    /* STANDBY is quiescent: the default case returns 0. */
    path_entry_t p = make_slot();
    p.status = MQVPN_PATH_STANDBY;
    p.transport_attached = 1;
    p.xquic_path_live = 1;
    p.xqc_path_id = 99;
    p.state_entered_at_us = 1000;
    assert(path_should_warn_residence(&p, 1000 + 3600ULL * 1000000) == 0);
}

static void
test_should_warn_closed_never(void)
{
    /* CLOSED is terminal (retries exhausted or removed): never warn. */
    path_entry_t p = make_slot();
    p.status = MQVPN_PATH_CLOSED;
    p.transport_attached = 1;
    p.state_entered_at_us = 1000;
    assert(path_should_warn_residence(&p, 1000 + 3600ULL * 1000000) == 0);
}

static void
test_should_warn_degraded_overdue(void)
{
    /* DEGRADED with retry timer overdue by > grace AND last warn was long ago. */
    path_entry_t p = make_slot();
    p.status = MQVPN_PATH_DEGRADED;
    p.transport_attached = 1;
    p.state_entered_at_us = 1000;
    p.recreate_after_us = 1000 + 5ULL * 1000000; /* retry was scheduled for now+5s */
    /* now = 1000 + 70s — recreate_after_us was 5s in, so 65s overdue, > 60s grace */
    assert(path_should_warn_residence(&p, 1000 + 70ULL * 1000000) == 1);
}

static void
test_should_warn_degraded_within_grace(void)
{
    /* DEGRADED retry overdue by less than grace — should NOT warn. */
    path_entry_t p = make_slot();
    p.status = MQVPN_PATH_DEGRADED;
    p.transport_attached = 1;
    p.state_entered_at_us = 1000;
    p.recreate_after_us = 1000 + 5ULL * 1000000;
    /* now = 1000 + 30s — only 25s past recreate_after_us, well within 60s grace */
    assert(path_should_warn_residence(&p, 1000 + 30ULL * 1000000) == 0);
}

static void
test_should_warn_degraded_no_retry_armed(void)
{
    /* The DEGRADED arm gates on `recreate_after_us != 0`: with the timer
     * cleared (an invariant violation) it stays silent instead of comparing
     * now against 0 + GRACE. */
    path_entry_t p = make_slot();
    p.status = MQVPN_PATH_DEGRADED;
    p.transport_attached = 1;
    p.state_entered_at_us = 1000;
    p.recreate_after_us = 0;
    assert(path_should_warn_residence(&p, 1000 + 3600ULL * 1000000) == 0);
}

static void
test_should_warn_degraded_debounce(void)
{
    /* As for PENDING: a tick inside the grace window from last_warn does not
     * warn again, so a stuck DEGRADED slot does not warn every tick. */
    path_entry_t p = make_slot();
    p.status = MQVPN_PATH_DEGRADED;
    p.transport_attached = 1;
    p.state_entered_at_us = 1000;
    p.recreate_after_us = 1000 + 5ULL * 1000000; /* retry was scheduled at +5s */
    /* Pretend a warn already fired at +70s. */
    p.last_residence_warn_at_us = 1000 + 70ULL * 1000000;
    /* now = +75s — only 5s since last warn, well below the 60s grace. */
    assert(path_should_warn_residence(&p, 1000 + 75ULL * 1000000) == 0);
}

static void
test_should_warn_degraded_rewarn_after_debounce(void)
{
    /* After the debounce window the next overdue tick warns again. */
    path_entry_t p = make_slot();
    p.status = MQVPN_PATH_DEGRADED;
    p.transport_attached = 1;
    p.state_entered_at_us = 1000;
    p.recreate_after_us = 1000 + 5ULL * 1000000;
    p.last_residence_warn_at_us = 1000 + 70ULL * 1000000;
    /* now = +135s — 65s since last warn (> 60s grace) AND 130s overdue from
     * recreate_after_us (also > grace). */
    assert(path_should_warn_residence(&p, 1000 + 135ULL * 1000000) == 1);
}

/* ─── state field zero-init + denormalization invariant ─── */

static void
test_state_field_zero_init(void)
{
    path_entry_t p = {0};
    assert(p.state == PATH_LC_PENDING);
    assert(p.status == MQVPN_PATH_PENDING);
    /* Denormalization invariant on a fresh slot. */
    assert(p.status == path_public_status_from_lifecycle(p.state));
    printf("  test_state_field_zero_init: OK\n");
}

static void
test_public_status_mapping(void)
{
    struct {
        path_lifecycle_t internal;
        mqvpn_path_status_t public_;
    } cases[] = {
        {PATH_LC_PENDING, MQVPN_PATH_PENDING},
        {PATH_LC_CREATE_WAIT, MQVPN_PATH_PENDING},
        {PATH_LC_VALIDATING, MQVPN_PATH_PENDING},
        {PATH_LC_ACTIVE, MQVPN_PATH_ACTIVE},
        {PATH_LC_STANDBY, MQVPN_PATH_STANDBY},
        {PATH_LC_DEGRADED, MQVPN_PATH_DEGRADED},
        {PATH_LC_CLOSED_RECOVERABLE, MQVPN_PATH_CLOSED},
        {PATH_LC_CLOSED_DROPPED, MQVPN_PATH_CLOSED},
        {PATH_LC_CLOSED_FREE, MQVPN_PATH_CLOSED},
    };
    for (size_t i = 0; i < sizeof(cases) / sizeof(cases[0]); i++) {
        mqvpn_path_status_t got = path_public_status_from_lifecycle(cases[i].internal);
        assert(got == cases[i].public_);
    }
    printf("  test_public_status_mapping: OK (9 cases)\n");
}

/* ─── 9-state path_invariant_check ─── */

static void
test_invariant_pending_pass(void)
{
    path_entry_t p = {0};
    p.state = PATH_LC_PENDING;
    p.status = MQVPN_PATH_PENDING;
    p.transport_attached = 1;
    p.xquic_path_live = 0;
    p.transport_released = 0;
    p.xqc_path_id = 0;
    p.recreate_after_us = 0;
    p.path_stable_since_us = 0;
    path_invariant_check(&p);
    printf("  test_invariant_pending_pass: OK\n");
}

static void
test_invariant_create_wait_pass(void)
{
    path_entry_t p = {0};
    p.state = PATH_LC_CREATE_WAIT;
    p.status = MQVPN_PATH_PENDING;
    p.transport_attached = 1;
    p.xquic_path_live = 0;
    p.transport_released = 0;
    /* xqc_path_id NOT pinned (see comment in invariant) */
    p.recreate_after_us = 100;
    p.path_stable_since_us = 0;
    path_invariant_check(&p);
    printf("  test_invariant_create_wait_pass: OK\n");
}

static void
test_invariant_validating_pass(void)
{
    path_entry_t p = {0};
    p.state = PATH_LC_VALIDATING;
    p.status = MQVPN_PATH_PENDING;
    p.transport_attached = 1;
    p.xquic_path_live = 1;
    p.transport_released = 0;
    p.xqc_path_id = 0; /* primary path keeps id=0 */
    p.recreate_after_us = 0;
    p.path_stable_since_us = 0;
    path_invariant_check(&p);
    printf("  test_invariant_validating_pass: OK\n");
}

static void
test_invariant_active_pass(void)
{
    path_entry_t p = {0};
    p.state = PATH_LC_ACTIVE;
    p.status = MQVPN_PATH_ACTIVE;
    p.transport_attached = 1;
    p.xquic_path_live = 1;
    p.transport_released = 0;
    p.xqc_path_id = 7;
    p.recreate_after_us = 0;
    path_invariant_check(&p);
    printf("  test_invariant_active_pass: OK\n");
}

static void
test_invariant_degraded_pass(void)
{
    path_entry_t p = {0};
    p.state = PATH_LC_DEGRADED;
    p.status = MQVPN_PATH_DEGRADED;
    p.transport_attached = 1;
    p.xquic_path_live = 0;
    p.transport_released = 0;
    p.xqc_path_id = 0;
    p.recreate_after_us = 1234567; /* must be != 0 */
    p.path_stable_since_us = 0;
    path_invariant_check(&p);
    printf("  test_invariant_degraded_pass: OK\n");
}

static void
test_invariant_closed_recoverable_pass(void)
{
    path_entry_t p = {0};
    p.state = PATH_LC_CLOSED_RECOVERABLE;
    p.status = MQVPN_PATH_CLOSED;
    p.transport_attached = 1; /* transport retained, manual reactivate possible */
    p.xquic_path_live = 0;
    p.transport_released = 0;
    p.xqc_path_id = 0;
    p.recreate_after_us = 0; /* retry NOT re-armed */
    p.path_stable_since_us = 0;
    path_invariant_check(&p);
    printf("  test_invariant_closed_recoverable_pass: OK\n");
}

static void
test_invariant_closed_dropped_lazy_pass(void)
{
    path_entry_t p = {0};
    p.state = PATH_LC_CLOSED_DROPPED;
    p.status = MQVPN_PATH_CLOSED;
    p.transport_attached = 0; /* required */
    p.recreate_after_us = 0;
    p.path_stable_since_us = 0;
    /* lazy: the transport is not released yet and xquic still holds the path */
    p.transport_released = 0;
    p.xquic_path_live = 1;
    p.xqc_path_id = 5;
    path_invariant_check(&p);
    printf("  test_invariant_closed_dropped_lazy_pass: OK\n");
}

static void
test_invariant_closed_free_strict_pass(void)
{
    path_entry_t p;
    path_entry_init(&p);
    path_invariant_check(&p);
    printf("  test_invariant_closed_free_strict_pass: OK\n");
}

static void
test_entry_init_satisfies_closed_free_invariant(void)
{
    path_entry_t p;
    memset(&p, 0xAB, sizeof(p)); /* garbage in — init must fully reset */
    path_entry_init(&p);
    assert(p.state == PATH_LC_CLOSED_FREE);
    assert(p.transport_attached == 0);
    assert(p.transport_released == 1);
    assert(p.transport_ctx == NULL);
    assert(p.fail == MQVPN_PATH_FAIL_NONE &&
           p.drop_reason == MQVPN_PLATFORM_REASON_UNKNOWN);
    path_invariant_check(&p);
    printf("  test_entry_init_satisfies_closed_free_invariant: OK\n");
}

/* ─── path_is_real_transition: self-loop suppression + first-entry exception ─── */

static void
test_is_real_transition_different_states(void)
{
    /* PENDING -> ACTIVE: always a real transition */
    assert(path_is_real_transition(MQVPN_PATH_PENDING, MQVPN_PATH_ACTIVE, 1000) == 1);
    assert(path_is_real_transition(MQVPN_PATH_PENDING, MQVPN_PATH_ACTIVE, 0) == 1);
    /* ACTIVE -> DEGRADED: real */
    assert(path_is_real_transition(MQVPN_PATH_ACTIVE, MQVPN_PATH_DEGRADED, 1000) == 1);
    /* DEGRADED -> CLOSED: real */
    assert(path_is_real_transition(MQVPN_PATH_DEGRADED, MQVPN_PATH_CLOSED, 1000) == 1);
}

static void
test_is_real_transition_self_loop_after_entry(void)
{
    /* Same state, already recorded → suppress self-loop. */
    assert(path_is_real_transition(MQVPN_PATH_PENDING, MQVPN_PATH_PENDING, 1000) == 0);
    assert(path_is_real_transition(MQVPN_PATH_ACTIVE, MQVPN_PATH_ACTIVE, 1000) == 0);
    assert(path_is_real_transition(MQVPN_PATH_DEGRADED, MQVPN_PATH_DEGRADED, 1000) == 0);
    assert(path_is_real_transition(MQVPN_PATH_CLOSED, MQVPN_PATH_CLOSED, 1000) == 0);
}

static void
test_is_real_transition_first_entry_zero_init(void)
{
    /* Same state with state_entered_at_us == 0 is a first entry, so a real
     * transition: a zero-filled slot is already PENDING (0), and treating its
     * first PENDING as a self-loop would never record the entry time the
     * residence warn needs. */
    assert(path_is_real_transition(MQVPN_PATH_PENDING, MQVPN_PATH_PENDING, 0) == 1);
    /* The rule holds for every state, not only PENDING. */
    assert(path_is_real_transition(MQVPN_PATH_ACTIVE, MQVPN_PATH_ACTIVE, 0) == 1);
}

static void
test_should_warn_state_entered_zero_is_silent(void)
{
    /* state_entered_at_us == 0 means "not yet recorded": no warn. The caller
     * (set_path_state_with_log) records it on first entry, see
     * test_is_real_transition_first_entry_zero_init. */
    path_entry_t p = {0};
    p.transport_released = 0;
    p.status = MQVPN_PATH_PENDING;
    p.transport_attached = 1;
    /* state_entered_at_us is 0 by zero-init */
    assert(path_should_warn_residence(&p, 1000 + 3600ULL * 1000000) == 0);
}

/* ─── path_on_event() dispatch table coverage ───
 *
 * Cases of the state × event matrix: seed a slot, run path_on_event, check
 * out_state and the recreate_retries delta. Seeds use `p.field` (dot), which
 * check_lifecycle_field_writes.sh does not match. */

typedef struct {
    const char *name;
    path_lifecycle_t in_state;
    int in_transport_attached;
    int in_xquic_path_live;
    uint64_t in_recreate_after_us;
    uint64_t in_path_stable_since_us;
    int in_recreate_retries;
    uint64_t in_xqc_path_id;
    path_event_t ev;
    path_event_ctx_t ctx;
    path_lifecycle_t out_state;
    int out_retries_delta;
} dispatch_case_t;

static void
run_dispatch_case(const dispatch_case_t *tc)
{
    path_entry_t p = {0};
    /* CLOSED_FREE strict invariant requires transport_released=1; all other
     * states accept transport_released=0. */
    p.transport_released = (tc->in_state == PATH_LC_CLOSED_FREE) ? 1 : 0;
    p.transport_attached = tc->in_transport_attached;
    p.xquic_path_live = tc->in_xquic_path_live;
    p.xqc_path_id = tc->in_xqc_path_id;
    p.recreate_after_us = tc->in_recreate_after_us;
    p.path_stable_since_us = tc->in_path_stable_since_us;
    p.recreate_retries = tc->in_recreate_retries;
    p.state = tc->in_state;
    p.status = path_public_status_from_lifecycle(tc->in_state);

    int in_retries = p.recreate_retries;
    path_on_event(NULL, &p, tc->ev, &tc->ctx);

    if (p.state != tc->out_state) {
        printf("FAIL\n    %s: expected state %s, got %s\n", tc->name,
               path_lifecycle_name(tc->out_state), path_lifecycle_name(p.state));
        exit(1);
    }
    int delta = p.recreate_retries - in_retries;
    if (delta != tc->out_retries_delta) {
        printf("FAIL\n    %s: expected retries_delta %d, got %d (in=%d out=%d)\n",
               tc->name, tc->out_retries_delta, delta, in_retries, p.recreate_retries);
        exit(1);
    }
}

static void
test_dispatch_table(void)
{
    /* Each case starts from a legal input shape so path_invariant_check
     * succeeds at the end of path_on_event. */
    const dispatch_case_t cases[] = {
        /* 1: permanent classification — retries unchanged */
        {"PENDING + ACTIVATE_REQ(PERMANENT)",
         PATH_LC_PENDING,
         /*ta=*/1,
         /*xpl=*/0,
         /*rec_after=*/0,
         /*pss=*/0,
         /*retries=*/0,
         /*xqc=*/0,
         PATH_EVENT_ACTIVATE_REQUESTED,
         {.result = ACTIVATE_PERMANENT_FAIL, .now_us = 1000},
         PATH_LC_CLOSED_RECOVERABLE,
         0},
        /* 2: DEGRADED + RETRY_TIMER(PERMANENT) */
        {"DEGRADED + RETRY_TIMER(PERMANENT)",
         PATH_LC_DEGRADED,
         /*ta=*/1,
         /*xpl=*/0,
         /*rec_after=*/1000,
         /*pss=*/0,
         /*retries=*/2,
         /*xqc=*/0,
         PATH_EVENT_RETRY_TIMER,
         {.result = ACTIVATE_PERMANENT_FAIL, .now_us = 2000},
         PATH_LC_CLOSED_RECOVERABLE,
         0},
        /* 3: MAX guard — CREATE_WAIT retries=5 + RETRY_TIMER(TRANSIENT) */
        {"CREATE_WAIT retries=5 + RETRY_TIMER(TRANSIENT) -> MAX",
         PATH_LC_CREATE_WAIT,
         /*ta=*/1,
         /*xpl=*/0,
         /*rec_after=*/1000,
         /*pss=*/0,
         /*retries=*/5,
         /*xqc=*/0,
         PATH_EVENT_RETRY_TIMER,
         {.result = ACTIVATE_TRANSIENT_FAIL, .now_us = 2000},
         PATH_LC_CLOSED_RECOVERABLE,
         +1},
        /* 4: VALIDATING + XQUIC_REMOVED → CREATE_WAIT */
        {"VALIDATING + XQUIC_REMOVED -> CREATE_WAIT",
         PATH_LC_VALIDATING,
         /*ta=*/1,
         /*xpl=*/1,
         /*rec_after=*/0,
         /*pss=*/0,
         /*retries=*/0,
         /*xqc=*/42,
         PATH_EVENT_XQUIC_REMOVED,
         {.now_us = 1000},
         PATH_LC_CREATE_WAIT,
         +1},
        /* 5: ACTIVE + XQUIC_REMOVED → DEGRADED */
        {"ACTIVE + XQUIC_REMOVED -> DEGRADED",
         PATH_LC_ACTIVE,
         /*ta=*/1,
         /*xpl=*/1,
         /*rec_after=*/0,
         /*pss=*/0,
         /*retries=*/0,
         /*xqc=*/42,
         PATH_EVENT_XQUIC_REMOVED,
         {.now_us = 1000},
         PATH_LC_DEGRADED,
         +1},
        /* 6: CLOSED_RECOVERABLE + MANUAL(OK) → VALIDATING (retries unchanged) */
        {"CLOSED_RECOVERABLE + MANUAL(OK) -> VALIDATING",
         PATH_LC_CLOSED_RECOVERABLE,
         /*ta=*/1,
         /*xpl=*/0,
         /*rec_after=*/0,
         /*pss=*/0,
         /*retries=*/3,
         /*xqc=*/0,
         PATH_EVENT_MANUAL_REACTIVATE,
         {.result = ACTIVATE_OK, .new_xqc_path_id = 99, .now_us = 1000},
         PATH_LC_VALIDATING,
         0},
        /* 7: rev5 — CREATE_WAIT + MANUAL(OK) → VALIDATING */
        {"CREATE_WAIT + MANUAL(OK) -> VALIDATING (rev5)",
         PATH_LC_CREATE_WAIT,
         /*ta=*/1,
         /*xpl=*/0,
         /*rec_after=*/1000,
         /*pss=*/0,
         /*retries=*/2,
         /*xqc=*/0,
         PATH_EVENT_MANUAL_REACTIVATE,
         {.result = ACTIVATE_OK, .new_xqc_path_id = 99, .now_us = 2000},
         PATH_LC_VALIDATING,
         0},
        /* 8: rev5 — DEGRADED + MANUAL(OK) → VALIDATING */
        {"DEGRADED + MANUAL(OK) -> VALIDATING (rev5)",
         PATH_LC_DEGRADED,
         /*ta=*/1,
         /*xpl=*/0,
         /*rec_after=*/1000,
         /*pss=*/0,
         /*retries=*/4,
         /*xqc=*/0,
         PATH_EVENT_MANUAL_REACTIVATE,
         {.result = ACTIVATE_OK, .new_xqc_path_id = 99, .now_us = 2000},
         PATH_LC_VALIDATING,
         0},
        /* 9: ACTIVE + CONN_RESET (transport_attached, retries reset to 0) */
        {"ACTIVE + CONN_RESET (transport_attached)",
         PATH_LC_ACTIVE,
         /*ta=*/1,
         /*xpl=*/1,
         /*rec_after=*/0,
         /*pss=*/0,
         /*retries=*/2,
         /*xqc=*/42,
         PATH_EVENT_CONN_RESET,
         {.now_us = 1000},
         PATH_LC_PENDING,
         -2},
        /* 10: CLOSED_DROPPED + CONN_RESET (!transport_attached, retries cleared) */
        {"CLOSED_DROPPED + CONN_RESET (!transport_attached)",
         PATH_LC_CLOSED_DROPPED,
         /*ta=*/0,
         /*xpl=*/0,
         /*rec_after=*/0,
         /*pss=*/0,
         /*retries=*/1,
         /*xqc=*/0,
         PATH_EVENT_CONN_RESET,
         {.now_us = 1000},
         PATH_LC_CLOSED_DROPPED,
         -1},
        /* TRANSPORT_RELEASED orderings. Designated initializers: positional
         * ones are easy to misalign across dispatch_case_t's 12 fields. */
        {.name = "CLOSED_DROPPED + TRANSPORT_RELEASED (xquic still live) -> self",
         .in_state = PATH_LC_CLOSED_DROPPED,
         .in_transport_attached = 0, /* CLOSED_DROPPED invariant */
         .in_xquic_path_live = 1,    /* xquic still live - cleanup incomplete */
         .in_xqc_path_id = 42,
         .ev = PATH_EVENT_TRANSPORT_RELEASED,
         .ctx = {.now_us = 1000},
         .out_state = PATH_LC_CLOSED_DROPPED,
         .out_retries_delta = 0},
        {.name = "CLOSED_DROPPED + TRANSPORT_RELEASED (xquic gone, id=0) -> CLOSED_FREE",
         .in_state = PATH_LC_CLOSED_DROPPED,
         .in_transport_attached = 0,
         .in_xquic_path_live = 0,
         .in_xqc_path_id = 0,
         .ev = PATH_EVENT_TRANSPORT_RELEASED,
         .ctx = {.now_us = 1000},
         .out_state = PATH_LC_CLOSED_FREE,
         .out_retries_delta = 0},
        {.name = "CLOSED_FREE + TRANSPORT_RELEASED (idempotent late race) -> CLOSED_FREE",
         .in_state = PATH_LC_CLOSED_FREE,
         .in_transport_attached = 0,
         .in_xquic_path_live = 0,
         .in_xqc_path_id = 0,
         .ev = PATH_EVENT_TRANSPORT_RELEASED,
         .ctx = {.now_us = 1000},
         .out_state = PATH_LC_CLOSED_FREE,
         .out_retries_delta = 0},
        {.name = "ACTIVE + TRANSPORT_RELEASED (late async race) -> ACTIVE (no-op)",
         .in_state = PATH_LC_ACTIVE,
         .in_transport_attached = 1,
         .in_xquic_path_live = 1,
         .in_xqc_path_id = 42,
         .ev = PATH_EVENT_TRANSPORT_RELEASED,
         .ctx = {.now_us = 1000},
         .out_state = PATH_LC_ACTIVE,
         .out_retries_delta = 0},
    };
    for (size_t i = 0; i < sizeof(cases) / sizeof(cases[0]); i++) {
        run_dispatch_case(&cases[i]);
    }
    printf("  test_dispatch_table: OK (%zu cases)\n", sizeof(cases) / sizeof(cases[0]));
}

/* CLOSED_DROPPED -> CLOSED_FREE through XQUIC_REMOVED, then
 * TRANSPORT_RELEASED. */
static void
test_transport_released_sequence_to_free(void)
{
    /* NULL client: the stubs above ignore it. */
    path_entry_t p = {0};
    p.state = PATH_LC_ACTIVE;
    p.status = MQVPN_PATH_ACTIVE;
    p.transport_attached = 1;
    p.xquic_path_live = 1;
    p.xqc_path_id = 42;
    p.transport_released = 0;

    /* Step 1: PLATFORM_DROP -> CLOSED_DROPPED */
    path_event_ctx_t ctx = {.now_us = 1000};
    path_on_event(NULL, &p, PATH_EVENT_PLATFORM_DROP, &ctx);
    assert(p.state == PATH_LC_CLOSED_DROPPED);
    assert(p.transport_attached == 0);
    /* xquic-side still live (lazy invariant) */
    assert(p.xquic_path_live == 1);

    /* Step 2: XQUIC_REMOVED -> still CLOSED_DROPPED (transport not yet released) */
    path_on_event(NULL, &p, PATH_EVENT_XQUIC_REMOVED, &ctx);
    assert(p.state == PATH_LC_CLOSED_DROPPED);
    assert(p.xquic_path_live == 0);
    assert(p.xqc_path_id == 0);

    /* Step 3: TRANSPORT_RELEASED -> CLOSED_FREE (all cleanup conditions met) */
    p.transport_ctx = (void *)&p; /* prove the FSM clears a non-NULL ctx */
    path_on_event(NULL, &p, PATH_EVENT_TRANSPORT_RELEASED, &ctx);
    assert(p.state == PATH_LC_CLOSED_FREE);
    assert(p.transport_released == 1 && p.transport_ctx == NULL);
}

/* The mirror of the sequence above: the two async completions can land in
 * either order and whichever is last drives CLOSED_FREE, so the release-first
 * order needs its own test — here path_on_xquic_removed() is what has to
 * re-evaluate the gate. */
static void
test_transport_released_before_xquic_removed(void)
{
    path_entry_t p = {0};
    p.state = PATH_LC_ACTIVE;
    p.status = MQVPN_PATH_ACTIVE;
    p.transport_attached = 1;
    p.xquic_path_live = 1;
    p.xqc_path_id = 42;
    p.transport_released = 0;
    p.transport_ctx = (void *)&p;

    path_event_ctx_t ctx = {.now_us = 1000};
    path_on_event(NULL, &p, PATH_EVENT_PLATFORM_DROP, &ctx);
    assert(p.state == PATH_LC_CLOSED_DROPPED);

    /* Release lands first: the ctx is finalised but xquic still holds the
     * path, so the gate must not fire yet. */
    path_on_event(NULL, &p, PATH_EVENT_TRANSPORT_RELEASED, &ctx);
    assert(p.state == PATH_LC_CLOSED_DROPPED);
    assert(p.transport_released == 1 && p.transport_ctx == NULL);
    assert(p.xquic_path_live == 1 && p.xqc_path_id == 42);

    /* PATH_ABANDON lands second and completes the transition. */
    path_on_event(NULL, &p, PATH_EVENT_XQUIC_REMOVED, &ctx);
    assert(p.state == PATH_LC_CLOSED_FREE);
    assert(p.xquic_path_live == 0 && p.xqc_path_id == 0);
}

/* When xquic never delivers the removal callback, CONN_RESET clears the
 * xquic-side fields, so an already-released dropped slot reaches CLOSED_FREE.
 * (The dispatch table covers transport_released == 0, where it stays.) */
static void
test_conn_reset_frees_released_dropped_slot(void)
{
    path_entry_t p = {0};
    p.state = PATH_LC_CLOSED_DROPPED;
    p.status = MQVPN_PATH_CLOSED;
    p.transport_attached = 0; /* CLOSED_DROPPED invariant */
    p.transport_released = 1; /* platform already released the ctx */
    p.xquic_path_live = 1;    /* ... but xquic never reported removal */
    p.xqc_path_id = 42;
    p.recreate_retries = 3;

    path_event_ctx_t ctx = {.now_us = 1000};
    path_on_event(NULL, &p, PATH_EVENT_CONN_RESET, &ctx);
    assert(p.state == PATH_LC_CLOSED_FREE);
    assert(p.xquic_path_live == 0 && p.xqc_path_id == 0);
    assert(p.recreate_retries == 0);
}

/* A path that came up has no failure to report: path.active / path.standby
 * must not carry the cause of an earlier attempt. */
static void
test_fail_cleared_before_active_event(void)
{
    const path_lifecycle_t target[] = {PATH_LC_ACTIVE, PATH_LC_STANDBY};
    for (int i = 0; i < 2; i++) {
        path_entry_t p = {0};
        p.state = PATH_LC_VALIDATING;
        p.status = MQVPN_PATH_PENDING;
        p.transport_attached = 1;
        p.xquic_path_live = 1;
        p.fail = MQVPN_PATH_FAIL_SEND;
        g_fired = 0;
        g_fired_fail = (mqvpn_path_fail_t)-1;
        path_event_ctx_t ctx = {.now_us = 1000, .validated_target = target[i]};
        path_on_event(NULL, &p, PATH_EVENT_VALIDATION_OK, &ctx);
        assert(p.state == target[i]);
        assert(g_fired == 1);
        assert(g_fired_fail == MQVPN_PATH_FAIL_NONE);
    }
    printf("  test_fail_cleared_before_active_event: OK\n");
}

/* After 30 s of ACTIVE/STANDBY resets the retries, the timer re-arms to `now`
 * so later 30 s windows fire too; a disarmed timer would let a path that
 * flaps again burn its retry budget. Two consecutive windows must both fire. */
static void
test_stable_reset_rearms_timer(void)
{
    path_entry_t p = {0};
    p.state = PATH_LC_ACTIVE;
    p.status = MQVPN_PATH_ACTIVE;
    p.transport_attached = 1;
    p.xquic_path_live = 1;
    p.xqc_path_id = 42;
    p.transport_released = 0;
    p.path_stable_since_us = 0;
    p.recreate_retries = 3;

    const uint64_t t0 = 1000;
    const uint64_t window = PATH_STABLE_THRESHOLD_US;

    /* Slot reached ACTIVE at t0; tick_check_all_validations would set
     * path_stable_since_us = t0 (we set it here directly). */
    p.path_stable_since_us = t0;

    /* Before 30s elapses, tick should NOT reset. */
    path_fsm_tick_confirm_stable(NULL, &p, t0 + window - 1);
    assert(p.recreate_retries == 3);
    assert(p.path_stable_since_us == t0);

    /* At t0 + 30s, tick fires the reset AND re-arms the timer. */
    uint64_t t1 = t0 + window;
    path_fsm_tick_confirm_stable(NULL, &p, t1);
    assert(p.recreate_retries == 0);
    assert(p.path_stable_since_us == t1); /* re-armed at t1 (NOT 0) */

    /* Force retries up again to exercise the second window (in practice they
     * rise only on XQUIC_REMOVED, which leaves ACTIVE). */
    p.recreate_retries = 2;

    /* Before second 30s window, no reset. */
    path_fsm_tick_confirm_stable(NULL, &p, t1 + window - 1);
    assert(p.recreate_retries == 2);

    /* At t1 + 30s (= t0 + 60s), second reset fires and re-arms again. */
    uint64_t t2 = t1 + window;
    path_fsm_tick_confirm_stable(NULL, &p, t2);
    assert(p.recreate_retries == 0);
    assert(p.path_stable_since_us == t2);
}

static void
test_stable_clock_step_back_does_not_reset(void)
{
    path_entry_t p = {0};
    p.state = PATH_LC_ACTIVE;
    p.status = MQVPN_PATH_ACTIVE;
    p.transport_attached = 1;
    p.xquic_path_live = 1;
    p.xqc_path_id = 42;
    p.recreate_retries = 3;
    p.path_stable_since_us = 100ULL * 1000000;

    /* now < path_stable_since_us must not wrap into "stable for ages". */
    path_fsm_tick_confirm_stable(NULL, &p, 1000);
    assert(p.recreate_retries == 3);
    assert(p.path_stable_since_us == 100ULL * 1000000);
}

int
main(void)
{
    test_status_name_known();
    test_status_name_unknown();
    test_reason_name_known();
    test_reason_name_full_table();
    test_reason_name_unknown();
    test_invariant_pending_legal();
    test_invariant_active_legal();
    test_invariant_standby_legal();
    test_invariant_degraded_legal();
    test_invariant_closed_recoverable_legal();
    test_invariant_closed_dropped_legal();
    test_mark_state_entry_records_time();
    test_should_warn_pending_below_threshold();
    test_should_warn_pending_at_threshold_exact();
    test_should_warn_pending_above_threshold();
    test_should_warn_clock_step_back_saturates();
    test_should_warn_pending_debounce();
    test_should_warn_active_never();
    test_should_warn_standby_never();
    test_should_warn_closed_never();
    test_should_warn_degraded_overdue();
    test_should_warn_degraded_within_grace();
    test_should_warn_degraded_no_retry_armed();
    test_should_warn_degraded_debounce();
    test_should_warn_degraded_rewarn_after_debounce();
    test_is_real_transition_different_states();
    test_is_real_transition_self_loop_after_entry();
    test_is_real_transition_first_entry_zero_init();
    test_should_warn_state_entered_zero_is_silent();
    test_state_field_zero_init();
    test_public_status_mapping();
    test_invariant_pending_pass();
    test_invariant_create_wait_pass();
    test_invariant_validating_pass();
    test_invariant_active_pass();
    test_invariant_degraded_pass();
    test_invariant_closed_recoverable_pass();
    test_invariant_closed_dropped_lazy_pass();
    test_invariant_closed_free_strict_pass();
    test_entry_init_satisfies_closed_free_invariant();
    test_dispatch_table();
    test_transport_released_sequence_to_free();
    test_transport_released_before_xquic_removed();
    test_conn_reset_frees_released_dropped_slot();
    printf("  test_transport_released_sequence_to_free: OK\n");
    printf("  test_transport_released_before_xquic_removed: OK\n");
    printf("  test_conn_reset_frees_released_dropped_slot: OK\n");
    test_stable_reset_rearms_timer();
    test_stable_clock_step_back_does_not_reset();
    printf("  test_stable_reset_rearms_timer: OK\n");
    test_fail_cleared_before_active_event();
    printf("PASS\n");
    return 0;
}

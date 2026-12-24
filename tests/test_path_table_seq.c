// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2026 mp0rta and mqvpn contributors

/* tests/test_path_table_seq.c — hand-written sequences over several path
 * slots, against the same private copy of src/mqvpn_client.c and the same
 * scripted fake xquic as tests/test_path_slot_mbt.c. At checkpoints,
 * mostly after each external operation, a sequence compares the whole path
 * table (every slot, its handle, the primary index, the wait mask,
 * readiness and hold), so an operation that touches a slot it should not
 * is caught at the next checkpoint. */
#undef NDEBUG
#include <assert.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "fake_transport.h"
#include "fake_xquic.h"
#include "mbt_client_tu.h"

#define SEC      1000000ULL
#define T0       (1000ULL * SEC)
#define MAX_TR   8
#define LOG_RING 8

typedef struct {
    const char *state; /* path_lifecycle_name */
    int live;
    uint64_t id;
    int attached;
    mqvpn_path_handle_t handle;
} slot_exp_t;

typedef struct {
    int n;
    slot_exp_t s[MQVPN_MAX_PATHS];
    int primary;
    uint32_t wait;
    int mp_ready;
    int hold;
} table_exp_t;

/* ─── Clock, callbacks, transports ─── */

static uint64_t g_now;
static mqvpn_client_t *g_c;
static fake_transport_t g_tr[MAX_TR];
static int g_ntr;
static char g_log[LOG_RING][256];
static unsigned g_nlog;
static unsigned g_npath_events;
static int g_reconnect_delay; /* seconds, from the last reconnect_scheduled */

static uint64_t
test_clock(void *ctx)
{
    (void)ctx;
    return g_now;
}

static void
on_tun_output(const uint8_t *pkt, size_t len, void *ctx)
{
    (void)pkt;
    (void)len;
    (void)ctx;
}

static void
on_tunnel_config_ready(const mqvpn_tunnel_info_t *info, void *ctx)
{
    (void)info;
    (void)ctx;
}

static void
on_path_event(mqvpn_path_handle_t h, mqvpn_path_status_t status, void *ctx)
{
    (void)h;
    (void)status;
    (void)ctx;
    g_npath_events++;
}

static void
on_reconnect_scheduled(int delay_sec, void *ctx)
{
    (void)ctx;
    g_reconnect_delay = delay_sec;
}

static void
on_log(mqvpn_log_level_t level, const char *msg, void *ctx)
{
    (void)level;
    (void)ctx;
    snprintf(g_log[g_nlog++ % LOG_RING], sizeof(g_log[0]), "%s", msg);
}

static void
print_log(void)
{
    for (unsigned i = g_nlog > LOG_RING ? g_nlog - LOG_RING : 0; i < g_nlog; i++)
        fprintf(stderr, "    log: %s\n", g_log[i % LOG_RING]);
}

/* ─── Harness ─── */

static void
dump_and_abort(void)
{
    for (int i = 0; i < mbt_n_paths(g_c) && i < MQVPN_MAX_PATHS; i++) {
        const mbt_slot_view_t v = mbt_slot_view(g_c, i);
        fprintf(stderr, "    slot %d: %s live=%d id=%llu attached=%d handle=%lld\n", i,
                v.state, v.live, (unsigned long long)v.id, v.attached,
                (long long)v.handle);
    }
    fprintf(stderr, "    primary=%d wait=0x%x mp_ready=%d hold=%d\n",
            mbt_primary_idx(g_c), (unsigned)mbt_wait_mask(g_c), mbt_multipath_ready(g_c),
            mbt_hold(g_c));
    print_log();
    abort();
}

static void
table_fail(const char *step, const char *field, int slot, long long got, long long want)
{
    if (slot >= 0)
        fprintf(stderr, "FAIL %s: slot %d %s got=%lld want=%lld\n", step, slot, field,
                got, want);
    else
        fprintf(stderr, "FAIL %s: %s got=%lld want=%lld\n", step, field, got, want);
    dump_and_abort();
}

#define TCHK(step, field, slot, got, want)                         \
    do {                                                           \
        long long g_ = (long long)(got), w_ = (long long)(want);   \
        if (g_ != w_) table_fail((step), (field), (slot), g_, w_); \
    } while (0)

static void
expect_table(const char *step, const table_exp_t *e)
{
    TCHK(step, "n_paths", -1, mbt_n_paths(g_c), e->n);
    for (int i = 0; i < e->n; i++) {
        const mbt_slot_view_t v = mbt_slot_view(g_c, i);
        const slot_exp_t *x = &e->s[i];
        if (strcmp(v.state, x->state) != 0) {
            fprintf(stderr, "FAIL %s: slot %d state got=%s want=%s\n", step, i, v.state,
                    x->state);
            dump_and_abort();
        }
        TCHK(step, "live", i, v.live, x->live);
        TCHK(step, "xqc_path_id", i, v.id, x->id);
        TCHK(step, "attached", i, v.attached, x->attached);
        TCHK(step, "handle", i, v.handle, x->handle);
    }
    TCHK(step, "primary", -1, mbt_primary_idx(g_c), e->primary);
    TCHK(step, "wait mask", -1, mbt_wait_mask(g_c), e->wait);
    TCHK(step, "multipath_ready", -1, mbt_multipath_ready(g_c), e->mp_ready);
    TCHK(step, "hold", -1, mbt_hold(g_c), e->hold);
}

static mqvpn_path_handle_t
add_path(mqvpn_client_t *c, uint32_t flags)
{
    assert(g_ntr < MAX_TR);
    fake_transport_t *t = &g_tr[g_ntr++];
    fake_transport_init(t);
    mqvpn_path_desc_t desc;
    memset(&desc, 0, sizeof(desc));
    desc.struct_size = sizeof(desc);
    desc.flags = flags;
    mqvpn_path_handle_t h = mqvpn_client_add_path(c, &desc, fake_path_ops(), t, NULL);
    assert(h >= 0);
    return h;
}

static mqvpn_client_t *
start_client(mqvpn_scheduler_t sched, int n_paths, const uint32_t *flags)
{
    g_now = T0;
    g_nlog = 0;
    g_ntr = 0;
    g_npath_events = 0;
    g_reconnect_delay = -1;
    fake_xqc_reset(1);

    mqvpn_config_t *mc = mqvpn_config_new();
    assert(mc);
    mqvpn_config_set_server(mc, "1.2.3.4", 443);
    mqvpn_config_set_clock(mc, test_clock, NULL);
    mqvpn_config_set_log_level(mc, MQVPN_LOG_DEBUG);
    mqvpn_config_set_multipath(mc, 1);
    mqvpn_config_set_scheduler(mc, sched);
    mqvpn_config_set_reconnect(mc, 1, 1);

    mqvpn_client_callbacks_t cbs = MQVPN_CLIENT_CALLBACKS_INIT;
    cbs.tun_output = on_tun_output;
    cbs.tunnel_config_ready = on_tunnel_config_ready;
    cbs.path_event = on_path_event;
    cbs.log = on_log;
    cbs.reconnect_scheduled = on_reconnect_scheduled;
    mqvpn_client_t *c = mqvpn_client_new(mc, &cbs, NULL);
    mqvpn_config_free(mc);
    assert(c);
    g_c = c;
    for (int i = 0; i < n_paths; i++)
        add_path(c, flags ? flags[i] : 0);
    return c;
}

/* The notification comes through the armed flag, as from xquic: armed by the
 * connection start, delivered once a path ID is available. */
static void
bring_up(mqvpn_client_t *c)
{
    assert(mqvpn_client_connect(c) == MQVPN_OK);
    fake_xqc_fire_handshake_finished();
    fake_xqc_fire_tunnel_response();
    mqvpn_client_set_tun_active(c, 1, -1);
    assert(mqvpn_client_get_state(c) == MQVPN_STATE_ESTABLISHED);
    assert(fake_xqc_grant_path_ids(0) == 1);
}

static void
validate(mqvpn_client_t *c, uint64_t id)
{
    fake_xqc_set_path_active(id, 1);
    mqvpn_client_tick(c);
}

/* Three paths brought up: A ACTIVE on id 0, B and C VALIDATING on ids 1
 * and 2. Fills the caller's expected table, handles included. */
static mqvpn_client_t *
three_paths_up(table_exp_t *e)
{
    mqvpn_client_t *c = start_client(MQVPN_SCHED_WLB, 3, NULL);
    *e = (table_exp_t){.n = 3,
                       .s = {{"ACTIVE", 1, 0, 1, mbt_slot_view(c, 0).handle},
                             {"VALIDATING", 1, 1, 1, mbt_slot_view(c, 1).handle},
                             {"VALIDATING", 1, 2, 1, mbt_slot_view(c, 2).handle}},
                       .primary = 0,
                       .mp_ready = 1};
    bring_up(c);
    expect_table("bring_up", e);
    return c;
}

/* three_paths_up, then B and C validated: all three ACTIVE. */
static mqvpn_client_t *
three_paths_active(table_exp_t *e)
{
    mqvpn_client_t *c = three_paths_up(e);
    validate(c, 1);
    e->s[1].state = "ACTIVE";
    expect_table("validate B", e);

    validate(c, 2);
    e->s[2].state = "ACTIVE";
    expect_table("validate C", e);
    return c;
}

/* ─── Sequences ─── */

/* A removal that arrives after its slot was dropped, while a sibling's
 * removal comes first, touches only the slot that owns the id; the dropped
 * slot frees only once the platform releases it and is then reused with a
 * new handle. C stays ACTIVE throughout, so xquic keeps the connection. */
static void
seq_removal_delayed_and_reuse(void)
{
    mqvpn_client_t *c = start_client(MQVPN_SCHED_WLB, 3, NULL);
    const mqvpn_path_handle_t ha = mbt_slot_view(c, 0).handle;
    const mqvpn_path_handle_t hb = mbt_slot_view(c, 1).handle;
    const mqvpn_path_handle_t hc = mbt_slot_view(c, 2).handle;
    table_exp_t e = {.n = 3,
                     .s = {{"PENDING", 0, 0, 1, ha},
                           {"PENDING", 0, 0, 1, hb},
                           {"PENDING", 0, 0, 1, hc}},
                     .primary = 0};
    expect_table("1 add A, B, C", &e);

    bring_up(c);
    e.s[0] = (slot_exp_t){"ACTIVE", 1, 0, 1, ha};
    e.s[1] = (slot_exp_t){"VALIDATING", 1, 1, 1, hb};
    e.s[2] = (slot_exp_t){"VALIDATING", 1, 2, 1, hc};
    e.mp_ready = 1;
    expect_table("1 bring_up", &e);

    validate(c, 1);
    e.s[1].state = "ACTIVE";
    expect_table("1 validate B", &e);

    validate(c, 2);
    e.s[2].state = "ACTIVE";
    expect_table("1 validate C", &e);

    /* B and C are ACTIVE too, so xquic lets A's path go */
    memset(&fake_xqc_cmds, 0, sizeof(fake_xqc_cmds));
    fake_xqc_script_close_path(1);
    assert(mqvpn_client_on_platform_path_dropped(c, ha, NULL) == MQVPN_OK);
    assert(fake_xqc_cmds.close_path == 1 && fake_xqc_cmds.last_close_path_id == 0);
    e.s[0] = (slot_exp_t){"CLOSED_DROPPED", 1, 0, 0, ha};
    expect_table("2 drop A", &e);

    /* B's idle timeout: xqc_timer_path_idle_timeout closes an ACTIVE path
     * while another one (C) is ACTIVE */
    fake_xqc_fire_path_removed(1);
    e.s[1] = (slot_exp_t){"DEGRADED", 0, 0, 1, hb};
    expect_table("3 removal of B", &e);

    /* B now holds id 0 too, not live: the removal must find A */
    fake_xqc_fire_path_removed(0);
    e.s[0] = (slot_exp_t){"CLOSED_DROPPED", 0, 0, 0, ha};
    expect_table("4 removal of A", &e);

    assert(mqvpn_client_on_platform_path_released(c, ha) == MQVPN_OK);
    assert(g_tr[0].release_calls == 1);
    e.s[0] = (slot_exp_t){"CLOSED_FREE", 0, 0, 0, ha};
    expect_table("5 release A", &e);

    const mqvpn_path_handle_t hd = add_path(c, 0);
    assert(hd != ha && hd != hb && hd != hc);
    e.s[0] = (slot_exp_t){"VALIDATING", 1, 3, 1, hd};
    expect_table("6 add D", &e);

    /* Deliberate: xquic never repeats a removal (xqc_path_closed returns
     * early on a CLOSED path); a stale one must still change nothing. */
    fake_xqc_fire_path_removed(0);
    expect_table("7 stale removal of id 0", &e);

    mqvpn_client_destroy(c);
    g_c = NULL;
}

/* Three ACTIVE paths, then B and C lose theirs and the platform asks for
 * both back while xquic has no path ID: both wait in the mask. */
static mqvpn_client_t *
two_paths_waiting(table_exp_t *e)
{
    mqvpn_client_t *c = three_paths_active(e);
    const mqvpn_path_handle_t hb = e->s[1].handle;
    const mqvpn_path_handle_t hc = e->s[2].handle;

    /* xqc_timer_path_idle_timeout closes each while A stays ACTIVE */
    fake_xqc_fire_path_removed(1);
    e->s[1] = (slot_exp_t){"DEGRADED", 0, 0, 1, hb};
    expect_table("removal of B", e);

    fake_xqc_fire_path_removed(2);
    e->s[2] = (slot_exp_t){"DEGRADED", 0, 0, 1, hc};
    expect_table("removal of C", e);

    fake_xqc_set_path_id_budget(0);
    const unsigned events = g_npath_events;
    assert(mqvpn_client_reactivate_path(c, hb) == MQVPN_ERR_ENGINE);
    assert(g_npath_events == events);
    assert(fake_xqc_notify_armed());
    e->wait = 0x2;
    expect_table("reactivate B without a path ID", e);

    assert(mqvpn_client_reactivate_path(c, hc) == MQVPN_ERR_ENGINE);
    assert(g_npath_events == events);
    e->wait = 0x6;
    expect_table("reactivate C without a path ID", e);
    return c;
}

/* One path ID per notification: each one carries out the lowest waiting
 * slot, and the refusal for the next one arms the notification again. */
static void
seq_path_id_one_at_a_time(void)
{
    table_exp_t e;
    mqvpn_client_t *c = two_paths_waiting(&e);

    assert(fake_xqc_grant_path_ids(1) == 1);
    e.s[1] = (slot_exp_t){"VALIDATING", 1, 3, 1, e.s[1].handle};
    e.wait = 0x4;
    expect_table("grant 1: B", &e);
    assert(fake_xqc_notify_armed());

    assert(fake_xqc_grant_path_ids(1) == 1);
    e.s[2] = (slot_exp_t){"VALIDATING", 1, 4, 1, e.s[2].handle};
    e.wait = 0;
    expect_table("grant 1: C", &e);
    assert(fake_xqc_notify_armed() == 0);

    mqvpn_client_destroy(c);
    g_c = NULL;
}

/* Two path IDs behind one notification serve both waiting slots in it. */
static void
seq_path_id_two_in_one_notification(void)
{
    table_exp_t e;
    mqvpn_client_t *c = two_paths_waiting(&e);

    assert(fake_xqc_grant_path_ids(2) == 1);
    e.s[1] = (slot_exp_t){"VALIDATING", 1, 3, 1, e.s[1].handle};
    e.s[2] = (slot_exp_t){"VALIDATING", 1, 4, 1, e.s[2].handle};
    e.wait = 0;
    expect_table("grant 2: B and C", &e);
    assert(fake_xqc_notify_armed() == 0);

    assert(fake_xqc_grant_path_ids(1) == 0);
    expect_table("grant 1: nothing waits", &e);

    mqvpn_client_destroy(c);
    g_c = NULL;
}

/* An add while two slots wait and two path IDs are usable, their
 * notification not yet delivered: the add runs the pending pass only, so the
 * new slot takes a path ID and the waiting slots are not tried. */
static void
seq_add_runs_only_the_pending_pass(void)
{
    table_exp_t e;
    mqvpn_client_t *c = two_paths_waiting(&e);

    fake_xqc_set_path_id_budget(2);
    memset(&fake_xqc_cmds, 0, sizeof(fake_xqc_cmds));
    const mqvpn_path_handle_t hd = add_path(c, 0);
    e.n = 4;
    e.s[3] = (slot_exp_t){"VALIDATING", 1, 3, 1, hd};
    expect_table("add D with two path IDs", &e);
    assert(fake_xqc_cmds.create_path == 1);

    mqvpn_client_destroy(c);
    g_c = NULL;
}

/* A notification whose pending pass is refused for want of a path ID (two
 * PENDING slots, one path ID) ends there: the waiting slot is not tried. */
static void
seq_pending_refusal_skips_the_waiting_pass(void)
{
    mqvpn_client_t *c = start_client(MQVPN_SCHED_WLB, 4, NULL);
    table_exp_t e = {.n = 4,
                     .s = {{"ACTIVE", 1, 0, 1, mbt_slot_view(c, 0).handle},
                           {"VALIDATING", 1, 1, 1, mbt_slot_view(c, 1).handle},
                           {"PENDING", 0, 0, 1, mbt_slot_view(c, 2).handle},
                           {"PENDING", 0, 0, 1, mbt_slot_view(c, 3).handle}},
                     .primary = 0,
                     .mp_ready = 1};
    fake_xqc_set_path_id_budget(1);
    bring_up(c);
    expect_table("bring_up with one path ID", &e);

    validate(c, 1);
    e.s[1].state = "ACTIVE";
    expect_table("validate B", &e);

    /* xqc_timer_path_idle_timeout closes B while A stays ACTIVE */
    fake_xqc_fire_path_removed(1);
    e.s[1] = (slot_exp_t){"DEGRADED", 0, 0, 1, e.s[1].handle};
    expect_table("removal of B", &e);

    assert(mqvpn_client_reactivate_path(c, e.s[1].handle) == MQVPN_ERR_ENGINE);
    e.wait = 0x2;
    expect_table("reactivate B without a path ID", &e);

    memset(&fake_xqc_cmds, 0, sizeof(fake_xqc_cmds));
    assert(fake_xqc_grant_path_ids(1) == 1);
    e.s[2] = (slot_exp_t){"VALIDATING", 1, 2, 1, e.s[2].handle};
    expect_table("grant 1: C, then D refused", &e);
    assert(fake_xqc_cmds.create_path == 2);

    mqvpn_client_destroy(c);
    g_c = NULL;
}

/* Path IDs become usable but no notification comes: 15 s
 * (PATH_ID_GRANT_TIMEOUT_US) after the first refusal the tick tries the
 * refused paths once more, as cb_ready_to_create_path would, the PENDING
 * slot first, then the waiting one. B is removed late enough that its
 * retry timer is not due by then, so only the watchdog can try it. */
static void
seq_path_id_watchdog_retries_both_passes(void)
{
    mqvpn_client_t *c = start_client(MQVPN_SCHED_WLB, 2, NULL);
    const mqvpn_path_handle_t ha = mbt_slot_view(c, 0).handle;
    const mqvpn_path_handle_t hb = mbt_slot_view(c, 1).handle;
    table_exp_t e = {.n = 2,
                     .s = {{"ACTIVE", 1, 0, 1, ha}, {"VALIDATING", 1, 1, 1, hb}},
                     .primary = 0,
                     .mp_ready = 1};
    bring_up(c);
    expect_table("bring_up", &e);

    validate(c, 1);
    e.s[1].state = "ACTIVE";
    expect_table("validate B", &e);

    fake_xqc_set_path_id_budget(0);
    const uint64_t refused_at = g_now;
    const mqvpn_path_handle_t hc = add_path(c, 0);
    e.n = 3;
    e.s[2] = (slot_exp_t){"PENDING", 0, 0, 1, hc};
    expect_table("add C without a path ID", &e);

    /* xqc_timer_path_idle_timeout closes B while A stays ACTIVE; its retry
     * timer is due 5 s later, after the watchdog's 15 s */
    g_now = refused_at + 12 * SEC;
    fake_xqc_fire_path_removed(1);
    e.s[1] = (slot_exp_t){"DEGRADED", 0, 0, 1, hb};
    expect_table("removal of B", &e);

    assert(mqvpn_client_reactivate_path(c, hb) == MQVPN_ERR_ENGINE);
    e.wait = 0x2;
    expect_table("reactivate B without a path ID", &e);

    /* two path IDs usable, their notification not delivered */
    fake_xqc_set_path_id_budget(2);
    assert(fake_xqc_notify_armed());

    g_now = refused_at + 15 * SEC - 1;
    memset(&fake_xqc_cmds, 0, sizeof(fake_xqc_cmds));
    mqvpn_client_tick(c);
    assert(fake_xqc_cmds.create_path == 0);
    expect_table("tick 1 us before the timeout", &e);

    g_now = refused_at + 15 * SEC;
    mqvpn_client_tick(c);
    assert(fake_xqc_cmds.create_path == 2);
    e.s[1] = (slot_exp_t){"VALIDATING", 1, 3, 1, hb};
    e.s[2] = (slot_exp_t){"VALIDATING", 1, 2, 1, hc};
    e.wait = 0;
    expect_table("tick at the timeout: C, then B", &e);
    assert(mqvpn_client_get_state(c) == MQVPN_STATE_ESTABLISHED);

    memset(&fake_xqc_cmds, 0, sizeof(fake_xqc_cmds));
    mqvpn_client_tick(c);
    assert(fake_xqc_cmds.create_path == 0 && fake_xqc_cmds.h3_conn_close == 0);
    expect_table("next tick", &e);

    mqvpn_client_destroy(c);
    g_c = NULL;
}

/* As above, with one path ID usable at the timeout and two PENDING slots:
 * the watchdog's pending pass gives C the ID and is refused for D, so it
 * stops and the waiting slot B is not tried. C's creation clears the
 * record, so D's refusal starts a new wait and nothing is closed. */
static void
seq_path_id_watchdog_pending_refusal_skips_waiting(void)
{
    mqvpn_client_t *c = start_client(MQVPN_SCHED_WLB, 2, NULL);
    const mqvpn_path_handle_t ha = mbt_slot_view(c, 0).handle;
    const mqvpn_path_handle_t hb = mbt_slot_view(c, 1).handle;
    table_exp_t e = {.n = 2,
                     .s = {{"ACTIVE", 1, 0, 1, ha}, {"VALIDATING", 1, 1, 1, hb}},
                     .primary = 0,
                     .mp_ready = 1};
    bring_up(c);
    validate(c, 1);
    e.s[1].state = "ACTIVE";
    expect_table("bring_up, validate B", &e);

    fake_xqc_set_path_id_budget(0);
    const uint64_t refused_at = g_now;
    const mqvpn_path_handle_t hc = add_path(c, 0);
    const mqvpn_path_handle_t hd = add_path(c, 0);
    e.n = 4;
    e.s[2] = (slot_exp_t){"PENDING", 0, 0, 1, hc};
    e.s[3] = (slot_exp_t){"PENDING", 0, 0, 1, hd};
    expect_table("add C and D without a path ID", &e);

    /* B's retry timer is due after the watchdog's 15 s */
    g_now = refused_at + 12 * SEC;
    fake_xqc_fire_path_removed(1);
    e.s[1] = (slot_exp_t){"DEGRADED", 0, 0, 1, hb};
    assert(mqvpn_client_reactivate_path(c, hb) == MQVPN_ERR_ENGINE);
    e.wait = 0x2;
    expect_table("removal of B, reactivate B without a path ID", &e);

    /* one path ID usable, its notification not delivered */
    fake_xqc_set_path_id_budget(1);
    assert(fake_xqc_notify_armed());

    g_now = refused_at + 15 * SEC;
    memset(&fake_xqc_cmds, 0, sizeof(fake_xqc_cmds));
    mqvpn_client_tick(c);
    assert(fake_xqc_cmds.create_path == 2);
    assert(fake_xqc_cmds.h3_conn_close == 0);
    e.s[2] = (slot_exp_t){"VALIDATING", 1, 2, 1, hc};
    expect_table("tick at the timeout: C, then D refused", &e);

    mqvpn_client_destroy(c);
    g_c = NULL;
}

static void
reconnect_due(mqvpn_client_t *c)
{
    assert(mqvpn_client_get_state(c) == MQVPN_STATE_RECONNECTING);
    assert(g_reconnect_delay > 0);
    g_now += (uint64_t)g_reconnect_delay * SEC + 1;
    g_reconnect_delay = -1;
    mqvpn_client_tick(c);
}

/* A reconnect forgets the waiting reactivation and the readiness, resets
 * every slot, and starts on the next attached slot. */
static void
seq_reconnect_rotates_and_resets(void)
{
    mqvpn_client_t *c = start_client(MQVPN_SCHED_WLB, 2, NULL);
    const mqvpn_path_handle_t ha = mbt_slot_view(c, 0).handle;
    const mqvpn_path_handle_t hb = mbt_slot_view(c, 1).handle;
    table_exp_t e = {.n = 2,
                     .s = {{"ACTIVE", 1, 0, 1, ha}, {"VALIDATING", 1, 1, 1, hb}},
                     .primary = 0,
                     .mp_ready = 1};
    bring_up(c);
    expect_table("bring_up", &e);

    validate(c, 1);
    e.s[1].state = "ACTIVE";
    expect_table("validate B", &e);

    /* xqc_timer_path_idle_timeout closes B while A stays ACTIVE */
    fake_xqc_fire_path_removed(1);
    e.s[1] = (slot_exp_t){"DEGRADED", 0, 0, 1, hb};
    expect_table("removal of B", &e);

    fake_xqc_set_path_id_budget(0);
    assert(mqvpn_client_reactivate_path(c, hb) == MQVPN_ERR_ENGINE);
    e.wait = 0x2;
    expect_table("reactivate B without a path ID", &e);

    fake_xqc_fire_peer_close();
    expect_table("peer close", &e);

    memset(&fake_xqc_cmds, 0, sizeof(fake_xqc_cmds));
    reconnect_due(c);
    assert(fake_xqc_cmds.h3_connect == 1);
    e.s[0] = (slot_exp_t){"PENDING", 0, 0, 1, ha};
    e.s[1] = (slot_exp_t){"VALIDATING", 1, 0, 1, hb};
    e.primary = 1;
    e.wait = 0;
    e.mp_ready = 0;
    expect_table("reconnect", &e);

    fake_xqc_fire_peer_close();
    expect_table("peer close during the handshake", &e);

    reconnect_due(c);
    e.s[0] = (slot_exp_t){"VALIDATING", 1, 0, 1, ha};
    e.s[1] = (slot_exp_t){"PENDING", 0, 0, 1, hb};
    e.primary = 0;
    expect_table("second reconnect", &e);

    mqvpn_client_destroy(c);
    g_c = NULL;
}

/* A handshake that stalls is closed by the watchdog and retried on the
 * next slot. */
static void
seq_handshake_watchdog_rotates(void)
{
    mqvpn_client_t *c = start_client(MQVPN_SCHED_WLB, 2, NULL);
    const mqvpn_path_handle_t ha = mbt_slot_view(c, 0).handle;
    const mqvpn_path_handle_t hb = mbt_slot_view(c, 1).handle;
    table_exp_t e = {.n = 2,
                     .s = {{"VALIDATING", 1, 0, 1, ha}, {"PENDING", 0, 0, 1, hb}},
                     .primary = 0};
    assert(mqvpn_client_connect(c) == MQVPN_OK);
    assert(mqvpn_client_get_state(c) == MQVPN_STATE_CONNECTING);
    expect_table("connect", &e);

    memset(&fake_xqc_cmds, 0, sizeof(fake_xqc_cmds));
    g_now += 5 * SEC; /* HANDSHAKE_STALL_TIMEOUT_MS */
    mqvpn_client_tick(c);
    assert(fake_xqc_cmds.h3_conn_close == 1);
    /* fake timing: xquic delivers the close after its draining period */
    assert(mqvpn_client_get_state(c) == MQVPN_STATE_RECONNECTING);
    expect_table("handshake stalled", &e);

    reconnect_due(c);
    assert(fake_xqc_cmds.h3_connect == 1);
    assert(mqvpn_client_get_state(c) == MQVPN_STATE_CONNECTING);
    e.s[0] = (slot_exp_t){"PENDING", 0, 0, 1, ha};
    e.s[1] = (slot_exp_t){"VALIDATING", 1, 0, 1, hb};
    e.primary = 1;
    expect_table("reconnect", &e);

    mqvpn_client_destroy(c);
    g_c = NULL;
}

/* Two secondaries VALIDATING together: the poll confirms the one xquic
 * reports ACTIVE whatever its position, and leaves the other VALIDATING.
 * active_slot < 0: only a path no slot owns is ACTIVE, so nothing is
 * confirmed (the poll matches by path id, not by position). */
static void
validation_not_blocked_by_sibling(int active_slot)
{
    table_exp_t e;
    mqvpn_client_t *c = three_paths_up(&e);

    if (active_slot < 0) {
        fake_xqc_set_decoy_active_path(5);
        mqvpn_client_tick(c);
        expect_table("tick with only an unowned path ACTIVE", &e);
    } else {
        validate(c, (uint64_t)active_slot);
        e.s[active_slot].state = "ACTIVE";
        expect_table("validate one secondary", &e);
    }

    mqvpn_client_destroy(c);
    g_c = NULL;
}

static void
seq_validation_not_blocked_order_a(void)
{
    validation_not_blocked_by_sibling(2);
}

static void
seq_validation_not_blocked_order_b(void)
{
    validation_not_blocked_by_sibling(1);
}

static void
seq_validation_not_blocked_decoy_only(void)
{
    validation_not_blocked_by_sibling(-1);
}

/* xquic gives up on B while it validates (CLOSING, still listed, removal not
 * yet delivered): the poll still confirms C behind it, B stays VALIDATING
 * until the removal arrives, and the removal touches B only. */
static void
seq_validation_not_blocked_by_closing_sibling(void)
{
    table_exp_t e;
    mqvpn_client_t *c = three_paths_up(&e);
    const mqvpn_path_handle_t hb = e.s[1].handle;

    fake_xqc_abandon_path(1);
    expect_table("xquic abandons B", &e);

    validate(c, 2);
    e.s[2].state = "ACTIVE";
    expect_table("validate C", &e);

    /* xqc_path_closed at the draining timeout, A and C ACTIVE */
    fake_xqc_fire_path_removed(1);
    e.s[1] = (slot_exp_t){"CREATE_WAIT", 0, 0, 1, hb};
    expect_table("removal of B", &e);

    mqvpn_client_destroy(c);
    g_c = NULL;
}

/* The peer closes the connection and the reconnect comes due: the new
 * primary bootstraps on id 0, every other attached slot is reset to PENDING,
 * a detached slot loses its path id but keeps its state (it still owes the
 * platform's release). */
static void
close_and_reconnect(mqvpn_client_t *c, table_exp_t *e, int primary, const char *step)
{
    char label[64];
    snprintf(label, sizeof(label), "%s: peer close", step);
    fake_xqc_fire_peer_close();
    expect_table(label, e);

    memset(&fake_xqc_cmds, 0, sizeof(fake_xqc_cmds));
    reconnect_due(c);
    assert(fake_xqc_cmds.h3_connect == 1);
    for (int i = 0; i < e->n; i++) {
        if (i == primary)
            e->s[i] = (slot_exp_t){"VALIDATING", 1, 0, 1, e->s[i].handle};
        else if (e->s[i].attached)
            e->s[i] = (slot_exp_t){"PENDING", 0, 0, 1, e->s[i].handle};
        else {
            e->s[i].live = 0;
            e->s[i].id = 0;
        }
    }
    e->primary = primary;
    e->wait = 0;
    e->mp_ready = 0;
    snprintf(label, sizeof(label), "%s: reconnect", step);
    expect_table(label, e);
}

/* Each reconnect starts on the next slot that still has its transport: a
 * dropped slot is skipped until it is released and reused. */
static void
seq_rotation_three_slots_skips_unusable(void)
{
    table_exp_t e;
    mqvpn_client_t *c = three_paths_up(&e);
    const mqvpn_path_handle_t ha = e.s[0].handle;
    const mqvpn_path_handle_t hb = e.s[1].handle;
    const mqvpn_path_handle_t hc = e.s[2].handle;

    /* B is still validating: xqc_conn_close_path refuses only the last ACTIVE
     * path */
    memset(&fake_xqc_cmds, 0, sizeof(fake_xqc_cmds));
    fake_xqc_script_close_path(1);
    assert(mqvpn_client_drop_path(c, hb) == MQVPN_OK);
    assert(fake_xqc_cmds.close_path == 1 && fake_xqc_cmds.last_close_path_id == 1);
    e.s[1] = (slot_exp_t){"CLOSED_DROPPED", 1, 1, 0, hb};
    expect_table("drop B", &e);

    close_and_reconnect(c, &e, 2, "round 1");
    close_and_reconnect(c, &e, 0, "round 2");
    close_and_reconnect(c, &e, 2, "round 3");

    assert(mqvpn_client_on_platform_path_released(c, hb) == MQVPN_OK);
    e.s[1] = (slot_exp_t){"CLOSED_FREE", 0, 0, 0, hb};
    expect_table("release B", &e);

    const mqvpn_path_handle_t hd = add_path(c, 0);
    assert(hd != ha && hd != hb && hd != hc);
    e.s[1] = (slot_exp_t){"PENDING", 0, 0, 1, hd};
    expect_table("add D", &e);

    close_and_reconnect(c, &e, 0, "round 4");
    close_and_reconnect(c, &e, 1, "round 5");
    close_and_reconnect(c, &e, 2, "round 6");

    mqvpn_client_destroy(c);
    g_c = NULL;
}

/* With two paths live, a removed middle slot is reused by the next add, which
 * gets a new handle and a path id neither live path holds. */
static void
seq_reuse_third_slot_while_two_live(void)
{
    table_exp_t e;
    mqvpn_client_t *c = three_paths_active(&e);
    const mqvpn_path_handle_t ha = e.s[0].handle;
    const mqvpn_path_handle_t hb = e.s[1].handle;
    const mqvpn_path_handle_t hc = e.s[2].handle;

    memset(&fake_xqc_cmds, 0, sizeof(fake_xqc_cmds));
    fake_xqc_script_close_path(1);
    assert(mqvpn_client_remove_path(c, hb) == MQVPN_OK);
    assert(fake_xqc_cmds.close_path == 1 && fake_xqc_cmds.last_close_path_id == 1);
    e.s[1] = (slot_exp_t){"CLOSED_DROPPED", 1, 1, 0, hb};
    expect_table("remove B", &e);

    /* xqc_path_closed at the draining timeout, A and C still ACTIVE */
    fake_xqc_fire_path_removed(1);
    e.s[1] = (slot_exp_t){"CLOSED_DROPPED", 0, 0, 0, hb};
    expect_table("removal of B", &e);

    assert(mqvpn_client_on_platform_path_released(c, hb) == MQVPN_OK);
    e.s[1] = (slot_exp_t){"CLOSED_FREE", 0, 0, 0, hb};
    expect_table("release B", &e);

    const mqvpn_path_handle_t hd = add_path(c, 0);
    assert(hd != ha && hd != hb && hd != hc);
    e.s[1] = (slot_exp_t){"VALIDATING", 1, 3, 1, hd};
    expect_table("add D", &e);

    mqvpn_client_destroy(c);
    g_c = NULL;
}

/* Under backup_fec, with no path carrying the backup flag, a secondary is
 * created STANDBY in xquic and runs STANDBY once it validates. */
static void
seq_backup_fec_secondary_created_standby(void)
{
    mqvpn_client_t *c = start_client(MQVPN_SCHED_BACKUP_FEC, 2, NULL);
    const mqvpn_path_handle_t ha = mbt_slot_view(c, 0).handle;
    const mqvpn_path_handle_t hb = mbt_slot_view(c, 1).handle;
    table_exp_t e = {.n = 2,
                     .s = {{"ACTIVE", 1, 0, 1, ha}, {"VALIDATING", 1, 1, 1, hb}},
                     .primary = 0,
                     .mp_ready = 1};
    bring_up(c);
    assert(fake_xqc_cmds.last_path_status == 1);
    assert(fake_xqc_path_standby(1) == 1);
    assert(mbt_backup_flag_seen(c) == 0);
    expect_table("bring_up", &e);

    validate(c, 1);
    assert(strcmp(mbt_slot_view(c, 1).state, "STANDBY") == 0);
    assert(fake_xqc_path_standby(1) == 1);
    assert(mbt_backup_flag_seen(c) == 0);
    e.s[1].state = "STANDBY";
    expect_table("validate B", &e);

    mqvpn_client_destroy(c);
    g_c = NULL;
}

/* Under failover a connection that starts on a backup path tells xquic it
 * is STANDBY on the tunnel response; when xquic cannot send the status
 * (xqc_set_application_path_status fails to write the frame and keeps the
 * old status) the path runs ACTIVE, in agreement with xquic. */
static void
bootstrap_backup_marked_standby(int mark_ok)
{
    const uint32_t flags[1] = {MQVPN_PATH_FLAG_BACKUP};
    mqvpn_client_t *c = start_client(MQVPN_SCHED_FAILOVER, 1, flags);
    const mqvpn_path_handle_t ha = mbt_slot_view(c, 0).handle;
    table_exp_t e = {.n = 1, .s = {{"PENDING", 0, 0, 1, ha}}, .primary = 0};
    expect_table("add A", &e);

    assert(mqvpn_client_connect(c) == MQVPN_OK);
    e.s[0] = (slot_exp_t){"VALIDATING", 1, 0, 1, ha};
    expect_table("connect", &e);

    fake_xqc_fire_handshake_finished();
    expect_table("handshake", &e);

    if (!mark_ok) fake_xqc_script_mark_standby(0);
    memset(&fake_xqc_cmds, 0, sizeof(fake_xqc_cmds));
    fake_xqc_fire_tunnel_response();
    assert(fake_xqc_cmds.mark_standby == 1);
    assert(fake_xqc_path_standby(0) == mark_ok);
    e.s[0].state = mark_ok ? "STANDBY" : "ACTIVE";
    expect_table("tunnel response", &e);

    mqvpn_client_destroy(c);
    g_c = NULL;
}

static void
seq_bootstrap_backup_marked_standby(void)
{
    bootstrap_backup_marked_standby(1);
}

static void
seq_bootstrap_backup_mark_standby_fails(void)
{
    bootstrap_backup_marked_standby(0);
}

int
main(void)
{
    static const struct {
        const char *name;
        void (*fn)(void);
    } seqs[] = {
        {"seq_removal_delayed_and_reuse", seq_removal_delayed_and_reuse},
        {"seq_path_id_one_at_a_time", seq_path_id_one_at_a_time},
        {"seq_path_id_two_in_one_notification", seq_path_id_two_in_one_notification},
        {"seq_reconnect_rotates_and_resets", seq_reconnect_rotates_and_resets},
        {"seq_handshake_watchdog_rotates", seq_handshake_watchdog_rotates},
        {"seq_validation_not_blocked_order_a", seq_validation_not_blocked_order_a},
        {"seq_validation_not_blocked_order_b", seq_validation_not_blocked_order_b},
        {"seq_validation_not_blocked_decoy_only", seq_validation_not_blocked_decoy_only},
        {"seq_validation_not_blocked_by_closing_sibling",
         seq_validation_not_blocked_by_closing_sibling},
        {"seq_backup_fec_secondary_created_standby",
         seq_backup_fec_secondary_created_standby},
        {"seq_bootstrap_backup_marked_standby", seq_bootstrap_backup_marked_standby},
        {"seq_bootstrap_backup_mark_standby_fails",
         seq_bootstrap_backup_mark_standby_fails},
        {"seq_rotation_three_slots_skips_unusable",
         seq_rotation_three_slots_skips_unusable},
        {"seq_reuse_third_slot_while_two_live", seq_reuse_third_slot_while_two_live},
        {"seq_add_runs_only_the_pending_pass", seq_add_runs_only_the_pending_pass},
        {"seq_pending_refusal_skips_the_waiting_pass",
         seq_pending_refusal_skips_the_waiting_pass},
        {"seq_path_id_watchdog_retries_both_passes",
         seq_path_id_watchdog_retries_both_passes},
        {"seq_path_id_watchdog_pending_refusal_skips_waiting",
         seq_path_id_watchdog_pending_refusal_skips_waiting},
    };
    for (size_t i = 0; i < sizeof(seqs) / sizeof(seqs[0]); i++) {
        seqs[i].fn();
        printf("%s OK\n", seqs[i].name);
    }
    return 0;
}

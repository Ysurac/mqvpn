/*
 * test_control_socket.c — Unit tests for control_socket.c dispatch()
 *
 * Drives dispatch() end to end with the server-facing API mocked: command
 * routing, argument validation, error codes and response JSON shape for the
 * server commands (user management, stats/status/build info, FEC and reorder
 * stats), the client-mode path commands (add_path/remove_path/list_paths/
 * set_path_weight/set_path_dscp_mask, keyed by iface), and the dual-mode
 * set_path_weight/set_path_dscp_mask server-mode form (keyed by user +
 * path_id instead) — including the get_all_fec_stats branch which had a
 * missing return value when truncated == 0 — plus the response encoding
 * (escaping, the worst-case get_status size bound, the too-large envelope).
 *
 * Includes control_socket.c directly (same technique as test_status.c) and
 * provides lightweight stubs for all external API dependencies.  Links only
 * libevent (needed by the non-dispatch socket machinery in control_socket.c)
 * and reorder_rx.c (real latency-percentile helpers used by
 * get_reorder_stats).
 */

#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <stdarg.h>
#include <stdint.h>
#include <inttypes.h>

#include "addr_pool.h" /* MQVPN_ADDR_POOL_MAX, the most clients a server holds */

/* ── Concrete bodies for the two opaque server/client types ─────────────── *
 * libmqvpn.h forward-declares these as "struct mqvpn_server_s" etc.        *
 * We only use them via pointer in dispatch(), so a dummy body suffices.     */
struct mqvpn_server_s {
    int _;
};
struct mqvpn_client_s {
    int _;
};

/* ── Headers (declares types and API functions) ──────────────────────────── */
#include "libmqvpn.h"
#include "mqvpn_internal.h"
#include "log.h"

/* ── Stub log functions (replaces log.c) ────────────────────────────────── */
void
mqvpn_log(mqvpn_log_level_t level, const char *fmt, ...)
{
    (void)level;
    (void)fmt;
}
void
mqvpn_log_set_level(mqvpn_log_level_t level)
{
    (void)level;
}

/* ── Stub state ──────────────────────────────────────────────────────────── */
static mqvpn_internal_fec_entry_t g_fec_entries[MQVPN_ADDR_POOL_MAX];
static int g_fec_n = 0; /* entry count; -1 = FEC not built */

/* Configurable return values for user management stubs */
static int g_add_user_rc = MQVPN_OK;
static int g_set_fixed_ip_rc = MQVPN_OK;
static int g_remove_user_rc = MQVPN_OK;
static int g_list_users_n = 0;
static char g_list_users_names[MQVPN_MAX_USERS][64];

/* Configurable state for stats/status/FEC/reorder stubs */
static int g_n_clients = 0;
static uint64_t g_uptime = 0;
static int g_client_info_n = 0;
static mqvpn_client_info_t g_client_info_tmpl;
static int g_client_fec_rc = -1; /* -1 = not built, 0 = not found, 1 = found */
static mqvpn_internal_fec_stats_t g_client_fec_tmpl;

static mqvpn_internal_client_reinject_t g_reinject_tmpl; /* configured per test */
static int g_reinject_n = 1;           /* copies the reinject getter returns */
static int g_sched_n = 1;              /* entries the sched getter returns */
static char g_sched_label[16] = "wlb"; /* scheduler name each entry carries */
static uint64_t g_dedup_dropped = 0;   /* dedup counters every entry carries */
static uint64_t g_dedup_too_old = 0;
static char g_sched_vpn_ip[16] = "10.0.0.7";
static char g_sched_vpn_ip6[46] = "";


static int g_reorder_rc = 0;

/* ── Server API stubs ────────────────────────────────────────────────────── */
static int g_add_user_calls = 0;
static int g_set_fixed_ip_calls = 0;
static int g_remove_user_calls = 0;
static char g_last_add_name[128];

int
mqvpn_server_add_user(mqvpn_server_t *s, const char *n, const char *k)
{
    (void)s;
    (void)k;
    snprintf(g_last_add_name, sizeof(g_last_add_name), "%s", n);
    g_add_user_calls++;
    return g_add_user_rc;
}

int
mqvpn_server_set_user_fixed_ip(mqvpn_server_t *s, const char *n, const char *ip)
{
    (void)s;
    (void)n;
    (void)ip;
    g_set_fixed_ip_calls++;
    return g_set_fixed_ip_rc;
}

static int g_set_routes_rc = MQVPN_OK;
static int g_set_routes_n = -1;
static char g_set_routes_last[64];
int
mqvpn_server_set_user_routes(mqvpn_server_t *s, const char *n, const char *const *prefixes,
                             int count)
{
    (void)s;
    (void)n;
    g_set_routes_n = count;
    snprintf(g_set_routes_last, sizeof(g_set_routes_last), "%s",
             count > 0 ? prefixes[count - 1] : "");
    return g_set_routes_rc;
}

static int g_fixed_ip_avail_rc = MQVPN_OK;
static int g_fixed_ip_avail_calls = 0;
int
mqvpn_server_fixed_ip_available(const mqvpn_server_t *s, const char *ip)
{
    (void)s;
    (void)ip;
    g_fixed_ip_avail_calls++;
    return g_fixed_ip_avail_rc;
}

int
mqvpn_server_remove_user(mqvpn_server_t *s, const char *n)
{
    (void)s;
    (void)n;
    g_remove_user_calls++;
    return g_remove_user_rc;
}

int
mqvpn_server_list_users(const mqvpn_server_t *s, char names[][64], int max)
{
    (void)s;
    int n = g_list_users_n < max ? g_list_users_n : max;
    for (int i = 0; i < n; i++)
        snprintf(names[i], 64, "%s", g_list_users_names[i]);
    return n;
}

int
mqvpn_server_get_stats(const mqvpn_server_t *s, mqvpn_stats_t *st)
{
    (void)s;
    memset(st, 0, sizeof(*st));
    st->struct_size = sizeof(*st);
    st->bytes_tx = 111;
    st->tcp_flows_total = 7;
    st->udp_tx_sends = 1234;
    st->udp_tx_datagrams = 5678;
    return MQVPN_OK;
}

int
mqvpn_server_get_n_clients(const mqvpn_server_t *s)
{
    (void)s;
    return g_n_clients;
}

uint64_t
mqvpn_server_uptime_seconds(const mqvpn_server_t *s)
{
    (void)s;
    return g_uptime;
}

int
mqvpn_server_get_client_info(const mqvpn_server_t *s, mqvpn_client_info_t *out, int max,
                             int *n)
{
    (void)s;
    int nn = g_client_info_n < max ? g_client_info_n : max;
    for (int i = 0; i < nn; i++)
        out[i] = g_client_info_tmpl;
    *n = nn;
    return MQVPN_OK;
}

const char *
mqvpn_version_string(void)
{
    return "test";
}

const char *
mqvpn_server_scheduler_label(const mqvpn_server_t *s)
{
    (void)s;
    return "none";
}

const char *
mqvpn_path_state_label(int state)
{
    return state == 2 ? "active" : "validating";
}

int
mqvpn_server_get_client_reinject(const mqvpn_server_t *s,
                                 mqvpn_internal_client_reinject_t *out, int max)
{
    (void)s;
    int n = g_reinject_n < max ? g_reinject_n : max;
    for (int i = 0; i < n; i++)
        out[i] = g_reinject_tmpl;
    return n;
}

int
mqvpn_server_get_client_fec_stats(const mqvpn_server_t *s, const char *user,
                                  mqvpn_internal_fec_stats_t *out)
{
    (void)s;
    (void)user;
    if (g_client_fec_rc == 1) *out = g_client_fec_tmpl;
    return g_client_fec_rc;
}

int
mqvpn_server_get_all_fec_stats(const mqvpn_server_t *s, mqvpn_internal_fec_entry_t *out,
                               int max)
{
    (void)s;
    if (g_fec_n < 0) return -1;
    int n = g_fec_n < max ? g_fec_n : max;
    memcpy(out, g_fec_entries, (size_t)n * sizeof(*out));
    return n;
}

static uint64_t g_reorder_max_us = 0; /* residence_max_us the getter reports */

int
mqvpn_server_get_reorder_stats(const mqvpn_server_t *s, mqvpn_reorder_stats_t *out)
{
    (void)s;
    if (out) {
        memset(out, 0, sizeof(*out));
        out->delivered_count = 55;
        out->gap_overflow_count = 3;
        out->window_slide_count = 77;
        out->residence_max_us = g_reorder_max_us;
    }
    return g_reorder_rc;
}

/* Configurable return + captured-args for server-mode set_path_weight /
 * set_path_dscp_mask (keyed by user + path_id, not iface — see
 * control_socket.c's doc comment). */
static int g_srv_set_weight_rc = MQVPN_OK;
static char g_srv_set_weight_user[64];
static uint64_t g_srv_set_weight_path_id;
static uint32_t g_srv_set_weight_weight;

int
mqvpn_server_set_path_weight(mqvpn_server_t *s, const char *user, uint64_t path_id,
                             uint32_t weight)
{
    (void)s;
    snprintf(g_srv_set_weight_user, sizeof(g_srv_set_weight_user), "%s",
             user ? user : "");
    g_srv_set_weight_path_id = path_id;
    g_srv_set_weight_weight = weight;
    return g_srv_set_weight_rc;
}

static int g_srv_set_dscp_mask_rc = MQVPN_OK;
static char g_srv_set_dscp_mask_user[64];
static uint64_t g_srv_set_dscp_mask_path_id;
static uint64_t g_srv_set_dscp_mask_mask;

int
mqvpn_server_set_path_dscp_mask(mqvpn_server_t *s, const char *user, uint64_t path_id,
                                uint64_t dscp_mask)
{
    (void)s;
    snprintf(g_srv_set_dscp_mask_user, sizeof(g_srv_set_dscp_mask_user), "%s",
             user ? user : "");
    g_srv_set_dscp_mask_path_id = path_id;
    g_srv_set_dscp_mask_mask = dscp_mask;
    return g_srv_set_dscp_mask_rc;
}

/* Configurable return + captured-args for the _by_iface (persistent)
 * variants — see mqvpn_path_label.h. */
static int g_srv_set_weight_iface_rc = MQVPN_OK;
static char g_srv_set_weight_iface_user[64];
static char g_srv_set_weight_iface_iface[32];
static uint32_t g_srv_set_weight_iface_weight;

int
mqvpn_server_set_path_weight_by_iface(mqvpn_server_t *s, const char *user,
                                      const char *iface, uint32_t weight)
{
    (void)s;
    snprintf(g_srv_set_weight_iface_user, sizeof(g_srv_set_weight_iface_user), "%s",
             user ? user : "");
    snprintf(g_srv_set_weight_iface_iface, sizeof(g_srv_set_weight_iface_iface), "%s",
             iface ? iface : "");
    g_srv_set_weight_iface_weight = weight;
    return g_srv_set_weight_iface_rc;
}

int
mqvpn_server_get_client_dedup(const mqvpn_server_t *s, mqvpn_internal_client_dedup_t *out,
                              int max, int *n)
{
    (void)s;
    int k = g_client_info_n < max ? g_client_info_n : max;
    for (int i = 0; i < k; i++) {
        out[i].dedup_dropped = g_dedup_dropped;
        out[i].dedup_too_old = g_dedup_too_old;
    }
    *n = k;
    return 0;
}

int
mqvpn_server_get_client_sched(const mqvpn_server_t *s, mqvpn_internal_client_sched_t *out,
                              int max)
{
    (void)s;
    if (g_sched_n < 0) return -1;
    int n = g_sched_n < max ? g_sched_n : max;
    for (int i = 0; i < n; i++) {
        snprintf(out[i].scheduler, sizeof(out[i].scheduler), "%s", g_sched_label);
        snprintf(out[i].vpn_ip, sizeof(out[i].vpn_ip), "%s", g_sched_vpn_ip);
        snprintf(out[i].vpn_ip6, sizeof(out[i].vpn_ip6), "%s", g_sched_vpn_ip6);
    }
    return n;
}

static int g_srv_set_dscp_mask_iface_rc = MQVPN_OK;
static char g_srv_set_dscp_mask_iface_user[64];
static char g_srv_set_dscp_mask_iface_iface[32];
static uint64_t g_srv_set_dscp_mask_iface_mask;

int
mqvpn_server_set_path_dscp_mask_by_iface(mqvpn_server_t *s, const char *user,
                                         const char *iface, uint64_t dscp_mask)
{
    (void)s;
    snprintf(g_srv_set_dscp_mask_iface_user, sizeof(g_srv_set_dscp_mask_iface_user), "%s",
             user ? user : "");
    snprintf(g_srv_set_dscp_mask_iface_iface, sizeof(g_srv_set_dscp_mask_iface_iface),
             "%s", iface ? iface : "");
    g_srv_set_dscp_mask_iface_mask = dscp_mask;
    return g_srv_set_dscp_mask_iface_rc;
}

/* ── Client API stubs (cli_ctx branch, see call_dispatch_client below) ──────
 * mqvpn_client_t is the same dummy 1-int body as mqvpn_server_t (top of
 * file) -- these functions never dereference their `c` argument, they read
 * only the g_cli_* globals below, configured per test exactly like the
 * g_client_info_tmpl / g_reinject_tmpl / g_client_fec_tmpl stubs above. */
static const char *g_cli_scheduler_label = "unknown";
static uint64_t g_cli_uptime = 0;
static mqvpn_client_state_t g_cli_state = MQVPN_STATE_IDLE;
static int g_cli_stats_rc = MQVPN_OK;
static mqvpn_stats_t g_cli_stats_tmpl;
static int g_cli_info_rc = 0; /* 0 = not connected, 1 = filled */
static mqvpn_client_info_t g_cli_info_tmpl;
static int g_cli_reinject_rc = 0; /* 0 = not connected, 1 = filled */
static mqvpn_internal_client_reinject_t g_cli_reinject_tmpl;
static int g_cli_fec_rc = -1; /* -1 = not built, 0 = not connected, 1 = filled */
static mqvpn_internal_fec_stats_t g_cli_fec_tmpl;
static int g_cli_reorder_rc = 0;
static mqvpn_reorder_stats_t g_cli_reorder_tmpl;

const char *
mqvpn_client_scheduler_label(const mqvpn_client_t *c)
{
    (void)c;
    return g_cli_scheduler_label;
}

uint64_t
mqvpn_client_uptime_seconds(const mqvpn_client_t *c)
{
    (void)c;
    return g_cli_uptime;
}

mqvpn_client_state_t
mqvpn_client_get_state(const mqvpn_client_t *c)
{
    (void)c;
    return g_cli_state;
}

int
mqvpn_client_get_stats(const mqvpn_client_t *c, mqvpn_stats_t *out)
{
    (void)c;
    *out = g_cli_stats_tmpl;
    return g_cli_stats_rc;
}

int
mqvpn_client_get_info(const mqvpn_client_t *c, mqvpn_client_info_t *out)
{
    (void)c;
    if (g_cli_info_rc == 1)
        *out = g_cli_info_tmpl;
    else
        memset(out, 0, sizeof(*out));
    return g_cli_info_rc;
}

int
mqvpn_client_get_reinject(const mqvpn_client_t *c, mqvpn_internal_client_reinject_t *out)
{
    (void)c;
    if (g_cli_reinject_rc == 1)
        *out = g_cli_reinject_tmpl;
    else
        out->n_paths = 0;
    return g_cli_reinject_rc;
}

int
mqvpn_client_get_fec_stats(const mqvpn_client_t *c, mqvpn_internal_fec_stats_t *out)
{
    (void)c;
    memset(out, 0, sizeof(*out));
    if (g_cli_fec_rc == 1) *out = g_cli_fec_tmpl;
    return g_cli_fec_rc;
}

int
mqvpn_client_get_reorder_stats(const mqvpn_client_t *c, mqvpn_reorder_stats_t *out)
{
    (void)c;
    if (out) *out = g_cli_reorder_tmpl;
    return g_cli_reorder_rc;
}

/* ── Platform stubs ─────────────────────────────────────────────────────── */
#include "platform_internal.h"

/* Configurable return values for path management stubs */
static int g_add_path_rc = 0;
static int g_remove_path_rc = 0;
static int g_set_path_weight_rc = 0;
static int g_set_path_dscp_mask_rc = 0;
static int g_list_paths_n = 0;
static char g_list_paths_names[MQVPN_MAX_PATHS][IFNAMSIZ];

int
platform_add_path(platform_ctx_t *p, const char *iface, int backup)
{
    (void)p;
    (void)iface;
    (void)backup;
    return g_add_path_rc;
}

int
platform_remove_path(platform_ctx_t *p, const char *iface)
{
    (void)p;
    (void)iface;
    return g_remove_path_rc;
}

int
platform_list_paths(platform_ctx_t *p, char names[][IFNAMSIZ], int max)
{
    (void)p;
    int n = g_list_paths_n < max ? g_list_paths_n : max;
    for (int i = 0; i < n; i++)
        strncpy(names[i], g_list_paths_names[i], IFNAMSIZ - 1);
    return n;
}

int
platform_set_path_weight(platform_ctx_t *p, const char *iface, uint32_t weight)
{
    (void)p;
    (void)iface;
    (void)weight;
    return g_set_path_weight_rc;
}

int
platform_set_path_dscp_mask(platform_ctx_t *p, const char *iface, uint64_t dscp_mask)
{
    (void)p;
    (void)iface;
    (void)dscp_mask;
    return g_set_path_dscp_mask_rc;
}

/* ── Pull in the implementation under test ──────────────────────────────── */
#include "../src/platform/linux/control_socket.c"
/* After the implementation, so exact_shapes fails if it stops including this itself. */
#include <xquic/xquic.h>

/* ── Test infrastructure ─────────────────────────────────────────────────── */
static int g_run = 0;
static int g_passed = 0;

#define TEST(name)                 \
    static void test_##name(void); \
    static void run_##name(void)   \
    {                              \
        g_run++;                   \
        printf("  %-60s ", #name); \
        test_##name();             \
        g_passed++;                \
        printf("PASS\n");          \
    }                              \
    static void test_##name(void)

#define ASSERT_STR_EQ(a, b)                                 \
    do {                                                    \
        if (strcmp((a), (b)) != 0) {                        \
            printf("FAIL\n    %s:%d:\n      got:  \"%s\"\n" \
                   "      want: \"%s\"\n",                  \
                   __FILE__, __LINE__, (a), (b));           \
            exit(1);                                        \
        }                                                   \
    } while (0)

#define ASSERT_CONTAINS(haystack, needle)                                               \
    do {                                                                                \
        if (!strstr((haystack), (needle))) {                                            \
            printf("FAIL\n    %s:%d: \"%s\" not found in \"%s\"\n", __FILE__, __LINE__, \
                   (needle), (haystack));                                               \
            exit(1);                                                                    \
        }                                                                               \
    } while (0)

#define ASSERT_TRUE(cond)                                               \
    do {                                                                \
        if (!(cond)) {                                                  \
            printf("FAIL\n    %s:%d: %s\n", __FILE__, __LINE__, #cond); \
            exit(1);                                                    \
        }                                                               \
    } while (0)

/* Stand-in for the platform's transport getter (ctrl_rx_stats_fn). Non-zero
 * and unequal so a get_stats regression that hardcodes 0 or swaps the pair
 * cannot pass. */
static void
test_rx_stats(void *ctx, uint64_t *receives, uint64_t *datagrams, uint64_t *queue_drops)
{
    (void)ctx;
    *receives = 61;
    *datagrams = 83;
    *queue_drops = 29;
}

/* dispatch() into a buffer the size ctrl_conn_dispatch() passes (yyjson needs
 * scratch room beyond the final reply), then the reply into resp. */
static int
dispatch_into(const char *req, char *resp, size_t resp_len, ctrl_socket_t *cs)
{
    static char full[CTRL_MAX_RESP_BYTES];
    int n = dispatch(req, full, sizeof(full) - 2, cs);
    snprintf(resp, resp_len, "%s", n > 0 ? full : "");
    return n;
}

static int
call_dispatch(const char *req, char *resp, size_t resp_len)
{
    /* Stack-built context: dispatch and the handlers only read ->server,
     * ->cli_ctx and the RX-counter getter, never the libevent members. */
    ctrl_socket_t cs = {
        .server = (mqvpn_server_t *)NULL,
        .cli_ctx = NULL,
        .rx_stats = test_rx_stats,
        .rx_ctx = NULL,
    };
    return dispatch_into(req, resp, resp_len, &cs);
}

/* call_dispatch_client: passes a non-NULL cli_ctx so path commands work */
static platform_ctx_t g_fake_cli_ctx;
static int
call_dispatch_client(const char *req, char *resp, size_t resp_len)
{
    ctrl_socket_t cs = {
        .server = (mqvpn_server_t *)NULL,
        .cli_ctx = &g_fake_cli_ctx,
        .rx_stats = test_rx_stats,
        .rx_ctx = NULL,
    };
    return dispatch_into(req, resp, resp_len, &cs);
}

/* ── Tests ───────────────────────────────────────────────────────────────── */

/* Regression: dispatch() previously fell through without returning when
 * get_all_fec_stats returned 0 entries and truncated == 0. */
TEST(get_all_fec_stats_empty)
{
    g_fec_n = 0;
    char resp[4096];
    call_dispatch("{\"cmd\":\"get_all_fec_stats\"}", resp, sizeof(resp));
    ASSERT_STR_EQ(resp, "{\"ok\":true,\"n_clients\":0,\"clients\":[]}");
}

TEST(get_all_fec_stats_one_entry)
{
    g_fec_n = 1;
    memset(g_fec_entries, 0, sizeof(g_fec_entries));
    strncpy(g_fec_entries[0].user, "alice", sizeof(g_fec_entries[0].user) - 1);
    g_fec_entries[0].stats.enable_fec = 1;
    g_fec_entries[0].stats.mp_state = 1;
    g_fec_entries[0].stats.mp_state_label = "active_with_standby";
    g_fec_entries[0].stats.fec_send_cnt = 42;
    g_fec_entries[0].stats.fec_recover_cnt = 17;
    g_fec_entries[0].stats.lost_dgram_cnt = 3;
    g_fec_entries[0].stats.total_app_bytes = 9000;
    g_fec_entries[0].stats.standby_app_bytes = 1234;

    char resp[4096];
    call_dispatch("{\"cmd\":\"get_all_fec_stats\"}", resp, sizeof(resp));
    ASSERT_CONTAINS(resp, "\"ok\":true");
    ASSERT_CONTAINS(resp, "\"n_clients\":1");
    ASSERT_CONTAINS(resp, "\"user\":\"alice\"");
    ASSERT_CONTAINS(resp, "\"enable_fec\":1");
    ASSERT_CONTAINS(resp, "\"fec_send_cnt\":42");
    ASSERT_CONTAINS(resp, "\"mp_state_label\":\"active_with_standby\"");
}

TEST(get_all_fec_stats_two_entries)
{
    g_fec_n = 2;
    memset(g_fec_entries, 0, sizeof(g_fec_entries));
    strncpy(g_fec_entries[0].user, "alice", sizeof(g_fec_entries[0].user) - 1);
    strncpy(g_fec_entries[1].user, "bob", sizeof(g_fec_entries[1].user) - 1);
    g_fec_entries[0].stats.mp_state_label = "single_path";
    g_fec_entries[1].stats.mp_state_label = "single_path";

    char resp[4096];
    call_dispatch("{\"cmd\":\"get_all_fec_stats\"}", resp, sizeof(resp));
    ASSERT_CONTAINS(resp, "\"n_clients\":2");
    ASSERT_CONTAINS(resp, "\"user\":\"alice\"");
    ASSERT_CONTAINS(resp, "\"user\":\"bob\"");
}

TEST(get_all_fec_stats_fec_not_built)
{
    g_fec_n = -1;
    char resp[4096];
    call_dispatch("{\"cmd\":\"get_all_fec_stats\"}", resp, sizeof(resp));
    ASSERT_STR_EQ(resp, "{\"ok\":false,\"error\":\"fec not built\"}");
}

TEST(dispatch_missing_cmd)
{
    char resp[4096];
    call_dispatch("{\"no_cmd\":1}", resp, sizeof(resp));
    ASSERT_CONTAINS(resp, "\"ok\":false");
    ASSERT_CONTAINS(resp, "missing cmd");
}

TEST(dispatch_unknown_cmd)
{
    char resp[4096];
    call_dispatch("{\"cmd\":\"bogus_command\"}", resp, sizeof(resp));
    ASSERT_CONTAINS(resp, "\"ok\":false");
    ASSERT_CONTAINS(resp, "unknown cmd");
}

/* ── add_user ────────────────────────────────────────────────────────────── */

TEST(add_user_success)
{
    g_add_user_rc = MQVPN_OK;
    char resp[256];
    call_dispatch("{\"cmd\":\"add_user\",\"name\":\"alice\",\"key\":\"s3cr3t\"}", resp,
                  sizeof(resp));
    ASSERT_STR_EQ(resp, "{\"ok\":true}");
}

TEST(add_user_missing_name)
{
    char resp[256];
    call_dispatch("{\"cmd\":\"add_user\",\"key\":\"s3cr3t\"}", resp, sizeof(resp));
    ASSERT_CONTAINS(resp, "\"ok\":false");
    ASSERT_CONTAINS(resp, "name and key required");
}

TEST(add_user_missing_key)
{
    char resp[256];
    call_dispatch("{\"cmd\":\"add_user\",\"name\":\"alice\"}", resp, sizeof(resp));
    ASSERT_CONTAINS(resp, "\"ok\":false");
    ASSERT_CONTAINS(resp, "name and key required");
}

TEST(add_user_server_failure)
{
    g_add_user_rc = MQVPN_ERR_INVALID_ARG;
    char resp[256];
    call_dispatch("{\"cmd\":\"add_user\",\"name\":\"alice\",\"key\":\"s3cr3t\"}", resp,
                  sizeof(resp));
    ASSERT_CONTAINS(resp, "\"ok\":false");
    ASSERT_CONTAINS(resp, "add_user failed");
    g_add_user_rc = MQVPN_OK;
}

/* Ported from upstream (#397): "ip" is upstream's name for fixed_ip and takes
 * dev's atomic path (availability check, add, then set). */
TEST(add_user_ip_alias_of_fixed_ip)
{
    g_add_user_rc = MQVPN_OK;
    g_list_users_n = 0;
    g_add_user_calls = g_set_fixed_ip_calls = g_fixed_ip_avail_calls = 0;
    char resp[256];
    call_dispatch("{\"cmd\":\"add_user\",\"name\":\"alice\",\"key\":\"k\","
                  "\"ip\":\"10.0.0.10\"}",
                  resp, sizeof(resp));
    ASSERT_STR_EQ(resp, "{\"ok\":true}");
    ASSERT_TRUE(g_add_user_calls == 1 && g_fixed_ip_avail_calls == 1 &&
                g_set_fixed_ip_calls == 1);

    call_dispatch("{\"cmd\":\"add_user\",\"name\":\"alice\",\"key\":\"k\"}", resp,
                  sizeof(resp));
    ASSERT_TRUE(g_add_user_calls == 2 && g_set_fixed_ip_calls == 1);
}

TEST(add_user_rejects_bad_ip)
{
    g_add_user_calls = 0;
    char resp[256];
    call_dispatch("{\"cmd\":\"add_user\",\"name\":\"alice\",\"key\":\"k\",\"ip\":5}",
                  resp, sizeof(resp));
    ASSERT_CONTAINS(resp, "ip must be an IPv4 address string");
    call_dispatch("{\"cmd\":\"add_user\",\"name\":\"alice\",\"key\":\"k\","
                  "\"ip\":\"255.255.255.255junk\"}",
                  resp, sizeof(resp));
    ASSERT_CONTAINS(resp, "ip must be an IPv4 address string");
    ASSERT_TRUE(g_add_user_calls == 0);
}

TEST(add_user_with_fixed_ip_success)
{
    g_add_user_rc = MQVPN_OK;
    g_set_fixed_ip_rc = MQVPN_OK;
    char resp[256];
    call_dispatch("{\"cmd\":\"add_user\",\"name\":\"carol\","
                  "\"key\":\"pass\",\"fixed_ip\":\"10.0.0.50\"}",
                  resp, sizeof(resp));
    ASSERT_STR_EQ(resp, "{\"ok\":true}");
}

TEST(add_user_with_fixed_ip_failure)
{
    g_add_user_rc = MQVPN_OK;
    g_fixed_ip_avail_rc = MQVPN_ERR_INVALID_ARG;
    char resp[256];
    call_dispatch("{\"cmd\":\"add_user\",\"name\":\"carol\","
                  "\"key\":\"pass\",\"fixed_ip\":\"10.0.0.99\"}",
                  resp, sizeof(resp));
    ASSERT_CONTAINS(resp, "\"ok\":false");
    ASSERT_CONTAINS(resp, "fixed_ip invalid");
    g_fixed_ip_avail_rc = MQVPN_OK;
}

/* ── set_user_fixed_ip ───────────────────────────────────────────────────── */

TEST(set_user_fixed_ip_success)
{
    g_set_fixed_ip_rc = MQVPN_OK;
    char resp[256];
    call_dispatch("{\"cmd\":\"set_user_fixed_ip\",\"name\":\"alice\","
                  "\"fixed_ip\":\"10.0.0.50\"}",
                  resp, sizeof(resp));
    ASSERT_STR_EQ(resp, "{\"ok\":true}");
}

TEST(set_user_fixed_ip_missing_name)
{
    char resp[256];
    call_dispatch("{\"cmd\":\"set_user_fixed_ip\",\"fixed_ip\":\"10.0.0.50\"}", resp,
                  sizeof(resp));
    ASSERT_CONTAINS(resp, "\"ok\":false");
    ASSERT_CONTAINS(resp, "name required");
}

TEST(set_user_fixed_ip_failure)
{
    g_set_fixed_ip_rc = MQVPN_ERR_INVALID_ARG;
    char resp[256];
    call_dispatch("{\"cmd\":\"set_user_fixed_ip\",\"name\":\"alice\","
                  "\"fixed_ip\":\"10.0.0.99\"}",
                  resp, sizeof(resp));
    ASSERT_CONTAINS(resp, "\"ok\":false");
    ASSERT_CONTAINS(resp, "set_user_fixed_ip failed");
    g_set_fixed_ip_rc = MQVPN_OK;
}

/* ── set_user_routes ─────────────────────────────────────────────────────── */

TEST(set_user_routes_success)
{
    char resp[256];
    call_dispatch("{\"cmd\":\"set_user_routes\",\"name\":\"alice\","
                  "\"routes\":[\"192.168.1.0/24\",\"fd00:1::/64\"]}",
                  resp, sizeof(resp));
    ASSERT_STR_EQ(resp, "{\"ok\":true}");
    ASSERT_TRUE(g_set_routes_n == 2);
    ASSERT_STR_EQ(g_set_routes_last, "fd00:1::/64");
}

TEST(set_user_routes_empty_clears)
{
    char resp[256];
    call_dispatch("{\"cmd\":\"set_user_routes\",\"name\":\"alice\",\"routes\":[]}",
                  resp, sizeof(resp));
    ASSERT_STR_EQ(resp, "{\"ok\":true}");
    ASSERT_TRUE(g_set_routes_n == 0);
}

TEST(set_user_routes_bad_input)
{
    char resp[256];
    g_set_routes_n = -1;
    call_dispatch("{\"cmd\":\"set_user_routes\",\"name\":\"alice\","
                  "\"routes\":\"192.168.1.0/24\"}",
                  resp, sizeof(resp));
    ASSERT_CONTAINS(resp, "routes must be an array");
    call_dispatch("{\"cmd\":\"set_user_routes\",\"name\":\"alice\",\"routes\":[24]}",
                  resp, sizeof(resp));
    ASSERT_CONTAINS(resp, "routes must be an array");
    call_dispatch("{\"cmd\":\"set_user_routes\",\"routes\":[]}", resp, sizeof(resp));
    ASSERT_CONTAINS(resp, "name required");
    ASSERT_TRUE(g_set_routes_n == -1);
}

TEST(set_user_routes_failure)
{
    g_set_routes_rc = MQVPN_ERR_INVALID_ARG;
    char resp[256];
    call_dispatch("{\"cmd\":\"set_user_routes\",\"name\":\"alice\","
                  "\"routes\":[\"10.0.0.0/24\"]}",
                  resp, sizeof(resp));
    ASSERT_CONTAINS(resp, "set_user_routes failed");
    g_set_routes_rc = MQVPN_OK;
}

/* ── remove_user ─────────────────────────────────────────────────────────── */

TEST(remove_user_success)
{
    g_remove_user_rc = MQVPN_OK;
    char resp[256];
    call_dispatch("{\"cmd\":\"remove_user\",\"name\":\"alice\"}", resp, sizeof(resp));
    ASSERT_STR_EQ(resp, "{\"ok\":true}");
}

TEST(remove_user_missing_name)
{
    char resp[256];
    call_dispatch("{\"cmd\":\"remove_user\"}", resp, sizeof(resp));
    ASSERT_CONTAINS(resp, "\"ok\":false");
    ASSERT_CONTAINS(resp, "name required");
}

TEST(remove_user_not_found)
{
    g_remove_user_rc = MQVPN_ERR_INVALID_ARG;
    char resp[256];
    call_dispatch("{\"cmd\":\"remove_user\",\"name\":\"nobody\"}", resp, sizeof(resp));
    ASSERT_CONTAINS(resp, "\"ok\":false");
    ASSERT_CONTAINS(resp, "user not found");
    g_remove_user_rc = MQVPN_OK;
}

/* ── list_users ──────────────────────────────────────────────────────────── */

TEST(list_users_empty)
{
    g_list_users_n = 0;
    char resp[512];
    call_dispatch("{\"cmd\":\"list_users\"}", resp, sizeof(resp));
    ASSERT_CONTAINS(resp, "\"ok\":true");
    ASSERT_CONTAINS(resp, "\"users\":[]");
}

TEST(list_users_two_entries)
{
    g_list_users_n = 2;
    strncpy(g_list_users_names[0], "alice", 63);
    strncpy(g_list_users_names[1], "bob", 63);
    char resp[512];
    call_dispatch("{\"cmd\":\"list_users\"}", resp, sizeof(resp));
    ASSERT_CONTAINS(resp, "\"ok\":true");
    ASSERT_CONTAINS(resp, "\"alice\"");
    ASSERT_CONTAINS(resp, "\"bob\"");
    g_list_users_n = 0;
}

/* ── get_stats / get_status / get_build_info ─────────────────────────────── */

TEST(get_stats)
{
    g_n_clients = 3;
    g_uptime = 4242;
    char resp[2048];
    call_dispatch("{\"cmd\":\"get_stats\"}", resp, sizeof(resp));
    ASSERT_CONTAINS(resp, "\"ok\":true");
    ASSERT_CONTAINS(resp, "\"n_clients\":3");
    ASSERT_CONTAINS(resp, "\"bytes_tx\":111");
    ASSERT_CONTAINS(resp, "\"tcp_flows_total\":7");
    ASSERT_CONTAINS(resp, "\"uptime_sec\":4242");
    /* Offload counters reach the JSON from BOTH sources: udp_tx_* through
     * mqvpn_stats_t (the library issues those sends), udp_rx_* from the
     * platform's transport getter (RX offload never crosses the library ABI).
     * The get_stats body is a hand-written field-by-field snprintf, so a new
     * mqvpn_stats_t field silently reads 0 here unless it is added in both
     * places — that is exactly the failure this pins. */
    ASSERT_CONTAINS(resp, "\"udp_tx_sends\":1234");
    ASSERT_CONTAINS(resp, "\"udp_tx_datagrams\":5678");
    ASSERT_CONTAINS(resp, "\"udp_rx_receives\":61");
    ASSERT_CONTAINS(resp, "\"udp_rx_datagrams\":83");
    ASSERT_CONTAINS(resp, "\"udp_rx_drops\":29");
    g_n_clients = 0;
    g_uptime = 0;
}

/* Client mode: cs->server is NULL, so this must NOT fall through to the
 * server-mode stub above (which would read the g_n_clients/g_uptime
 * globals this test never sets) -- it has to route through
 * mqvpn_client_get_stats/get_state/uptime_seconds instead. This is the
 * live-observed regression: bytes_tx, dgram_*, and uptime_sec all read 0
 * despite a real, traffic-carrying tunnel until this branch existed. */
TEST(get_stats_client_mode_connected)
{
    memset(&g_cli_stats_tmpl, 0, sizeof(g_cli_stats_tmpl));
    g_cli_stats_tmpl.bytes_tx = 222;
    g_cli_stats_tmpl.tcp_flows_total = 9;
    g_cli_stats_tmpl.udp_tx_sends = 4321;
    g_cli_stats_tmpl.udp_tx_datagrams = 8765;
    g_cli_state = MQVPN_STATE_ESTABLISHED;
    g_cli_uptime = 1010;

    char resp[2048];
    call_dispatch_client("{\"cmd\":\"get_stats\"}", resp, sizeof(resp));
    ASSERT_CONTAINS(resp, "\"ok\":true");
    ASSERT_CONTAINS(resp, "\"n_clients\":1");
    ASSERT_CONTAINS(resp, "\"bytes_tx\":222");
    ASSERT_CONTAINS(resp, "\"tcp_flows_total\":9");
    ASSERT_CONTAINS(resp, "\"uptime_sec\":1010");
    ASSERT_CONTAINS(resp, "\"udp_tx_sends\":4321");
    ASSERT_CONTAINS(resp, "\"udp_tx_datagrams\":8765");
    /* udp_rx_* still come from the borrowed GRO counters regardless of mode */
    ASSERT_CONTAINS(resp, "\"udp_rx_receives\":61");
    ASSERT_CONTAINS(resp, "\"udp_rx_datagrams\":83");
    ASSERT_CONTAINS(resp, "\"udp_rx_drops\":29");

    g_cli_state = MQVPN_STATE_IDLE;
    g_cli_uptime = 0;
}

/* Not connected right now (IDLE/CONNECTING/etc.) -> n_clients:0, not an
 * error -- same "nobody connected" semantics a server with zero sessions
 * has, from this side's point of view. */
TEST(get_stats_client_mode_not_connected)
{
    g_cli_state = MQVPN_STATE_CONNECTING;
    char resp[2048];
    call_dispatch_client("{\"cmd\":\"get_stats\"}", resp, sizeof(resp));
    ASSERT_CONTAINS(resp, "\"ok\":true");
    ASSERT_CONTAINS(resp, "\"n_clients\":0");
    g_cli_state = MQVPN_STATE_IDLE;
}

TEST(get_status_empty)
{
    g_client_info_n = 0;
    char resp[4096];
    call_dispatch("{\"cmd\":\"get_status\"}", resp, sizeof(resp));
    ASSERT_STR_EQ(resp, "{\"ok\":true,\"n_clients\":0,\"clients\":[]}");
}

TEST(get_status_one_client_with_path)
{
    memset(&g_client_info_tmpl, 0, sizeof(g_client_info_tmpl));
    strncpy(g_client_info_tmpl.username, "alice",
            sizeof(g_client_info_tmpl.username) - 1);
    strncpy(g_client_info_tmpl.endpoint, "1.2.3.4:443",
            sizeof(g_client_info_tmpl.endpoint) - 1);
    g_client_info_tmpl.n_paths = 1;
    g_client_info_tmpl.paths[0].path_id = 7;
    g_client_info_tmpl.paths[0].state = 2; /* -> "active" */
    g_client_info_n = 1;
    memset(&g_reinject_tmpl, 0, sizeof(g_reinject_tmpl));

    char resp[8192];
    call_dispatch("{\"cmd\":\"get_status\"}", resp, sizeof(resp));
    ASSERT_CONTAINS(resp, "\"n_clients\":1");
    ASSERT_CONTAINS(resp, "\"user\":\"alice\"");
    ASSERT_CONTAINS(resp, "\"endpoint\":\"1.2.3.4:443\"");
    ASSERT_CONTAINS(resp, "\"path_id\":7");
    ASSERT_CONTAINS(resp, "\"state_label\":\"active\"");
    ASSERT_CONTAINS(resp, "\"endpoint\":\"1.2.3.4:443\",\"vpn_ip\":\"10.0.0.7\","
                          "\"vpn_ip6\":\"\",\"scheduler\":\"wlb\"");
    g_client_info_n = 0;
}

TEST(get_status_dedup_counters)
{
    memset(&g_client_info_tmpl, 0, sizeof(g_client_info_tmpl));
    strcpy(g_client_info_tmpl.username, "alice");
    g_client_info_n = 1;
    g_dedup_dropped = 12;
    g_dedup_too_old = 3;
    char resp[8192];
    call_dispatch("{\"cmd\":\"get_status\"}", resp, sizeof(resp));
    g_dedup_dropped = g_dedup_too_old = 0;
    g_client_info_n = 0;
    ASSERT_CONTAINS(resp, "\"dedup_dropped\":12");
    ASSERT_CONTAINS(resp, "\"dedup_too_old\":3");
}

/* Sched getter shorter than the client list (or failing): unknown. */
TEST(get_status_scheduler_missing)
{
    memset(&g_client_info_tmpl, 0, sizeof(g_client_info_tmpl));
    strcpy(g_client_info_tmpl.username, "alice");
    strcpy(g_client_info_tmpl.endpoint, "1.2.3.4:443");
    g_client_info_n = 1;
    for (int n = 0; n >= -1; n--) {
        g_sched_n = n;
        char resp[8192];
        call_dispatch("{\"cmd\":\"get_status\"}", resp, sizeof(resp));
        ASSERT_CONTAINS(resp, "\"scheduler\":\"unknown\"");
        ASSERT_CONTAINS(resp, "\"vpn_ip\":\"\",\"vpn_ip6\":\"\"");
    }
    g_sched_n = 1;
    g_client_info_n = 0;
}

/* Alignment semantics (a): a reinject snapshot entry whose path_id matches
 * the client-info path emits its nonzero value. */
TEST(get_status_reinject_matched_path_id)
{
    memset(&g_client_info_tmpl, 0, sizeof(g_client_info_tmpl));
    strcpy(g_client_info_tmpl.username, "alice");
    strcpy(g_client_info_tmpl.endpoint, "1.2.3.4:443");
    g_client_info_tmpl.n_paths = 1;
    g_client_info_tmpl.paths[0].path_id = 7;
    g_client_info_tmpl.paths[0].state = 2;
    g_client_info_n = 1;

    memset(&g_reinject_tmpl, 0, sizeof(g_reinject_tmpl));
    g_reinject_tmpl.n_paths = 1;
    g_reinject_tmpl.paths[0].path_id = 7;
    g_reinject_tmpl.paths[0].reinject_tx_bytes = 99999;

    char resp[8192];
    call_dispatch("{\"cmd\":\"get_status\"}", resp, sizeof(resp));
    ASSERT_CONTAINS(resp, "\"path_id\":7");
    ASSERT_CONTAINS(resp, "\"reinject_tx_bytes\":99999");
    g_client_info_n = 0;
}

/* Alignment semantics (b): a mismatched or wholly absent path_id in the
 * reinject snapshot both emit "reinject_tx_bytes":0 — the field is always
 * present so the JSON shape stays constant regardless of match. Two phases
 * pin the same constant-shape outcome from two different snapshot states. */
TEST(get_status_reinject_mismatched_path_id)
{
    memset(&g_client_info_tmpl, 0, sizeof(g_client_info_tmpl));
    strcpy(g_client_info_tmpl.username, "alice");
    strcpy(g_client_info_tmpl.endpoint, "1.2.3.4:443");
    g_client_info_tmpl.n_paths = 1;
    g_client_info_tmpl.paths[0].path_id = 7;
    g_client_info_tmpl.paths[0].state = 2;
    g_client_info_n = 1;

    /* Phase 1: reinject snapshot has an entry, but its path_id mismatches. */
    memset(&g_reinject_tmpl, 0, sizeof(g_reinject_tmpl));
    g_reinject_tmpl.n_paths = 1;
    g_reinject_tmpl.paths[0].path_id = 42; /* mismatch vs client path_id 7 */
    g_reinject_tmpl.paths[0].reinject_tx_bytes = 99999;

    char resp[8192];
    call_dispatch("{\"cmd\":\"get_status\"}", resp, sizeof(resp));
    ASSERT_CONTAINS(resp, "\"path_id\":7");
    ASSERT_CONTAINS(resp, "\"reinject_tx_bytes\":0");

    /* Phase 2: reinject snapshot has no entry at all (n_paths == 0). */
    memset(&g_reinject_tmpl, 0, sizeof(g_reinject_tmpl)); /* n_paths = 0 */

    call_dispatch("{\"cmd\":\"get_status\"}", resp, sizeof(resp));
    ASSERT_CONTAINS(resp, "\"path_id\":7");
    ASSERT_CONTAINS(resp, "\"reinject_tx_bytes\":0");
    g_client_info_n = 0;
}

/* Client mode: mqvpn_server_get_client_info(NULL, ...) always yields
 * n_clients=0/clients:[] regardless of real connection state -- this is
 * the live-observed regression (get_status reported empty on a bench
 * router mid-tunnel with real traffic flowing). Must route through
 * mqvpn_client_get_info()/get_reinject() instead. */
TEST(get_status_client_mode_not_connected)
{
    g_cli_info_rc = 0;
    char resp[4096];
    call_dispatch_client("{\"cmd\":\"get_status\"}", resp, sizeof(resp));
    ASSERT_STR_EQ(resp, "{\"ok\":true,\"n_clients\":0,\"clients\":[]}");
}

TEST(get_status_client_mode_connected_with_path)
{
    memset(&g_cli_info_tmpl, 0, sizeof(g_cli_info_tmpl));
    strncpy(g_cli_info_tmpl.username, "bob", sizeof(g_cli_info_tmpl.username) - 1);
    strncpy(g_cli_info_tmpl.endpoint, "5.6.7.8:443",
            sizeof(g_cli_info_tmpl.endpoint) - 1);
    g_cli_info_tmpl.n_paths = 1;
    g_cli_info_tmpl.paths[0].path_id = 3;
    g_cli_info_tmpl.paths[0].state = 2; /* -> "active" */
    g_cli_info_rc = 1;

    memset(&g_cli_reinject_tmpl, 0, sizeof(g_cli_reinject_tmpl));
    g_cli_reinject_tmpl.n_paths = 1;
    g_cli_reinject_tmpl.paths[0].path_id = 3;
    g_cli_reinject_tmpl.paths[0].reinject_tx_bytes = 55555;
    g_cli_reinject_rc = 1;
    g_cli_scheduler_label = "minrtt";

    char resp[8192];
    call_dispatch_client("{\"cmd\":\"get_status\"}", resp, sizeof(resp));
    ASSERT_CONTAINS(resp, "\"n_clients\":1");
    ASSERT_CONTAINS(resp, "\"user\":\"bob\"");
    ASSERT_CONTAINS(resp, "\"endpoint\":\"5.6.7.8:443\"");
    ASSERT_CONTAINS(resp, "\"path_id\":3");
    ASSERT_CONTAINS(resp, "\"state_label\":\"active\"");
    ASSERT_CONTAINS(resp, "\"reinject_tx_bytes\":55555");
    /* The client's own scheduler, never the server-side lookup (which
     * returns -1 for the NULL server in client mode -> "unknown"). */
    ASSERT_CONTAINS(resp, "\"scheduler\":\"minrtt\"");

    g_cli_info_rc = 0;
    g_cli_scheduler_label = "unknown";
    g_cli_reinject_rc = 0;
}

/* ── get_build_info ───────────────────────────────────────────────────────── */

TEST(get_build_info)
{
    char resp[512];
    call_dispatch("{\"cmd\":\"get_build_info\"}", resp, sizeof(resp));
    ASSERT_CONTAINS(resp, "\"version\":\"test\"");
    ASSERT_CONTAINS(resp, "\"scheduler\":\"none\"");
    ASSERT_CONTAINS(resp, "\"fec_enabled\":");
}

/* Client mode: mqvpn_server_scheduler_label(NULL) degrades to "unknown"
 * rather than erroring, which is exactly how this was found live -- the
 * scheduler field always read "unknown" on a client-mode router regardless
 * of its real configured scheduler (minrtt, in that case). */
TEST(get_build_info_client_mode)
{
    g_cli_scheduler_label = "minrtt";
    char resp[512];
    call_dispatch_client("{\"cmd\":\"get_build_info\"}", resp, sizeof(resp));
    ASSERT_CONTAINS(resp, "\"version\":\"test\"");
    ASSERT_CONTAINS(resp, "\"scheduler\":\"minrtt\"");
    ASSERT_CONTAINS(resp, "\"fec_enabled\":");
    g_cli_scheduler_label = "unknown";
}

/* ── get_fec_stats (per user) ────────────────────────────────────────────── */

TEST(get_fec_stats_missing_user)
{
    char resp[512];
    call_dispatch("{\"cmd\":\"get_fec_stats\"}", resp, sizeof(resp));
    ASSERT_CONTAINS(resp, "\"ok\":false");
    ASSERT_CONTAINS(resp, "user required");
}

TEST(get_fec_stats_user_not_found)
{
    g_client_fec_rc = 0;
    char resp[512];
    call_dispatch("{\"cmd\":\"get_fec_stats\",\"user\":\"ghost\"}", resp, sizeof(resp));
    ASSERT_CONTAINS(resp, "\"ok\":false");
    ASSERT_CONTAINS(resp, "user not found");
}

TEST(get_fec_stats_not_built)
{
    g_client_fec_rc = -1;
    char resp[512];
    call_dispatch("{\"cmd\":\"get_fec_stats\",\"user\":\"alice\"}", resp, sizeof(resp));
    ASSERT_CONTAINS(resp, "\"ok\":false");
    ASSERT_CONTAINS(resp, "fec not built");
}

TEST(get_fec_stats_success)
{
    memset(&g_client_fec_tmpl, 0, sizeof(g_client_fec_tmpl));
    g_client_fec_tmpl.enable_fec = 1;
    g_client_fec_tmpl.mp_state = 1;
    g_client_fec_tmpl.mp_state_label = "active_with_standby";
    g_client_fec_tmpl.fec_send_cnt = 142;
    g_client_fec_tmpl.fec_recover_cnt = 17;
    g_client_fec_rc = 1;
    char resp[1024];
    call_dispatch("{\"cmd\":\"get_fec_stats\",\"user\":\"alice\"}", resp, sizeof(resp));
    ASSERT_CONTAINS(resp, "\"user\":\"alice\"");
    ASSERT_CONTAINS(resp, "\"mp_state_label\":\"active_with_standby\"");
    ASSERT_CONTAINS(resp, "\"fec_send_cnt\":142");
    ASSERT_CONTAINS(resp, "\"fec_recover_cnt\":17");
    g_client_fec_rc = -1;
}

/* Client mode: identity is checked against mqvpn_client_get_info()'s own
 * username (there is only ever one possible "user" -- this client's own
 * upstream connection), not looked up in a server-side session table. */
TEST(get_fec_stats_client_mode_success)
{
    memset(&g_cli_info_tmpl, 0, sizeof(g_cli_info_tmpl));
    strncpy(g_cli_info_tmpl.username, "carol", sizeof(g_cli_info_tmpl.username) - 1);
    g_cli_info_rc = 1;

    memset(&g_cli_fec_tmpl, 0, sizeof(g_cli_fec_tmpl));
    g_cli_fec_tmpl.enable_fec = 1;
    g_cli_fec_tmpl.mp_state_label = "single_path";
    g_cli_fec_tmpl.fec_send_cnt = 3;
    g_cli_fec_rc = 1;

    char resp[1024];
    call_dispatch_client("{\"cmd\":\"get_fec_stats\",\"user\":\"carol\"}", resp,
                         sizeof(resp));
    ASSERT_CONTAINS(resp, "\"user\":\"carol\"");
    ASSERT_CONTAINS(resp, "\"mp_state_label\":\"single_path\"");
    ASSERT_CONTAINS(resp, "\"fec_send_cnt\":3");

    g_cli_info_rc = 0;
    g_cli_fec_rc = -1;
}

TEST(get_fec_stats_client_mode_wrong_username)
{
    memset(&g_cli_info_tmpl, 0, sizeof(g_cli_info_tmpl));
    strncpy(g_cli_info_tmpl.username, "carol", sizeof(g_cli_info_tmpl.username) - 1);
    g_cli_info_rc = 1;
    g_cli_fec_rc = 1; /* would succeed if reached -- must not be */

    char resp[512];
    call_dispatch_client("{\"cmd\":\"get_fec_stats\",\"user\":\"mallory\"}", resp,
                         sizeof(resp));
    ASSERT_CONTAINS(resp, "\"ok\":false");
    ASSERT_CONTAINS(resp, "user not found");

    g_cli_info_rc = 0;
    g_cli_fec_rc = -1;
}

TEST(get_all_fec_stats_client_mode_one_entry)
{
    memset(&g_cli_info_tmpl, 0, sizeof(g_cli_info_tmpl));
    strncpy(g_cli_info_tmpl.username, "dave", sizeof(g_cli_info_tmpl.username) - 1);
    g_cli_info_rc = 1;

    memset(&g_cli_fec_tmpl, 0, sizeof(g_cli_fec_tmpl));
    g_cli_fec_tmpl.enable_fec = 1;
    g_cli_fec_tmpl.mp_state_label = "active_only";
    g_cli_fec_rc = 1;

    char resp[1024];
    call_dispatch_client("{\"cmd\":\"get_all_fec_stats\"}", resp, sizeof(resp));
    ASSERT_CONTAINS(resp, "\"n_clients\":1");
    ASSERT_CONTAINS(resp, "\"user\":\"dave\"");
    ASSERT_CONTAINS(resp, "\"mp_state_label\":\"active_only\"");

    g_cli_info_rc = 0;
    g_cli_fec_rc = -1;
}

TEST(get_all_fec_stats_client_mode_not_connected)
{
    g_cli_fec_rc = 0; /* FEC built, but not connected right now */
    char resp[512];
    call_dispatch_client("{\"cmd\":\"get_all_fec_stats\"}", resp, sizeof(resp));
    ASSERT_STR_EQ(resp, "{\"ok\":true,\"n_clients\":0,\"clients\":[]}");
    g_cli_fec_rc = -1;
}

TEST(get_all_fec_stats_client_mode_not_built)
{
    g_cli_fec_rc = -1;
    char resp[512];
    call_dispatch_client("{\"cmd\":\"get_all_fec_stats\"}", resp, sizeof(resp));
    ASSERT_STR_EQ(resp, "{\"ok\":false,\"error\":\"fec not built\"}");
}

/* ── get_reorder_stats ───────────────────────────────────────────────────── */

TEST(get_reorder_stats)
{
    g_reorder_rc = 0;
    char resp[2048];
    call_dispatch("{\"cmd\":\"get_reorder_stats\"}", resp, sizeof(resp));
    ASSERT_CONTAINS(resp, "\"reorder\":{");
    ASSERT_CONTAINS(resp, "\"delivered_count\":55");
    ASSERT_CONTAINS(resp, "\"too_far_ahead_drop_count\":0"); /* kept for old readers */
    ASSERT_CONTAINS(resp, "\"gap_overflow_count\":3");
    ASSERT_CONTAINS(resp, "\"window_slide_count\":77");
    ASSERT_CONTAINS(resp, "\"added_latency_p99_ms\":");
}

TEST(get_reorder_stats_internal_error)
{
    /* Failure-branch parity with get_fec_stats / get_all_fec_stats: a negative
     * getter return must surface {"error":"internal error"}, not a malformed
     * or half-built reorder object. */
    g_reorder_rc = -1;
    char resp[512];
    call_dispatch("{\"cmd\":\"get_reorder_stats\"}", resp, sizeof(resp));
    ASSERT_CONTAINS(resp, "\"ok\":false");
    ASSERT_CONTAINS(resp, "internal error");
    g_reorder_rc = 0;
}

/* Regression test for the original bug report: on a client-mode router,
 * get_reorder_stats unconditionally called mqvpn_server_get_reorder_stats
 * (cs->server), which is NULL by design in client mode
 * (platform_linux.c's client-mode ctrl_socket_create call passes NULL for
 * server, non-NULL for cli_ctx) -- so every client-mode get_reorder_stats
 * request failed with {"ok":false,"error":"internal error"}, live-confirmed
 * on an OpenMPTCProuter bench (mqvpn 0.16.0) despite the tunnel being up
 * and passing real traffic. mqvpn_client_get_reorder_stats() already
 * existed (wired into the Android/iOS bridges) but was never connected to
 * the Linux control socket -- this pins the fix. */
TEST(get_reorder_stats_client_mode)
{
    memset(&g_cli_reorder_tmpl, 0, sizeof(g_cli_reorder_tmpl));
    g_cli_reorder_tmpl.delivered_count = 77;
    g_cli_reorder_rc = 0;

    char resp[2048];
    call_dispatch_client("{\"cmd\":\"get_reorder_stats\"}", resp, sizeof(resp));
    ASSERT_CONTAINS(resp, "\"ok\":true");
    ASSERT_CONTAINS(resp, "\"reorder\":{");
    ASSERT_CONTAINS(resp, "\"delivered_count\":77");
}

TEST(get_reorder_stats_client_mode_internal_error)
{
    g_cli_reorder_rc = -1;
    char resp[512];
    call_dispatch_client("{\"cmd\":\"get_reorder_stats\"}", resp, sizeof(resp));
    ASSERT_CONTAINS(resp, "\"ok\":false");
    ASSERT_CONTAINS(resp, "internal error");
    g_cli_reorder_rc = 0;
}

/* ── path commands (client mode only) ───────────────────────────────────── */

TEST(add_path_success)
{
    g_add_path_rc = 0;
    char resp[256];
    call_dispatch_client("{\"cmd\":\"add_path\",\"iface\":\"eth0\"}", resp, sizeof(resp));
    ASSERT_STR_EQ(resp, "{\"ok\":true}");
}

TEST(add_path_server_mode_rejected)
{
    char resp[256];
    call_dispatch("{\"cmd\":\"add_path\",\"iface\":\"eth0\"}", resp, sizeof(resp));
    ASSERT_CONTAINS(resp, "\"ok\":false");
    ASSERT_CONTAINS(resp, "not supported in server mode");
}

TEST(add_path_missing_iface)
{
    char resp[256];
    call_dispatch_client("{\"cmd\":\"add_path\"}", resp, sizeof(resp));
    ASSERT_CONTAINS(resp, "\"ok\":false");
    ASSERT_CONTAINS(resp, "iface required");
}

TEST(add_path_platform_failure)
{
    g_add_path_rc = -1;
    char resp[256];
    call_dispatch_client("{\"cmd\":\"add_path\",\"iface\":\"eth0\"}", resp, sizeof(resp));
    ASSERT_CONTAINS(resp, "\"ok\":false");
    ASSERT_CONTAINS(resp, "add_path failed");
    g_add_path_rc = 0;
}

TEST(remove_path_success)
{
    g_remove_path_rc = 0;
    char resp[256];
    call_dispatch_client("{\"cmd\":\"remove_path\",\"iface\":\"eth0\"}", resp,
                         sizeof(resp));
    ASSERT_STR_EQ(resp, "{\"ok\":true}");
}

TEST(remove_path_server_mode_rejected)
{
    char resp[256];
    call_dispatch("{\"cmd\":\"remove_path\",\"iface\":\"eth0\"}", resp, sizeof(resp));
    ASSERT_CONTAINS(resp, "\"ok\":false");
    ASSERT_CONTAINS(resp, "not supported in server mode");
}

TEST(remove_path_missing_iface)
{
    char resp[256];
    call_dispatch_client("{\"cmd\":\"remove_path\"}", resp, sizeof(resp));
    ASSERT_CONTAINS(resp, "\"ok\":false");
    ASSERT_CONTAINS(resp, "iface required");
}

TEST(set_path_weight_success)
{
    g_set_path_weight_rc = 0;
    char resp[256];
    call_dispatch_client("{\"cmd\":\"set_path_weight\",\"iface\":\"eth0\",\"weight\":3}",
                         resp, sizeof(resp));
    ASSERT_STR_EQ(resp, "{\"ok\":true}");
}

TEST(set_path_weight_out_of_range)
{
    char resp[256];
    call_dispatch_client(
        "{\"cmd\":\"set_path_weight\",\"iface\":\"eth0\",\"weight\":99999}", resp,
        sizeof(resp));
    ASSERT_CONTAINS(resp, "\"ok\":false");
    ASSERT_CONTAINS(resp, "weight must be 0-65535");
}

TEST(set_path_weight_missing_weight)
{
    char resp[256];
    call_dispatch_client("{\"cmd\":\"set_path_weight\",\"iface\":\"eth0\"}", resp,
                         sizeof(resp));
    ASSERT_CONTAINS(resp, "\"ok\":false");
    ASSERT_CONTAINS(resp, "weight required");
}

TEST(set_path_dscp_mask_success)
{
    g_set_path_dscp_mask_rc = 0;
    char resp[256];
    call_dispatch_client(
        "{\"cmd\":\"set_path_dscp_mask\",\"iface\":\"eth0\",\"dscp_mask\":3}", resp,
        sizeof(resp));
    ASSERT_STR_EQ(resp, "{\"ok\":true}");
}

TEST(set_path_dscp_mask_hex)
{
    g_set_path_dscp_mask_rc = 0;
    char resp[256];
    /* 0x400000000000 == 1ULL << 46 (EF), built via MQVPN_DSCP_BIT(46).
     * Unquoted: a bare 0x token is the documented extension (dispatch
     * reads numbers as raw text with yyjson's extended-number syntax). */
    call_dispatch_client("{\"cmd\":\"set_path_dscp_mask\",\"iface\":\"eth0\",\"dscp_"
                         "mask\":0x400000000000}",
                         resp, sizeof(resp));
    ASSERT_STR_EQ(resp, "{\"ok\":true}");
}

TEST(set_path_dscp_mask_platform_failure)
{
    g_set_path_dscp_mask_rc = -1;
    char resp[256];
    call_dispatch_client(
        "{\"cmd\":\"set_path_dscp_mask\",\"iface\":\"eth0\",\"dscp_mask\":3}", resp,
        sizeof(resp));
    ASSERT_CONTAINS(resp, "\"ok\":false");
    ASSERT_CONTAINS(resp, "path not found");
    g_set_path_dscp_mask_rc = 0;
}

TEST(set_path_dscp_mask_missing_mask)
{
    char resp[256];
    call_dispatch_client("{\"cmd\":\"set_path_dscp_mask\",\"iface\":\"eth0\"}", resp,
                         sizeof(resp));
    ASSERT_CONTAINS(resp, "\"ok\":false");
    ASSERT_CONTAINS(resp, "dscp_mask required");
}

TEST(set_path_dscp_mask_missing_iface)
{
    char resp[256];
    call_dispatch_client("{\"cmd\":\"set_path_dscp_mask\",\"dscp_mask\":3}", resp,
                         sizeof(resp));
    ASSERT_CONTAINS(resp, "\"ok\":false");
    ASSERT_CONTAINS(resp, "iface required");
}

/* ── set_path_weight / set_path_dscp_mask, SERVER mode ──
 * Keyed by user + path_id instead of iface (control_socket.c doc comment
 * explains why a server has no local-interface concept for a path). */

TEST(set_path_weight_server_success)
{
    g_srv_set_weight_rc = MQVPN_OK;
    char resp[256];
    call_dispatch(
        "{\"cmd\":\"set_path_weight\",\"user\":\"alice\",\"path_id\":2,\"weight\":10}",
        resp, sizeof(resp));
    ASSERT_STR_EQ(resp, "{\"ok\":true}");
    ASSERT_STR_EQ(g_srv_set_weight_user, "alice");
    if (g_srv_set_weight_path_id != 2 || g_srv_set_weight_weight != 10) {
        printf("FAIL\n    captured path_id/weight mismatch: %" PRIu64 "/%u\n",
               g_srv_set_weight_path_id, g_srv_set_weight_weight);
        exit(1);
    }
}

TEST(set_path_weight_server_user_not_found)
{
    g_srv_set_weight_rc = MQVPN_ERR_INVALID_ARG;
    char resp[256];
    call_dispatch(
        "{\"cmd\":\"set_path_weight\",\"user\":\"nobody\",\"path_id\":0,\"weight\":1}",
        resp, sizeof(resp));
    ASSERT_CONTAINS(resp, "\"ok\":false");
    ASSERT_CONTAINS(resp, "user not found");
    g_srv_set_weight_rc = MQVPN_OK;
}

TEST(set_path_weight_server_path_not_found)
{
    g_srv_set_weight_rc = MQVPN_ERR_ENGINE;
    char resp[256];
    call_dispatch(
        "{\"cmd\":\"set_path_weight\",\"user\":\"alice\",\"path_id\":99,\"weight\":1}",
        resp, sizeof(resp));
    ASSERT_CONTAINS(resp, "\"ok\":false");
    ASSERT_CONTAINS(resp, "path not found");
    g_srv_set_weight_rc = MQVPN_OK;
}

TEST(set_path_weight_server_missing_user)
{
    char resp[256];
    call_dispatch("{\"cmd\":\"set_path_weight\",\"path_id\":0,\"weight\":1}", resp,
                  sizeof(resp));
    ASSERT_CONTAINS(resp, "\"ok\":false");
    ASSERT_CONTAINS(resp, "user required");
}

TEST(set_path_weight_server_missing_path_id)
{
    char resp[256];
    call_dispatch("{\"cmd\":\"set_path_weight\",\"user\":\"alice\",\"weight\":1}", resp,
                  sizeof(resp));
    ASSERT_CONTAINS(resp, "\"ok\":false");
    ASSERT_CONTAINS(resp, "iface or path_id required");
}

TEST(set_path_weight_server_by_iface_success)
{
    g_srv_set_weight_iface_rc = MQVPN_OK;
    char resp[256];
    call_dispatch("{\"cmd\":\"set_path_weight\",\"user\":\"alice\",\"iface\":\"wlan0\","
                  "\"weight\":10}",
                  resp, sizeof(resp));
    ASSERT_STR_EQ(resp, "{\"ok\":true}");
    ASSERT_STR_EQ(g_srv_set_weight_iface_user, "alice");
    ASSERT_STR_EQ(g_srv_set_weight_iface_iface, "wlan0");
    if (g_srv_set_weight_iface_weight != 10) {
        printf("FAIL\n    captured weight mismatch: %u\n", g_srv_set_weight_iface_weight);
        exit(1);
    }
}

TEST(set_path_weight_server_iface_takes_priority_over_path_id)
{
    /* Both given: iface wins, per the doc comment. */
    g_srv_set_weight_iface_rc = MQVPN_OK;
    g_srv_set_weight_rc = MQVPN_OK;
    g_srv_set_weight_path_id = 999; /* pre-dirty: must NOT be touched */
    char resp[256];
    call_dispatch("{\"cmd\":\"set_path_weight\",\"user\":\"alice\",\"iface\":\"wlan0\","
                  "\"path_id\":2,\"weight\":10}",
                  resp, sizeof(resp));
    ASSERT_STR_EQ(resp, "{\"ok\":true}");
    ASSERT_STR_EQ(g_srv_set_weight_iface_iface, "wlan0");
    if (g_srv_set_weight_path_id != 999) {
        printf("FAIL\n    path_id-keyed setter was called; iface should have taken "
               "priority\n");
        exit(1);
    }
}

TEST(set_path_weight_server_by_iface_user_not_found)
{
    g_srv_set_weight_iface_rc = MQVPN_ERR_INVALID_ARG;
    char resp[256];
    call_dispatch("{\"cmd\":\"set_path_weight\",\"user\":\"nobody\",\"iface\":\"wlan0\","
                  "\"weight\":1}",
                  resp, sizeof(resp));
    ASSERT_CONTAINS(resp, "\"ok\":false");
    ASSERT_CONTAINS(resp, "user not found");
    g_srv_set_weight_iface_rc = MQVPN_OK;
}

TEST(set_path_dscp_mask_server_success)
{
    g_srv_set_dscp_mask_rc = MQVPN_OK;
    char resp[256];
    call_dispatch("{\"cmd\":\"set_path_dscp_mask\",\"user\":\"alice\",\"path_id\":2,"
                  "\"dscp_mask\":0x400000000000}",
                  resp, sizeof(resp));
    ASSERT_STR_EQ(resp, "{\"ok\":true}");
    ASSERT_STR_EQ(g_srv_set_dscp_mask_user, "alice");
    if (g_srv_set_dscp_mask_path_id != 2 || g_srv_set_dscp_mask_mask != (1ULL << 46)) {
        printf("FAIL\n    captured path_id/mask mismatch: %" PRIu64 "/%" PRIu64 "\n",
               g_srv_set_dscp_mask_path_id, g_srv_set_dscp_mask_mask);
        exit(1);
    }
}

TEST(set_path_dscp_mask_server_user_not_found)
{
    g_srv_set_dscp_mask_rc = MQVPN_ERR_INVALID_ARG;
    char resp[256];
    call_dispatch("{\"cmd\":\"set_path_dscp_mask\",\"user\":\"nobody\",\"path_id\":0,"
                  "\"dscp_mask\":0}",
                  resp, sizeof(resp));
    ASSERT_CONTAINS(resp, "\"ok\":false");
    ASSERT_CONTAINS(resp, "user not found");
    g_srv_set_dscp_mask_rc = MQVPN_OK;
}

TEST(set_path_dscp_mask_server_path_not_found)
{
    g_srv_set_dscp_mask_rc = MQVPN_ERR_ENGINE;
    char resp[256];
    call_dispatch("{\"cmd\":\"set_path_dscp_mask\",\"user\":\"alice\",\"path_id\":99,"
                  "\"dscp_mask\":0}",
                  resp, sizeof(resp));
    ASSERT_CONTAINS(resp, "\"ok\":false");
    ASSERT_CONTAINS(resp, "path not found");
    g_srv_set_dscp_mask_rc = MQVPN_OK;
}

TEST(set_path_dscp_mask_server_missing_user)
{
    char resp[256];
    call_dispatch("{\"cmd\":\"set_path_dscp_mask\",\"path_id\":0,\"dscp_mask\":0}", resp,
                  sizeof(resp));
    ASSERT_CONTAINS(resp, "\"ok\":false");
    ASSERT_CONTAINS(resp, "user required");
}

TEST(set_path_dscp_mask_server_missing_path_id)
{
    char resp[256];
    call_dispatch("{\"cmd\":\"set_path_dscp_mask\",\"user\":\"alice\",\"dscp_mask\":0}",
                  resp, sizeof(resp));
    ASSERT_CONTAINS(resp, "\"ok\":false");
    ASSERT_CONTAINS(resp, "iface or path_id required");
}

TEST(set_path_dscp_mask_server_by_iface_success)
{
    g_srv_set_dscp_mask_iface_rc = MQVPN_OK;
    char resp[256];
    call_dispatch(
        "{\"cmd\":\"set_path_dscp_mask\",\"user\":\"alice\",\"iface\":\"wlan0\","
        "\"dscp_mask\":0x400000000000}",
        resp, sizeof(resp));
    ASSERT_STR_EQ(resp, "{\"ok\":true}");
    ASSERT_STR_EQ(g_srv_set_dscp_mask_iface_user, "alice");
    ASSERT_STR_EQ(g_srv_set_dscp_mask_iface_iface, "wlan0");
    if (g_srv_set_dscp_mask_iface_mask != (1ULL << 46)) {
        printf("FAIL\n    captured mask mismatch: %" PRIu64 "\n",
               g_srv_set_dscp_mask_iface_mask);
        exit(1);
    }
}

TEST(set_path_dscp_mask_server_iface_takes_priority_over_path_id)
{
    g_srv_set_dscp_mask_iface_rc = MQVPN_OK;
    g_srv_set_dscp_mask_rc = MQVPN_OK;
    g_srv_set_dscp_mask_path_id = 999; /* pre-dirty: must NOT be touched */
    char resp[256];
    call_dispatch(
        "{\"cmd\":\"set_path_dscp_mask\",\"user\":\"alice\",\"iface\":\"wlan0\","
        "\"path_id\":2,\"dscp_mask\":3}",
        resp, sizeof(resp));
    ASSERT_STR_EQ(resp, "{\"ok\":true}");
    ASSERT_STR_EQ(g_srv_set_dscp_mask_iface_iface, "wlan0");
    if (g_srv_set_dscp_mask_path_id != 999) {
        printf("FAIL\n    path_id-keyed setter was called; iface should have taken "
               "priority\n");
        exit(1);
    }
}

TEST(set_path_dscp_mask_server_by_iface_user_not_found)
{
    g_srv_set_dscp_mask_iface_rc = MQVPN_ERR_INVALID_ARG;
    char resp[256];
    call_dispatch(
        "{\"cmd\":\"set_path_dscp_mask\",\"user\":\"nobody\",\"iface\":\"wlan0\","
        "\"dscp_mask\":0}",
        resp, sizeof(resp));
    ASSERT_CONTAINS(resp, "\"ok\":false");
    ASSERT_CONTAINS(resp, "user not found");
    g_srv_set_dscp_mask_iface_rc = MQVPN_OK;
}

TEST(list_paths_empty)
{
    g_list_paths_n = 0;
    char resp[512];
    call_dispatch_client("{\"cmd\":\"list_paths\"}", resp, sizeof(resp));
    ASSERT_CONTAINS(resp, "\"ok\":true");
    ASSERT_CONTAINS(resp, "\"paths\":[]");
}

TEST(list_paths_two_entries)
{
    g_list_paths_n = 2;
    strncpy(g_list_paths_names[0], "eth0", IFNAMSIZ - 1);
    strncpy(g_list_paths_names[1], "wlan0", IFNAMSIZ - 1);
    char resp[512];
    call_dispatch_client("{\"cmd\":\"list_paths\"}", resp, sizeof(resp));
    ASSERT_CONTAINS(resp, "\"ok\":true");
    ASSERT_CONTAINS(resp, "\"eth0\"");
    ASSERT_CONTAINS(resp, "\"wlan0\"");
    g_list_paths_n = 0;
}

TEST(list_paths_server_mode_rejected)
{
    char resp[256];
    call_dispatch("{\"cmd\":\"list_paths\"}", resp, sizeof(resp));
    ASSERT_CONTAINS(resp, "\"ok\":false");
    ASSERT_CONTAINS(resp, "not supported in server mode");
}

/* ── Strict numeric arguments ────────────────────────────────────────────── */

TEST(set_path_weight_rejects_non_numbers)
{
    const char *bad[] = {
        "{\"cmd\":\"set_path_weight\",\"iface\":\"eth0\",\"weight\":\"3\"}",
        "{\"cmd\":\"set_path_weight\",\"iface\":\"eth0\",\"weight\":-1}",
        "{\"cmd\":\"set_path_weight\",\"iface\":\"eth0\",\"weight\":+3}",
        "{\"cmd\":\"set_path_weight\",\"iface\":\"eth0\",\"weight\":0x3}",
        "{\"cmd\":\"set_path_weight\",\"iface\":\"eth0\",\"weight\":1.5}",
        "{\"cmd\":\"set_path_weight\",\"iface\":\"eth0\",\"weight\":3e0}",
        "{\"cmd\":\"set_path_weight\",\"iface\":\"eth0\",\"weight\":true}",
        ("{\"cmd\":\"set_path_weight\",\"iface\":\"eth0\",\"weight\":"
         "99999999999999999999}"),
    };
    for (size_t i = 0; i < sizeof(bad) / sizeof(bad[0]); i++) {
        char resp[256];
        call_dispatch_client(bad[i], resp, sizeof(resp));
        ASSERT_CONTAINS(resp, "weight must be 0-65535");
    }
    /* Not JSON: the request itself is refused. */
    char resp[256];
    call_dispatch_client(
        "{\"cmd\":\"set_path_weight\",\"iface\":\"eth0\",\"weight\":3abc}", resp,
        sizeof(resp));
    ASSERT_STR_EQ(resp, "{\"ok\":false,\"error\":\"missing cmd\"}");
}

TEST(set_path_dscp_mask_rejects_non_numbers)
{
    const char *bad[] = {
        "{\"cmd\":\"set_path_dscp_mask\",\"iface\":\"eth0\",\"dscp_mask\":\"3\"}",
        "{\"cmd\":\"set_path_dscp_mask\",\"iface\":\"eth0\",\"dscp_mask\":-1}",
        "{\"cmd\":\"set_path_dscp_mask\",\"iface\":\"eth0\",\"dscp_mask\":+3}",
        "{\"cmd\":\"set_path_dscp_mask\",\"iface\":\"eth0\",\"dscp_mask\":1.5}",
        ("{\"cmd\":\"set_path_dscp_mask\",\"iface\":\"eth0\",\"dscp_mask\":"
         "0x10000000000000000}"),
    };
    for (size_t i = 0; i < sizeof(bad) / sizeof(bad[0]); i++) {
        char resp[256];
        call_dispatch_client(bad[i], resp, sizeof(resp));
        ASSERT_CONTAINS(resp, "\"ok\":false");
        ASSERT_CONTAINS(resp, "dscp_mask must be a non-negative integer");
    }
    /* Not JSON (nor the 0x extension): the request itself is refused. */
    const char *not_json[] = {
        "{\"cmd\":\"set_path_dscp_mask\",\"iface\":\"eth0\",\"dscp_mask\":7x}",
        "{\"cmd\":\"set_path_dscp_mask\",\"iface\":\"eth0\",\"dscp_mask\":0x}",
        "{\"cmd\":\"set_path_dscp_mask\",\"iface\":\"eth0\",\"dscp_mask\":0x1g}",
    };
    for (size_t i = 0; i < sizeof(not_json) / sizeof(not_json[0]); i++) {
        char resp[256];
        call_dispatch_client(not_json[i], resp, sizeof(resp));
        ASSERT_STR_EQ(resp, "{\"ok\":false,\"error\":\"missing cmd\"}");
    }
}

/* ── add_user atomicity ──────────────────────────────────────────────────── */

/* A new user is never created then removed: the removal would disconnect a
 * shared-key session already using the name (x-user). */
TEST(add_user_new_user_not_created_on_bad_fixed_ip)
{
    g_add_user_rc = MQVPN_OK;
    g_fixed_ip_avail_rc = MQVPN_ERR_POOL_FULL;
    g_list_users_n = 0;
    g_add_user_calls = 0;
    g_remove_user_calls = 0;
    g_set_fixed_ip_calls = 0;
    char resp[256];
    call_dispatch("{\"cmd\":\"add_user\",\"name\":\"dave\",\"key\":\"k\","
                  "\"fixed_ip\":\"10.0.0.99\"}",
                  resp, sizeof(resp));
    ASSERT_CONTAINS(resp, "fixed_ip invalid");
    if (g_add_user_calls != 0 || g_remove_user_calls != 0 || g_set_fixed_ip_calls != 0) {
        printf("FAIL\n    new user created or removed despite a refused fixed_ip\n");
        exit(1);
    }
    g_fixed_ip_avail_rc = MQVPN_OK;
}

/* An empty key is refused before anything changes, the fixed IP included. */
TEST(add_user_empty_key_changes_nothing)
{
    g_list_users_n = 1;
    snprintf(g_list_users_names[0], sizeof(g_list_users_names[0]), "alice");
    g_add_user_calls = 0;
    g_set_fixed_ip_calls = 0;
    char resp[256];
    call_dispatch("{\"cmd\":\"add_user\",\"name\":\"alice\",\"key\":\"\","
                  "\"fixed_ip\":\"10.0.0.9\"}",
                  resp, sizeof(resp));
    ASSERT_STR_EQ(resp, "{\"ok\":false,\"error\":\"name and key required\"}");
    if (g_add_user_calls != 0 || g_set_fixed_ip_calls != 0) {
        printf("FAIL\n    empty key still changed the user\n");
        exit(1);
    }
    g_list_users_n = 0;
}

TEST(add_user_existing_user_untouched_on_bad_fixed_ip)
{
    g_add_user_rc = MQVPN_OK;
    g_set_fixed_ip_rc = MQVPN_ERR_INVALID_ARG;
    g_list_users_n = 1;
    snprintf(g_list_users_names[0], sizeof(g_list_users_names[0]), "erin");
    g_add_user_calls = 0;
    g_remove_user_calls = 0;
    char resp[256];
    call_dispatch("{\"cmd\":\"add_user\",\"name\":\"erin\",\"key\":\"newkey\","
                  "\"fixed_ip\":\"10.0.0.99\"}",
                  resp, sizeof(resp));
    ASSERT_CONTAINS(resp, "fixed_ip invalid");
    if (g_add_user_calls != 0 || g_remove_user_calls != 0) {
        printf("FAIL\n    existing user's key changed or user removed\n");
        exit(1);
    }
    g_list_users_n = 0;
    g_set_fixed_ip_rc = MQVPN_OK;
}

TEST(add_user_rejects_overlong_key)
{
    char req[600];
    char key[300];
    memset(key, 'k', sizeof(key) - 1);
    key[sizeof(key) - 1] = '\0';
    snprintf(req, sizeof(req), "{\"cmd\":\"add_user\",\"name\":\"a\",\"key\":\"%s\"}",
             key);
    g_add_user_calls = 0;
    char resp[256];
    call_dispatch(req, resp, sizeof(resp));
    ASSERT_CONTAINS(resp, "name and key required");
    if (g_add_user_calls != 0) {
        printf("FAIL\n    over-long key was stored shortened\n");
        exit(1);
    }
}

/* ── Top-level-only key lookup and escaping ──────────────────────────────── */

TEST(nested_cmd_is_not_a_command)
{
    char resp[256];
    call_dispatch("{\"x\":{\"cmd\":\"add_user\",\"name\":\"a\",\"key\":\"b\"}}", resp,
                  sizeof(resp));
    ASSERT_CONTAINS(resp, "missing cmd");
}

TEST(overlong_cmd_is_unknown)
{
    char resp[256];
    call_dispatch("{\"cmd\":\"get_status_with_a_very_long_suffix_appended\"}", resp,
                  sizeof(resp));
    ASSERT_CONTAINS(resp, "unknown cmd");
}

TEST(client_get_status_escapes_username)
{
    g_cli_info_rc = 1;
    memset(&g_cli_info_tmpl, 0, sizeof(g_cli_info_tmpl));
    snprintf(g_cli_info_tmpl.username, sizeof(g_cli_info_tmpl.username), "a\"b\\c\n");
    char resp[4096];
    call_dispatch_client("{\"cmd\":\"get_status\"}", resp, sizeof(resp));
    ASSERT_CONTAINS(resp, "\"user\":\"a\\\"b\\\\c\\n\"");
    g_cli_info_rc = 0;
}

/* ── Ported from upstream: request decoding ────────────────────────────── */

/* A request whose first JSON value is not a complete object with a top-level
 * string "cmd" gets "missing cmd": truncated documents (incl. the EOF-closed
 * {"cmd":"add_user" of e2e D5a), a non-object root, a cmd only in a nested
 * object, a non-string cmd, and empty input. */
TEST(missing_cmd_variants)
{
    static const char *reqs[] = {
        "{\"cmd\":",     "{\"cmd\":\"add_user\"",
        "[1]",           "{\"x\":{\"cmd\":\"get_stats\"}}",
        "{\"cmd\":123}", "",
        "  \n",
    };
    for (size_t i = 0; i < sizeof(reqs) / sizeof(reqs[0]); i++) {
        char resp[256];
        call_dispatch(reqs[i], resp, sizeof(resp));
        ASSERT_STR_EQ(resp, "{\"ok\":false,\"error\":\"missing cmd\"}");
    }
}

TEST(duplicate_cmd_first_wins)
{
    char resp[4096];
    call_dispatch("{\"cmd\":\"get_stats\",\"cmd\":\"list_users\"}", resp, sizeof(resp));
    ASSERT_CONTAINS(resp, "\"bytes_tx\":111");
}

/* Bytes after the first complete object (same read as the request) are
 * ignored, matching the brace framing in ctrl_on_read(). */
TEST(trailing_bytes_ignored)
{
    char resp[4096];
    call_dispatch("{\"cmd\":\"get_stats\"} junk", resp, sizeof(resp));
    ASSERT_CONTAINS(resp, "\"bytes_tx\":111");
    call_dispatch("{\"cmd\":\"get_stats\"}\n", resp, sizeof(resp));
    ASSERT_CONTAINS(resp, "\"bytes_tx\":111");
}

TEST(escaped_cmd_decoded)
{
    char resp[4096];
    call_dispatch("{\"cmd\":\"get\\u005fstats\"}", resp, sizeof(resp));
    ASSERT_CONTAINS(resp, "\"bytes_tx\":111");
}

TEST(add_user_name_decoded_and_bounded)
{
    g_add_user_rc = MQVPN_OK;
    char resp[256];
    call_dispatch("{\"cmd\":\"add_user\",\"name\":\"a}b\\\"c\",\"key\":\"k\"}", resp,
                  sizeof(resp));
    ASSERT_STR_EQ(resp, "{\"ok\":true}");
    ASSERT_STR_EQ(g_last_add_name, "a}b\"c");

    char name[65];
    char req[256];
    memset(name, 'n', 63);
    name[63] = '\0';
    snprintf(req, sizeof(req), "{\"cmd\":\"add_user\",\"name\":\"%s\",\"key\":\"k\"}",
             name);
    call_dispatch(req, resp, sizeof(resp));
    ASSERT_STR_EQ(resp, "{\"ok\":true}");
    ASSERT_STR_EQ(g_last_add_name, name);

    name[63] = 'n';
    name[64] = '\0';
    snprintf(req, sizeof(req), "{\"cmd\":\"add_user\",\"name\":\"%s\",\"key\":\"k\"}",
             name);
    g_last_add_name[0] = '\0';
    call_dispatch(req, resp, sizeof(resp));
    ASSERT_STR_EQ(resp, "{\"ok\":false,\"error\":\"name exceeds 63 bytes\"}");
    ASSERT_STR_EQ(g_last_add_name, "");

    /* The limit counts decoded UTF-8 bytes, not JSON escape characters. */
    name[61] = '\0';
    snprintf(req, sizeof(req),
             "{\"cmd\":\"add_user\",\"name\":\"%s\\u00e9\",\"key\":\"k\"}", name);
    call_dispatch(req, resp, sizeof(resp));
    ASSERT_STR_EQ(resp, "{\"ok\":true}");
    if (strlen(g_last_add_name) != 63) {
        printf("FAIL\n    decoded name is %zu bytes, want 63\n", strlen(g_last_add_name));
        exit(1);
    }
    name[61] = 'n';
    name[62] = '\0';
    snprintf(req, sizeof(req),
             "{\"cmd\":\"add_user\",\"name\":\"%s\\u00e9\",\"key\":\"k\"}", name);
    g_last_add_name[0] = '\0';
    call_dispatch(req, resp, sizeof(resp));
    ASSERT_STR_EQ(resp, "{\"ok\":false,\"error\":\"name exceeds 63 bytes\"}");
    ASSERT_STR_EQ(g_last_add_name, "");
}

TEST(user_lookup_name_length)
{
    char name[65], req[160], resp[1024];
    memset(name, 'n', 64);
    name[64] = '\0';
    g_remove_user_rc = MQVPN_OK;
    g_client_fec_rc = 1;
    memset(&g_client_fec_tmpl, 0, sizeof(g_client_fec_tmpl));
    snprintf(req, sizeof(req), "{\"cmd\":\"remove_user\",\"name\":\"%s\"}", name);
    call_dispatch(req, resp, sizeof(resp));
    ASSERT_STR_EQ(resp, "{\"ok\":false,\"error\":\"name exceeds 63 bytes\"}");
    snprintf(req, sizeof(req), "{\"cmd\":\"get_fec_stats\",\"user\":\"%s\"}", name);
    call_dispatch(req, resp, sizeof(resp));
    ASSERT_STR_EQ(resp, "{\"ok\":false,\"error\":\"name exceeds 63 bytes\"}");

    name[63] = '\0';
    snprintf(req, sizeof(req), "{\"cmd\":\"remove_user\",\"name\":\"%s\"}", name);
    call_dispatch(req, resp, sizeof(resp));
    ASSERT_STR_EQ(resp, "{\"ok\":true}");
    snprintf(req, sizeof(req), "{\"cmd\":\"get_fec_stats\",\"user\":\"%s\"}", name);
    call_dispatch(req, resp, sizeof(resp));
    ASSERT_CONTAINS(resp, "\"ok\":true");
    ASSERT_CONTAINS(resp, name);
    g_client_fec_rc = -1;
}

/* ── Ported from upstream: response encoding ───────────────────────────── */

/* resp as one JSON document (invalid UTF-8 accepted: the server passes name
 * bytes through), or NULL. Free with yyjson_doc_free. */
static yyjson_doc *
parse_resp(const char *resp)
{
    return yyjson_read(resp, strlen(resp), YYJSON_READ_ALLOW_INVALID_UNICODE);
}

TEST(response_strings_escaped)
{
    char resp[4096];
    g_list_users_n = 1;
    strcpy(g_list_users_names[0], "a\"b\\c");
    call_dispatch("{\"cmd\":\"list_users\"}", resp, sizeof(resp));
    ASSERT_STR_EQ(resp, "{\"ok\":true,\"users\":[\"a\\\"b\\\\c\"]}");
    yyjson_doc *d = parse_resp(resp);
    yyjson_val *root = yyjson_doc_get_root(d);
    ASSERT_TRUE(
        yyjson_equals_str(yyjson_arr_get(yyjson_obj_get(root, "users"), 0), "a\"b\\c"));
    yyjson_doc_free(d);
    g_list_users_n = 0;

    memset(&g_client_info_tmpl, 0, sizeof(g_client_info_tmpl));
    strcpy(g_client_info_tmpl.username, "alice");
    strcpy(g_client_info_tmpl.endpoint, "1.2.3.4:5\"\\");
    g_client_info_n = 1;
    call_dispatch("{\"cmd\":\"get_status\"}", resp, sizeof(resp));
    d = parse_resp(resp);
    root = yyjson_doc_get_root(d);
    yyjson_val *c0 = yyjson_arr_get(yyjson_obj_get(root, "clients"), 0);
    ASSERT_TRUE(yyjson_equals_str(yyjson_obj_get(c0, "endpoint"), "1.2.3.4:5\"\\"));
    yyjson_doc_free(d);
    g_client_info_n = 0;

    memset(&g_client_fec_tmpl, 0, sizeof(g_client_fec_tmpl));
    g_client_fec_rc = 1;
    call_dispatch("{\"cmd\":\"get_fec_stats\",\"user\":\"x\\\"y\"}", resp, sizeof(resp));
    d = parse_resp(resp);
    ASSERT_TRUE(
        yyjson_equals_str(yyjson_obj_get(yyjson_doc_get_root(d), "user"), "x\"y"));
    yyjson_doc_free(d);
    g_client_fec_rc = -1;
}

/* A name cut mid-character by name[64] is passed through byte for byte, not
 * turned into an error envelope for the whole list. */
TEST(response_invalid_utf8_passthrough)
{
    char name[64], resp[4096];
    memset(name, 'a', 62);
    name[62] = '\xC3'; /* first byte of a 2-byte UTF-8 sequence */
    name[63] = '\0';
    g_list_users_n = 1;
    memcpy(g_list_users_names[0], name, sizeof(name));
    call_dispatch("{\"cmd\":\"list_users\"}", resp, sizeof(resp));
    ASSERT_CONTAINS(resp, "\"ok\":true");
    ASSERT_CONTAINS(resp, name);
    yyjson_doc *d = parse_resp(resp);
    yyjson_val *u0 = yyjson_arr_get(yyjson_obj_get(yyjson_doc_get_root(d), "users"), 0);
    ASSERT_TRUE(yyjson_get_len(u0) == 63 && memcmp(yyjson_get_str(u0), name, 63) == 0);
    yyjson_doc_free(d);
    g_list_users_n = 0;
}

/* added_latency_*_ms are numbers with at most 3 decimals. */
TEST(reorder_stats_fixed3)
{
    char resp[4096];
    g_reorder_rc = 0;
    g_reorder_max_us = 1234567; /* 1234.567 ms */
    call_dispatch("{\"cmd\":\"get_reorder_stats\"}", resp, sizeof(resp));
    ASSERT_CONTAINS(resp, "\"added_latency_max_ms\":1234.567,");
    yyjson_doc *d = parse_resp(resp);
    yyjson_val *reorder = yyjson_obj_get(yyjson_doc_get_root(d), "reorder");
    yyjson_val *mx = yyjson_obj_get(reorder, "added_latency_max_ms");
    ASSERT_TRUE(yyjson_is_real(mx) && yyjson_get_real(mx) == 1234.567);
    yyjson_doc_free(d);
    g_reorder_max_us = 0;
}

/* MQVPN_ADDR_POOL_MAX clients x MQVPN_MAX_PATHS paths, every number at its widest
 * and every string at its longest. */
static void
seed_worst_case(void)
{
    memset(&g_client_info_tmpl, 0, sizeof(g_client_info_tmpl));
    memset(g_client_info_tmpl.username, 'u', 63);
    memset(g_client_info_tmpl.endpoint, 'e', 63);
    g_client_info_tmpl.connected_at_us = UINT64_MAX;
    g_client_info_tmpl.bytes_tx = UINT64_MAX;
    g_client_info_tmpl.bytes_rx = UINT64_MAX;
    g_client_info_tmpl.n_paths = MQVPN_MAX_PATHS;
    memset(&g_reinject_tmpl, 0, sizeof(g_reinject_tmpl));
    g_reinject_tmpl.n_paths = MQVPN_MAX_PATHS;
    for (int p = 0; p < MQVPN_MAX_PATHS; p++) {
        mqvpn_path_stats_t *ps = &g_client_info_tmpl.paths[p];
        ps->path_id = (uint64_t)p;
        ps->srtt_us = ps->min_rtt_us = ps->cwnd = ps->bytes_in_flight = UINT64_MAX;
        ps->bytes_tx = ps->bytes_rx = UINT64_MAX;
        ps->pkt_sent = ps->pkt_recv = ps->pkt_lost = UINT64_MAX;
        ps->state = UINT8_MAX; /* 3 digits, and the stub's longer label */
        g_reinject_tmpl.paths[p].path_id = (uint64_t)p;
        g_reinject_tmpl.paths[p].reinject_tx_bytes = UINT64_MAX;
    }
    g_client_info_n = MQVPN_ADDR_POOL_MAX;
    g_reinject_n = MQVPN_ADDR_POOL_MAX;
    g_sched_n = MQVPN_ADDR_POOL_MAX;
    g_dedup_dropped = g_dedup_too_old = UINT64_MAX;
    memset(g_sched_label, 's', 15);
    g_sched_label[15] = '\0';
    memset(g_sched_vpn_ip, '4', 15);
    g_sched_vpn_ip[15] = '\0';
    memset(g_sched_vpn_ip6, '6', 45);
    g_sched_vpn_ip6[45] = '\0';
}

static void
unseed_worst_case(void)
{
    memset(&g_client_info_tmpl, 0, sizeof(g_client_info_tmpl));
    memset(&g_reinject_tmpl, 0, sizeof(g_reinject_tmpl));
    g_client_info_n = 0;
    g_reinject_n = 1;
    g_sched_n = 1;
    snprintf(g_sched_label, sizeof(g_sched_label), "wlb");
}

TEST(get_status_worst_case_fits)
{
    seed_worst_case();
    char *resp = malloc(CTRL_MAX_RESP_BYTES);
    ASSERT_TRUE(resp != NULL);
    call_dispatch("{\"cmd\":\"get_status\"}", resp, CTRL_MAX_RESP_BYTES);
    ASSERT_CONTAINS(resp, "\"ok\":true");
    ASSERT_TRUE(strlen(resp) < CTRL_MAX_RESP_BYTES - 2);
    printf("(%zu bytes, limit %d) ", strlen(resp), CTRL_MAX_RESP_BYTES - 2);

    yyjson_doc *d = parse_resp(resp);
    yyjson_val *root = yyjson_doc_get_root(d);
    ASSERT_TRUE(yyjson_get_int(yyjson_obj_get(root, "n_clients")) == MQVPN_ADDR_POOL_MAX);
    yyjson_val *last =
        yyjson_arr_get(yyjson_obj_get(root, "clients"), MQVPN_ADDR_POOL_MAX - 1);
    yyjson_val *paths = yyjson_obj_get(last, "paths");
    for (int p = 0; p < MQVPN_MAX_PATHS; p++) {
        yyjson_val *rb =
            yyjson_obj_get(yyjson_arr_get(paths, (size_t)p), "reinject_tx_bytes");
        ASSERT_TRUE(yyjson_is_uint(rb) && yyjson_get_uint(rb) == UINT64_MAX);
    }
    yyjson_doc_free(d);
    free(resp);
    unseed_worst_case();
}

/* Ported from upstream (#555): every client the server can hold is listed,
 * not only the first MQVPN_MAX_USERS (the cap on configured users). */
TEST(status_lists_every_client)
{
    memset(&g_client_info_tmpl, 0, sizeof(g_client_info_tmpl));
    strcpy(g_client_info_tmpl.username, "alice");
    g_client_info_n = g_reinject_n = g_sched_n = MQVPN_ADDR_POOL_MAX;
    char *resp = malloc(CTRL_MAX_RESP_BYTES);
    ASSERT_TRUE(resp != NULL);
    call_dispatch("{\"cmd\":\"get_status\"}", resp, CTRL_MAX_RESP_BYTES);
    yyjson_doc *d = parse_resp(resp);
    yyjson_val *root = yyjson_doc_get_root(d);
    ASSERT_TRUE(yyjson_get_int(yyjson_obj_get(root, "n_clients")) == MQVPN_ADDR_POOL_MAX);
    ASSERT_TRUE(yyjson_arr_size(yyjson_obj_get(root, "clients")) == MQVPN_ADDR_POOL_MAX);
    yyjson_doc_free(d);

    memset(g_fec_entries, 0, sizeof(g_fec_entries));
    for (int i = 0; i < MQVPN_ADDR_POOL_MAX; i++) {
        snprintf(g_fec_entries[i].user, sizeof(g_fec_entries[i].user), "u%d", i);
        g_fec_entries[i].stats.mp_state_label = "single_path";
    }
    g_fec_n = MQVPN_ADDR_POOL_MAX;
    call_dispatch("{\"cmd\":\"get_all_fec_stats\"}", resp, CTRL_MAX_RESP_BYTES);
    d = parse_resp(resp);
    root = yyjson_doc_get_root(d);
    ASSERT_TRUE(yyjson_get_int(yyjson_obj_get(root, "n_clients")) == MQVPN_ADDR_POOL_MAX);
    ASSERT_TRUE(yyjson_arr_size(yyjson_obj_get(root, "clients")) == MQVPN_ADDR_POOL_MAX);
    yyjson_doc_free(d);
    g_fec_n = 0;
    free(resp);
    unseed_worst_case();
}

/* A response that does not fit resp_len is the fixed envelope, never a cut
 * JSON prefix. */
TEST(get_status_too_large_envelope)
{
    seed_worst_case();
    char small[64];
    ctrl_socket_t cs = {.server = NULL, .cli_ctx = NULL, .rx_stats = test_rx_stats};
    dispatch("{\"cmd\":\"get_status\"}", small, sizeof(small), &cs);
    ASSERT_STR_EQ(small, "{\"ok\":false,\"error\":\"response too large\"}");
    unseed_worst_case();
}

/* Byte-exact fixed-shape replies (OMR clients parse these). */
TEST(exact_shapes)
{
    char resp[256];
    g_add_user_rc = MQVPN_OK;
    call_dispatch("{\"cmd\":\"add_user\",\"name\":\"alice\",\"key\":\"secret\"}", resp,
                  sizeof(resp));
    ASSERT_STR_EQ(resp, "{\"ok\":true}");

    call_dispatch("{\"cmd\":\"remove_user\"}", resp, sizeof(resp));
    ASSERT_STR_EQ(resp, "{\"ok\":false,\"error\":\"name required\"}");

#ifdef XQC_ENABLE_FEC
    const int fec_enabled = 1;
#else
    const int fec_enabled = 0;
#endif
    char want[128];
    snprintf(want, sizeof(want),
             "{\"ok\":true,\"version\":\"%s\",\"scheduler\":\"%s\",\"fec_enabled\":%d}",
             mqvpn_version_string(), mqvpn_server_scheduler_label(NULL), fec_enabled);
    call_dispatch("{\"cmd\":\"get_build_info\"}", resp, sizeof(resp));
    ASSERT_STR_EQ(resp, want);
}

/* ── Request framing ─────────────────────────────────────────────────────── */

static int
frame(const char *s, char *cut_out, size_t cut_len)
{
    ctrl_conn_t c;
    memset(&c, 0, sizeof(c));
    c.req_len = strlen(s);
    memcpy(c.req, s, c.req_len + 1);
    int r = ctrl_frame_request(&c);
    if (cut_out) snprintf(cut_out, cut_len, "%s", c.req);
    return r;
}

TEST(frame_requires_json_object)
{
    char cut[128];
    if (frame("POST / HTTP/1.1\r\n", NULL, 0) != -1 || frame("  x", NULL, 0) != -1 ||
        frame("\n\n", NULL, 0) != 0 || frame(" {\"cmd\":\"get_", NULL, 0) != 0 ||
        frame("{\"cmd\":\"get_status\"}\n{\"cmd\":\"add_user\"}", cut, sizeof(cut)) !=
            1) {
        printf("FAIL\n    framing verdicts wrong\n");
        exit(1);
    }
    /* Only the first object survives. */
    ASSERT_STR_EQ(cut, "{\"cmd\":\"get_status\"}");
    if (frame("{\"a\":\"}\\\"{\",\"b\":{}}", cut, sizeof(cut)) != 1) {
        printf("FAIL\n    braces in strings miscounted\n");
        exit(1);
    }
}

/* ── Socket I/O: real libevent loop on a loopback listener ──────────────── */

#include <netinet/in.h>
#include <time.h>

static int
loopback_listener(int *port)
{
    int lfd = socket(AF_INET, SOCK_STREAM, 0);
    struct sockaddr_in a;
    memset(&a, 0, sizeof(a));
    a.sin_family = AF_INET;
    a.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    if (lfd < 0 || bind(lfd, (struct sockaddr *)&a, sizeof(a)) < 0 || listen(lfd, 8) < 0)
        return -1;
    socklen_t alen = sizeof(a);
    getsockname(lfd, (struct sockaddr *)&a, &alen);
    *port = ntohs(a.sin_port);
    return lfd;
}

static int
loopback_connect(int port)
{
    int fd = socket(AF_INET, SOCK_STREAM, 0);
    struct sockaddr_in a;
    memset(&a, 0, sizeof(a));
    a.sin_family = AF_INET;
    a.sin_port = htons((uint16_t)port);
    a.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    if (fd < 0 || connect(fd, (struct sockaddr *)&a, sizeof(a)) < 0) return -1;
    return fd;
}

/* A ctrl_socket_t wired to a fresh event base and loopback listener; the
 * accept event is the real one so the whole read/reply path runs. */
static ctrl_socket_t *
io_socket(int *port)
{
    ctrl_socket_t *cs = calloc(1, sizeof(*cs));
    cs->eb = event_base_new();
    cs->listen_fd = loopback_listener(port);
    cs->rx_stats = test_rx_stats;
    cs->ev_accept =
        event_new(cs->eb, cs->listen_fd, EV_READ | EV_PERSIST, ctrl_on_accept, cs);
    event_add(cs->ev_accept, NULL);
    return cs;
}

static void
io_socket_free(ctrl_socket_t *cs)
{
    struct event_base *eb = cs->eb;
    ctrl_socket_destroy(cs); /* also frees in-flight connections */
    event_base_free(eb);
}

static void
run_loop_ms(struct event_base *eb, int ms)
{
    struct timeval tv = {.tv_sec = ms / 1000, .tv_usec = (ms % 1000) * 1000};
    event_base_loopexit(eb, &tv);
    event_base_dispatch(eb);
}

/* Read everything the server sends until EOF (blocking, bounded). */
static size_t
read_all(int fd, char *buf, size_t cap)
{
    struct timeval tv = {.tv_sec = 2};
    setsockopt(fd, SOL_SOCKET, SO_RCVTIMEO, &tv, sizeof(tv));
    size_t got = 0;
    while (got + 1 < cap) {
        ssize_t n = read(fd, buf + got, cap - 1 - got);
        if (n <= 0) break;
        got += (size_t)n;
    }
    buf[got] = '\0';
    return got;
}

TEST(io_http_request_refused)
{
    int port = 0;
    ctrl_socket_t *cs = io_socket(&port);
    int fd = loopback_connect(port);
    const char *http = "POST / HTTP/1.1\r\nHost: x\r\nContent-Type: text/plain\r\n\r\n"
                       "{\"cmd\":\"add_user\",\"name\":\"evil\",\"key\":\"k\"}";
    g_add_user_calls = 0;
    (void)write(fd, http, strlen(http));
    run_loop_ms(cs->eb, 200);
    char buf[512];
    read_all(fd, buf, sizeof(buf));
    ASSERT_STR_EQ(buf, "{\"ok\":false,\"error\":\"invalid request\"}\n");
    if (g_add_user_calls != 0 || cs->n_conns != 0) {
        printf("FAIL\n    HTTP body was dispatched or connection left open\n");
        exit(1);
    }
    close(fd);
    io_socket_free(cs);
}

TEST(io_newline_json_request_answered)
{
    int port = 0;
    ctrl_socket_t *cs = io_socket(&port);
    int fd = loopback_connect(port);
    const char *req = "{\"cmd\":\"list_users\"}\n";
    (void)write(fd, req, strlen(req));
    run_loop_ms(cs->eb, 200);
    char buf[512];
    read_all(fd, buf, sizeof(buf));
    ASSERT_STR_EQ(buf, "{\"ok\":true,\"users\":[]}\n");
    close(fd);
    io_socket_free(cs);
}

/* The 5 s limit is absolute: trickling a byte now and then must not keep a
 * connection (and one of the 8 slots) alive past it. */
TEST(io_deadline_is_absolute)
{
    int port = 0;
    ctrl_socket_t *cs = io_socket(&port);
    int fd = loopback_connect(port);
    /* 25 bytes at one per 400 ms = 10 s of trickle if nothing stops it. */
    const char *trickle = "{\"cmd\":\"list_users\"     ";
    time_t start = time(NULL);
    run_loop_ms(cs->eb, 100); /* accept */
    for (size_t i = 0; i < strlen(trickle) && cs->n_conns > 0; i++) {
        (void)send(fd, trickle + i, 1, MSG_NOSIGNAL);
        run_loop_ms(cs->eb, 400);
    }
    if (cs->n_conns != 0 || time(NULL) - start > CTRL_CONN_DEADLINE_SEC + 2) {
        printf("FAIL\n    trickling client outlived the deadline (n_conns=%d)\n",
               cs->n_conns);
        exit(1);
    }
    close(fd);
    io_socket_free(cs);
}

/* A ninth connection is refused with "too many connections", and the reply
 * must reach a client that sent its request straight away: closing on top
 * of that unread request made the kernel reset the connection, which could
 * drop the reply before the client read it. */
TEST(io_too_many_connections_reply_delivered)
{
    int port = 0;
    ctrl_socket_t *cs = io_socket(&port);
    int holders[CTRL_MAX_CONNS];
    for (int i = 0; i < CTRL_MAX_CONNS; i++)
        holders[i] = loopback_connect(port);
    run_loop_ms(cs->eb, 100);
    for (int round = 0; round < 5; round++) {
        int fd = loopback_connect(port);
        /* Let the server refuse first, then send: with the old close-at-once
         * the request then hit a closed socket and the reset discarded the
         * reply still queued for the client. */
        run_loop_ms(cs->eb, 50);
        const char *req = "{\"cmd\":\"list_users\"}\n";
        (void)send(fd, req, strlen(req), MSG_NOSIGNAL);
        run_loop_ms(cs->eb, 50);
        /* A client still writing (nc sends its whole stdin) must not see a
         * reset: OpenBSD nc exits on a failed write without reading the
         * reply, which is how the e2e D8 check saw empty answers. */
        if (send(fd, "\n", 1, MSG_NOSIGNAL) != 1) {
            printf("FAIL\n    refused connection was reset under the client (%s)\n",
                   strerror(errno));
            exit(1);
        }
        char buf[256];
        read_all(fd, buf, sizeof(buf));
        ASSERT_STR_EQ(buf, "{\"ok\":false,\"error\":\"too many connections\"}\n");
        close(fd);
        run_loop_ms(cs->eb, 20); /* peer EOF frees the lingering slot */
    }
    for (int i = 0; i < CTRL_MAX_CONNS; i++)
        close(holders[i]);
    io_socket_free(cs); /* frees any refused connection still lingering */
}

/* Destroying the socket with connections still open must free them (ASan's
 * leak check runs at exit). */
TEST(io_destroy_frees_inflight)
{
    int port = 0;
    ctrl_socket_t *cs = io_socket(&port);
    int fd1 = loopback_connect(port);
    int fd2 = loopback_connect(port);
    (void)write(fd1, "{", 1);
    run_loop_ms(cs->eb, 200);
    if (cs->n_conns != 2) {
        printf("FAIL\n    expected 2 in-flight connections, got %d\n", cs->n_conns);
        exit(1);
    }
    io_socket_free(cs);
    close(fd1);
    close(fd2);
}

int
main(void)
{
    printf("test_control_socket:\n");

    run_get_all_fec_stats_empty();
    run_get_all_fec_stats_one_entry();
    run_get_all_fec_stats_two_entries();
    run_get_all_fec_stats_fec_not_built();
    run_get_all_fec_stats_client_mode_one_entry();
    run_get_all_fec_stats_client_mode_not_connected();
    run_get_all_fec_stats_client_mode_not_built();
    run_dispatch_missing_cmd();
    run_dispatch_unknown_cmd();

    /* add_user */
    run_add_user_success();
    run_add_user_missing_name();
    run_add_user_missing_key();
    run_add_user_server_failure();
    run_add_user_ip_alias_of_fixed_ip();
    run_add_user_rejects_bad_ip();
    run_add_user_with_fixed_ip_success();
    run_add_user_with_fixed_ip_failure();

    /* set_user_fixed_ip */
    run_set_user_fixed_ip_success();
    run_set_user_fixed_ip_missing_name();
    run_set_user_fixed_ip_failure();

    /* set_user_routes */
    run_set_user_routes_success();
    run_set_user_routes_empty_clears();
    run_set_user_routes_bad_input();
    run_set_user_routes_failure();

    /* remove_user */
    run_remove_user_success();
    run_remove_user_missing_name();
    run_remove_user_not_found();

    /* list_users */
    run_list_users_empty();
    run_list_users_two_entries();

    /* stats / status / build info */
    run_get_stats();
    run_get_stats_client_mode_connected();
    run_get_stats_client_mode_not_connected();
    run_get_status_empty();
    run_get_status_one_client_with_path();
    run_get_status_scheduler_missing();
    run_get_status_dedup_counters();
    run_get_status_reinject_matched_path_id();
    run_get_status_reinject_mismatched_path_id();
    run_get_status_client_mode_not_connected();
    run_get_status_client_mode_connected_with_path();
    run_get_build_info();
    run_get_build_info_client_mode();

    /* get_fec_stats (per user) */
    run_get_fec_stats_missing_user();
    run_get_fec_stats_user_not_found();
    run_get_fec_stats_not_built();
    run_get_fec_stats_success();
    run_get_fec_stats_client_mode_success();
    run_get_fec_stats_client_mode_wrong_username();

    /* get_reorder_stats */
    run_get_reorder_stats();
    run_get_reorder_stats_internal_error();
    run_get_reorder_stats_client_mode();
    run_get_reorder_stats_client_mode_internal_error();

    /* path commands */
    run_add_path_success();
    run_add_path_server_mode_rejected();
    run_add_path_missing_iface();
    run_add_path_platform_failure();
    run_remove_path_success();
    run_remove_path_server_mode_rejected();
    run_remove_path_missing_iface();
    run_set_path_weight_success();
    run_set_path_weight_out_of_range();
    run_set_path_weight_missing_weight();
    run_set_path_dscp_mask_success();
    run_set_path_dscp_mask_hex();
    run_set_path_dscp_mask_platform_failure();
    run_set_path_dscp_mask_missing_mask();
    run_set_path_dscp_mask_missing_iface();

    /* set_path_weight / set_path_dscp_mask, server mode */
    run_set_path_weight_server_success();
    run_set_path_weight_server_user_not_found();
    run_set_path_weight_server_path_not_found();
    run_set_path_weight_server_missing_user();
    run_set_path_weight_server_missing_path_id();
    run_set_path_weight_server_by_iface_success();
    run_set_path_weight_server_iface_takes_priority_over_path_id();
    run_set_path_weight_server_by_iface_user_not_found();
    run_set_path_dscp_mask_server_success();
    run_set_path_dscp_mask_server_user_not_found();
    run_set_path_dscp_mask_server_path_not_found();
    run_set_path_dscp_mask_server_missing_user();
    run_set_path_dscp_mask_server_missing_path_id();
    run_set_path_dscp_mask_server_by_iface_success();
    run_set_path_dscp_mask_server_iface_takes_priority_over_path_id();
    run_set_path_dscp_mask_server_by_iface_user_not_found();

    run_list_paths_empty();
    run_list_paths_two_entries();
    run_list_paths_server_mode_rejected();

    run_set_path_weight_rejects_non_numbers();
    run_set_path_dscp_mask_rejects_non_numbers();
    run_add_user_new_user_not_created_on_bad_fixed_ip();
    run_add_user_empty_key_changes_nothing();
    run_add_user_existing_user_untouched_on_bad_fixed_ip();
    run_add_user_rejects_overlong_key();
    run_nested_cmd_is_not_a_command();
    run_overlong_cmd_is_unknown();
    run_client_get_status_escapes_username();
    run_missing_cmd_variants();
    run_duplicate_cmd_first_wins();
    run_trailing_bytes_ignored();
    run_escaped_cmd_decoded();
    run_add_user_name_decoded_and_bounded();
    run_user_lookup_name_length();
    run_response_strings_escaped();
    run_response_invalid_utf8_passthrough();
    run_reorder_stats_fixed3();
    run_status_lists_every_client();
    run_get_status_worst_case_fits();
    run_get_status_too_large_envelope();
    run_exact_shapes();
    run_frame_requires_json_object();

    run_io_http_request_refused();
    run_io_newline_json_request_answered();
    run_io_deadline_is_absolute();
    run_io_too_many_connections_reply_delivered();
    run_io_destroy_frees_inflight();

    printf("\n  %d/%d tests passed\n", g_passed, g_run);
    return g_passed == g_run ? 0 : 1;
}

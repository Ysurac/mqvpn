// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2026 mp0rta and mqvpn contributors

/*
 * mqvpn_server.c — Server lifecycle, xquic engine, MASQUE CONNECT-IP (server)
 *
 * Part of libmqvpn. No platform I/O — all I/O via callbacks.
 */

#ifndef _WIN32
#  define _POSIX_C_SOURCE 200809L
#endif

#include "libmqvpn.h"
#include "mqvpn_internal.h"
#include "mqvpn_path_stats.h"
#include "mqvpn_scheduler.h"
#include "mqvpn_sched_names.h"
#include "mqvpn_xquic_err_names.h" /* annotate |err:NNN| in cb_xqc_log_write */
#include "mqvpn_server_internal.h"

#include <stddef.h> /* offsetof for the struct_size-guarded field copies */
#include <stdlib.h>
#include <string.h>
#include <stdarg.h>
#include <stdio.h>
#ifdef _WIN32
#  include <winsock2.h>
#  include <ws2tcpip.h>
#  include <windows.h>
#  include <process.h>
#else
#  include <unistd.h>
#  include <sys/time.h>
#  include <sys/resource.h>
#  include <arpa/inet.h>
#  include <pthread.h>
#endif
#ifndef _WIN32
#  include <errno.h>
#endif
#include <inttypes.h>
#include <limits.h>
#include <time.h>
#include <assert.h>

#include <xquic/xquic.h>
#include <xquic/xqc_http3.h>

#include "addr_pool.h"
#include "user_route.h"

/* get_status sizes its client arrays by MQVPN_MAX_USERS: it must cover every
 * session the pool can hold (offsets 2..MQVPN_ADDR_POOL_MAX). */
_Static_assert(MQVPN_MAX_USERS >= MQVPN_ADDR_POOL_MAX - 1,
               "MQVPN_MAX_USERS must cover every pool address (addr_pool.h)");
#include "auth.h"
#include "dedup_rx.h"
#include "dgram_ctx.h"
#include "dgram_frame.h"
#include "json_util.h" /* mqvpn_user_name_ok */
#include "flow_sched.h"
#include "mqvpn_path_label.h"
#include "dgram_fq.h"
#include "icmp.h"
#include "reorder.h"
#include "reorder_gate.h"
#include "reorder_rx.h"
#include "reorder_tx.h"
#include "dgram_dedup.h"
#ifdef MQVPN_HYBRID_TCP_EGRESS_ENABLED
#  include "hybrid/tcp_egress.h"
#endif

/* ─── Constants ─── */

#define MAX_CAPSULE_BUF 65536

/* ─── Forward declarations ─── */

typedef struct svr_conn_s svr_conn_t;
typedef struct svr_stream_s svr_stream_t;

/* Fixed-window log limiter state (svr_log_rl_allow). */
typedef struct {
    int64_t window_start_ms;
    uint32_t count;
    uint32_t suppressed;
} svr_log_rl_t;

/* ─── Internal types ─── */

/* Transport-level conn_user_data is mqvpn_server_t * until cb_h3_conn_create
 * fires and promotes it to svr_conn_t *.  This tag lets helpers tell the two
 * apart.  Chosen to be unreachable as the start of any valid hostname string
 * (high-bit bytes that are illegal in DNS names). */
#define SVR_CONN_TAG 0xC0DE0001u

/* Per-iface downlink weight/dscp_mask persistence AND client->server
 * value mirroring — see mqvpn_path_label.h.
 *
 * Populated from PATH_LABEL capsules the client announces at path
 * (re)activation; path_id is volatile (updated on every announcement).
 * weight/dscp_mask is either the value the CLIENT itself announced (the
 * default — this is what lets "set it once on the client" take effect on
 * the server's downlink too, with no separate server-side action) or an
 * operator's explicit mqvpn_server_set_path_weight_by_iface() /
 * _dscp_mask_by_iface() call, which always wins from then on
 * (weight_from_operator / dscp_mask_from_operator) — an operator override
 * is a more specific, intentional action than the client's own default,
 * and must not be silently clobbered by the client's next reconnect
 * re-announcing its own (unchanged) value. Either source's value is
 * reapplied automatically whenever path_id changes.
 *
 * The "client's own default" half above is itself gated by
 * s->config.sync_path_labels (mqvpn_config_set_sync_path_labels(), default
 * on) — when off, only an operator's explicit call ever populates
 * has_weight/has_dscp_mask, so client and server tune independently.
 *
 * weight_from_operator / dscp_mask_from_operator additionally mark a value
 * as eligible for the REVERSE trip: svr_push_path_label_to_client() pushes
 * exactly these (never a client-adopted value) back down to the client
 * over MQVPN_CAPSULE_PATH_LABEL_PUSH, gated by s->config.push_path_labels
 * (mqvpn_config_set_push_path_labels(), default off) — see
 * mqvpn_path_label.h's "Problem 3".
 *
 * Scoped to one connection's lifetime, same as everything else in
 * svr_conn_s — mirrors the client side's path_entry_t, which is also only
 * in-process/in-connection state, not persisted across a full restart. */
typedef struct {
    char iface[MQVPN_PATH_LABEL_IFACE_MAX + 1];
    uint64_t path_id;
    uint32_t weight;
    uint64_t dscp_mask;
    int has_path_id; /* an announcement has arrived (path_id 0 is a
                      * valid id — can't use it as its own sentinel) */
    int has_weight;
    int has_dscp_mask;
    int weight_from_operator; /* an explicit server-side call set this —
                               * ignore the client's own announced value */
    int dscp_mask_from_operator;
} svr_path_label_t;

struct svr_conn_s {
    uint32_t tag; /* SVR_CONN_TAG — set at alloc time in cb_accept */
    mqvpn_server_t *server;
    xqc_h3_conn_t *h3_conn;
    xqc_cid_t cid;
    struct sockaddr_storage peer_addr;
    socklen_t peer_addrlen;

    /* MASQUE session */
    char username[64]; /* authenticated user name, or empty for global key */
    /* The credential that authenticated the tunnel: a configured user name,
     * or "(global)" for the global key whatever x-user name the client sent
     * (x-user is not authenticated). Empty when the server has no auth.
     * MaxSessionsPerUser counts sessions per value. */
    char auth_identity[64];
    uint64_t masque_stream_id;
    /* The stream that owns the live tunnel (its h3_request is
     * connect_ip_stream->h3_request), kept around so
     * svr_push_path_label_to_client() can send a PATH_LABEL_PUSH capsule
     * at an arbitrary time (e.g. from mqvpn_server_set_path_weight_by_iface(),
     * called outside any request-read callback) — unlike every other
     * capsule this server sends, which is always written synchronously
     * from inside the body-read callback that already has an h3_request
     * parameter at hand. Set only once a CONNECT-IP request has established
     * the tunnel (cb_request_read), and cleared in cb_request_close only by
     * that same stream, so neither a rejected request nor its close can
     * clobber the live tunnel's pointer, and a stale pointer into a freed
     * stream can never be used. NULL whenever there is no live tunnel. */
    svr_stream_t *connect_ip_stream;
    struct in_addr assigned_ip;
    struct in6_addr assigned_ip6;
    int has_v6;
    int tunnel_established;
    /* The last datagram send for this session returned EAGAIN and no
     * dgram_write notify has come since: counted in s->n_dgram_blocked.
     * Cleared by cb_dgram_write, a successful send, or svr_session_release. */
    int dgram_blocked;
    size_t dgram_mss;
    uint64_t dgram_lost_cnt;
    uint64_t dgram_acked_cnt;
    uint64_t dgram_dropped_cnt; /* refused by xquic, or dropped by dgram_fq */
    /* Datagrams xquic could not take yet, one FIFO per flow (dgram_fq.h);
     * created on the first refusal, freed with the session. */
    mqvpn_dgram_fq_t *dgram_fq;
    uint64_t dgram_fq_dropped_logged;
    uint64_t dgram_fq_dropped_counted; /* queue drops in dgram_dropped_cnt */
    uint64_t src_mismatch_cnt;         /* inner src not the assigned address (v4 + v6) */
    /* Bumped by svr_session_release. A datagram send can run the connection
     * logic and end the session, so a sender checks it before it touches
     * what it took from the session (the reorder peek) before the send. */
    uint32_t session_gen;

    /* Wall-clock time the CONNECT-IP request was accepted (control API) */
    uint64_t connected_at_us;

    /* ICMP error rate limit for errors this session's traffic causes (both
     * directions), so one client cannot use up the budget, and with it the
     * PTB / Frag-Needed signals, of every other client. The server-wide
     * s->err_bucket only covers errors no session can be charged with
     * (destination not assigned to anyone). Packet Too Big has its own
     * bucket, so expiring packets cannot starve path MTU discovery. */
    mqvpn_ptb_bucket_t icmp_bucket;
    mqvpn_ptb_bucket_t ptb_bucket;

    /* Peer-triggered log lines (svr_log_rl_allow): spoofed inner source,
     * per-capsule INFO. And failed auth attempts on this connection, which is
     * closed at SVR_MAX_AUTH_FAILURES. */
    svr_log_rl_t rl_spoof;
    svr_log_rl_t rl_capsule;
    int auth_failures;

    /* Transport scope, issued in cb_accept, released exactly once in
     * svr_conn_free. Lets the transport keep per-destination sticky state
     * (GSO fallback) with a lifetime equal to this QUIC connection. */
    mqvpn_server_tx_scope_t tx_scope;

    /* Flow-aware reorder shim (§5). Created on accept when cfg.reorder.mode
     * != OFF, freed on conn teardown. peer_reorder_supported is set when the
     * client advertised mqvpn-reorder in its CONNECT-IP request (§19.3). */
    mqvpn_reorder_tx_t *reorder_tx;
    mqvpn_reorder_rx_t *reorder_rx;
    int peer_reorder_supported;

    /* Redundant scheduler only: drops the extra copies of a datagram that
     * arrive over the other paths. Created on the first datagram, freed
     * with the session. */
    mqvpn_dgram_dedup_t *dgram_dedup;

    /* Per-iface downlink weight/dscp_mask persistence — see
     * svr_path_label_t above / mqvpn_path_label.h. */
    svr_path_label_t path_labels[MQVPN_MAX_PATHS];
    int n_path_labels;
    /* Duplicate-copy filter for Context ID 4: exists exactly while the tunnel
     * negotiated mqvpn-dedup (freed with the session). The counters are the
     * session's and are zeroed with it. */
    mqvpn_dedup_rx_t *dedup_rx;
    uint64_t dedup_dropped_cnt;
    uint64_t dedup_too_old_cnt;

    /* Scheduler this connection runs (per connection: NOT reset by
     * svr_session_release, so a re-established tunnel keeps it) and whether a
     * client request already swapped it (at most one swap per connection). */
    mqvpn_scheduler_t eff_sched;
    int sched_swapped;

#ifdef MQVPN_HYBRID_TCP_EGRESS_ENABLED
    int tcp_flow_count; /* connect-tcp flows open, capped by tcp_max_flows */
#endif
};

/* Forward decl: the reorder RX deliver callback. */
static void svr_reorder_deliver(const uint8_t *pkt, size_t len, void *ctx);

/* Forward decl: per-conn context teardown, used by cb_refuse. */
static void svr_conn_free(svr_conn_t *conn);

static void svr_fq_count_drops(svr_conn_t *conn);

/* Role of an inbound H3 request stream, decided at header parse.
 * Unrecognized requests stay ROLE_UNKNOWN and get a 501 (cb_request_read). */
typedef enum {
    SVR_STREAM_ROLE_UNKNOWN = 0,
    SVR_STREAM_ROLE_CONNECT_IP,
#ifdef MQVPN_HYBRID_TCP_EGRESS_ENABLED
    SVR_STREAM_ROLE_CONNECT_TCP,
#endif
    /* A CONNECT-IP request that was tagged CONNECT_IP at header-parse time
     * (cb_request_read) but then rejected by svr_connect_ip_on_request()
     * (bad auth) or svr_masque_send_response() (max_clients) — a final
     * canned status was already sent on this stream. Body phase must NOT
     * fall through to svr_connect_ip_on_body() for these: that handler has
     * no auth gate of its own (it trusts the CONNECT_IP role tag), so an
     * unauthenticated client could otherwise keep pushing capsule data
     * after its 403. See cb_request_read's READ_BODY switch. */
    SVR_STREAM_ROLE_REJECTED,
} svr_stream_role_t;

struct svr_stream_s {
    svr_conn_t *conn;
    xqc_h3_request_t *h3_request;
    svr_stream_role_t role;
    int header_sent;
    uint8_t *capsule_buf;
    size_t capsule_len;
    size_t capsule_cap;
    /* Capsule bytes accepted for this stream but not yet taken by xquic
     * (svr_stream_send_capsule); flushed from cb_request_write. */
    uint8_t *tx_pend;
    size_t tx_pend_len;
    uint64_t capsule_skip; /* bytes left of a capsule the server does not handle */

#ifdef MQVPN_HYBRID_TCP_EGRESS_ENABLED
    /* Egress flow state (svr_tcp_egress_flow_t *, opaque here). It lives
     * here so the request's user_data stays this svr_stream_t. */
    void *tcp_egress_flow;
#endif
};

/* ─── Server handle (opaque mqvpn_server_t) ─── */

/* A prefix routed to a user's tunnel. conn is the session that last sent
 * from it, NULL once that session ended. */
typedef struct {
    char username[64];
    mqvpn_prefix_t pfx;
    svr_conn_t *conn;
    uint64_t learned; /* route_clock when conn was learned */
} svr_route_t;

struct mqvpn_server_s {
    /* Config (deep copy) */
    mqvpn_config_t config;
    mqvpn_server_callbacks_t cbs;
    void *user_ctx;

    /* xquic engine */
    xqc_engine_t *engine;
    /* holds a share of the process's xquic clock (mqvpn_xqc_clock_acquire) */
    int xqc_clock_held;

    /* Shared transport, installed once by set_transport (tops.send != NULL
     * iff installed; transport_ctx may be NULL). It lives as long as the
     * server. svr_tx_totals reads its UDP TX totals via tops.get_stats. */
    mqvpn_server_transport_ops_t tops;
    void *transport_ctx;
    mqvpn_server_tx_scope_t next_tx_scope; /* last issued scope; 0 = none yet */
    int tx_zero_return_logged; /* once-per-server guard for the 0-return log */
    /* 1 = cb_write_mmsg_ex was registered; also passed as defer_send_flush
     * (mqvpn_conn_settings.h). A bind without GSO still batches its writes. */
    int tx_batch;
    struct sockaddr_storage local_addr;
    socklen_t local_addrlen;

    /* Address pool */
    mqvpn_addr_pool_t pool;

    /* Session table: indexed by IP offset (1-254) within subnet */
    svr_conn_t *sessions[MQVPN_ADDR_POOL_MAX + 1];
    int n_sessions;
    int max_clients;
    int max_sessions_per_user; /* 0 = unlimited */

    /* IP lease table: remembers the last IP offset for each named user so
     * they receive the same address on reconnect. */
    struct {
        char username[64];
        uint32_t offset;   /* 0 = unused slot */
        uint64_t last_use; /* lease_clock at last save/restore, for LRU eviction */
    } leases[MQVPN_MAX_USERS];
    uint64_t lease_clock;

    /* Pinned IP table: fixed IPs configured per-user.  These offsets are
     * pre-reserved in the pool at startup and never returned to dynamic
     * allocation — only the named user may use them. */
    struct {
        char username[64];
        uint32_t offset;
        struct in_addr ip;
    } pinned_ips[MQVPN_MAX_USERS];
    int n_pinned_ips;

    /* Routed mode: prefixes routed to users' tunnels (svr_route_*). */
    svr_route_t routes[MQVPN_MAX_USER_ROUTES];
    int n_routes;
    uint64_t route_clock;

    /* Backpressure. A session whose datagram send returned EAGAIN is marked
     * dgram_blocked (per conn) until its own dgram_write notify; packets for
     * it are dropped meanwhile, as a router drops for a congested next hop.
     * TUN reading pauses only while EVERY session is blocked (svr_tun_paused),
     * so one slow or stalled client never stalls the others' downlink, and
     * a blocked session's release (close, re-establishment) unblocks it. */
    int n_dgram_blocked;
    /* TUN packets dropped because xquic returned -XQC_EAGAIN for their
     * client (all clients) */
    uint64_t tun_drop_cnt;

    /* Timer: next wake (from xquic set_event_timer) */
    uint64_t next_wake_us;

    /* Actual TUN device MTU (set at startup) */
    int tun_mtu;

    /* ICMP error rate limit for errors no session can be charged with
     * (destination not assigned); per-session errors use conn->icmp_bucket
     * and conn->ptb_bucket. */
    mqvpn_ptb_bucket_t err_bucket;

    /* Stats */
    uint64_t bytes_tx;
    uint64_t bytes_rx;

    /* Server-wide datagram counters (aggregated across all sessions). */
    uint64_t dgram_sent;
    uint64_t dgram_recv;
    uint64_t dgram_lost;
    uint64_t dgram_acked;
    /* Set in mqvpn_server_new; mqvpn_server_uptime_seconds counts from it. */
    uint64_t boot_us;

    /* Egress fd budget (svr_compute_egress_fd_budget), fixed at
     * mqvpn_server_new: the platform sizes its fd registry from it at
     * startup, so admission must not grow past it after a setrlimit. */
    int egress_fd_budget;

    /* Log filtering */
    mqvpn_log_level_t log_level;

    int started;

    /* Set once any credential (global PSK or a user) has been configured, at
     * creation or by add_user, and never cleared: see svr_auth_required. */
    int auth_latched;

    /* Server-wide limiters for peer-triggered lines not tied to a tunnel:
     * auth failures (any connection) and the per-request reorder advert. */
    svr_log_rl_t rl_auth;
    svr_log_rl_t rl_reorder_hdr;
    svr_log_rl_t rl_user_cap;

#ifdef MQVPN_HYBRID_TCP_EGRESS_ENABLED
    /* Storage for src/hybrid/tcp_egress.c, which alone changes these
     * through svr_get_tcp_egress_ctx. flow_list_head heads its intrusive
     * list of flows. */
    int tcp_egress_global_fd_count;
    /* Cumulative, for get_stats' tcp_flows_total / tcp_flows_rejected:
     * admitted flows, and flows refused with 503 by the fd budget or
     * tcp_max_flows (not ACL 403s or other 5xx). */
    uint64_t tcp_egress_flows_total_opened;
    uint64_t tcp_egress_flows_rejected_cap;
    struct svr_tcp_egress_flow_s *tcp_egress_flow_list_head;
#endif

    /* Debug: tick thread assertion */
#ifndef NDEBUG
#  ifdef _WIN32
    DWORD owner_thread;
#  else
    pthread_t owner_thread;
#  endif
    int owner_thread_set;
#endif
};

/* ─── Helpers ─── */

static const char *
mqvpn_scheduler_label(int s)
{
    return mqvpn_sched_to_name((mqvpn_scheduler_t)s);
}

/* Wall clock, for the times the API reports as dates (connected_at_us). */
static uint64_t
wall_us(void)
{
#ifdef _WIN32
    FILETIME ft;
    GetSystemTimeAsFileTime(&ft);
    uint64_t t = ((uint64_t)ft.dwHighDateTime << 32) | ft.dwLowDateTime;
    return t / 10 - 11644473600000000ULL;
#else
    struct timeval tv;
    gettimeofday(&tv, NULL);
    return (uint64_t)tv.tv_sec * 1000000 + (uint64_t)tv.tv_usec;
#endif
}

/* Clock of the server's timers and of its xquic engine: the library's
 * (mqvpn_clock.c), not the wall clock, which NTP or an admin can step. */
static uint64_t
now_us(void)
{
    return mqvpn_clock_us();
}

/* min(RLIMIT_NOFILE - 64 (POSIX), configured_max), where configured_max is
 * config.hybrid.tcp_max_global_flows. Run once; see egress_fd_budget. */
static int
svr_compute_egress_fd_budget(uint32_t configured_max)
{
    int budget = (configured_max > (uint32_t)INT_MAX) ? INT_MAX : (int)configured_max;
#ifndef _WIN32
    struct rlimit rl;
    if (getrlimit(RLIMIT_NOFILE, &rl) == 0 && rl.rlim_cur != RLIM_INFINITY &&
        rl.rlim_cur <= (rlim_t)LLONG_MAX) {
        /* Widen before subtracting/comparing: rlim_cur is unsigned and may
         * exceed int range; the guards above keep the cast well-defined. */
        long long headroom = (long long)rl.rlim_cur - 64;
        if (headroom < 0) headroom = 0;
        if (headroom < budget) budget = (int)headroom;
    }
#endif
    if (budget < 0) budget = 0;
    return budget;
}

#ifndef _MSC_VER
static void server_log(mqvpn_server_t *s, mqvpn_log_level_t level, const char *fmt, ...)
    __attribute__((format(printf, 3, 4)));
#endif

#include "mqvpn_conn_settings.h"
#include "mqvpn_engine_keys.h"

static void
server_log(mqvpn_server_t *s, mqvpn_log_level_t level, const char *fmt, ...)
{
    if (!s->cbs.log || level < s->log_level) return;
    char buf[512];
    va_list ap;
    va_start(ap, fmt);
    vsnprintf(buf, sizeof(buf), fmt, ap);
    va_end(ap);
    s->cbs.log(level, buf, s->user_ctx);
}

#define LOG_D(s, ...) server_log(s, MQVPN_LOG_DEBUG, __VA_ARGS__)
#define LOG_I(s, ...) server_log(s, MQVPN_LOG_INFO, __VA_ARGS__)
#define LOG_W(s, ...) server_log(s, MQVPN_LOG_WARN, __VA_ARGS__)
#define LOG_E(s, ...) server_log(s, MQVPN_LOG_ERROR, __VA_ARGS__)

#ifndef NDEBUG
#  ifdef _WIN32
#    define ASSERT_TICK_THREAD(s)                                   \
        do {                                                        \
            if (!(s)->owner_thread_set) {                           \
                (s)->owner_thread = GetCurrentThreadId();           \
                (s)->owner_thread_set = 1;                          \
            } else {                                                \
                assert((s)->owner_thread == GetCurrentThreadId() && \
                       "mqvpn_server: called from wrong thread");   \
            }                                                       \
        } while (0)
#  else
#    define ASSERT_TICK_THREAD(s)                                          \
        do {                                                               \
            if (!(s)->owner_thread_set) {                                  \
                (s)->owner_thread = pthread_self();                        \
                (s)->owner_thread_set = 1;                                 \
            } else {                                                       \
                assert(pthread_equal((s)->owner_thread, pthread_self()) && \
                       "mqvpn_server: called from wrong thread");          \
            }                                                              \
        } while (0)
#  endif
#else
#  define ASSERT_TICK_THREAD(s) ((void)0)
#endif

static void
svr_log_conn_stats(mqvpn_server_t *s, const char *tag, const char *username,
                   const xqc_cid_t *cid)
{
    if (!s->engine || !cid) return;
    xqc_conn_stats_t st = xqc_conn_get_stats(s->engine, cid);
    LOG_I(s,
          "%s (user=%s): send=%u recv=%u lost=%u lost_dgram=%u srtt=%.2fms "
          "min_rtt=%.2fms inflight=%" PRIu64 " app_bytes=%" PRIu64
          " standby_bytes=%" PRIu64 " mp_state=%d "
          "fec_enable=%u fec_send=%u fec_recover=%u",
          tag, username, st.send_count, st.recv_count, st.lost_count, st.lost_dgram_count,
          (double)st.srtt / 1000.0, (double)st.min_rtt / 1000.0, st.inflight_bytes,
          st.total_app_bytes, st.standby_path_app_bytes, st.mp_state, st.enable_fec,
          st.send_fec_cnt, st.fec_recover_pkt_cnt);
    free(st.paths_info);
}

/* ─── Log rate limiting ───
 * Lines a peer can trigger at will (spoofed packets, auth failures over new
 * streams, per-capsule INFO) go through a fixed-window limiter, so a hostile
 * or broken client cannot flood the log. The first lines of each window keep
 * their exact wording (e2e markers); the rest are counted and summarized by
 * the first line allowed in a later window. */
#define SVR_LOG_RL_WINDOW_MS 10000

/* Failed CONNECT-IP auth attempts after which a connection is closed. */
#define SVR_MAX_AUTH_FAILURES 3

static int
svr_log_rl_allow(mqvpn_server_t *s, svr_log_rl_t *rl, uint32_t burst,
                 mqvpn_log_level_t level, const char *what)
{
    int64_t now = mqvpn_clock_mono_ms();
    if (rl->count == 0 || now - rl->window_start_ms >= SVR_LOG_RL_WINDOW_MS) {
        if (rl->suppressed > 0)
            server_log(s, level, "%s: %u similar log lines suppressed", what,
                       rl->suppressed);
        rl->window_start_ms = now;
        rl->count = 0;
        rl->suppressed = 0;
    }
    if (rl->count < burst) {
        rl->count++;
        return 1;
    }
    rl->suppressed++;
    return 0;
}

/* ─── Downlink backpressure (see n_dgram_blocked) ─── */

/* TUN reading pauses only while every registered session is blocked: with a
 * single client this is the historical pause-on-EAGAIN, and with several it
 * keeps the others flowing. */
static int
svr_tun_paused(const mqvpn_server_t *s)
{
    return s->n_sessions > 0 && s->n_dgram_blocked >= s->n_sessions;
}

static void
svr_conn_set_dgram_blocked(mqvpn_server_t *s, svr_conn_t *conn, int blocked)
{
    blocked = blocked ? 1 : 0;
    if (conn->dgram_blocked == blocked) return;
    conn->dgram_blocked = blocked;
    s->n_dgram_blocked += blocked ? 1 : -1;
}

/* ─── ICMP errors ───
 * Send an ICMP(v6) Time Exceeded or Destination Unreachable about pkt from the
 * pool's server address, rate-limited by `bucket`: the session the error is
 * charged to (conn->icmp_bucket), or s->err_bucket when there is none (Packet
 * Too Big goes through mqvpn_rgate_send_ptb). icmp.c refuses the packets no
 * error may be sent about, except one to the pool subnet's broadcast address,
 * which only the server can recognise (RFC 1812 4.3.2.7). Callers pass ip_ver
 * 6 only with an IPv6 pool. Returns 1 if sent, so the caller can log it. */
static int
svr_send_icmp(mqvpn_server_t *s, mqvpn_ptb_bucket_t *bucket, mqvpn_tun_output_fn cb,
              void *ctx, uint8_t ip_ver, uint8_t type, uint8_t code, const uint8_t *pkt,
              size_t len)
{
    if (ip_ver == 4) {
        struct in_addr srv, dst;
        memcpy(&dst.s_addr, pkt + 16, 4);
        if (mqvpn_addr_pool_is_broadcast(&s->pool, &dst)) return 0;
        mqvpn_addr_pool_server_addr(&s->pool, &srv);
        return mqvpn_icmp_send_v4(cb, ctx, bucket, mqvpn_clock_mono_ms(),
                                  (const uint8_t *)&srv.s_addr, type, code, 0, pkt,
                                  len) == MQVPN_ICMP_SENT;
    }
    struct in6_addr srv6;
    mqvpn_addr_pool_server_addr6(&s->pool, &srv6);
    return mqvpn_icmp_send_v6(cb, ctx, bucket, mqvpn_clock_mono_ms(), srv6.s6_addr, type,
                              code, 0, pkt, len) == MQVPN_ICMP_SENT;
}

/* ─── Thin wrapper: send ICMP packet via MASQUE datagram to client ─── */

static void
send_icmp_via_datagram(const uint8_t *pkt, size_t len, void *ctx)
{
    svr_conn_t *conn = (svr_conn_t *)ctx;
    uint8_t frame[1400];
    size_t fw = 0;
    xqc_int_t xret = xqc_h3_ext_masque_frame_udp(
        frame, sizeof(frame), &fw, conn->masque_stream_id, MQVPN_CTX_IP, pkt, len);
    if (xret == XQC_OK) {
        uint64_t dgram_id;
        xqc_int_t sret = xqc_h3_ext_datagram_send(conn->h3_conn, frame, fw, &dgram_id,
                                                  XQC_DATA_QOS_LOW);
        if (sret == XQC_OK) conn->server->dgram_sent++;
    }
}

/* ================================================================
 *  xquic engine callbacks
 * ================================================================ */

static void
cb_set_event_timer(xqc_usec_t wake_after, void *user_data)
{
    mqvpn_server_t *s = (mqvpn_server_t *)user_data;
    s->next_wake_us = wake_after;
}

static void
cb_xqc_log_write(xqc_log_level_t lvl, const void *buf, size_t size, void *user_data)
{
    mqvpn_server_t *s = (mqvpn_server_t *)user_data;
    if (!s->cbs.log) return;

    /* xquic -> mqvpn severity. Not the inverse of mqvpn_xqc_log_level, which
     * maps INFO to WARN to quiet the engine: an xquic warning stays a
     * warning here. */
    mqvpn_log_level_t ml;
    switch (lvl) {
    case XQC_LOG_REPORT:
    case XQC_LOG_FATAL:
    case XQC_LOG_ERROR: ml = MQVPN_LOG_ERROR; break;
    case XQC_LOG_WARN: ml = MQVPN_LOG_WARN; break;
    case XQC_LOG_STATS:
    case XQC_LOG_INFO: ml = MQVPN_LOG_INFO; break;
    case XQC_LOG_DEBUG:
    default: ml = MQVPN_LOG_DEBUG; break;
    }

    if (ml < s->log_level) return;

    /* 600, not 512: xquic's own report lines (xqc_conn_destroy &c) already
     * run ~500 bytes before the "[xquic] " prefix, and annotating an
     * |err:NNN| field below adds another ~20-30 bytes — keep headroom so
     * that doesn't silently truncate path_info/... at the tail. */
    char msg[600];
    static const char prefix[] = "[xquic] ";
    memcpy(msg, prefix, sizeof(prefix) - 1);
    mqvpn_xquic_annotate_err_codes((const char *)buf, size, msg + sizeof(prefix) - 1,
                                   sizeof(msg) - (sizeof(prefix) - 1));
    s->cbs.log(ml, msg, s->user_ctx);
}

/* ─── Transport send helpers ─── */

/* Offer n datagrams to the shared transport under `scope`; counts bytes_tx
 * for the accepted prefix, and treats a 0 return as MQVPN_TX_FAILED (logged
 * once). Callers must map the result: MQVPN_TX_WOULD_BLOCK (-1) and
 * MQVPN_TX_FAILED (-2) equal XQC_SOCKET_ERROR and XQC_SOCKET_EAGAIN with the
 * meanings swapped. */
static int
svr_transport_send(mqvpn_server_t *s, mqvpn_server_tx_scope_t scope,
                   const mqvpn_datagram_t *bufs, unsigned n, const struct sockaddr *peer,
                   socklen_t peerlen)
{
    int k = s->tops.send(s->transport_ctx, scope, bufs, n, peer, peerlen);
    if (k == 0) {
        if (!s->tx_zero_return_logged) {
            s->tx_zero_return_logged = 1;
            LOG_W(s,
                  "transport: send returned 0 (contract violation), treating as FAILED");
        }
        return MQVPN_TX_FAILED;
    }
    if (k < 0)
        return (k == MQVPN_TX_WOULD_BLOCK) ? MQVPN_TX_WOULD_BLOCK : MQVPN_TX_FAILED;
    if ((unsigned)k > n) k = (int)n; /* defensive: never trust more than offered */
    for (int i = 0; i < k; i++)
        s->bytes_tx += bufs[i].len;
    return k;
}

/* Single-datagram send. Scope 0 is legal here (pre-accept / stateless
 * reset); a server started without a transport maps every send to a hard
 * error rather than crashing. */
static ssize_t
svr_do_send(mqvpn_server_t *s, mqvpn_server_tx_scope_t scope, const unsigned char *buf,
            size_t size, const struct sockaddr *peer, socklen_t peerlen)
{
    if (!s->tops.send) return XQC_SOCKET_ERROR; /* no transport installed */
    mqvpn_datagram_t d = {buf, size};
    int k = svr_transport_send(s, scope, &d, 1, peer, peerlen);
    if (k >= 1) return (ssize_t)size;
    if (k == MQVPN_TX_WOULD_BLOCK) return XQC_SOCKET_EAGAIN;
    LOG_E(s, "transport send failed");
    return XQC_SOCKET_ERROR;
}

/* ─── xquic transport callbacks ─── */

/* Transport callbacks receive conn->user_data, which is mqvpn_server_t * until
 * cb_accept promotes it to svr_conn_t *.  This helper returns the
 * mqvpn_server_t * regardless of which type ud actually is. */
static mqvpn_server_t *
server_from_ud(void *ud)
{
    if (!ud) return NULL;
    svr_conn_t *sc = (svr_conn_t *)ud;
    if (sc->tag == SVR_CONN_TAG) return sc->server;
    return (mqvpn_server_t *)ud;
}

static ssize_t
cb_write_socket(const unsigned char *buf, size_t size, const struct sockaddr *peer,
                socklen_t peerlen, void *conn_user_data)
{
    svr_conn_t *conn = (svr_conn_t *)conn_user_data;
    return svr_do_send(conn->server, conn->tx_scope, buf, size, peer, peerlen);
}

static ssize_t
cb_write_socket_ex(uint64_t path_id, const unsigned char *buf, size_t size,
                   const struct sockaddr *peer, socklen_t peerlen, void *conn_user_data)
{
    (void)path_id;
    return cb_write_socket(buf, size, peer, peerlen, conn_user_data);
}

#if defined(__linux__)
/* Batched send for accepted connections, tagged with the connection's
 * scope. One transport serves every client, so path_id is unused. */
static ssize_t
cb_write_mmsg_ex(uint64_t path_id, const struct iovec *msg_iov, unsigned int vlen,
                 const struct sockaddr *peer, socklen_t peerlen, void *conn_user_data)
{
    (void)path_id;
    svr_conn_t *conn = (svr_conn_t *)conn_user_data;
    mqvpn_server_t *s = conn->server;
    if (!s->tops.send) return XQC_SOCKET_ERROR;
    if (vlen == 0) return 0;
    if (vlen > XQC_MAX_SEND_MSG_ONCE) vlen = XQC_MAX_SEND_MSG_ONCE;

    mqvpn_datagram_t bufs[XQC_MAX_SEND_MSG_ONCE];
    for (unsigned int i = 0; i < vlen; i++) {
        bufs[i].data = (const uint8_t *)msg_iov[i].iov_base;
        bufs[i].len = msg_iov[i].iov_len;
    }
    int k = svr_transport_send(s, conn->tx_scope, bufs, vlen, peer, peerlen);
    if (k >= 1) return (ssize_t)k;
    if (k == MQVPN_TX_WOULD_BLOCK) return XQC_SOCKET_EAGAIN;
    LOG_E(s, "batch transport send failed");
    return XQC_SOCKET_ERROR;
}
#endif

static ssize_t
cb_write_before_accept(const unsigned char *buf, size_t size, const struct sockaddr *peer,
                       socklen_t peerlen, void *user_data)
{
    mqvpn_server_t *s = (mqvpn_server_t *)user_data;
    return svr_do_send(s, 0, buf, size, peer, peerlen); /* scope 0 = transient */
}

static int
cb_accept(xqc_engine_t *engine, xqc_connection_t *conn, const xqc_cid_t *cid,
          void *user_data)
{
    (void)engine;
    mqvpn_server_t *s = (mqvpn_server_t *)user_data;

    /* Allocate the per-connection context at the headmost server callback and
     * bind it as the transport user_data NOW. Immediately after this returns,
     * xquic sets SERVER_ACCEPT and every server->client send switches to
     * cb_write_socket, which reinterprets conn_user_data as an svr_conn_t*.
     * Binding it here closes the pre-handshake window in which conn_user_data
     * was still the engine handle (mqvpn_server_t *) — a type confusion an
     * unauthenticated no-ALPN / no-SNI probe could turn into a remote crash
     * (svr_conn_t.server aliases mqvpn_config_t.server_host at offset 0).
     * cb_h3_conn_create later fills in the H3-specific fields; the context is
     * freed by cb_h3_conn_close (H3 was reached) or cb_refuse (connection
     * closed before H3). */
    svr_conn_t *conn_ctx = calloc(1, sizeof(*conn_ctx));
    if (!conn_ctx) {
        LOG_E(s, "accept: connection context alloc failed");
        return -1; /* refuse: SERVER_ACCEPT is not set, nothing to free */
    }
    conn_ctx->tag = SVR_CONN_TAG;
    conn_ctx->server = s;
    mqvpn_ptb_bucket_init(&conn_ctx->icmp_bucket);
    mqvpn_ptb_bucket_init(&conn_ctx->ptb_bucket);
    conn_ctx->eff_sched = mqvpn_sched_effective(s->config.scheduler);
    /* Issue the transport scope before xquic switches this connection's
     * sends to cb_write_socket (which happens as soon as we return 0).
     * Monotonic, never reused; wrap is treated as exhaustion. */
    if (s->next_tx_scope == UINT64_MAX) {
        LOG_E(s, "accept: transport scope counter exhausted");
        free(conn_ctx);
        return -1;
    }
    conn_ctx->tx_scope = ++s->next_tx_scope;
    /* cid may be misaligned inside xquic's internal structures */
    memcpy(&conn_ctx->cid, (const void *)cid, sizeof(conn_ctx->cid));
    xqc_conn_set_transport_user_data(conn, conn_ctx);

    LOG_I(s, "connection accepted");
    return 0;
}

static void
cb_refuse(xqc_engine_t *engine, xqc_connection_t *conn, const xqc_cid_t *cid,
          void *user_data)
{
    (void)engine;
    (void)conn;
    (void)cid;
    /* An accepted connection that never reached H3: free the context bound
     * in cb_accept. xqc_conn_destroy calls either this or cb_h3_conn_close,
     * never both. It holds no session or pool address. */
    svr_conn_t *conn_ctx = (svr_conn_t *)user_data;
    if (conn_ctx) svr_conn_free(conn_ctx);
}

static ssize_t
cb_stateless_reset(const unsigned char *buf, size_t size, const struct sockaddr *peer,
                   socklen_t peerlen, const struct sockaddr *local, socklen_t locallen,
                   void *user_data)
{
    (void)local;
    (void)locallen;
    mqvpn_server_t *s = (mqvpn_server_t *)user_data;
    return svr_do_send(s, 0, buf, size, peer, peerlen); /* scope 0 = transient */
}

/* ─── Multipath callbacks ─── */

static int
cb_path_created(xqc_connection_t *conn, const xqc_cid_t *cid, uint64_t path_id,
                void *conn_user_data)
{
    (void)conn;
    (void)cid;
    mqvpn_server_t *s = server_from_ud(conn_user_data);
    if (s) LOG_I(s, "new path created: path_id=%" PRIu64, path_id);

    /* Reapply a previously-announced iface label's weight/dscp_mask for
     * this path_id — backstop for a race in the PATH_LABEL capsule flow
     * (see mqvpn_path_label.h): the capsule travels on an already-
     * validated stream/path, independent of the NEW path_id it announces,
     * so it can arrive and be processed before the server creates its own
     * local path_ctx_t for that path_id — at which point
     * xqc_conn_set_path_weight/_dscp_mask silently can't find it yet
     * (xqc_conn_find_path_by_path_id fails). This callback fires exactly
     * when that local object comes into existence, so re-scan for a
     * label whose announcement already named this path_id and apply it
     * now. (The capsule handler is the backstop for the opposite
     * ordering — path created first, capsule arrives after — where its
     * own direct apply attempt succeeds immediately.) */
    svr_conn_t *sc = (svr_conn_t *)conn_user_data;
    if (sc && sc->tag == SVR_CONN_TAG) {
        for (int i = 0; i < sc->n_path_labels; i++) {
            svr_path_label_t *label = &sc->path_labels[i];
            if (!label->has_path_id || label->path_id != path_id) continue;
            if (label->has_weight) {
                xqc_conn_set_path_weight(s->engine, &sc->cid, path_id, label->weight);
            }
            if (label->has_dscp_mask) {
                xqc_conn_set_path_dscp_mask(s->engine, &sc->cid, path_id,
                                            label->dscp_mask);
            }
        }
    }
    return 0;
}

static void
cb_path_removed(const xqc_cid_t *cid, uint64_t path_id, void *conn_user_data)
{
    (void)cid;
    mqvpn_server_t *s = server_from_ud(conn_user_data);
    if (s) LOG_I(s, "path removed: path_id=%" PRIu64, path_id);
}

/* ================================================================
 *  H3 connection callbacks
 * ================================================================ */

/* Create the reorder shim engines when enabled locally and not yet present:
 * from cb_h3_conn_create, and from svr_connect_ip_on_request for each
 * re-established tunnel (fresh state each time). Nothing is stamped until the
 * client advertises mqvpn-reorder (tx.peer_reorder_supported). The hash seeds
 * need not match the peer. On alloc failure both stay NULL and traffic goes
 * RAW. */
static void
svr_conn_reorder_engines_init(mqvpn_server_t *s, svr_conn_t *conn)
{
    if (s->config.reorder.mode == MQVPN_REORDER_OFF) return;
    if (conn->reorder_tx || conn->reorder_rx) return; /* already provisioned */

    uint64_t seed_base = now_us();
    conn->reorder_tx = mqvpn_reorder_tx_new(&s->config.reorder, seed_base);
    conn->reorder_rx = mqvpn_reorder_rx_new(&s->config.reorder, seed_base ^ 0x9e3779b9,
                                            svr_reorder_deliver, conn);
    if (!conn->reorder_tx || !conn->reorder_rx) {
        LOG_W(s, "reorder engine alloc failed; falling back to RAW");
        if (conn->reorder_tx) {
            mqvpn_reorder_tx_free(conn->reorder_tx);
            conn->reorder_tx = NULL;
        }
        if (conn->reorder_rx) {
            mqvpn_reorder_rx_free(conn->reorder_rx);
            conn->reorder_rx = NULL;
        }
    }
}

static int
cb_h3_conn_create(xqc_h3_conn_t *h3_conn, const xqc_cid_t *cid, void *conn_user_data)
{
    /* The context cb_accept bound; fill in the H3 fields. */
    svr_conn_t *conn = (svr_conn_t *)conn_user_data;
    if (!conn) return -1;
    mqvpn_server_t *s = conn->server;

    conn->h3_conn = h3_conn;
    /* cid may be misaligned inside xquic's internal structures */
    memcpy(&conn->cid, (const void *)cid, sizeof(conn->cid));

    xqc_h3_conn_set_user_data(h3_conn, conn);
    xqc_h3_ext_datagram_set_user_data(h3_conn, conn);
    xqc_h3_conn_get_peer_addr(h3_conn, (struct sockaddr *)&conn->peer_addr,
                              sizeof(conn->peer_addr), &conn->peer_addrlen);

    svr_conn_reorder_engines_init(s, conn);

    LOG_I(s, "H3 connection created");
    return 0;
}

/* ================================================================
 *  Routed mode: prefixes routed to users' tunnels
 * ================================================================ */

static void
svr_prefix_str(const mqvpn_prefix_t *p, char *buf, size_t len)
{
    char a[INET6_ADDRSTRLEN] = "?";
    inet_ntop(p->af, p->addr, a, sizeof(a));
    snprintf(buf, len, "%s/%d", a, p->plen);
}

/* 1 when p shares an address with the tunnel subnet of its family: routing
 * it to a user would take other clients' tunnel addresses. */
static int
svr_route_hits_pool(const mqvpn_server_t *s, const mqvpn_prefix_t *p)
{
    mqvpn_prefix_t pool;
    memset(&pool, 0, sizeof(pool));
    pool.af = p->af;
    if (p->af == AF_INET) {
        memcpy(pool.addr, &s->pool.base.s_addr, 4);
        pool.plen = s->pool.prefix_len;
    } else {
        if (!s->pool.has_v6) return 0;
        memcpy(pool.addr, &s->pool.base6, 16);
        pool.plen = s->pool.prefix6;
    }
    return mqvpn_prefix_overlaps(p, &pool);
}

/* conn's session ended: no prefix follows it any more. */
static void
svr_routes_forget_conn(mqvpn_server_t *s, const svr_conn_t *conn)
{
    for (int i = 0; i < s->n_routes; i++)
        if (s->routes[i].conn == conn) s->routes[i].conn = NULL;
}

static void
svr_routes_drop_user(mqvpn_server_t *s, const char *username)
{
    int n = 0;
    for (int i = 0; i < s->n_routes; i++)
        if (strcmp(s->routes[i].username, username) != 0) s->routes[n++] = s->routes[i];
    s->n_routes = n;
}

/* conn sent from src (af, 4 or 16 bytes), which is not its tunnel address:
 * 1 when a prefix of its user holds src, and the longest such prefix now
 * follows conn; 0 when none does (a spoofed source). */
static int
svr_route_learn(mqvpn_server_t *s, svr_conn_t *conn, int af, const uint8_t *src)
{
    int best = -1;
    for (int i = 0; i < s->n_routes; i++) {
        if (strcmp(s->routes[i].username, conn->username) != 0 ||
            !mqvpn_prefix_contains(&s->routes[i].pfx, af, src))
            continue;
        if (best < 0 || s->routes[i].pfx.plen > s->routes[best].pfx.plen) best = i;
    }
    if (best < 0) return 0;
    if (s->routes[best].conn != conn) {
        s->routes[best].conn = conn;
        s->routes[best].learned = ++s->route_clock;
        char pfx[INET6_ADDRSTRLEN + 8];
        svr_prefix_str(&s->routes[best].pfx, pfx, sizeof(pfx));
        LOG_I(s, "route %s now via user %s", pfx, conn->username);
    }
    return 1;
}

/* The session a packet for dst goes to, NULL when no prefix holds dst. The
 * longest prefix wins; among the users routing it, the session that sent
 * from it last, else (none did since) any live session of one of them. */
static svr_conn_t *
svr_route_lookup(mqvpn_server_t *s, int af, const uint8_t *dst)
{
    int plen = -1;
    svr_conn_t *target = NULL;
    uint64_t learned = 0;
    for (int i = 0; i < s->n_routes; i++) {
        const mqvpn_prefix_t *p = &s->routes[i].pfx;
        if (p->plen < plen || !mqvpn_prefix_contains(p, af, dst)) continue;
        if (p->plen > plen) {
            plen = p->plen;
            target = NULL;
            learned = 0;
        }
        if (s->routes[i].conn && s->routes[i].learned > learned) {
            target = s->routes[i].conn;
            learned = s->routes[i].learned;
        }
    }
    if (target || plen < 0) return target;
    for (int i = 0; i < s->n_routes; i++) {
        const mqvpn_prefix_t *p = &s->routes[i].pfx;
        if (p->plen != plen || !mqvpn_prefix_contains(p, af, dst)) continue;
        for (int o = 1; o <= MQVPN_ADDR_POOL_MAX; o++) {
            svr_conn_t *c = s->sessions[o];
            if (c && c->tunnel_established &&
                strcmp(c->username, s->routes[i].username) == 0)
                return c;
        }
    }
    return NULL;
}

/* Full per-conn teardown: free the reorder shim engines (allocated in
 * cb_h3_conn_create) and the svr_conn_t itself. Shared by cb_h3_conn_close and
 * the mqvpn_server_destroy defensive sweep so the two sites cannot drift and
 * leak the reorder engines. Does NOT touch the session table / addr pool /
 * disconnect callback — that bookkeeping is close-callback-specific and runs
 * before this is called. */
static void
svr_conn_free(svr_conn_t *conn)
{
    if (!conn) return;
    if (conn->server) svr_routes_forget_conn(conn->server, conn);
    mqvpn_dgram_fq_free(conn->dgram_fq);
    conn->dgram_fq = NULL;
    if (conn->reorder_tx) {
        mqvpn_reorder_tx_free(conn->reorder_tx);
        conn->reorder_tx = NULL;
    }
    if (conn->reorder_rx) {
        mqvpn_reorder_rx_free(conn->reorder_rx);
        conn->reorder_rx = NULL;
    }
    mqvpn_dgram_dedup_free(conn->dgram_dedup);
    conn->dgram_dedup = NULL;
    mqvpn_dedup_rx_free(conn->dedup_rx);
    conn->dedup_rx = NULL;
    /* Clear before calling out, so a re-entrant call cannot release it
     * twice. Scope 0 is transient and never released. */
    mqvpn_server_tx_scope_t scope = conn->tx_scope;
    conn->tx_scope = 0;
    if (scope != 0 && conn->server && conn->server->tops.release_scope)
        conn->server->tops.release_scope(conn->server->transport_ctx, scope);
    free(conn);
}

/* Debug-only session table check: aborts at the tick the table goes
 * inconsistent, rather than as a use-after-free at teardown. No-op under
 * NDEBUG. */
#ifndef NDEBUG
static void
svr_check_session_invariants(const mqvpn_server_t *s)
{
    uint32_t base_h = ntohl(s->pool.base.s_addr);
    int counted = 0, blocked = 0;
    for (int off = 1; off <= MQVPN_ADDR_POOL_MAX; off++) {
        const svr_conn_t *c = s->sessions[off];
        if (!c) continue;
        counted++;
        if (c->dgram_blocked) blocked++;
        /* A registered slot must hold a live address... */
        assert(c->assigned_ip.s_addr != 0 &&
               "session slot points at a conn with no assigned address");
        /* ...that maps back to this slot (a second establishment on the
         * same conn would break this). */
        uint32_t mapped = ntohl(c->assigned_ip.s_addr) - base_h;
        assert(mapped == (uint32_t)off &&
               "session slot offset does not match its conn's assigned address");
    }
    assert(counted == s->n_sessions &&
           "n_sessions disagrees with the non-NULL sessions[] count");
    /* Only registered sessions are ever marked blocked, and a release clears
     * the mark, so a closed conn can never keep TUN reading paused. */
    assert(blocked == s->n_dgram_blocked &&
           "n_dgram_blocked disagrees with the blocked sessions[] count");
    assert(s->n_sessions >= 0 && s->n_sessions <= s->max_clients &&
           "n_sessions outside [0, max_clients]");
}
#else
#  define svr_check_session_invariants(s) ((void)(s))
#endif

/* Whether pool offset `offset` is a pinned (fixed) address: reserved for its
 * user for the server's life, so never returned to dynamic allocation. */
static int
svr_offset_is_pinned(const mqvpn_server_t *s, uint32_t offset)
{
    for (int i = 0; i < s->n_pinned_ips; i++) {
        if (s->pinned_ips[i].offset == offset) return 1;
    }
    return 0;
}

/* Give up pinned entry `idx`'s reservation: back to the pool now, unless a
 * live session holds the address, in which case that session's release
 * returns it (the caller drops or replaces the entry, so the address is no
 * longer pinned by then). The caller updates s->pinned_ips itself. */
static void
svr_unpin_release(mqvpn_server_t *s, int idx)
{
    uint32_t off = s->pinned_ips[idx].offset;
    if (off >= 1 && off <= MQVPN_ADDR_POOL_MAX && s->sessions[off]) return;
    mqvpn_addr_pool_release(&s->pool, &s->pinned_ips[idx].ip);
}

/* Lease slot for `username`: its existing entry, else a free one, else the
 * least recently used entry of a name that is NOT a configured user. Names a
 * shared-key client picks with x-user (or "(global)") are unbounded, so they
 * may displace each other but never a configured user's lease, and never
 * fill the table against configured users. -1 when every slot holds a
 * configured user. */
static int
svr_lease_slot(const mqvpn_server_t *s, const char *username)
{
    int free_slot = -1, lru = -1;
    for (int i = 0; i < MQVPN_MAX_USERS; i++) {
        if (s->leases[i].offset == 0) {
            if (free_slot < 0) free_slot = i;
            continue;
        }
        if (strcmp(s->leases[i].username, username) == 0) return i;
        int configured = 0;
        for (int u = 0; u < s->config.n_users; u++) {
            if (strcmp(s->config.users[u].name, s->leases[i].username) == 0) {
                configured = 1;
                break;
            }
        }
        if (!configured && (lru < 0 || s->leases[i].last_use < s->leases[lru].last_use))
            lru = i;
    }
    return free_slot >= 0 ? free_slot : lru;
}

/* Deregister `conn`'s session and release its pool address(es), then zero the
 * conn-scoped tunnel fields so the conn can host a fresh CONNECT-IP
 * establishment. The dedup window and the copy filter are always freed; the
 * address and session part is a no-op when the conn never completed an
 * ADDRESS_ASSIGN (assigned_ip zero — including after fail_release_ip). Shared
 * by cb_h3_conn_close (conn teardown) and svr_connect_ip_on_request
 * (re-establishment after the previous tunnel stream closed) so the two
 * release paths cannot drift. */
static void
svr_session_release(mqvpn_server_t *s, svr_conn_t *conn)
{
    /* released whether or not an address was assigned */
    mqvpn_dedup_rx_free(conn->dedup_rx);
    conn->dedup_rx = NULL;
    mqvpn_dgram_dedup_free(conn->dgram_dedup);
    conn->dgram_dedup = NULL;
    conn->dedup_dropped_cnt = 0;
    conn->dedup_too_old_cnt = 0;
    svr_routes_forget_conn(s, conn);

    if (!conn->assigned_ip.s_addr) return;

    /* A session that closes while blocked must not keep counting toward the
     * all-blocked TUN pause. */
    svr_conn_set_dgram_blocked(s, conn, 0);

    uint32_t offset = ntohl(conn->assigned_ip.s_addr) - ntohl(s->pool.base.s_addr);
    if (offset > 0 && offset <= MQVPN_ADDR_POOL_MAX && s->sessions[offset] == conn) {
        s->sessions[offset] = NULL;
        s->n_sessions--;
        char ip_str[INET_ADDRSTRLEN];
        inet_ntop(AF_INET, &conn->assigned_ip, ip_str, sizeof(ip_str));
        LOG_I(s, "session removed: %s (active=%d user=%s)", ip_str, s->n_sessions,
              conn->username);

        if (s->cbs.on_client_disconnected)
            s->cbs.on_client_disconnected(offset, MQVPN_ERR_CLOSED, s->user_ctx);
    }

    /* Pinned IPs are permanently reserved — skip lease/release */
    if (!svr_offset_is_pinned(s, offset)) {
        /* Save lease so the user gets the same IP on reconnect */
        if (conn->username[0]) {
            int slot = svr_lease_slot(s, conn->username);
            if (slot >= 0) {
                snprintf(s->leases[slot].username, sizeof(s->leases[slot].username), "%s",
                         conn->username);
                s->leases[slot].offset = offset;
                s->leases[slot].last_use = ++s->lease_clock;
            } else {
                LOG_W(s, "lease table full, could not save lease for '%s'",
                      conn->username);
            }
        }
        mqvpn_addr_pool_release(&s->pool, &conn->assigned_ip);
    }

    memset(&conn->assigned_ip, 0, sizeof(conn->assigned_ip));
    conn->has_v6 = 0;
    memset(&conn->assigned_ip6, 0, sizeof(conn->assigned_ip6));
    conn->masque_stream_id = 0;
    conn->tunnel_established = 0;
    conn->peer_reorder_supported = 0;
    conn->session_gen++;
    /* packets queued for this tunnel must not reach a later one; this can run
     * inside a send of the queue's own drain (see mqvpn_dgram_fq_free) */
    svr_fq_count_drops(conn);
    mqvpn_dgram_fq_free(conn->dgram_fq);
    conn->dgram_fq = NULL;
    conn->dgram_fq_dropped_logged = 0;
    conn->dgram_fq_dropped_counted = 0;

    /* Tunnel-generation fence for the reorder shim: free the engines with the
     * session so packets buffered under the old tunnel (possibly a re-assigned
     * inner address) can never flush into a later generation.
     * svr_connect_ip_on_request re-provisions fresh engines on
     * re-establishment; on the conn-close path svr_conn_free's own frees
     * become no-ops. */
    if (conn->reorder_tx) {
        mqvpn_reorder_tx_free(conn->reorder_tx);
        conn->reorder_tx = NULL;
    }
    if (conn->reorder_rx) {
        mqvpn_reorder_rx_free(conn->reorder_rx);
        conn->reorder_rx = NULL;
    }

    svr_check_session_invariants(s);
}

/* Drop a live session now and close its connection. The release is synchronous,
 * so the slot and the address are free before the caller continues; the
 * connection's later cb_h3_conn_close finds assigned_ip == 0 and does nothing. */
static void
svr_evict_session(mqvpn_server_t *s, svr_conn_t *conn)
{
    svr_session_release(s, conn);
    xqc_h3_conn_close(s->engine, &conn->cid);
}

/* xquic refuses sends on a closing connection but keeps it for 3×PTO: end the
 * session now, not at teardown. Before cb_accept, conn_user_data is the
 * server itself (no SVR_CONN_TAG), which has no session to end. */
static xqc_int_t
cb_conn_closing(xqc_connection_t *xconn, const xqc_cid_t *cid, xqc_int_t err_code,
                void *conn_user_data)
{
    (void)xconn;
    (void)cid;
    (void)err_code;
    svr_conn_t *conn = (svr_conn_t *)conn_user_data;
    if (conn && conn->tag == SVR_CONN_TAG) svr_session_release(conn->server, conn);
    return XQC_OK;
}

/* svr_auth_check matches a login to the first user holding the key, so a later
 * user with the same key is never selected. Warn when that hides a reservation. */
static void
svr_warn_shared_keys(mqvpn_server_t *s)
{
    for (int i = 0; i < s->config.n_users; i++) {
        if (s->config.users[i].key[0] == '\0') continue;
        for (int j = i + 1; j < s->config.n_users; j++) {
            if (strcmp(s->config.users[i].key, s->config.users[j].key) != 0) continue;
            if (!s->config.users[i].ip4 && !s->config.users[j].ip4) continue;
            LOG_W(s,
                  "users %s and %s share a key: logins are matched to %s, so %s's "
                  "settings are never used",
                  s->config.users[i].name, s->config.users[j].name,
                  s->config.users[i].name, s->config.users[j].name);
        }
    }
}

static int
cb_h3_conn_close(xqc_h3_conn_t *h3_conn, const xqc_cid_t *cid, void *conn_user_data)
{
    (void)h3_conn;
    svr_conn_t *conn = (svr_conn_t *)conn_user_data;
    if (!conn) return 0;

    mqvpn_server_t *s = conn->server;
    svr_log_conn_stats(s, "server conn stats", conn->username, cid ? cid : &conn->cid);
    LOG_I(s,
          "server dgram summary: acked=%" PRIu64 " lost=%" PRIu64 " dropped=%" PRIu64
          " src_mismatch=%" PRIu64 " (user=%s)",
          conn->dgram_acked_cnt, conn->dgram_lost_cnt, conn->dgram_dropped_cnt,
          conn->src_mismatch_cnt, conn->username);

    svr_session_release(s, conn);

    LOG_I(s, "H3 connection closed (user=%s)", conn->username);
    svr_conn_free(conn);
    return 0;
}

static void
cb_h3_handshake_finished(xqc_h3_conn_t *h3_conn, void *conn_user_data)
{
    svr_conn_t *conn = (svr_conn_t *)conn_user_data;
    LOG_I(conn->server, "H3 handshake finished (key exchange %s)",
          mqvpn_tls_group_name(xqc_h3_conn_get_ssl(h3_conn)));
}

/* ================================================================
 *  MASQUE session handling
 * ================================================================ */

/* Canned error responses. Callers on the read-notify path ignore the result:
 * returning an error from the callback would close the whole H3 connection. */
static int
svr_masque_send_403(xqc_h3_request_t *h3_request)
{
    xqc_http_header_t resp[] = {
        {.name = {.iov_base = ":status", .iov_len = 7},
         .value = {.iov_base = "403", .iov_len = 3},
         .flags = 0},
    };
    xqc_http_headers_t hdrs = {.headers = resp, .count = 1, .capacity = 1};
    return xqc_h3_request_send_headers(h3_request, &hdrs, 1) < 0 ? -1 : 0;
}

/* Unrecognized :protocol, or no Extended CONNECT: 501. */
static int
svr_masque_send_501(xqc_h3_request_t *h3_request)
{
    xqc_http_header_t resp[] = {
        {.name = {.iov_base = ":status", .iov_len = 7},
         .value = {.iov_base = "501", .iov_len = 3},
         .flags = 0},
    };
    xqc_http_headers_t hdrs = {.headers = resp, .count = 1, .capacity = 1};
    return xqc_h3_request_send_headers(h3_request, &hdrs, 1) < 0 ? -1 : 0;
}

/* Second CONNECT-IP request on a connection that holds a tunnel: 409. One
 * tunnel per H3 connection; refusing the request keeps the existing tunnel
 * working. RFC 9484 §4.1 leaves this to proxy policy. */
static int
svr_masque_send_409(xqc_h3_request_t *h3_request)
{
    xqc_http_header_t resp[] = {
        {.name = {.iov_base = ":status", .iov_len = 7},
         .value = {.iov_base = "409", .iov_len = 3},
         .flags = 0},
    };
    xqc_http_headers_t hdrs = {.headers = resp, .count = 1, .capacity = 1};
    return xqc_h3_request_send_headers(h3_request, &hdrs, 1) < 0 ? -1 : 0;
}

/* Most capsule bytes a stream may have waiting for xquic. Setup and control
 * capsules are a few dozen bytes; a backlog this large means the peer stopped
 * reading its stream. */
#define SVR_TX_PEND_MAX 16384

/* Write capsule bytes on a CONNECT-IP stream, in order.
 * xqc_h3_request_send_body may take only part of the data (stream flow
 * control); dropping the rest would cut a capsule in half and desync the
 * peer's capsule parser, so the remainder is kept in stream->tx_pend, later
 * capsules queue behind it, and cb_request_write flushes it. Returns 0 when
 * everything was written or queued, else the negative send error (or -1 when
 * the backlog would exceed SVR_TX_PEND_MAX or cannot be allocated). */
static ssize_t
svr_stream_send_capsule(svr_stream_t *stream, const uint8_t *buf, size_t len)
{
    size_t off = 0;
    if (stream->tx_pend_len == 0) {
        ssize_t n =
            xqc_h3_request_send_body(stream->h3_request, (unsigned char *)buf, len, 0);
        if (n == -XQC_EAGAIN) n = 0;
        if (n < 0) return n;
        off = (size_t)n;
        if (off >= len) return 0;
    }
    size_t rest = len - off;
    if (stream->tx_pend_len + rest > SVR_TX_PEND_MAX) return -1;
    uint8_t *nb = realloc(stream->tx_pend, stream->tx_pend_len + rest);
    if (!nb) return -1;
    memcpy(nb + stream->tx_pend_len, buf + off, rest);
    stream->tx_pend = nb;
    stream->tx_pend_len += rest;
    return 0;
}

/* Push the stream's capsule backlog (write notify). Returns 0, or the
 * negative send error. */
static ssize_t
svr_stream_flush_capsules(svr_stream_t *stream)
{
    if (stream->tx_pend_len == 0) return 0;
    ssize_t n = xqc_h3_request_send_body(stream->h3_request, stream->tx_pend,
                                         stream->tx_pend_len, 0);
    if (n == -XQC_EAGAIN) return 0;
    if (n < 0) return n;
    size_t done = (size_t)n > stream->tx_pend_len ? stream->tx_pend_len : (size_t)n;
    memmove(stream->tx_pend, stream->tx_pend + done, stream->tx_pend_len - done);
    stream->tx_pend_len -= done;
    return 0;
}

/* Address pool exhausted: 503, so the client sees a clean refusal on this
 * stream instead of a 200 followed by a torn-down connection. 0.16.x clients
 * treat it like any other non-200 response. */
static int
svr_masque_send_503(xqc_h3_request_t *h3_request)
{
    xqc_http_header_t resp[] = {
        {.name = {.iov_base = ":status", .iov_len = 7},
         .value = {.iov_base = "503", .iov_len = 3},
         .flags = 0},
    };
    xqc_http_headers_t hdrs = {.headers = resp, .count = 1, .capacity = 1};
    return xqc_h3_request_send_headers(h3_request, &hdrs, 1) < 0 ? -1 : 0;
}

/* Pool offset of `ip` (dotted IPv4 inside the client pool, .1 included), or
 * -1. Shared by set_user_fixed_ip and fixed_ip_available. */
static int
svr_fixed_ip_offset(const mqvpn_server_t *s, const char *ip, uint32_t *off)
{
    struct in_addr a;
    if (inet_pton(AF_INET, ip, &a) != 1) return -1;
    uint32_t base_h = ntohl(s->pool.base.s_addr);
    uint32_t addr_h = ntohl(a.s_addr);
    if (addr_h <= base_h || addr_h - base_h > s->pool.pool_size) return -1;
    *off = addr_h - base_h;
    return 0;
}

/* Index of `username`'s pinned (fixed) address in s->pinned_ips, or -1. */
static int
svr_pinned_index(const mqvpn_server_t *s, const char *username)
{
    if (!username[0]) return -1;
    for (int i = 0; i < s->n_pinned_ips; i++) {
        if (strcmp(s->pinned_ips[i].username, username) == 0) return i;
    }
    return -1;
}

/* Established sessions that authenticated with conn's credential, not
 * counting conn itself nor the session at offset `skip_off` (a pinned
 * user's old tunnel, which this request supersedes; 0 = none). */
static int
svr_identity_sessions(const mqvpn_server_t *s, const svr_conn_t *conn, uint32_t skip_off)
{
    int n = 0;
    for (uint32_t i = 1; i <= MQVPN_ADDR_POOL_MAX; i++) {
        const svr_conn_t *o = s->sessions[i];
        if (!o || o == conn || i == skip_off) continue;
        if (strcmp(o->auth_identity, conn->auth_identity) == 0) n++;
    }
    return n;
}

/* Admission, address allocation, 200 and the setup capsules for an
 * authenticated CONNECT-IP request. Returns 0 when the request was answered,
 * with the tunnel up or with a canned refusal (role REJECTED); -1 only for a
 * failure after the 200 went out, which the caller's read notify escalates
 * to closing the H3 connection. */
static void svr_negotiate_scheduler(mqvpn_server_t *s, svr_conn_t *conn,
                                    const svr_req_headers_t *hdrs);

static int
svr_masque_send_response(xqc_h3_request_t *h3_request, svr_stream_t *stream,
                         const svr_req_headers_t *req_hdrs)
{
    svr_conn_t *conn = stream->conn;
    mqvpn_server_t *s = conn->server;
    ssize_t ret;

    /* A pinned user reconnecting before its old tunnel timed out supersedes
     * that tunnel (same offset, see the registration below), so the old
     * session's slot is not counted against max_clients. */
    int pinned_idx = svr_pinned_index(s, conn->username);
    int n_after = s->n_sessions;
    uint32_t superseded_off = 0;
    if (pinned_idx >= 0) {
        uint32_t poff = s->pinned_ips[pinned_idx].offset;
        if (poff >= 1 && poff <= MQVPN_ADDR_POOL_MAX && s->sessions[poff] &&
            s->sessions[poff] != conn) {
            n_after--;
            superseded_off = poff;
        }
    }
    if (n_after >= s->max_clients) {
        LOG_W(s, "max clients reached (%d), rejecting (user=%s)", s->max_clients,
              conn->username);
        svr_masque_send_403(h3_request);
        /* return 0, not -1: this is xquic's H3 request read-notify callback
         * (cb_request_read -> svr_connect_ip_on_request -> here). A
         * nonzero return escalates into a connection-level H3_FRAME_ERROR
         * close (xqc_h3_stream_process_request) instead of just this
         * stream's clean 403 — see svr_masque_send_403's doc comment. */
        stream->role = SVR_STREAM_ROLE_REJECTED;
        return 0;
    }

    /* Per-credential cap (MaxSessionsPerUser): keeps one credential, the
     * shared global key in particular, from taking every max_clients slot.
     * Same 403 as max_clients, which clients treat as an auth failure. */
    if (s->max_sessions_per_user > 0 && conn->auth_identity[0] &&
        svr_identity_sessions(s, conn, superseded_off) >= s->max_sessions_per_user) {
        if (svr_log_rl_allow(s, &s->rl_user_cap, 10, MQVPN_LOG_WARN,
                             "max sessions per user reached"))
            LOG_W(s,
                  "max sessions per user reached (%d), rejecting (credential=%s user=%s)",
                  s->max_sessions_per_user, conn->auth_identity, conn->username);
        svr_masque_send_403(h3_request);
        stream->role = SVR_STREAM_ROLE_REJECTED; /* return 0: see the 403 above */
        return 0;
    }

    /* 1. Allocate the client IP before answering, so that pool exhaustion
     * can still be refused with a status on this stream. */

    /* 1a. Fixed (pinned) IP for this user — already reserved in pool */
    if (pinned_idx >= 0) {
        conn->assigned_ip = s->pinned_ips[pinned_idx].ip;
        char ip_str[INET_ADDRSTRLEN];
        inet_ntop(AF_INET, &conn->assigned_ip, ip_str, sizeof(ip_str));
        LOG_I(s, "assigned fixed IP %s to user %s", ip_str, conn->username);
        goto ip_assigned;
    }

    /* 1b. Restore previous lease for named users */
    if (conn->username[0]) {
        for (int i = 0; i < MQVPN_MAX_USERS; i++) {
            if (s->leases[i].offset == 0) continue;
            if (strcmp(s->leases[i].username, conn->username) != 0) continue;
            if (mqvpn_addr_pool_alloc_at(&s->pool, s->leases[i].offset,
                                         &conn->assigned_ip) == 0) {
                s->leases[i].last_use = ++s->lease_clock;
                char ip_str[INET_ADDRSTRLEN];
                inet_ntop(AF_INET, &conn->assigned_ip, ip_str, sizeof(ip_str));
                LOG_I(s, "restored leased IP %s for user '%s'", ip_str, conn->username);
                goto ip_assigned;
            }
            /* Lease exists but offset is taken — fall through to normal alloc */
            break;
        }
    }
    if (mqvpn_addr_pool_alloc(&s->pool, &conn->assigned_ip) < 0) {
        LOG_E(s, "IP pool exhausted (user=%s)", conn->username);
        memset(&conn->assigned_ip, 0, sizeof(conn->assigned_ip));
        svr_masque_send_503(h3_request);
        stream->role = SVR_STREAM_ROLE_REJECTED; /* return 0: see the 403 above */
        return 0;
    }
ip_assigned:;

    /* Only a connection that gets the 200 may swap its scheduler; the echo
     * below carries the post-swap value. */
    svr_negotiate_scheduler(s, conn, req_hdrs);

    /* 2. Send 200 response headers */
    xqc_http_header_t resp_hdrs[5] = {
        {.name = {.iov_base = ":status", .iov_len = 7},
         .value = {.iov_base = "200", .iov_len = 3},
         .flags = 0},
        {.name = {.iov_base = "capsule-protocol", .iov_len = 16},
         .value = {.iov_base = "?1", .iov_len = 2},
         .flags = 0},
    };
    int resp_count = 2;
    /* Echo mqvpn-reorder only when it is enabled here, the rx engine exists
     * and the client advertised it: without the engine the client would stamp
     * packets this side then drops. */
    if (mqvpn_reorder_should_advertise(s->config.reorder.mode, conn->reorder_rx) &&
        conn->peer_reorder_supported) {
        resp_hdrs[resp_count].name =
            (struct iovec){.iov_base = MQVPN_REORDER_HDR_NAME,
                           .iov_len = sizeof(MQVPN_REORDER_HDR_NAME) - 1};
        resp_hdrs[resp_count].value =
            (struct iovec){.iov_base = MQVPN_REORDER_HDR_VALUE,
                           .iov_len = sizeof(MQVPN_REORDER_HDR_VALUE) - 1};
        resp_hdrs[resp_count].flags = 0;
        resp_count++;
    }
    /* The window was allocated only for a client that advertised mqvpn-dedup
     * while the server has it on, so the window is the whole condition. */
    if (conn->dedup_rx) {
        resp_hdrs[resp_count].name =
            (struct iovec){.iov_base = MQVPN_DEDUP_HDR_NAME,
                           .iov_len = sizeof(MQVPN_DEDUP_HDR_NAME) - 1};
        resp_hdrs[resp_count].value =
            (struct iovec){.iov_base = MQVPN_DEDUP_HDR_VALUE,
                           .iov_len = sizeof(MQVPN_DEDUP_HDR_VALUE) - 1};
        resp_hdrs[resp_count].flags = 0;
        resp_count++;
        LOG_I(s, "client advertised mqvpn-dedup");
    }
    /* Always echo the scheduler this connection runs, whether or not the
     * client asked: lets a client tell "server default" from "applied". */
    const char *eff_name = mqvpn_sched_to_name(conn->eff_sched);
    resp_hdrs[resp_count].name = (struct iovec){
        .iov_base = MQVPN_SCHED_HDR_NAME, .iov_len = sizeof(MQVPN_SCHED_HDR_NAME) - 1};
    resp_hdrs[resp_count].value =
        (struct iovec){.iov_base = (void *)eff_name, .iov_len = strlen(eff_name)};
    resp_hdrs[resp_count].flags = 0;
    resp_count++;
    xqc_http_headers_t hdrs = {
        .headers = resp_hdrs,
        .count = resp_count,
        .capacity = 5,
    };
    ret = xqc_h3_request_send_headers(h3_request, &hdrs, 0);
    if (ret < 0) {
        LOG_E(s, "send 200 headers: %zd (user=%s)", ret, conn->username);
        goto fail_release_ip;
    }
    stream->header_sent = 1;
    conn->masque_stream_id = xqc_h3_stream_id(h3_request);

    /* 3. ADDRESS_ASSIGN capsule */
    uint8_t addr_payload[64];
    uint8_t ip_bytes[4];
    memcpy(ip_bytes, &conn->assigned_ip.s_addr, 4);
    addr_payload[0] = 0x00; /* request_id=0 */
    addr_payload[1] = 4;    /* IPv4 */
    memcpy(addr_payload + 2, ip_bytes, 4);
    addr_payload[6] = 32; /* /32 */
    size_t addr_written = 7;

    uint8_t capsule_buf[128];
    size_t cap_written = 0;
    xqc_int_t xret = xqc_h3_ext_capsule_encode(
        capsule_buf, sizeof(capsule_buf), &cap_written, XQC_H3_CAPSULE_ADDRESS_ASSIGN,
        addr_payload, addr_written);
    if (xret != XQC_OK) {
        LOG_E(s, "capsule encode ADDRESS_ASSIGN: %d (user=%s)", xret, conn->username);
        goto fail_release_ip;
    }
    ret = svr_stream_send_capsule(stream, capsule_buf, cap_written);
    if (ret < 0) {
        LOG_E(s, "send ADDRESS_ASSIGN: %zd (user=%s)", ret, conn->username);
        goto fail_release_ip;
    }

    char ip_str[INET_ADDRSTRLEN];
    inet_ntop(AF_INET, &conn->assigned_ip, ip_str, sizeof(ip_str));
    LOG_I(s, "ADDRESS_ASSIGN: client=%s/32 (user=%s)", ip_str, conn->username);

    /* 3b. IPv6 ADDRESS_ASSIGN
     *
     * Treat encode/send failure as fatal (matching IPv4 above): a send_body
     * failure here means the same H3 stream that just succeeded for v4 is
     * now broken, so "fall back to v4-only" isn't reachable — the next
     * ROUTE_ADV v4 send would also fail. has_v6 is assigned only AFTER the
     * capsule is successfully sent so fail_release_ip doesn't have to
     * reason about half-set v6 state. */
    /* get6 cannot fail for a pool offset (init6 checked the prefix holds
     * them all); a failure would mean no in-prefix address, so no v6. */
    struct in6_addr v6;
    uint32_t ip_offset = ntohl(conn->assigned_ip.s_addr) - ntohl(s->pool.base.s_addr);
    if (s->pool.has_v6 && mqvpn_addr_pool_get6(&s->pool, ip_offset, &v6) == 0) {
        uint8_t a6_payload[32];
        size_t a6_off = 0;
        a6_payload[a6_off++] = 0x00;
        a6_payload[a6_off++] = 6;
        memcpy(a6_payload + a6_off, &v6, 16);
        a6_off += 16;
        /* /128 = this client's own address. A shorter prefix would need zero host
         * bits and would permit the whole prefix as sources — more than
         * forward_inner_ip's exact match (RFC 9484 §4.7.1). The client widens its
         * interface width locally (mqvpn_tunnel_prefix6_effective). */
        a6_payload[a6_off++] = 128;

        uint8_t cap6_buf[64];
        size_t cap6_written = 0;
        xret =
            xqc_h3_ext_capsule_encode(cap6_buf, sizeof(cap6_buf), &cap6_written,
                                      XQC_H3_CAPSULE_ADDRESS_ASSIGN, a6_payload, a6_off);
        if (xret != XQC_OK) {
            LOG_E(s, "capsule encode ADDRESS_ASSIGN (IPv6): %d (user=%s)", xret,
                  conn->username);
            goto fail_release_ip;
        }
        ret = svr_stream_send_capsule(stream, cap6_buf, cap6_written);
        if (ret < 0) {
            LOG_E(s, "send ADDRESS_ASSIGN (IPv6): %zd (user=%s)", ret, conn->username);
            goto fail_release_ip;
        }

        conn->assigned_ip6 = v6;
        conn->has_v6 = 1;

        char v6str[INET6_ADDRSTRLEN];
        inet_ntop(AF_INET6, &conn->assigned_ip6, v6str, sizeof(v6str));
        LOG_I(s, "ADDRESS_ASSIGN: client=%s/128 (user=%s)", v6str, conn->username);
    }

    /* 4. ROUTE_ADVERTISEMENT (0.0.0.0 — 255.255.255.255) */
    uint8_t route_payload[32];
    size_t rp_off = 0;
    route_payload[rp_off++] = 4;
    memset(route_payload + rp_off, 0, 4);
    rp_off += 4;
    memset(route_payload + rp_off, 0xFF, 4);
    rp_off += 4;
    route_payload[rp_off++] = 0;

    uint8_t route_capsule[64];
    size_t rc_written = 0;
    xret = xqc_h3_ext_capsule_encode(route_capsule, sizeof(route_capsule), &rc_written,
                                     XQC_H3_CAPSULE_ROUTE_ADVERTISEMENT, route_payload,
                                     rp_off);
    if (xret != XQC_OK) {
        LOG_E(s, "capsule encode ROUTE_ADVERTISEMENT: %d (user=%s)", xret,
              conn->username);
        goto fail_release_ip;
    }
    ret = svr_stream_send_capsule(stream, route_capsule, rc_written);
    if (ret < 0) {
        LOG_E(s, "send ROUTE_ADVERTISEMENT: %zd (user=%s)", ret, conn->username);
        goto fail_release_ip;
    }

    /* 4b. IPv6 ROUTE_ADVERTISEMENT — only sent if v6 ADDRESS_ASSIGN succeeded,
     * so guard on conn->has_v6 (not s->pool.has_v6) for consistency. */
    if (conn->has_v6) {
        uint8_t r6_payload[48];
        size_t r6_off = 0;
        r6_payload[r6_off++] = 6;
        memset(r6_payload + r6_off, 0x00, 16);
        r6_off += 16;
        memset(r6_payload + r6_off, 0xFF, 16);
        r6_off += 16;
        r6_payload[r6_off++] = 0;

        uint8_t r6_capsule[80];
        size_t r6c_written = 0;
        xret = xqc_h3_ext_capsule_encode(r6_capsule, sizeof(r6_capsule), &r6c_written,
                                         XQC_H3_CAPSULE_ROUTE_ADVERTISEMENT, r6_payload,
                                         r6_off);
        if (xret != XQC_OK) {
            LOG_E(s, "capsule encode ROUTE_ADVERTISEMENT (IPv6): %d (user=%s)", xret,
                  conn->username);
            goto fail_release_ip;
        }
        ret = svr_stream_send_capsule(stream, r6_capsule, r6c_written);
        if (ret < 0) {
            LOG_E(s, "send ROUTE_ADVERTISEMENT (IPv6): %zd (user=%s)", ret,
                  conn->username);
            goto fail_release_ip;
        }
    }

    conn->tunnel_established = 1;

    /* Register in session table */
    uint32_t ip_off = ntohl(conn->assigned_ip.s_addr) - ntohl(s->pool.base.s_addr);
    if (ip_off > 0 && ip_off <= MQVPN_ADDR_POOL_MAX) {
        svr_conn_t *old = s->sessions[ip_off];
        if (old && old != conn) {
            /* A fixed IP can map two live connections to one offset when a
             * client reconnects before its old tunnel times out. Supersede
             * the old one through the shared release path: it drops the
             * registration (so n_sessions stays right and the slot never
             * dangles), zeroes the old conn's tunnel state so its own later
             * release is a no-op, and keeps the pinned offset reserved
             * (only a pinned offset can collide: set_user_fixed_ip reserves
             * with alloc_at, which fails while the address is live). Then
             * close the old conn. */
            char old_ip[INET_ADDRSTRLEN];
            inet_ntop(AF_INET, &conn->assigned_ip, old_ip, sizeof(old_ip));
            LOG_I(s, "user %s reconnected: closing the previous session holding %s",
                  conn->username, old_ip);
            svr_session_release(s, old);
            if (s->engine) xqc_h3_conn_close(s->engine, &old->cid);
        }
        s->sessions[ip_off] = conn;
        s->n_sessions++;
    }
    svr_check_session_invariants(s);
    LOG_I(s, "MASQUE tunnel established (stream_id=%" PRIu64 ", clients=%d user=%s)",
          conn->masque_stream_id, s->n_sessions, conn->username);

    /* Notify platform of client connection */
    if (s->cbs.on_client_connected) {
        mqvpn_tunnel_info_t client_info = {0};
        client_info.struct_size = sizeof(client_info);
        memcpy(client_info.assigned_ip, &conn->assigned_ip.s_addr, 4);
        client_info.assigned_prefix = 32;
        memcpy(client_info.server_ip, &s->pool.base.s_addr, 4);
        client_info.server_prefix = (uint8_t)s->pool.prefix_len;
        int client_mtu = IPV6_MIN_MTU;
        if (conn->dgram_mss > 0) {
            size_t udp_mss = xqc_h3_ext_masque_udp_mss(
                conn->dgram_mss, conn->masque_stream_id, MQVPN_CTX_IP);
            if (udp_mss >= 68) client_mtu = (int)udp_mss;
        }
        /* §9: when the reorder shim is in use, each stamped inner packet
         * carries the reorder header, so the usable inner MTU shrinks by its
         * length, and only when this client negotiated the shim (the echo
         * above). Taken off the datagram budget before the TUN-MTU cap, as on
         * the client, so a TUN MTU that fits under the budget is kept as is. */
        if (mqvpn_reorder_should_advertise(s->config.reorder.mode, conn->reorder_rx) &&
            conn->peer_reorder_supported) {
            client_mtu -= (int)mqvpn_dgram_ext_overhead(1, 0);
            if (conn->has_v6 && client_mtu < IPV6_MIN_MTU) client_mtu = IPV6_MIN_MTU;
        }
        if (s->tun_mtu > 0 && client_mtu > s->tun_mtu) {
            LOG_D(s, "capping client MTU %d to TUN MTU %d (user=%s)", client_mtu,
                  s->tun_mtu, conn->username);
            client_mtu = s->tun_mtu;
        }
        client_info.mtu = client_mtu;
        if (conn->has_v6) {
            memcpy(client_info.assigned_ip6, &conn->assigned_ip6, 16);
            client_info.assigned_prefix6 = (uint8_t)s->pool.prefix6;
            client_info.has_v6 = 1;
        }
        s->cbs.on_client_connected(&client_info, ip_off, s->user_ctx);
    }
    return 0;

fail_release_ip:
    /* A pinned address stays reserved for its user, as in svr_session_release. */
    if (!svr_offset_is_pinned(s, ntohl(conn->assigned_ip.s_addr) -
                                     ntohl(s->pool.base.s_addr)))
        mqvpn_addr_pool_release(&s->pool, &conn->assigned_ip);
    memset(&conn->assigned_ip, 0, sizeof(conn->assigned_ip));
    /* Defensive: these are still zero on every path here. */
    conn->has_v6 = 0;
    memset(&conn->assigned_ip6, 0, sizeof(conn->assigned_ip6));
    conn->masque_stream_id = 0;
    return -1;
}

/* ================================================================
 *  H3 request callbacks
 * ================================================================ */

static int
cb_request_create(xqc_h3_request_t *h3_request, void *strm_user_data)
{
    (void)strm_user_data;
    svr_conn_t *conn = xqc_h3_get_conn_user_data_by_request(h3_request);

    /* calloc zero-inits role to SVR_STREAM_ROLE_UNKNOWN. */
    svr_stream_t *stream = calloc(1, sizeof(*stream));
    if (!stream) return -1;
    stream->conn = conn;
    stream->h3_request = h3_request;
    xqc_h3_request_set_user_data(h3_request, stream);
    return 0;
}

static int
cb_request_close(xqc_h3_request_t *h3_request, void *strm_user_data)
{
    (void)h3_request;
    svr_stream_t *stream = (svr_stream_t *)strm_user_data;
    if (stream) {
        /* Only the CONNECT-IP tunnel stream owns tunnel_established — a
         * closing non-tunnel stream (per-flow connect-tcp, or a 501'd
         * unknown request) on the same H3 connection must not flip the
         * tunnel dead. Mirrors the client-side role gate in
         * mqvpn_client.c's cb_request_close.
         *
         * conn->connect_ip_stream is cleared only when it points at THIS
         * stream: a rejected request (403/503) never owned the tunnel, and
         * its close must not drop the pointer of a tunnel that another
         * stream established meanwhile.
         *
         * RFC 9484 §4.1 ties the tunnel's lifetime to its request stream, so
         * a CONNECT_IP stream also tears down the WHOLE session here
         * (sessions[] entry, pool address, on_client_disconnected, reorder
         * engines) — not just tunnel_established. Otherwise a client that
         * closes its tunnel stream but keeps the H3 connection open pins a
         * pool address and a max_clients slot until the connection dies.
         * Safe on every path: xquic destroys streams before conn_close_notify
         * (xqc_conn.c "destroy streams, must before conn_close_notify"), so
         * the later cb_h3_conn_close release is an idempotent no-op; a
         * CONNECT_IP stream that never established has assigned_ip==0 and
         * the release no-ops. The closing CONNECT_IP stream is always the
         * current tunnel owner: a duplicate request is 409'd with role
         * UNKNOWN, and a re-establishment is preceded by the previous
         * release. */
        if (stream->conn && stream->conn->connect_ip_stream == stream)
            stream->conn->connect_ip_stream = NULL;
        if (stream->conn && stream->role == SVR_STREAM_ROLE_CONNECT_IP)
            svr_session_release(stream->conn->server, stream->conn);
#ifdef MQVPN_HYBRID_TCP_EGRESS_ENABLED
        /* The stream can close while its egress flow is still connecting or
         * active: destroy the flow. A flow already destroyed has NULLed this
         * field, and destroy never touches h3_request. */
        if (stream->role == SVR_STREAM_ROLE_CONNECT_TCP && stream->conn &&
            stream->tcp_egress_flow) {
            svr_tcp_egress_flow_destroy(stream->conn->server, stream->tcp_egress_flow);
        }
#endif
        free(stream->capsule_buf);
        free(stream->tx_pend);
        free(stream);
    }
    return 0;
}

/* svr_req_headers_t is shared with src/hybrid/tcp_egress.c — defined in
 * mqvpn_server_internal.h (see that header for why only this struct + two
 * accessor functions moved, not the rest of this file's internals). */

/* "Bearer <token>" from an authorization header value. RFC 9110 §11.1 makes
 * the auth-scheme case-insensitive and §11.4 separates it from the
 * credentials with 1*SP. Leaves *tok untouched when the value is not a
 * Bearer credential with a non-empty token. */
static void
svr_parse_bearer(const char *v, size_t len, const char **tok, size_t *tok_len)
{
    static const char scheme[] = "bearer";
    const size_t slen = sizeof(scheme) - 1;
    if (len <= slen + 1) return; /* scheme, one SP, at least one token byte */
    for (size_t i = 0; i < slen; i++) {
        char c = v[i];
        if (c >= 'A' && c <= 'Z') c = (char)(c - 'A' + 'a');
        if (c != scheme[i]) return;
    }
    size_t p = slen;
    if (v[p] != ' ') return;
    while (p < len && v[p] == ' ')
        p++;
    if (p == len) return;
    *tok = v + p;
    *tok_len = len - p;
}

/* Walks the header list into `out` only — no conn state is written here.
 * In particular the mqvpn-reorder advertisement is reported via
 * out->has_reorder_hdr and applied to conn->peer_reorder_supported only by
 * svr_connect_ip_on_request when the request actually establishes the
 * tunnel: any request on the connection reaches this parser (duplicate
 * CONNECT-IP, connect-tcp, unknown-501), and writing the conn-wide flag
 * here would let a rejected request flip reorder stamping on for a live
 * tunnel that never negotiated it. */
static void
svr_parse_request_headers(mqvpn_server_t *s, xqc_http_headers_t *headers,
                          svr_req_headers_t *out)
{
    memset(out, 0, sizeof(*out));

    for (int i = 0; i < (int)headers->count; i++) {
        xqc_http_header_t *h = &headers->headers[i];
        if (h->name.iov_len == 7 && memcmp(h->name.iov_base, ":method", 7) == 0 &&
            h->value.iov_len == 7 && memcmp(h->value.iov_base, "CONNECT", 7) == 0)
            out->is_connect = 1;
        if (h->name.iov_len == 9 && memcmp(h->name.iov_base, ":protocol", 9) == 0) {
            out->protocol = (const char *)h->value.iov_base;
            out->protocol_len = h->value.iov_len;
            if (h->value.iov_len == 10 &&
                memcmp(h->value.iov_base, "connect-ip", 10) == 0)
                out->is_connect_ip = 1;
        }
        if (h->name.iov_len == 7 && memcmp(h->name.iov_base, ":scheme", 7) == 0 &&
            h->value.iov_len == 5 && memcmp(h->value.iov_base, "https", 5) == 0)
            out->has_scheme_https = 1;
        if (h->name.iov_len == 5 && memcmp(h->name.iov_base, ":path", 5) == 0) {
            /* Raw for connect-tcp (svr_tcp_egress_parse_path); has_valid_path
             * is CONNECT-IP's prefix check. */
            out->path = (const char *)h->value.iov_base;
            out->path_len = h->value.iov_len;
            if (h->value.iov_len >= 24 &&
                memcmp(h->value.iov_base, "/.well-known/masque/ip/", 23) == 0)
                out->has_valid_path = 1;
        }
        if (h->name.iov_len == 16 &&
            memcmp(h->name.iov_base, "capsule-protocol", 16) == 0 &&
            h->value.iov_len == 2 && memcmp(h->value.iov_base, "?1", 2) == 0)
            out->has_capsule_proto = 1;
        if (h->name.iov_len == 13 && memcmp(h->name.iov_base, "authorization", 13) == 0)
            svr_parse_bearer((const char *)h->value.iov_base, h->value.iov_len,
                             &out->auth_token, &out->auth_token_len);
        if (h->name.iov_len == 6 && memcmp(h->name.iov_base, "x-user", 6) == 0 &&
            h->value.iov_len > 0) {
            size_t ulen = h->value.iov_len < sizeof(out->x_user) - 1
                              ? h->value.iov_len
                              : sizeof(out->x_user) - 1;
            memcpy(out->x_user, h->value.iov_base, ulen);
            out->x_user[ulen] = '\0';
        }
        if (h->name.iov_len == sizeof(MQVPN_SCHED_HDR_NAME) - 1 &&
            memcmp(h->name.iov_base, MQVPN_SCHED_HDR_NAME, h->name.iov_len) == 0) {
            out->has_sched_hdr = 1;
            out->sched = (const char *)h->value.iov_base;
            out->sched_len = h->value.iov_len;
        }
        if (mqvpn_reorder_header_match(h->name.iov_base, h->name.iov_len,
                                       h->value.iov_base, h->value.iov_len)) {
            out->has_reorder_hdr = 1;
            if (svr_log_rl_allow(s, &s->rl_reorder_hdr, 10, MQVPN_LOG_INFO,
                                 "reorder advert"))
                LOG_I(s, "client advertised mqvpn-reorder");
        } else if (mqvpn_reorder_header_name_match(h->name.iov_base, h->name.iov_len)) {
            out->has_other_reorder_value = 1;
        }
        if (mqvpn_dedup_header_match(h->name.iov_base, h->name.iov_len, h->value.iov_base,
                                     h->value.iov_len))
            out->has_dedup_hdr = 1;
    }
}

/* See mqvpn_server_internal.h. */
int
svr_auth_required(const mqvpn_server_t *s)
{
    /* auth_latched keeps auth on once any credential was ever configured, so
     * removing the last user at runtime (remove_user) leaves a server that
     * rejects everyone rather than one that admits anyone. */
    return s->auth_latched || (s->config.auth_key[0] != '\0') || (s->config.n_users > 0);
}

/* See mqvpn_server_internal.h. Writes no conn state and does not log: the
 * caller records the username, logs and sends the 403. */
int
svr_auth_check(const mqvpn_server_t *s, const char *auth_token, size_t auth_token_len,
               char *out_username, size_t username_cap)
{
    int authed = 0;

    if (username_cap > 0) out_username[0] = '\0';

    if (auth_token) {
        if (s->config.auth_key[0] != '\0' &&
            mqvpn_auth_ct_compare(auth_token, auth_token_len, s->config.auth_key,
                                  strlen(s->config.auth_key)) == 0) {
            authed = 1;
        }

        /* Always iterate all users to keep timing constant */
        for (int i = 0; i < s->config.n_users; i++) {
            const char *expected_key = s->config.users[i].key;
            if (expected_key[0] == '\0') continue;
            authed |= (mqvpn_auth_ct_compare(auth_token, auth_token_len, expected_key,
                                             strlen(expected_key)) == 0);
        }
    }

    if (!authed) return -1;

    /* Record which user matched (second pass, not timing-sensitive) */
    if (s->config.auth_key[0] != '\0' &&
        mqvpn_auth_ct_compare(auth_token, auth_token_len, s->config.auth_key,
                              strlen(s->config.auth_key)) == 0) {
        snprintf(out_username, username_cap, "(global)");
    } else {
        for (int i = 0; i < s->config.n_users; i++) {
            const char *ek = s->config.users[i].key;
            if (ek[0] != '\0' &&
                mqvpn_auth_ct_compare(auth_token, auth_token_len, ek, strlen(ek)) == 0) {
                snprintf(out_username, username_cap, "%s", s->config.users[i].name);
                break;
            }
        }
    }

    return 0;
}

/* Format conn's peer address as "ip:port" into buf, for logging. peer_addr
 * is populated at cb_h3_conn_create (xqc_h3_conn_get_peer_addr), well
 * before any request notify fires, so it's always valid by the time a
 * request handler calls this. Mirrors the endpoint formatting in
 * mqvpn_server_get_client_info() below, including the IPv4-mapped
 * (::ffff:x.x.x.x) unwrap so a dual-stack listener logs the real v4 —
 * without that, two log lines for the same client could show different
 * addresses depending on which family the peer connected over. */
static void
svr_format_peer_addr(const svr_conn_t *conn, char *buf, size_t buflen)
{
    char addr_str[INET6_ADDRSTRLEN] = {0};
    uint16_t port = 0;

    if (conn->peer_addr.ss_family == AF_INET) {
        const struct sockaddr_in *s4 = (const struct sockaddr_in *)&conn->peer_addr;
        inet_ntop(AF_INET, &s4->sin_addr, addr_str, sizeof(addr_str));
        port = ntohs(s4->sin_port);
    } else if (conn->peer_addr.ss_family == AF_INET6) {
        const struct sockaddr_in6 *s6 = (const struct sockaddr_in6 *)&conn->peer_addr;
        const uint8_t *b = s6->sin6_addr.s6_addr;
        if (b[0] == 0 && b[1] == 0 && b[2] == 0 && b[3] == 0 && b[4] == 0 && b[5] == 0 &&
            b[6] == 0 && b[7] == 0 && b[8] == 0 && b[9] == 0 && b[10] == 0xff &&
            b[11] == 0xff) {
            struct in_addr v4;
            memcpy(&v4, &b[12], 4);
            inet_ntop(AF_INET, &v4, addr_str, sizeof(addr_str));
        } else {
            inet_ntop(AF_INET6, &s6->sin6_addr, addr_str, sizeof(addr_str));
        }
        port = ntohs(s6->sin6_port);
    }
    snprintf(buf, buflen, "%s:%u", addr_str, port);
}

/* Reject an x-user that names a configured user (would impersonate them) or
 * carries a character add_user forbids (would break the control-API JSON). */
static int
svr_x_user_name_acceptable(const mqvpn_server_t *s, const char *name)
{
    if (!mqvpn_user_name_ok(name, sizeof(((svr_conn_t *)0)->username))) return 0;
    for (int i = 0; i < s->config.n_users; i++) {
        if (strcmp(s->config.users[i].name, name) == 0) return 0;
    }
    return 1;
}

/* Why xqc_conn_reapply_settings refused: -XQC_ESTATE means a second path (or
 * datagram redundancy, which mqvpn never enables) blocks the swap. */
static const char *
svr_sched_refusal_reason(int xqc_rc)
{
    return xqc_rc == -XQC_ESTATE ? "paths" : "engine";
}

MQVPN_INTERNAL int
mqvpn_server_test_pool_used(const mqvpn_server_t *s, uint32_t off)
{
    return off <= MQVPN_ADDR_POOL_MAX ? s->pool.used[off] : 0;
}

/* Test-only: the dropped count of the session holding pool offset off (the
 * figure in its closing "server dgram summary" line), -1 without one. */
MQVPN_INTERNAL int64_t
mqvpn_server_test_dgram_dropped(const mqvpn_server_t *s, uint32_t off)
{
    if (off > MQVPN_ADDR_POOL_MAX || !s->sessions[off]) return -1;
    return (int64_t)s->sessions[off]->dgram_dropped_cnt;
}

MQVPN_INTERNAL int64_t
mqvpn_server_test_reorder_next_seq(mqvpn_server_t *s, uint32_t off, const uint8_t *pkt,
                                   size_t len)
{
    svr_conn_t *conn = off <= MQVPN_ADDR_POOL_MAX ? s->sessions[off] : NULL;
    if (!conn || !conn->reorder_tx) return -1;
    mqvpn_reorder_tx_peek_t peek = {0};
    size_t udp_mss =
        xqc_h3_ext_masque_udp_mss(conn->dgram_mss, conn->masque_stream_id, MQVPN_CTX_IP);
    if (mqvpn_reorder_tx_peek(conn->reorder_tx, pkt, len, now_us(), (uint32_t)udp_mss,
                              &peek) != MQVPN_REORDER_TX_STAMP)
        return -1;
    uint8_t flags;
    uint64_t seq;
    mqvpn_reorder_wire_decode(peek.hdr, sizeof(peek.hdr), &flags, &seq);
    return (int64_t)seq;
}

MQVPN_INTERNAL const char *
mqvpn_server_test_sched_refusal_reason(int xqc_rc)
{
    return svr_sched_refusal_reason(xqc_rc);
}

/* Apply a client-requested scheduler to this connection (if allowed) and log
 * the outcome. The raw client value is never logged. Refusal never rejects
 * the connection; eff_sched stays what it was. */
static void
svr_negotiate_scheduler(mqvpn_server_t *s, svr_conn_t *conn,
                        const svr_req_headers_t *hdrs)
{
    int requested =
        hdrs->has_sched_hdr ? mqvpn_sched_from_name_n(hdrs->sched, hdrs->sched_len) : -1;
    mqvpn_sched_neg_t neg = mqvpn_sched_negotiate(
        s->config.allow_client_scheduler, mqvpn_sched_effective(s->config.scheduler),
        hdrs->has_sched_hdr, requested, conn->sched_swapped);
    if (neg == MQVPN_SCHED_NEG_NONE) return;

    const char *reason = mqvpn_sched_neg_reason(neg);
    const char *req_name =
        requested < 0 ? "(invalid)" : mqvpn_sched_to_name((mqvpn_scheduler_t)requested);
    if (neg == MQVPN_SCHED_NEG_APPLY) {
        xqc_conn_settings_t cs = {0};
        mqvpn_apply_scheduler(&cs, (mqvpn_scheduler_t)requested);
        xqc_int_t rc = xqc_conn_reapply_settings(xqc_h3_conn_get_xqc_conn(conn->h3_conn),
                                                 &cs, XQC_CONN_REAPPLY_SCHEDULER);
        if (rc == XQC_OK) {
            conn->eff_sched = (mqvpn_scheduler_t)requested;
            conn->sched_swapped = 1;
            LOG_I(s, "client requested scheduler %s: applied (user=%s)", req_name,
                  conn->username);
            return;
        }
        reason = svr_sched_refusal_reason(rc);
    }
    LOG_I(s, "client requested scheduler %s: not applied (%s), using %s (user=%s)",
          req_name, reason, mqvpn_sched_to_name(conn->eff_sched), conn->username);
}

/* CONNECT-IP request: header-phase handling (validate, auth, 200 response).
 * Returns 0 when the request was answered (tunnel up, or a canned refusal
 * with role REJECTED). -1 is returned from cb_request_read, and xquic turns
 * that into closing the whole H3 connection (H3_FRAME_ERROR), not just this
 * stream: it is kept for malformed requests and failures after the 200. */
static int
svr_connect_ip_on_request(mqvpn_server_t *s, svr_stream_t *stream,
                          xqc_h3_request_t *h3_request, const svr_req_headers_t *hdrs)
{
    if (!hdrs->has_scheme_https || !hdrs->has_valid_path || !hdrs->has_capsule_proto) {
        LOG_W(s,
              "rejecting CONNECT-IP: missing headers "
              "(scheme=%d path=%d capsule=%d user=%s)",
              hdrs->has_scheme_https, hdrs->has_valid_path, hdrs->has_capsule_proto,
              stream->conn->username);
        return -1;
    }

    if (svr_auth_required(s)) {
        char username[sizeof(stream->conn->username)];

        if (svr_auth_check(s, hdrs->auth_token, hdrs->auth_token_len, username,
                           sizeof(username)) != 0) {
            /* len=0/fp=(none) means the request carried no "authorization:
             * Bearer ..." header at all (svr_parse_request_headers never
             * populated auth_token) — as opposed to len>0 with a fp that
             * doesn't match any startup-logged fp above, i.e. present but
             * wrong. That distinction is the whole point: "invalid or
             * missing" alone can't tell the two apart, and they point at
             * different fixes (client-side config vs. a key mismatch). */
            char fp[9] = "(none)";
            if (hdrs->auth_token && hdrs->auth_token_len > 0)
                mqvpn_auth_debug_fingerprint(hdrs->auth_token, hdrs->auth_token_len, fp,
                                             sizeof(fp));
            char peer_str[INET6_ADDRSTRLEN + 8];
            svr_format_peer_addr(stream->conn, peer_str, sizeof(peer_str));
            if (svr_log_rl_allow(s, &s->rl_auth, 10, MQVPN_LOG_WARN,
                                 "authentication failed"))
                LOG_W(s,
                      "authentication failed: invalid or missing PSK (peer=%s received "
                      "len=%zu fp=%s)",
                      peer_str, hdrs->auth_token_len, fp);
            svr_masque_send_403(h3_request);
            /* return 0, not -1: same H3_FRAME_ERROR escalation as the
             * max_clients rejection in svr_masque_send_response() above —
             * a failed auth is a routine, expected client-facing rejection
             * and must not tear down the whole H3 connection. */
            stream->role = SVR_STREAM_ROLE_REJECTED;
            /* ...but a connection that keeps guessing over new streams is
             * closed: a real client gives up or reconnects after a 403, so
             * this only ends unlimited retries on one connection. Closing
             * from inside the notify is safe: xqc_conn_close only marks the
             * connection, which the engine tears down later. */
            if (++stream->conn->auth_failures >= SVR_MAX_AUTH_FAILURES && s->engine) {
                LOG_W(s, "closing connection after %d authentication failures (peer=%s)",
                      stream->conn->auth_failures, peer_str);
                xqc_h3_conn_close(s->engine, &stream->conn->cid);
            }
            return 0;
        }

        /* A shared-key ("(global)") client may name itself with x-user, but
         * not as a configured user (impersonation) or with an unsafe name. */
        int wants_x_user = strcmp(username, "(global)") == 0 && hdrs->x_user[0] != '\0';
        if (wants_x_user && svr_x_user_name_acceptable(s, hdrs->x_user)) {
            snprintf(stream->conn->username, sizeof(stream->conn->username), "%s",
                     hdrs->x_user);
        } else {
            if (wants_x_user) {
                /* The rejected name is not logged: it may carry control
                 * bytes. */
                char peer_str[INET6_ADDRSTRLEN + 8];
                svr_format_peer_addr(stream->conn, peer_str, sizeof(peer_str));
                LOG_W(s,
                      "x-user rejected: names a configured user or has forbidden "
                      "characters (peer=%s)",
                      peer_str);
            }
            snprintf(stream->conn->username, sizeof(stream->conn->username), "%s",
                     username);
        }
        snprintf(stream->conn->auth_identity, sizeof(stream->conn->auth_identity), "%s",
                 username);

        LOG_I(s, "client authenticated successfully (user=%s)", stream->conn->username);
    }

    /* Set on every accepted request, auth or not: a server without auth
     * otherwise reported connected_sec 0 for every client. */
    stream->conn->connected_at_us = wall_us();

    /* Re-establishment: the previous tunnel STREAM closed (cb_request_close
     * cleared tunnel_established) but the conn-scoped session — sessions[]
     * entry, pool address — is still registered. Per RFC 9484 §4.1 the tunnel
     * died with its stream, so release the stale session before establishing
     * the new one. Done after auth so an unauthenticated request cannot
     * mutate state, and before svr_masque_send_response so the conn's own
     * stale slot doesn't count against the max_clients check. The
     * live-tunnel case never reaches here (409 in cb_request_read). */
    svr_session_release(s, stream->conn);

    /* Re-provision the reorder engines for this tunnel generation (no-op on
     * first establishment — cb_h3_conn_create's engines are still in place;
     * after a release they were freed, so a re-establishment starts with
     * fresh sequence/flow state). Must run before svr_masque_send_response:
     * the mqvpn-reorder echo checks conn->reorder_rx. */
    svr_conn_reorder_engines_init(s, stream->conn);

    /* §19.3: reorder negotiation is scoped to the request that establishes
     * the tunnel. Applied here (not in header parsing) so a rejected
     * duplicate or unrelated request can never flip stamping on for a live
     * tunnel that did not negotiate it. */
    stream->conn->peer_reorder_supported = hdrs->has_reorder_hdr;

    /* The window is per tunnel generation (svr_session_release freed any old
     * one). On OOM the tunnel still comes up, without dedup and without the
     * echo; the client then lets copies through. */
    if (s->config.redundant_dedup && hdrs->has_dedup_hdr) {
        stream->conn->dedup_rx = mqvpn_dedup_rx_new();
        if (!stream->conn->dedup_rx)
            LOG_W(s, "dedup window alloc failed; continuing without dedup (user=%s)",
                  stream->conn->username);
    }

    LOG_I(s, "Extended CONNECT for connect-ip received (user=%s)",
          stream->conn->username);
    if (svr_masque_send_response(h3_request, stream, hdrs) < 0) return -1;
    /* After the response: a request turned away (403, no address) sets up no
     * tunnel and logs nothing about reorder. */
    if (!hdrs->has_reorder_hdr && hdrs->has_other_reorder_value) {
        LOG_I(s, "client sent an unsupported mqvpn-reorder value; reorder is off "
                 "for this connection");
    }
    return 0;
}

/* See mqvpn_server_internal.h. The pool's prefix lengths are validated at
 * init, so mqvpn_cidr_premask gets a valid one. */
void
svr_get_egress_policy(const mqvpn_server_t *s, const mqvpn_cidr_entry_t **allow,
                      int *n_allow, const mqvpn_cidr_entry_t **deny, int *n_deny,
                      mqvpn_cidr_entry_t tunnels[2])
{
    *allow = s->config.hybrid.egress_allow;
    *n_allow = s->config.hybrid.n_egress_allow;
    *deny = s->config.hybrid.egress_deny;
    *n_deny = s->config.hybrid.n_egress_deny;

    memset(&tunnels[0], 0, sizeof(tunnels[0]));
    tunnels[0].family = 4;
    tunnels[0].prefix_len = (uint8_t)s->pool.prefix_len;
    uint32_t net_hip = ntohl(s->pool.base.s_addr);
    tunnels[0].net[0] = (uint8_t)(net_hip >> 24);
    tunnels[0].net[1] = (uint8_t)(net_hip >> 16);
    tunnels[0].net[2] = (uint8_t)(net_hip >> 8);
    tunnels[0].net[3] = (uint8_t)(net_hip);
    mqvpn_cidr_premask(tunnels[0].net, tunnels[0].prefix_len);

    memset(&tunnels[1], 0, sizeof(tunnels[1]));
    if (s->pool.has_v6) {
        tunnels[1].family = 6;
        tunnels[1].prefix_len = (uint8_t)s->pool.prefix6;
        memcpy(tunnels[1].net, s->pool.base6.s6_addr, 16);
        mqvpn_cidr_premask(tunnels[1].net, tunnels[1].prefix_len);
    }
    /* else family 0 (unset), not ::/0, which would deny all v6 egress */
}

#ifdef MQVPN_HYBRID_TCP_EGRESS_ENABLED
/* ---- connect()/relay boundary accessors for src/hybrid/tcp_egress.c ----
 * See mqvpn_server_internal.h. */

void **
svr_stream_tcp_egress_flow_ptr(void *stream)
{
    svr_stream_t *st = (svr_stream_t *)stream;
    return st ? &st->tcp_egress_flow : NULL;
}

int *
svr_conn_tcp_flow_count_ptr(void *stream)
{
    svr_stream_t *st = (svr_stream_t *)stream;
    if (!st || !st->conn) return NULL;
    return &st->conn->tcp_flow_count;
}

void
svr_get_tcp_egress_ctx(mqvpn_server_t *s, svr_tcp_egress_srv_ctx_t *out)
{
    out->flow_list_head = &s->tcp_egress_flow_list_head;
    out->global_fd_count = &s->tcp_egress_global_fd_count;
    out->flows_total_opened = &s->tcp_egress_flows_total_opened;
    out->flows_rejected_cap = &s->tcp_egress_flows_rejected_cap;
    out->tcp_max_flows = s->config.hybrid.tcp_max_flows;
    out->tcp_connect_timeout_sec = s->config.hybrid.tcp_connect_timeout_sec;
    out->tcp_idle_timeout_sec = s->config.hybrid.tcp_idle_timeout_sec;
    out->global_fd_budget = s->egress_fd_budget; /* frozen at server_new */
}

int
svr_egress_fd_register(mqvpn_server_t *s, int fd, int want_read, int want_write,
                       void *fd_ctx)
{
    if (!s->cbs.egress_fd_register) return -1;
    s->cbs.egress_fd_register(fd, want_read, want_write, fd_ctx, s->user_ctx);
    return 0;
}

int
svr_egress_fd_register_is_set(mqvpn_server_t *s)
{
    return s->cbs.egress_fd_register != NULL;
}

void
svr_egress_fd_unregister(mqvpn_server_t *s, int fd)
{
    if (s->cbs.egress_fd_unregister) s->cbs.egress_fd_unregister(fd, s->user_ctx);
}

int
svr_egress_dst_is_local(mqvpn_server_t *s, uint8_t family, const uint8_t addr[16])
{
    if (!s->cbs.egress_dst_is_local) return 0;
    struct sockaddr_storage dst;
    memset(&dst, 0, sizeof(dst));
    socklen_t len;
    if (family == 6) {
        struct sockaddr_in6 *d6 = (struct sockaddr_in6 *)&dst;
        d6->sin6_family = AF_INET6;
        memcpy(&d6->sin6_addr, addr, 16);
        len = sizeof(*d6);
    } else {
        struct sockaddr_in *d4 = (struct sockaddr_in *)&dst;
        d4->sin_family = AF_INET;
        memcpy(&d4->sin_addr, addr, 4);
        len = sizeof(*d4);
    }
    return s->cbs.egress_dst_is_local((struct sockaddr *)&dst, len, s->user_ctx);
}

uint64_t
svr_now_us(void)
{
    return now_us();
}

/* server_log takes no va_list, so format here and pass the result as "%s". */
void
svr_log(mqvpn_server_t *s, mqvpn_log_level_t level, const char *fmt, ...)
{
    if (!s->cbs.log || level < s->log_level) return;
    char buf[512];
    va_list ap;
    va_start(ap, fmt);
    vsnprintf(buf, sizeof(buf), fmt, ap);
    va_end(ap);
    server_log(s, level, "%s", buf);
}
#endif /* MQVPN_HYBRID_TCP_EGRESS_ENABLED */

/* Outside the egress block: mqvpn_server_destroy calls it on every platform. */
void
svr_flush_deferred_sends(mqvpn_server_t *s)
{
    /* Without tx_batch nothing is deferred. Contract: see
     * mqvpn_server_internal.h. */
    if (s->tx_batch && s->engine) xqc_engine_main_logic(s->engine);
}

/* Public udp_tx_* view: the shared transport's cumulative snapshot. */
static void
svr_tx_totals(const mqvpn_server_t *s, uint64_t *sends, uint64_t *datagrams)
{
    /* A failing get_stats may have scribbled on the buffer: consume the
     * snapshot only on MQVPN_OK, otherwise report zeros. */
    mqvpn_transport_stats_t st = {0}, tmp = {0};
    if (s->tops.get_stats && s->tops.get_stats(s->transport_ctx, &tmp) == MQVPN_OK)
        st = tmp;
    *sends = st.tx_sends;
    *datagrams = st.tx_datagrams;
}

/* Copy a caller's ops table, taking an optional pointer only when
 * struct_size covers the whole field (a byte prefix copy could yield half a
 * pointer). The caller checks `send`. */
static void
svr_copy_transport_ops(mqvpn_server_transport_ops_t *dst,
                       const mqvpn_server_transport_ops_t *src)
{
    memset(dst, 0, sizeof(*dst));
    dst->struct_size = sizeof(*dst);
    dst->send = src->send;
#define SVR_OPS_HAS(f) \
    (src->struct_size >= offsetof(mqvpn_server_transport_ops_t, f) + sizeof(src->f))
    if (SVR_OPS_HAS(release_scope)) dst->release_scope = src->release_scope;
    if (SVR_OPS_HAS(get_stats)) dst->get_stats = src->get_stats;
    if (SVR_OPS_HAS(release)) dst->release = src->release;
#undef SVR_OPS_HAS
}

/* ─── Per-iface downlink weight/dscp_mask persistence (svr_path_label_t) ───
 * See mqvpn_path_label.h and the struct's own doc comment for the why. */

static svr_path_label_t *
svr_path_label_find(svr_conn_t *conn, const char *iface)
{
    for (int i = 0; i < conn->n_path_labels; i++) {
        if (strcmp(conn->path_labels[i].iface, iface) == 0) {
            return &conn->path_labels[i];
        }
    }
    return NULL;
}

/* Finds the existing entry for `iface`, or creates one (zero-initialized,
 * i.e. no weight/dscp_mask assigned yet) if none exists. Capped at
 * MQVPN_MAX_PATHS entries — one per client path, matching the client-side
 * cap, so this should never actually fill up in practice. Returns NULL
 * only if it somehow does. */
static svr_path_label_t *
svr_path_label_find_or_create(svr_conn_t *conn, const char *iface)
{
    svr_path_label_t *e = svr_path_label_find(conn, iface);
    if (e) return e;

    if (conn->n_path_labels >= MQVPN_MAX_PATHS) return NULL;

    e = &conn->path_labels[conn->n_path_labels++];
    memset(e, 0, sizeof(*e));
    snprintf(e->iface, sizeof(e->iface), "%s", iface);
    return e;
}

/* Push `label`'s operator-pinned weight/dscp_mask down to the client over
 * a MQVPN_CAPSULE_PATH_LABEL_PUSH capsule on the CONNECT-IP stream — the
 * reverse direction of client_announce_path_label() (mqvpn_client.c), see
 * mqvpn_path_label.h's "Problem 3". Best-effort and silent on every
 * no-op path, mirroring that function's contract:
 *   - s->config.push_path_labels off (default): never sends anything.
 *   - Nothing operator-pinned on `label` (weight_from_operator and
 *     dscp_mask_from_operator both unset): nothing to push — a value
 *     merely adopted from this same client's own PATH_LABEL announcement
 *     is never echoed back to it.
 *   - No live CONNECT-IP stream yet (conn->connect_ip_stream NULL, or
 *     the tunnel isn't up): dropped: nowhere to send it. Whenever the
 *     stream does come up, the client's own subsequent announcement for
 *     this iface (if any) re-triggers this from svr_connect_ip_on_body,
 *     so a pin set before the client even connects is not lost.
 * Only ever encodes the operator-pinned field(s) — 0 (the "no dedicated
 * value" sentinel, see mqvpn_path_label_encode()'s doc comment) for
 * whichever of weight/dscp_mask is NOT operator-pinned, even if `label`
 * separately has an adopted-from-client value for it. path_id is always 0
 * on the wire in this direction (meaningless here — the client already
 * knows its own path_id for its own iface). */
static void
svr_push_path_label_to_client(mqvpn_server_t *s, svr_conn_t *conn,
                              const svr_path_label_t *label)
{
    if (!s->config.push_path_labels) return;
    if (!label->weight_from_operator && !label->dscp_mask_from_operator) return;
    if (!conn->connect_ip_stream || !conn->tunnel_established) return;

    uint32_t weight = label->weight_from_operator ? label->weight : 0;
    uint64_t dscp_mask = label->dscp_mask_from_operator ? label->dscp_mask : 0;

    uint8_t label_payload[MQVPN_PATH_LABEL_PAYLOAD_MAX];
    int n = mqvpn_path_label_encode(label_payload, sizeof(label_payload), 0, label->iface,
                                    weight, dscp_mask);
    if (n <= 0) return;

    uint8_t
        cap_buf[MQVPN_PATH_LABEL_PAYLOAD_MAX + 16]; /* + capsule type/length varints */
    size_t cap_written = 0;
    xqc_int_t xret = xqc_h3_ext_capsule_encode(cap_buf, sizeof(cap_buf), &cap_written,
                                               MQVPN_CAPSULE_PATH_LABEL_PUSH,
                                               label_payload, (size_t)n);
    if (xret != XQC_OK) {
        LOG_W(s, "path_label push capsule encode failed: %d (user=%s)", xret,
              conn->username);
        return;
    }

    ssize_t sret = svr_stream_send_capsule(conn->connect_ip_stream, cap_buf, cap_written);
    if (sret < 0) {
        LOG_W(s, "path_label push send failed: user=%s iface=%s ret=%d", conn->username,
              label->iface, (int)sret);
    } else {
        LOG_I(s, "pushed path_label: user=%s iface=%s weight=%u dscp_mask=%" PRIu64,
              conn->username, label->iface, weight, dscp_mask);
    }
}

/* Look up a persisted per-(user,iface) weight/dscp_mask override —
 * s->config.path_policy_* (mqvpn_internal.h), populated at startup from
 * config.h's "path_policy" JSON array (mqvpn_config_add_path_policy() via
 * platform_linux.c). Returns the index into those parallel arrays, or -1 if
 * this (user, iface) has no persisted override. */
static int
svr_path_policy_find(mqvpn_server_t *s, const char *username, const char *iface)
{
    for (int i = 0; i < s->config.n_path_policy; i++) {
        if (strcmp(s->config.path_policy_user[i], username) == 0 &&
            strcmp(s->config.path_policy_iface[i], iface) == 0) {
            return i;
        }
    }
    return -1;
}

/* Answer one ADDRESS_REQUEST capsule (RFC 9484 §4.7.2): one Assigned Address
 * per Requested Address, same Request ID, of the requested IP version. The
 * session's own address for that family when it has one (the IPv4 /32 reply
 * is byte-identical to what 0.16.x servers sent), otherwise the rejection
 * form: an all-zero address with the maximum prefix length (0.0.0.0/32,
 * ::/128). Entries with Request ID 0 or an unknown version are skipped, as
 * before. Returns -1 only when the reply could not be queued on the stream. */
static int
svr_answer_address_request(mqvpn_server_t *s, svr_stream_t *stream,
                           const uint8_t *payload, size_t paylen)
{
    svr_conn_t *conn = stream->conn;
    uint8_t resp_payload[256];
    size_t resp_len = 0;

    while (paylen > 0) {
        uint64_t req_id;
        uint8_t ip_ver, ip_addr[16], prefix;
        size_t ip_len = sizeof(ip_addr), consumed = 0;
        if (xqc_h3_ext_connectip_parse_address_assign(payload, paylen, &req_id, &ip_ver,
                                                      ip_addr, &ip_len, &prefix,
                                                      &consumed) != XQC_OK ||
            consumed == 0 || consumed > paylen)
            break;
        payload += consumed;
        paylen -= consumed;
        if (req_id == 0 || (ip_ver != 4 && ip_ver != 6)) continue;

        if (svr_log_rl_allow(s, &conn->rl_capsule, 20, MQVPN_LOG_INFO, "capsule"))
            LOG_I(s, "ADDRESS_REQUEST: req_id=%" PRIu64 " ipv%d (user=%s)", req_id,
                  ip_ver, conn->username);
        uint8_t resp_ip[16] = {0};
        uint8_t resp_prefix;
        if (ip_ver == 4) {
            memcpy(resp_ip, &conn->assigned_ip.s_addr, 4);
            resp_prefix = 32;
        } else {
            if (conn->has_v6) memcpy(resp_ip, &conn->assigned_ip6, 16);
            resp_prefix = 128; /* own address, or the ::/128 rejection */
        }
        size_t w = 0;
        if (xqc_h3_ext_connectip_build_address_request(
                resp_payload + resp_len, sizeof(resp_payload) - resp_len, &w, req_id,
                ip_ver, resp_ip, resp_prefix) != XQC_OK) {
            LOG_W(s, "ADDRESS_REQUEST: too many entries, rest unanswered (user=%s)",
                  conn->username);
            break;
        }
        resp_len += w;
    }
    if (resp_len == 0) return 0;

    uint8_t cap_buf[sizeof(resp_payload) + 16];
    size_t cap_w = 0;
    if (xqc_h3_ext_capsule_encode(cap_buf, sizeof(cap_buf), &cap_w,
                                  XQC_H3_CAPSULE_ADDRESS_ASSIGN, resp_payload,
                                  resp_len) != XQC_OK) {
        LOG_W(s, "ADDRESS_REQUEST: reply encode failed (user=%s)", conn->username);
        return 0;
    }
    ssize_t sret = svr_stream_send_capsule(stream, cap_buf, cap_w);
    if (sret < 0) {
        LOG_E(s, "send ADDRESS_ASSIGN reply: %zd (user=%s)", sret, conn->username);
        return -1;
    }
    return 0;
}

/* QUIC varint (RFC 9000 Section 16). Returns its size, 0 if incomplete. */
static size_t
svr_read_varint(const uint8_t *p, size_t len, uint64_t *v)
{
    if (len == 0) return 0;
    size_t size = (size_t)1 << (p[0] >> 6);
    if (len < size) return 0;
    *v = p[0] & 0x3f;
    for (size_t i = 1; i < size; i++)
        *v = *v << 8 | p[i];
    return size;
}

/* Encoded size of the capsule at `p` if its header is complete and the server
 * does not handle its type, else 0. */
static uint64_t
svr_unhandled_capsule_size(const uint8_t *p, size_t len)
{
    uint64_t type, payload_len;
    size_t type_size = svr_read_varint(p, len, &type);
    if (type_size == 0 || type == XQC_H3_CAPSULE_ADDRESS_REQUEST ||
        type == MQVPN_CAPSULE_PATH_LABEL)
        return 0;
    size_t len_size = svr_read_varint(p + type_size, len - type_size, &payload_len);
    if (len_size == 0) return 0;
    return type_size + len_size + payload_len;
}

/* CONNECT-IP stream body: capsule reassembly + ADDRESS_REQUEST/PATH_LABEL
 * handling. */
static int
svr_connect_ip_on_body(mqvpn_server_t *s, svr_stream_t *stream,
                       xqc_h3_request_t *h3_request)
{
    unsigned char fin = 0;
    unsigned char buf[4096];
    ssize_t n;
    do {
        /* Never 0: a buffer still full after decoding fails below. */
        size_t room = MAX_CAPSULE_BUF - stream->capsule_len;
        n = xqc_h3_request_recv_body(h3_request, buf,
                                     room < sizeof(buf) ? room : sizeof(buf), &fin);
        if (n <= 0) break;

        if (stream->capsule_skip > 0) {
            size_t skip = stream->capsule_skip < (uint64_t)n
                              ? (size_t)stream->capsule_skip
                              : (size_t)n;
            stream->capsule_skip -= skip;
            n -= (ssize_t)skip;
            if (n == 0) continue;
            memmove(buf, buf + skip, (size_t)n);
        }

        size_t need = stream->capsule_len + (size_t)n;
        if (need > stream->capsule_cap) {
            size_t new_cap = stream->capsule_cap ? stream->capsule_cap * 2 : 4096;
            while (new_cap < need) {
                if (new_cap > SIZE_MAX / 2) {
                    new_cap = need;
                    break;
                }
                new_cap *= 2;
            }
            uint8_t *nb = realloc(stream->capsule_buf, new_cap);
            if (!nb) {
                LOG_E(s, "server capsule buffer allocation failed, closing connection");
                return -1;
            }
            stream->capsule_buf = nb;
            stream->capsule_cap = new_cap;
        }
        memcpy(stream->capsule_buf + stream->capsule_len, buf, (size_t)n);
        stream->capsule_len += (size_t)n;

        while (stream->capsule_len > 0) {
            uint64_t cap_type;
            const uint8_t *cap_payload;
            size_t cap_len, consumed;
            xqc_int_t xr =
                xqc_h3_ext_capsule_decode(stream->capsule_buf, stream->capsule_len,
                                          &cap_type, &cap_payload, &cap_len, &consumed);
            if (xr != XQC_OK) {
                /* Incomplete. An unknown type is skipped whatever its length
                 * (RFC 9297 Section 3.2), so do not buffer it. */
                uint64_t size =
                    svr_unhandled_capsule_size(stream->capsule_buf, stream->capsule_len);
                if (size > 0) {
                    stream->capsule_skip = size - stream->capsule_len;
                    stream->capsule_len = 0;
                }
                break;
            }

            if (cap_type == XQC_H3_CAPSULE_ADDRESS_REQUEST && stream->conn &&
                stream->conn->tunnel_established) {
                if (svr_answer_address_request(s, stream, cap_payload, cap_len) < 0)
                    return -1; /* capsule stream can no longer be kept in sync */
            }

            if (cap_type == MQVPN_CAPSULE_PATH_LABEL && stream->conn) {
                uint64_t path_id;
                uint64_t client_dscp_mask;
                uint32_t client_weight;
                char iface[MQVPN_PATH_LABEL_IFACE_MAX + 1];
                if (mqvpn_path_label_decode(cap_payload, cap_len, &path_id, iface,
                                            sizeof(iface), &client_weight,
                                            &client_dscp_mask) == 0) {
                    /* Distinguish "first announcement of this iface this
                     * session" (label didn't exist yet) from a
                     * re-announcement (path flap/reconnect within the same
                     * session), so persisted path_policy below applies
                     * exactly once per (conn, iface) — see its comment. */
                    int is_new_label = (svr_path_label_find(stream->conn, iface) == NULL);
                    svr_path_label_t *label =
                        svr_path_label_find_or_create(stream->conn, iface);
                    if (label) {
                        label->path_id = path_id;
                        label->has_path_id = 1;
                        if (svr_log_rl_allow(s, &stream->conn->rl_capsule, 20,
                                             MQVPN_LOG_INFO, "capsule"))
                            LOG_I(s,
                                  "path_label: user=%s iface=%s path_id=%" PRIu64
                                  " client_weight=%u client_dscp_mask=%" PRIu64,
                                  stream->conn->username, iface, path_id, client_weight,
                                  client_dscp_mask);

                        /* Apply a persisted server.json path_policy entry
                         * (config.h's "path_policy" JSON array) exactly
                         * once, the first time this session sees this
                         * iface — before client-value adoption below, and
                         * unconditionally (not gated on sync_path_labels:
                         * this is explicit operator config, same standing
                         * as a runtime _by_iface() call, not the client's
                         * own default). Restricting this to a freshly
                         * created label means a later runtime
                         * set_path_weight_by_iface()/_dscp_mask_by_iface()
                         * call made mid-session still wins for the rest of
                         * that session — this only ever fires once per
                         * (conn, iface), so it can never claw back an
                         * intentional later override on the next path
                         * flap/reconnect within the same connection. */
                        if (is_new_label) {
                            int pi =
                                svr_path_policy_find(s, stream->conn->username, iface);
                            if (pi >= 0) {
                                if (s->config.path_policy_has_weight[pi]) {
                                    label->weight = s->config.path_policy_weight[pi];
                                    label->has_weight = 1;
                                    label->weight_from_operator = 1;
                                }
                                if (s->config.path_policy_has_dscp_mask[pi]) {
                                    label->dscp_mask =
                                        s->config.path_policy_dscp_mask[pi];
                                    label->has_dscp_mask = 1;
                                    label->dscp_mask_from_operator = 1;
                                }
                                LOG_I(s,
                                      "path_policy: user=%s iface=%s weight=%u "
                                      "dscp_mask=%" PRIu64 " applied",
                                      stream->conn->username, iface, label->weight,
                                      label->dscp_mask);
                            }
                        }

                        /* Adopt the client's own value by default — this is
                         * what lets "set it once on the client" reach the
                         * server's downlink with no separate server-side
                         * action. An operator's explicit
                         * set_path_weight_by_iface() / _dscp_mask_by_iface()
                         * call always wins instead, and stays sticky across
                         * further client re-announcements (weight_from_operator).
                         * sync_path_labels=0 (mqvpn_config_set_sync_path_labels())
                         * disables this adoption step entirely, regardless of
                         * weight_from_operator — path_id tracking above still
                         * happens either way, so an operator's _by_iface() call
                         * still gets reapplied across path teardown/recreate. */
                        if (s->config.sync_path_labels) {
                            if (!label->weight_from_operator && client_weight != 0) {
                                label->weight = client_weight;
                                label->has_weight = 1;
                            }
                            if (!label->dscp_mask_from_operator &&
                                client_dscp_mask != 0) {
                                label->dscp_mask = client_dscp_mask;
                                label->has_dscp_mask = 1;
                            }
                        }

                        if (label->has_weight) {
                            xqc_conn_set_path_weight(s->engine, &stream->conn->cid,
                                                     path_id, label->weight);
                        }
                        if (label->has_dscp_mask) {
                            xqc_conn_set_path_dscp_mask(s->engine, &stream->conn->cid,
                                                        path_id, label->dscp_mask);
                        }

                        /* Reassert any operator pin to the client too, on
                         * every (re)announcement — see
                         * svr_push_path_label_to_client()'s doc comment.
                         * A no-op unless push_path_labels is on AND this
                         * label has an operator-pinned field. */
                        svr_push_path_label_to_client(s, stream->conn, label);
                    } else {
                        LOG_W(s, "path_label table full: user=%s iface=%s",
                              stream->conn->username, iface);
                    }
                }
                /* Malformed payload: silently ignored, same treatment as any
                 * other unrecognized/invalid capsule — never worth tearing
                 * down the tunnel over an optional signaling channel. */
            }

            if (consumed < stream->capsule_len)
                memmove(stream->capsule_buf, stream->capsule_buf + consumed,
                        stream->capsule_len - consumed);
            stream->capsule_len -= consumed;
        }

        if (stream->capsule_len == MAX_CAPSULE_BUF) {
            /* An incomplete capsule fills the buffer. Dropping bytes would lose
             * the capsule framing for good, so fail the connection: xquic closes
             * it on a negative return. */
            LOG_E(s, "server capsule buffer overflow, closing connection");
            return -1;
        }
    } while (1);

    return 0;
}

/*
 * cb_request_read — xquic H3 request read callback for MASQUE streams.
 *
 * Parses request headers, tags the stream's role, and dispatches to the
 * role's handlers (header phase and body phase).
 */
static int
cb_request_read(xqc_h3_request_t *h3_request, xqc_request_notify_flag_t flag,
                void *strm_user_data)
{
    svr_stream_t *stream = (svr_stream_t *)strm_user_data;
    if (!stream || !stream->conn) return -1;
    mqvpn_server_t *s = stream->conn->server;
    unsigned char fin = 0;

    if (flag & XQC_REQ_NOTIFY_READ_HEADER) {
        xqc_http_headers_t *headers = xqc_h3_request_recv_headers(h3_request, &fin);
        if (!headers) return -1;

        svr_req_headers_t hdrs;
        svr_parse_request_headers(s, headers, &hdrs);

        if (hdrs.is_connect && hdrs.is_connect_ip) {
            /* Reject a concurrent CONNECT-IP request while this connection's
             * tunnel is live. mqvpn binds one live tunnel (one pool address,
             * one sessions[] slot) per H3 connection; accepting a duplicate
             * would re-run mqvpn_addr_pool_alloc, overwrite conn->assigned_ip,
             * and register a second sessions[] entry for the same conn — the
             * first entry then dangles after cb_h3_conn_close releases only
             * the current address (heap UAF + addr-pool leak + n_sessions
             * drift). Do NOT tag SVR_STREAM_ROLE_CONNECT_IP for the rejected
             * stream — its close must not clear the live tunnel's
             * tunnel_established flag (see cb_request_close). Send 409 and
             * keep the connection (and the existing tunnel) alive.
             *
             * A CONNECT-IP request whose previous tunnel STREAM already
             * closed (tunnel_established=0, session still registered) is NOT
             * rejected here: RFC 9484 §4.1 ties tunnel lifetime to the
             * request stream, so that is a legitimate re-establishment —
             * svr_connect_ip_on_request releases the stale session after
             * auth and proceeds. */
            if (stream->conn->tunnel_established) {
                LOG_W(s, "rejecting duplicate CONNECT-IP: connection already has "
                         "a tunnel");
                svr_masque_send_409(h3_request);
                return 0;
            }
            /* Role is tagged even though the handler may still fail with -1
             * (which closes the connection); harmless — the role is never
             * consulted again. A refusal re-tags it REJECTED. */
            stream->role = SVR_STREAM_ROLE_CONNECT_IP;
            int rc = svr_connect_ip_on_request(s, stream, h3_request, &hdrs);
            /* Only the stream that actually established the tunnel owns it. */
            if (rc == 0 && stream->role == SVR_STREAM_ROLE_CONNECT_IP &&
                stream->conn->tunnel_established)
                stream->conn->connect_ip_stream = stream;
            return rc;
        }
#ifdef MQVPN_HYBRID_TCP_EGRESS_ENABLED
        /* Needs [Hybrid] Enabled as well as the build flag; when disabled
         * the request gets the 501 below like any unknown protocol. */
        if (hdrs.is_connect && hdrs.protocol_len == 9 &&
            memcmp(hdrs.protocol, "mqvpn-tcp", 9) == 0 && s->config.hybrid.enabled) {
            stream->role = SVR_STREAM_ROLE_CONNECT_TCP;
            return svr_tcp_egress_on_request(s, stream, h3_request, &hdrs);
        }
#endif
        /* Unrecognized request: 501. Role stays UNKNOWN. */
        svr_masque_send_501(h3_request);
        return 0;
    }

#ifdef MQVPN_HYBRID_TCP_EGRESS_ENABLED
    /* A FIN on a drained stream arrives as READ_EMPTY_FIN without READ_BODY
     * (xqc_h3_request_on_recv_empty_fin). Missing it would never half-close
     * the upstream socket, and a peer waiting for EOF would hang. The body
     * handler sees both as n == 0 with fin set. Same as the client. */
    if (stream->role == SVR_STREAM_ROLE_CONNECT_TCP &&
        (flag & (XQC_REQ_NOTIFY_READ_BODY | XQC_REQ_NOTIFY_READ_EMPTY_FIN))) {
        return svr_tcp_egress_on_body(s, stream, h3_request);
    }
#endif

    if (flag & XQC_REQ_NOTIFY_READ_BODY) {
        switch (stream->role) {
        case SVR_STREAM_ROLE_CONNECT_IP:
            return svr_connect_ip_on_body(s, stream, h3_request);
#ifdef MQVPN_HYBRID_TCP_EGRESS_ENABLED
        case SVR_STREAM_ROLE_CONNECT_TCP:
            /* Handled above; listed for -Wswitch. */
            return 0;
#endif
        case SVR_STREAM_ROLE_UNKNOWN:
        case SVR_STREAM_ROLE_REJECTED: {
            /* 501/403 already sent at header time. Drain and discard any
             * body so it doesn't sit in xquic's recv buffers until flow
             * control stalls. REJECTED must NOT reach
             * svr_connect_ip_on_body(): that handler has no auth check of
             * its own, so falling through there would let an unauthenticated
             * or over-quota client keep feeding it capsule data. */
            unsigned char drain[4096];
            while (xqc_h3_request_recv_body(h3_request, drain, sizeof(drain), &fin) > 0) {
            }
            return 0;
        }
        }
        return 0;
    }

    return 0;
}

static int
cb_request_write(xqc_h3_request_t *h3_request, void *strm_user_data)
{
    (void)h3_request;
    svr_stream_t *stream = (svr_stream_t *)strm_user_data;
    /* Capsules a partial write left behind (svr_stream_send_capsule). A send
     * error here means the capsule stream is broken: -1 closes the
     * connection, as the read side does. */
    if (stream && stream->tx_pend_len > 0 && svr_stream_flush_capsules(stream) < 0)
        return -1;
#ifdef MQVPN_HYBRID_TCP_EGRESS_ENABLED
    if (stream && stream->role == SVR_STREAM_ROLE_CONNECT_TCP && stream->conn) {
        svr_tcp_egress_on_h3_writable(stream->conn->server, stream);
    }
#else
    (void)stream;
#endif
    return 0;
}

/* The peer sent RESET_STREAM (only that; not STOP_SENDING or a clean FIN).
 * Only a connect-tcp flow needs tearing down here; whichever of this and
 * cb_request_close comes first destroys it (destroy NULLs tcp_egress_flow). */
static void
cb_request_closing_notify(xqc_h3_request_t *h3_request, xqc_int_t err,
                          void *strm_user_data)
{
    (void)h3_request;
    (void)err;
#ifdef MQVPN_HYBRID_TCP_EGRESS_ENABLED
    svr_stream_t *stream = (svr_stream_t *)strm_user_data;
    if (stream && stream->role == SVR_STREAM_ROLE_CONNECT_TCP && stream->conn &&
        stream->tcp_egress_flow) {
        svr_tcp_egress_flow_destroy(stream->conn->server, stream->tcp_egress_flow);
    }
#else
    (void)strm_user_data;
#endif
}

/* ================================================================
 *  Datagram callbacks
 * ================================================================ */

/*
 * forward_inner_ip — hand one bare inner IP packet from a client to the TUN,
 * for cb_dgram_read and the reorder RX deliver callback alike. Unlike the
 * client, it first drops a packet whose source is not the session's address;
 * then an expiring TTL gets an ICMP Time Exceeded back over the tunnel.
 */
static void
forward_inner_ip(svr_conn_t *conn, const uint8_t *pkt, size_t len)
{
    mqvpn_server_t *s = conn->server;
    if (len < 1) return;

    uint8_t ip_ver = pkt[0] >> 4;
    if (len > PACKET_BUF_SIZE) return;

    if (ip_ver == 4) {
        if (len < 20) return;
        if (memcmp(pkt + 12, &conn->assigned_ip.s_addr, 4) != 0 &&
            !svr_route_learn(s, conn, AF_INET, pkt + 12)) {
            conn->src_mismatch_cnt++;
            if (svr_log_rl_allow(s, &conn->rl_spoof, 10, MQVPN_LOG_WARN,
                                 "src IP mismatch"))
                LOG_W(s, "dropping packet: src IP mismatch (user=%s)", conn->username);
            return;
        }
        if (pkt[8] <= 1) {
            if (svr_send_icmp(s, &conn->icmp_bucket, send_icmp_via_datagram, conn, 4, 11,
                              0, pkt, len))
                LOG_D(s, "sent ICMP Time Exceeded to client (user=%s)", conn->username);
            return;
        }
    } else if (ip_ver == 6) {
        if (len < 40) return;
        if ((!conn->has_v6 || memcmp(pkt + 8, &conn->assigned_ip6, 16) != 0) &&
            !svr_route_learn(s, conn, AF_INET6, pkt + 8)) {
            conn->src_mismatch_cnt++;
            if (svr_log_rl_allow(s, &conn->rl_spoof, 10, MQVPN_LOG_WARN,
                                 "src IP mismatch"))
                LOG_W(s, "dropping IPv6 packet: src IP mismatch (user=%s)",
                      conn->username);
            return;
        }
        if (pkt[7] <= 1) {
            if (s->pool.has_v6 &&
                svr_send_icmp(s, &conn->icmp_bucket, send_icmp_via_datagram, conn, 6, 3,
                              0, pkt, len))
                LOG_D(s, "sent ICMPv6 Time Exceeded to client (user=%s)", conn->username);
            return;
        }
    } else {
        return;
    }

    /* The TTL / hop limit is decremented in a copy: pkt is xquic's buffer. */
    uint8_t stack_buf[MQVPN_DGRAM_STACK_BUF];
    uint8_t *fwd_pkt = len <= sizeof(stack_buf) ? stack_buf : malloc(len);
    if (!fwd_pkt) return;
    memcpy(fwd_pkt, pkt, len);
    mqvpn_ip_dec_ttl(fwd_pkt, ip_ver);

    s->bytes_rx += len;
    s->dgram_recv++;
    s->cbs.tun_output(fwd_pkt, len, s->user_ctx);
    if (fwd_pkt != stack_buf) free(fwd_pkt);
}

/* Reorder RX deliver callback. */
static void
svr_reorder_deliver(const uint8_t *pkt, size_t len, void *ctx)
{
    forward_inner_ip((svr_conn_t *)ctx, pkt, len);
}

/* The redundant scheduler sends every packet on every usable path, and a
 * DATAGRAM frame carries no identifier (RFC 9221 §4), so each copy arrives
 * here: let the first one through. `dgram` is the whole HTTP Datagram, so
 * the Context ID is part of what makes two of them copies. */
static int
svr_dgram_is_copy(svr_conn_t *conn, const uint8_t *dgram, size_t len)
{
    if (!conn->dgram_dedup) {
        conn->dgram_dedup = mqvpn_dgram_dedup_new(now_us() ^ (uint64_t)(uintptr_t)conn);
        if (!conn->dgram_dedup) return 0;
    }
    return mqvpn_dgram_dedup_seen(conn->dgram_dedup, dgram, len, now_us());
}

static void
cb_dgram_read(xqc_h3_conn_t *h3_conn, const void *data, size_t data_len, void *user_data,
              uint64_t ts)
{
    (void)h3_conn;
    (void)ts;
    svr_conn_t *conn = (svr_conn_t *)user_data;
    if (!conn || !conn->tunnel_established) return;
    mqvpn_server_t *s = conn->server;

    uint64_t qsid = 0, ctx_id = 0;
    const uint8_t *payload = NULL;
    size_t payload_len = 0;

    xqc_int_t xret = xqc_h3_ext_masque_unframe_udp((const uint8_t *)data, data_len, &qsid,
                                                   &ctx_id, &payload, &payload_len);
    if (xret != XQC_OK) return;

    /* RFC 9297 §2.1: HTTP Datagrams are associated with a request stream via
     * the quarter stream ID. Accept only datagrams belonging to the CURRENT
     * tunnel stream — this is also the tunnel-generation fence: a late
     * datagram from a previous tunnel on this connection (closed stream,
     * possibly a re-assigned inner address) must not be delivered into the
     * new tunnel. */
    if (qsid != conn->masque_stream_id / 4) {
        LOG_D(s, "dgram: qsid %" PRIu64 " is not the tunnel stream; dropping", qsid);
        return;
    }
    /* Context ID 4 carries its own sequence number: mqvpn_dedup_rx drops
     * those copies below. */
    if (conn->eff_sched == MQVPN_SCHED_REDUNDANT && ctx_id != MQVPN_CTX_DEDUP &&
        svr_dgram_is_copy(conn, (const uint8_t *)data, data_len))
        return;
    switch (ctx_id) {
    case MQVPN_CTX_IP: {
        uint8_t ver = payload_len ? (uint8_t)(payload[0] >> 4) : 0;
        if (ver != 4 && ver != 6) {
            LOG_D(s, "dgram: context 0 payload is not an IP packet; dropping");
            return;
        }
        forward_inner_ip(conn, payload, payload_len);
        return;
    }
    case MQVPN_CTX_REORDER:
        /* the engine exists whenever the server has Reorder on; only the
         * client's advertisement registers the context */
        if (!conn->reorder_rx || !conn->peer_reorder_supported) {
            LOG_D(s, "dgram: reorder context not registered; dropping");
            return;
        }
        mqvpn_reorder_rx_on_packet(conn->reorder_rx, payload, payload_len, now_us());
        return;
    case MQVPN_CTX_DEDUP: {
        if (!conn->dedup_rx) {
            LOG_D(s, "dgram: dedup context not registered; dropping");
            return;
        }
        if (payload_len <= MQVPN_DEDUP_HDR_LEN) return;
        switch (mqvpn_dedup_rx_check(conn->dedup_rx, mqvpn_dedup_get_seq(payload))) {
        case MQVPN_DEDUP_PASS:
            forward_inner_ip(conn, payload + MQVPN_DEDUP_HDR_LEN,
                             payload_len - MQVPN_DEDUP_HDR_LEN);
            break;
        case MQVPN_DEDUP_DUP: conn->dedup_dropped_cnt++; break;
        case MQVPN_DEDUP_TOO_OLD: conn->dedup_too_old_cnt++; break;
        }
        return;
    }
    default: LOG_D(s, "dgram: unknown context ID %" PRIu64 "; dropping", ctx_id); return;
    }
}

MQVPN_INTERNAL int
mqvpn_server_test_dgram_read(mqvpn_server_t *s, uint32_t off, uint64_t ctx_id,
                             const uint8_t *payload, size_t len)
{
    svr_conn_t *conn = off <= MQVPN_ADDR_POOL_MAX ? s->sessions[off] : NULL;
    if (!conn) return -1;
    uint8_t frame[2048];
    size_t fw = 0;
    if (xqc_h3_ext_masque_frame_udp(frame, sizeof(frame), &fw, conn->masque_stream_id,
                                    ctx_id, payload, len) != XQC_OK)
        return -1;
    cb_dgram_read(NULL, frame, fw, conn, 0);
    return 0;
}

static int
svr_fq_send(void *ctx, uint32_t flow_hash, size_t stamp_off, uint8_t *frame, size_t len)
{
    svr_conn_t *conn = ctx;
    uint64_t dgram_id;
    uint8_t *out = frame;
    mqvpn_rgate_verdict_t rv = MQVPN_RGATE_RAW;
    mqvpn_reorder_tx_peek_t peek = {0};
    uint32_t gen = conn->session_gen;
    if (stamp_off) {
        size_t udp_mss = 0;
        if (conn->dgram_mss > 0)
            udp_mss = xqc_h3_ext_masque_udp_mss(conn->dgram_mss, conn->masque_stream_id,
                                                MQVPN_CTX_IP);
        rv = mqvpn_rgate_restamp(conn->reorder_tx, conn->peer_reorder_supported,
                                 conn->server->config.reorder.mode, frame, len, stamp_off,
                                 now_us(), (uint32_t)udp_mss, &peek, &out, &len);
        if (rv != MQVPN_RGATE_STAMP && rv != MQVPN_RGATE_RAW) return -1;
    }
    /* shortcut: a queued datagram keeps the DSCP of the last direct send (the
     * queue does not store it); store it per entry if dscp scheduling of
     * backlogged traffic matters. */
    xqc_conn_set_dgram_flow_hash(xqc_h3_conn_get_xqc_conn(conn->h3_conn), flow_hash);
    xqc_int_t xret = xqc_h3_ext_datagram_send(conn->h3_conn, out, len, &dgram_id,
                                              mqvpn_dgram_qos_level(conn->eff_sched));
    if (xret == -XQC_EAGAIN) {
        if (out != frame) mqvpn_rgate_unmove(frame, stamp_off);
        return MQVPN_DGRAM_FQ_AGAIN;
    }
    if (xret < 0) {
        LOG_D(conn->server, "queued datagram send failed: xret=%d", xret);
        return -1;
    }
    if (rv == MQVPN_RGATE_STAMP && conn->session_gen == gen)
        mqvpn_reorder_tx_commit(conn->reorder_tx, &peek, now_us());
    conn->server->dgram_sent++;
    return 0;
}

/* Adds the packets the queue dropped since the last call (queue full, or a
 * queued send that failed) to the session's dropped count. */
static void
svr_fq_count_drops(svr_conn_t *conn)
{
    if (!conn->dgram_fq) return;
    uint64_t dropped = mqvpn_dgram_fq_dropped(conn->dgram_fq);
    uint64_t n = dropped - conn->dgram_fq_dropped_counted;
    conn->dgram_dropped_cnt += n;
    conn->server->tun_drop_cnt += n;
    conn->dgram_fq_dropped_counted = dropped;
}

static void
svr_fq_drain(svr_conn_t *conn)
{
    if (!conn->dgram_fq || mqvpn_dgram_fq_empty(conn->dgram_fq)) return;
    mqvpn_dgram_fq_drain(conn->dgram_fq, now_us(), svr_fq_send, conn);
    svr_fq_count_drops(conn);
}

static void
cb_dgram_write(xqc_h3_conn_t *h3_conn, void *user_data)
{
    (void)h3_conn;
    svr_conn_t *conn = (svr_conn_t *)user_data;
    if (!conn) return;
    svr_fq_drain(conn);
    /* still backlogged: stay blocked until a later notify empties the queue */
    if (conn->dgram_fq && !mqvpn_dgram_fq_empty(conn->dgram_fq)) return;
    mqvpn_server_t *s = conn->server;
    int was_paused = svr_tun_paused(s);
    svr_conn_set_dgram_blocked(s, conn, 0);
    if (was_paused && !svr_tun_paused(s))
        LOG_D(s, "TUN read resumed (QUIC queue has space)");
}

static void
cb_dgram_acked(xqc_h3_conn_t *h, uint64_t id, void *ud)
{
    (void)h;
    (void)id;
    svr_conn_t *conn = (svr_conn_t *)ud;
    if (conn) {
        conn->dgram_acked_cnt++;
        conn->server->dgram_acked++;
    }
}

static int
cb_dgram_lost(xqc_h3_conn_t *h, uint64_t id, void *ud)
{
    (void)h;
    svr_conn_t *conn = (svr_conn_t *)ud;
    if (!conn) return 0;
    mqvpn_server_t *s = conn->server;
    conn->dgram_lost_cnt++;
    conn->server->dgram_lost++;
    if ((conn->dgram_lost_cnt % 256) == 0) {
        LOG_W(s,
              "datagram loss: lost=%" PRIu64 " acked=%" PRIu64 " (last_dgram_id=%" PRIu64
              " user=%s)",
              conn->dgram_lost_cnt, conn->dgram_acked_cnt, id, conn->username);
        svr_log_conn_stats(s, "server loss checkpoint", conn->username, &conn->cid);
    }
    return 0;
}

static void
cb_dgram_mss_updated(xqc_h3_conn_t *h3_conn, size_t mss, void *user_data)
{
    (void)h3_conn;
    svr_conn_t *conn = (svr_conn_t *)user_data;
    if (conn) conn->dgram_mss = mss;
    if (conn)
        LOG_I(conn->server, "datagram MSS updated: %zu (user=%s)", mss, conn->username);
}

/* ================================================================
 *  Public API — Lifecycle
 * ================================================================ */

mqvpn_server_t *
mqvpn_server_new(const mqvpn_config_t *cfg, const mqvpn_server_callbacks_t *cbs,
                 void *user_ctx)
{
    if (!cfg || !cbs) return NULL;
    if (cbs->abi_version != MQVPN_CALLBACKS_ABI_VERSION) return NULL;
    if (!cbs->tun_output || !cbs->tunnel_config_ready) return NULL;

    mqvpn_server_t *s = calloc(1, sizeof(*s));
    if (!s) return NULL;

    memcpy(&s->config, cfg, sizeof(*cfg));
    /* Clamp to the caller's struct_size: a platform built against an older
     * (shorter) callbacks struct must not be over-read — appended fields
     * stay NULL (s is calloc'd), which is the "callback unset" state. */
    size_t cbs_size = (cbs->struct_size && cbs->struct_size < sizeof(*cbs))
                          ? cbs->struct_size
                          : sizeof(*cbs);
    memcpy(&s->cbs, cbs, cbs_size);
    s->user_ctx = user_ctx; // lgtm[cpp/stack-address-escape]
    s->log_level = cfg->log_level;
    s->max_clients = cfg->max_clients; /* 1..254, checked by the setter/loader */
    s->max_sessions_per_user =
        cfg->max_sessions_per_user > 0 ? cfg->max_sessions_per_user : 0;
    mqvpn_ptb_bucket_init(&s->err_bucket);
    s->boot_us = now_us();

    /* Load-time visibility for PSK auth (mirrored at client startup in
     * mqvpn_client.c's mqvpn_client_new, and re-surfaced per rejected
     * attempt below in svr_connect_ip_on_request) — this is the one place
     * that shows what THIS running process actually loaded, as opposed to
     * what's on disk in server.json right now: there is no config-reload
     * path in this codebase, so the two can silently diverge after an edit
     * made since the process last (re)started. Length+fingerprint only —
     * never the key itself; see mqvpn_auth_debug_fingerprint's doc
     * comment in auth.h. */
    if (s->config.auth_key[0] != '\0') {
        char fp[9];
        mqvpn_auth_debug_fingerprint(s->config.auth_key, strlen(s->config.auth_key), fp,
                                     sizeof(fp));
        LOG_I(s, "auth: global psk loaded len=%zu fp=%s", strlen(s->config.auth_key), fp);
    } else {
        LOG_I(s, "auth: no global psk configured");
    }
    /* A server created with no credential at all stays open (no auth) for
     * embedders that want that; the CLI refuses to start one (main.c). Once
     * any credential exists, auth stays required for the server's life. */
    s->auth_latched = (s->config.auth_key[0] != '\0') || (s->config.n_users > 0);
    for (int i = 0; i < s->config.n_users; i++) {
        const char *k = s->config.users[i].key;
        if (k[0] == '\0') continue;
        char fp[9];
        mqvpn_auth_debug_fingerprint(k, strlen(k), fp, sizeof(fp));
        LOG_I(s, "auth: user '%s' psk loaded len=%zu fp=%s", s->config.users[i].name,
              strlen(k), fp);
    }

    /* Sanitize the [Hybrid] block at its consumer (validate-at-consumer
     * pattern — same as mqvpn_reorder_config_validate run by
     * mqvpn_reorder_rx_new): the INI/JSON loaders store raw scalars (CFG_U32
     * accepts 0) and only the PUBLIC setters range-check, so a file config
     * with e.g. TcpMaxGlobalFlows = 0 would otherwise freeze the egress fd
     * budget at 0 below and silently 503 every connect-tcp request.
     * PER-FIELD reset (mqvpn_hybrid_config_sanitize), never a whole-block
     * default reset: that would silently drop the operator's EgressDeny/
     * EgressAllow policy over an unrelated scalar typo — fail-open. Warned
     * per field, matching the loaders' own per-key warn-and-ignore
     * convention; never a hard server-start failure. */
    {
        const char *bad_fields[8];
        int n_bad = mqvpn_hybrid_config_sanitize(&s->config.hybrid, bad_fields, 8);
        for (int i = 0; i < n_bad && i < 8; i++)
            LOG_W(s, "invalid [Hybrid] %s; using default", bad_fields[i]);
    }
    /* From s->config, the sanitized copy, not `cfg`. */
    s->egress_fd_budget =
        svr_compute_egress_fd_budget(s->config.hybrid.tcp_max_global_flows);

    /* Initialize address pool */
    if (cfg->subnet[0] == '\0') {
        LOG_E(s, "subnet not configured");
        goto cleanup;
    }
    if (mqvpn_addr_pool_init(&s->pool, cfg->subnet) < 0) {
        LOG_E(s, "failed to init address pool: %s", cfg->subnet);
        goto cleanup;
    }
    if (cfg->subnet6[0] != '\0') {
        if (mqvpn_addr_pool_init6(&s->pool, cfg->subnet6) < 0) {
            LOG_E(s, "failed to init IPv6 pool: %s", cfg->subnet6);
            goto cleanup;
        }
    }

    /* Pre-reserve fixed IPs for users that have one configured. A fixed IP
     * the pool cannot give (outside the subnet, the server's own, taken by
     * another user) fails startup: a silent skip would hand the user some
     * other address. */
    for (int i = 0; i < s->config.n_users; i++) {
        if (s->config.users[i].ip4 == 0) continue;
        uint32_t offset;
        struct in_addr alloc_out;
        char fixed_str[INET_ADDRSTRLEN];
        inet_ntop(AF_INET, &s->config.users[i].ip4, fixed_str, sizeof(fixed_str));
        if (svr_fixed_ip_offset(s, fixed_str, &offset) < 0 || offset == 1 ||
            mqvpn_addr_pool_alloc_at(&s->pool, offset, &alloc_out) < 0) {
            LOG_E(s, "user %s: fixed IP %s is not a free client address of %s",
                  s->config.users[i].name, fixed_str, cfg->subnet);
            goto cleanup;
        }
        int idx = s->n_pinned_ips;
        snprintf(s->pinned_ips[idx].username, sizeof(s->pinned_ips[idx].username), "%s",
                 s->config.users[i].name);
        s->pinned_ips[idx].offset = offset;
        s->pinned_ips[idx].ip = alloc_out;
        s->n_pinned_ips++;
        char ip_str[INET_ADDRSTRLEN];
        inet_ntop(AF_INET, &alloc_out, ip_str, sizeof(ip_str));
        LOG_I(s, "pinned IP %s reserved for user '%s'", ip_str, s->config.users[i].name);
    }
    /* A routed prefix that would take tunnel addresses is left out: the
     * other users' sessions must not depend on one user's route. */
    for (int i = 0; i < s->config.n_user_routes; i++) {
        mqvpn_prefix_t p;
        if (mqvpn_prefix_parse(s->config.user_route_prefix[i], &p) < 0 ||
            svr_route_hits_pool(s, &p)) {
            LOG_W(s, "user %s: route %s ignored (invalid or overlaps the tunnel subnet)",
                  s->config.user_route_user[i], s->config.user_route_prefix[i]);
            continue;
        }
        snprintf(s->routes[s->n_routes].username, sizeof(s->routes[0].username), "%s",
                 s->config.user_route_user[i]);
        s->routes[s->n_routes].pfx = p;
        s->n_routes++;
        LOG_I(s, "route %s for user '%s'", s->config.user_route_prefix[i],
              s->config.user_route_user[i]);
    }
    svr_warn_shared_keys(s);

    /* A warning, not a refusal: the client treats a /24 around its address
     * as the tunnel subnet, while the egress ACL denies the whole pool, so
     * hybrid TCP between clients outside a shared /24 is reset. */
    if (s->config.hybrid.enabled && s->pool.prefix_len < 24) {
        LOG_W(s,
              "hybrid TCP-lane: pool subnet is wider than /24 (prefix_len=%u) — "
              "client-to-client TCP between clients outside a shared /24 will be "
              "denied by the egress ACL; use a /24-or-narrower pool or add an "
              "EgressAllow entry",
              (unsigned)s->pool.prefix_len);
    }

    /* ── xquic engine setup ── */
    xqc_engine_ssl_config_t engine_ssl;
    memset(&engine_ssl, 0, sizeof(engine_ssl));
    engine_ssl.private_key_file = cfg->tls_key[0] ? (char *)cfg->tls_key : NULL;
    engine_ssl.cert_file = cfg->tls_cert[0] ? (char *)cfg->tls_cert : NULL;
    engine_ssl.ciphers = cfg->tls_ciphers[0] ? (char *)cfg->tls_ciphers : XQC_TLS_CIPHERS;
    engine_ssl.groups = MQVPN_TLS_GROUPS_SERVER;

    xqc_engine_callback_t engine_cbs = {
        .set_event_timer = cb_set_event_timer,
        .log_callbacks =
            {
                .xqc_log_write_err = cb_xqc_log_write,
                .xqc_log_write_stat = cb_xqc_log_write,
            },
        /* the clock of the receive times handed to
         * xqc_engine_packet_process(): now_us() */
        .monotonic_ts = mqvpn_xqc_clock_now,
    };

    xqc_transport_callbacks_t tcbs = {
        .server_accept = cb_accept,
        .server_refuse = cb_refuse,
        .write_socket = cb_write_socket,
        .write_socket_ex = cb_write_socket_ex,
        .stateless_reset = cb_stateless_reset,
        .conn_send_packet_before_accept = cb_write_before_accept,
        .path_created_notify = cb_path_created,
        .path_removed_notify = cb_path_removed,
        .conn_closing = cb_conn_closing,
    };

    xqc_config_t xconfig;
    if (xqc_engine_get_default_config(&xconfig, XQC_ENGINE_SERVER) < 0) goto cleanup;
    xconfig.cfg_log_level = mqvpn_xqc_log_level(cfg->log_level);
    if (mqvpn_engine_keys_set_server(&xconfig, cfg->tls_key) != 0) {
        LOG_E(s, "cannot make the engine keys from the TLS key file '%s'", cfg->tls_key);
        goto cleanup;
    }

#if defined(__linux__)
    /* tx_batch is stored and passed as defer_send_flush below. xquic batches
     * only accepted server connections; earlier sends go through
     * cb_write_before_accept with scope 0. */
    if (mqvpn_tx_batch_register(cfg->udp_gso, cb_write_mmsg_ex, &tcbs, &xconfig))
        s->tx_batch = 1;
#endif

    /* xquic's clock is process-wide (see mqvpn_clock.c): refused while a
     * client of this process runs on an injected clock */
    if (mqvpn_xqc_clock_acquire(NULL, NULL) != 0) {
        LOG_E(s, "a client of this process runs on a different clock (xquic's "
                 "clock is process-wide)");
        goto cleanup;
    }
    s->xqc_clock_held = 1;
    s->engine = xqc_engine_create(XQC_ENGINE_SERVER, &xconfig, &engine_ssl, &engine_cbs,
                                  &tcbs, s);
    if (!s->engine) goto cleanup;

#if !defined(XQC_ENABLE_FEC) || !defined(XQC_ENABLE_XOR)
    if (cfg->scheduler == MQVPN_SCHED_BACKUP_FEC) {
        LOG_W(s, "backup_fec scheduler requested but library built without FEC "
                 "support (XQC_ENABLE_FEC/XQC_ENABLE_XOR); downgrading to minrtt");
    }
#endif
    /* Connection settings */
    xqc_conn_settings_t conn_settings;
    mqvpn_conn_settings_input_t cs_input = {
        .is_server = true,
        .enable_multipath = true, /* server: always on */
        .scheduler = cfg->scheduler,
        .cc = cfg->cc,
        .init_max_path_id = cfg->init_max_path_id,
        .path_mtu = cfg->path_mtu,
        .pmtud = cfg->pmtud != 0,
        .reorder = cfg->reorder.mode != MQVPN_REORDER_OFF,
        /* recv_rate_bytes_per_sec: client only, left 0 */
        .reinjection = cfg->reinjection,
        .reinj_srtt_factor_pct = cfg->reinj_srtt_factor_pct,
        .reinj_hard_deadline_ms = cfg->reinj_hard_deadline_ms,
        .reinj_deadline_lower_bound_ms = cfg->reinj_deadline_lower_bound_ms,
        /* from mqvpn_tx_batch_register above; 0 off Linux */
        .defer_send_flush = (s->tx_batch != 0),
        .disable_bbr2_fast_convergence = (s->config.bbr2_fast_convergence == 0),
        .disable_bbr2_rttvar_compensation = (s->config.bbr2_rttvar_compensation == 0),
        .hybrid = s->config.hybrid.enabled != 0,
    };
    mqvpn_build_conn_settings(&cs_input, &conn_settings);

    /* fec_enable: mqvpn-specific knob not covered by the shared builder (a
     * configurable FEC that can run independently of the backup_fec
     * scheduler) — layered on top, mirroring the client-side block below.
     * mp_enable_reinjection / reinj_ctl_callback are set by
     * mqvpn_build_conn_settings() above via cs_input.reinjection. */
    if (cfg->fec_enable) {
#ifdef XQC_ENABLE_FEC
#  ifdef XQC_ENABLE_RSC
        xqc_fec_schemes_e fec_scheme = XQC_REED_SOLOMON_CODE;
        conn_settings.fec_callback = xqc_reed_solomon_code_cb;
#  else
        xqc_fec_schemes_e fec_scheme = XQC_XOR_CODE;
        conn_settings.fec_callback = xqc_xor_code_cb;
#  endif

        if (cfg->fec_scheme == MQVPN_FEC_SCHEME_XOR) {
            fec_scheme = XQC_XOR_CODE;
            conn_settings.fec_callback = xqc_xor_code_cb;
        } else if (cfg->fec_scheme == MQVPN_FEC_SCHEME_PACKET_MASK) {
#  ifdef XQC_ENABLE_PKM
            fec_scheme = XQC_PACKET_MASK_CODE;
            conn_settings.fec_callback = xqc_packet_mask_code_cb;
#  else
            LOG_W(s, "packet_mask FEC unavailable in xquic build; using reed_solomon");
#  endif
        } else if (cfg->fec_scheme == MQVPN_FEC_SCHEME_REED_SOLOMON) {
#  ifndef XQC_ENABLE_RSC
            LOG_W(s, "reed_solomon FEC unavailable in xquic build; using xor");
#  endif
        }

        conn_settings.enable_encode_fec = 1;
        conn_settings.enable_decode_fec = 1;
        conn_settings.fec_params.fec_encoder_schemes_num = 1;
        conn_settings.fec_params.fec_decoder_schemes_num = 1;
        conn_settings.fec_params.fec_encoder_schemes[0] = fec_scheme;
        conn_settings.fec_params.fec_decoder_schemes[0] = fec_scheme;
        conn_settings.fec_params.fec_encoder_scheme = fec_scheme;
        conn_settings.fec_params.fec_decoder_scheme = fec_scheme;
#else
        LOG_W(s, "FEC enabled in config but unavailable in this xquic build");
#endif
    }
    /* Read back from the built settings, so this is the flag set xquic is
     * handed (xqc_server_set_conn_settings copies cc_params whole). The
     * "bbr2 flags: " line is byte-identical on both endpoints. */
    if (conn_settings.cong_ctrl_callback.xqc_cong_ctl_init ==
        xqc_bbr2_cb.xqc_cong_ctl_init) {
        uint32_t f = conn_settings.cc_params.cc_optimization_flags;
        LOG_I(s, "bbr2 flags: fast_convergence=%s rttvar_compensation=%s",
              (f & XQC_BBR2_FLAG_FAST_CONVERGENCE) ? "on" : "off",
              (f & XQC_BBR2_FLAG_RTTVAR_COMPENSATION) ? "on" : "off");
    }
    xqc_server_set_conn_settings(s->engine, &conn_settings);

    if (cfg->reinjection == MQVPN_REINJ_DEADLINE) {
        /* From the built settings, so defaults and the lower <= hard clamp
         * show. */
        LOG_I(s,
              "reinjection enabled: mode=deadline factor_pct=%d hard_ms=%d lower_ms=%d",
              (int)(conn_settings.reinj_flexible_deadline_srtt_factor * 100 + 0.5),
              (int)(conn_settings.reinj_hard_deadline / 1000),
              (int)(conn_settings.reinj_deadline_lower_bound / 1000));
        if (!s->config.hybrid.enabled) {
            LOG_W(s, "reinjection mode=deadline protects only stream traffic; hybrid "
                     "lane is disabled, effect limited to control streams");
        }
    } else if (cfg->reinjection == MQVPN_REINJ_IDLE) {
        LOG_I(s, "reinjection enabled: mode=%s", mqvpn_reinj_to_name(cfg->reinjection));
    }

    /* H3 callbacks */
    xqc_h3_callbacks_t h3_cbs = {
        .h3c_cbs =
            {
                .h3_conn_create_notify = cb_h3_conn_create,
                .h3_conn_close_notify = cb_h3_conn_close,
                .h3_conn_handshake_finished = cb_h3_handshake_finished,
            },
        .h3r_cbs =
            {
                .h3_request_create_notify = cb_request_create,
                .h3_request_close_notify = cb_request_close,
                .h3_request_read_notify = cb_request_read,
                .h3_request_write_notify = cb_request_write,
                .h3_request_closing_notify = cb_request_closing_notify,
            },
        .h3_ext_dgram_cbs =
            {
                .dgram_read_notify = cb_dgram_read,
                .dgram_write_notify = cb_dgram_write,
                .dgram_acked_notify = cb_dgram_acked,
                .dgram_lost_notify = cb_dgram_lost,
                .dgram_mss_updated_notify = cb_dgram_mss_updated,
            },
    };
    if (xqc_h3_ctx_init(s->engine, &h3_cbs) != XQC_OK) goto cleanup;

    xqc_h3_conn_settings_t h3s = {
        .max_field_section_size = 32 * 1024,
        .qpack_blocked_streams = 64,
        .qpack_enc_max_table_capacity = 16 * 1024,
        .qpack_dec_max_table_capacity = 16 * 1024,
        .enable_connect_protocol = 1,
        .h3_datagram = 1,
    };
    xqc_h3_engine_set_local_settings(s->engine, &h3s);

    return s;

cleanup:
    if (s->engine) {
        xqc_engine_destroy(s->engine);
        s->engine = NULL;
    }
    if (s->xqc_clock_held) mqvpn_xqc_clock_release();
    free(s);
    return NULL;
}

void
mqvpn_server_destroy(mqvpn_server_t *s)
{
    if (!s) return;

    /* Tell connected clients the server is going away: xqc_engine_destroy
     * frees connections silently, so without a CONNECTION_CLOSE a client
     * only notices through its idle timeout (or a lucky ICMP error) and a
     * restarted server sits unused until then. xqc_h3_conn_close only queues
     * the close; the engine run below puts it on the wire while the
     * platform's sockets are still open (destroy precedes their close). */
    if (s->engine) {
        int closing = 0;
        for (int i = 1; i <= MQVPN_ADDR_POOL_MAX; i++) {
            svr_conn_t *conn = s->sessions[i];
            if (!conn) continue;
            xqc_h3_conn_close(s->engine, &conn->cid);
            closing++;
        }
        if (closing > 0) xqc_engine_main_logic(s->engine);
    }

    /* Flush before the engine teardown when the deferred flush is engaged:
     * xqc_engine_destroy tears down queued connections without processing
     * them, so datagrams mqvpn_server_on_tun_packet already accepted would
     * be dropped. Best-effort, like the client side (see the comment in
     * mqvpn_client_disconnect): EAGAIN residue is still dropped below. */
    svr_flush_deferred_sends(s);

    /* After the flush, and the teardown below sends nothing: final totals. */
    uint64_t tx_sends, tx_datagrams;
    svr_tx_totals(s, &tx_sends, &tx_datagrams);
    LOG_I(s, MQVPN_UDP_TX_LINE_FMT, tx_sends, tx_datagrams, s->config.udp_gso);

    /* Step 1: xqc_engine_destroy triggers h3_conn_close → session free. It
     * also frees the h3 context (xqc_engine_free_alpn_list), so no
     * xqc_h3_ctx_destroy() here (DD §10). */
    if (s->engine) {
        xqc_engine_destroy(s->engine);
        s->engine = NULL;
    }
    if (s->xqc_clock_held) {
        mqvpn_xqc_clock_release();
        s->xqc_clock_held = 0;
    }

#ifdef MQVPN_HYBRID_TCP_EGRESS_ENABLED
    /* Step 2: destroy egress flows the engine teardown left (their fds would
     * leak). Before the session sweep: destroying a flow decrements its
     * conn's flow count, and the sweep frees conns. */
    svr_tcp_egress_destroy_all(s);
#endif

    /* Normally empty after the teardown; consistent either way. */
    svr_check_session_invariants(s);

    /* Step 3: free sessions the engine callbacks did not. */
    for (int i = 1; i <= MQVPN_ADDR_POOL_MAX; i++) {
        if (s->sessions[i]) {
            svr_conn_free(s->sessions[i]);
            s->sessions[i] = NULL;
        }
    }

    /* Step 4: every scope is released, so finalise the transport. Clear
     * before calling out. */
    {
        mqvpn_server_transport_ops_t tops = s->tops;
        void *tctx = s->transport_ctx;
        memset(&s->tops, 0, sizeof(s->tops));
        s->transport_ctx = NULL;
        if (tops.release) tops.release(tctx);
    }

    /* Step 5: free server handle */
    free(s);
}

int
mqvpn_server_set_transport(mqvpn_server_t *s, const mqvpn_server_transport_ops_t *ops,
                           void *transport_ctx, const struct sockaddr *local_addr,
                           socklen_t local_addrlen)
{
    /* Validate before mutating any state, and before the state check, so a
     * bad table is always INVALID_ARG. */
    if (!s || !ops) return MQVPN_ERR_INVALID_ARG;
    if (ops->struct_size <
        offsetof(mqvpn_server_transport_ops_t, send) + sizeof(ops->send))
        return MQVPN_ERR_INVALID_ARG;
    if (!ops->send) return MQVPN_ERR_INVALID_ARG;
    /* Every real sockaddr fits sockaddr_storage, so a longer addrlen is a
     * caller bug; reject it rather than clamp. */
    if (local_addr && local_addrlen > sizeof(s->local_addr)) return MQVPN_ERR_INVALID_ARG;
    /* Once, before start, so ownership of the ctx stays clear. A refusal
     * leaves both ctxs untouched. */
    if (s->started || s->tops.send) return MQVPN_ERR_INVALID_STATE;

    svr_copy_transport_ops(&s->tops, ops);
    s->transport_ctx = transport_ctx;
    if (local_addr && local_addrlen > 0) {
        memcpy(&s->local_addr, local_addr, local_addrlen);
        s->local_addrlen = local_addrlen;
    }
    return MQVPN_OK;
}

int
mqvpn_server_start(mqvpn_server_t *s)
{
    if (!s) return MQVPN_ERR_INVALID_ARG;
    ASSERT_TICK_THREAD(s);

    if (s->started) return MQVPN_ERR_INVALID_ARG;
    int inner_mtu = (int)mqvpn_pkt_out_size(s->config.path_mtu) - MQVPN_DGRAM_HEADROOM;
    inner_mtu -=
        (int)mqvpn_dgram_ext_overhead(s->config.reorder.mode != MQVPN_REORDER_OFF, 0);
    if (s->pool.has_v6 && inner_mtu < IPV6_MIN_MTU) {
        LOG_E(s, "IPv6 requires an inner MTU of at least 1280 (PathMTU=%d, available=%d)",
              s->config.path_mtu, inner_mtu);
        return MQVPN_ERR_INVALID_ARG;
    }
    if (s->config.tun_mtu > inner_mtu) {
        LOG_W(s,
              "config MTU %d exceeds available inner MTU %d (PathMTU=%d); "
              "oversized tunnel packets may be dropped",
              s->config.tun_mtu, inner_mtu, s->config.path_mtu);
    }
    s->started = 1;

    /* Notify platform of TUN configuration via callback */
    mqvpn_tunnel_info_t info = {0};
    info.struct_size = sizeof(info);

    struct in_addr srv_addr;
    mqvpn_addr_pool_server_addr(&s->pool, &srv_addr);
    memcpy(info.assigned_ip, &srv_addr.s_addr, 4);
    info.assigned_prefix = (uint8_t)s->pool.prefix_len;
    memcpy(info.server_ip, &s->pool.base.s_addr, 4);
    info.server_prefix = (uint8_t)s->pool.prefix_len;
    s->tun_mtu = s->config.tun_mtu > 0
                     ? s->config.tun_mtu
                     : (int)mqvpn_pkt_out_size(s->config.path_mtu) - MQVPN_DGRAM_HEADROOM;
    info.mtu = s->tun_mtu;

    if (s->pool.has_v6) {
        struct in6_addr srv_addr6;
        mqvpn_addr_pool_server_addr6(&s->pool, &srv_addr6);
        memcpy(info.assigned_ip6, &srv_addr6, 16);
        info.assigned_prefix6 = (uint8_t)s->pool.prefix6;
        info.has_v6 = 1;
    }

    s->cbs.tunnel_config_ready(&info, s->user_ctx);

    LOG_I(s, "server started (subnet=%s, max_clients=%d)", s->config.subnet,
          s->max_clients);
    return MQVPN_OK;
}

int
mqvpn_server_stop(mqvpn_server_t *s)
{
    if (!s) return MQVPN_ERR_INVALID_ARG;
    ASSERT_TICK_THREAD(s);
    s->started = 0;
    return MQVPN_OK;
}

/* ─── I/O feed ─── */

int
mqvpn_server_on_socket_recv(mqvpn_server_t *s, const uint8_t *pkt, size_t len,
                            const struct sockaddr *peer, socklen_t peer_len)
{
    if (!s || !pkt || len == 0 || len > 65536) return MQVPN_ERR_INVALID_ARG;
    ASSERT_TICK_THREAD(s);
    if (!s->engine) return MQVPN_ERR_ENGINE;

    uint64_t recv_time = now_us();
    xqc_int_t ret = xqc_engine_packet_process(
        s->engine, pkt, len, (struct sockaddr *)&s->local_addr, s->local_addrlen, peer,
        peer_len, (xqc_usec_t)recv_time, s);
    if (ret != XQC_OK) {
        LOG_D(s, "packet_process: %d", ret);
    }
    return MQVPN_OK;
}

void
mqvpn_server_on_egress_fd_ready(mqvpn_server_t *s, int fd, void *fd_ctx, int readable,
                                int writable)
{
#ifdef MQVPN_HYBRID_TCP_EGRESS_ENABLED
    svr_tcp_egress_fd_ready(s, fd, fd_ctx, readable, writable);
#else
    (void)s;
    (void)fd;
    (void)fd_ctx;
    (void)readable;
    (void)writable;
#endif
}

int
mqvpn_server_egress_fd_budget(mqvpn_server_t *s)
{
    /* Fixed at mqvpn_server_new: see the egress_fd_budget field. */
    if (!s) return 0;
    return s->egress_fd_budget;
}

int
mqvpn_server_on_tun_packet(mqvpn_server_t *s, const uint8_t *pkt, size_t len)
{
    if (!s || !pkt || len == 0) return MQVPN_ERR_INVALID_ARG;
    ASSERT_TICK_THREAD(s);

    if (s->n_sessions == 0) return MQVPN_OK;
    if (svr_tun_paused(s)) return MQVPN_ERR_AGAIN;
    uint8_t ip_ver = pkt[0] >> 4;
    svr_conn_t *target = NULL;

    if (ip_ver == 4 && len >= 20) {
        struct in_addr dst_ip;
        memcpy(&dst_ip.s_addr, pkt + 16, 4);
        uint32_t offset = ntohl(dst_ip.s_addr) - ntohl(s->pool.base.s_addr);
        if (offset == 0 || offset > MQVPN_ADDR_POOL_MAX) {
            /* outside the pool: a routed prefix, else dropped as before */
            target = s->n_routes ? svr_route_lookup(s, AF_INET, pkt + 16) : NULL;
            if (!target) return MQVPN_OK;
        } else {
            target = s->sessions[offset];
        }
    } else if (ip_ver == 6 && len >= 40) {
        struct in6_addr dst_ip6;
        memcpy(&dst_ip6, pkt + 24, 16);
        uint32_t offset =
            s->pool.has_v6 ? mqvpn_addr_pool_offset6(&s->pool, &dst_ip6) : 0;
        if (offset == 0 || offset > MQVPN_ADDR_POOL_MAX) {
            target = s->n_routes ? svr_route_lookup(s, AF_INET6, pkt + 24) : NULL;
            if (!target) return MQVPN_OK;
        } else {
            target = s->sessions[offset];
        }
    } else {
        return MQVPN_OK;
    }

    if (!target || !target->tunnel_established) {
        /* ICMP Dest Unreachable for an unknown destination (rate limited) */
        if (ip_ver == 4) {
            if (svr_send_icmp(s, &s->err_bucket, s->cbs.tun_output, s->user_ctx, 4, 3, 1,
                              pkt, len))
                LOG_D(s, "sent ICMP Dest Unreachable to TUN");
        } else {
            if (s->pool.has_v6 && svr_send_icmp(s, &s->err_bucket, s->cbs.tun_output,
                                                s->user_ctx, 6, 1, 3, pkt, len))
                LOG_D(s, "sent ICMPv6 Dest Unreachable to TUN");
        }
        return MQVPN_OK;
    }

    /* The reorder gate picks STAMP, RAW or an MTU drop; RAW until the client
     * advertised mqvpn-reorder. udp_mss is the inner size without the reorder
     * header, which a STAMP takes from it. */
    size_t udp_mss = 0;
    if (target->dgram_mss > 0)
        udp_mss = xqc_h3_ext_masque_udp_mss(target->dgram_mss, target->masque_stream_id,
                                            MQVPN_CTX_IP);

    mqvpn_reorder_tx_peek_t peek = {0};
    size_t ptb_mtu = 0;
    mqvpn_rgate_verdict_t rv = mqvpn_rgate_decide(
        target->reorder_tx, target->peer_reorder_supported, s->config.reorder.mode, pkt,
        len, now_us(), (uint32_t)udp_mss, &peek, &ptb_mtu);
    int do_stamp = (rv == MQVPN_RGATE_STAMP);
    if (rv == MQVPN_RGATE_DROP_REORDER_MTU || rv == MQVPN_RGATE_DROP_RAW_MTU) {
        /* addr_ok also carries the RFC 1122 / 4443 eligibility check, so a
         * suppressed error neither uses a token nor logs as sent. */
        int sent;
        if (ip_ver == 4) {
            struct in_addr srv;
            mqvpn_addr_pool_server_addr(&s->pool, &srv);
            sent =
                mqvpn_rgate_send_ptb(&target->ptb_bucket, mqvpn_clock_mono_ms(), 4,
                                     /*addr_ok=*/1, (const uint8_t *)&srv.s_addr, ptb_mtu,
                                     s->cbs.tun_output, s->user_ctx, pkt, len);
        } else {
            struct in6_addr srv6;
            mqvpn_addr_pool_server_addr6(&s->pool, &srv6);
            sent = mqvpn_rgate_send_ptb(&target->ptb_bucket, mqvpn_clock_mono_ms(), 6,
                                        s->pool.has_v6, srv6.s6_addr, ptb_mtu,
                                        s->cbs.tun_output, s->user_ctx, pkt, len);
        }
        if (sent) {
            if (rv == MQVPN_RGATE_DROP_REORDER_MTU) {
                if (ip_ver == 4)
                    LOG_D(s, "sent ICMP Frag Needed (reorder mtu=%zu) to TUN (user=%s)",
                          ptb_mtu, target->username);
                else
                    LOG_D(s, "sent ICMPv6 PTB (reorder mtu=%zu) to TUN (user=%s)",
                          ptb_mtu, target->username);
            } else {
                if (ip_ver == 4)
                    LOG_D(s, "sent ICMP Fragmentation Needed (mtu=%zu) to TUN (user=%s)",
                          ptb_mtu, target->username);
                else
                    LOG_D(s, "sent ICMPv6 Packet Too Big (mtu=%zu) to TUN (user=%s)",
                          ptb_mtu, target->username);
            }
        }
        return MQVPN_OK;
    }

    /* §7.3 step 4: TTL / Hop Limit decrement (RFC 9484 §4.3) */
    if (len > PACKET_BUF_SIZE) return MQVPN_ERR_INVALID_ARG;

    if (ip_ver == 4) {
        if (pkt[8] <= 1) {
            /* DL: source is on TUN side → ICMP goes via tun_output */
            if (svr_send_icmp(s, &target->icmp_bucket, s->cbs.tun_output, s->user_ctx, 4,
                              11, 0, pkt, len))
                LOG_D(s, "sent ICMP Time Exceeded via TUN (user=%s)", target->username);
            return MQVPN_OK;
        }
    } else {
        if (pkt[7] <= 1) {
            if (s->pool.has_v6 &&
                svr_send_icmp(s, &target->icmp_bucket, s->cbs.tun_output, s->user_ctx, 6,
                              3, 0, pkt, len))
                LOG_D(s, "sent ICMPv6 Time Exceeded via TUN (user=%s)", target->username);
            return MQVPN_OK;
        }
    }

    /* MASQUE frame: on STAMP the reorder header goes between the MASQUE
     * header (Context ID 2) and the inner IP packet, on RAW the bare packet
     * is framed (ID 0). The TTL is then decremented in the frame's copy of the packet
     * (one copy of pkt; see dgram_frame.h). */
    uint8_t stack_buf[MQVPN_DGRAM_STACK_BUF];
    uint8_t *frame_buf = stack_buf;
    const size_t ext_len = do_stamp ? MQVPN_REORDER_HDR_LEN : 0;
    size_t cap = mqvpn_dgram_frame_cap(len, ext_len);
    if (cap > MASQUE_FRAME_BUF) cap = MASQUE_FRAME_BUF; /* larger never framed */
    if (cap > sizeof(stack_buf)) {
        frame_buf = malloc(cap);
        if (!frame_buf) return MQVPN_ERR_NO_MEMORY;
    } else {
        cap = sizeof(stack_buf);
    }
    size_t frame_written = 0;
    xqc_int_t xret =
        mqvpn_dgram_frame(frame_buf, cap, target->masque_stream_id,
                          do_stamp ? MQVPN_CTX_REORDER : MQVPN_CTX_IP,
                          do_stamp ? peek.hdr : NULL, ext_len, pkt, len, &frame_written);
    if (xret != XQC_OK) {
        if (frame_buf != stack_buf) free(frame_buf);
        return MQVPN_ERR_ENGINE;
    }
    mqvpn_ip_dec_ttl(frame_buf + frame_written - len, ip_ver);

    uint64_t dgram_id;
    xqc_connection_t *xqc_conn = xqc_h3_conn_get_xqc_conn(target->h3_conn);
    uint32_t gen = target->session_gen;
    uint32_t fh =
        flow_hash_pkt(pkt, (int)len, target->eff_sched == MQVPN_SCHED_WLB_UDP_PIN);
    if (target->dgram_fq && !mqvpn_dgram_fq_empty(target->dgram_fq)) {
        xret = -XQC_EAGAIN; /* wait behind the packets already queued */
    } else {
        xqc_conn_set_dgram_flow_hash(xqc_conn, fh);
        xqc_conn_set_dscp(xqc_conn, dscp_from_pkt(pkt, (int)len));
        xret =
            xqc_h3_ext_datagram_send(target->h3_conn, frame_buf, frame_written, &dgram_id,
                                     mqvpn_dgram_qos_level(target->eff_sched));
    }
    if (xret == -XQC_EAGAIN && !target->dgram_fq)
        target->dgram_fq = mqvpn_dgram_fq_new(
            MQVPN_DGRAM_FQ_MAX_BYTES, MQVPN_DGRAM_FQ_MAX_WAIT_US, MQVPN_DGRAM_FQ_QUANTUM);
    if (xret == -XQC_EAGAIN && target->dgram_fq) {
        /* Queue it in its flow's FIFO, so a flow sending more than this
         * client's paths carry only loses its own packets (see the client's
         * tun_send_datagram, the same policy). */
        uint32_t key = flow_hash_pkt(pkt, (int)len, true);
        size_t stamp_off = do_stamp ? frame_written - len - ext_len : 0;
        mqvpn_dgram_fq_enqueue(target->dgram_fq, now_us(), key, fh, stamp_off, frame_buf,
                               frame_written);
        if (frame_buf != stack_buf) free(frame_buf);
        svr_fq_count_drops(target);
        uint64_t dropped = mqvpn_dgram_fq_dropped(target->dgram_fq);
        if (dropped >= target->dgram_fq_dropped_logged + 1024 ||
            (dropped && !target->dgram_fq_dropped_logged)) {
            LOG_I(s,
                  "datagram queue full, dropped from the largest flow: dropped=%" PRIu64,
                  dropped);
            target->dgram_fq_dropped_logged = dropped;
        }
        /* The queue absorbs the overload (dropping from the largest flow), so
         * the session is not blocked and TUN reading never pauses for it, as
         * on the client; cb_dgram_write drains it. */
        svr_fq_drain(target);
        return MQVPN_OK;
    }
    if (frame_buf != stack_buf) free(frame_buf);

    if (xret == -XQC_EAGAIN) {
        /* No queue (allocation failed): drop it, as the client does (the
         * platform does not retry it). Block only this session; pause TUN
         * reading only once every session is blocked, so other clients keep
         * receiving. */
        target->dgram_dropped_cnt++;
        s->tun_drop_cnt++;
        if ((target->dgram_dropped_cnt % 1024) == 1) {
            LOG_I(s, "datagram dropped on EAGAIN: dropped=%" PRIu64 " (user=%s)",
                  target->dgram_dropped_cnt, target->username);
        }
        svr_conn_set_dgram_blocked(s, target, 1);
        if (svr_tun_paused(s)) {
            LOG_D(s, "TUN read paused (QUIC backpressure) (user=%s)", target->username);
            return MQVPN_ERR_AGAIN;
        }
        return MQVPN_OK;
    }
    if (xret == XQC_OK) {
        svr_conn_set_dgram_blocked(s, target, 0);
        s->dgram_sent++;
        /* §10.3: advance the send_flow sequence only on a successful datagram. */
        if (do_stamp && target->session_gen == gen)
            mqvpn_reorder_tx_commit(target->reorder_tx, &peek, now_us());
    }
    if (xret < 0) {
        LOG_D(s, "datagram_send: %d (user=%s)", xret, target->username);
    }

    return MQVPN_OK;
}

/* ─── Tick ─── */

int
mqvpn_server_tick(mqvpn_server_t *s)
{
    if (!s) return MQVPN_ERR_INVALID_ARG;
    ASSERT_TICK_THREAD(s);

    /* datagram queues are normally drained from dgram_write_notify; this
     * only keeps one that missed it from waiting forever */
    if (s->n_sessions > 0) {
        for (int i = 1; i <= MQVPN_ADDR_POOL_MAX; i++) {
            if (s->sessions[i]) svr_fq_drain(s->sessions[i]);
        }
    }
    if (s->engine) xqc_engine_main_logic(s->engine);

    /* §5/§11.1: drive reorder RX gap timeouts + idle eviction for every active
     * session. Sessions are indexed by pool offset (1..MAX); the slot is set
     * only after ADDRESS_ASSIGN, but a conn's reorder_rx exists from accept. */
    if (s->config.reorder.mode != MQVPN_REORDER_OFF && s->n_sessions > 0) {
        uint64_t t = now_us();
        for (int i = 1; i <= MQVPN_ADDR_POOL_MAX; i++) {
            svr_conn_t *conn = s->sessions[i];
            if (conn && conn->reorder_rx) mqvpn_reorder_rx_tick(conn->reorder_rx, t);
        }
    }

#ifdef MQVPN_HYBRID_TCP_EGRESS_ENABLED
    /* Egress flow timeouts. */
    svr_tcp_egress_tick(s, now_us());
#endif

    return MQVPN_OK;
}

/* ─── Query functions ─── */

int
mqvpn_server_get_stats(const mqvpn_server_t *s, mqvpn_stats_t *out)
{
    if (!s || !out) return MQVPN_ERR_INVALID_ARG;
    memset(out, 0, sizeof(*out));
    out->struct_size = sizeof(*out);
    out->bytes_tx = s->bytes_tx;
    out->bytes_rx = s->bytes_rx;
    out->dgram_sent = s->dgram_sent;
    out->dgram_recv = s->dgram_recv;
    out->dgram_lost = s->dgram_lost;
    out->dgram_acked = s->dgram_acked;
#ifdef MQVPN_HYBRID_TCP_EGRESS_ENABLED
    /* tcp_flows_active is the open egress fd count; the other two: see the
     * tcp_egress_flows_* fields. */
    out->tcp_flows_active = (uint64_t)s->tcp_egress_global_fd_count;
    out->tcp_flows_total = s->tcp_egress_flows_total_opened;
    out->tcp_flows_rejected = s->tcp_egress_flows_rejected_cap;
#endif
    svr_tx_totals(s, &out->udp_tx_sends, &out->udp_tx_datagrams);
    return MQVPN_OK;
}

uint64_t
mqvpn_server_uptime_seconds(const mqvpn_server_t *s)
{
    if (!s) return 0;
    uint64_t cur = now_us();
    if (cur <= s->boot_us) return 0;
    return (cur - s->boot_us) / 1000000;
}

const char *
mqvpn_server_scheduler_label(const mqvpn_server_t *s)
{
    if (!s) return "unknown";
    return mqvpn_scheduler_label(s->config.scheduler);
}

/* xqc_path_state_t labels, via mqvpn's mirror constants so no xquic-internal
 * header is needed. tests/test_xquic_abi_pin.c pins them to the real enum. */
const char *
mqvpn_path_state_label(int state)
{
    switch (state) {
    case MQVPN_XQC_PATH_STATE_INIT: return "init";
    case MQVPN_XQC_PATH_STATE_VALIDATING: return "validating";
    case MQVPN_XQC_PATH_STATE_ACTIVE: return "active";
    case MQVPN_XQC_PATH_STATE_CLOSING: return "closing";
    case MQVPN_XQC_PATH_STATE_CLOSED: return "closed";
    default: return "unknown";
    }
}

#ifdef XQC_ENABLE_FEC
/* A readable multipath label from the per-path metrics. xqc_conn_stats_t's
 * mp_state cannot tell whether only the standby path carries traffic;
 * paths_info[].path_app_status can.
 *
 * Result classes (returned as static strings):
 *   single_path           <= 1 active path, or multipath disabled
 *   active_with_standby   >= 2 active paths, mix of available + standby (good)
 *   standby_only          >= 1 standby active and 0 available (degraded)
 *   active_only           >= 2 active paths, all available, no standby
 *   unknown               NULL stats argument */
static const char *
derive_mp_state_label(const xqc_conn_stats_t *st)
{
    if (!st) return "unknown";

    int available = 0, standby = 0;
    /* paths_info has paths_info_count entries; NULL when there are none. */
    for (uint32_t i = 0; st->paths_info && i < st->paths_info_count; i++) {
        const xqc_path_metrics_t *p = &st->paths_info[i];
        /* Only ACTIVE paths count. */
        if (p->path_state != MQVPN_XQC_PATH_STATE_ACTIVE) continue;
        /* A FROZEN path forwards nothing, so it counts as neither. NONE
         * counts as available, as in xqc_request_path_metrics_print. */
        if (p->path_app_status == XQC_APP_PATH_STATUS_FROZEN) continue;
        if (p->path_app_status == XQC_APP_PATH_STATUS_STANDBY) {
            standby++;
        } else {
            available++;
        }
    }

    int total = available + standby;
    if (total <= 1) return "single_path";
    if (available > 0 && standby > 0) return "active_with_standby";
    if (standby > 0) return "standby_only"; /* available == 0 */
    return "active_only";                   /* standby == 0 */
}
#endif /* XQC_ENABLE_FEC */

int
mqvpn_server_get_client_fec_stats(const mqvpn_server_t *s, const char *user,
                                  mqvpn_internal_fec_stats_t *out)
{
    /* -1 for NULL args, distinct from 0 = user not found. */
    if (!s || !user || !out) return -1;
    memset(out, 0, sizeof(*out));

#ifndef XQC_ENABLE_FEC
    (void)s;
    (void)user;
    return -1;
#else
    /* Skip conns without an established tunnel: their stats are all zero.
     * Same guard as mqvpn_server_get_client_info. */
    for (int i = 1; i <= MQVPN_ADDR_POOL_MAX; i++) {
        svr_conn_t *conn = s->sessions[i];
        if (!conn || !conn->tunnel_established) continue;
        if (strncmp(conn->username, user, sizeof(conn->username)) != 0) continue;

        xqc_conn_stats_t st = xqc_conn_get_stats(s->engine, &conn->cid);
        out->enable_fec = (uint8_t)st.enable_fec;
        out->mp_state = (uint8_t)st.mp_state;
        out->mp_state_label = derive_mp_state_label(&st);
        out->fec_send_cnt = (uint64_t)st.send_fec_cnt;
        out->fec_recover_cnt = (uint64_t)st.fec_recover_pkt_cnt;
        out->lost_dgram_cnt = (uint64_t)st.lost_dgram_count;
        out->total_app_bytes = st.total_app_bytes;
        out->standby_app_bytes = st.standby_path_app_bytes;
        free(st.paths_info);
        return 1;
    }
    return 0;
#endif
}

int
mqvpn_server_get_all_fec_stats(const mqvpn_server_t *s, mqvpn_internal_fec_entry_t *out,
                               int max)
{
    if (!s || !out || max <= 0) return -1;

#ifndef XQC_ENABLE_FEC
    (void)s;
    (void)out;
    (void)max;
    return -1;
#else
    int n = 0;
    for (int i = 1; i <= MQVPN_ADDR_POOL_MAX && n < max; i++) {
        svr_conn_t *conn = s->sessions[i];
        if (!conn || !conn->tunnel_established) continue;

        xqc_conn_stats_t st = xqc_conn_get_stats(s->engine, &conn->cid);
        mqvpn_internal_fec_entry_t *e = &out[n];

        size_t ulen = strnlen(conn->username, sizeof(e->user) - 1);
        memcpy(e->user, conn->username, ulen);
        e->user[ulen] = '\0';

        e->stats.enable_fec = (uint8_t)st.enable_fec;
        e->stats.mp_state = (uint8_t)st.mp_state;
        e->stats.mp_state_label = derive_mp_state_label(&st);
        e->stats.fec_send_cnt = (uint64_t)st.send_fec_cnt;
        e->stats.fec_recover_cnt = (uint64_t)st.fec_recover_pkt_cnt;
        e->stats.lost_dgram_cnt = (uint64_t)st.lost_dgram_count;
        e->stats.total_app_bytes = st.total_app_bytes;
        e->stats.standby_app_bytes = st.standby_path_app_bytes;
        free(st.paths_info);
        n++;
    }
    return n;
#endif
}

int
mqvpn_server_get_reorder_stats(const mqvpn_server_t *s, mqvpn_reorder_stats_t *out)
{
    if (!s || !out) return -1;
    memset(out, 0, sizeof(*out));

    /* Sum over sessions with a reorder engine (NULL when reorder is off or
     * its alloc failed). No tunnel_established check: an engine is fed only
     * by a tunnel, so its counters are zero until then. */
    for (int i = 1; i <= MQVPN_ADDR_POOL_MAX; i++) {
        svr_conn_t *conn = s->sessions[i];
        if (!conn || !conn->reorder_rx) continue;

        mqvpn_reorder_stats_t st;
        mqvpn_reorder_rx_get_stats(conn->reorder_rx, &st);

        /* The engine's own accumulator, so no field is left out. */
        mqvpn_reorder_stats_accumulate(out, &st);
    }
    return 0;
}

int
mqvpn_server_get_n_clients(const mqvpn_server_t *s)
{
    if (!s) return 0;
    return s->n_sessions;
}

int
mqvpn_server_list_users(const mqvpn_server_t *s, char names[][64], int max)
{
    if (!s || !names || max <= 0) return 0;
    int n = s->config.n_users < max ? s->config.n_users : max;
    for (int i = 0; i < n; i++)
        snprintf(names[i], 64, "%s", s->config.users[i].name);
    return n;
}

int
mqvpn_server_add_user(mqvpn_server_t *s, const char *username, const char *key)
{
    if (!s || !username || !key || username[0] == '\0' || key[0] == '\0')
        return MQVPN_ERR_INVALID_ARG;
    if (!mqvpn_user_name_ok(username, sizeof(s->config.users[0].name)))
        return MQVPN_ERR_INVALID_ARG;

    for (int i = 0; i < s->config.n_users; i++) {
        if (strcmp(s->config.users[i].name, username) == 0) {
            snprintf(s->config.users[i].key, sizeof(s->config.users[i].key), "%s", key);
            s->auth_latched = 1;
            svr_warn_shared_keys(s);
            return MQVPN_OK;
        }
    }

    if (s->config.n_users >= MQVPN_MAX_USERS) return MQVPN_ERR_MAX_CLIENTS;

    snprintf(s->config.users[s->config.n_users].name,
             sizeof(s->config.users[s->config.n_users].name), "%s", username);
    snprintf(s->config.users[s->config.n_users].key,
             sizeof(s->config.users[s->config.n_users].key), "%s", key);
    s->config.users[s->config.n_users].ip4 = 0;
    s->config.n_users++;
    s->auth_latched = 1;
    svr_warn_shared_keys(s);
    return MQVPN_OK;
}

int
mqvpn_server_add_user_ip(mqvpn_server_t *s, const char *username, const char *key,
                         const char *ip)
{
    if (!s || !username || !key) return MQVPN_ERR_INVALID_ARG;
    if (!ip) return mqvpn_server_add_user(s, username, key);

    /* Every check before any change: a refused call changes nothing. */
    uint32_t off;
    if (svr_fixed_ip_offset(s, ip, &off) < 0 || off == 1) return MQVPN_ERR_INVALID_ARG;
    int pinned_idx = svr_pinned_index(s, username);
    for (int i = 0; i < s->n_pinned_ips; i++) {
        if (s->pinned_ips[i].offset == off && i != pinned_idx)
            return MQVPN_ERR_INVALID_ARG; /* another user's reserved address */
    }

    int rc = mqvpn_server_add_user(s, username, key);
    if (rc != MQVPN_OK) return rc;
    if (pinned_idx >= 0 && s->pinned_ips[pinned_idx].offset == off) return MQVPN_OK;

    /* Whoever holds the new address right now loses it. */
    svr_conn_t *occupant = s->sessions[off];
    if (occupant) {
        LOG_I(s, "closing session of user %s: %s is now reserved for %s",
              occupant->username, ip, username);
        svr_evict_session(s, occupant);
    }
    rc = mqvpn_server_set_user_fixed_ip(s, username, ip);
    if (rc != MQVPN_OK) return rc;

    /* The user's other sessions hold the old address: reconnect. */
    for (int i = 1; i <= MQVPN_ADDR_POOL_MAX; i++) {
        svr_conn_t *conn = s->sessions[i];
        if (conn && (uint32_t)i != off && strcmp(conn->username, username) == 0) {
            LOG_I(s, "closing session of user %s: fixed IP changed to %s", username, ip);
            svr_evict_session(s, conn);
        }
    }
    return MQVPN_OK;
}

int
mqvpn_server_remove_user(mqvpn_server_t *s, const char *username)
{
    if (!s || !username || username[0] == '\0') return MQVPN_ERR_INVALID_ARG;

    int found = 0;
    for (int i = 0; i < s->config.n_users; i++) {
        if (strcmp(s->config.users[i].name, username) == 0) {
            s->config.n_users--;
            memmove(&s->config.users[i], &s->config.users[i + 1],
                    (size_t)(s->config.n_users - i) * sizeof(s->config.users[0]));
            /* nothing of the removed user survives in the vacated slot */
            memset(&s->config.users[s->config.n_users], 0, sizeof(s->config.users[0]));
            found = 1;
            break;
        }
    }
    if (!found) return MQVPN_ERR_INVALID_ARG;

    /* Auth stays required (auth_latched), so with no credential left every
     * new request is refused: say so rather than leave it to be discovered. */
    if (s->config.n_users == 0 && s->config.auth_key[0] == '\0')
        LOG_W(s, "last credential removed: new connections will be rejected until a "
                 "user is added");

    svr_routes_drop_user(s, username);

    /* Release pinned IP for the removed user if not currently connected */
    for (int i = 0; i < s->n_pinned_ips; i++) {
        if (strcmp(s->pinned_ips[i].username, username) != 0) continue;
        svr_unpin_release(s, i);
        /* Remove from pinned table */
        for (int j = i + 1; j < s->n_pinned_ips; j++)
            s->pinned_ips[j - 1] = s->pinned_ips[j];
        s->n_pinned_ips--;
        break;
    }

    /* Disconnect active sessions for the removed user */
    for (int i = 1; i <= MQVPN_ADDR_POOL_MAX; i++) {
        svr_conn_t *conn = s->sessions[i];
        if (!conn) continue;
        if (strcmp(conn->username, username) == 0) {
            LOG_I(s, "disconnecting session for removed user '%s'", username);
            svr_evict_session(s, conn);
        }
    }

    return MQVPN_OK;
}

/* ─── Server-side per-path weight/DSCP-mask (wrtt/wrr/dscp downlink) ───
 *
 * Client-side path assignment (mqvpn_client_set_path_weight/dscp_mask) only
 * ever affects packets the CLIENT sends — QUIC multipath scheduling is
 * per-endpoint-per-direction, so on its own it has no effect on which path
 * the SERVER picks for the downlink bytes it sends back. BUT the client
 * also reports its own weight/dscp_mask to the server via the PATH_LABEL
 * capsule (see mqvpn_path_label.h and svr_path_label_t's doc comment), and
 * the server ADOPTS that report for its own downlink scheduling by
 * default — so calling the client-side setter alone is normally enough
 * for both directions to agree, no server-side call required. That
 * adoption can be disabled server-wide with
 * mqvpn_config_set_sync_path_labels(cfg, 0), for operators who want the
 * client and server tuned fully independently; the functions below are
 * then the only way to set a server-side value.
 *
 * The functions below are for PINNING the server to a value different
 * from what the client reports (asymmetric control) — an explicit call
 * here always wins over the client's report, from then on. The plain
 * path_id form is keyed by (user, path_id) — a server has no local-
 * interface concept for a path, only the QUIC path_id it shares with the
 * client (already surfaced per-user in mqvpn_server_get_client_info's
 * per-path output) — and does NOT persist across a full path teardown/
 * recreate: path_id can change, and there is no local slot to re-apply
 * from. The _by_iface variants further below DO persist across that (and
 * are what the client's own auto-reported value uses internally), by
 * keying on the iface name the client announces per path instead of the
 * volatile path_id directly — same iface string the client already uses
 * everywhere else (mqvpn_path_desc_t.iface, the client's set_path_weight
 * control command). Prefer these over the plain path_id form unless you
 * specifically want a one-shot, non-persistent override. */

int
mqvpn_server_set_path_weight(mqvpn_server_t *s, const char *user, uint64_t path_id,
                             uint32_t weight)
{
    if (!s || !user || user[0] == '\0') return MQVPN_ERR_INVALID_ARG;

    for (int i = 1; i <= MQVPN_ADDR_POOL_MAX; i++) {
        svr_conn_t *conn = s->sessions[i];
        if (!conn || !conn->tunnel_established) continue;
        if (strncmp(conn->username, user, sizeof(conn->username)) != 0) continue;

        xqc_int_t xret = xqc_conn_set_path_weight(s->engine, &conn->cid, path_id, weight);
        return (xret == XQC_OK) ? MQVPN_OK : MQVPN_ERR_ENGINE;
    }
    return MQVPN_ERR_INVALID_ARG; /* user not found / not connected */
}

int
mqvpn_server_set_path_dscp_mask(mqvpn_server_t *s, const char *user, uint64_t path_id,
                                uint64_t dscp_mask)
{
    if (!s || !user || user[0] == '\0') return MQVPN_ERR_INVALID_ARG;

    for (int i = 1; i <= MQVPN_ADDR_POOL_MAX; i++) {
        svr_conn_t *conn = s->sessions[i];
        if (!conn || !conn->tunnel_established) continue;
        if (strncmp(conn->username, user, sizeof(conn->username)) != 0) continue;

        xqc_int_t xret =
            xqc_conn_set_path_dscp_mask(s->engine, &conn->cid, path_id, dscp_mask);
        return (xret == XQC_OK) ? MQVPN_OK : MQVPN_ERR_ENGINE;
    }
    return MQVPN_ERR_INVALID_ARG; /* user not found / not connected */
}

int
mqvpn_server_set_path_weight_by_iface(mqvpn_server_t *s, const char *user,
                                      const char *iface, uint32_t weight)
{
    if (!s || !user || user[0] == '\0' || !iface || iface[0] == '\0' ||
        strlen(iface) > MQVPN_PATH_LABEL_IFACE_MAX)
        return MQVPN_ERR_INVALID_ARG;

    for (int i = 1; i <= MQVPN_ADDR_POOL_MAX; i++) {
        svr_conn_t *conn = s->sessions[i];
        if (!conn || !conn->tunnel_established) continue;
        if (strncmp(conn->username, user, sizeof(conn->username)) != 0) continue;

        svr_path_label_t *label = svr_path_label_find_or_create(conn, iface);
        if (!label) return MQVPN_ERR_ENGINE; /* label table full — should not happen */

        label->weight = weight;
        label->has_weight = 1;
        /* Explicit operator call: pins this value from now on, immune to
         * the client re-announcing its own (different) value on a future
         * reconnect — see svr_path_label_t's doc comment. */
        label->weight_from_operator = 1;

        /* Push to the client too (no-op unless push_path_labels is on) —
         * independent of has_path_id below: this direction is keyed by
         * iface, not path_id, so there is nothing to wait for here. */
        svr_push_path_label_to_client(s, conn, label);

        if (!label->has_path_id) {
            /* No PATH_LABEL announcement for this iface yet (peer predates
             * this feature, or the path just hasn't come up yet) — stored
             * for whenever one arrives; nothing to apply right now. */
            return MQVPN_OK;
        }

        xqc_int_t xret =
            xqc_conn_set_path_weight(s->engine, &conn->cid, label->path_id, weight);
        return (xret == XQC_OK) ? MQVPN_OK : MQVPN_ERR_ENGINE;
    }
    return MQVPN_ERR_INVALID_ARG; /* user not found / not connected */
}

int
mqvpn_server_set_path_dscp_mask_by_iface(mqvpn_server_t *s, const char *user,
                                         const char *iface, uint64_t dscp_mask)
{
    if (!s || !user || user[0] == '\0' || !iface || iface[0] == '\0' ||
        strlen(iface) > MQVPN_PATH_LABEL_IFACE_MAX)
        return MQVPN_ERR_INVALID_ARG;

    for (int i = 1; i <= MQVPN_ADDR_POOL_MAX; i++) {
        svr_conn_t *conn = s->sessions[i];
        if (!conn || !conn->tunnel_established) continue;
        if (strncmp(conn->username, user, sizeof(conn->username)) != 0) continue;

        svr_path_label_t *label = svr_path_label_find_or_create(conn, iface);
        if (!label) return MQVPN_ERR_ENGINE;

        label->dscp_mask = dscp_mask;
        label->has_dscp_mask = 1;
        /* Explicit operator call: pins this value — same reasoning as
         * set_path_weight_by_iface() above. */
        label->dscp_mask_from_operator = 1;

        /* Push to the client too — see set_path_weight_by_iface() above. */
        svr_push_path_label_to_client(s, conn, label);

        if (!label->has_path_id) {
            return MQVPN_OK;
        }

        xqc_int_t xret =
            xqc_conn_set_path_dscp_mask(s->engine, &conn->cid, label->path_id, dscp_mask);
        return (xret == XQC_OK) ? MQVPN_OK : MQVPN_ERR_ENGINE;
    }
    return MQVPN_ERR_INVALID_ARG; /* user not found / not connected */
}

int
mqvpn_server_set_user_routes(mqvpn_server_t *s, const char *username,
                             const char *const *prefixes, int n)
{
    if (!s || !username || n < 0 || n > MQVPN_MAX_USER_ROUTES || (n > 0 && !prefixes))
        return MQVPN_ERR_INVALID_ARG;
    int known = 0;
    for (int i = 0; i < s->config.n_users && !known; i++)
        known = strcmp(s->config.users[i].name, username) == 0;
    if (!known) return MQVPN_ERR_INVALID_ARG;

    /* Every check before any change: a refused call changes nothing. */
    mqvpn_prefix_t want[MQVPN_MAX_USER_ROUTES];
    int n_want = 0;
    for (int i = 0; i < n; i++) {
        mqvpn_prefix_t p;
        if (!prefixes[i] || mqvpn_prefix_parse(prefixes[i], &p) < 0 ||
            svr_route_hits_pool(s, &p))
            return MQVPN_ERR_INVALID_ARG;
        int dup = 0;
        for (int j = 0; j < n_want && !dup; j++)
            dup = mqvpn_prefix_equal(&want[j], &p);
        if (!dup) want[n_want++] = p;
    }
    int others = 0;
    for (int i = 0; i < s->n_routes; i++)
        others += strcmp(s->routes[i].username, username) != 0;
    if (others + n_want > MQVPN_MAX_USER_ROUTES) return MQVPN_ERR_INVALID_ARG;

    /* A prefix the user keeps keeps the session it follows. */
    svr_route_t kept[MQVPN_MAX_USER_ROUTES];
    for (int j = 0; j < n_want; j++) {
        memset(&kept[j], 0, sizeof(kept[j]));
        snprintf(kept[j].username, sizeof(kept[j].username), "%s", username);
        kept[j].pfx = want[j];
        for (int i = 0; i < s->n_routes; i++) {
            if (strcmp(s->routes[i].username, username) == 0 &&
                mqvpn_prefix_equal(&s->routes[i].pfx, &want[j])) {
                kept[j].conn = s->routes[i].conn;
                kept[j].learned = s->routes[i].learned;
            }
        }
    }
    svr_routes_drop_user(s, username);
    for (int j = 0; j < n_want; j++)
        s->routes[s->n_routes++] = kept[j];
    LOG_I(s, "user '%s' now has %d routed prefix(es)", username, n_want);
    return MQVPN_OK;
}

int
mqvpn_server_fixed_ip_available(const mqvpn_server_t *s, const char *ip)
{
    uint32_t off;
    if (!s || !ip || svr_fixed_ip_offset(s, ip, &off) < 0 || off == 1)
        return MQVPN_ERR_INVALID_ARG;
    if (s->n_pinned_ips >= MQVPN_MAX_USERS) return MQVPN_ERR_MAX_CLIENTS;
    if (s->pool.used[off]) return MQVPN_ERR_POOL_FULL;
    return MQVPN_OK;
}

int
mqvpn_server_set_user_fixed_ip(mqvpn_server_t *s, const char *username, const char *ip)
{
    if (!s || !username || !ip || username[0] == '\0') return MQVPN_ERR_INVALID_ARG;

    /* Find user in config */
    int user_idx = -1;
    for (int i = 0; i < s->config.n_users; i++) {
        if (strcmp(s->config.users[i].name, username) == 0) {
            user_idx = i;
            break;
        }
    }
    if (user_idx < 0) return MQVPN_ERR_INVALID_ARG;

    /* Find existing pinned entry */
    int pinned_idx = -1;
    for (int i = 0; i < s->n_pinned_ips; i++) {
        if (strcmp(s->pinned_ips[i].username, username) == 0) {
            pinned_idx = i;
            break;
        }
    }

    /* ip="" — clear fixed IP */
    if (ip[0] == '\0') {
        if (pinned_idx >= 0) {
            svr_unpin_release(s, pinned_idx);
            for (int j = pinned_idx + 1; j < s->n_pinned_ips; j++)
                s->pinned_ips[j - 1] = s->pinned_ips[j];
            s->n_pinned_ips--;
        }
        s->config.users[user_idx].ip4 = 0;
        return MQVPN_OK;
    }

    uint32_t new_offset;
    if (svr_fixed_ip_offset(s, ip, &new_offset) < 0) return MQVPN_ERR_INVALID_ARG;
    if (new_offset == 1) {
        LOG_W(s, "fixed IP %s for user '%s' is the server's own address, rejected", ip,
              username);
        return MQVPN_ERR_INVALID_ARG;
    }

    /* Already pinned there: nothing to reserve. */
    if (pinned_idx >= 0 && s->pinned_ips[pinned_idx].offset == new_offset) {
        s->config.users[user_idx].ip4 = s->pinned_ips[pinned_idx].ip.s_addr;
        return MQVPN_OK;
    }

    if (pinned_idx < 0 && s->n_pinned_ips >= MQVPN_MAX_USERS)
        return MQVPN_ERR_MAX_CLIENTS;

    /* Reserve the new address BEFORE giving up the old one: if it is taken,
     * the old pin, the pool and the config all stay as they were. */
    struct in_addr alloc_out;
    if (mqvpn_addr_pool_alloc_at(&s->pool, new_offset, &alloc_out) < 0)
        return MQVPN_ERR_POOL_FULL;

    int idx;
    if (pinned_idx >= 0) {
        svr_unpin_release(s, pinned_idx);
        idx = pinned_idx; /* replace the entry in place */
    } else {
        idx = s->n_pinned_ips++;
    }
    snprintf(s->pinned_ips[idx].username, sizeof(s->pinned_ips[idx].username), "%s",
             username);
    s->pinned_ips[idx].offset = new_offset;
    s->pinned_ips[idx].ip = alloc_out;

    s->config.users[user_idx].ip4 = alloc_out.s_addr;

    char ip_str[INET_ADDRSTRLEN];
    inet_ntop(AF_INET, &alloc_out, ip_str, sizeof(ip_str));
    LOG_I(s, "pinned IP %s set for user '%s'", ip_str, username);
    return MQVPN_OK;
}

/* The paths_info entries a client's status reports, in xquic's order: every
 * path not yet CLOSED, and closed ones while room is left. Open paths are
 * counted first so none is lost whatever the order. xquic keeps
 * closed paths listed until the connection ends, and each returning network
 * takes a new path ID, so closed paths alone can exceed MQVPN_MAX_PATHS.
 * Writes up to MQVPN_MAX_PATHS indices to idx and returns how many. */
static int
svr_status_paths(const xqc_conn_stats_t *st, uint32_t idx[MQVPN_MAX_PATHS])
{
    int n_open = 0;
    for (uint32_t p = 0; st->paths_info && p < st->paths_info_count; p++)
        if (st->paths_info[p].path_state < MQVPN_XQC_PATH_STATE_CLOSED) n_open++;

    int room_closed = n_open < MQVPN_MAX_PATHS ? MQVPN_MAX_PATHS - n_open : 0;
    int n = 0;
    for (uint32_t p = 0;
         st->paths_info && p < st->paths_info_count && n < MQVPN_MAX_PATHS; p++) {
        if (st->paths_info[p].path_state < MQVPN_XQC_PATH_STATE_CLOSED) {
            idx[n++] = p;
        } else if (room_closed > 0) {
            idx[n++] = p;
            room_closed--;
        }
    }
    return n;
}

/* mqvpn_server_get_client_reinject(), _sched() and _dedup() repeat this walk
 * (order and tunnel_established guard) so their arrays stay index-aligned:
 * change them together. */
int
mqvpn_server_get_client_info(const mqvpn_server_t *server, mqvpn_client_info_t *out,
                             int max_clients, int *n_clients)
{
    if (!server || !out || max_clients <= 0 || !n_clients) return MQVPN_ERR_INVALID_ARG;

    mqvpn_server_t *s = (mqvpn_server_t *)server;
    int count = 0;

    for (int i = 1; i <= MQVPN_ADDR_POOL_MAX && count < max_clients; i++) {
        svr_conn_t *conn = s->sessions[i];
        if (!conn || !conn->tunnel_established) continue;

        mqvpn_client_info_t *ci = &out[count];
        memset(ci, 0, sizeof(*ci));
        ci->struct_size = sizeof(*ci);
        snprintf(ci->username, sizeof(ci->username), "%s", conn->username);

        /* peer_addr is sockaddr_storage because xquic may deliver either
         * sockaddr_in (IPv4 socket → 16 B) or sockaddr_in6 (IPv6 socket →
         * 28 B); svr_format_peer_addr dispatches by ss_family and unwraps
         * IPv4-mapped (::ffff:x.x.x.x) so the dashboard shows the real v4. */
        svr_format_peer_addr(conn, ci->endpoint, sizeof(ci->endpoint));

        ci->connected_at_us = conn->connected_at_us;

        /* paths_info is heap-allocated; free it. */
        xqc_conn_stats_t st = xqc_conn_get_stats(s->engine, &conn->cid);
        /* Not st.total_app_bytes: that one adds the received bytes too. */
        ci->bytes_tx = 0;
        ci->bytes_rx = 0;
        for (uint32_t p = 0; st.paths_info && p < st.paths_info_count; p++) {
            ci->bytes_tx += st.paths_info[p].path_send_bytes;
            ci->bytes_rx += st.paths_info[p].path_recv_bytes;
        }

        uint32_t idx[MQVPN_MAX_PATHS];
        int np = svr_status_paths(&st, idx);
        for (int k = 0; k < np; k++) {
            xqc_path_metrics_t *pm = &st.paths_info[idx[k]];

            mqvpn_path_stats_t *ps = &ci->paths[k];
            mqvpn_path_stats_from_metrics(ps, pm);
        }
        ci->n_paths = np;
        free(st.paths_info);
        count++;
    }

    *n_clients = count;
    return MQVPN_OK;
}

int
mqvpn_server_get_client_reinject(const mqvpn_server_t *s,
                                 mqvpn_internal_client_reinject_t *out, int max)
{
    if (!s || !out || max <= 0) return -1;

    mqvpn_server_t *srv = (mqvpn_server_t *)s;
    int count = 0;

    /* Same walk as mqvpn_server_get_client_info(); keep them in step. */
    for (int i = 1; i <= MQVPN_ADDR_POOL_MAX && count < max; i++) {
        svr_conn_t *conn = srv->sessions[i];
        if (!conn || !conn->tunnel_established) continue;

        mqvpn_internal_client_reinject_t *e = &out[count];
        e->n_paths = 0;

        xqc_conn_stats_t st = xqc_conn_get_stats(srv->engine, &conn->cid);
        /* The same paths as mqvpn_server_get_client_info() reports. */
        uint32_t idx[MQVPN_MAX_PATHS];
        int np = svr_status_paths(&st, idx);
        for (int k = 0; k < np; k++) {
            xqc_path_metrics_t *pm = &st.paths_info[idx[k]];
            e->paths[e->n_paths].path_id = pm->path_id;
            e->paths[e->n_paths].reinject_tx_bytes = pm->path_send_reinject_bytes;
            e->n_paths++;
        }
        free(st.paths_info);
        count++;
    }

    return count;
}

int
mqvpn_server_get_client_sched(const mqvpn_server_t *s, mqvpn_internal_client_sched_t *out,
                              int max)
{
    if (!s || !out || max <= 0) return -1;

    mqvpn_server_t *srv = (mqvpn_server_t *)s;
    int count = 0;

    /* Same walk as mqvpn_server_get_client_info(); keep them in step. */
    for (int i = 1; i <= MQVPN_ADDR_POOL_MAX && count < max; i++) {
        svr_conn_t *conn = srv->sessions[i];
        if (!conn || !conn->tunnel_established) continue;
        snprintf(out[count].scheduler, sizeof(out[count].scheduler), "%s",
                 mqvpn_sched_to_name(conn->eff_sched));
        out[count].vpn_ip[0] = out[count].vpn_ip6[0] = '\0';
        if (conn->assigned_ip.s_addr)
            inet_ntop(AF_INET, &conn->assigned_ip, out[count].vpn_ip,
                      sizeof(out[count].vpn_ip));
        if (conn->has_v6)
            inet_ntop(AF_INET6, &conn->assigned_ip6, out[count].vpn_ip6,
                      sizeof(out[count].vpn_ip6));
        count++;
    }
    return count;
}

int
mqvpn_server_get_client_dedup(const mqvpn_server_t *s, mqvpn_internal_client_dedup_t *out,
                              int max, int *n)
{
    if (!s || !out || max <= 0 || !n) return -1;

    mqvpn_server_t *srv = (mqvpn_server_t *)s;
    int count = 0;

    /* Same walk as mqvpn_server_get_client_info(); keep them in step. */
    for (int i = 1; i <= MQVPN_ADDR_POOL_MAX && count < max; i++) {
        svr_conn_t *conn = srv->sessions[i];
        if (!conn || !conn->tunnel_established) continue;
        out[count].dedup_dropped = conn->dedup_dropped_cnt;
        out[count].dedup_too_old = conn->dedup_too_old_cnt;
        count++;
    }
    *n = count;
    return 0;
}

int
mqvpn_server_get_interest(const mqvpn_server_t *s, mqvpn_interest_t *out)
{
    if (!s || !out) return MQVPN_ERR_INVALID_ARG;
    memset(out, 0, sizeof(*out));
    out->struct_size = sizeof(*out);

    int ms = (int)(s->next_wake_us / 1000);
    out->next_timer_ms = ms > 0 ? ms : 1;
    /* No platform ticks periodically: each schedules its next tick from this
     * value, which so far only reflected xquic's timer, so on a quiet tunnel a
     * packet held behind a reorder gap waited for an unrelated event instead
     * of MaxWaitMs. Wake for the earliest gap deadline too (same monotonic
     * now_us clock the engines are fed in cb_dgram_read / tick). */
    if (s->config.reorder.mode != MQVPN_REORDER_OFF && s->n_sessions > 0) {
        uint64_t d = UINT64_MAX;
        for (int i = 1; i <= MQVPN_ADDR_POOL_MAX; i++) {
            const svr_conn_t *conn = s->sessions[i];
            if (conn && conn->reorder_rx) {
                uint64_t cd = mqvpn_reorder_rx_next_deadline_us(conn->reorder_rx);
                if (cd < d) d = cd;
            }
        }
        if (d != UINT64_MAX) {
            uint64_t t = now_us();
            uint64_t dms = d > t ? (d - t + 999) / 1000 : 1;
            if (dms < (uint64_t)out->next_timer_ms) out->next_timer_ms = (int)dms;
        }
    }
#ifdef MQVPN_HYBRID_TCP_EGRESS_ENABLED
    /* xquic's timer knows nothing of the egress deadlines (connect timeout,
     * idle eviction), so wake at least every second while a flow is live;
     * those deadlines are in whole seconds. */
    if (s->tcp_egress_flow_list_head != NULL && out->next_timer_ms > 1000)
        out->next_timer_ms = 1000;
#endif
    /* Reorder gap deadlines are not xquic timers either: a flow stalled behind
     * a lost datagram sends nothing, so without this the timeout waits for the
     * next unrelated wake (seconds on a quiet connection). */
    if (s->config.reorder.mode != MQVPN_REORDER_OFF && s->n_sessions > 0) {
        uint64_t deadline = UINT64_MAX;
        for (int i = 1; i <= MQVPN_ADDR_POOL_MAX; i++) {
            const svr_conn_t *conn = s->sessions[i];
            if (!conn || !conn->reorder_rx) continue;
            uint64_t d = mqvpn_reorder_rx_next_deadline_us(conn->reorder_rx);
            if (d < deadline) deadline = d;
        }
        if (deadline != UINT64_MAX) {
            uint64_t t = now_us();
            /* Compared as uint64: MaxWaitMs has no upper bound, so the
             * remaining time may not fit an int. */
            uint64_t gms = deadline > t ? (deadline - t) / 1000 + 1 : 1;
            if (gms < (uint64_t)out->next_timer_ms) out->next_timer_ms = (int)gms;
        }
    }
    out->tun_readable = svr_tun_paused(s) ? 0 : 1;
    out->is_idle = (s->n_sessions == 0) ? 1 : 0;
    return MQVPN_OK;
}

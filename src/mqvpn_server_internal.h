// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2026 mp0rta and mqvpn contributors

/*
 * mqvpn_server_internal.h — the internal boundary between mqvpn_server.c and
 * src/hybrid/tcp_egress.c. Not installed. It carries only what tcp_egress.c
 * needs: the parsed request headers, the credential check, the egress ACL
 * snapshot and the accessors below. struct mqvpn_server_s stays private.
 */
#ifndef MQVPN_SERVER_INTERNAL_H
#define MQVPN_SERVER_INTERNAL_H

#include "libmqvpn.h"          /* mqvpn_server_t */
#include "mqvpn_internal.h"    /* MQVPN_INTERNAL */
#include "hybrid/classifier.h" /* mqvpn_cidr_entry_t */

#include <stddef.h>

/* Request headers for dispatch and auth, filled by svr_parse_request_headers.
 * The pointers are valid only during the callback that filled them. connect-tcp
 * parses `path` itself ("/.well-known/mqvpn/tcp/<ip>/<port>/"); CONNECT-IP
 * needs only has_valid_path. */
typedef struct {
    int is_connect;
    int is_connect_ip;
    const char *protocol; /* raw :protocol value, not NUL-terminated */
    size_t protocol_len;
    int has_scheme_https;
    int has_capsule_proto;
    int has_valid_path; /* CONNECT-IP's /.well-known/masque/ip/ prefix matched */
    const char *path;   /* raw :path value, not NUL-terminated */
    size_t path_len;
    const char *auth_token; /* Bearer payload, not NUL-terminated */
    size_t auth_token_len;
    char x_user[64];   /* x-user header value, NUL-terminated */
    int has_sched_hdr; /* request carried mqvpn-scheduler */
    const char *sched; /* raw value, not NUL-terminated */
    size_t sched_len;
    int has_reorder_hdr; /* request advertised mqvpn-reorder. Applied only by
                          * the request that establishes the CONNECT-IP tunnel,
                          * so a rejected duplicate cannot change the live one. */
    /* mqvpn-reorder present with a value this build does not speak; logged by
     * the request that establishes the tunnel. */
    int has_other_reorder_value;
    int has_dedup_hdr; /* request advertised mqvpn-dedup */
} svr_req_headers_t;

/* Test hook (mqvpn_server.c). */
MQVPN_INTERNAL const char *mqvpn_server_test_sched_refusal_reason(int xqc_rc);
/* Test hook: s->pool.used[off] (0 for an out-of-range offset). */
MQVPN_INTERNAL int mqvpn_server_test_pool_used(const mqvpn_server_t *s, uint32_t off);
MQVPN_INTERNAL int64_t mqvpn_server_test_dgram_dropped(const mqvpn_server_t *s,
                                                       uint32_t off);
/* Test hook: feeds one HTTP Datagram (Context ID ctx_id, payload) of session off's
 * tunnel stream to the receive callback. */
MQVPN_INTERNAL int mqvpn_server_test_dgram_read(mqvpn_server_t *s, uint32_t off,
                                                uint64_t ctx_id, const uint8_t *payload,
                                                size_t len);
/* Test hook: the reorder sequence pkt would get now, -1 when not stamped. */
MQVPN_INTERNAL int64_t mqvpn_server_test_reorder_next_seq(mqvpn_server_t *s, uint32_t off,
                                                          const uint8_t *pkt, size_t len);

/* Whether request-level auth (Bearer PSK) must be checked before granting a
 * MASQUE request. Identical condition for CONNECT-IP and connect-tcp on
 * purpose: a server that never held a PSK or a user is intentionally open on
 * BOTH protocols, not just one — do not let the two call sites diverge.
 * Once the server has held a credential (at creation or by add_user) the
 * answer stays yes for the server's life, so removing the last user refuses
 * every client (auth fails closed) rather than opening the server. */
int svr_auth_required(const mqvpn_server_t *s);

/* Credential check shared by every authenticated request type. Constant-
 * time over the global PSK and ALL configured users regardless of early
 * match. Returns 0 and writes the matched identity ("(global)" or the user
 * name) into out_username on success; -1 on failure. Precondition: caller
 * has already determined auth is required (svr_auth_required) — with no
 * credentials configured this always returns -1. */
int svr_auth_check(const mqvpn_server_t *s, const char *auth_token, size_t auth_token_len,
                   char *out_username, size_t username_cap);

/* Egress ACL snapshot for the connect-tcp destination check. *allow and
 * *deny point into the server's config (server lifetime; do not free).
 * tunnels[] is caller storage: [0] the v4 tunnel subnet from the address
 * pool, [1] the v6 one, unset (family 0) without Subnet6 — never ::/0, which
 * would deny all v6 egress. */
void svr_get_egress_policy(const mqvpn_server_t *s, const mqvpn_cidr_entry_t **allow,
                           int *n_allow, const mqvpn_cidr_entry_t **deny, int *n_deny,
                           mqvpn_cidr_entry_t tunnels[2]);

/*
 * ---- connect()/relay boundary ----
 *
 * tcp_egress.c never sees svr_stream_t, svr_conn_s or mqvpn_server_t. What
 * crosses is capped:
 *   - server-scope state: one bundled accessor, svr_get_tcp_egress_ctx;
 *   - stream/conn fields: at most one pointer accessor each;
 *   - behaviour bridges (fd register, clock, log): forwarded calls.
 * A need that fits none of these means moving the structs into this header.
 */

/* The stream's egress flow slot (svr_tcp_egress_flow_t *, opaque here). Only
 * tcp_egress.c reads or writes through it. `stream` is the void * that
 * svr_tcp_egress_on_request/on_body receive. */
void **svr_stream_tcp_egress_flow_ptr(void *stream);

/* The stream's connection's count of connect-tcp flows, checked against
 * config.hybrid.tcp_max_flows. NULL only when stream or its conn is NULL. */
int *svr_conn_tcp_flow_count_ptr(void *stream);

/* Defined in src/hybrid/tcp_egress.c; declared here so the list head below
 * is typed. */
struct svr_tcp_egress_flow_s;

/* Server-scope egress state and limits. The pointers point into
 * mqvpn_server_t (server lifetime) and tcp_egress.c owns what they hold, so
 * the state is per server without globals. The values are per-call
 * snapshots of the config. */
typedef struct {
    struct svr_tcp_egress_flow_s **flow_list_head; /* D3 intrusive list head slot */
    int *global_fd_count;                          /* in-flight + active egress fds */
    uint64_t *flows_total_opened;     /* cumulative admitted egress flows (get_stats) */
    uint64_t *flows_rejected_cap;     /* cumulative cap-503 rejections (get_stats) */
    uint32_t tcp_max_flows;           /* per-session cap (config.hybrid) */
    uint32_t tcp_connect_timeout_sec; /* connect() deadline (config.hybrid) */
    uint32_t tcp_idle_timeout_sec;    /* ACTIVE-flow idle eviction, shared with the
                                       * client's tcp_lane (config.hybrid); 0 = disabled,
                                       * see the field comment in classifier.h */
    int global_fd_budget;             /* mqvpn_server_egress_fd_budget(s) */
} svr_tcp_egress_srv_ctx_t;

/* Fill *out. Call once per entry point (start_connect, flow_destroy, tick)
 * and pass what helpers need as parameters. */
void svr_get_tcp_egress_ctx(mqvpn_server_t *s, svr_tcp_egress_srv_ctx_t *out);

/* Forwards to the platform's egress_fd_register. 0 when forwarded, -1 when
 * the platform did not install it; does not log. */
int svr_egress_fd_register(mqvpn_server_t *s, int fd, int want_read, int want_write,
                           void *fd_ctx);

/* True iff the platform installed egress_fd_register. Checked at admission,
 * before any socket, so a platform without connect-tcp support answers 503 at
 * once instead of a 504 after the connect timeout. */
int svr_egress_fd_register_is_set(mqvpn_server_t *s);

/* Forwards to the platform's egress_fd_unregister, which frees the
 * platform's slot for fd (registering with no interest does not). No-op
 * when the platform did not install it. */
void svr_egress_fd_unregister(mqvpn_server_t *s, int fd);

/* egress_dst_is_local passthrough for one destination (`addr` in the
 * mqvpn_cidr_entry_t layout, v4 in [0..3]): the platform's answer (1 local,
 * 0 not, < 0 cannot tell), or 0 if the platform never installed it. */
int svr_egress_dst_is_local(mqvpn_server_t *s, uint8_t family, const uint8_t addr[16]);

/* Microseconds on the server's clock — the SAME source mqvpn_server.c uses
 * everywhere else (the library's clock, mqvpn_clock.c: not the wall clock;
 * see now_us() in mqvpn_server.c). Only differences are meaningful. Exposed
 * so tcp_egress.c's connect and idle deadlines don't introduce a second
 * clock idiom. */
uint64_t svr_now_us(void);

/* Drive the engine once when the deferred send flush is on (tx_batch); a
 * no-op otherwise and inside an engine callback (XQC_ENG_FLAG_RUNNING). Sends
 * accepted stream data before an abort would drop it. Built on every platform:
 * mqvpn_server_destroy uses it too. May run timers and destroy connections
 * and flows: re-validate every held flow pointer afterwards by scanning the
 * flow list, without dereferencing it first. */
void svr_flush_deferred_sends(mqvpn_server_t *s);

/* The server's logger, for tcp_egress.c (which has none of its own). */
#ifndef _MSC_VER
void svr_log(mqvpn_server_t *s, mqvpn_log_level_t level, const char *fmt, ...)
    __attribute__((format(printf, 3, 4)));
#else
void svr_log(mqvpn_server_t *s, mqvpn_log_level_t level, const char *fmt, ...);
#endif

#endif /* MQVPN_SERVER_INTERNAL_H */

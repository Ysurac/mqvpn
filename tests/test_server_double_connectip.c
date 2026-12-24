// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2026 mp0rta and mqvpn contributors

/*
 * test_server_double_connectip.c — the server must reject a second
 * connect-ip request on an H3 connection that already owns a tunnel.
 *
 * Admitting it would re-allocate an address, overwrite conn->assigned_ip and
 * add a second sessions[] entry for the same svr_conn_t; connection close
 * releases only the current address, leaving the first entry dangling (UAF on
 * the next TUN packet to the old IP or at server destroy). cb_request_read
 * answers it with 409 Conflict and leaves the existing tunnel untouched.
 *
 * A real mqvpn server on loopback UDP (no PSK) is driven by a raw xquic H3
 * client, since the mqvpn client cannot open a second connect-ip. On one H3
 * connection:
 *   1. request #2 duplicates request #1: #1 gets 200, #2 gets 409, one
 *      session. The status pair is the real check: a broken guard that took
 *      the re-establishment path would also leave one session.
 *   2. closing request #1's stream releases the session at once
 *      (cb_request_close), not at connection close.
 *   3. request #3 on the same connection re-establishes (200, new address).
 *   4. a datagram on request #1's stale stream id is dropped by
 *      cb_dgram_read's qsid fence; the same packet on #3's stream is delivered.
 * Then a TUN packet to the released first IP, a stateless reset, the
 * tx-scope contract, and server destroy, all under ASan.
 *
 * No root or TUN device: two loopback UDP sockets only.
 */

#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <stdint.h>
#include <netinet/in.h>
#include <arpa/inet.h>
#include <sys/socket.h>
#include <unistd.h>
#include <poll.h>

#include "fake_transport.h"
#include "libmqvpn.h"
#include "mqvpn_bind_posix.h"
#include "mqvpn_internal.h"
#include "dgram_ctx.h"
#include "mqvpn_server_internal.h"

#include <xquic/xquic.h>
#include <xquic/xquic_typedef.h>
#include <xquic/xqc_http3.h>

/* ─── raw xquic H3 client plumbing ─── */

/* One-shot test: fd + engine + connection state live at file scope rather
 * than threading a context through every xquic callback. */
static int g_cli_fd = -1;
static xqc_engine_t *g_cli_engine = NULL;
static xqc_cid_t g_cli_cid;
static int g_handshake_finished = 0;

typedef struct {
    int status;          /* :status captured from the response, -1 = not yet seen */
    int closed;          /* h3_request_close_notify fired */
    char sched_echo[16]; /* mqvpn-scheduler value from the response, "" = absent */
    int dedup_echo;      /* response carried the mqvpn-dedup echo */
} cli_req_ctx_t;

static cli_req_ctx_t g_req1 = {.status = -1};
static cli_req_ctx_t g_req2 = {.status = -1};
/* Third connect-ip request, sent in the re-establishment phase after
 * request #1's stream is closed and its session is eagerly released. */
static cli_req_ctx_t g_req3 = {.status = -1};

/* Captured in cli_h3_conn_create, for the qsid-fence phase's
 * xqc_h3_ext_datagram_send(). */
static xqc_h3_conn_t *g_cli_h3_conn = NULL;

/* IPv4 addresses assigned to request #1 and request #3, taken from the
 * server's on_client_connected rather than by parsing capsules. */
static uint8_t g_assigned_ip[4];
static uint8_t g_assigned_ip2[4];
static uint8_t g_last_assigned_ip[4]; /* the most recent on_client_connected */
static int g_client_connected_calls = 0;
static int g_client_disconnected_calls = 0;
/* The qsid-fence phase expects exactly one tun_output call, and its
 * destination must be the live stream's packet: an inverted fence would
 * also deliver exactly one. */
static int g_tun_output_calls = 0;
static uint8_t g_tun_last_dst[4];

/* xquic's internal clock: not in xquic.h, so declared here as
 * third_party/xquic/tests/masque_client.c does. Both engines in this process
 * run on it, so recv_time must come from it too; any other clock makes the
 * idle timer look expired and kills the connection mid-handshake. */
extern xqc_timestamp_pt xqc_monotonic_timestamp;

static ssize_t
cli_write_socket(const unsigned char *buf, size_t size, const struct sockaddr *peer,
                 socklen_t peerlen, void *conn_user_data)
{
    (void)conn_user_data;
    ssize_t n = sendto(g_cli_fd, buf, size, 0, peer, peerlen);
    return n < 0 ? XQC_SOCKET_ERROR : n;
}

static ssize_t
cli_write_socket_ex(uint64_t path_id, const unsigned char *buf, size_t size,
                    const struct sockaddr *peer, socklen_t peerlen, void *conn_user_data)
{
    (void)path_id;
    return cli_write_socket(buf, size, peer, peerlen, conn_user_data);
}

static void
cli_set_event_timer(xqc_usec_t wake_after, void *engine_user_data)
{
    (void)wake_after;
    (void)engine_user_data; /* test pumps the engine manually */
}

static void
cli_log_write(xqc_log_level_t lvl, const void *buf, size_t size, void *engine_user_data)
{
    (void)lvl;
    (void)buf;
    (void)size;
    (void)engine_user_data;
}

static int
cli_cert_verify(const unsigned char *certs[], const size_t cert_len[], size_t certs_len,
                void *conn_user_data)
{
    (void)certs;
    (void)cert_len;
    (void)certs_len;
    (void)conn_user_data;
    return 0; /* self-signed test cert: accept anything */
}

/* xquic calls save_token/save_session_cb without a NULL check (unlike
 * save_tp_cb), so they must be set. No-ops: no 0-RTT here. */
static void
cli_save_token(const unsigned char *token, uint32_t token_len, void *conn_user_data)
{
    (void)token;
    (void)token_len;
    (void)conn_user_data;
}

static void
cli_save_session(const char *data, size_t data_len, void *conn_user_data)
{
    (void)data;
    (void)data_len;
    (void)conn_user_data;
}

static void
cli_save_tp(const char *data, size_t data_len, void *conn_user_data)
{
    (void)data;
    (void)data_len;
    (void)conn_user_data;
}

static int
cli_h3_conn_create(xqc_h3_conn_t *h3_conn, const xqc_cid_t *cid, void *user_data)
{
    (void)cid;
    (void)user_data;
    g_cli_h3_conn = h3_conn;
    return 0;
}

static int
cli_h3_conn_close(xqc_h3_conn_t *h3_conn, const xqc_cid_t *cid, void *user_data)
{
    (void)h3_conn;
    (void)cid;
    (void)user_data;
    return 0;
}

static void
cli_h3_conn_handshake_finished(xqc_h3_conn_t *h3_conn, void *user_data)
{
    (void)h3_conn;
    (void)user_data;
    g_handshake_finished = 1;
}

/* Send the RFC 9484 Extended CONNECT connect-ip headers on a new request, as
 * cli_masque_start_tunnel does, minus authorization (no PSK) and
 * mqvpn-reorder (off on the server). */
static int
cli_send_connect_ip(xqc_h3_request_t *req, int svr_port, const char *sched, int dedup)
{
    char authority[64];
    snprintf(authority, sizeof(authority), "127.0.0.1:%d", svr_port);

    xqc_http_header_t hdrs[8] = {
        {.name = {.iov_base = ":method", .iov_len = 7},
         .value = {.iov_base = "CONNECT", .iov_len = 7},
         .flags = 0},
        {.name = {.iov_base = ":protocol", .iov_len = 9},
         .value = {.iov_base = "connect-ip", .iov_len = 10},
         .flags = 0},
        {.name = {.iov_base = ":scheme", .iov_len = 7},
         .value = {.iov_base = "https", .iov_len = 5},
         .flags = 0},
        {.name = {.iov_base = ":authority", .iov_len = 10},
         .value = {.iov_base = authority, .iov_len = strlen(authority)},
         .flags = 0},
        {.name = {.iov_base = ":path", .iov_len = 5},
         .value = {.iov_base = "/.well-known/masque/ip/*/*/", .iov_len = 27},
         .flags = 0},
        {.name = {.iov_base = "capsule-protocol", .iov_len = 16},
         .value = {.iov_base = "?1", .iov_len = 2},
         .flags = 0},
    };
    int n_hdrs = 6;
    if (sched) {
        hdrs[n_hdrs++] = (xqc_http_header_t){
            .name = {.iov_base = "mqvpn-scheduler", .iov_len = 15},
            .value = {.iov_base = (void *)sched, .iov_len = strlen(sched)},
            .flags = 0};
    }
    if (dedup) {
        hdrs[n_hdrs++] =
            (xqc_http_header_t){.name = {.iov_base = MQVPN_DEDUP_HDR_NAME,
                                         .iov_len = sizeof(MQVPN_DEDUP_HDR_NAME) - 1},
                                .value = {.iov_base = MQVPN_DEDUP_HDR_VALUE,
                                          .iov_len = sizeof(MQVPN_DEDUP_HDR_VALUE) - 1},
                                .flags = 0};
    }
    xqc_http_headers_t headers = {.headers = hdrs, .count = n_hdrs, .capacity = 8};

    /* fin=0: a connect-ip tunnel keeps the stream open for capsules. */
    return xqc_h3_request_send_headers(req, &headers, 0) < 0 ? -1 : 0;
}

static int
cli_h3_request_close(xqc_h3_request_t *h3_request, void *user_data)
{
    (void)h3_request;
    cli_req_ctx_t *ctx = (cli_req_ctx_t *)user_data;
    if (ctx) ctx->closed = 1;
    return 0;
}

static int
cli_h3_request_read(xqc_h3_request_t *h3_request, xqc_request_notify_flag_t flag,
                    void *user_data)
{
    cli_req_ctx_t *ctx = (cli_req_ctx_t *)user_data;

    if (flag & XQC_REQ_NOTIFY_READ_HEADER) {
        unsigned char fin = 0;
        xqc_http_headers_t *headers = xqc_h3_request_recv_headers(h3_request, &fin);
        if (headers) {
            for (size_t i = 0; i < headers->count; i++) {
                xqc_http_header_t *h = &headers->headers[i];
                if (h->name.iov_len == 7 && memcmp(h->name.iov_base, ":status", 7) == 0 &&
                    h->value.iov_len == 3) {
                    const unsigned char *v = h->value.iov_base;
                    if (v[0] >= '0' && v[0] <= '9' && v[1] >= '0' && v[1] <= '9' &&
                        v[2] >= '0' && v[2] <= '9' && ctx) {
                        ctx->status =
                            (v[0] - '0') * 100 + (v[1] - '0') * 10 + (v[2] - '0');
                    }
                }
                if (ctx && mqvpn_dedup_header_match(h->name.iov_base, h->name.iov_len,
                                                    h->value.iov_base, h->value.iov_len))
                    ctx->dedup_echo = 1;
                if (h->name.iov_len == 15 &&
                    memcmp(h->name.iov_base, "mqvpn-scheduler", 15) == 0 && ctx &&
                    h->value.iov_len < sizeof(ctx->sched_echo)) {
                    memcpy(ctx->sched_echo, h->value.iov_base, h->value.iov_len);
                    ctx->sched_echo[h->value.iov_len] = '\0';
                }
            }
        }
    }

    if (flag & XQC_REQ_NOTIFY_READ_BODY) {
        /* Discard capsules: the assigned IP comes from on_client_connected. */
        unsigned char drain[4096];
        unsigned char fin = 0;
        while (xqc_h3_request_recv_body(h3_request, drain, sizeof(drain), &fin) > 0) {}
    }

    return 0;
}

/* ─── server plumbing ─── */

static void
svr_tun_output(const uint8_t *pkt, size_t len, void *user_ctx)
{
    (void)user_ctx;
    g_tun_output_calls++;
    /* Record the delivered packet's IPv4 destination for the qsid-fence
     * phase's which-generation assertion. */
    if (len >= 20 && (pkt[0] >> 4) == 4) memcpy(g_tun_last_dst, pkt + 16, 4);
}

static void
svr_tunnel_config_ready(const mqvpn_tunnel_info_t *info, void *user_ctx)
{
    (void)info;
    (void)user_ctx;
}

static void
svr_on_client_connected(const mqvpn_tunnel_info_t *info, uint32_t session_id,
                        void *user_ctx)
{
    (void)session_id;
    (void)user_ctx;
    if (g_client_connected_calls == 0) {
        memcpy(g_assigned_ip, info->assigned_ip, 4);
    } else if (g_client_connected_calls == 1) {
        memcpy(g_assigned_ip2, info->assigned_ip, 4);
    }
    memcpy(g_last_assigned_ip, info->assigned_ip, 4);
    g_client_connected_calls++;
}

static void
svr_on_client_disconnected(uint32_t session_id, mqvpn_error_t reason, void *user_ctx)
{
    (void)session_id;
    (void)reason;
    (void)user_ctx;
    g_client_disconnected_calls++;
}

static int
make_udp_loopback(struct sockaddr_in *out_addr)
{
    int fd = socket(AF_INET, SOCK_DGRAM | SOCK_NONBLOCK, 0);
    if (fd < 0) return -1;
    struct sockaddr_in a;
    memset(&a, 0, sizeof(a));
    a.sin_family = AF_INET;
    a.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    a.sin_port = htons(0); /* OS picks the port */
    if (bind(fd, (struct sockaddr *)&a, sizeof(a)) != 0) {
        close(fd);
        return -1;
    }
    socklen_t alen = sizeof(*out_addr);
    if (getsockname(fd, (struct sockaddr *)out_addr, &alen) != 0) {
        close(fd);
        return -1;
    }
    return fd;
}

/* One pump iteration: flush the client's sends, feed each socket's arrivals
 * to its engine, tick the server. */
static void
pump_once(mqvpn_server_t *svr, void *svr_tctx, struct sockaddr_in *cli_addr, int cli_fd)
{
    uint8_t buf[65536];

    xqc_engine_main_logic(g_cli_engine);

    mqvpn_bind_posix_server_drain(svr_tctx, svr, 64);

    mqvpn_server_tick(svr);

    for (;;) {
        struct sockaddr_storage from;
        socklen_t flen = sizeof(from);
        ssize_t n = recvfrom(cli_fd, buf, sizeof(buf), MSG_DONTWAIT,
                             (struct sockaddr *)&from, &flen);
        if (n <= 0) break;
        xqc_engine_packet_process(
            g_cli_engine, buf, (size_t)n, (struct sockaddr *)cli_addr, sizeof(*cli_addr),
            (struct sockaddr *)&from, flen, xqc_monotonic_timestamp(), NULL);
    }
}

static void
pump_wait(mqvpn_server_t *svr, void *svr_tctx, int svr_fd, struct sockaddr_in *cli_addr,
          int cli_fd, int max_iters, const volatile int *done)
{
    for (int i = 0; i < max_iters && !*done; i++) {
        pump_once(svr, svr_tctx, cli_addr, cli_fd);
        if (*done) return;
        struct pollfd pfds[2] = {
            {.fd = svr_fd, .events = POLLIN},
            {.fd = cli_fd, .events = POLLIN},
        };
        poll(pfds, 2, 5);
    }
}

/* 1500 iterations × 5 ms poll = 7.5 s per wait; ~5 waits stay under the 60 s
 * CTest timeout. On loopback each wait ends within a few iterations. */
#define PUMP_BUDGET_ITERS 1500

/* Condition for pump_until. Unused fields must be set to -1 / NULL ("don't
 * care"): 0 is a real value for min_clients/eq_clients. */
typedef struct {
    mqvpn_server_t *svr;
    int min_clients;    /* -1 = don't check; else require n_clients >= this */
    int eq_clients;     /* -1 = don't check; else require n_clients == this */
    cli_req_ctx_t *req; /* NULL = don't check; else require status != -1 ||
                         * closed (a captured response header, or the stream
                         * closing without one) */
    int *counter;       /* NULL = don't check */
    int counter_target; /* require *counter >= this */
} pump_cond_ctx_t;

static int
pump_cond(void *vctx)
{
    pump_cond_ctx_t *c = (pump_cond_ctx_t *)vctx;
    if (c->min_clients >= 0 && mqvpn_server_get_n_clients(c->svr) < c->min_clients)
        return 0;
    if (c->eq_clients >= 0 && mqvpn_server_get_n_clients(c->svr) != c->eq_clients)
        return 0;
    if (c->req && c->req->status == -1 && !c->req->closed) return 0;
    if (c->counter && *c->counter < c->counter_target) return 0;
    return 1;
}

/* Pump until pump_cond(ctx) holds or max_iters runs out (checked before the
 * first pump). Returns the final condition value; callers assert on it. */
static int
pump_until(mqvpn_server_t *svr, void *svr_tctx, int svr_fd, struct sockaddr_in *cli_addr,
           int cli_fd, int max_iters, pump_cond_ctx_t *ctx)
{
    if (pump_cond(ctx)) return 1;
    for (int i = 0; i < max_iters; i++) {
        pump_once(svr, svr_tctx, cli_addr, cli_fd);
        if (pump_cond(ctx)) return 1;
        struct pollfd pfds[2] = {
            {.fd = svr_fd, .events = POLLIN},
            {.fd = cli_fd, .events = POLLIN},
        };
        poll(pfds, 2, 5);
    }
    return pump_cond(ctx);
}


/* ─── mqvpn-dedup across a same-connection re-establishment ─── */

typedef struct {
    mqvpn_server_t *svr;
    void *tctx;
    int svr_fd;
    struct sockaddr_in *cli_addr;
    int cli_fd;
    int port;
} env_t;

static cli_req_ctx_t g_dedup_ctx[3];

/* One connect-ip request on the shared connection; pumps until the tunnel is
 * up (a response and a session). */
static xqc_h3_request_t *
send_req(const env_t *e, cli_req_ctx_t *ctx, int dedup)
{
    memset(ctx, 0, sizeof(*ctx));
    ctx->status = -1;
    xqc_h3_request_t *r = xqc_h3_request_create(g_cli_engine, &g_cli_cid, NULL, ctx);
    if (!r || cli_send_connect_ip(r, e->port, NULL, dedup) != 0) return NULL;
    pump_cond_ctx_t c = {.svr = e->svr,
                         .min_clients = 1,
                         .eq_clients = -1,
                         .req = ctx,
                         .counter = NULL,
                         .counter_target = 0};
    pump_until(e->svr, e->tctx, e->svr_fd, e->cli_addr, e->cli_fd, PUMP_BUDGET_ITERS, &c);
    return r;
}

static void
close_req_wait_empty(const env_t *e, xqc_h3_request_t *r)
{
    xqc_h3_request_close(r);
    pump_cond_ctx_t c = {.svr = e->svr,
                         .min_clients = -1,
                         .eq_clients = 0,
                         .req = NULL,
                         .counter = NULL,
                         .counter_target = 0};
    pump_until(e->svr, e->tctx, e->svr_fd, e->cli_addr, e->cli_fd, PUMP_BUDGET_ITERS, &c);
}

/* One Context ID 4 frame [seq32][IPv4 packet from the newest tunnel address]
 * into the server's session; returns how many packets reached the TUN. */
static int
inject_ctx4(mqvpn_server_t *svr, uint32_t seq)
{
    uint8_t buf[4 + 40] = {0};
    buf[0] = (uint8_t)(seq >> 24);
    buf[1] = (uint8_t)(seq >> 16);
    buf[2] = (uint8_t)(seq >> 8);
    buf[3] = (uint8_t)seq;
    uint8_t *p = buf + 4;
    p[0] = 0x45;
    p[3] = 40;
    p[8] = 64;
    p[9] = 17;
    memcpy(p + 12, g_last_assigned_ip, 4);
    p[16] = 8;
    p[17] = 8;
    p[18] = 8;
    p[19] = 9;
    int before = g_tun_output_calls;
    if (mqvpn_server_test_dgram_read(svr, g_last_assigned_ip[3], MQVPN_CTX_DEDUP, buf,
                                     sizeof(buf)) != 0)
        return -100;
    return g_tun_output_calls - before;
}

static int
check(int ok, const char *what)
{
    printf("  %-70s %s\n", what, ok ? "PASS" : "FAIL");
    return ok ? 0 : 1;
}

static int
counters_are(mqvpn_server_t *svr, uint64_t dropped, uint64_t too_old)
{
    mqvpn_internal_client_dedup_t d[2];
    int n = 0;
    return mqvpn_server_get_client_dedup(svr, d, 2, &n) == 0 && n == 1 &&
           d[0].dedup_dropped == dropped && d[0].dedup_too_old == too_old;
}

/* The window and the counters belong to one tunnel. The tunnel stream closes
 * and a new CONNECT-IP follows on the same QUIC connection (the server's
 * connection state survives): the new tunnel starts with an empty window and
 * zero counters when it advertises again, and has neither (no echo, Context
 * ID 4 dropped) when it does not. */
static int
dedup_same_connection_phases(const env_t *e, xqc_h3_request_t *prev)
{
    int rc = 0;
    close_req_wait_empty(e, prev);

    xqc_h3_request_t *r = send_req(e, &g_dedup_ctx[0], 1);
    rc |= check(r && g_dedup_ctx[0].status == 200 && g_dedup_ctx[0].dedup_echo == 1,
                "tunnel 1 advertises mqvpn-dedup: 200 with echo");
    if (!r) return 1;
    rc |= check(inject_ctx4(e->svr, 5) == 1, "tunnel 1: seq 5 passes");
    rc |= check(inject_ctx4(e->svr, 5) == 0, "tunnel 1: copy of seq 5 dropped");
    rc |= check(inject_ctx4(e->svr, 2000000) == 1, "tunnel 1: seq 2000000 passes");
    rc |= check(inject_ctx4(e->svr, 5) == 0, "tunnel 1: seq 5 now behind the window");
    rc |= check(counters_are(e->svr, 1, 1), "tunnel 1: counters dropped=1 too_old=1");

    close_req_wait_empty(e, r);
    r = send_req(e, &g_dedup_ctx[1], 1);
    rc |= check(r && g_dedup_ctx[1].status == 200 && g_dedup_ctx[1].dedup_echo == 1,
                "tunnel 2 (same connection) advertises again: 200 with echo");
    if (!r) return 1;
    rc |= check(counters_are(e->svr, 0, 0), "tunnel 2: counters are 0");
    rc |= check(inject_ctx4(e->svr, 5) == 1, "tunnel 2: seq 5 passes again");

    close_req_wait_empty(e, r);
    r = send_req(e, &g_dedup_ctx[2], 0);
    rc |= check(r && g_dedup_ctx[2].status == 200 && g_dedup_ctx[2].dedup_echo == 0,
                "tunnel 3 (same connection) does not advertise: 200, no echo");
    if (!r) return 1;
    rc |= check(inject_ctx4(e->svr, 5) == 0, "tunnel 3: Context ID 4 not forwarded");
    rc |= check(counters_are(e->svr, 0, 0), "tunnel 3: counters are 0");
    return rc;
}

int
main(void)
{
    setvbuf(stdout, NULL, _IONBF, 0);
    setvbuf(stderr, NULL, _IONBF, 0);
    printf("test_server_double_connectip: duplicate CONNECT-IP regression\n");

    int rc = 0;

    /* 1. Loopback UDP sockets for server and client. */
    struct sockaddr_in svr_addr, cli_addr;
    int svr_fd = make_udp_loopback(&svr_addr);
    int cli_fd = make_udp_loopback(&cli_addr);
    if (svr_fd < 0 || cli_fd < 0) {
        printf("FAIL: socket setup\n");
        return 1;
    }
    g_cli_fd = cli_fd;

    /* 2. mqvpn server bound to svr_fd — insecure (no PSK configured, so no
     * auth token is required from the client). */
    mqvpn_config_t *cfg = mqvpn_config_new();
    mqvpn_config_set_listen(cfg, "127.0.0.1", ntohs(svr_addr.sin_port));
    mqvpn_config_set_subnet(cfg, "10.0.0.0/24");
    mqvpn_config_set_tls_cert(cfg, TEST_CERT_FILE, TEST_KEY_FILE);
    mqvpn_config_set_log_level(cfg, MQVPN_LOG_ERROR);
    mqvpn_config_set_scheduler(cfg, MQVPN_SCHED_WLB);
    mqvpn_config_set_allow_client_scheduler(cfg, 1);

    mqvpn_server_callbacks_t cbs = MQVPN_SERVER_CALLBACKS_INIT;
    cbs.tun_output = svr_tun_output;
    cbs.tunnel_config_ready = svr_tunnel_config_ready;
    cbs.on_client_connected = svr_on_client_connected;
    cbs.on_client_disconnected = svr_on_client_disconnected;

    mqvpn_server_t *svr = mqvpn_server_new(cfg, &cbs, NULL);
    mqvpn_config_free(cfg);
    if (!svr) {
        printf("FAIL: mqvpn_server_new\n");
        return 1;
    }
    void *svr_tctx = NULL;
    mqvpn_bind_posix_opts_t svr_bopts = {0};
    svr_bopts.struct_size = sizeof(svr_bopts);
    svr_bopts.udp_gso = 1;
    svr_bopts.socket_buf_bytes = -1;
    snprintf(svr_bopts.tag, sizeof(svr_bopts.tag), "server");
    /* The core sends through the scope recorder, which forwards to the bind;
     * the pump still drains RX through the bind ctx itself. */
    static scope_rec_t g_rec;
    if (mqvpn_bind_posix_server_new(svr_fd, &svr_bopts, &svr_tctx) != MQVPN_OK) {
        printf("FAIL: bind_posix_server_new\n");
        return 1;
    }
    scope_rec_init(&g_rec, svr_tctx);
    if (mqvpn_server_set_transport(svr, scope_rec_ops(), &g_rec,
                                   (struct sockaddr *)&svr_addr,
                                   sizeof(svr_addr)) != MQVPN_OK ||
        mqvpn_server_start(svr) != MQVPN_OK) {
        printf("FAIL: server start\n");
        /* A refused set_transport leaves the ctx caller-owned (a successful one
         * hands it to the library, which frees it in server_destroy). */
        mqvpn_bind_posix_server_free(svr_tctx);
        return 1;
    }

    /* 3. Raw xquic H3 client engine (full QUIC+TLS+H3 handshake). */
    xqc_engine_ssl_config_t engine_ssl;
    memset(&engine_ssl, 0, sizeof(engine_ssl));
    engine_ssl.ciphers = XQC_TLS_CIPHERS;
    engine_ssl.groups = XQC_TLS_GROUPS;

    xqc_engine_callback_t engine_cbs = {
        .set_event_timer = cli_set_event_timer,
        .log_callbacks =
            {
                .xqc_log_write_err = cli_log_write,
                .xqc_log_write_stat = cli_log_write,
            },
    };
    xqc_transport_callbacks_t tcbs = {
        .write_socket = cli_write_socket,
        .write_socket_ex = cli_write_socket_ex,
        .save_token = cli_save_token,
        .save_session_cb = cli_save_session,
        .save_tp_cb = cli_save_tp,
        .cert_verify_cb = cli_cert_verify,
    };

    xqc_config_t xconfig;
    if (xqc_engine_get_default_config(&xconfig, XQC_ENGINE_CLIENT) < 0) {
        printf("FAIL: xqc default config\n");
        return 1;
    }
    xconfig.cfg_log_level = XQC_LOG_ERROR;

    g_cli_engine = xqc_engine_create(XQC_ENGINE_CLIENT, &xconfig, &engine_ssl,
                                     &engine_cbs, &tcbs, NULL);
    if (!g_cli_engine) {
        printf("FAIL: xqc_engine_create(client)\n");
        return 1;
    }

    xqc_h3_callbacks_t h3_cbs = {
        .h3c_cbs =
            {
                .h3_conn_create_notify = cli_h3_conn_create,
                .h3_conn_close_notify = cli_h3_conn_close,
                .h3_conn_handshake_finished = cli_h3_conn_handshake_finished,
            },
        .h3r_cbs =
            {
                .h3_request_close_notify = cli_h3_request_close,
                .h3_request_read_notify = cli_h3_request_read,
            },
    };
    if (xqc_h3_ctx_init(g_cli_engine, &h3_cbs) != XQC_OK) {
        printf("FAIL: xqc_h3_ctx_init\n");
        return 1;
    }

    /* Without enable_connect_protocol + h3_datagram the server refuses
     * Extended CONNECT before the duplicate check. */
    xqc_h3_conn_settings_t h3s = {
        .max_field_section_size = 32 * 1024,
        .qpack_blocked_streams = 64,
        .qpack_enc_max_table_capacity = 16 * 1024,
        .qpack_dec_max_table_capacity = 16 * 1024,
        .enable_connect_protocol = 1,
        .h3_datagram = 1,
    };
    xqc_h3_engine_set_local_settings(g_cli_engine, &h3s);

    xqc_conn_settings_t cs;
    memset(&cs, 0, sizeof(cs));
    cs.proto_version = XQC_VERSION_V1;
    cs.max_datagram_frame_size = 65535;

    xqc_conn_ssl_config_t ssl_cfg;
    memset(&ssl_cfg, 0, sizeof(ssl_cfg));
    ssl_cfg.cert_verify_flag = XQC_TLS_CERT_FLAG_ALLOW_SELF_SIGNED;

    const xqc_cid_t *cid =
        xqc_h3_connect(g_cli_engine, &cs, NULL, 0, "mqvpn-test.invalid", 0, &ssl_cfg,
                       (struct sockaddr *)&svr_addr, sizeof(svr_addr), NULL);
    if (!cid) {
        printf("FAIL: xqc_h3_connect\n");
        return 1;
    }
    /* cid may be misaligned inside xquic's internal structures — copy via
     * an explicit (const void *) source, matching mqvpn_client.c. */
    memcpy(&g_cli_cid, (const void *)cid, sizeof(g_cli_cid));

    /* 4. Pump until the handshake finishes (PTO can exceed 1 s), then send
     * request #1. */
    pump_wait(svr, svr_tctx, svr_fd, &cli_addr, cli_fd, 2000, &g_handshake_finished);

    xqc_h3_request_t *req1 = NULL;
    /* Taken now: phase 10 needs it after req1 is closed. */
    uint64_t req1_stream_id = 0;
    if (!g_handshake_finished) {
        printf("FAIL: handshake never finished\n");
        rc = 1;
    } else {
        req1 = xqc_h3_request_create(g_cli_engine, &g_cli_cid, NULL, &g_req1);
        if (!req1 ||
            cli_send_connect_ip(req1, ntohs(svr_addr.sin_port), "minrtt", 0) != 0) {
            printf("FAIL: send request #1\n");
            rc = 1;
        } else {
            req1_stream_id = xqc_h3_stream_id(req1);
        }
    }

    /* 5. Wait for the first tunnel and request #1's response headers (both,
     * so phase 7's status check is not racy), then send the duplicate
     * request #2 on the same connection. */
    int n_after_first = 0;
    if (rc == 0) {
        pump_cond_ctx_t est1_cond = {
            .svr = svr,
            .min_clients = 1,
            .eq_clients = -1,
            .req = &g_req1,
            .counter = NULL,
            .counter_target = 0,
        };
        pump_until(svr, svr_tctx, svr_fd, &cli_addr, cli_fd, PUMP_BUDGET_ITERS,
                   &est1_cond);

        n_after_first = mqvpn_server_get_n_clients(svr);
        fprintf(stderr,
                "[phase1] n_clients=%d req1_status=%d assigned_ip=%d.%d.%d.%d "
                "on_client_connected_calls=%d\n",
                n_after_first, g_req1.status, g_assigned_ip[0], g_assigned_ip[1],
                g_assigned_ip[2], g_assigned_ip[3], g_client_connected_calls);
        if (n_after_first != 1) {
            printf("  first CONNECT-IP did not establish exactly one session   FAIL\n");
            rc = 1;
        }
        mqvpn_internal_client_sched_t cs[MQVPN_MAX_USERS];
        int ncs = mqvpn_server_get_client_sched(svr, cs, MQVPN_MAX_USERS);
        if (strcmp(g_req1.sched_echo, "minrtt") == 0 && ncs >= 1 &&
            strcmp(cs[0].scheduler, "minrtt") == 0) {
            printf("  client-requested scheduler: echo=minrtt, conn=minrtt     PASS\n");
            char want[16];
            snprintf(want, sizeof(want), "%d.%d.%d.%d", g_assigned_ip[0],
                     g_assigned_ip[1], g_assigned_ip[2], g_assigned_ip[3]);
            if (strcmp(cs[0].vpn_ip, want) != 0) {
                printf("  get_client_sched vpn_ip='%s' (expected %s)   FAIL\n",
                       cs[0].vpn_ip, want);
                rc = 1;
            }
        } else {
            printf("  client-requested scheduler: echo='%s' conn=%s (expected minrtt) "
                   "FAIL\n",
                   g_req1.sched_echo, ncs >= 1 ? cs[0].scheduler : "(none)");
            rc = 1;
        }
    }

    if (rc == 0) {
        xqc_h3_request_t *req2 =
            xqc_h3_request_create(g_cli_engine, &g_cli_cid, NULL, &g_req2);
        if (!req2 || cli_send_connect_ip(req2, ntohs(svr_addr.sin_port), NULL, 0) != 0) {
            printf("FAIL: send request #2\n");
            rc = 1;
        }
    }

    /* 6. Pump until request #2's response headers arrive or it closes. */
    pump_cond_ctx_t req2_cond = {
        .svr = svr,
        .min_clients = -1,
        .eq_clients = -1,
        .req = &g_req2,
        .counter = NULL,
        .counter_target = 0,
    };
    pump_until(svr, svr_tctx, svr_fd, &cli_addr, cli_fd, PUMP_BUDGET_ITERS, &req2_cond);

    int n_clients = mqvpn_server_get_n_clients(svr);
    fprintf(stderr,
            "[phase2] n_clients=%d req1_status=%d req2_status=%d req2_closed=%d "
            "on_client_connected_calls=%d on_client_disconnected_calls=%d\n",
            n_clients, g_req1.status, g_req2.status, g_req2.closed,
            g_client_connected_calls, g_client_disconnected_calls);

    /* 7. One session survives the duplicate. Alone this does not tell
     * rejection from re-establishment; the status check below does. */
    if (n_clients == 1) {
        printf("  n_clients == 1 after duplicate CONNECT-IP                  PASS\n");
    } else {
        printf("  n_clients == %d (expected 1)                               FAIL\n",
               n_clients);
        rc = 1;
    }

    /* Only a rejected duplicate leaves req2 at 409; a missing status fails. */
    if (g_req1.status == 200 && g_req2.status == 409) {
        printf("  req1=200, req2=409                                         PASS\n");
    } else {
        printf("  req1=%d req2=%d (expected 200/409)                        FAIL\n",
               g_req1.status, g_req2.status);
        rc = 1;
    }

    /* The duplicate fired no second on_client_connected and no
     * on_client_disconnected: the existing tunnel is untouched. */
    if (g_client_connected_calls == 1 && g_client_disconnected_calls == 0 &&
        n_clients == 1) {
        printf("  callback counts: connected=1 disconnected=0 n_clients=1        PASS\n");
    } else {
        printf("  callback counts: connected=%d disconnected=%d n_clients=%d "
               "(expected 1/0/1)                                              FAIL\n",
               g_client_connected_calls, g_client_disconnected_calls, n_clients);
        rc = 1;
    }

    /* 8. Close request #1's stream. RFC 9484 §4.1 ties the tunnel to its
     * request stream, so cb_request_close must release the whole session
     * (sessions[] slot, address, on_client_disconnected) now, not at
     * connection close. */
    if (rc == 0) {
        xqc_h3_request_close(req1);

        pump_cond_ctx_t closed_cond = {
            .svr = svr,
            .min_clients = -1,
            .eq_clients = 0,
            .req = NULL,
            .counter = NULL,
            .counter_target = 0,
        };
        pump_until(svr, svr_tctx, svr_fd, &cli_addr, cli_fd, PUMP_BUDGET_ITERS,
                   &closed_cond);

        int n_after_close = mqvpn_server_get_n_clients(svr);
        fprintf(stderr, "[phase3a] n_clients=%d on_client_disconnected_calls=%d\n",
                n_after_close, g_client_disconnected_calls);
        if (n_after_close == 0 && g_client_disconnected_calls == 1) {
            printf(
                "  eager release on stream close: n_clients=0 disconnected=1    PASS\n");
        } else {
            printf("  eager release on stream close: n_clients=%d disconnected=%d "
                   "(expected 0/1)                                             FAIL\n",
                   n_after_close, g_client_disconnected_calls);
            rc = 1;
        }
    }

    /* 9. Request #3 on the same connection: with no tunnel left
     * (tunnel_established 0) svr_connect_ip_on_request re-establishes, so it
     * gets 200, a new address and a second on_client_connected. */
    xqc_h3_request_t *req3 = NULL;
    uint64_t req3_stream_id = 0;
    if (rc == 0) {
        req3 = xqc_h3_request_create(g_cli_engine, &g_cli_cid, NULL, &g_req3);
        if (!req3 || cli_send_connect_ip(req3, ntohs(svr_addr.sin_port), "wlb", 0) != 0) {
            printf("FAIL: send request #3\n");
            rc = 1;
        } else {
            req3_stream_id = xqc_h3_stream_id(req3);
        }
    }

    if (rc == 0) {
        pump_cond_ctx_t reest_cond = {
            .svr = svr,
            .min_clients = 1,
            .eq_clients = -1,
            .req = &g_req3,
            .counter = NULL,
            .counter_target = 0,
        };
        pump_until(svr, svr_tctx, svr_fd, &cli_addr, cli_fd, PUMP_BUDGET_ITERS,
                   &reest_cond);

        int n_after_reest = mqvpn_server_get_n_clients(svr);
        fprintf(stderr,
                "[phase3b] n_clients=%d req3_status=%d on_client_connected_calls=%d "
                "assigned_ip2=%d.%d.%d.%d\n",
                n_after_reest, g_req3.status, g_client_connected_calls, g_assigned_ip2[0],
                g_assigned_ip2[1], g_assigned_ip2[2], g_assigned_ip2[3]);
        mqvpn_internal_client_sched_t cs3[MQVPN_MAX_USERS];
        int ncs3 = mqvpn_server_get_client_sched(svr, cs3, MQVPN_MAX_USERS);
        if (strcmp(g_req3.sched_echo, "minrtt") == 0 && ncs3 >= 1 &&
            strcmp(cs3[0].scheduler, "minrtt") == 0) {
            printf("  re-request wlb after swap: echo=minrtt (already_set)     PASS\n");
        } else {
            printf("  re-request wlb after swap: echo='%s' conn=%s (expected minrtt) "
                   "FAIL\n",
                   g_req3.sched_echo, ncs3 >= 1 ? cs3[0].scheduler : "(none)");
            rc = 1;
        }
        if (g_req3.status == 200 && n_after_reest == 1 && g_client_connected_calls == 2) {
            printf("  re-establishment: req3=200, n_clients=1, connected_calls=2     "
                   "PASS\n");
        } else {
            printf("  re-establishment: req3=%d n_clients=%d connected_calls=%d "
                   "(expected 200/1/2)                                          FAIL\n",
                   g_req3.status, n_after_reest, g_client_connected_calls);
            rc = 1;
        }
    }

    /* 10. qsid fence: the same inner packet (source g_assigned_ip2, to pass
     * forward_inner_ip's anti-spoof check) as an HTTP Datagram on req1's
     * closed stream id and on req3's live one. cb_dgram_read drops a
     * quarter-stream-id that is not the current tunnel stream's, so only the
     * live copy reaches tun_output. */
    if (rc == 0) {
        uint8_t inner_pkt[40];
        memset(inner_pkt, 0, sizeof(inner_pkt));
        inner_pkt[0] = 0x45; /* IPv4, IHL=5 */
        inner_pkt[3] = 40;   /* total length */
        inner_pkt[8] = 64;   /* TTL > 1, so forward_inner_ip forwards rather
                              * than ICMP Time-Exceeded-ing it. */
        inner_pkt[9] = 17;   /* UDP */
        memcpy(inner_pkt + 12, g_assigned_ip2, 4); /* source: second tunnel's IP
                                                    * (anti-spoof) */
        /* Stale copy to 8.8.8.8, live copy to 8.8.8.9, so the check can tell
         * which one was delivered (forward_inner_ip keeps the destination). */
        inner_pkt[16] = 8; /* destination: 8.8.8.8 (stale marker) */
        inner_pkt[17] = 8;
        inner_pkt[18] = 8;
        inner_pkt[19] = 8;

        uint8_t inner_live[sizeof(inner_pkt)];
        memcpy(inner_live, inner_pkt, sizeof(inner_pkt));
        inner_live[19] = 9; /* destination: 8.8.8.9 (live marker) */

        uint8_t frame_stale[64], frame_live[64];
        size_t fw_stale = 0, fw_live = 0;
        xqc_int_t xr_stale = xqc_h3_ext_masque_frame_udp(
            frame_stale, sizeof(frame_stale), &fw_stale, req1_stream_id, MQVPN_CTX_IP,
            inner_pkt, sizeof(inner_pkt));
        xqc_int_t xr_live = xqc_h3_ext_masque_frame_udp(
            frame_live, sizeof(frame_live), &fw_live, req3_stream_id, MQVPN_CTX_IP,
            inner_live, sizeof(inner_live));

        /* A Context ID unknown to the server on the LIVE stream (4: one-byte, 64:
         * two-byte varint) carries a valid packet but must be dropped
         * (RFC 9484 §6), so the exactly-one-delivery assertion below also
         * covers it. */
        uint8_t frame_ctx4[64], frame_ctx64[64];
        size_t fw_ctx4 = 0, fw_ctx64 = 0;
        xqc_int_t xr_ctx4 = xqc_h3_ext_masque_frame_udp(frame_ctx4, sizeof(frame_ctx4),
                                                        &fw_ctx4, req3_stream_id, 4,
                                                        inner_live, sizeof(inner_live));
        xqc_int_t xr_ctx64 = xqc_h3_ext_masque_frame_udp(frame_ctx64, sizeof(frame_ctx64),
                                                         &fw_ctx64, req3_stream_id, 64,
                                                         inner_live, sizeof(inner_live));

        if (xr_stale != XQC_OK || xr_live != XQC_OK || xr_ctx4 != XQC_OK ||
            xr_ctx64 != XQC_OK || !g_cli_h3_conn) {
            printf("FAIL: qsid-fence datagram framing\n");
            rc = 1;
        } else {
            uint64_t dgram_id = 0;
            xqc_int_t sr_stale = xqc_h3_ext_datagram_send(
                g_cli_h3_conn, frame_stale, fw_stale, &dgram_id, XQC_DATA_QOS_LOW);
            xqc_int_t sr_live = xqc_h3_ext_datagram_send(
                g_cli_h3_conn, frame_live, fw_live, &dgram_id, XQC_DATA_QOS_LOW);
            xqc_int_t sr_ctx4 = xqc_h3_ext_datagram_send(
                g_cli_h3_conn, frame_ctx4, fw_ctx4, &dgram_id, XQC_DATA_QOS_LOW);
            xqc_int_t sr_ctx64 = xqc_h3_ext_datagram_send(
                g_cli_h3_conn, frame_ctx64, fw_ctx64, &dgram_id, XQC_DATA_QOS_LOW);
            fprintf(stderr, "[phase4] datagram_send stale=%d live=%d\n", sr_stale,
                    sr_live);

            if (sr_stale != XQC_OK || sr_live != XQC_OK || sr_ctx4 != XQC_OK ||
                sr_ctx64 != XQC_OK) {
                printf("FAIL: qsid-fence datagram send\n");
                rc = 1;
            } else {
                pump_cond_ctx_t tun_cond = {
                    .svr = svr,
                    .min_clients = -1,
                    .eq_clients = -1,
                    .req = NULL,
                    .counter = &g_tun_output_calls,
                    .counter_target = 1,
                };
                pump_until(svr, svr_tctx, svr_fd, &cli_addr, cli_fd, PUMP_BUDGET_ITERS,
                           &tun_cond);
                /* Extra drain, so a wrongly delivered stale datagram shows up
                 * before the count is checked. */
                for (int i = 0; i < 20; i++) {
                    pump_once(svr, svr_tctx, &cli_addr, cli_fd);
                }

                fprintf(stderr, "[phase4] tun_output_calls=%d last_dst=%u.%u.%u.%u\n",
                        g_tun_output_calls, g_tun_last_dst[0], g_tun_last_dst[1],
                        g_tun_last_dst[2], g_tun_last_dst[3]);
                if (g_tun_output_calls == 1 && g_tun_last_dst[3] == 9) {
                    printf("  qsid fence: exactly 1 tun_output call, live marker "
                           "(stale generation dropped)                       PASS\n");
                } else {
                    printf("  qsid fence: tun_output_calls == %d, last_dst end %u "
                           "(expected 1 call, live marker 9)                 FAIL\n",
                           g_tun_output_calls, g_tun_last_dst[3]);
                    rc = 1;
                }
            }
        }
    }


    /* 10b. mqvpn-dedup state does not outlive its tunnel on one connection. */
    if (rc == 0) {
        env_t env = {svr, svr_tctx, svr_fd, &cli_addr, cli_fd, ntohs(svr_addr.sin_port)};
        rc |= dedup_same_connection_phases(&env, req3);
    }

    /* 11. Route a TUN packet to the first IP, released in phase 8 and not
     * reused (the pool's cursor moved past it): it must be a no-op, not a UAF.
     * Server destroy later walks every sessions[] slot under ASan. */
    if (g_client_connected_calls > 0) {
        uint8_t tun_pkt[40];
        memset(tun_pkt, 0, sizeof(tun_pkt));
        tun_pkt[0] = 0x45; /* IPv4, IHL=5 */
        tun_pkt[3] = 40;   /* total length */
        tun_pkt[8] = 64;   /* TTL */
        tun_pkt[9] = 17;   /* UDP */
        tun_pkt[12] = 8;   /* source: 8.8.8.8 (arbitrary) */
        tun_pkt[13] = 8;
        tun_pkt[14] = 8;
        tun_pkt[15] = 8;
        memcpy(tun_pkt + 16, g_assigned_ip, 4); /* destination: first assigned IP */

        int tret = mqvpn_server_on_tun_packet(svr, tun_pkt, sizeof(tun_pkt));
        fprintf(stderr, "[tun] on_tun_packet(first assigned ip) -> %d\n", tret);

        /* One more pump so a routed datagram (if any) reaches xquic's send
         * path before we tear the server down. */
        pump_once(svr, svr_tctx, &cli_addr, cli_fd);
    } else {
        printf("  no client ever connected — cannot exercise sessions[] via TUN "
               "routing                                                    FAIL\n");
        rc = 1;
    }

    /* 12. Unroutable short-header datagram (high bit clear so it is not
     * parsed as an Initial), 64 bytes > the 23-byte stateless-reset floor:
     * the engine finds no connection and answers with a stateless reset,
     * which is the server core's only scope-0 send in a test. */
    uint8_t junk[64];
    for (size_t i = 0; i < sizeof(junk); i++)
        junk[i] = (uint8_t)(0x40 + i);
    junk[0] = 0x40;
    mqvpn_server_on_socket_recv(svr, junk, sizeof(junk), (struct sockaddr *)&cli_addr,
                                sizeof(cli_addr));
    mqvpn_server_tick(svr);

    xqc_engine_destroy(g_cli_engine);
    mqvpn_server_destroy(svr);
    close(cli_fd);
    close(svr_fd);

    /* 13. Server tx-scope contract, observed on a real handshake: a unique
     * non-zero scope per accepted connection, release_scope exactly once per
     * close, scope 0 used (stateless reset) but never released, and every
     * scope released before the shared release. */
    if (g_rec.n_seen < 1) {
        printf("FAIL: no accepted scope observed\n");
        return 1;
    }
    for (int i = 0; i < g_rec.n_seen; i++)
        for (int j = i + 1; j < g_rec.n_seen; j++)
            if (g_rec.seen[i] == g_rec.seen[j]) {
                printf("FAIL: scope reused\n");
                return 1;
            }
    if (g_rec.n_released != g_rec.n_seen) {
        printf("FAIL: release_scope count %d != accepted scopes %d\n", g_rec.n_released,
               g_rec.n_seen);
        return 1;
    }
    for (int i = 0; i < g_rec.n_released; i++)
        if (g_rec.released[i] == 0) {
            printf("FAIL: release_scope(0) called\n");
            return 1;
        }
    if (!g_rec.inner_released || g_rec.released_after_inner) {
        printf("FAIL: shared release ordering\n");
        return 1;
    }
    if (g_rec.sends_after_release) {
        printf("FAIL: send after release\n");
        return 1;
    }
    if (g_rec.scope0_sends < 1) {
        printf("FAIL: no scope-0 send observed (stateless reset)\n");
        return 1;
    }
    printf("scope contract: OK (%d scopes)\n", g_rec.n_seen);
    printf("scope-0 sends (stateless reset): %d\n", g_rec.scope0_sends);

    printf(rc == 0 ? "test_server_double_connectip: PASS\n"
                   : "test_server_double_connectip: FAIL\n");
    return rc;
}

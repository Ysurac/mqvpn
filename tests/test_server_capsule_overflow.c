// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2026 mp0rta and mqvpn contributors

/*
 * test_server_capsule_overflow.c -- Regression for the server's CONNECT-IP
 * capsule buffer overflowing.
 *
 * The server reassembles capsules from the CONNECT-IP request body in a
 * per-stream buffer bounded by MAX_CAPSULE_BUF. When a buffered incomplete
 * capsule plus the next read would exceed that bound, svr_connect_ip_on_body
 * used to drop the chunk and return 0. The capsule framing is lost at that
 * point and cannot resynchronise, so the tunnel's control stream was dead
 * while the connection and its session stayed up. The server now returns -1,
 * so xquic closes the connection and the client can reconnect.
 *
 * The test stands up a real mqvpn server on a loopback UDP socket and drives
 * it with a raw xquic H3 client (the same plumbing as
 * test_server_double_connectip.c). After the tunnel is established, the
 * client sends:
 *   1. a capsule longer than MAX_CAPSULE_BUF of a type the server does not
 *      know, an ADDRESS_REQUEST that exactly fills MAX_CAPSULE_BUF and two
 *      short ones: the first is skipped and the others fit, so the last
 *      request must be answered;
 *   2. an ADDRESS_REQUEST longer than MAX_CAPSULE_BUF, never completed: the connection
 *      must be closed and the session released.
 *
 * No root, no TUN device: two loopback UDP sockets only.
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
#include "mqvpn_path_label.h"

#include <xquic/xquic.h>
#include <xquic/xquic_typedef.h>
#include <xquic/xqc_http3.h>

/* One-shot test: fd + engine + connection state live at file scope rather
 * than threading a context through every xquic callback. */
static int g_cli_fd = -1;
static xqc_engine_t *g_cli_engine = NULL;
static xqc_cid_t g_cli_cid;
static int g_handshake_finished = 0;
static int g_conn_closed = 0;

typedef struct {
    int status; /* :status captured from the response, -1 = not yet seen */
    int closed; /* h3_request_close_notify fired */
} cli_req_ctx_t;

static cli_req_ctx_t g_req1 = {.status = -1};

static int g_client_connected_calls = 0;
static int g_client_disconnected_calls = 0;
static int g_overflow_logged = 0;
static int g_split_label_logged = 0;

#define REQUEST_ID 0x2a      /* of the ADDRESS_REQUEST the server must answer */
static uint8_t g_body[4096]; /* capsules received from the server */
static size_t g_body_len = 0;
static int g_request_answered = 0;


/* xquic's own internal clock (exported by the static lib, forward-declared
 * here as third_party/xquic/tests/masque_client.c does — it is not part of
 * the public xquic.h). engine_cbs below leaves realtime_ts/monotonic_ts
 * unset, so xquic's internal idle-timeout/RTT bookkeeping runs on THIS
 * clock; a hand-rolled CLOCK_MONOTONIC timestamp handed to
 * xqc_engine_packet_process()'s recv_time instead is a DIFFERENT clock
 * (different epoch/magnitude) from what that bookkeeping compares against,
 * which manifests as the connection's idle timer appearing to have already
 * expired and tearing the connection down before the handshake completes. */
extern xqc_usec_t xqc_now(void);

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

static int
cli_h3_conn_create(xqc_h3_conn_t *h3_conn, const xqc_cid_t *cid, void *user_data)
{
    (void)h3_conn;
    (void)cid;
    (void)user_data;
    return 0;
}

static int
cli_h3_conn_close(xqc_h3_conn_t *h3_conn, const xqc_cid_t *cid, void *user_data)
{
    (void)h3_conn;
    (void)cid;
    (void)user_data;
    g_conn_closed = 1;
    return 0;
}

static void
cli_h3_conn_handshake_finished(xqc_h3_conn_t *h3_conn, void *user_data)
{
    (void)h3_conn;
    (void)user_data;
    g_handshake_finished = 1;
}

/* Send the RFC 9484 Extended CONNECT connect-ip headers on a fresh H3
 * request already created on the shared connection. Mirrors
 * src/mqvpn_client.c's cli_masque_start_tunnel — the server has no PSK
 * configured, so no authorization header is sent, and reorder is off by
 * default server-side, so no mqvpn-reorder header either. */
static int
cli_send_connect_ip(xqc_h3_request_t *req, int svr_port)
{
    char authority[64];
    snprintf(authority, sizeof(authority), "127.0.0.1:%d", svr_port);

    xqc_http_header_t hdrs[6] = {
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
    xqc_http_headers_t headers = {.headers = hdrs, .count = 6, .capacity = 6};

    /* fin=0: a connect-ip tunnel keeps the stream open for capsules, which
     * is where this test sends its oversized one. */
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
            }
        }
    }

    if (flag & XQC_REQ_NOTIFY_READ_BODY) {
        unsigned char fin = 0;
        ssize_t n;
        while (g_body_len < sizeof(g_body) &&
               (n = xqc_h3_request_recv_body(h3_request, g_body + g_body_len,
                                             sizeof(g_body) - g_body_len, &fin)) > 0) {
            g_body_len += (size_t)n;
        }
        /* Start of the ADDRESS_ASSIGN capsule that answers REQUEST_ID: type,
         * length, request ID, IP version. */
        static const uint8_t reply[] = {0x01, 0x07, REQUEST_ID, 0x04};
        for (size_t i = 0; i + sizeof(reply) <= g_body_len; i++) {
            if (memcmp(g_body + i, reply, sizeof(reply)) == 0) g_request_answered = 1;
        }
    }

    return 0;
}

/* --- server plumbing --- */

static void
svr_log(mqvpn_log_level_t level, const char *msg, void *user_ctx)
{
    (void)level;
    (void)user_ctx;
    if (strstr(msg, "server capsule buffer overflow")) g_overflow_logged = 1;
    if (strstr(msg, "path_label:") && strstr(msg, "iface=split0"))
        g_split_label_logged = 1;
}

static void
svr_tun_output(const uint8_t *pkt, size_t len, void *user_ctx)
{
    (void)pkt;
    (void)len;
    (void)user_ctx;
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
    (void)info;
    (void)session_id;
    (void)user_ctx;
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

/* One pump iteration shared by every wait loop below: flush the client's
 * queued sends, feed anything that arrived at either loopback socket into
 * the matching engine, and tick the server. Mirrors
 * test_server_preaccept_dos.c's manual pump (no libevent dependency). */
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
        xqc_engine_packet_process(g_cli_engine, buf, (size_t)n,
                                  (struct sockaddr *)cli_addr, sizeof(*cli_addr),
                                  (struct sockaddr *)&from, flen, xqc_now(), NULL);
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

/* Pump budget for each wait below: 1500 iterations of a 5 ms poll, 7.5 s
 * worst case, well inside the 60 s CTest timeout. On loopback every wait
 * resolves within a few iterations unless the behaviour under test has
 * regressed. */
#define PUMP_BUDGET_ITERS 1500

/* Capsule announced by the client: an ADDRESS_REQUEST (RFC 9484 Section
 * 4.7.2) whose declared length is larger than the server's 64 KiB capsule
 * buffer, so the server can never hold all of it. */
#define OVERSIZE_CAPSULE_LEN  70000
#define OVERSIZE_PAYLOAD_SENT 68000 /* > 64 KiB, < the declared length */

/* With its 5-byte header it takes the whole 64 KiB buffer. */
#define FITTING_CAPSULE_LEN (65536 - 5)

static int
established(mqvpn_server_t *svr)
{
    return mqvpn_server_get_n_clients(svr) >= 1 && (g_req1.status != -1 || g_req1.closed);
}

/* Capsule header: a one-byte type and a four-byte length (QUIC varints). */
static void
put_capsule_hdr(uint8_t hdr[5], uint8_t type, uint32_t len)
{
    hdr[0] = type;
    hdr[1] = 0x80 | (uint8_t)((len >> 24) & 0x3f);
    hdr[2] = (uint8_t)(len >> 16);
    hdr[3] = (uint8_t)(len >> 8);
    hdr[4] = (uint8_t)len;
}

int
main(void)
{
    setvbuf(stdout, NULL, _IONBF, 0);
    setvbuf(stderr, NULL, _IONBF, 0);
    printf("test_server_capsule_overflow: CONNECT-IP capsule overflow regression\n");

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
    mqvpn_config_set_log_level(cfg, MQVPN_LOG_INFO);

    mqvpn_server_callbacks_t cbs = MQVPN_SERVER_CALLBACKS_INIT;
    cbs.tun_output = svr_tun_output;
    cbs.log = svr_log;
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

    /* 3. Raw xquic H3 client engine — completes a REAL QUIC+TLS+H3
     * handshake (unlike test_server_preaccept_dos.c, which deliberately
     * never gets past ALPN selection). */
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

    /* SETTINGS a CONNECT-IP endpoint announces. */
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

    /* 4. Pump until the handshake finishes (bounded — QUIC PTO
     * retransmission can be 1s+, so give this generous headroom), then fire
     * the CONNECT-IP request. */
    pump_wait(svr, svr_tctx, svr_fd, &cli_addr, cli_fd, 2000, &g_handshake_finished);

    xqc_h3_request_t *req1 = NULL;
    if (!g_handshake_finished) {
        printf("FAIL: handshake never finished\n");
        rc = 1;
    } else {
        req1 = xqc_h3_request_create(g_cli_engine, &g_cli_cid, NULL, &g_req1);
        if (!req1 || cli_send_connect_ip(req1, ntohs(svr_addr.sin_port)) != 0) {
            printf("FAIL: send CONNECT-IP request\n");
            rc = 1;
        }
    }

    /* 5. Wait for the tunnel: one session and the response headers. */
    for (int i = 0; rc == 0 && i < PUMP_BUDGET_ITERS && !established(svr); i++) {
        pump_once(svr, svr_tctx, &cli_addr, cli_fd);
        struct pollfd pfds[2] = {
            {.fd = svr_fd, .events = POLLIN},
            {.fd = cli_fd, .events = POLLIN},
        };
        poll(pfds, 2, 5);
    }
    if (rc == 0 && (!established(svr) || g_req1.status != 200)) {
        printf("FAIL: tunnel not established (n_clients=%d status=%d)\n",
               mqvpn_server_get_n_clients(svr), g_req1.status);
        rc = 1;
    }

    /* 6. An unknown capsule longer than the buffer (a reserved type, RFC 9297
     * Section 5.4), an ADDRESS_REQUEST that just fits and two short ones, sent
     * back to back. The 0xff bytes parse as no capsule the buffer could hold,
     * so a server that loses the framing does not find it again. */
    static const uint8_t requests[] = {
        0x02, 0x07, REQUEST_ID - 1, 0x04, 0, 0, 0, 0, 32,
        0x02, 0x07, REQUEST_ID,     0x04, 0, 0, 0, 0, 32,
    };
    static uint8_t
        fitting[5 + OVERSIZE_CAPSULE_LEN + 5 + FITTING_CAPSULE_LEN + sizeof(requests)];
    uint8_t *p = fitting;
    put_capsule_hdr(p, 0x17, OVERSIZE_CAPSULE_LEN);
    memset(p + 5, 0xff, OVERSIZE_CAPSULE_LEN);
    p += 5 + OVERSIZE_CAPSULE_LEN;
    put_capsule_hdr(p, 0x02, FITTING_CAPSULE_LEN);
    p += 5 + FITTING_CAPSULE_LEN;
    memcpy(p, requests, sizeof(requests));
    size_t fitting_sent = 0;
    for (int i = 0;
         rc == 0 && i < PUMP_BUDGET_ITERS && !g_conn_closed && !g_request_answered; i++) {
        if (fitting_sent < sizeof(fitting)) {
            ssize_t n = xqc_h3_request_send_body(req1, fitting + fitting_sent,
                                                 sizeof(fitting) - fitting_sent, 0);
            if (n > 0) fitting_sent += (size_t)n;
        }
        pump_once(svr, svr_tctx, &cli_addr, cli_fd);
        struct pollfd pfds[2] = {
            {.fd = svr_fd, .events = POLLIN},
            {.fd = cli_fd, .events = POLLIN},
        };
        poll(pfds, 2, 5);
    }
    if (rc == 0 && (!g_request_answered || g_conn_closed || g_overflow_logged)) {
        printf("FAIL: capsules that fit the buffer (sent=%zu answered=%d closed=%d "
               "overflow=%d)\n",
               fitting_sent, g_request_answered, g_conn_closed, g_overflow_logged);
        rc = 1;
    }

    /* 6b. A PATH_LABEL capsule in two parts, the first with its whole header:
     * the server handles that type, so it must wait for the rest, not skip it. */
    uint8_t label[MQVPN_PATH_LABEL_PAYLOAD_MAX], label_cap[sizeof(label) + 16];
    size_t label_len = 0;
    int label_n = mqvpn_path_label_encode(label, sizeof(label), 0, "split0", 3, 0);
    if (label_n <= 0 || xqc_h3_ext_capsule_encode(label_cap, sizeof(label_cap),
                                                  &label_len, MQVPN_CAPSULE_PATH_LABEL,
                                                  label, (size_t)label_n) != XQC_OK)
        label_len = 0;
    for (int i = 0; rc == 0 && i < 200 && !g_split_label_logged; i++) {
        size_t half = label_len / 2;
        if (i == 0) xqc_h3_request_send_body(req1, label_cap, half, 0);
        if (i == 50)
            xqc_h3_request_send_body(req1, label_cap + half, label_len - half, 0);
        pump_once(svr, svr_tctx, &cli_addr, cli_fd);
        struct pollfd pfds[2] = {
            {.fd = svr_fd, .events = POLLIN},
            {.fd = cli_fd, .events = POLLIN},
        };
        poll(pfds, 2, 5);
    }
    if (rc == 0 && !g_split_label_logged) {
        printf("FAIL: a PATH_LABEL capsule sent in two parts was not handled\n");
        rc = 1;
    }

    /* 7. One capsule header announcing OVERSIZE_CAPSULE_LEN bytes, then
     * OVERSIZE_PAYLOAD_SENT bytes of its payload. */
    size_t sent = 0;
    if (rc == 0) {
        uint8_t hdr[5];
        put_capsule_hdr(hdr, 0x02 /* ADDRESS_REQUEST */, OVERSIZE_CAPSULE_LEN);
        if (xqc_h3_request_send_body(req1, hdr, sizeof(hdr), 0) != (ssize_t)sizeof(hdr)) {
            printf("FAIL: send capsule header\n");
            rc = 1;
        }
    }
    static uint8_t payload[4096];
    for (int i = 0; rc == 0 && i < PUMP_BUDGET_ITERS && !g_conn_closed &&
                    sent < OVERSIZE_PAYLOAD_SENT;
         i++) {
        size_t want = OVERSIZE_PAYLOAD_SENT - sent;
        if (want > sizeof(payload)) want = sizeof(payload);
        ssize_t n = xqc_h3_request_send_body(req1, payload, want, 0);
        if (n > 0) sent += (size_t)n;
        pump_once(svr, svr_tctx, &cli_addr, cli_fd);
        struct pollfd pfds[2] = {
            {.fd = svr_fd, .events = POLLIN},
            {.fd = cli_fd, .events = POLLIN},
        };
        poll(pfds, 2, 5);
    }

    /* 8. The server must close the connection and release the session. */
    for (int i = 0; rc == 0 && i < PUMP_BUDGET_ITERS && !g_conn_closed; i++) {
        pump_once(svr, svr_tctx, &cli_addr, cli_fd);
        struct pollfd pfds[2] = {
            {.fd = svr_fd, .events = POLLIN},
            {.fd = cli_fd, .events = POLLIN},
        };
        poll(pfds, 2, 5);
    }
    /* The server releases the session as soon as the connection starts
     * closing (cb_conn_closing); wait in case the client saw the close first. */
    for (int i = 0;
         rc == 0 && i < PUMP_BUDGET_ITERS && mqvpn_server_get_n_clients(svr) != 0; i++) {
        pump_once(svr, svr_tctx, &cli_addr, cli_fd);
        struct pollfd pfds[2] = {
            {.fd = svr_fd, .events = POLLIN},
            {.fd = cli_fd, .events = POLLIN},
        };
        poll(pfds, 2, 5);
    }

    fprintf(stderr,
            "[overflow] sent=%zu conn_closed=%d n_clients=%d connected=%d "
            "disconnected=%d\n",
            sent, g_conn_closed, mqvpn_server_get_n_clients(svr),
            g_client_connected_calls, g_client_disconnected_calls);
    if (rc == 0) {
        /* The capsule header (5 bytes) is buffered too, so the server's
         * 64 KiB buffer is full once header and payload reach it. */
        if (5 + sent < 65536) {
            printf("  payload that fills the capsule buffer not sent (%zu bytes)  FAIL\n",
                   sent);
            rc = 1;
        }
        if (!g_overflow_logged) {
            printf("  server did not report the capsule overflow                 FAIL\n");
            rc = 1;
        }
        if (g_conn_closed) {
            printf("  connection closed after the capsule overflow               PASS\n");
        } else {
            printf("  connection still open after the capsule overflow           FAIL\n");
            rc = 1;
        }
        if (mqvpn_server_get_n_clients(svr) == 0 && g_client_disconnected_calls == 1) {
            printf("  session released                                           PASS\n");
        } else {
            printf("  session not released (n_clients=%d disconnected=%d)        FAIL\n",
                   mqvpn_server_get_n_clients(svr), g_client_disconnected_calls);
            rc = 1;
        }
    }

    xqc_engine_destroy(g_cli_engine);
    mqvpn_server_destroy(svr);
    close(cli_fd);
    close(svr_fd);

    printf(rc == 0 ? "test_server_capsule_overflow: PASS\n"
                   : "test_server_capsule_overflow: FAIL\n");
    return rc;
}

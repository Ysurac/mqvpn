// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2026 mp0rta and mqvpn contributors

/*
 * test_tcp_egress.c — server-side H3 request dispatch and connect-tcp relay
 * tests, on the real xquic engine.
 *
 * The server runs through the public libmqvpn.h API. mqvpn_client sends only
 * fixed :protocol values, so the client side is a minimal raw H3 probe on
 * xquic: it opens Extended CONNECT requests with any :protocol, reads the
 * :status, and can bring up a real CONNECT-IP tunnel and send datagrams on it.
 */

#include "libmqvpn.h"
#include "mqvpn_bind_posix.h"
#include "mqvpn_conn_settings.h"
#include "mqvpn_internal.h"
#include "dgram_ctx.h"

#include <stddef.h>
#include <sys/types.h>
#include <xquic/xqc_http3.h>
#include <xquic/xquic.h>

/* Re-entrancy injection. This TU #include's src/hybrid/tcp_egress.c (below)
 * with the file's two xquic-send hooks redirected here, so a test can make
 * a send behave like one that ran the engine and delivered a teardown for
 * the flow being served. Every non-static symbol of tcp_egress.c is then
 * defined in this TU, so the linker never pulls mqvpn_lib's own
 * tcp_egress.o (archive members are only pulled to resolve undefined
 * symbols) — one definition, no duplicates. The probe client calls xquic
 * directly and is unaffected by the hooks. */
static ssize_t test_hook_send_headers(xqc_h3_request_t *req, xqc_http_headers_t *hdrs,
                                      uint8_t fin);
static ssize_t test_hook_send_body(xqc_h3_request_t *req, unsigned char *data, size_t len,
                                   uint8_t fin);
#define MQVPN_TCP_EGRESS_H3_SEND_HEADERS(req, hdrs, fin) \
    test_hook_send_headers((req), (hdrs), (fin))
#define MQVPN_TCP_EGRESS_H3_SEND_BODY(req, data, len, fin) \
    test_hook_send_body((req), (data), (len), (fin))
#include "hybrid/tcp_egress.c"

#include <arpa/inet.h>
#include <errno.h>
#include <fcntl.h>
#include <linux/sockios.h>
#include <netinet/in.h>
#include <poll.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/ioctl.h>
#include <sys/socket.h>
#include <sys/time.h>
#include <unistd.h>

#include <xquic/xqc_http3.h>
#include <xquic/xquic.h>

/* ── Re-entrant teardown injection (see the #include above) ──
 *
 * When armed, the next server-side send of the armed kind first runs
 * svr_tcp_egress_flow_destroy on the server's (single) live flow — exactly
 * what a closing/close notify delivered by an engine run inside the send
 * does — and then performs the real send. The flow being served by the
 * outer frame is therefore torn down underneath it, as in production. */
static mqvpn_server_t *g_reenter_server;
static int g_reenter_on_headers; /* fire on the next send_headers */
static int g_reenter_on_body;    /* fire on the next non-fin send_body */
static int g_reenter_fired;

static void
test_reenter_teardown(void)
{
    svr_tcp_egress_srv_ctx_t ctx;
    svr_get_tcp_egress_ctx(g_reenter_server, &ctx);
    svr_tcp_egress_flow_t *ef = *ctx.flow_list_head;
    if (ef) {
        svr_tcp_egress_flow_destroy(g_reenter_server, ef);
        g_reenter_fired++;
    }
}

static ssize_t
test_hook_send_headers(xqc_h3_request_t *req, xqc_http_headers_t *hdrs, uint8_t fin)
{
    if (g_reenter_on_headers && g_reenter_server) {
        g_reenter_on_headers = 0;
        test_reenter_teardown();
    }
    return xqc_h3_request_send_headers(req, hdrs, fin);
}

static ssize_t
test_hook_send_body(xqc_h3_request_t *req, unsigned char *data, size_t len, uint8_t fin)
{
    if (g_reenter_on_body && g_reenter_server && len > 0) {
        g_reenter_on_body = 0;
        test_reenter_teardown();
    }
    return xqc_h3_request_send_body(req, data, len, fin);
}

/* Heap bytes currently allocated by this process, or -1 when the allocator
 * offers no counter (the memory assertions below are then skipped). */
#if defined(__SANITIZE_ADDRESS__)
#  define TEST_HEAP_ASAN 1
#elif defined(__has_feature)
#  if __has_feature(address_sanitizer)
#    define TEST_HEAP_ASAN 1
#  endif
#endif
#ifdef TEST_HEAP_ASAN
#  include <sanitizer/allocator_interface.h>
static long long
test_heap_in_use(void)
{
    return (long long)__sanitizer_get_current_allocated_bytes();
}
#elif defined(__GLIBC__) && defined(__GLIBC_PREREQ)
#  if __GLIBC_PREREQ(2, 33)
#    include <malloc.h>
static long long
test_heap_in_use(void)
{
    struct mallinfo2 mi = mallinfo2();
    return (long long)mi.uordblks;
}
#  else
static long long
test_heap_in_use(void)
{
    return -1;
}
#  endif
#else
static long long
test_heap_in_use(void)
{
    return -1;
}
#endif

/* ── Test infrastructure (mirrors test_server.c) ── */

static int g_tests_run = 0;
static int g_tests_passed = 0;

#define TEST(name)                 \
    static void test_##name(void); \
    static void run_##name(void)   \
    {                              \
        g_tests_run++;             \
        printf("  %-50s ", #name); \
        test_##name();             \
        g_tests_passed++;          \
        printf("PASS\n");          \
    }                              \
    static void test_##name(void)

#define ASSERT_EQ(a, b)                                                                \
    do {                                                                               \
        if ((a) != (b)) {                                                              \
            printf("FAIL\n    %s:%d: %s == %lld, expected %lld\n", __FILE__, __LINE__, \
                   #a, (long long)(a), (long long)(b));                                \
            exit(1);                                                                   \
        }                                                                              \
    } while (0)

#define ASSERT_STREQ(a, b)                                                           \
    do {                                                                             \
        if (strcmp((a), (b)) != 0) {                                                 \
            printf("FAIL\n    %s:%d: \"%s\" == \"%s\", expected \"%s\"\n", __FILE__, \
                   __LINE__, #a, (a), (b));                                          \
            exit(1);                                                                 \
        }                                                                            \
    } while (0)

/* xquic's process-wide clock, which the mqvpn server engine sets: the probe
 * engine's timers run on it, so its receive times must too (exported by the
 * static lib, not part of the public xquic.h). */
extern xqc_timestamp_pt xqc_monotonic_timestamp;

static uint64_t
test_now_us(void)
{
    struct timeval tv;
    gettimeofday(&tv, NULL);
    return (uint64_t)tv.tv_sec * 1000000ull + (uint64_t)tv.tv_usec;
}

/* Inner-IP packets the server forwarded out of the tunnel. */
static int g_tun_output_count = 0;

static void
counting_tun_output(const uint8_t *pkt, size_t len, void *user_ctx)
{
    (void)pkt;
    (void)len;
    (void)user_ctx;
    g_tun_output_count++;
}

static void
noop_tunnel_config_ready(const mqvpn_tunnel_info_t *info, void *user_ctx)
{
    (void)info;
    (void)user_ctx;
}

/* ── Minimal raw H3 probe client ── */

/* First member of probe_conn_t and probe_req_t: the engine-wide request
 * callbacks tell the two user_data types apart by it. */
enum { PROBE_KIND_CONN = 0, PROBE_KIND_REQ = 1 };

typedef struct {
    int kind; /* PROBE_KIND_CONN (0, so a memset probe qualifies) */
    xqc_engine_t *engine;
    int fd;
    xqc_cid_t cid;
    xqc_h3_conn_t *h3_conn;

    /* :protocol for the probe request (the one probe_open_request sends) */
    const char *protocol;
    size_t protocol_len;
    char authority[64];
    int auto_open; /* open the probe request from handshake_finished */
    /* :path for the probe request (NULL: "/probe"); set before it opens. */
    const char *path;

    int handshake_done;
    int response_done;
    int request_closed;
    char status[16];

    /* Request opened by probe_open_request_with_body, for the relay tests'
     * send/fin/close calls. NULL for the fire-and-forget dispatch probes. */
    xqc_h3_request_t *req;

    /* CONNECT-IP tunnel state (probe_open_connect_ip) */
    uint64_t masque_stream_id;
    int tunnel_ready; /* ADDRESS_ASSIGN (v4) parsed from the response body */
    uint8_t assigned_ip[4];
    int assigned6_seen;       /* ADDRESS_ASSIGN (v6) parsed from the response body */
    uint8_t assigned_prefix6; /* its wire prefix length */
    uint8_t body_buf[256];
    size_t body_len;

    /* When set, the read callback appends body bytes verbatim to
     * raw_recv_buf instead of decoding capsules (relay tests). raw_recv_fin
     * latches once the fin is seen. */
    int raw_capture;
    uint8_t *raw_recv_buf;
    size_t raw_recv_len;
    size_t raw_recv_cap;
    int raw_recv_fin;

    /* recv_rate_bytes_per_sec of every request the probe opens (0: default
     * stream settings); harness_start_opts sets it. */
    uint64_t stream_recv_rate;
} probe_conn_t;

/* One connect-tcp request with its own state (probe_open_tcp_request). */
typedef struct {
    int kind; /* PROBE_KIND_REQ */
    xqc_h3_request_t *req;
    size_t body_rcvd;
    int reading; /* the read callback drains the body only while set */
    int fin;
    int closed;
    char status[8];
    /* Test-local: when set, the read callback checks the body against bp_pat
     * keyed on body_rcvd and latches a mismatch in bad_pattern. */
    int check_pattern;
    int bad_pattern;
} probe_req_t;

static xqc_stream_settings_t *
probe_stream_settings(const probe_conn_t *p, xqc_stream_settings_t *buf)
{
    if (!p->stream_recv_rate) return NULL;
    memset(buf, 0, sizeof(*buf));
    buf->recv_rate_bytes_per_sec = p->stream_recv_rate;
    return buf;
}

static void
probe_log_write(xqc_log_level_t lvl, const void *buf, size_t size, void *user_data)
{
    (void)lvl;
    (void)buf;
    (void)size;
    (void)user_data;
    /* Silent. */
}

typedef struct harness harness_t;
static void harness_note_probe_wake(harness_t *h, uint64_t wake_after);

static void
probe_set_event_timer(xqc_usec_t wake_after, void *user_data)
{
    /* Engine user_data is the harness (NULL for a bare engine). */
    if (user_data) harness_note_probe_wake((harness_t *)user_data, wake_after);
}

static ssize_t
probe_write_socket(const unsigned char *buf, size_t size, const struct sockaddr *peer,
                   socklen_t peerlen, void *conn_user_data)
{
    probe_conn_t *p = (probe_conn_t *)conn_user_data;
    ssize_t res;
    do {
        res = sendto(p->fd, buf, size, MSG_DONTWAIT, peer, peerlen);
    } while (res < 0 && errno == EINTR);
    if (res < 0) {
        if (errno == EAGAIN || errno == EWOULDBLOCK) return XQC_SOCKET_EAGAIN;
        return XQC_SOCKET_ERROR;
    }
    return res;
}

static int
probe_cert_verify(const unsigned char *certs[], const size_t cert_len[], size_t certs_len,
                  void *conn_user_data)
{
    (void)certs;
    (void)cert_len;
    (void)certs_len;
    (void)conn_user_data;
    return 0; /* accept the test server's self-signed cert */
}

static void
probe_save_token(const unsigned char *t, unsigned tl, void *u)
{
    (void)t;
    (void)tl;
    (void)u;
}
static void
probe_save_session(const char *d, size_t dl, void *u)
{
    (void)d;
    (void)dl;
    (void)u;
}
static void
probe_save_tp(const char *d, size_t dl, void *u)
{
    (void)d;
    (void)dl;
    (void)u;
}

/* Extended CONNECT with the probe's caller-chosen :protocol. */
/* Key the dispatch probe sends as "authorization: Bearer <key>"; NULL
 * (the default) sends none, so the server's auth stays open. */
static const char *g_probe_auth;

static int
probe_open_request(probe_conn_t *p)
{
    xqc_stream_settings_t ss;
    xqc_h3_request_t *req =
        xqc_h3_request_create(p->engine, &p->cid, probe_stream_settings(p, &ss), p);
    if (!req) return -1;

    const char *path = p->path ? p->path : "/probe";
    char bearer[96];
    xqc_http_header_t hdrs[6] = {
        {.name = {.iov_base = ":method", .iov_len = 7},
         .value = {.iov_base = "CONNECT", .iov_len = 7},
         .flags = 0},
        {.name = {.iov_base = ":protocol", .iov_len = 9},
         .value = {.iov_base = (void *)p->protocol, .iov_len = p->protocol_len},
         .flags = 0},
        {.name = {.iov_base = ":scheme", .iov_len = 7},
         .value = {.iov_base = "https", .iov_len = 5},
         .flags = 0},
        {.name = {.iov_base = ":authority", .iov_len = 10},
         .value = {.iov_base = p->authority, .iov_len = strlen(p->authority)},
         .flags = 0},
        {.name = {.iov_base = ":path", .iov_len = 5},
         .value = {.iov_base = (void *)path, .iov_len = strlen(path)},
         .flags = 0},
    };
    xqc_http_headers_t headers = {.headers = hdrs, .count = 5, .capacity = 6};
    if (g_probe_auth) { /* the server's "authorization: Bearer <key>" */
        snprintf(bearer, sizeof(bearer), "Bearer %s", g_probe_auth);
        hdrs[5] =
            (xqc_http_header_t){.name = {.iov_base = "authorization", .iov_len = 13},
                                .value = {.iov_base = bearer, .iov_len = strlen(bearer)},
                                .flags = 0};
        headers.count = 6;
    }

    /* fin=1: the dispatch tests need no body. */
    ssize_t ret = xqc_h3_request_send_headers(req, &headers, 1);
    if (ret < 0) return -1;
    return 0;
}

/* As probe_open_request, but fin=0 (a body follows) and the request is kept
 * in p->req for later send/fin/close calls. */
static int
probe_open_request_with_body(probe_conn_t *p)
{
    xqc_stream_settings_t ss;
    xqc_h3_request_t *req =
        xqc_h3_request_create(p->engine, &p->cid, probe_stream_settings(p, &ss), p);
    if (!req) return -1;

    const char *path = p->path ? p->path : "/probe";
    xqc_http_header_t hdrs[5] = {
        {.name = {.iov_base = ":method", .iov_len = 7},
         .value = {.iov_base = "CONNECT", .iov_len = 7},
         .flags = 0},
        {.name = {.iov_base = ":protocol", .iov_len = 9},
         .value = {.iov_base = (void *)p->protocol, .iov_len = p->protocol_len},
         .flags = 0},
        {.name = {.iov_base = ":scheme", .iov_len = 7},
         .value = {.iov_base = "https", .iov_len = 5},
         .flags = 0},
        {.name = {.iov_base = ":authority", .iov_len = 10},
         .value = {.iov_base = p->authority, .iov_len = strlen(p->authority)},
         .flags = 0},
        {.name = {.iov_base = ":path", .iov_len = 5},
         .value = {.iov_base = (void *)path, .iov_len = strlen(path)},
         .flags = 0},
    };
    xqc_http_headers_t headers = {.headers = hdrs, .count = 5, .capacity = 5};

    ssize_t ret = xqc_h3_request_send_headers(req, &headers, 0);
    if (ret < 0) return -1;
    p->req = req;
    return 0;
}

/* Genuine CONNECT-IP request (same header set mqvpn_client sends, minus
 * optional auth/reorder). fin=0 — this stream IS the tunnel. */
static int
probe_open_connect_ip(probe_conn_t *p)
{
    /* NULL settings, as mqvpn_client passes for the tunnel request. */
    xqc_h3_request_t *req = xqc_h3_request_create(p->engine, &p->cid, NULL, p);
    if (!req) return -1;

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
         .value = {.iov_base = p->authority, .iov_len = strlen(p->authority)},
         .flags = 0},
        {.name = {.iov_base = ":path", .iov_len = 5},
         .value = {.iov_base = "/.well-known/masque/ip/*/*/", .iov_len = 27},
         .flags = 0},
        {.name = {.iov_base = "capsule-protocol", .iov_len = 16},
         .value = {.iov_base = "?1", .iov_len = 2},
         .flags = 0},
    };
    xqc_http_headers_t headers = {.headers = hdrs, .count = 6, .capacity = 6};

    if (xqc_h3_request_send_headers(req, &headers, 0) < 0) return -1;
    p->masque_stream_id = xqc_h3_stream_id(req);
    return 0;
}

/* Minimal inner IPv4 packet (20-byte header, no payload) framed per RFC
 * 9297 and sent as an H3 DATAGRAM on the tunnel. src = the session's
 * assigned IP so the server's anti-spoof check passes. */
static int
probe_send_inner_ipv4(probe_conn_t *p)
{
    uint8_t pkt[20];
    memset(pkt, 0, sizeof(pkt));
    pkt[0] = 0x45; /* v4, IHL 5 */
    pkt[3] = 20;   /* total length */
    pkt[8] = 64;   /* TTL */
    pkt[9] = 17;   /* protocol: UDP (arbitrary) */
    memcpy(pkt + 12, p->assigned_ip, 4);
    pkt[16] = 10; /* dst 10.0.0.1 (server-side pool addr; not validated) */
    pkt[19] = 1;

    uint8_t frame[64];
    size_t written = 0;
    if (xqc_h3_ext_masque_frame_udp(frame, sizeof(frame), &written, p->masque_stream_id,
                                    MQVPN_CTX_IP, pkt, sizeof(pkt)) != XQC_OK)
        return -1;

    uint64_t dgram_id = 0;
    return xqc_h3_ext_datagram_send(p->h3_conn, frame, written, &dgram_id,
                                    XQC_DATA_QOS_HIGH) == XQC_OK
               ? 0
               : -1;
}

static int
probe_cb_h3_conn_create(xqc_h3_conn_t *h3_conn, const xqc_cid_t *cid, void *user_data)
{
    (void)cid;
    probe_conn_t *p = (probe_conn_t *)user_data;
    p->h3_conn = h3_conn;
    return 0;
}

static void
probe_cb_h3_conn_handshake_finished(xqc_h3_conn_t *h3_conn, void *user_data)
{
    (void)h3_conn;
    probe_conn_t *p = (probe_conn_t *)user_data;
    p->handshake_done = 1;
    if (p->auto_open) probe_open_request(p);
}

static int
probe_cb_h3_conn_close(xqc_h3_conn_t *h3_conn, const xqc_cid_t *cid, void *user_data)
{
    (void)h3_conn;
    (void)cid;
    (void)user_data;
    return 0;
}

/* Deterministic byte pattern for the backpressure tests. */
static uint8_t
bp_pat(uint64_t k)
{
    return (uint8_t)(k ^ (k >> 8) ^ (k >> 16));
}

static int
bp_queue_bytes(int fd, unsigned long req)
{
    int v = 0;
    return ioctl(fd, req, &v) == 0 ? v : 0;
}

static void
probe_parse_status(xqc_h3_request_t *h3_request, char *status, size_t cap)
{
    unsigned char fin = 0;
    xqc_http_headers_t *headers = xqc_h3_request_recv_headers(h3_request, &fin);
    if (!headers) return;
    for (int i = 0; i < (int)headers->count; i++) {
        xqc_http_header_t *h = &headers->headers[i];
        if (h->name.iov_len == 7 && memcmp(h->name.iov_base, ":status", 7) == 0) {
            size_t n = h->value.iov_len < cap - 1 ? h->value.iov_len : cap - 1;
            memcpy(status, h->value.iov_base, n);
            status[n] = '\0';
        }
    }
}

static int
probe_req_read(xqc_h3_request_t *h3_request, xqc_request_notify_flag_t flag,
               probe_req_t *r)
{
    if (flag & XQC_REQ_NOTIFY_READ_HEADER)
        probe_parse_status(h3_request, r->status, sizeof(r->status));
    if ((flag & XQC_REQ_NOTIFY_READ_BODY) && r->reading) {
        unsigned char buf[4096];
        unsigned char fin = 0;
        ssize_t n;
        while ((n = xqc_h3_request_recv_body(h3_request, buf, sizeof(buf), &fin)) > 0) {
            if (r->check_pattern)
                for (ssize_t i = 0; i < n; i++)
                    if (buf[i] != bp_pat(r->body_rcvd + (uint64_t)i)) r->bad_pattern = 1;
            r->body_rcvd += (size_t)n;
        }
        if (fin) r->fin = 1;
    }
    return 0;
}

static int
probe_cb_request_read(xqc_h3_request_t *h3_request, xqc_request_notify_flag_t flag,
                      void *user_data)
{
    if (*(int *)user_data == PROBE_KIND_REQ)
        return probe_req_read(h3_request, flag, (probe_req_t *)user_data);
    probe_conn_t *p = (probe_conn_t *)user_data;

    if (flag & XQC_REQ_NOTIFY_READ_HEADER) {
        unsigned char fin = 0;
        xqc_http_headers_t *headers = xqc_h3_request_recv_headers(h3_request, &fin);
        if (headers) {
            for (int i = 0; i < (int)headers->count; i++) {
                xqc_http_header_t *h = &headers->headers[i];
                if (h->name.iov_len == 7 && memcmp(h->name.iov_base, ":status", 7) == 0) {
                    size_t n = h->value.iov_len < sizeof(p->status) - 1
                                   ? h->value.iov_len
                                   : sizeof(p->status) - 1;
                    memcpy(p->status, h->value.iov_base, n);
                    p->status[n] = '\0';
                }
            }
            p->response_done = 1;
        }
    }

    if (flag & XQC_REQ_NOTIFY_READ_BODY) {
        if (p->raw_capture) {
            /* connect-tcp body: raw payload, no capsules. */
            unsigned char buf[4096];
            unsigned char fin = 0;
            ssize_t n;
            while ((n = xqc_h3_request_recv_body(h3_request, buf, sizeof(buf), &fin)) >
                   0) {
                if (p->raw_recv_len + (size_t)n > p->raw_recv_cap) {
                    size_t new_cap = p->raw_recv_cap ? p->raw_recv_cap * 2 : 65536;
                    while (new_cap < p->raw_recv_len + (size_t)n)
                        new_cap *= 2;
                    uint8_t *nb = realloc(p->raw_recv_buf, new_cap);
                    if (!nb) {
                        printf("FAIL\n    probe raw_recv_buf realloc failed\n");
                        exit(1);
                    }
                    p->raw_recv_buf = nb;
                    p->raw_recv_cap = new_cap;
                }
                memcpy(p->raw_recv_buf + p->raw_recv_len, buf, (size_t)n);
                p->raw_recv_len += (size_t)n;
            }
            if (n == 0 && fin) p->raw_recv_fin = 1;
            return 0;
        }
        /* CONNECT-IP body: decode ADDRESS_ASSIGN for the inner packets'
         * source address. */
        unsigned char buf[256];
        unsigned char fin = 0;
        ssize_t n;
        while ((n = xqc_h3_request_recv_body(h3_request, buf, sizeof(buf), &fin)) > 0) {
            size_t space = sizeof(p->body_buf) - p->body_len;
            size_t take = (size_t)n < space ? (size_t)n : space;
            memcpy(p->body_buf + p->body_len, buf, take);
            p->body_len += take;
        }
        while (p->body_len > 0) {
            uint64_t cap_type;
            const uint8_t *cap_payload;
            size_t cap_len, consumed;
            if (xqc_h3_ext_capsule_decode(p->body_buf, p->body_len, &cap_type,
                                          &cap_payload, &cap_len, &consumed) != XQC_OK)
                break;
            if (cap_type == XQC_H3_CAPSULE_ADDRESS_ASSIGN) {
                uint64_t req_id;
                uint8_t ip_ver, ip_addr[16], prefix;
                size_t ip_len = 16, aa_consumed;
                if (xqc_h3_ext_connectip_parse_address_assign(
                        cap_payload, cap_len, &req_id, &ip_ver, ip_addr, &ip_len, &prefix,
                        &aa_consumed) == XQC_OK) {
                    if (ip_ver == 4) {
                        memcpy(p->assigned_ip, ip_addr, 4);
                        p->tunnel_ready = 1;
                    } else if (ip_ver == 6) {
                        p->assigned_prefix6 = prefix;
                        p->assigned6_seen = 1;
                    }
                }
            }
            if (consumed < p->body_len)
                memmove(p->body_buf, p->body_buf + consumed, p->body_len - consumed);
            p->body_len -= consumed;
        }
    }

    return 0;
}

static int
probe_cb_request_write(xqc_h3_request_t *h3_request, void *user_data)
{
    (void)h3_request;
    (void)user_data;
    return 0;
}

static int
probe_cb_request_close(xqc_h3_request_t *h3_request, void *user_data)
{
    (void)h3_request;
    if (user_data && *(int *)user_data == PROBE_KIND_REQ) {
        probe_req_t *r = (probe_req_t *)user_data;
        r->closed = 1;
        r->req = NULL;
        return 0;
    }
    probe_conn_t *p = (probe_conn_t *)user_data;
    if (p) p->request_closed = 1;
    return 0;
}

static void
probe_cb_request_closing_notify(xqc_h3_request_t *h3_request, xqc_int_t err,
                                void *user_data)
{
    (void)h3_request;
    (void)err;
    (void)user_data;
}

static xqc_engine_t *
probe_create_engine(void *engine_user_data)
{
    xqc_engine_ssl_config_t engine_ssl;
    memset(&engine_ssl, 0, sizeof(engine_ssl));
    engine_ssl.ciphers = XQC_TLS_CIPHERS;
    engine_ssl.groups = XQC_TLS_GROUPS;

    xqc_engine_callback_t engine_cbs = {
        .set_event_timer = probe_set_event_timer,
        .log_callbacks =
            {
                .xqc_log_write_err = probe_log_write,
                .xqc_log_write_stat = probe_log_write,
            },
    };

    xqc_transport_callbacks_t tcbs = {
        .write_socket = probe_write_socket,
        .save_token = probe_save_token,
        .save_session_cb = probe_save_session,
        .save_tp_cb = probe_save_tp,
        .cert_verify_cb = probe_cert_verify,
    };

    xqc_config_t xconfig;
    if (xqc_engine_get_default_config(&xconfig, XQC_ENGINE_CLIENT) < 0) return NULL;
    xconfig.cfg_log_level = XQC_LOG_ERROR;

    xqc_engine_t *engine = xqc_engine_create(XQC_ENGINE_CLIENT, &xconfig, &engine_ssl,
                                             &engine_cbs, &tcbs, engine_user_data);
    if (!engine) return NULL;

    xqc_h3_callbacks_t h3_cbs = {
        .h3c_cbs =
            {
                .h3_conn_create_notify = probe_cb_h3_conn_create,
                .h3_conn_close_notify = probe_cb_h3_conn_close,
                .h3_conn_handshake_finished = probe_cb_h3_conn_handshake_finished,
            },
        .h3r_cbs =
            {
                .h3_request_close_notify = probe_cb_request_close,
                .h3_request_read_notify = probe_cb_request_read,
                .h3_request_write_notify = probe_cb_request_write,
                .h3_request_closing_notify = probe_cb_request_closing_notify,
            },
    };
    if (xqc_h3_ctx_init(engine, &h3_cbs) != XQC_OK) {
        xqc_engine_destroy(engine);
        return NULL;
    }

    xqc_h3_conn_settings_t h3s = {
        .max_field_section_size = 32 * 1024,
        .qpack_blocked_streams = 64,
        .qpack_enc_max_table_capacity = 16 * 1024,
        .qpack_dec_max_table_capacity = 16 * 1024,
        .enable_connect_protocol = 1,
        .h3_datagram = 1,
    };
    xqc_h3_engine_set_local_settings(engine, &h3s);

    return engine;
}

/* ── Loopback harness: mqvpn server (public API) + raw H3 probe ── */

/* Minimal reactor for egress_fd_register: harness_pump polls the registered
 * egress fds and calls mqvpn_server_on_egress_fd_ready, without which
 * tcp_egress.c's non-blocking connects never complete. */
#define HARNESS_MAX_EGRESS_FDS 8

typedef struct {
    int fd;
    void *fd_ctx;
    int want_read, want_write;
    int active;
} harness_egress_fd_t;

typedef struct harness_delayed {
    struct harness_delayed *next;
    uint64_t due_us;
    size_t len;
    struct sockaddr_storage from;
    socklen_t from_len;
    uint8_t data[];
} harness_delayed_t;

struct harness {
    int svr_fd, cli_fd;
    /* POSIX bind over svr_fd. Borrowed: mqvpn_server_destroy finalises it,
     * harness_stop closes the fd afterwards. */
    void *svr_tctx;
    struct sockaddr_in svr_addr, cli_addr;
    mqvpn_server_t *svr;
    probe_conn_t probe;
    harness_egress_fd_t egress_fds[HARNESS_MAX_EGRESS_FDS];
    int egress_dispatches;    /* mqvpn_server_on_egress_fd_ready calls made by
                               * harness_pump — a test resets and reads it. */
    int freeze_probe;         /* 1: harness_pump neither feeds nor runs the
                               * probe engine, so nothing the server sends is
                               * ever answered (keeps an H3 stream from ever
                               * finishing its close). */
    int egress_registers;     /* egress_fd_register callback invocations */
    int egress_rearms;        /* registrations that turned read interest back on */
    int freeze_egress;        /* 1: harness_pump dispatches no egress fd events,
                               * so a connect-tcp flow stays CONNECTING even
                               * once its loopback connect() has completed. */
    uint64_t probe_recv_rate; /* the probe's recv_rate_bytes_per_sec */
    uint32_t s2c_delay_us;    /* harness_pump delays server->probe datagrams by
                               * this much; may change mid-test. */
    harness_delayed_t *dq_head, *dq_tail;
    uint64_t probe_wake_count;   /* set_event_timer calls of the probe engine */
    uint64_t probe_last_wake_us; /* wake_after of the latest one */
};

static void
harness_note_probe_wake(harness_t *h, uint64_t wake_after)
{
    h->probe_wake_count++;
    h->probe_last_wake_us = wake_after;
}

/* egress_fd_register: (re)arms interest for fd; removal is only through
 * egress_fd_unregister, as in libmqvpn.h. */
static void
harness_egress_fd_register(int fd, int want_read, int want_write, void *fd_ctx,
                           void *user_ctx)
{
    harness_t *h = (harness_t *)user_ctx;
    h->egress_registers++;
    for (int i = 0; i < HARNESS_MAX_EGRESS_FDS; i++) {
        if (h->egress_fds[i].active && h->egress_fds[i].fd == fd) {
            if (want_read && !h->egress_fds[i].want_read) h->egress_rearms++;
            h->egress_fds[i].fd_ctx = fd_ctx;
            h->egress_fds[i].want_read = want_read;
            h->egress_fds[i].want_write = want_write;
            return;
        }
    }
    for (int i = 0; i < HARNESS_MAX_EGRESS_FDS; i++) {
        if (!h->egress_fds[i].active) {
            h->egress_fds[i].fd = fd;
            h->egress_fds[i].fd_ctx = fd_ctx;
            h->egress_fds[i].want_read = want_read;
            h->egress_fds[i].want_write = want_write;
            h->egress_fds[i].active = 1;
            return;
        }
    }
    /* Table full: a test bug, so fail instead of stalling later. */
    printf("FAIL\n    harness_egress_fd_register: HARNESS_MAX_EGRESS_FDS exceeded\n");
    exit(1);
}

/* egress_fd_unregister: clears fd's slot; a no-op for an fd never
 * registered (synchronous connect() failures call it too). A stale slot
 * would hand a freed flow's fd_ctx to mqvpn_server_on_egress_fd_ready once
 * the fd number is reused. */
static void
harness_egress_fd_unregister(int fd, void *user_ctx)
{
    harness_t *h = (harness_t *)user_ctx;
    for (int i = 0; i < HARNESS_MAX_EGRESS_FDS; i++) {
        if (h->egress_fds[i].active && h->egress_fds[i].fd == fd) {
            h->egress_fds[i].active = 0;
            return;
        }
    }
}

/* Server log capture: harness_start installs capture_log while g_log.on is
 * set, and the INFO lines it sees land in g_log.buf, one per line. Tests
 * raise the level with harness_cfg_log_info. */
static struct {
    int on;
    size_t len;
    char buf[8192];
} g_log;

static void
capture_log(mqvpn_log_level_t level, const char *msg, void *user_ctx)
{
    (void)user_ctx;
    size_t n = strlen(msg);
    if (level != MQVPN_LOG_INFO || g_log.len + n + 2 > sizeof(g_log.buf)) return;
    memcpy(g_log.buf + g_log.len, msg, n);
    g_log.len += n;
    g_log.buf[g_log.len++] = '\n';
    g_log.buf[g_log.len] = '\0';
}

/* Fake egress_dst_is_local: a test sets the answer per family before
 * starting a harness; harness_start installs it only while g_fake_local.on
 * is set, so every other test keeps the callback NULL. `old_struct_size`
 * passes a struct_size that ends before the field, as a platform built
 * against an older header would. `asked` records what each call was given:
 * the family, the length and the address bytes that length covers. */
static struct {
    int on, old_struct_size;
    int answer4, answer6;
    int calls;
    struct {
        int family;
        socklen_t len;
        uint8_t addr[16];
    } asked[4];
} g_fake_local;

static int
fake_egress_dst_is_local(const struct sockaddr *dst, socklen_t dst_len, void *user_ctx)
{
    (void)user_ctx;
    if (g_fake_local.calls < 4) {
        int i = g_fake_local.calls;
        g_fake_local.asked[i].family = dst->sa_family;
        g_fake_local.asked[i].len = dst_len;
        if (dst->sa_family == AF_INET && dst_len >= sizeof(struct sockaddr_in))
            memcpy(g_fake_local.asked[i].addr,
                   &((const struct sockaddr_in *)dst)->sin_addr, 4);
        else if (dst->sa_family == AF_INET6 && dst_len >= sizeof(struct sockaddr_in6))
            memcpy(g_fake_local.asked[i].addr,
                   &((const struct sockaddr_in6 *)dst)->sin6_addr, 16);
    }
    g_fake_local.calls++;
    return dst->sa_family == AF_INET ? g_fake_local.answer4 : g_fake_local.answer6;
}

/* Asserts the fake's call `i` was asked about `literal` as a whole sockaddr
 * of its family. */
static void
check_asked(int i, const char *literal)
{
    uint8_t want[16] = {0};
    int v6 = strchr(literal, ':') != NULL;
    ASSERT_EQ(inet_pton(v6 ? AF_INET6 : AF_INET, literal, want), 1);
    ASSERT_EQ(g_fake_local.asked[i].family, v6 ? AF_INET6 : AF_INET);
    ASSERT_EQ(g_fake_local.asked[i].len,
              (socklen_t)(v6 ? sizeof(struct sockaddr_in6) : sizeof(struct sockaddr_in)));
    ASSERT_EQ(memcmp(g_fake_local.asked[i].addr, want, v6 ? 16 : 4), 0);
}

/* Everything up to and including the QUIC connect; 0 on success, and on
 * failure everything is torn down. `cfg_hook` (nullable) edits the server
 * config through the public setters before mqvpn_server_new. */
typedef struct {
    uint64_t recv_rate_bytes_per_sec; /* probe conn-level receive rate, 0: none */
    uint32_t s2c_delay_us;            /* initial server->probe delay */
} harness_probe_opts_t;

static int
harness_start_opts(harness_t *h, const char *protocol, size_t protocol_len, int auto_open,
                   void (*cfg_hook)(mqvpn_config_t *), const harness_probe_opts_t *opts)
{
    memset(h, 0, sizeof(*h));
    if (opts) {
        h->probe_recv_rate = opts->recv_rate_bytes_per_sec;
        h->s2c_delay_us = opts->s2c_delay_us;
        h->probe.stream_recv_rate =
            mqvpn_tcp_stream_recv_rate(opts->recv_rate_bytes_per_sec);
    }
    h->svr_fd = socket(AF_INET, SOCK_DGRAM | SOCK_NONBLOCK, 0);
    if (h->svr_fd < 0) return -1;
    h->cli_fd = socket(AF_INET, SOCK_DGRAM | SOCK_NONBLOCK, 0);
    if (h->cli_fd < 0) {
        close(h->svr_fd);
        return -1;
    }

    memset(&h->svr_addr, 0, sizeof(h->svr_addr));
    h->svr_addr.sin_family = AF_INET;
    h->svr_addr.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    h->svr_addr.sin_port = htons(0);
    if (bind(h->svr_fd, (struct sockaddr *)&h->svr_addr, sizeof(h->svr_addr)) != 0)
        goto fail_sockets;

    memset(&h->cli_addr, 0, sizeof(h->cli_addr));
    h->cli_addr.sin_family = AF_INET;
    h->cli_addr.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    h->cli_addr.sin_port = htons(0);
    if (bind(h->cli_fd, (struct sockaddr *)&h->cli_addr, sizeof(h->cli_addr)) != 0)
        goto fail_sockets;

    socklen_t alen = sizeof(h->svr_addr);
    getsockname(h->svr_fd, (struct sockaddr *)&h->svr_addr, &alen);
    alen = sizeof(h->cli_addr);
    getsockname(h->cli_fd, (struct sockaddr *)&h->cli_addr, &alen);

    /* ── Server ── */
    {
        mqvpn_config_t *svr_cfg = mqvpn_config_new();
        mqvpn_config_set_listen(svr_cfg, "0.0.0.0", 443);
        mqvpn_config_set_subnet(svr_cfg, "10.0.0.0/24");
        mqvpn_config_set_tls_cert(svr_cfg, TEST_CERT_FILE, TEST_KEY_FILE);
        mqvpn_config_set_log_level(svr_cfg, MQVPN_LOG_ERROR);
        /* connect-tcp dispatch needs [Hybrid] Enabled (default off);
         * hybrid_disabled_gets_501 turns it back off via cfg_hook. */
        mqvpn_config_set_hybrid_enabled(svr_cfg, 1);
        if (cfg_hook) cfg_hook(svr_cfg);

        mqvpn_server_callbacks_t svr_cbs = MQVPN_SERVER_CALLBACKS_INIT;
        svr_cbs.tun_output = counting_tun_output;
        svr_cbs.tunnel_config_ready = noop_tunnel_config_ready;
        svr_cbs.egress_fd_register = harness_egress_fd_register;
        svr_cbs.egress_fd_unregister = harness_egress_fd_unregister;
        if (g_log.on) svr_cbs.log = capture_log;
        if (g_fake_local.on) svr_cbs.egress_dst_is_local = fake_egress_dst_is_local;
        if (g_fake_local.old_struct_size)
            svr_cbs.struct_size =
                (uint32_t)offsetof(mqvpn_server_callbacks_t, egress_dst_is_local);

        h->svr = mqvpn_server_new(svr_cfg, &svr_cbs, h);
        mqvpn_config_free(svr_cfg);
        if (!h->svr) goto fail_sockets;

        mqvpn_bind_posix_opts_t svr_bopts = {0};
        svr_bopts.struct_size = sizeof(svr_bopts);
        svr_bopts.udp_gso = 1;
        svr_bopts.socket_buf_bytes = -1;
        snprintf(svr_bopts.tag, sizeof(svr_bopts.tag), "server");
        if (mqvpn_bind_posix_server_new(h->svr_fd, &svr_bopts, &h->svr_tctx) != MQVPN_OK)
            goto fail_server;
        if (mqvpn_server_set_transport(h->svr, mqvpn_bind_posix_server_ops(), h->svr_tctx,
                                       (struct sockaddr *)&h->svr_addr,
                                       sizeof(h->svr_addr)) != MQVPN_OK) {
            /* A refused install leaves the ctx caller-owned. */
            mqvpn_bind_posix_server_free(h->svr_tctx);
            h->svr_tctx = NULL;
            goto fail_server;
        }
        if (mqvpn_server_start(h->svr) != MQVPN_OK) goto fail_server;
    }

    /* ── Raw H3 probe client ── */
    h->probe.fd = h->cli_fd;
    h->probe.protocol = protocol;
    h->probe.protocol_len = protocol_len;
    h->probe.auto_open = auto_open;
    snprintf(h->probe.authority, sizeof(h->probe.authority), "127.0.0.1:%d",
             ntohs(h->svr_addr.sin_port));

    h->probe.engine = probe_create_engine(h);
    if (!h->probe.engine) goto fail_server;

    {
        xqc_conn_settings_t cs;
        mqvpn_conn_settings_input_t cs_in = {
            .is_server = false,
            .enable_multipath = false,
            .scheduler = MQVPN_SCHED_MINRTT,
            .cc = MQVPN_CC_BBR2,
            .init_max_path_id = 0,
            .recv_rate_bytes_per_sec = h->probe_recv_rate,
        };
        mqvpn_build_conn_settings(&cs_in, &cs);

        xqc_conn_ssl_config_t ssl_cfg;
        memset(&ssl_cfg, 0, sizeof(ssl_cfg));
        ssl_cfg.cert_verify_flag = XQC_TLS_CERT_FLAG_ALLOW_SELF_SIGNED;

        /* The returned cid may be misaligned for xqc_cid_t; hold it as void*
         * and only memcpy it (avoids a -fsanitize=alignment report). */
        const void *cid = xqc_h3_connect(h->probe.engine, &cs, NULL, 0, "127.0.0.1", 0,
                                         &ssl_cfg, (struct sockaddr *)&h->svr_addr,
                                         sizeof(h->svr_addr), &h->probe);
        if (!cid) {
            xqc_engine_destroy(h->probe.engine);
            goto fail_server;
        }
        memcpy(&h->probe.cid, cid, sizeof(h->probe.cid));
    }
    return 0;

fail_server:
    mqvpn_server_destroy(h->svr);
fail_sockets:
    close(h->svr_fd);
    close(h->cli_fd);
    return -1;
}

static int
harness_start(harness_t *h, const char *protocol, size_t protocol_len, int auto_open,
              void (*cfg_hook)(mqvpn_config_t *))
{
    return harness_start_opts(h, protocol, protocol_len, auto_open, cfg_hook, NULL);
}

/* Reads the probe socket and hands datagrams to the probe engine, each one
 * s2c_delay_us after it arrived (immediately while no delay is set and
 * nothing is queued; a lowered delay never reorders queued datagrams). */
static void
harness_deliver_s2c(harness_t *h, uint8_t *buf, size_t cap)
{
    for (;;) {
        struct sockaddr_storage from;
        socklen_t from_len = sizeof(from);
        ssize_t n = recvfrom(h->cli_fd, buf, cap, MSG_DONTWAIT, (struct sockaddr *)&from,
                             &from_len);
        if (n <= 0) break;
        if (!h->s2c_delay_us && !h->dq_head) {
            xqc_engine_packet_process(h->probe.engine, buf, (size_t)n,
                                      (struct sockaddr *)&h->cli_addr,
                                      sizeof(h->cli_addr), (struct sockaddr *)&from,
                                      from_len, xqc_monotonic_timestamp(), NULL);
            continue;
        }
        harness_delayed_t *d = malloc(sizeof(*d) + (size_t)n);
        if (!d) {
            printf("FAIL\n    harness_deliver_s2c: out of memory\n");
            exit(1);
        }
        d->next = NULL;
        d->due_us = test_now_us() + h->s2c_delay_us;
        d->len = (size_t)n;
        d->from = from;
        d->from_len = from_len;
        memcpy(d->data, buf, (size_t)n);
        if (h->dq_tail)
            h->dq_tail->next = d;
        else
            h->dq_head = d;
        h->dq_tail = d;
    }
    uint64_t now = test_now_us();
    while (h->dq_head && h->dq_head->due_us <= now) {
        harness_delayed_t *d = h->dq_head;
        h->dq_head = d->next;
        if (!h->dq_head) h->dq_tail = NULL;
        xqc_engine_packet_process(h->probe.engine, d->data, d->len,
                                  (struct sockaddr *)&h->cli_addr, sizeof(h->cli_addr),
                                  (struct sockaddr *)&d->from, d->from_len,
                                  xqc_monotonic_timestamp(), NULL);
        free(d);
    }
}

/* Drives both engines (drain sockets, tick, poll) until *done becomes
 * nonzero or ~budget_ms of wall time elapses. */
static void
harness_pump(harness_t *h, const int *done, int budget_ms)
{
    uint8_t buf[65536];
    for (int elapsed = 0; elapsed < budget_ms && !*done;) {
        mqvpn_bind_posix_server_drain(h->svr_tctx, h->svr, 64);
        if (!h->freeze_probe) harness_deliver_s2c(h, buf, sizeof(buf));

        /* Egress fd events (connect-tcp connect()/relay I/O the server
         * registered via egress_fd_register). Zero-timeout poll: this is
         * the reactor's "check what's ready right now" pass, matched by
         * the harness-wide sleep-and-retry loop below for the case where
         * nothing is ready yet. */
        for (int i = 0; i < HARNESS_MAX_EGRESS_FDS && !h->freeze_egress; i++) {
            if (!h->egress_fds[i].active) continue;
            /* No interest: a real event loop delivers nothing, but poll()
             * would still report POLLHUP/POLLERR. */
            if (!h->egress_fds[i].want_read && !h->egress_fds[i].want_write) continue;
            struct pollfd epfd = {.fd = h->egress_fds[i].fd, .events = 0};
            if (h->egress_fds[i].want_read) epfd.events |= POLLIN;
            if (h->egress_fds[i].want_write) epfd.events |= POLLOUT;
            if (poll(&epfd, 1, 0) > 0 && epfd.revents != 0) {
                int readable = (epfd.revents & (POLLIN | POLLHUP | POLLERR)) != 0;
                int writable = (epfd.revents & (POLLOUT | POLLERR)) != 0;
                h->egress_dispatches++;
                mqvpn_server_on_egress_fd_ready(h->svr, h->egress_fds[i].fd,
                                                h->egress_fds[i].fd_ctx, readable,
                                                writable);
            }
        }

        mqvpn_server_tick(h->svr);
        if (!h->freeze_probe) xqc_engine_main_logic(h->probe.engine);

        if (*done) break;

        mqvpn_interest_t svr_int = {0};
        mqvpn_server_get_interest(h->svr, &svr_int);
        int wait_ms = 20;
        if (svr_int.next_timer_ms > 0 && svr_int.next_timer_ms < wait_ms)
            wait_ms = svr_int.next_timer_ms;
        if (h->dq_head) {
            int64_t due_ms =
                ((int64_t)h->dq_head->due_us - (int64_t)test_now_us()) / 1000;
            if (due_ms < wait_ms) wait_ms = (int)due_ms;
        }
        if (wait_ms < 1) wait_ms = 1;

        struct pollfd pfds[2] = {
            {.fd = h->svr_fd, .events = POLLIN},
            {.fd = h->cli_fd, .events = POLLIN},
        };
        poll(pfds, 2, wait_ms);
        elapsed += wait_ms;
    }
}

/* Sends `len` body bytes, pumping the harness across -XQC_EAGAIN (flow
 * control blocks the probe when the sink is not drained). `iter_budget`
 * bounds the 20 ms pump slices. 0 once xquic accepted every byte, -1 on a
 * fatal error or exhausted budget. */
static int
probe_send_body_retry(harness_t *h, probe_conn_t *p, const uint8_t *data, size_t len,
                      int iter_budget)
{
    size_t off = 0;
    for (int i = 0; i < iter_budget; i++) {
        while (off < len) {
            ssize_t sent = xqc_h3_request_send_body(
                p->req, (unsigned char *)(uintptr_t)(data + off), len - off, 0);
            if (sent == -XQC_EAGAIN) break;
            if (sent < 0) return -1;
            off += (size_t)sent;
        }
        if (off >= len) return 0;
        int never = 0;
        harness_pump(h, &never, 20);
    }
    return -1;
}

/* Bare H3 fin with the same retry: xquic does not buffer a fin-only send
 * across -XQC_EAGAIN (the server retries it too, in
 * svr_tcp_egress_try_uplink_fin). */
static int
probe_send_fin_retry(harness_t *h, probe_conn_t *p, int iter_budget)
{
    for (int i = 0; i < iter_budget; i++) {
        ssize_t sent = xqc_h3_request_send_body(p->req, NULL, 0, 1);
        if (sent >= 0) return 0;
        if (sent != -XQC_EAGAIN) return -1;
        int never = 0;
        harness_pump(h, &never, 20);
    }
    return -1;
}

/* Opens a connect-tcp request to 127.0.0.1:dst_port with its own state `r`
 * (zeroed here, reading on). The stream settings are those of every probe
 * request (probe_stream_settings). */
static int
probe_open_tcp_request(harness_t *h, probe_req_t *r, uint16_t dst_port)
{
    probe_conn_t *p = &h->probe;
    memset(r, 0, sizeof(*r));
    r->kind = PROBE_KIND_REQ;
    r->reading = 1;

    xqc_stream_settings_t ss;
    xqc_h3_request_t *req =
        xqc_h3_request_create(p->engine, &p->cid, probe_stream_settings(p, &ss), r);
    if (!req) return -1;

    char path[64];
    snprintf(path, sizeof(path), "/.well-known/mqvpn/tcp/127.0.0.1/%u/", dst_port);
    xqc_http_header_t hdrs[5] = {
        {.name = {.iov_base = ":method", .iov_len = 7},
         .value = {.iov_base = "CONNECT", .iov_len = 7},
         .flags = 0},
        {.name = {.iov_base = ":protocol", .iov_len = 9},
         .value = {.iov_base = "mqvpn-tcp", .iov_len = 9},
         .flags = 0},
        {.name = {.iov_base = ":scheme", .iov_len = 7},
         .value = {.iov_base = "https", .iov_len = 5},
         .flags = 0},
        {.name = {.iov_base = ":authority", .iov_len = 10},
         .value = {.iov_base = p->authority, .iov_len = strlen(p->authority)},
         .flags = 0},
        {.name = {.iov_base = ":path", .iov_len = 5},
         .value = {.iov_base = path, .iov_len = strlen(path)},
         .flags = 0},
    };
    xqc_http_headers_t headers = {.headers = hdrs, .count = 5, .capacity = 5};
    if (xqc_h3_request_send_headers(req, &headers, 0) < 0) return -1;
    r->req = req;
    return 0;
}

static void
harness_stop(harness_t *h)
{
    /* Destroy before close: mqvpn_server_destroy finalises the bind ctx (so
     * no drain may follow), and only then is the fd the harness's to close. */
    xqc_engine_destroy(h->probe.engine);
    mqvpn_server_destroy(h->svr);
    h->svr_tctx = NULL;
    while (h->dq_head) {
        harness_delayed_t *d = h->dq_head;
        h->dq_head = d->next;
        free(d);
    }
    h->dq_tail = NULL;
    close(h->svr_fd);
    close(h->cli_fd);
}

/* ── Minimal in-test TCP echo/sink server (relay tests) ──
 *
 * The relay runs real socket calls, so it needs a real TCP peer. One
 * connection, non-blocking, pumped from the test loop (no threads). */
typedef struct {
    int listen_fd;
    int conn_fd; /* -1 until accepted */
    int port;
    int echo;                   /* 1: echo every byte back; 0: accept only, the
                                 * test reads conn_fd itself. */
    int close_after_first_echo; /* close() right after the first echo. */
    int eof_seen;               /* recv()==0 observed on conn_fd (echo mode only). */
    uint64_t echoed_bytes;
} tcp_sink_t;

static int
tcp_sink_open(tcp_sink_t *s, int echo)
{
    memset(s, 0, sizeof(*s));
    s->conn_fd = -1;
    s->echo = echo;
    s->listen_fd = socket(AF_INET, SOCK_STREAM | SOCK_NONBLOCK, 0);
    if (s->listen_fd < 0) return -1;
    int one = 1;
    setsockopt(s->listen_fd, SOL_SOCKET, SO_REUSEADDR, &one, sizeof(one));

    struct sockaddr_in addr;
    memset(&addr, 0, sizeof(addr));
    addr.sin_family = AF_INET;
    addr.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    addr.sin_port = htons(0);
    if (bind(s->listen_fd, (struct sockaddr *)&addr, sizeof(addr)) != 0 ||
        listen(s->listen_fd, 4) != 0) {
        close(s->listen_fd);
        return -1;
    }
    socklen_t alen = sizeof(addr);
    getsockname(s->listen_fd, (struct sockaddr *)&addr, &alen);
    s->port = ntohs(addr.sin_port);
    return 0;
}

/* One non-blocking tick: accept, then in echo mode echo what is available
 * and note EOF. Call once per harness_pump slice. */
static void
tcp_sink_pump(tcp_sink_t *s)
{
    if (s->conn_fd < 0) {
        struct sockaddr_in from;
        socklen_t flen = sizeof(from);
        int fd = accept(s->listen_fd, (struct sockaddr *)&from, &flen);
        if (fd >= 0) {
            int fl = fcntl(fd, F_GETFL, 0);
            fcntl(fd, F_SETFL, fl | O_NONBLOCK);
            s->conn_fd = fd;
        }
        return;
    }
    if (!s->echo) return;

    uint8_t buf[4096];
    for (;;) {
        ssize_t n = recv(s->conn_fd, buf, sizeof(buf), MSG_DONTWAIT);
        if (n == 0) {
            s->eof_seen = 1;
            break;
        }
        if (n < 0) break; /* EAGAIN (or a real error) — nothing more now */
        ssize_t off = 0;
        while (off < n) {
            /* MSG_NOSIGNAL: no SIGPIPE from a peer that already closed. */
            ssize_t sent = send(s->conn_fd, buf + off, (size_t)(n - off),
                                MSG_DONTWAIT | MSG_NOSIGNAL);
            if (sent <= 0)
                break; /* best-effort: the small payloads here never
                        * hit backpressure over loopback. */
            off += sent;
        }
        s->echoed_bytes += (uint64_t)n;
        if (s->close_after_first_echo) {
            close(s->conn_fd);
            s->conn_fd = -1;
            return;
        }
    }
}

static void
tcp_sink_close(tcp_sink_t *s)
{
    if (s->conn_fd >= 0) close(s->conn_fd);
    close(s->listen_fd);
}

/* Bytes of `sink_sent` (what the sink wrote toward the egress socket) that sit
 * neither in the sink's send queue nor in the egress socket's receive queue,
 * minus the relay's own one-chunk stash (TCP_EGRESS_RELAY_CHUNK in
 * tcp_egress.c): what is parked in QUIC for that flow. The egress socket is
 * the one connected to the sink's port. */
static size_t
harness_held_bytes(harness_t *h, tcp_sink_t *sink, size_t sink_sent)
{
    int egress_fd = -1;
    for (int i = 0; i < HARNESS_MAX_EGRESS_FDS && egress_fd < 0; i++) {
        if (!h->egress_fds[i].active) continue;
        struct sockaddr_in a;
        socklen_t al = sizeof(a);
        if (getpeername(h->egress_fds[i].fd, (struct sockaddr *)&a, &al) == 0 &&
            ntohs(a.sin_port) == sink->port)
            egress_fd = h->egress_fds[i].fd;
    }
    if (egress_fd < 0) {
        printf("FAIL\n    %s:%d: no egress fd for the sink's port %d\n", __FILE__,
               __LINE__, sink->port);
        exit(1);
    }
    long long sendq = bp_queue_bytes(sink->conn_fd, SIOCOUTQ);
    long long recvq = bp_queue_bytes(egress_fd, SIOCINQ);
    /* Assumes one relay stash is in use, so the result is a lower bound. */
    long long held = (long long)sink_sent - sendq - recvq - 16384;
    return held > 0 ? (size_t)held : 0;
}

/* harness_pump with a tcp_sink_pump tick before each 20 ms slice. */
static void
harness_pump_with_sink(harness_t *h, tcp_sink_t *sink, const int *done, int budget_ms)
{
    for (int elapsed = 0; elapsed < budget_ms && !*done; elapsed += 20) {
        tcp_sink_pump(sink);
        int slice_done = 0;
        harness_pump(h, &slice_done, 20);
        if (*done) break;
    }
}

/* ── Shared dispatch probe ──
 *
 * Opens one Extended CONNECT with `protocol`, drives to a response, returns
 * the response :status in out_status. 0 = response observed, -1 = timeout. */
static int
run_dispatch_probe(const char *protocol, size_t protocol_len, char *out_status,
                   size_t out_status_cap)
{
    harness_t h;
    if (harness_start(&h, protocol, protocol_len, /*auto_open=*/1, NULL) != 0) return -1;

    harness_pump(&h, &h.probe.response_done, 10000);

    int ok = h.probe.response_done;
    if (ok) snprintf(out_status, out_status_cap, "%s", h.probe.status);

    harness_stop(&h);
    return ok ? 0 : -1;
}

/* run_dispatch_probe with a chosen :path (the default "/probe" never parses
 * as connect-tcp). Opens the request after the handshake, so the path is set
 * first. `cfg_hook`: see harness_start_opts. */
static int
run_dispatch_probe_with_path(const char *protocol, size_t protocol_len, const char *path,
                             void (*cfg_hook)(mqvpn_config_t *), char *out_status,
                             size_t out_status_cap)
{
    harness_t h;
    if (harness_start(&h, protocol, protocol_len, /*auto_open=*/0, cfg_hook) != 0)
        return -1;
    h.probe.path = path;

    harness_pump(&h, &h.probe.handshake_done, 10000);
    if (!h.probe.handshake_done || probe_open_request(&h.probe) != 0) {
        harness_stop(&h);
        return -1;
    }

    harness_pump(&h, &h.probe.response_done, 10000);
    int ok = h.probe.response_done;
    if (ok) snprintf(out_status, out_status_cap, "%s", h.probe.status);

    harness_stop(&h);
    return ok ? 0 : -1;
}

/* ── Tests ── */

TEST(unrecognized_protocol_gets_501)
{
    char status[16] = {0};
    int rc = run_dispatch_probe("something-bogus", strlen("something-bogus"), status,
                                sizeof(status));
    ASSERT_EQ(rc, 0);
    ASSERT_STREQ(status, "501");
}

TEST(mqvpn_tcp_bad_path_gets_400)
{
    /* "/probe" does not match the connect-tcp template: 400 (auth open). */
    char status[16] = {0};
    int rc = run_dispatch_probe("mqvpn-tcp", 9, status, sizeof(status));
    ASSERT_EQ(rc, 0);
    ASSERT_STREQ(status, "400");
}

TEST(mqvpn_tcp_acl_denied_gets_403)
{
    /* The egress ACL is on the live request path: an RFC1918 target is
     * denied even with auth open. */
    char status[16] = {0};
    int rc = run_dispatch_probe_with_path("mqvpn-tcp", 9,
                                          "/.well-known/mqvpn/tcp/10.0.0.5/80/", NULL,
                                          status, sizeof(status));
    ASSERT_EQ(rc, 0);
    ASSERT_STREQ(status, "403");
}

TEST(mqvpn_tcp_v6_loopback_denied_gets_403)
{
    /* A bare v6 literal target parses (not 400) and ::1 is denied by the
     * default v6 deny list, before any connect. */
    char status[16] = {0};
    int rc = run_dispatch_probe_with_path(
        "mqvpn-tcp", 9, "/.well-known/mqvpn/tcp/::1/80/", NULL, status, sizeof(status));
    ASSERT_EQ(rc, 0);
    ASSERT_STREQ(status, "403");
}

/* Config hook for the v6 tunnel-subnet test below: the PUBLIC Subnet6
 * setter, as a platform embedding libmqvpn would call it. */
static void
harness_cfg_subnet6(mqvpn_config_t *cfg)
{
    if (mqvpn_config_set_subnet6(cfg, "2001:db8:abcd::/112") != MQVPN_OK) {
        printf("FAIL\n    mqvpn_config_set_subnet6 rejected valid input\n");
        exit(1);
    }
}

TEST(mqvpn_tcp_v6_tunnel_subnet_denied_gets_403)
{
    /* With Subnet6 set, a v6 target inside the tunnel subnet is denied
     * (svr_get_egress_policy's has_v6 branch), before any connect. */
    char status[16] = {0};
    int rc = run_dispatch_probe_with_path("mqvpn-tcp", 9,
                                          "/.well-known/mqvpn/tcp/2001:db8:abcd::5/80/",
                                          harness_cfg_subnet6, status, sizeof(status));
    ASSERT_EQ(rc, 0);
    ASSERT_STREQ(status, "403");
}

TEST(mqvpn_tcp_translated_v4_denied_gets_403)
{
    /* Live wiring for the embedded-IPv4 check: NAT64 64:ff9b::7f00:1 and
     * 6to4 2002:7f00:1:: both embed 127.0.0.1, so the request path must
     * deny them like the plain IPv4 literal, before any socket exists. */
    const char *paths[] = {"/.well-known/mqvpn/tcp/64:ff9b::7f00:1/80/",
                           "/.well-known/mqvpn/tcp/2002:7f00:1::/80/"};
    for (size_t i = 0; i < sizeof(paths) / sizeof(paths[0]); i++) {
        char status[16] = {0};
        int rc = run_dispatch_probe_with_path("mqvpn-tcp", 9, paths[i], NULL, status,
                                              sizeof(status));
        ASSERT_EQ(rc, 0);
        ASSERT_STREQ(status, "403");
    }
}

static void
harness_cfg_log_info(mqvpn_config_t *cfg)
{
    mqvpn_config_set_log_level(cfg, MQVPN_LOG_INFO);
}

TEST(mqvpn_tcp_acl_refusal_is_logged)
{
    /* One INFO line per refused target, printed from the parsed address (so
     * the upper-case dotted-tail spelling comes out canonical). A non-IP
     * target is refused and its text is not logged. */
    const char *paths[] = {"/.well-known/mqvpn/tcp/10.0.0.5/80/",
                           "/.well-known/mqvpn/tcp/64:FF9B::10.0.5.5/443/",
                           "/.well-known/mqvpn/tcp/not-an-ip/80/"};
    const char *lines[] = {
        "connect-tcp: flow to 10.0.0.5:80 (user (global)) refused by the egress ACL\n",
        "connect-tcp: flow to [64:ff9b::a00:505]:443 (user (global)) refused by the "
        "egress ACL\n",
        "connect-tcp: flow to an unparseable target (user (global)) refused by the "
        "egress ACL\n"};
    for (size_t i = 0; i < sizeof(paths) / sizeof(paths[0]); i++) {
        char status[16] = {0};
        memset(&g_log, 0, sizeof(g_log));
        g_log.on = 1;
        int rc = run_dispatch_probe_with_path(
            "mqvpn-tcp", 9, paths[i], harness_cfg_log_info, status, sizeof(status));
        g_log.on = 0;
        ASSERT_EQ(rc, 0);
        ASSERT_STREQ(status, "403");
        ASSERT_EQ(strstr(g_log.buf, lines[i]) != NULL, 1);
    }
}

static void
harness_cfg_user_alice_log_info(mqvpn_config_t *cfg)
{
    if (mqvpn_config_add_user(cfg, "alice", "alice-test-key") != MQVPN_OK) {
        printf("FAIL\n    mqvpn_config_add_user rejected valid input\n");
        exit(1);
    }
    mqvpn_config_set_log_level(cfg, MQVPN_LOG_INFO);
}

TEST(mqvpn_tcp_acl_refusal_names_the_user)
{
    /* With auth on, the refusal line names the user the key belongs to. */
    char status[16] = {0};
    memset(&g_log, 0, sizeof(g_log));
    g_log.on = 1;
    g_probe_auth = "alice-test-key";
    int rc = run_dispatch_probe_with_path(
        "mqvpn-tcp", 9, "/.well-known/mqvpn/tcp/10.0.0.5/80/",
        harness_cfg_user_alice_log_info, status, sizeof(status));
    g_probe_auth = NULL;
    g_log.on = 0;
    ASSERT_EQ(rc, 0);
    ASSERT_STREQ(status, "403");
    ASSERT_EQ(strstr(g_log.buf,
                     "connect-tcp: flow to 10.0.0.5:80 (user alice) refused by the "
                     "egress ACL\n") != NULL,
              1);
}

/* Turns [Hybrid] Enabled back off (its real default). */
static void
harness_cfg_hybrid_disabled(mqvpn_config_t *cfg)
{
    mqvpn_config_set_hybrid_enabled(cfg, 0);
}

TEST(hybrid_disabled_gets_501)
{
    /* With [Hybrid] Enabled=false, mqvpn-tcp gets 501 like an unknown
     * protocol. The path is valid, so a 400/403 would mean the gate ran
     * after parsing or the ACL. */
    char status[16] = {0};
    int rc = run_dispatch_probe_with_path(
        "mqvpn-tcp", 9, "/.well-known/mqvpn/tcp/10.0.0.5/80/",
        harness_cfg_hybrid_disabled, status, sizeof(status));
    ASSERT_EQ(rc, 0);
    ASSERT_STREQ(status, "501");
}

/* Allows 127.0.0.1/32 through the default deny, so tests can connect to a
 * loopback listener they open. */
static void
harness_cfg_allow_127(mqvpn_config_t *cfg)
{
    const char *allow[] = {"127.0.0.1/32"};
    if (mqvpn_config_set_hybrid_egress_acl(cfg, allow, 1, NULL, 0) != MQVPN_OK) {
        printf("FAIL\n    mqvpn_config_set_hybrid_egress_acl rejected valid input\n");
        exit(1);
    }
}

/* Allow hole plus a 1 s connect timeout (default 10 s). */
static void
harness_cfg_allow_127_short_timeout(mqvpn_config_t *cfg)
{
    harness_cfg_allow_127(cfg);
    if (mqvpn_config_set_hybrid_connect_timeout(cfg, 1) != MQVPN_OK) {
        printf(
            "FAIL\n    mqvpn_config_set_hybrid_connect_timeout rejected valid input\n");
        exit(1);
    }
}

/* Allow hole plus a global egress flow cap of 1. */
static void
harness_cfg_allow_127_global_cap1(mqvpn_config_t *cfg)
{
    harness_cfg_allow_127(cfg);
    if (mqvpn_config_set_hybrid_max_global_flows(cfg, 1) != MQVPN_OK) {
        printf("FAIL\n    mqvpn_config_set_hybrid_max_global_flows rejected valid "
               "input\n");
        exit(1);
    }
}

/* Allow hole plus a 1 s idle timeout; tcp_max_flows stays at 256. */
static void
harness_cfg_allow_127_idle_timeout_1(mqvpn_config_t *cfg)
{
    harness_cfg_allow_127(cfg);
    if (mqvpn_config_set_hybrid_limits(cfg, 256, 1) != MQVPN_OK) {
        printf("FAIL\n    mqvpn_config_set_hybrid_limits rejected valid input\n");
        exit(1);
    }
}

/* Injects an invalid hybrid value through mqvpn_config_apply_hybrid, which
 * copies without range checks as the file-config bridge does (the public
 * setters reject 0), plus the usual allow hole. */
static void
harness_cfg_invalid_hybrid_global_cap0(mqvpn_config_t *cfg)
{
    mqvpn_hybrid_config_t bad;
    mqvpn_hybrid_config_default(&bad);
    bad.enabled = 1;              /* apply_hybrid replaces the whole block,
                                   * Enabled included */
    bad.tcp_max_global_flows = 0; /* invalid: would freeze the fd budget at 0 */
    mqvpn_config_apply_hybrid(cfg, &bad);
    harness_cfg_allow_127(cfg);
}

/* Opens a loopback listener on an ephemeral port (nothing accepted);
 * *out_port in host order. */
static int
open_loopback_listener(int *out_port)
{
    int fd = socket(AF_INET, SOCK_STREAM, 0);
    if (fd < 0) return -1;
    int one = 1;
    setsockopt(fd, SOL_SOCKET, SO_REUSEADDR, &one, sizeof(one));

    struct sockaddr_in addr;
    memset(&addr, 0, sizeof(addr));
    addr.sin_family = AF_INET;
    addr.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    addr.sin_port = htons(0);
    if (bind(fd, (struct sockaddr *)&addr, sizeof(addr)) != 0 || listen(fd, 4) != 0) {
        close(fd);
        return -1;
    }
    socklen_t alen = sizeof(addr);
    getsockname(fd, (struct sockaddr *)&addr, &alen);
    *out_port = ntohs(addr.sin_port);
    return fd;
}

TEST(mqvpn_tcp_acl_allow_hole_reaches_real_connect)
{
    /* A configured allow list reaches the live path: a connect to a local
     * listener gets 200 and the stream stays open (fin=0) for the relay. */
    int target_port = 0;
    int listen_fd = open_loopback_listener(&target_port);
    ASSERT_EQ(listen_fd >= 0, 1);

    char path[64];
    snprintf(path, sizeof(path), "/.well-known/mqvpn/tcp/127.0.0.1/%d/", target_port);

    harness_t h;
    ASSERT_EQ(harness_start(&h, "mqvpn-tcp", 9, /*auto_open=*/0, harness_cfg_allow_127),
              0);
    h.probe.path = path;

    harness_pump(&h, &h.probe.handshake_done, 10000);
    ASSERT_EQ(h.probe.handshake_done, 1);

    /* No egress flow: no egress clamp on the timer (only a sanity check). */
    {
        mqvpn_interest_t it = {0};
        ASSERT_EQ(mqvpn_server_get_interest(h.svr, &it), MQVPN_OK);
        ASSERT_EQ(it.next_timer_ms >= 1, 1);
    }

    ASSERT_EQ(probe_open_request(&h.probe), 0);

    harness_pump(&h, &h.probe.response_done, 10000);
    ASSERT_EQ(h.probe.response_done, 1);
    ASSERT_STREQ(h.probe.status, "200");

    /* A live egress flow clamps the timer to <= 1 s so svr_tcp_egress_tick's
     * timeout and idle sweeps run near their deadlines. */
    {
        mqvpn_interest_t it = {0};
        ASSERT_EQ(mqvpn_server_get_interest(h.svr, &it), MQVPN_OK);
        ASSERT_EQ(it.next_timer_ms >= 1 && it.next_timer_ms <= 1000, 1);
    }

    /* The request must not close within 400 ms after the 200. */
    harness_pump(&h, &h.probe.request_closed, 400);
    ASSERT_EQ(h.probe.request_closed, 0);

    harness_stop(&h);
    close(listen_fd);
}

/* One connect-tcp request with the fake egress_dst_is_local answering
 * answer4 / answer6; its :status lands in `status`. */
static void
probe_with_fake_local(int answer4, int answer6, const char *path,
                      void (*cfg_hook)(mqvpn_config_t *), char *status, size_t cap)
{
    memset(&g_fake_local, 0, sizeof(g_fake_local));
    g_fake_local.on = 1;
    g_fake_local.answer4 = answer4;
    g_fake_local.answer6 = answer6;
    int rc = run_dispatch_probe_with_path("mqvpn-tcp", 9, path, cfg_hook, status, cap);
    g_fake_local.on = 0;
    ASSERT_EQ(rc, 0);
}

TEST(mqvpn_tcp_own_address_denied_gets_403)
{
    /* 192.0.2.1 passes every static rule, so only the platform's "local"
     * answer can refuse it, before any socket exists. "Cannot tell" (< 0)
     * refuses it too. */
    char status[16] = {0};
    memset(&g_log, 0, sizeof(g_log));
    g_log.on = 1;
    probe_with_fake_local(1, 0, "/.well-known/mqvpn/tcp/192.0.2.1/80/",
                          harness_cfg_log_info, status, sizeof(status));
    g_log.on = 0;
    ASSERT_STREQ(status, "403");
    ASSERT_EQ(g_fake_local.calls, 1);
    check_asked(0, "192.0.2.1");
    /* The refusal line names the reason, so an operator can tell it apart. */
    ASSERT_EQ(strstr(g_log.buf,
                     "connect-tcp: flow to 192.0.2.1:80 (user (global)) refused by "
                     "the egress ACL (server's own address)\n") != NULL,
              1);
    /* "Cannot tell" refuses too, with its own reason in the log line. */
    memset(&g_log, 0, sizeof(g_log));
    g_log.on = 1;
    probe_with_fake_local(-1, -1, "/.well-known/mqvpn/tcp/192.0.2.1/80/",
                          harness_cfg_log_info, status, sizeof(status));
    g_log.on = 0;
    ASSERT_STREQ(status, "403");
    ASSERT_EQ(strstr(g_log.buf,
                     "connect-tcp: flow to 192.0.2.1:80 (user (global)) refused by "
                     "the egress ACL (could not check whether it is the server's "
                     "own address)\n") != NULL,
              1);
    /* The NAT64 form of 192.0.2.1: its IPv6 address is not local, the IPv4
     * address inside it is, and both are asked about. */
    probe_with_fake_local(1, 0, "/.well-known/mqvpn/tcp/64:ff9b::c000:201/80/", NULL,
                          status, sizeof(status));
    ASSERT_STREQ(status, "403");
    ASSERT_EQ(g_fake_local.calls, 2);
    check_asked(0, "64:ff9b::c000:201");
    check_asked(1, "192.0.2.1");
    /* "Cannot tell" for the IPv4 address inside it refuses as well, and the
     * log says the check failed rather than claiming it is the server's. */
    memset(&g_log, 0, sizeof(g_log));
    g_log.on = 1;
    probe_with_fake_local(-1, 0, "/.well-known/mqvpn/tcp/64:ff9b::c000:201/80/",
                          harness_cfg_log_info, status, sizeof(status));
    g_log.on = 0;
    ASSERT_STREQ(status, "403");
    ASSERT_EQ(strstr(g_log.buf,
                     "connect-tcp: flow to [64:ff9b::c000:201]:80 (user (global)) "
                     "refused by the egress ACL (could not check whether it is "
                     "the server's own address)\n") != NULL,
              1);
}

TEST(mqvpn_tcp_own_address_old_struct_size_ignores_callback)
{
    /* A callbacks table whose struct_size ends before egress_dst_is_local
     * leaves the rule off: the core never calls past the caller's struct. */
    char status[16] = {0};
    memset(&g_fake_local, 0, sizeof(g_fake_local));
    g_fake_local.on = 1;
    g_fake_local.old_struct_size = 1;
    g_fake_local.answer4 = 1;
    int rc = run_dispatch_probe_with_path("mqvpn-tcp", 9,
                                          "/.well-known/mqvpn/tcp/10.0.0.5/80/", NULL,
                                          status, sizeof(status));
    g_fake_local.on = 0;
    g_fake_local.old_struct_size = 0;
    ASSERT_EQ(rc, 0);
    ASSERT_STREQ(status, "403");      /* the RFC 1918 row refuses it */
    ASSERT_EQ(g_fake_local.calls, 0); /* the callback past struct_size is never called */
}

TEST(mqvpn_tcp_own_address_allow_hole_reaches_real_connect)
{
    /* EgressAllow opens a local destination as it opens the default-deny
     * rows (the hybrid e2e suites reach listeners on the server's own
     * loopback this way), and a "not local" answer changes nothing. */
    int target_port = 0;
    int listen_fd = open_loopback_listener(&target_port);
    ASSERT_EQ(listen_fd >= 0, 1);
    char path[64];
    snprintf(path, sizeof(path), "/.well-known/mqvpn/tcp/127.0.0.1/%d/", target_port);

    char status[16] = {0};
    probe_with_fake_local(1, 1, path, harness_cfg_allow_127, status, sizeof(status));
    ASSERT_STREQ(status, "200");
    probe_with_fake_local(0, 0, path, harness_cfg_allow_127, status, sizeof(status));
    ASSERT_STREQ(status, "200");
    close(listen_fd);
}

static void
harness_cfg_allow_127_log_info(mqvpn_config_t *cfg)
{
    harness_cfg_allow_127(cfg);
    mqvpn_config_set_log_level(cfg, MQVPN_LOG_INFO);
}

TEST(mqvpn_tcp_allowed_flow_logs_no_refusal)
{
    /* Only a refusal writes the refusal line: an allowed flow that reaches a
     * real listener leaves none. */
    int target_port = 0;
    int listen_fd = open_loopback_listener(&target_port);
    ASSERT_EQ(listen_fd >= 0, 1);
    char path[64];
    snprintf(path, sizeof(path), "/.well-known/mqvpn/tcp/127.0.0.1/%d/", target_port);
    char status[16] = {0};
    memset(&g_log, 0, sizeof(g_log));
    g_log.on = 1;
    int rc = run_dispatch_probe_with_path(
        "mqvpn-tcp", 9, path, harness_cfg_allow_127_log_info, status, sizeof(status));
    g_log.on = 0;
    close(listen_fd);
    ASSERT_EQ(rc, 0);
    ASSERT_STREQ(status, "200");
    ASSERT_EQ(strstr(g_log.buf, "refused by the egress ACL") == NULL, 1);
}

TEST(mqvpn_tcp_connect_timeout_gets_504)
{
    /* Blackhole without netns: fill a backlog-1 listener's accept queue
     * with never-accepted connects, so the next connect() never completes.
     * The server's connect_deadline_us sweep must answer 504 (timeout 1 s). */
    int target_port = 0;
    int listen_fd = open_loopback_listener(&target_port);
    ASSERT_EQ(listen_fd >= 0, 1);
    ASSERT_EQ(listen(listen_fd, 1), 0); /* re-listen with backlog=1 (was 4) */

    struct sockaddr_in target_addr;
    memset(&target_addr, 0, sizeof(target_addr));
    target_addr.sin_family = AF_INET;
    target_addr.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    target_addr.sin_port = htons((uint16_t)target_port);

#define N_FILLERS 16
    int filler_fds[N_FILLERS];
    for (int i = 0; i < N_FILLERS; i++) {
        filler_fds[i] = socket(AF_INET, SOCK_STREAM | SOCK_NONBLOCK, 0);
        ASSERT_EQ(filler_fds[i] >= 0, 1);
        connect(filler_fds[i], (struct sockaddr *)&target_addr, sizeof(target_addr));
    }
    usleep(200000); /* let whichever fillers can complete their handshake do so */

    char path[64];
    snprintf(path, sizeof(path), "/.well-known/mqvpn/tcp/127.0.0.1/%d/", target_port);

    harness_t h;
    ASSERT_EQ(harness_start(&h, "mqvpn-tcp", 9, /*auto_open=*/0,
                            harness_cfg_allow_127_short_timeout),
              0);
    h.probe.path = path;

    harness_pump(&h, &h.probe.handshake_done, 10000);
    ASSERT_EQ(h.probe.handshake_done, 1);
    ASSERT_EQ(probe_open_request(&h.probe), 0);

    harness_pump(&h, &h.probe.response_done, 10000);
    ASSERT_EQ(h.probe.response_done, 1);
    ASSERT_STREQ(h.probe.status, "504");

    /* The timed-out flow released its counters: a second request on the
     * same connection to a real listener succeeds. */
    int ok_port = 0;
    int ok_listen_fd = open_loopback_listener(&ok_port);
    ASSERT_EQ(ok_listen_fd >= 0, 1);
    char ok_path[64];
    snprintf(ok_path, sizeof(ok_path), "/.well-known/mqvpn/tcp/127.0.0.1/%d/", ok_port);

    h.probe.path = ok_path;
    h.probe.response_done = 0;
    h.probe.status[0] = '\0';
    ASSERT_EQ(probe_open_request(&h.probe), 0);
    harness_pump(&h, &h.probe.response_done, 10000);
    ASSERT_EQ(h.probe.response_done, 1);
    ASSERT_STREQ(h.probe.status, "200");

    harness_stop(&h);
    close(ok_listen_fd);
    for (int i = 0; i < N_FILLERS; i++)
        close(filler_fds[i]);
    close(listen_fd);
#undef N_FILLERS
}

/* With tcp_max_global_flows=1, a second concurrent flow gets 503 before any
 * socket() (svr_tcp_egress_start_connect's admission check); tcp_max_flows
 * (256) alone would admit it. The second request reuses the connection with
 * its own probe_conn_t as request user_data. */
TEST(mqvpn_tcp_global_cap_gets_503)
{
    int port1 = 0, port2 = 0;
    int fd1 = open_loopback_listener(&port1);
    ASSERT_EQ(fd1 >= 0, 1);
    int fd2 = open_loopback_listener(&port2);
    ASSERT_EQ(fd2 >= 0, 1);

    char path1[64], path2[64];
    snprintf(path1, sizeof(path1), "/.well-known/mqvpn/tcp/127.0.0.1/%d/", port1);
    snprintf(path2, sizeof(path2), "/.well-known/mqvpn/tcp/127.0.0.1/%d/", port2);

    harness_t h;
    ASSERT_EQ(harness_start(&h, "mqvpn-tcp", 9, /*auto_open=*/0,
                            harness_cfg_allow_127_global_cap1),
              0);
    h.probe.path = path1;

    harness_pump(&h, &h.probe.handshake_done, 10000);
    ASSERT_EQ(h.probe.handshake_done, 1);
    ASSERT_EQ(probe_open_request_with_body(&h.probe), 0);

    harness_pump(&h, &h.probe.response_done, 10000);
    ASSERT_EQ(h.probe.response_done, 1);
    ASSERT_STREQ(h.probe.status, "200"); /* consumes the one global fd slot */

    /* tcp_flows_active reads tcp_egress_global_fd_count: exactly 1. */
    {
        mqvpn_stats_t st;
        memset(&st, 0, sizeof(st));
        ASSERT_EQ(mqvpn_server_get_stats(h.svr, &st), MQVPN_OK);
        ASSERT_EQ(st.tcp_flows_active, 1);
    }

    probe_conn_t second;
    memset(&second, 0, sizeof(second));
    second.engine = h.probe.engine;
    memcpy(&second.cid, &h.probe.cid, sizeof(second.cid));
    second.protocol = h.probe.protocol;
    second.protocol_len = h.probe.protocol_len;
    snprintf(second.authority, sizeof(second.authority), "%s", h.probe.authority);
    second.path = path2;
    ASSERT_EQ(probe_open_request_with_body(&second), 0);

    harness_pump(&h, &second.response_done, 10000);
    ASSERT_EQ(second.response_done, 1);
    ASSERT_STREQ(second.status, "503");

    /* Cumulative counters: one admitted, one rejected by the cap. */
    {
        mqvpn_stats_t st;
        memset(&st, 0, sizeof(st));
        ASSERT_EQ(mqvpn_server_get_stats(h.svr, &st), MQVPN_OK);
        ASSERT_EQ(st.tcp_flows_total, 1);
        ASSERT_EQ(st.tcp_flows_rejected, 1);
    }

    /* Closing flow 1 releases the slot, so a third request succeeds. */
    ASSERT_EQ(xqc_h3_request_close(h.probe.req), 0);
    int flow1_gone = 0;
    for (int i = 0; i < 500 && !flow1_gone; i++) {
        int never = 0;
        harness_pump(&h, &never, 20);
        flow1_gone = h.probe.request_closed;
    }
    ASSERT_EQ(flow1_gone, 1);

    /* tcp_flows_active decrements on teardown. */
    {
        mqvpn_stats_t st;
        memset(&st, 0, sizeof(st));
        ASSERT_EQ(mqvpn_server_get_stats(h.svr, &st), MQVPN_OK);
        ASSERT_EQ(st.tcp_flows_active, 0);
    }

    h.probe.path = path1;
    h.probe.response_done = 0;
    h.probe.status[0] = '\0';
    h.probe.request_closed = 0;
    ASSERT_EQ(probe_open_request_with_body(&h.probe), 0);
    harness_pump(&h, &h.probe.response_done, 10000);
    ASSERT_EQ(h.probe.response_done, 1);
    ASSERT_STREQ(h.probe.status, "200");

    harness_stop(&h);
    close(fd1);
    close(fd2);
    free(h.probe.raw_recv_buf);
    free(second.raw_recv_buf);
}

/* An invalid TcpMaxGlobalFlows = 0 from the file-config bridge is reset per
 * field by mqvpn_server_new before the fd budget is frozen, and only that
 * field: a whole-block reset would drop the operator's egress ACL. Pins:
 * the budget is nonzero, and the allow hole survives (200, not 403 from a
 * wiped ACL or 503 from a zero budget). The warning is not asserted. */
TEST(mqvpn_tcp_invalid_hybrid_field_sanitized_acl_survives)
{
    int target_port = 0;
    int listen_fd = open_loopback_listener(&target_port);
    ASSERT_EQ(listen_fd >= 0, 1);

    char path[64];
    snprintf(path, sizeof(path), "/.well-known/mqvpn/tcp/127.0.0.1/%d/", target_port);

    harness_t h;
    ASSERT_EQ(harness_start(&h, "mqvpn-tcp", 9, /*auto_open=*/0,
                            harness_cfg_invalid_hybrid_global_cap0),
              0);

    /* Pin 1: budget frozen from the per-field default, not the invalid 0. */
    ASSERT_EQ(mqvpn_server_egress_fd_budget(h.svr) > 0, 1);

    /* Pin 2: 200 (see above). */
    h.probe.path = path;
    harness_pump(&h, &h.probe.handshake_done, 10000);
    ASSERT_EQ(h.probe.handshake_done, 1);
    ASSERT_EQ(probe_open_request(&h.probe), 0);
    harness_pump(&h, &h.probe.response_done, 10000);
    ASSERT_EQ(h.probe.response_done, 1);
    ASSERT_STREQ(h.probe.status, "200");

    harness_stop(&h);
    close(listen_fd);
}

/* ── Relay: real syscalls against a real TCP peer (tcp_sink_t) ── */

/* Echo roundtrip: the probe's body reaches the sink (server downlink) and
 * the echo reaches the probe's response body (uplink). */
TEST(mqvpn_tcp_echo_roundtrip)
{
    tcp_sink_t sink;
    ASSERT_EQ(tcp_sink_open(&sink, /*echo=*/1), 0);

    char path[64];
    snprintf(path, sizeof(path), "/.well-known/mqvpn/tcp/127.0.0.1/%d/", sink.port);

    harness_t h;
    ASSERT_EQ(harness_start(&h, "mqvpn-tcp", 9, /*auto_open=*/0, harness_cfg_allow_127),
              0);
    h.probe.path = path;
    h.probe.raw_capture = 1;

    harness_pump(&h, &h.probe.handshake_done, 10000);
    ASSERT_EQ(h.probe.handshake_done, 1);
    ASSERT_EQ(probe_open_request_with_body(&h.probe), 0);

    harness_pump_with_sink(&h, &sink, &h.probe.response_done, 10000);
    ASSERT_EQ(h.probe.response_done, 1);
    ASSERT_STREQ(h.probe.status, "200");

    const char *msg = "hello mqvpn-tcp relay";
    size_t msg_len = strlen(msg);
    ASSERT_EQ(probe_send_body_retry(&h, &h.probe, (const uint8_t *)msg, msg_len, 500), 0);

    int got_all = 0;
    for (int i = 0; i < 500 && !got_all; i++) {
        int never = 0;
        harness_pump_with_sink(&h, &sink, &never, 20);
        got_all = h.probe.raw_recv_len >= msg_len;
    }
    ASSERT_EQ(got_all, 1);
    ASSERT_EQ(h.probe.raw_recv_len, msg_len);
    ASSERT_EQ(memcmp(h.probe.raw_recv_buf, msg, msg_len), 0);

    harness_stop(&h);
    tcp_sink_close(&sink);
    free(h.probe.raw_recv_buf);
}

/* One readable event relays at most TCP_EGRESS_RELAY_BUDGET bytes, so one
 * fast flow cannot take a whole send-queue release from the others
 * (rationale at TCP_EGRESS_RELAY_BUDGET in tcp_egress.h). Fairness itself
 * needs concurrent flows over real paths; this checks the cause: queue more
 * than a budget, dispatch one event, count what left the socket.
 *
 * It is a yield, not a stall: want_read stays armed, and a second event takes
 * the remainder with no re-arm (the fd is level-triggered in both reactors:
 * EV_PERSIST in platform_linux.c, poll() in harness_pump). */
TEST(mqvpn_tcp_uplink_relay_stops_at_budget)
{
    /* echo=0: only this test writes to the accepted fd, so the egress socket
     * holds exactly what the test sends. */
    tcp_sink_t sink;
    ASSERT_EQ(tcp_sink_open(&sink, /*echo=*/0), 0);

    char path[64];
    snprintf(path, sizeof(path), "/.well-known/mqvpn/tcp/127.0.0.1/%d/", sink.port);

    harness_t h;
    ASSERT_EQ(harness_start(&h, "mqvpn-tcp", 9, /*auto_open=*/0, harness_cfg_allow_127),
              0);
    h.probe.path = path;

    harness_pump(&h, &h.probe.handshake_done, 10000);
    ASSERT_EQ(h.probe.handshake_done, 1);
    ASSERT_EQ(probe_open_request_with_body(&h.probe), 0);

    harness_pump_with_sink(&h, &sink, &h.probe.response_done, 10000);
    ASSERT_EQ(h.probe.response_done, 1);
    ASSERT_STREQ(h.probe.status, "200");

    /* The 200 can come before the sink's accept(); wait for it. */
    for (int i = 0; i < 200 && sink.conn_fd < 0; i++) {
        int never = 0;
        harness_pump_with_sink(&h, &sink, &never, 20);
    }
    ASSERT_EQ(sink.conn_fd >= 0, 1);

    /* The flow's one registered egress fd and its fd_ctx. */
    int egress_fd = -1;
    void *egress_ctx = NULL;
    int egress_slots = 0;
    for (int i = 0; i < HARNESS_MAX_EGRESS_FDS; i++) {
        if (!h.egress_fds[i].active) continue;
        egress_slots++;
        egress_fd = h.egress_fds[i].fd;
        egress_ctx = h.egress_fds[i].fd_ctx;
    }
    ASSERT_EQ(egress_slots, 1);
    ASSERT_EQ(h.egress_fds[0].want_read, 1);

    /* One budget plus 8 KiB: small enough to sit entirely in the egress
     * receive queue, so nothing trickles in during the dispatch. If the
     * queue is smaller, the ASSERT_EQs below fail instead of mismeasuring. */
    const size_t flood = (size_t)TCP_EGRESS_RELAY_BUDGET + 8192;
    uint8_t *blob = (uint8_t *)malloc(flood);
    ASSERT_EQ(blob != NULL, 1);
    memset(blob, 0xA5, flood);

    /* No harness_pump until the measurement: it would dispatch the event. */
    size_t off = 0;
    for (int i = 0; i < 2000 && off < flood; i++) {
        ssize_t k =
            send(sink.conn_fd, blob + off, flood - off, MSG_DONTWAIT | MSG_NOSIGNAL);
        if (k > 0) {
            off += (size_t)k;
            continue;
        }
        if (k < 0 && (errno == EAGAIN || errno == EWOULDBLOCK)) {
            usleep(1000);
            continue;
        }
        break;
    }
    ASSERT_EQ(off, flood);

    int q0 = 0;
    for (int i = 0; i < 2000; i++) {
        if (ioctl(egress_fd, FIONREAD, &q0) == 0 && (size_t)q0 >= flood) break;
        usleep(1000);
    }
    /* Everything is in the receive queue, nothing in flight. */
    ASSERT_EQ((size_t)q0, flood);

    /* Exactly one readable event. */
    mqvpn_server_on_egress_fd_ready(h.svr, egress_fd, egress_ctx, /*readable=*/1,
                                    /*writable=*/0);

    int q1 = 0;
    ASSERT_EQ(ioctl(egress_fd, FIONREAD, &q1), 0);
    size_t consumed = (size_t)q0 - (size_t)q1;

    /* Without the budget this would be all of `flood`. */
    if (consumed > (size_t)TCP_EGRESS_RELAY_BUDGET) {
        printf("FAIL\n    %s:%d: one readable event relayed %zu bytes, "
               "budget is %d\n",
               __FILE__, __LINE__, consumed, (int)TCP_EGRESS_RELAY_BUDGET);
        exit(1);
    }

    /* want_read stays armed: 0 would mean uplink_withheld (xquic refused the
     * body), i.e. the count measured backpressure, not the budget. */
    ASSERT_EQ(h.egress_fds[0].want_read, 1);
    /* The budget was spent, not cut short by a short read. */
    ASSERT_EQ(consumed, (size_t)TCP_EGRESS_RELAY_BUDGET);

    /* The next event takes the remainder, with no re-arm. */
    mqvpn_server_on_egress_fd_ready(h.svr, egress_fd, egress_ctx, /*readable=*/1,
                                    /*writable=*/0);
    int q2 = 0;
    ASSERT_EQ(ioctl(egress_fd, FIONREAD, &q2), 0);
    ASSERT_EQ(q2, 0);

    free(blob);
    harness_stop(&h);
    tcp_sink_close(&sink);
}

/* Egress EOF becomes a bare H3 FIN (send_body(NULL, 0, 1)), not silence or a
 * stream reset. The sink closes right after echoing. */
TEST(mqvpn_tcp_egress_eof_becomes_h3_fin)
{
    tcp_sink_t sink;
    ASSERT_EQ(tcp_sink_open(&sink, /*echo=*/1), 0);
    sink.close_after_first_echo = 1;

    char path[64];
    snprintf(path, sizeof(path), "/.well-known/mqvpn/tcp/127.0.0.1/%d/", sink.port);

    harness_t h;
    ASSERT_EQ(harness_start(&h, "mqvpn-tcp", 9, /*auto_open=*/0, harness_cfg_allow_127),
              0);
    h.probe.path = path;
    h.probe.raw_capture = 1;

    harness_pump(&h, &h.probe.handshake_done, 10000);
    ASSERT_EQ(h.probe.handshake_done, 1);
    ASSERT_EQ(probe_open_request_with_body(&h.probe), 0);

    harness_pump_with_sink(&h, &sink, &h.probe.response_done, 10000);
    ASSERT_EQ(h.probe.response_done, 1);
    ASSERT_STREQ(h.probe.status, "200");

    const char *msg = "goodbye";
    size_t msg_len = strlen(msg);
    ASSERT_EQ(probe_send_body_retry(&h, &h.probe, (const uint8_t *)msg, msg_len, 500), 0);

    int fin_seen = 0;
    for (int i = 0; i < 500 && !fin_seen; i++) {
        int never = 0;
        harness_pump_with_sink(&h, &sink, &never, 20);
        fin_seen = h.probe.raw_recv_fin;
    }
    ASSERT_EQ(fin_seen, 1);
    /* The echoed bytes arrived before the FIN. */
    ASSERT_EQ(h.probe.raw_recv_len, msg_len);
    ASSERT_EQ(memcmp(h.probe.raw_recv_buf, msg, msg_len), 0);

    harness_stop(&h);
    tcp_sink_close(&sink);
    free(h.probe.raw_recv_buf);
}

/* The probe's H3 fin becomes shutdown(fd, SHUT_WR): the sink sees EOF only
 * after every byte, and the echo direction is unaffected. */
TEST(mqvpn_tcp_h3_fin_becomes_shut_wr)
{
    tcp_sink_t sink;
    ASSERT_EQ(tcp_sink_open(&sink, /*echo=*/1), 0);

    char path[64];
    snprintf(path, sizeof(path), "/.well-known/mqvpn/tcp/127.0.0.1/%d/", sink.port);

    harness_t h;
    ASSERT_EQ(harness_start(&h, "mqvpn-tcp", 9, /*auto_open=*/0, harness_cfg_allow_127),
              0);
    h.probe.path = path;
    h.probe.raw_capture = 1;

    harness_pump(&h, &h.probe.handshake_done, 10000);
    ASSERT_EQ(h.probe.handshake_done, 1);
    ASSERT_EQ(probe_open_request_with_body(&h.probe), 0);

    harness_pump_with_sink(&h, &sink, &h.probe.response_done, 10000);
    ASSERT_EQ(h.probe.response_done, 1);
    ASSERT_STREQ(h.probe.status, "200");

    const char *msg = "half close me";
    size_t msg_len = strlen(msg);
    ASSERT_EQ(probe_send_body_retry(&h, &h.probe, (const uint8_t *)msg, msg_len, 500), 0);

    /* Echo completes before the fin. */
    int got_echo = 0;
    for (int i = 0; i < 500 && !got_echo; i++) {
        int never = 0;
        harness_pump_with_sink(&h, &sink, &never, 20);
        got_echo = h.probe.raw_recv_len >= msg_len;
    }
    ASSERT_EQ(got_echo, 1);

    ASSERT_EQ(probe_send_fin_retry(&h, &h.probe, 500), 0);

    int eof_seen = 0;
    for (int i = 0; i < 500 && !eof_seen; i++) {
        tcp_sink_pump(&sink);
        int never = 0;
        harness_pump(&h, &never, 20);
        eof_seen = sink.eof_seen;
    }
    ASSERT_EQ(eof_seen, 1);
    /* Not truncated: the sink saw every byte before EOF. */
    ASSERT_EQ((size_t)sink.echoed_bytes, msg_len);

    harness_stop(&h);
    tcp_sink_close(&sink);
    free(h.probe.raw_recv_buf);
}

/* Standalone XQC_REQ_NOTIFY_READ_EMPTY_FIN must reach cb_request_read's
 * connect-tcp dispatch, or shutdown(fd, SHUT_WR) never happens and the sink
 * waits forever. A fin-only send_body(NULL, 0, 1) still sends a 2-byte DATA
 * frame header and arrives as READ_BODY; only xqc_h3_request_finish sends a
 * bare QUIC fin with no H3 framing, which is what triggers READ_EMPTY_FIN.
 * mqvpn itself always uses send_body(NULL, 0, 1); Test 4 of
 * tests/test_e2e_hybrid_h2.sh covers that shape end to end. */
static int
probe_send_finish_retry(harness_t *h, probe_conn_t *p, int iter_budget)
{
    for (int i = 0; i < iter_budget; i++) {
        ssize_t sent = xqc_h3_request_finish(p->req);
        if (sent >= 0) return 0;
        if (sent != -XQC_EAGAIN) return -1;
        int never = 0;
        harness_pump(h, &never, 20);
    }
    return -1;
}

TEST(mqvpn_tcp_bodiless_fin_becomes_shut_wr)
{
    tcp_sink_t sink;
    /* echo=1: tcp_sink_pump notes EOF only in echo mode. */
    ASSERT_EQ(tcp_sink_open(&sink, /*echo=*/1), 0);

    char path[64];
    snprintf(path, sizeof(path), "/.well-known/mqvpn/tcp/127.0.0.1/%d/", sink.port);

    harness_t h;
    ASSERT_EQ(harness_start(&h, "mqvpn-tcp", 9, /*auto_open=*/0, harness_cfg_allow_127),
              0);
    h.probe.path = path;

    harness_pump(&h, &h.probe.handshake_done, 10000);
    ASSERT_EQ(h.probe.handshake_done, 1);
    ASSERT_EQ(probe_open_request_with_body(&h.probe), 0);

    harness_pump_with_sink(&h, &sink, &h.probe.response_done, 10000);
    ASSERT_EQ(h.probe.response_done, 1);
    ASSERT_STREQ(h.probe.status, "200");

    /* The bare finish is the stream's whole body. */
    ASSERT_EQ(probe_send_finish_retry(&h, &h.probe, 500), 0);

    int eof_seen = 0;
    for (int i = 0; i < 500 && !eof_seen; i++) {
        tcp_sink_pump(&sink);
        int never = 0;
        harness_pump(&h, &never, 20);
        eof_seen = sink.eof_seen;
    }
    ASSERT_EQ(eof_seen, 1);
    ASSERT_EQ((size_t)sink.echoed_bytes, 0); /* nothing was ever sent */

    harness_stop(&h);
    tcp_sink_close(&sink);
    free(h.probe.raw_recv_buf);
}

/* The egress socket the server opened for the (single) flow, or NULL. */
static const harness_egress_fd_t *
bp_egress_slot(const harness_t *h)
{
    for (int i = 0; i < HARNESS_MAX_EGRESS_FDS; i++)
        if (h->egress_fds[i].active) return &h->egress_fds[i];
    return NULL;
}

/* One slice of the loop every wait below runs: sink accept tick, then pump. */
static void
bp_pump(harness_t *h, tcp_sink_t *sink, int ms)
{
    tcp_sink_pump(sink);
    int never = 0;
    harness_pump(h, &never, ms);
}

/* Downlink backpressure and deferred shutdown. The sink never reads and both
 * socket buffers are 16 KiB, so 2 MiB makes send() hit EWOULDBLOCK in
 * svr_tcp_egress_drain_body and the flow pauses (want_write). The 2 MiB fits
 * the stream window, so the FIN arrives while paused. When the sink drains,
 * every byte must arrive in order before the SHUT_WR. */
TEST(mqvpn_tcp_downlink_backpressure_pause_resume)
{
    tcp_sink_t sink;
    ASSERT_EQ(tcp_sink_open(&sink, /*echo=*/0), 0); /* never reads */
    /* Inherited by the accepted socket, so set before the server connects. */
    int small_buf = 16 * 1024;
    ASSERT_EQ(
        setsockopt(sink.listen_fd, SOL_SOCKET, SO_RCVBUF, &small_buf, sizeof(small_buf)),
        0);

    char path[64];
    snprintf(path, sizeof(path), "/.well-known/mqvpn/tcp/127.0.0.1/%d/", sink.port);

    harness_t h;
    ASSERT_EQ(harness_start(&h, "mqvpn-tcp", 9, /*auto_open=*/0, harness_cfg_allow_127),
              0);
    h.probe.path = path;
    h.probe.raw_capture = 1;

    harness_pump(&h, &h.probe.handshake_done, 10000);
    ASSERT_EQ(h.probe.handshake_done, 1);
    ASSERT_EQ(probe_open_request_with_body(&h.probe), 0);

    harness_pump_with_sink(&h, &sink, &h.probe.response_done, 10000);
    ASSERT_EQ(h.probe.response_done, 1);
    ASSERT_STREQ(h.probe.status, "200");

    const harness_egress_fd_t *slot = bp_egress_slot(&h);
    ASSERT_EQ(slot != NULL, 1);
    ASSERT_EQ(setsockopt(slot->fd, SOL_SOCKET, SO_SNDBUF, &small_buf, sizeof(small_buf)),
              0);

    size_t payload_len = 2 * 1024 * 1024;
    uint8_t *payload = malloc(payload_len);
    ASSERT_EQ(payload != NULL, 1);
    for (size_t i = 0; i < payload_len; i++)
        payload[i] = (uint8_t)(i & 0xFF);

    /* Send everything; many 20 ms slices may pass while the flow is paused. */
    int sent_ok = 0;
    {
        size_t off = 0;
        for (int i = 0; i < 5000 && off < payload_len; i++) {
            while (off < payload_len) {
                ssize_t sent = xqc_h3_request_send_body(
                    h.probe.req, (unsigned char *)(payload + off), payload_len - off, 0);
                if (sent == -XQC_EAGAIN) break;
                ASSERT_EQ(sent > 0, 1);
                off += (size_t)sent;
            }
            if (off >= payload_len) break;
            tcp_sink_pump(&sink);
            int never = 0;
            harness_pump(&h, &never, 20);
        }
        sent_ok = (off == payload_len);
    }
    ASSERT_EQ(sent_ok, 1);

    /* The flow must really be paused (send() hit EWOULDBLOCK), with the sink
     * not yet reading: a bounded wait for the want_write interest. */
    for (int i = 0; i < 500 && !slot->want_write; i++)
        bp_pump(&h, &sink, 20);
    ASSERT_EQ(slot->want_write, 1);

    /* Fin while the flow is paused — the point of this test. */
    ASSERT_EQ(probe_send_fin_retry(&h, &h.probe, 500), 0);

    /* Drain the sink until every byte arrived (or the budget runs out). */
    uint8_t *received = malloc(payload_len);
    ASSERT_EQ(received != NULL, 1);
    size_t received_len = 0;
    for (int i = 0; i < 10000 && received_len < payload_len; i++) {
        tcp_sink_pump(&sink); /* no-op past accept in sink mode */
        if (sink.conn_fd >= 0) {
            uint8_t buf[65536];
            ssize_t n;
            while ((n = recv(sink.conn_fd, buf, sizeof(buf), MSG_DONTWAIT)) > 0) {
                if (received_len + (size_t)n <= payload_len) {
                    memcpy(received + received_len, buf, (size_t)n);
                }
                received_len += (size_t)n;
            }
        }
        int never = 0;
        harness_pump(&h, &never, 5);
    }

    ASSERT_EQ(received_len, payload_len);
    ASSERT_EQ(memcmp(received, payload, payload_len), 0);

    /* The deferred SHUT_WR lands after the last byte; otherwise the flow
     * would stay half-open with every byte count above still passing. */
    int shutdown_seen = 0;
    for (int i = 0; i < 500 && !shutdown_seen; i++) {
        if (sink.conn_fd >= 0) {
            uint8_t buf[4096];
            ssize_t n = recv(sink.conn_fd, buf, sizeof(buf), MSG_DONTWAIT);
            if (n == 0) shutdown_seen = 1;
        }
        if (!shutdown_seen) {
            int never = 0;
            harness_pump(&h, &never, 20);
        }
    }
    ASSERT_EQ(shutdown_seen, 1);

    harness_stop(&h);
    tcp_sink_close(&sink);
    free(payload);
    free(received);
    free(h.probe.raw_recv_buf);
}

/* Test 4b: a paused flow pushes back on the client instead of buffering.
 * The sink never reads, so the egress socket fills and the flow pauses
 * (stops calling recv_body). The server sets xquic's
 * max_body_buf_per_stream (MQVPN_STREAM_BODY_BUF_BYTES), so the paused
 * request stops being read past it: the rest stays in the QUIC stream receive
 * buffer, no flow-control credit goes back, and the probe's own sends stall.
 * Without the mark, xquic kept reading into the request's body buffer and
 * returning credit, so the probe could push all 48 MiB (and server memory
 * grew with it). Once the sink drains, the flow resumes, the server reads
 * again, and the whole payload arrives byte-identical, then the SHUT_WR. */
TEST(mqvpn_tcp_paused_flow_backpressures_client)
{
    tcp_sink_t sink;
    ASSERT_EQ(tcp_sink_open(&sink, /*echo=*/0), 0); /* never reads */

    char path[64];
    snprintf(path, sizeof(path), "/.well-known/mqvpn/tcp/127.0.0.1/%d/", sink.port);

    harness_t h;
    ASSERT_EQ(harness_start(&h, "mqvpn-tcp", 9, /*auto_open=*/0, harness_cfg_allow_127),
              0);
    h.probe.path = path;
    h.probe.raw_capture = 1;

    harness_pump(&h, &h.probe.handshake_done, 10000);
    ASSERT_EQ(h.probe.handshake_done, 1);
    ASSERT_EQ(probe_open_request_with_body(&h.probe), 0);
    harness_pump_with_sink(&h, &sink, &h.probe.response_done, 10000);
    ASSERT_EQ(h.probe.response_done, 1);
    ASSERT_STREQ(h.probe.status, "200");

    /* Far more than the kernel socket buffers, the stash, the mark and the
     * QUIC stream window together can absorb. */
    const size_t payload_len = 48u * 1024u * 1024u;
    uint8_t *payload = malloc(payload_len);
    ASSERT_EQ(payload != NULL, 1);
    for (size_t i = 0; i < payload_len; i++)
        payload[i] = (uint8_t)((i * 31u + (i >> 16)) & 0xFF);

    /* Phase 1: send until the probe has made no progress for 50 consecutive
     * pump slices and 1 s of real time, with the sink still not reading. The
     * heap is sampled once the stall has lasted 10 slices and 200 ms of real
     * time, so bytes already in flight have landed: on a loaded runner
     * harness_pump's budget can run ahead of real time (see
     * idle-timeout-evicts). */
    size_t off = 0;
    int idle_slices = 0;
    uint64_t stall_start_us = 0;
    long long heap_at_stall = -1;
    int heap_sampled = 0;
    for (int i = 0; i < 3000 && off < payload_len &&
                    (idle_slices < 50 || test_now_us() - stall_start_us < 1000000ull);
         i++) {
        size_t before = off;
        while (off < payload_len) {
            ssize_t sent = xqc_h3_request_send_body(
                h.probe.req, (unsigned char *)(payload + off), payload_len - off, 0);
            if (sent == -XQC_EAGAIN) break;
            ASSERT_EQ(sent > 0, 1);
            off += (size_t)sent;
        }
        if (off != before) {
            idle_slices = 0;
            heap_sampled = 0;
        } else if (idle_slices++ == 0) {
            stall_start_us = test_now_us();
        }
        if (!heap_sampled && idle_slices >= 10 &&
            test_now_us() - stall_start_us >= 200000ull) {
            heap_at_stall = test_heap_in_use();
            heap_sampled = 1;
        }
        tcp_sink_pump(&sink);
        int never = 0;
        harness_pump(&h, &never, 20);
    }
    /* THE ASSERTION: the client was flow-controlled well short of the
     * payload, and stayed stalled while the target was not reading. */
    if (off >= payload_len || idle_slices < 50) {
        printf("FAIL\n    %s:%d: probe pushed %zu of %zu bytes into a paused flow "
               "(stalled slices: %d) — no backpressure\n",
               __FILE__, __LINE__, off, payload_len, idle_slices);
        exit(1);
    }
    /* Nothing kept piling up on the server while stalled. */
    long long heap_end = test_heap_in_use();
    if (heap_at_stall >= 0 && heap_end - heap_at_stall > (1 << 20)) {
        printf("FAIL\n    %s:%d: heap grew by %lld bytes while the flow was paused\n",
               __FILE__, __LINE__, heap_end - heap_at_stall);
        exit(1);
    }
    printf("[stalled after %zu bytes] ", off);

    /* Phase 2: drain the sink while sending the rest and the fin. */
    uint8_t *received = malloc(payload_len);
    ASSERT_EQ(received != NULL, 1);
    size_t received_len = 0;
    int fin_sent = 0;
    for (int i = 0; i < 20000 && received_len < payload_len; i++) {
        while (off < payload_len) {
            ssize_t sent = xqc_h3_request_send_body(
                h.probe.req, (unsigned char *)(payload + off), payload_len - off, 0);
            if (sent == -XQC_EAGAIN) break;
            ASSERT_EQ(sent > 0, 1);
            off += (size_t)sent;
        }
        if (off == payload_len && !fin_sent) {
            ssize_t sent = xqc_h3_request_send_body(h.probe.req, NULL, 0, 1);
            if (sent >= 0)
                fin_sent = 1;
            else
                ASSERT_EQ(sent, -XQC_EAGAIN);
        }
        tcp_sink_pump(&sink);
        if (sink.conn_fd >= 0) {
            uint8_t buf[65536];
            ssize_t n;
            while ((n = recv(sink.conn_fd, buf, sizeof(buf), MSG_DONTWAIT)) > 0) {
                if (received_len + (size_t)n <= payload_len)
                    memcpy(received + received_len, buf, (size_t)n);
                received_len += (size_t)n;
            }
        }
        int never = 0;
        harness_pump(&h, &never, 2);
    }
    ASSERT_EQ(fin_sent, 1);
    ASSERT_EQ(received_len, payload_len);
    ASSERT_EQ(memcmp(received, payload, payload_len), 0);

    int shutdown_seen = 0;
    for (int i = 0; i < 500 && !shutdown_seen; i++) {
        uint8_t buf[4096];
        ssize_t n = recv(sink.conn_fd, buf, sizeof(buf), MSG_DONTWAIT);
        if (n == 0) shutdown_seen = 1;
        if (!shutdown_seen) {
            int never = 0;
            harness_pump(&h, &never, 20);
        }
    }
    ASSERT_EQ(shutdown_seen, 1);

    harness_stop(&h);
    tcp_sink_close(&sink);
    free(payload);
    free(received);
    free(h.probe.raw_recv_buf);
}

/* 1 if any egress fd the server registered currently asks for writable
 * events — tcp_egress.c only does that for a downlink-paused ACTIVE flow
 * (svr_tcp_egress_update_fd_interest), so this is the harness-visible
 * "the relay hit send() backpressure" signal. */
static int
harness_egress_wants_write(const harness_t *h)
{
    for (int i = 0; i < HARNESS_MAX_EGRESS_FDS; i++)
        if (h->egress_fds[i].active && h->egress_fds[i].want_write) return 1;
    return 0;
}

/* A downlink-paused flow keeps want_write armed, and a reset socket is
 * writable forever: unless the relay error drops fd interest, every reactor
 * pass re-runs send() -> EPIPE -> on_relay_error until the H3 close notify
 * arrives (a client round trip; never here, the probe is frozen). The flow
 * must be dispatched exactly once after the RST. */
TEST(mqvpn_tcp_relay_error_stops_fd_dispatch)
{
    tcp_sink_t sink;
    ASSERT_EQ(tcp_sink_open(&sink, /*echo=*/0), 0); /* never reads */
    /* Small receive buffer (inherited on accept, so set before the
     * connect): the server's send() blocks after a few KiB. */
    int rcvbuf = 4096;
    ASSERT_EQ(setsockopt(sink.listen_fd, SOL_SOCKET, SO_RCVBUF, &rcvbuf, sizeof(rcvbuf)),
              0);

    char path[64];
    snprintf(path, sizeof(path), "/.well-known/mqvpn/tcp/127.0.0.1/%d/", sink.port);

    harness_t h;
    ASSERT_EQ(harness_start(&h, "mqvpn-tcp", 9, /*auto_open=*/0, harness_cfg_allow_127),
              0);
    h.probe.path = path;
    h.probe.raw_capture = 1;

    harness_pump(&h, &h.probe.handshake_done, 10000);
    ASSERT_EQ(h.probe.handshake_done, 1);
    ASSERT_EQ(probe_open_request_with_body(&h.probe), 0);
    harness_pump_with_sink(&h, &sink, &h.probe.response_done, 10000);
    ASSERT_EQ(h.probe.response_done, 1);
    ASSERT_STREQ(h.probe.status, "200");
    ASSERT_EQ(sink.conn_fd >= 0, 1);

    /* Upload until the server's send() blocks and sets want_write. */
    uint8_t chunk[16384];
    memset(chunk, 0xA5, sizeof(chunk));
    for (int i = 0; i < 2000 && !harness_egress_wants_write(&h); i++) {
        ssize_t sent = xqc_h3_request_send_body(h.probe.req, chunk, sizeof(chunk), 0);
        ASSERT_EQ(sent > 0 || sent == -XQC_EAGAIN, 1);
        int never = 0;
        harness_pump(&h, &never, 20);
    }
    ASSERT_EQ(harness_egress_wants_write(&h), 1);

    /* RST the egress socket (SO_LINGER 0). Freeze the probe first so the
     * close notify cannot rescue the flow. */
    h.freeze_probe = 1;
    struct linger lg = {.l_onoff = 1, .l_linger = 0};
    ASSERT_EQ(setsockopt(sink.conn_fd, SOL_SOCKET, SO_LINGER, &lg, sizeof(lg)), 0);
    close(sink.conn_fd);
    sink.conn_fd = -1;

    h.egress_dispatches = 0;
    for (int i = 0; i < 50; i++) {
        int never = 0;
        harness_pump(&h, &never, 1);
    }
    ASSERT_EQ(h.egress_dispatches, 1);

    h.freeze_probe = 0;
    harness_stop(&h);
    tcp_sink_close(&sink);
    free(h.probe.raw_recv_buf);
}

/* Upload backlog cap. send_body frames data as far as flow control allows
 * (16 MiB stock windows), so without a cap that much can sit unsent and a
 * speedtest peer can give up on the connection. With no harness_pump after
 * the 200, no ACK arrives: the probe sends one initial window (32 packets
 * under BBR2) and the rest of what send_body accepts is unsent backlog,
 * which must stop at MQVPN_STREAM_UNSENT_PACKETS packets. */
TEST(mqvpn_tcp_uplink_backlog_stops_at_unsent_cap)
{
    tcp_sink_t sink;
    ASSERT_EQ(tcp_sink_open(&sink, /*echo=*/0), 0);

    char path[64];
    snprintf(path, sizeof(path), "/.well-known/mqvpn/tcp/127.0.0.1/%d/", sink.port);

    harness_t h;
    ASSERT_EQ(harness_start(&h, "mqvpn-tcp", 9, /*auto_open=*/0, harness_cfg_allow_127),
              0);
    h.probe.path = path;
    h.probe.raw_capture = 1;

    harness_pump(&h, &h.probe.handshake_done, 10000);
    ASSERT_EQ(h.probe.handshake_done, 1);
    ASSERT_EQ(probe_open_request_with_body(&h.probe), 0);
    harness_pump_with_sink(&h, &sink, &h.probe.response_done, 10000);
    ASSERT_EQ(h.probe.response_done, 1);
    ASSERT_STREQ(h.probe.status, "200");

    /* No harness_pump from here on. The 24 MiB stop is above the stock
     * stream window, so an uncapped stream ends the loop instead of hanging
     * the test. */
    static uint8_t chunk[65536];
    memset(chunk, 0xA5, sizeof(chunk));
    size_t accepted = 0;
    while (accepted < 24u * 1024 * 1024) {
        ssize_t sent = xqc_h3_request_send_body(h.probe.req, chunk, sizeof(chunk), 0);
        if (sent == -XQC_EAGAIN) break;
        ASSERT_EQ(sent > 0, 1);
        accepted += (size_t)sent;
    }
    /* The cap plus two initial windows: room for the packets already sent
     * and for any cwnd growth from handshake ACKs. */
    const size_t cap_bytes = (size_t)MQVPN_STREAM_UNSENT_PACKETS * MQVPN_MAX_PKT_OUT_SIZE;
    const size_t bound = cap_bytes + 64u * MQVPN_MAX_PKT_OUT_SIZE;
    size_t over_bound = accepted > bound ? accepted : 0;
    ASSERT_EQ(over_bound, 0); /* on failure, prints what was accepted */
    /* ...and it is the cap that stopped it, not something smaller. */
    ASSERT_EQ(accepted > cap_bytes / 2, 1);

    harness_stop(&h);
    tcp_sink_close(&sink);
    free(h.probe.raw_recv_buf);
}

/* The probe resets its request mid-relay: the server tears the flow down
 * once (a double destroy shows under ASan) and closes the egress socket,
 * which the sink sees as EOF. */
TEST(mqvpn_tcp_closing_notify_idempotent)
{
    tcp_sink_t sink;
    ASSERT_EQ(tcp_sink_open(&sink, /*echo=*/1), 0);

    char path[64];
    snprintf(path, sizeof(path), "/.well-known/mqvpn/tcp/127.0.0.1/%d/", sink.port);

    harness_t h;
    ASSERT_EQ(harness_start(&h, "mqvpn-tcp", 9, /*auto_open=*/0, harness_cfg_allow_127),
              0);
    h.probe.path = path;
    h.probe.raw_capture = 1;

    harness_pump(&h, &h.probe.handshake_done, 10000);
    ASSERT_EQ(h.probe.handshake_done, 1);
    ASSERT_EQ(probe_open_request_with_body(&h.probe), 0);

    harness_pump_with_sink(&h, &sink, &h.probe.response_done, 10000);
    ASSERT_EQ(h.probe.response_done, 1);
    ASSERT_STREQ(h.probe.status, "200");

    ASSERT_EQ(xqc_h3_request_close(h.probe.req), 0);

    int gone = 0;
    for (int i = 0; i < 500 && !gone; i++) {
        tcp_sink_pump(&sink);
        int never = 0;
        harness_pump(&h, &never, 20);
        gone = sink.eof_seen;
    }
    ASSERT_EQ(gone, 1);

    harness_stop(&h);
    tcp_sink_close(&sink);
    free(h.probe.raw_recv_buf);
}

/* ── ACTIVE-flow idle timeout eviction ──
 *
 * TcpIdleTimeoutSec=1. After a roundtrip (idle clock counts from the last
 * byte moved) the flow goes quiet; svr_tcp_egress_tick must close the H3
 * stream (no 5xx after a 200) and the egress socket (sink EOF). */
TEST(mqvpn_tcp_active_idle_timeout_evicts)
{
    tcp_sink_t sink;
    ASSERT_EQ(tcp_sink_open(&sink, /*echo=*/1), 0);

    char path[64];
    snprintf(path, sizeof(path), "/.well-known/mqvpn/tcp/127.0.0.1/%d/", sink.port);

    harness_t h;
    ASSERT_EQ(harness_start(&h, "mqvpn-tcp", 9, /*auto_open=*/0,
                            harness_cfg_allow_127_idle_timeout_1),
              0);
    h.probe.path = path;
    h.probe.raw_capture = 1;

    harness_pump(&h, &h.probe.handshake_done, 10000);
    ASSERT_EQ(h.probe.handshake_done, 1);
    ASSERT_EQ(probe_open_request_with_body(&h.probe), 0);

    harness_pump_with_sink(&h, &sink, &h.probe.response_done, 10000);
    ASSERT_EQ(h.probe.response_done, 1);
    ASSERT_STREQ(h.probe.status, "200");

    const char *msg = "still alive";
    size_t msg_len = strlen(msg);
    ASSERT_EQ(probe_send_body_retry(&h, &h.probe, (const uint8_t *)msg, msg_len, 500), 0);
    int got_echo = 0;
    for (int i = 0; i < 500 && !got_echo; i++) {
        int never = 0;
        harness_pump_with_sink(&h, &sink, &never, 20);
        got_echo = h.probe.raw_recv_len >= msg_len;
    }
    ASSERT_EQ(got_echo, 1);

    /* Wait in wall-clock time (4 s cap): the sweep runs on svr_now_us, and
     * harness_pump's budget counts intended poll timeouts, which can run
     * ahead of real time when poll returns early. */
    int evicted = 0;
    uint64_t wait_start_us = test_now_us();
    while (!evicted && test_now_us() - wait_start_us < 4000000ull) {
        tcp_sink_pump(&sink);
        int never = 0;
        harness_pump(&h, &never, 20);
        evicted = h.probe.request_closed && sink.eof_seen;
    }
    ASSERT_EQ(h.probe.request_closed, 1);
    ASSERT_EQ(sink.eof_seen, 1);

    /* The evicted flow released its counters: a new request succeeds. */
    tcp_sink_t sink2;
    ASSERT_EQ(tcp_sink_open(&sink2, /*echo=*/1), 0);
    char path2[64];
    snprintf(path2, sizeof(path2), "/.well-known/mqvpn/tcp/127.0.0.1/%d/", sink2.port);
    h.probe.path = path2;
    h.probe.response_done = 0;
    h.probe.status[0] = '\0';
    ASSERT_EQ(probe_open_request_with_body(&h.probe), 0);
    harness_pump_with_sink(&h, &sink2, &h.probe.response_done, 10000);
    ASSERT_EQ(h.probe.response_done, 1);
    ASSERT_STREQ(h.probe.status, "200");

    harness_stop(&h);
    tcp_sink_close(&sink);
    tcp_sink_close(&sink2);
    free(h.probe.raw_recv_buf);
}

/* Two flows on one connection with aligned idle clocks, so one sweep
 * usually evicts both. The flow list head-inserts, so the walk evicts flow 2
 * with flow 1 as a live successor: the save-next case in
 * svr_tcp_egress_tick (on_idle_evict's close can free the flow mid-walk).
 * Both streams and sockets close, and the connection still serves a new
 * request. ASan covers use-after-free and double free. */
TEST(mqvpn_tcp_two_flow_same_conn_idle_eviction)
{
    tcp_sink_t sink1, sink2;
    ASSERT_EQ(tcp_sink_open(&sink1, /*echo=*/1), 0);
    ASSERT_EQ(tcp_sink_open(&sink2, /*echo=*/1), 0);

    char path1[64], path2[64];
    snprintf(path1, sizeof(path1), "/.well-known/mqvpn/tcp/127.0.0.1/%d/", sink1.port);
    snprintf(path2, sizeof(path2), "/.well-known/mqvpn/tcp/127.0.0.1/%d/", sink2.port);

    harness_t h;
    ASSERT_EQ(harness_start(&h, "mqvpn-tcp", 9, /*auto_open=*/0,
                            harness_cfg_allow_127_idle_timeout_1),
              0);
    h.probe.path = path1;

    harness_pump(&h, &h.probe.handshake_done, 10000);
    ASSERT_EQ(h.probe.handshake_done, 1);

    /* Flow 1 is h.probe; flow 2 a second probe_conn_t on the same
     * connection, as in the global-cap test. */
    h.probe.raw_capture = 1; /* echoed bytes below bypass the capsule decoder */
    ASSERT_EQ(probe_open_request_with_body(&h.probe), 0);
    harness_pump_with_sink(&h, &sink1, &h.probe.response_done, 10000);
    ASSERT_EQ(h.probe.response_done, 1);
    ASSERT_STREQ(h.probe.status, "200");

    probe_conn_t second;
    memset(&second, 0, sizeof(second));
    second.engine = h.probe.engine;
    memcpy(&second.cid, &h.probe.cid, sizeof(second.cid));
    second.protocol = h.probe.protocol;
    second.protocol_len = h.probe.protocol_len;
    snprintf(second.authority, sizeof(second.authority), "%s", h.probe.authority);
    second.path = path2;
    second.raw_capture = 1;
    ASSERT_EQ(probe_open_request_with_body(&second), 0);
    harness_pump_with_sink(&h, &sink2, &second.response_done, 10000);
    ASSERT_EQ(second.response_done, 1);
    ASSERT_STREQ(second.status, "200");

    /* Align the idle clocks: one byte on each flow with no pump between, so
     * both are relayed in the same engine pass. */
    ASSERT_EQ(xqc_h3_request_send_body(h.probe.req, (unsigned char *)"x", 1, 0), 1);
    ASSERT_EQ(xqc_h3_request_send_body(second.req, (unsigned char *)"y", 1, 0), 1);
    {
        int both_echoed = 0;
        for (int i = 0; i < 500 && !both_echoed; i++) {
            tcp_sink_pump(&sink1);
            tcp_sink_pump(&sink2);
            int never = 0;
            harness_pump(&h, &never, 20);
            both_echoed = sink1.echoed_bytes >= 1 && sink2.echoed_bytes >= 1;
        }
        ASSERT_EQ(both_echoed, 1); /* both flows refreshed, now aligned */
    }

    /* Quiet now. Wall-clock wait, as in active_idle_timeout_evicts. */
    int all_gone = 0;
    uint64_t wait_start_us = test_now_us();
    while (!all_gone && test_now_us() - wait_start_us < 4000000ull) {
        tcp_sink_pump(&sink1);
        tcp_sink_pump(&sink2);
        int never = 0;
        harness_pump(&h, &never, 20);
        all_gone = h.probe.request_closed && second.request_closed && sink1.eof_seen &&
                   sink2.eof_seen;
    }
    ASSERT_EQ(h.probe.request_closed, 1);
    ASSERT_EQ(second.request_closed, 1);
    ASSERT_EQ(sink1.eof_seen, 1);
    ASSERT_EQ(sink2.eof_seen, 1);

    /* The connection survives the double eviction. */
    tcp_sink_t sink3;
    ASSERT_EQ(tcp_sink_open(&sink3, /*echo=*/1), 0);
    char path3[64];
    snprintf(path3, sizeof(path3), "/.well-known/mqvpn/tcp/127.0.0.1/%d/", sink3.port);
    h.probe.path = path3;
    h.probe.response_done = 0;
    h.probe.status[0] = '\0';
    h.probe.request_closed = 0;
    ASSERT_EQ(probe_open_request_with_body(&h.probe), 0);
    harness_pump_with_sink(&h, &sink3, &h.probe.response_done, 10000);
    ASSERT_EQ(h.probe.response_done, 1);
    ASSERT_STREQ(h.probe.status, "200");

    harness_stop(&h);
    tcp_sink_close(&sink1);
    tcp_sink_close(&sink2);
    tcp_sink_close(&sink3);
    free(h.probe.raw_recv_buf);
    free(second.raw_recv_buf);
}

/* ── parked-flow eviction ──
 *
 * A flow parked by uplink backpressure (uplink_withheld: the client's window
 * is full and it never reads) has want_read dropped and no way to recover;
 * the idle sweep is its only collector (last_activity_us is not refreshed
 * without traffic). The probe sets a per-stream receive rate (small window)
 * and never reads; the sink floods until send_body returns -XQC_EAGAIN and
 * the flow parks. */
TEST(mqvpn_tcp_parked_flow_idle_eviction)
{
    tcp_sink_t sink;
    ASSERT_EQ(tcp_sink_open(&sink, /*echo=*/0), 0); /* we drive sends manually below */

    harness_t h;
    harness_probe_opts_t opts = {.recv_rate_bytes_per_sec = 125000000};
    ASSERT_EQ(harness_start_opts(&h, "mqvpn-tcp", 9, /*auto_open=*/0,
                                 harness_cfg_allow_127_idle_timeout_1, &opts),
              0);

    harness_pump(&h, &h.probe.handshake_done, 10000);
    ASSERT_EQ(h.probe.handshake_done, 1);

    probe_req_t r;
    ASSERT_EQ(probe_open_tcp_request(&h, &r, (uint16_t)sink.port), 0);
    r.reading = 0; /* the probe never reads the body */
    for (int i = 0; i < 500 && !r.status[0]; i++)
        bp_pump(&h, &sink, 20);
    ASSERT_STREQ(r.status, "200");
    for (int i = 0; i < 100 && sink.conn_fd < 0; i++)
        bp_pump(&h, &sink, 20);
    ASSERT_EQ(sink.conn_fd >= 0, 1);

    /* Flood from the sink's side until the relay parks the flow (read
     * interest dropped), bounded in real time. */
    const harness_egress_fd_t *slot = bp_egress_slot(&h);
    ASSERT_EQ(slot != NULL, 1);
    uint8_t junk[65536];
    memset(junk, 0x5a, sizeof(junk));
    uint64_t t0 = test_now_us();
    while (slot->want_read && test_now_us() - t0 < 5000000ull) {
        (void)send(sink.conn_fd, junk, sizeof(junk), MSG_DONTWAIT | MSG_NOSIGNAL);
        bp_pump(&h, &sink, 5);
    }
    ASSERT_EQ(slot->want_read, 0);

    /* Quiet now; wall-clock wait for the sweep. Both the egress fd and the
     * H3 stream close (a reset is not subject to the full flow control). */
    int sink_eof = 0;
    uint64_t wait_start_us = test_now_us();
    while (!(sink_eof && r.closed) && test_now_us() - wait_start_us < 4000000ull) {
        int never = 0;
        harness_pump(&h, &never, 20);
        if (!sink_eof) {
            uint8_t buf[4096];
            ssize_t n;
            while ((n = recv(sink.conn_fd, buf, sizeof(buf), MSG_DONTWAIT)) > 0) {}
            if (n == 0) sink_eof = 1;
        }
    }
    ASSERT_EQ(sink_eof, 1);
    ASSERT_EQ(r.closed, 1);

    harness_stop(&h);
    tcp_sink_close(&sink);
}

/* Uplink: the destination never reads, so the sender must stop. The bytes
 * xquic accepts are bounded by what the path can hold (stream window, the
 * H3 body buffer, one relay stash, the two socket queues); once the
 * destination reads, everything accepted arrives intact. */
TEST(mqvpn_tcp_uplink_stalled_destination_is_bounded)
{
    tcp_sink_t sink;
    ASSERT_EQ(tcp_sink_open(&sink, /*echo=*/0), 0); /* never reads */

    harness_t h;
    ASSERT_EQ(harness_start(&h, "mqvpn-tcp", 9, /*auto_open=*/0, harness_cfg_allow_127),
              0);
    harness_pump(&h, &h.probe.handshake_done, 10000);
    ASSERT_EQ(h.probe.handshake_done, 1);

    probe_req_t r;
    ASSERT_EQ(probe_open_tcp_request(&h, &r, (uint16_t)sink.port), 0);
    for (int i = 0; i < 500 && !r.status[0]; i++)
        bp_pump(&h, &sink, 20);
    ASSERT_STREQ(r.status, "200");
    for (int i = 0; i < 100 && sink.conn_fd < 0; i++)
        bp_pump(&h, &sink, 20);
    ASSERT_EQ(sink.conn_fd >= 0, 1);

    enum { CHUNK = 65536 };
    const uint64_t total = 64ull << 20;
    uint8_t chunk[CHUNK];
    uint64_t off = 0, since_pump = 0;
    uint64_t eagain_since = 0, t0 = test_now_us();
    int stalled = 0;
    /* No time limit, which a slow build would hit: the loop ends on a stall,
     * or once all of `total` is accepted, which fails the bound below. */
    while (off < total) {
        size_t n = (size_t)(total - off < CHUNK ? total - off : CHUNK);
        for (size_t i = 0; i < n; i++)
            chunk[i] = bp_pat(off + i);
        ssize_t sent = xqc_h3_request_send_body(r.req, chunk, n, 0);
        if (sent > 0) {
            off += (uint64_t)sent;
            since_pump += (uint64_t)sent;
            eagain_since = 0;
            if (since_pump >= 256 * 1024) {
                since_pump = 0;
                int never = 0;
                harness_pump(&h, &never, 1);
            }
            continue;
        }
        ASSERT_EQ(sent, -XQC_EAGAIN);
        uint64_t now = test_now_us();
        if (!eagain_since) eagain_since = now;
        if (now - eagain_since >= 2000000ull) {
            stalled = 1;
            break;
        }
        bp_pump(&h, &sink, 5);
    }

    const harness_egress_fd_t *slot = bp_egress_slot(&h);
    ASSERT_EQ(slot != NULL, 1);
    uint64_t bound = (16ull << 20) + 64 * 1024 + 4096 + 16384 +
                     (uint64_t)bp_queue_bytes(sink.conn_fd, SIOCINQ) +
                     (uint64_t)bp_queue_bytes(slot->fd, SIOCOUTQ) + (1ull << 20);
    ASSERT_EQ(off <= bound, 1);
    ASSERT_EQ(stalled, 1);

    /* The destination starts reading: everything accepted arrives, intact. */
    uint64_t got = 0;
    int bad = 0;
    uint8_t buf[65536];
    t0 = test_now_us();
    while (got < off && test_now_us() - t0 < 30000000ull) {
        ssize_t n;
        while ((n = recv(sink.conn_fd, buf, sizeof(buf), MSG_DONTWAIT)) > 0) {
            for (ssize_t i = 0; i < n; i++)
                if (buf[i] != bp_pat(got + (uint64_t)i)) bad = 1;
            got += (uint64_t)n;
        }
        bp_pump(&h, &sink, 5);
    }
    ASSERT_EQ(got, off);
    ASSERT_EQ(bad, 0);

    harness_stop(&h);
    tcp_sink_close(&sink);
}

/* Downlink: the probe stops reading, so the server must stop reading the
 * destination and the destination's send() must block. Resuming the read
 * from outside any callback must wake the engine at once and finish the
 * transfer. */
TEST(mqvpn_tcp_downlink_stalled_probe_resumes)
{
    tcp_sink_t sink;
    ASSERT_EQ(tcp_sink_open(&sink, /*echo=*/0), 0);

    harness_t h;
    ASSERT_EQ(harness_start(&h, "mqvpn-tcp", 9, /*auto_open=*/0, harness_cfg_allow_127),
              0);
    harness_pump(&h, &h.probe.handshake_done, 10000);
    ASSERT_EQ(h.probe.handshake_done, 1);

    probe_req_t r;
    ASSERT_EQ(probe_open_tcp_request(&h, &r, (uint16_t)sink.port), 0);
    r.reading = 0; /* the probe never reads the body */
    r.check_pattern = 1;
    for (int i = 0; i < 500 && !r.status[0]; i++)
        bp_pump(&h, &sink, 20);
    ASSERT_STREQ(r.status, "200");
    for (int i = 0; i < 100 && sink.conn_fd < 0; i++)
        bp_pump(&h, &sink, 20);
    ASSERT_EQ(sink.conn_fd >= 0, 1);

    const uint64_t total = 64ull << 20;
    uint64_t sent = 0;
    uint8_t chunk[65536];

    /* A sustained stall: read interest off for 500 ms straight while the
     * destination's send() is blocked. A momentarily full send queue turns
     * interest back on, often only within one pump, so a re-arm restarts the
     * 500 ms; exhausted flow-control credit leaves interest off. A slow build
     * takes long to fill the stream window, so the deadline restarts while
     * the destination's bytes go out. */
    uint64_t t0 = test_now_us(), off_since = 0, last_sent = 0;
    int stalled = 0, dst_blocked = 0, rearms = h.egress_rearms;
    while (!stalled && test_now_us() - t0 < 10000000ull) {
        dst_blocked = 0;
        while (sent < total) {
            size_t n =
                (size_t)(total - sent < sizeof(chunk) ? total - sent : sizeof(chunk));
            for (size_t i = 0; i < n; i++)
                chunk[i] = bp_pat(sent + i);
            ssize_t w = send(sink.conn_fd, chunk, n, MSG_DONTWAIT | MSG_NOSIGNAL);
            if (w > 0) {
                sent += (uint64_t)w;
                continue;
            }
            ASSERT_EQ(errno == EAGAIN || errno == EWOULDBLOCK, 1);
            dst_blocked = 1;
            break;
        }
        if (sent != last_sent) {
            last_sent = sent;
            t0 = test_now_us();
        }
        bp_pump(&h, &sink, 2);
        const harness_egress_fd_t *slot = bp_egress_slot(&h);
        if (slot && !slot->want_read && h.egress_rearms == rearms) {
            if (!off_since) off_since = test_now_us();
            if (dst_blocked && test_now_us() - off_since >= 500000ull) stalled = 1;
        } else {
            off_since = 0;
        }
        rearms = h.egress_rearms;
    }
    ASSERT_EQ(stalled, 1);
    ASSERT_EQ(r.body_rcvd, 0);
    ASSERT_EQ(harness_held_bytes(&h, &sink, (size_t)sent) > 0, 1);

    /* Resume outside any callback: the engine must ask to run right away. */
    uint64_t wakes = h.probe_wake_count;
    uint8_t buf[4096];
    unsigned char fin = 0;
    ssize_t n;
    while ((n = xqc_h3_request_recv_body(r.req, buf, sizeof(buf), &fin)) > 0) {
        for (ssize_t i = 0; i < n; i++)
            if (buf[i] != bp_pat(r.body_rcvd + (uint64_t)i)) {
                printf("FAIL\n    %s:%d: body pattern broken at %llu\n", __FILE__,
                       __LINE__, (unsigned long long)(r.body_rcvd + (uint64_t)i));
                exit(1);
            }
        r.body_rcvd += (size_t)n;
    }
    ASSERT_EQ(n, -XQC_EAGAIN);
    ASSERT_EQ(h.probe_wake_count > wakes, 1);
    ASSERT_EQ(h.probe_last_wake_us <= 1000, 1);
    r.reading = 1;

    /* Fail on a stall, not on a slow build: the deadline restarts on progress. */
    size_t last_rcvd = r.body_rcvd;
    t0 = test_now_us();
    while (r.body_rcvd < total && test_now_us() - t0 < 10000000ull) {
        if (r.body_rcvd != last_rcvd) {
            last_rcvd = r.body_rcvd;
            t0 = test_now_us();
        }
        while (sent < total) {
            size_t m =
                (size_t)(total - sent < sizeof(chunk) ? total - sent : sizeof(chunk));
            for (size_t i = 0; i < m; i++)
                chunk[i] = bp_pat(sent + i);
            ssize_t w = send(sink.conn_fd, chunk, m, MSG_DONTWAIT | MSG_NOSIGNAL);
            if (w <= 0) break;
            sent += (uint64_t)w;
        }
        bp_pump(&h, &sink, 2);
    }
    ASSERT_EQ(sent, total);
    ASSERT_EQ(r.body_rcvd, total);
    ASSERT_EQ(r.bad_pattern, 0);

    harness_stop(&h);
    tcp_sink_close(&sink);
}

/* The head-of-line tests measure time, which MSan stretches about 100x, so
 * an MSan build leaves them out. */
#define MQVPN_TEST_MSAN 0
#ifdef __has_feature /* nested: gcc 13 has no __has_feature and cannot parse it */
#  if __has_feature(memory_sanitizer)
#    undef MQVPN_TEST_MSAN
#    define MQVPN_TEST_MSAN 1
#  endif
#endif

#if !MQVPN_TEST_MSAN
/* Head-of-line blocking: with a connection receive-rate limit the connection
 * window is small, and every flow's share of it is a quarter. Flows whose
 * reader stalled must not stop a flow that keeps reading. */
#  define HOL_MAX_FLOWS 4

typedef struct {
    tcp_sink_t sink;
    probe_req_t r;
    uint64_t sent;
} hol_flow_t;

static void
hol_pump(harness_t *h, hol_flow_t *f, int nf, int ms)
{
    for (int i = 0; i < nf; i++)
        tcp_sink_pump(&f[i].sink);
    int never = 0;
    harness_pump(h, &never, ms);
}

static const harness_egress_fd_t *
hol_egress_slot(const harness_t *h, const tcp_sink_t *sink)
{
    for (int i = 0; i < HARNESS_MAX_EGRESS_FDS; i++) {
        if (!h->egress_fds[i].active) continue;
        struct sockaddr_in a;
        socklen_t al = sizeof(a);
        if (getpeername(h->egress_fds[i].fd, (struct sockaddr *)&a, &al) == 0 &&
            ntohs(a.sin_port) == sink->port)
            return &h->egress_fds[i];
    }
    return NULL;
}

/* Opens flow f[i] (a sink and a request to it) and waits until it is ACTIVE. */
static void
hol_open(harness_t *h, hol_flow_t *f, int i)
{
    hol_flow_t *x = &f[i];
    x->sent = 0;
    if (tcp_sink_open(&x->sink, /*echo=*/0) != 0 ||
        probe_open_tcp_request(h, &x->r, (uint16_t)x->sink.port) != 0) {
        printf("FAIL\n    %s:%d: cannot open flow %d\n", __FILE__, __LINE__, i + 1);
        exit(1);
    }
    for (int k = 0; k < 500 && !x->r.status[0]; k++)
        hol_pump(h, f, i + 1, 20);
    ASSERT_STREQ(x->r.status, "200");
    for (int k = 0; k < 100 && x->sink.conn_fd < 0; k++)
        hol_pump(h, f, i + 1, 20);
    ASSERT_EQ(x->sink.conn_fd >= 0, 1);
}

/* The sink offers pattern bytes up to `total`; returns once nothing more fits. */
static void
hol_sink_send(hol_flow_t *x, uint64_t total, int *blocked)
{
    uint8_t chunk[65536];
    *blocked = 0;
    while (x->sent < total) {
        size_t n =
            (size_t)(total - x->sent < sizeof(chunk) ? total - x->sent : sizeof(chunk));
        for (size_t k = 0; k < n; k++)
            chunk[k] = bp_pat(x->sent + k);
        ssize_t w = send(x->sink.conn_fd, chunk, n, MSG_DONTWAIT | MSG_NOSIGNAL);
        if (w <= 0) {
            ASSERT_EQ(errno == EAGAIN || errno == EWOULDBLOCK, 1);
            *blocked = 1;
            return;
        }
        x->sent += (uint64_t)w;
    }
}

/* Flow f[i], whose probe never reads, stalls: its egress fd keeps read
 * interest off for 500 ms straight while the sink's send() is blocked. */
static void
hol_stall(harness_t *h, hol_flow_t *f, int i)
{
    hol_flow_t *x = &f[i];
    x->r.reading = 0;
    uint64_t t0 = test_now_us(), off_since = 0;
    int stalled = 0;
    while (!stalled && test_now_us() - t0 < 10000000ull) {
        int blocked;
        hol_sink_send(x, 64ull << 20, &blocked);
        hol_pump(h, f, i + 1, 2);
        const harness_egress_fd_t *slot = hol_egress_slot(h, &x->sink);
        if (slot && !slot->want_read) {
            if (!off_since) off_since = test_now_us();
            if (blocked && test_now_us() - off_since >= 500000ull) stalled = 1;
        } else {
            off_since = 0;
        }
    }
    ASSERT_EQ(stalled, 1);
    ASSERT_EQ(x->r.body_rcvd, 0);
    ASSERT_EQ(harness_held_bytes(h, &x->sink, (size_t)x->sent) > 0, 1);
}

/* `nstall` flows stall (with s2c delay `delay_us`, lowered to `drop_to_us`
 * afterwards when non-zero); the next flow then downloads 4 MiB, intact,
 * within `limit_us`. */
static void
hol_run(int nstall, uint32_t delay_us, uint32_t drop_to_us, uint64_t limit_us)
{
    harness_probe_opts_t opts = {.recv_rate_bytes_per_sec = 125000000,
                                 .s2c_delay_us = delay_us};
    harness_t h;
    ASSERT_EQ(harness_start_opts(&h, "mqvpn-tcp", 9, /*auto_open=*/0,
                                 harness_cfg_allow_127, &opts),
              0);
    harness_pump(&h, &h.probe.handshake_done, 10000);
    ASSERT_EQ(h.probe.handshake_done, 1);

    hol_flow_t f[HOL_MAX_FLOWS];
    for (int i = 0; i < nstall; i++) {
        hol_open(&h, f, i);
        hol_stall(&h, f, i);
    }
    if (drop_to_us) {
        h.s2c_delay_us = drop_to_us;
        uint64_t t0 = test_now_us();
        while (test_now_us() - t0 < 2000000ull)
            hol_pump(&h, f, nstall, 5);
    }

    const uint64_t total = 4ull << 20;
    hol_flow_t *m = &f[nstall];
    hol_open(&h, f, nstall);
    m->r.check_pattern = 1;
    uint64_t t0 = test_now_us();
    while (m->r.body_rcvd < total && test_now_us() - t0 < limit_us) {
        int blocked;
        hol_sink_send(m, total, &blocked);
        hol_pump(&h, f, nstall + 1, 2);
    }
    ASSERT_EQ(m->r.body_rcvd, total);
    ASSERT_EQ(m->r.bad_pattern, 0);

    /* The stalled flows were held the whole time, not reset or closed. */
    for (int i = 0; i < nstall; i++) {
        ASSERT_EQ(f[i].r.closed, 0);
        ASSERT_EQ(f[i].r.body_rcvd, 0);
        const harness_egress_fd_t *slot = hol_egress_slot(&h, &f[i].sink);
        ASSERT_EQ(slot != NULL, 1);
        ASSERT_EQ(slot->want_read, 0);
    }

    harness_stop(&h);
    for (int i = 0; i <= nstall; i++)
        tcp_sink_close(&f[i].sink);
}

TEST(mqvpn_tcp_hol_one_stalled_flow)
{
    hol_run(1, 30000, 0, 5000000ull);
}

TEST(mqvpn_tcp_hol_three_stalled_flows)
{
    hol_run(3, 30000, 0, 10000000ull);
}

TEST(mqvpn_tcp_hol_rtt_drop)
{
    hol_run(1, 60000, 2000, 5000000ull);
}

#endif /* !MQVPN_TEST_MSAN */

/* ── svr_tcp_egress_errno_to_status — pure function ── */

/* Live-flow helpers for the tests below (this TU includes tcp_egress.c). */
static svr_tcp_egress_flow_t *
harness_first_flow(harness_t *h)
{
    svr_tcp_egress_srv_ctx_t ctx;
    svr_get_tcp_egress_ctx(h->svr, &ctx);
    return *ctx.flow_list_head;
}

static int
harness_global_flow_count(harness_t *h)
{
    svr_tcp_egress_srv_ctx_t ctx;
    svr_get_tcp_egress_ctx(h->svr, &ctx);
    return *ctx.global_fd_count;
}

/* Pump until the server has a flow for the probe's request (CONNECTING with
 * egress frozen). Returns it, or NULL on timeout. */
static svr_tcp_egress_flow_t *
harness_wait_flow(harness_t *h)
{
    for (int i = 0; i < 500; i++) {
        svr_tcp_egress_flow_t *ef = harness_first_flow(h);
        if (ef) return ef;
        int never = 0;
        harness_pump(h, &never, 20);
    }
    return NULL;
}

/* A request rejected at header time (here 400, malformed :path) gets no
 * flow, and its body used to be left unread: xquic's h3 layer moves every
 * DATA byte into the request's body_buf and returns the flow-control credit
 * at once, so a peer streaming into the rejected request grew server memory
 * without bound for as long as it kept the stream open. The server now
 * discards it. Observable: heap growth while 4 MiB more is streamed (after
 * a 4 MiB warm-up that settles both engines' packet pools) stays far below
 * 4 MiB. */
TEST(mqvpn_tcp_rejected_request_body_is_discarded)
{
    harness_t h;
    ASSERT_EQ(harness_start(&h, "mqvpn-tcp", 9, /*auto_open=*/0, NULL), 0);
    harness_pump(&h, &h.probe.handshake_done, 10000);
    ASSERT_EQ(h.probe.handshake_done, 1);
    ASSERT_EQ(probe_open_request_with_body(&h.probe), 0); /* "/probe" -> 400 */
    harness_pump(&h, &h.probe.response_done, 10000);
    ASSERT_EQ(h.probe.response_done, 1);
    ASSERT_STREQ(h.probe.status, "400");

    static uint8_t junk[1 << 20];
    memset(junk, 0xa5, sizeof(junk));
    for (int i = 0; i < 4; i++)
        ASSERT_EQ(probe_send_body_retry(&h, &h.probe, junk, sizeof(junk), 2000), 0);
    int never = 0;
    harness_pump(&h, &never, 300);

    /* The heap counts both engines: until the server has read and ACKed the
     * last bytes, the probe still holds them. Pump until it is back near the
     * baseline, on real time (harness_pump's budget can run ahead of it on a
     * loaded runner). xquic also never frees sent-packet buffers, so a new
     * in-flight peak raises the heap for good, but only once: measure again
     * from the new level. A server that keeps the body grows every round. */
    long long growth = 0;
    for (int round = 0; round < 3; round++) {
        long long before = test_heap_in_use();
        for (int i = 0; i < 4; i++)
            ASSERT_EQ(probe_send_body_retry(&h, &h.probe, junk, sizeof(junk), 2000), 0);
        growth = test_heap_in_use() - before;
        uint64_t settle_start_us = test_now_us();
        while (growth > (1 << 20) && test_now_us() - settle_start_us < 5000000ull) {
            harness_pump(&h, &never, 20);
            growth = test_heap_in_use() - before;
        }
        if (growth <= (1 << 20)) break;
    }
    if (growth > (1 << 20)) {
        printf("FAIL\n    %s:%d: heap grew by %lld bytes while streaming 4 MiB into "
               "a rejected request\n",
               __FILE__, __LINE__, growth);
        exit(1);
    }
    ASSERT_EQ(harness_global_flow_count(&h), 0);
    harness_stop(&h);
}

/* Body received while the flow is still CONNECTING is held by the server
 * (bounded) instead of being left in xquic, and is relayed to the target
 * first once the connect completes — byte-exact, in order. */
TEST(mqvpn_tcp_connecting_body_relayed_after_connect)
{
    tcp_sink_t sink;
    ASSERT_EQ(tcp_sink_open(&sink, /*echo=*/1), 0);
    char path[64];
    snprintf(path, sizeof(path), "/.well-known/mqvpn/tcp/127.0.0.1/%d/", sink.port);

    harness_t h;
    ASSERT_EQ(harness_start(&h, "mqvpn-tcp", 9, /*auto_open=*/0, harness_cfg_allow_127),
              0);
    h.probe.path = path;
    h.probe.raw_capture = 1;
    harness_pump(&h, &h.probe.handshake_done, 10000);
    ASSERT_EQ(h.probe.handshake_done, 1);

    h.freeze_egress = 1;
    ASSERT_EQ(probe_open_request_with_body(&h.probe), 0);
    svr_tcp_egress_flow_t *ef = harness_wait_flow(&h);
    ASSERT_EQ(ef != NULL, 1);
    if (ef->state != EGRESS_FLOW_CONNECTING) {
        /* loopback connect() completed synchronously — no CONNECTING
         * window to test on this host */
        h.freeze_egress = 0;
        harness_stop(&h);
        tcp_sink_close(&sink);
        free(h.probe.raw_recv_buf);
        return;
    }

    static uint8_t early[48 * 1024];
    for (size_t i = 0; i < sizeof(early); i++)
        early[i] = (uint8_t)(i * 7 + 3);
    ASSERT_EQ(probe_send_body_retry(&h, &h.probe, early, sizeof(early), 500), 0);
    int never = 0;
    harness_pump_with_sink(&h, &sink, &never, 200);
    ef = harness_first_flow(&h);
    ASSERT_EQ(ef != NULL, 1);
    ASSERT_EQ(ef->state, EGRESS_FLOW_CONNECTING);
    ASSERT_EQ(ef->downlink_stash_len, sizeof(early));

    h.freeze_egress = 0;
    harness_pump_with_sink(&h, &sink, &h.probe.response_done, 10000);
    ASSERT_STREQ(h.probe.status, "200");
    for (int i = 0; i < 500 && h.probe.raw_recv_len < sizeof(early); i++)
        harness_pump_with_sink(&h, &sink, &never, 20);
    ASSERT_EQ(h.probe.raw_recv_len, sizeof(early));
    ASSERT_EQ(memcmp(h.probe.raw_recv_buf, early, sizeof(early)), 0);
    /* The grown CONNECTING buffer is not kept for the flow's lifetime. */
    ef = harness_first_flow(&h);
    ASSERT_EQ(ef != NULL, 1);
    ASSERT_EQ(ef->downlink_stash_cap <= TCP_EGRESS_RELAY_CHUNK, 1);

    harness_stop(&h);
    tcp_sink_close(&sink);
    free(h.probe.raw_recv_buf);
}

/* More than TCP_EGRESS_CONNECTING_BODY_CAP of body before the connect
 * completes: the flow is reset instead of buffering without bound. */
TEST(mqvpn_tcp_connecting_body_over_cap_resets)
{
    int target_port = 0;
    int listen_fd = open_loopback_listener(&target_port);
    ASSERT_EQ(listen_fd >= 0, 1);
    char path[64];
    snprintf(path, sizeof(path), "/.well-known/mqvpn/tcp/127.0.0.1/%d/", target_port);

    harness_t h;
    ASSERT_EQ(harness_start(&h, "mqvpn-tcp", 9, /*auto_open=*/0, harness_cfg_allow_127),
              0);
    h.probe.path = path;
    harness_pump(&h, &h.probe.handshake_done, 10000);
    ASSERT_EQ(h.probe.handshake_done, 1);

    h.freeze_egress = 1;
    ASSERT_EQ(probe_open_request_with_body(&h.probe), 0);
    svr_tcp_egress_flow_t *ef = harness_wait_flow(&h);
    ASSERT_EQ(ef != NULL, 1);
    if (ef->state != EGRESS_FLOW_CONNECTING) {
        h.freeze_egress = 0;
        harness_stop(&h);
        close(listen_fd);
        return;
    }

    static uint8_t junk[TCP_EGRESS_CONNECTING_BODY_CAP + 64 * 1024];
    memset(junk, 0x5a, sizeof(junk));
    /* The send may fail part-way once the server's reset lands. */
    (void)probe_send_body_retry(&h, &h.probe, junk, sizeof(junk), 500);
    harness_pump(&h, &h.probe.request_closed, 5000);
    ASSERT_EQ(h.probe.request_closed, 1);
    ASSERT_EQ(h.probe.response_done, 0); /* reset, no :status */
    ASSERT_EQ(harness_first_flow(&h) == NULL, 1);
    ASSERT_EQ(harness_global_flow_count(&h), 0);

    harness_stop(&h);
    close(listen_fd);
}

/* Re-entrancy: the 200 is sent from the fd-ready reactor, outside any
 * engine callback, so the send can run the engine and deliver a teardown
 * for this very flow. The hook injects exactly that teardown; the outer
 * frame (on_connected, then its body drain) must not touch the freed flow
 * (heap-use-after-free under ASan before the guard). */
TEST(mqvpn_tcp_reentrant_teardown_during_200)
{
    tcp_sink_t sink;
    ASSERT_EQ(tcp_sink_open(&sink, /*echo=*/1), 0);
    char path[64];
    snprintf(path, sizeof(path), "/.well-known/mqvpn/tcp/127.0.0.1/%d/", sink.port);

    harness_t h;
    ASSERT_EQ(harness_start(&h, "mqvpn-tcp", 9, /*auto_open=*/0, harness_cfg_allow_127),
              0);
    h.probe.path = path;
    harness_pump(&h, &h.probe.handshake_done, 10000);
    ASSERT_EQ(h.probe.handshake_done, 1);

    g_reenter_server = h.svr;
    g_reenter_fired = 0;
    g_reenter_on_headers = 1;
    ASSERT_EQ(probe_open_request_with_body(&h.probe), 0);
    harness_pump_with_sink(&h, &sink, &h.probe.response_done, 10000);
    g_reenter_on_headers = 0;
    ASSERT_EQ(g_reenter_fired, 1);
    ASSERT_EQ(harness_first_flow(&h) == NULL, 1);
    ASSERT_EQ(harness_global_flow_count(&h), 0);

    g_reenter_server = NULL;
    harness_stop(&h);
    tcp_sink_close(&sink);
}

/* Re-entrancy, uplink direction: relay_ready's send_body runs from the
 * reactor; a teardown delivered inside it must stop the relay loop. */
TEST(mqvpn_tcp_reentrant_teardown_during_uplink_send)
{
    tcp_sink_t sink;
    ASSERT_EQ(tcp_sink_open(&sink, /*echo=*/1), 0);
    char path[64];
    snprintf(path, sizeof(path), "/.well-known/mqvpn/tcp/127.0.0.1/%d/", sink.port);

    harness_t h;
    ASSERT_EQ(harness_start(&h, "mqvpn-tcp", 9, /*auto_open=*/0, harness_cfg_allow_127),
              0);
    h.probe.path = path;
    h.probe.raw_capture = 1;
    harness_pump(&h, &h.probe.handshake_done, 10000);
    ASSERT_EQ(h.probe.handshake_done, 1);
    ASSERT_EQ(probe_open_request_with_body(&h.probe), 0);
    harness_pump_with_sink(&h, &sink, &h.probe.response_done, 10000);
    ASSERT_STREQ(h.probe.status, "200");

    g_reenter_server = h.svr;
    g_reenter_fired = 0;
    g_reenter_on_body = 1;
    const char *msg = "ping";
    ASSERT_EQ(probe_send_body_retry(&h, &h.probe, (const uint8_t *)msg, 4, 500), 0);
    for (int i = 0; i < 250 && !g_reenter_fired; i++) {
        int never = 0;
        harness_pump_with_sink(&h, &sink, &never, 20);
    }
    g_reenter_on_body = 0;
    ASSERT_EQ(g_reenter_fired, 1);
    ASSERT_EQ(harness_first_flow(&h) == NULL, 1);
    ASSERT_EQ(harness_global_flow_count(&h), 0);

    g_reenter_server = NULL;
    harness_stop(&h);
    tcp_sink_close(&sink);
    free(h.probe.raw_recv_buf);
}

/* svr_tcp_egress_update_fd_interest runs on every relay event; it must only
 * call the platform's egress_fd_register when the interest changes. Steady
 * echo traffic (readable events, want_read stays 1) re-registers nothing. */
TEST(mqvpn_tcp_fd_interest_registered_only_on_change)
{
    tcp_sink_t sink;
    ASSERT_EQ(tcp_sink_open(&sink, /*echo=*/1), 0);
    char path[64];
    snprintf(path, sizeof(path), "/.well-known/mqvpn/tcp/127.0.0.1/%d/", sink.port);

    harness_t h;
    ASSERT_EQ(harness_start(&h, "mqvpn-tcp", 9, /*auto_open=*/0, harness_cfg_allow_127),
              0);
    h.probe.path = path;
    h.probe.raw_capture = 1;
    harness_pump(&h, &h.probe.handshake_done, 10000);
    ASSERT_EQ(h.probe.handshake_done, 1);
    ASSERT_EQ(probe_open_request_with_body(&h.probe), 0);
    harness_pump_with_sink(&h, &sink, &h.probe.response_done, 10000);
    ASSERT_STREQ(h.probe.status, "200");

    int regs_before = h.egress_registers;
    int dispatches_before = h.egress_dispatches;
    size_t expect = 0;
    for (int round = 0; round < 5; round++) {
        ASSERT_EQ(probe_send_body_retry(&h, &h.probe, (const uint8_t *)"ping", 4, 500),
                  0);
        expect += 4;
        for (int i = 0; i < 250 && h.probe.raw_recv_len < expect; i++) {
            int never = 0;
            harness_pump_with_sink(&h, &sink, &never, 20);
        }
        ASSERT_EQ(h.probe.raw_recv_len, expect);
    }
    ASSERT_EQ(h.egress_dispatches > dispatches_before, 1); /* relay events ran */
    ASSERT_EQ(h.egress_registers, regs_before);

    harness_stop(&h);
    tcp_sink_close(&sink);
    free(h.probe.raw_recv_buf);
}

TEST(errno_to_status_maps_known_codes)
{
    ASSERT_EQ(svr_tcp_egress_errno_to_status(ECONNREFUSED), 502);
    ASSERT_EQ(svr_tcp_egress_errno_to_status(ETIMEDOUT), 504);
    ASSERT_EQ(svr_tcp_egress_errno_to_status(ENETUNREACH), 502);
    ASSERT_EQ(svr_tcp_egress_errno_to_status(EHOSTUNREACH), 502);
    ASSERT_EQ(svr_tcp_egress_errno_to_status(EACCES), 502); /* default bucket */
}

/* A non-tunnel stream closing on the tunnel's connection must not clear
 * tunnel_established (hybrid clients multiplex mqvpn-tcp requests there).
 * Guards the role check in cb_request_close (mqvpn_server.c). */
TEST(non_tunnel_close_keeps_tunnel_established)
{
    harness_t h;
    ASSERT_EQ(harness_start(&h, "something-bogus", strlen("something-bogus"),
                            /*auto_open=*/0, NULL),
              0);
    probe_conn_t *p = &h.probe;

    /* 1. Handshake, then a genuine CONNECT-IP tunnel (200 + ADDRESS_ASSIGN). */
    harness_pump(&h, &p->handshake_done, 10000);
    ASSERT_EQ(p->handshake_done, 1);
    ASSERT_EQ(probe_open_connect_ip(p), 0);
    harness_pump(&h, &p->tunnel_ready, 10000);
    ASSERT_EQ(p->tunnel_ready, 1);
    ASSERT_STREQ(p->status, "200");

    /* 2. Baseline: the tunnel forwards inner-IP datagrams to tun_output. */
    g_tun_output_count = 0;
    int forwarded = 0;
    for (int i = 0; i < 40 && !forwarded; i++) {
        ASSERT_EQ(probe_send_inner_ipv4(p), 0);
        harness_pump(&h, &g_tun_output_count, 50);
        forwarded = g_tun_output_count > 0;
    }
    ASSERT_EQ(forwarded, 1);

    /* 3. Bogus request on the same connection: 501 and close; pump a bit
     * more so the server-side close lands too. */
    p->response_done = 0;
    p->status[0] = '\0';
    p->request_closed = 0;
    ASSERT_EQ(probe_open_request(p), 0);
    harness_pump(&h, &p->request_closed, 10000);
    ASSERT_EQ(p->request_closed, 1);
    ASSERT_STREQ(p->status, "501");
    int never = 0;
    harness_pump(&h, &never, 200);

    /* 4. The tunnel must still forward. */
    g_tun_output_count = 0;
    forwarded = 0;
    for (int i = 0; i < 40 && !forwarded; i++) {
        ASSERT_EQ(probe_send_inner_ipv4(p), 0);
        harness_pump(&h, &g_tun_output_count, 50);
        forwarded = g_tun_output_count > 0;
    }
    ASSERT_EQ(forwarded, 1);

    harness_stop(&h);
}

/* The IPv6 ADDRESS_ASSIGN must be this client's own /128 — see the comment
 * at the capsule byte in mqvpn_server.c (RFC 9484 §4.7.1). */
TEST(connect_ip_v6_address_assign_is_slash_128)
{
    harness_t h;
    ASSERT_EQ(harness_start(&h, "unused-protocol", strlen("unused-protocol"),
                            /*auto_open=*/0, harness_cfg_subnet6),
              0);
    probe_conn_t *p = &h.probe;

    harness_pump(&h, &p->handshake_done, 10000);
    ASSERT_EQ(p->handshake_done, 1);
    ASSERT_EQ(probe_open_connect_ip(p), 0);
    harness_pump(&h, &p->assigned6_seen, 10000);
    ASSERT_EQ(p->tunnel_ready, 1);
    ASSERT_STREQ(p->status, "200");
    ASSERT_EQ(p->assigned6_seen, 1);
    ASSERT_EQ(p->assigned_prefix6, 128);

    harness_stop(&h);
}

/* ── ACL decision core (pure, no live mqvpn_server_t) ── */

/* 16-byte network-order address, v4 in [0..3] (the layout of acl_decide's
 * `addr` and mqvpn_cidr_entry_t.net). */
static void
ipv4_addr(unsigned a, unsigned b, unsigned c, unsigned d, uint8_t out[16])
{
    memset(out, 0, 16);
    out[0] = (uint8_t)a;
    out[1] = (uint8_t)b;
    out[2] = (uint8_t)c;
    out[3] = (uint8_t)d;
}

/* TEST-NET-2 (RFC 5737) as a tunnel subnet that overlaps nothing below. */
static const mqvpn_cidr_entry_t NEUTRAL_TUNNEL = {4, 24, {198, 51, 100}};

TEST(acl_blocks_rfc1918)
{
    uint8_t addr[16];
    ipv4_addr(10, 0, 0, 5, addr);
    int allowed = svr_tcp_egress_acl_decide(4, addr, NULL, 0, NULL, 0, &NEUTRAL_TUNNEL);
    ASSERT_EQ(allowed, 0);
}

TEST(acl_blocks_loopback)
{
    uint8_t addr[16];
    ipv4_addr(127, 0, 0, 1, addr);
    int allowed = svr_tcp_egress_acl_decide(4, addr, NULL, 0, NULL, 0, &NEUTRAL_TUNNEL);
    ASSERT_EQ(allowed, 0);
}

TEST(acl_allow_punches_hole)
{
    mqvpn_cidr_entry_t allow[1] = {{4, 8, {10}}};
    uint8_t addr[16];
    ipv4_addr(10, 0, 0, 5, addr);
    int allowed = svr_tcp_egress_acl_decide(4, addr, allow, 1, NULL, 0, &NEUTRAL_TUNNEL);
    ASSERT_EQ(allowed, 1);
}

TEST(acl_blocks_own_tunnel_subnet)
{
    /* TEST-NET-3 is outside DEFAULT_DENY_V4, so only the tunnel check can
     * deny it. */
    mqvpn_cidr_entry_t tunnel = {4, 24, {203, 0, 113}};
    uint8_t addr[16];
    ipv4_addr(203, 0, 113, 5, addr);
    int allowed = svr_tcp_egress_acl_decide(4, addr, NULL, 0, NULL, 0, &tunnel);
    ASSERT_EQ(allowed, 0);
}

TEST(acl_default_allows_public_ip)
{
    uint8_t addr[16];
    ipv4_addr(8, 8, 8, 8, addr);
    int allowed = svr_tcp_egress_acl_decide(4, addr, NULL, 0, NULL, 0, &NEUTRAL_TUNNEL);
    ASSERT_EQ(allowed, 1);
}

TEST(acl_blocks_this_network)
{
    /* 0.0.0.0 is not a dead address: Linux connect() to it reaches
     * localhost, so it must hit the 0.0.0.0/8 default-deny row or the
     * loopback protection is bypassable. */
    uint8_t addr[16];
    ipv4_addr(0, 0, 0, 0, addr);
    int allowed = svr_tcp_egress_acl_decide(4, addr, NULL, 0, NULL, 0, &NEUTRAL_TUNNEL);
    ASSERT_EQ(allowed, 0);
}

TEST(acl_blocks_reserved_240)
{
    uint8_t addr[16];
    ipv4_addr(240, 0, 0, 1, addr);
    int allowed = svr_tcp_egress_acl_decide(4, addr, NULL, 0, NULL, 0, &NEUTRAL_TUNNEL);
    ASSERT_EQ(allowed, 0);
}

TEST(acl_deny_blocks_public_ip)
{
    /* egress_deny must be reachable past the default-deny table: a target
     * OUTSIDE every built-in range is denied only by the configured list. */
    mqvpn_cidr_entry_t deny[1] = {{4, 32, {8, 8, 8, 8}}};
    uint8_t addr[16];
    ipv4_addr(8, 8, 8, 8, addr);
    int allowed = svr_tcp_egress_acl_decide(4, addr, NULL, 0, deny, 1, &NEUTRAL_TUNNEL);
    ASSERT_EQ(allowed, 0);
}

TEST(acl_allow_beats_deny)
{
    /* Allow is checked before the default-deny table and the deny list. */
    mqvpn_cidr_entry_t allow[1] = {{4, 32, {8, 8, 8, 8}}};
    mqvpn_cidr_entry_t deny[1] = {{4, 32, {8, 8, 8, 8}}};
    uint8_t addr[16];
    ipv4_addr(8, 8, 8, 8, addr);
    int allowed = svr_tcp_egress_acl_decide(4, addr, allow, 1, deny, 1, &NEUTRAL_TUNNEL);
    ASSERT_EQ(allowed, 1);
}

/* ── ACL decision core, IPv6 (DEFAULT_DENY_V6) ── */

static void
ipv6_addr(const char *literal, uint8_t out[16])
{
    struct in6_addr a6;
    ASSERT_EQ(inet_pton(AF_INET6, literal, &a6), 1);
    memcpy(out, a6.s6_addr, 16);
}

/* 2001:db8::/32 (RFC 3849): the v6 counterpart of NEUTRAL_TUNNEL. */
static const mqvpn_cidr_entry_t NEUTRAL_TUNNEL_V6 = {6, 32, {0x20, 0x01, 0x0d, 0xb8}};

TEST(acl_v6_blocks_loopback)
{
    uint8_t addr[16];
    ipv6_addr("::1", addr);
    int allowed =
        svr_tcp_egress_acl_decide(6, addr, NULL, 0, NULL, 0, &NEUTRAL_TUNNEL_V6);
    ASSERT_EQ(allowed, 0);
}

TEST(acl_v6_blocks_link_local)
{
    uint8_t addr[16];
    ipv6_addr("fe80::1", addr);
    int allowed =
        svr_tcp_egress_acl_decide(6, addr, NULL, 0, NULL, 0, &NEUTRAL_TUNNEL_V6);
    ASSERT_EQ(allowed, 0);
}

TEST(acl_v6_allows_just_outside_link_local)
{
    /* fec0:: is just past fe80::/10: pins the non-byte-aligned mask. */
    uint8_t addr[16];
    ipv6_addr("fec0::1", addr);
    int allowed =
        svr_tcp_egress_acl_decide(6, addr, NULL, 0, NULL, 0, &NEUTRAL_TUNNEL_V6);
    ASSERT_EQ(allowed, 1);
}

TEST(acl_v6_blocks_ula_fc00)
{
    uint8_t addr[16];
    ipv6_addr("fc00::1", addr);
    int allowed =
        svr_tcp_egress_acl_decide(6, addr, NULL, 0, NULL, 0, &NEUTRAL_TUNNEL_V6);
    ASSERT_EQ(allowed, 0);
}

TEST(acl_v6_blocks_ula_fd00)
{
    /* fc00::/7, not /8: covers both ULA halves (RFC 4193). */
    uint8_t addr[16];
    ipv6_addr("fd00::1", addr);
    int allowed =
        svr_tcp_egress_acl_decide(6, addr, NULL, 0, NULL, 0, &NEUTRAL_TUNNEL_V6);
    ASSERT_EQ(allowed, 0);
}

TEST(acl_v6_allows_just_outside_ula)
{
    /* fe00:: is just past fc00::/7 and not multicast: allowed. */
    uint8_t addr[16];
    ipv6_addr("fe00::1", addr);
    int allowed =
        svr_tcp_egress_acl_decide(6, addr, NULL, 0, NULL, 0, &NEUTRAL_TUNNEL_V6);
    ASSERT_EQ(allowed, 1);
}

TEST(acl_v6_blocks_multicast)
{
    uint8_t addr[16];
    ipv6_addr("ff02::1", addr);
    int allowed =
        svr_tcp_egress_acl_decide(6, addr, NULL, 0, NULL, 0, &NEUTRAL_TUNNEL_V6);
    ASSERT_EQ(allowed, 0);
}

TEST(acl_v6_blocks_unspecified)
{
    uint8_t addr[16];
    ipv6_addr("::", addr);
    int allowed =
        svr_tcp_egress_acl_decide(6, addr, NULL, 0, NULL, 0, &NEUTRAL_TUNNEL_V6);
    ASSERT_EQ(allowed, 0);
}

TEST(acl_v6_blocks_v4_mapped)
{
    uint8_t addr[16];
    ipv6_addr("::ffff:1.2.3.4", addr);
    int allowed =
        svr_tcp_egress_acl_decide(6, addr, NULL, 0, NULL, 0, &NEUTRAL_TUNNEL_V6);
    ASSERT_EQ(allowed, 0);
}

TEST(acl_v6_allows_just_outside_v4_mapped)
{
    /* One byte off ::ffff:0:0/96: not denied by that row. */
    uint8_t addr[16];
    ipv6_addr("::fffe:1.2.3.4", addr);
    int allowed =
        svr_tcp_egress_acl_decide(6, addr, NULL, 0, NULL, 0, &NEUTRAL_TUNNEL_V6);
    ASSERT_EQ(allowed, 1);
}

TEST(acl_v6_default_allows_public_gua)
{
    /* A public GUA is allowed with no config, as in v4. */
    uint8_t addr[16];
    ipv6_addr("2606:4700::1", addr); /* Cloudflare GUA */
    int allowed =
        svr_tcp_egress_acl_decide(6, addr, NULL, 0, NULL, 0, &NEUTRAL_TUNNEL_V6);
    ASSERT_EQ(allowed, 1);
}

TEST(acl_v6_allow_punches_hole)
{
    mqvpn_cidr_entry_t allow[1] = {{6, 7, {0xfc}}}; /* fc00::/7 */
    uint8_t addr[16];
    ipv6_addr("fc00::5", addr);
    int allowed =
        svr_tcp_egress_acl_decide(6, addr, allow, 1, NULL, 0, &NEUTRAL_TUNNEL_V6);
    ASSERT_EQ(allowed, 1);
}

TEST(acl_v6_blocks_own_tunnel_subnet)
{
    mqvpn_cidr_entry_t tunnel = {6, 48, {0x20, 0x01, 0x0d, 0xb8, 0xde, 0xad}};
    uint8_t addr[16];
    ipv6_addr("2001:db8:dead::5", addr);
    int allowed = svr_tcp_egress_acl_decide(6, addr, NULL, 0, NULL, 0, &tunnel);
    ASSERT_EQ(allowed, 0);
}

TEST(acl_v6_deny_blocks_public_ip)
{
    /* Outside every built-in v6 range: denied only by the deny list. */
    mqvpn_cidr_entry_t deny[1] = {{6, 32, {0x26, 0x06, 0x47, 0x00}}};
    uint8_t addr[16];
    ipv6_addr("2606:4700::1", addr);
    int allowed =
        svr_tcp_egress_acl_decide(6, addr, NULL, 0, deny, 1, &NEUTRAL_TUNNEL_V6);
    ASSERT_EQ(allowed, 0);
}

TEST(acl_v6_allow_beats_deny)
{
    /* Allow beats deny, as in v4. */
    mqvpn_cidr_entry_t allow[1] = {{6, 32, {0x26, 0x06, 0x47, 0x00}}};
    mqvpn_cidr_entry_t deny[1] = {{6, 32, {0x26, 0x06, 0x47, 0x00}}};
    uint8_t addr[16];
    ipv6_addr("2606:4700::1", addr);
    int allowed =
        svr_tcp_egress_acl_decide(6, addr, allow, 1, deny, 1, &NEUTRAL_TUNNEL_V6);
    ASSERT_EQ(allowed, 1);
}

TEST(acl_v6_tunnel_unset_allows_public_gua)
{
    /* Without Subnet6, svr_get_egress_policy passes a family == 0 tunnel;
     * a v6 GUA must still be allowed. */
    mqvpn_cidr_entry_t tunnel_unset;
    memset(&tunnel_unset, 0, sizeof(tunnel_unset)); /* family == 0: unset sentinel */
    uint8_t addr[16];
    ipv6_addr("2606:4700::1", addr);
    int allowed = svr_tcp_egress_acl_decide(6, addr, NULL, 0, NULL, 0, &tunnel_unset);
    ASSERT_EQ(allowed, 1);
}

TEST(acl_v6_ungated_prefix0_would_deny_all_regression)
{
    /* Why the unset tunnel must be family 0: {family=6, prefix_len=0} is
     * ::/0 and would deny all v6 egress. */
    mqvpn_cidr_entry_t bad_tunnel = {6, 0, {0}};
    uint8_t addr[16];
    ipv6_addr("2606:4700::1", addr);
    int allowed = svr_tcp_egress_acl_decide(6, addr, NULL, 0, NULL, 0, &bad_tunnel);
    ASSERT_EQ(allowed, 0); /* demonstrates the bug this gate prevents */
}

/* ── svr_tcp_egress_acl_decide_target — the whole target, embedded IPv4 included ── */

/* Decides `literal` (v4 or v6 text) as the request path does: tunnels[0] is
 * `tunnel_v4`, tunnels[1] is NEUTRAL_TUNNEL_V6, and is_local carries the
 * platform's answers for the target and for the IPv4 address inside it. */
static int
decide_target_as(const char *literal, const mqvpn_cidr_entry_t *allow, int n_allow,
                 const mqvpn_cidr_entry_t *deny, int n_deny,
                 const mqvpn_cidr_entry_t *tunnel_v4, const uint8_t is_local[2])
{
    const mqvpn_cidr_entry_t tunnels[2] = {*tunnel_v4, NEUTRAL_TUNNEL_V6};
    uint8_t addr[16] = {0};
    uint8_t family = strchr(literal, ':') ? 6 : 4;
    if (family == 6)
        ipv6_addr(literal, addr);
    else
        ASSERT_EQ(inet_pton(AF_INET, literal, addr), 1);
    return svr_tcp_egress_acl_decide_target(family, addr, allow, n_allow, deny, n_deny,
                                            tunnels, is_local);
}

static const uint8_t NOT_LOCAL[2] = {0, 0};

static int
decide_target(const char *literal, const mqvpn_cidr_entry_t *allow, int n_allow,
              const mqvpn_cidr_entry_t *deny, int n_deny,
              const mqvpn_cidr_entry_t *tunnel_v4)
{
    return decide_target_as(literal, allow, n_allow, deny, n_deny, tunnel_v4, NOT_LOCAL);
}

TEST(acl_target_translated_v4_meets_default_deny)
{
    /* NAT64 well-known prefix: IPv4 in the last 32 bits (RFC 6052 §2.2).
     * 6to4: IPv4 in bits 16-47 (RFC 3056 §2); 2002:c0a8:101:: is 192.168.1.1
     * only when read from byte 2, so a wrong offset lets it through. */
    ASSERT_EQ(decide_target("64:ff9b::7f00:1", NULL, 0, NULL, 0, &NEUTRAL_TUNNEL), 0);
    ASSERT_EQ(decide_target("64:ff9b::a00:5", NULL, 0, NULL, 0, &NEUTRAL_TUNNEL), 0);
    ASSERT_EQ(decide_target("2002:7f00:1::", NULL, 0, NULL, 0, &NEUTRAL_TUNNEL), 0);
    ASSERT_EQ(decide_target("2002:c0a8:101::1", NULL, 0, NULL, 0, &NEUTRAL_TUNNEL), 0);
    /* Public IPv4 behind either prefix stays reachable. */
    ASSERT_EQ(decide_target("64:ff9b::808:808", NULL, 0, NULL, 0, &NEUTRAL_TUNNEL), 1);
    ASSERT_EQ(decide_target("2002:808:808::1", NULL, 0, NULL, 0, &NEUTRAL_TUNNEL), 1);
}

TEST(acl_target_translated_v4_meets_deny_and_tunnel)
{
    /* EgressDeny and the v4 tunnel subnet use TEST-NET-3, outside every
     * default-deny row, so only the embedded-address check can deny. The
     * neighbour .8 pins the offset. */
    mqvpn_cidr_entry_t deny[1] = {{4, 32, {203, 0, 113, 7}}};
    ASSERT_EQ(decide_target("64:ff9b::cb00:7107", NULL, 0, deny, 1, &NEUTRAL_TUNNEL), 0);
    ASSERT_EQ(decide_target("2002:cb00:7107::1", NULL, 0, deny, 1, &NEUTRAL_TUNNEL), 0);
    ASSERT_EQ(decide_target("64:ff9b::cb00:7108", NULL, 0, deny, 1, &NEUTRAL_TUNNEL), 1);

    mqvpn_cidr_entry_t tunnel_v4 = {4, 24, {203, 0, 113}};
    ASSERT_EQ(decide_target("64:ff9b::cb00:7105", NULL, 0, NULL, 0, &tunnel_v4), 0);
    ASSERT_EQ(decide_target("2002:cb00:7105::1", NULL, 0, NULL, 0, &tunnel_v4), 0);
    /* The tunnel subnet is checked before EgressAllow, so no allow reopens it. */
    mqvpn_cidr_entry_t allow_tunnel[1] = {{4, 24, {203, 0, 113}}};
    ASSERT_EQ(decide_target("64:ff9b::cb00:7105", allow_tunnel, 1, NULL, 0, &tunnel_v4),
              0);
}

TEST(acl_target_allow_and_deny_follow_each_destination)
{
    /* EgressAllow for the IPv4 range opens its translated forms too (the
     * restore path for the compatibility change), and the direct target... */
    mqvpn_cidr_entry_t allow_v4[1] = {{4, 8, {10}}};
    ASSERT_EQ(decide_target("64:ff9b::a00:5", allow_v4, 1, NULL, 0, &NEUTRAL_TUNNEL), 1);
    ASSERT_EQ(decide_target("2002:a00:5::1", allow_v4, 1, NULL, 0, &NEUTRAL_TUNNEL), 1);
    ASSERT_EQ(decide_target("10.0.0.5", allow_v4, 1, NULL, 0, &NEUTRAL_TUNNEL), 1);
    /* ...but an allow that covers only the IPv6 form does not open the IPv4
     * address behind it, as IPV6_V6ONLY does for v4-mapped. */
    mqvpn_cidr_entry_t allow_all_v6[1] = {{6, 0, {0}}};
    ASSERT_EQ(decide_target("64:ff9b::7f00:1", allow_all_v6, 1, NULL, 0, &NEUTRAL_TUNNEL),
              0);
    mqvpn_cidr_entry_t allow_nat64[1] = {{6, 96, {0x00, 0x64, 0xff, 0x9b}}};
    ASSERT_EQ(decide_target("64:ff9b::a00:5", allow_nat64, 1, NULL, 0, &NEUTRAL_TUNNEL),
              0);
    /* A rule on the IPv6 form still applies to it. */
    mqvpn_cidr_entry_t deny_nat64[1] = {{6, 96, {0x00, 0x64, 0xff, 0x9b}}};
    ASSERT_EQ(decide_target("64:ff9b::808:808", NULL, 0, deny_nat64, 1, &NEUTRAL_TUNNEL),
              0);
}

TEST(acl_target_ipv6_rules_still_bind_the_translated_form)
{
    /* An IPv4 EgressAllow for the embedded address does not override an
     * IPv6 EgressDeny on the translated form: both destinations must pass. */
    mqvpn_cidr_entry_t allow_v4[1] = {{4, 24, {10, 0, 5}}};
    mqvpn_cidr_entry_t deny_nat64[1] = {{6, 96, {0x00, 0x64, 0xff, 0x9b}}};
    ASSERT_EQ(
        decide_target("64:ff9b::a00:505", allow_v4, 1, deny_nat64, 1, &NEUTRAL_TUNNEL),
        0);

    /* A translated target inside the IPv6 tunnel subnet (Subnet6) is refused
     * like any other address in it, although its IPv4 address passes. */
    const mqvpn_cidr_entry_t tunnels[2] = {
        NEUTRAL_TUNNEL, {6, 112, {0x20, 0x02, 0xcb, 0x00, 0x71, 0x05}}};
    uint8_t addr[16];
    ipv6_addr("2002:cb00:7105::5", addr);
    ASSERT_EQ(
        svr_tcp_egress_acl_decide_target(6, addr, NULL, 0, NULL, 0, tunnels, NOT_LOCAL),
        0);
}

TEST(acl_target_teredo_is_refused)
{
    /* This fork keeps a default-deny row for Teredo 2001:0::/32: its IPv4
     * peer is only recoverable obfuscated, so it is refused, not decoded. */
    ASSERT_EQ(decide_target("2001:0:cb00:7101::1", NULL, 0, NULL, 0, &NEUTRAL_TUNNEL), 0);
}

TEST(acl_target_ipv4_is_never_read_as_6to4)
{
    /* 32.2.192.168 starts with the bytes 0x20 0x02, like 2002::/16. Read as
     * 6to4 it would yield 192.168.0.0 and be refused; as the IPv4 address it
     * is, it is public and allowed. */
    ASSERT_EQ(decide_target("32.2.192.168", NULL, 0, NULL, 0, &NEUTRAL_TUNNEL), 1);
}

TEST(acl_target_prefix_neighbours_are_plain_ipv6)
{
    /* Just outside each translated prefix, with 127.0.0.1 where a too-wide
     * prefix would read it: plain IPv6, allowed by default. 2003:7f00:1::
     * falls inside 2002::/16 widened to /15, 2001:7f00:1:: inside /14,
     * 64:ff9b::1:7f00:1 inside 64:ff9b::/96 widened to /95, and
     * 64:ff9b:1::7f00:1 inside /47. */
    ASSERT_EQ(decide_target("2003:7f00:1::", NULL, 0, NULL, 0, &NEUTRAL_TUNNEL), 1);
    ASSERT_EQ(decide_target("2001:7f00:1::", NULL, 0, NULL, 0, &NEUTRAL_TUNNEL), 1);
    ASSERT_EQ(decide_target("64:ff9b::1:7f00:1", NULL, 0, NULL, 0, &NEUTRAL_TUNNEL), 1);
    /* This fork refuses all of 64:ff9b:1::/48 (RFC 8215 local use) outright. */
    ASSERT_EQ(decide_target("64:ff9b:1::7f00:1", NULL, 0, NULL, 0, &NEUTRAL_TUNNEL), 0);
}

TEST(acl_target_other_targets_unchanged)
{
    /* Outside every translated prefix the target-level decision is exactly
     * svr_tcp_egress_acl_decide with the family's tunnel. */
    ASSERT_EQ(decide_target("2606:4700::1", NULL, 0, NULL, 0, &NEUTRAL_TUNNEL), 1);
    ASSERT_EQ(decide_target("8.8.8.8", NULL, 0, NULL, 0, &NEUTRAL_TUNNEL), 1);
    ASSERT_EQ(decide_target("10.0.0.5", NULL, 0, NULL, 0, &NEUTRAL_TUNNEL), 0);
    ASSERT_EQ(decide_target("198.51.100.5", NULL, 0, NULL, 0, &NEUTRAL_TUNNEL), 0);
    ASSERT_EQ(decide_target("2001:db8::5", NULL, 0, NULL, 0, &NEUTRAL_TUNNEL), 0);
    /* v4-mapped: denied by default, and an allow covering it still lets it
     * through to IPV6_V6ONLY, as before. */
    mqvpn_cidr_entry_t allow_mapped[1] = {{6, 96, {[10] = 0xff, [11] = 0xff}}};
    ASSERT_EQ(decide_target("::ffff:127.0.0.1", NULL, 0, NULL, 0, &NEUTRAL_TUNNEL), 0);
    ASSERT_EQ(
        decide_target("::ffff:127.0.0.1", allow_mapped, 1, NULL, 0, &NEUTRAL_TUNNEL), 1);
}

TEST(acl_target_own_address_refused_unless_allowed)
{
    static const uint8_t local[2] = {1, 0};
    /* A public address of the server itself is refused like a default-deny
     * row (198.18.0.0/15 and 2606:4700::/32 pass every static rule)... */
    ASSERT_EQ(decide_target_as("198.18.0.1", NULL, 0, NULL, 0, &NEUTRAL_TUNNEL, local),
              0);
    ASSERT_EQ(decide_target_as("2606:4700::1", NULL, 0, NULL, 0, &NEUTRAL_TUNNEL, local),
              0);
    /* ...and an EgressAllow covering it opens it. */
    mqvpn_cidr_entry_t allow[2] = {{4, 24, {198, 18, 0}},
                                   {6, 32, {0x26, 0x06, 0x47, 0x00}}};
    ASSERT_EQ(decide_target_as("198.18.0.1", allow, 2, NULL, 0, &NEUTRAL_TUNNEL, local),
              1);
    ASSERT_EQ(decide_target_as("2606:4700::1", allow, 2, NULL, 0, &NEUTRAL_TUNNEL, local),
              1);
    /* The tunnel subnet still comes first: the server's tunnel address
     * stays refused with an allow. */
    mqvpn_cidr_entry_t tunnel_v4 = {4, 24, {198, 18, 0}};
    ASSERT_EQ(decide_target_as("198.18.0.1", allow, 2, NULL, 0, &tunnel_v4, local), 0);
    /* Loopback: the default-deny row and this rule agree, and one
     * EgressAllow opens both. */
    mqvpn_cidr_entry_t allow_lo[1] = {{4, 32, {127, 0, 0, 1}}};
    ASSERT_EQ(decide_target_as("127.0.0.1", NULL, 0, NULL, 0, &NEUTRAL_TUNNEL, local), 0);
    ASSERT_EQ(decide_target_as("127.0.0.1", allow_lo, 1, NULL, 0, &NEUTRAL_TUNNEL, local),
              1);
}

TEST(acl_target_own_address_inside_translated_v4)
{
    static const uint8_t local_v4[2] = {0, 1};
    /* 64:ff9b::c612:1 and 2002:c612:1:: lead to 198.18.0.1: refused when
     * that address is the server's own... */
    ASSERT_EQ(
        decide_target_as("64:ff9b::c612:1", NULL, 0, NULL, 0, &NEUTRAL_TUNNEL, local_v4),
        0);
    ASSERT_EQ(
        decide_target_as("2002:c612:1::1", NULL, 0, NULL, 0, &NEUTRAL_TUNNEL, local_v4),
        0);
    /* ...opened by an IPv4 allow for it, not by an IPv6 one. */
    mqvpn_cidr_entry_t allow_v4[1] = {{4, 24, {198, 18, 0}}};
    mqvpn_cidr_entry_t allow_all_v6[1] = {{6, 0, {0}}};
    ASSERT_EQ(decide_target_as("64:ff9b::c612:1", allow_v4, 1, NULL, 0, &NEUTRAL_TUNNEL,
                               local_v4),
              1);
    ASSERT_EQ(decide_target_as("64:ff9b::c612:1", allow_all_v6, 1, NULL, 0,
                               &NEUTRAL_TUNNEL, local_v4),
              0);
    /* The answer for an embedded address is not read when there is none. */
    ASSERT_EQ(decide_target_as("198.18.0.1", NULL, 0, NULL, 0, &NEUTRAL_TUNNEL, local_v4),
              1);
}

/* ── svr_egress_dst_is_local, svr_get_egress_policy (has_v6 gate) ──
 *
 * On a real mqvpn_server_t from mqvpn_server_new() alone: these read only
 * s->config and s->pool, so no transport or start is needed. */

TEST(egress_dst_is_local_null_callback_means_not_local)
{
    /* The rule is off without the callback: the passthrough answers "not
     * local", never "cannot tell" (which would refuse everything EgressAllow
     * does not cover). With the callback, its answer comes through as is. */
    for (int with_cb = 0; with_cb < 2; with_cb++) {
        mqvpn_config_t *cfg = mqvpn_config_new();
        mqvpn_config_set_listen(cfg, "0.0.0.0", 443);
        mqvpn_config_set_subnet(cfg, "10.0.0.0/24");
        mqvpn_config_set_tls_cert(cfg, TEST_CERT_FILE, TEST_KEY_FILE);
        mqvpn_config_set_log_level(cfg, MQVPN_LOG_ERROR);
        mqvpn_server_callbacks_t cbs = MQVPN_SERVER_CALLBACKS_INIT;
        cbs.tun_output = counting_tun_output;
        cbs.tunnel_config_ready = noop_tunnel_config_ready;
        if (with_cb) cbs.egress_dst_is_local = fake_egress_dst_is_local;
        mqvpn_server_t *svr = mqvpn_server_new(cfg, &cbs, NULL);
        mqvpn_config_free(cfg);
        ASSERT_EQ(svr != NULL, 1);

        memset(&g_fake_local, 0, sizeof(g_fake_local));
        g_fake_local.answer4 = -1;
        const uint8_t addr[16] = {192, 0, 2, 1};
        ASSERT_EQ(svr_egress_dst_is_local(svr, 4, addr), with_cb ? -1 : 0);
        ASSERT_EQ(g_fake_local.calls, with_cb);
        mqvpn_server_destroy(svr);
    }
}

TEST(get_egress_policy_v6_tunnel_unset_without_subnet6)
{
    /* No Subnet6: tunnels[1] is family 0, not the ::/0 shape that
     * acl_v6_ungated_prefix0_would_deny_all_regression shows. */
    mqvpn_config_t *cfg = mqvpn_config_new();
    mqvpn_config_set_listen(cfg, "0.0.0.0", 443);
    mqvpn_config_set_subnet(cfg, "10.0.0.0/24");
    mqvpn_config_set_tls_cert(cfg, TEST_CERT_FILE, TEST_KEY_FILE);
    mqvpn_config_set_log_level(cfg, MQVPN_LOG_ERROR);

    mqvpn_server_callbacks_t cbs = MQVPN_SERVER_CALLBACKS_INIT;
    cbs.tun_output = counting_tun_output;
    cbs.tunnel_config_ready = noop_tunnel_config_ready;
    mqvpn_server_t *svr = mqvpn_server_new(cfg, &cbs, NULL);
    mqvpn_config_free(cfg);
    ASSERT_EQ(svr != NULL, 1);

    const mqvpn_cidr_entry_t *allow = NULL, *deny = NULL;
    int n_allow = 0, n_deny = 0;
    mqvpn_cidr_entry_t tunnels[2];
    svr_get_egress_policy(svr, &allow, &n_allow, &deny, &n_deny, tunnels);

    ASSERT_EQ(tunnels[1].family, 0);

    mqvpn_server_destroy(svr);
}

TEST(get_egress_policy_v6_tunnel_set_when_subnet6_configured)
{
    /* Subnet6 configured: tunnels[1] must mirror the v6 pool, premasked. */
    mqvpn_config_t *cfg = mqvpn_config_new();
    mqvpn_config_set_listen(cfg, "0.0.0.0", 443);
    mqvpn_config_set_subnet(cfg, "10.0.0.0/24");
    ASSERT_EQ(mqvpn_config_set_subnet6(cfg, "2001:db8:abcd::/112"), MQVPN_OK);
    mqvpn_config_set_tls_cert(cfg, TEST_CERT_FILE, TEST_KEY_FILE);
    mqvpn_config_set_log_level(cfg, MQVPN_LOG_ERROR);

    mqvpn_server_callbacks_t cbs = MQVPN_SERVER_CALLBACKS_INIT;
    cbs.tun_output = counting_tun_output;
    cbs.tunnel_config_ready = noop_tunnel_config_ready;
    mqvpn_server_t *svr = mqvpn_server_new(cfg, &cbs, NULL);
    mqvpn_config_free(cfg);
    ASSERT_EQ(svr != NULL, 1);

    const mqvpn_cidr_entry_t *allow = NULL, *deny = NULL;
    int n_allow = 0, n_deny = 0;
    mqvpn_cidr_entry_t tunnels[2];
    svr_get_egress_policy(svr, &allow, &n_allow, &deny, &n_deny, tunnels);

    ASSERT_EQ(tunnels[1].family, 6);
    ASSERT_EQ(tunnels[1].prefix_len, 112);

    uint8_t expect_net[16];
    ASSERT_EQ(inet_pton(AF_INET6, "2001:db8:abcd::", expect_net), 1);
    mqvpn_cidr_premask(expect_net, 112);
    ASSERT_EQ(memcmp(tunnels[1].net, expect_net, 16), 0);

    mqvpn_server_destroy(svr);
}

/* ── svr_tcp_egress_parse_path — fully attacker-controlled H3 :path bytes ── */

/* Translated / tunnelled IPv6 forms that reach an IPv4 destination are
 * judged by that IPv4 address (NAT64 well-known prefix, 6to4), or blocked
 * outright where it cannot be recovered (Teredo, NAT64 local-use). */
static int
acl_v6_literal(const char *literal, const mqvpn_cidr_entry_t *allow, int n_allow)
{
    uint8_t addr[16];
    ipv6_addr(literal, addr);
    return svr_tcp_egress_acl_decide(6, addr, allow, n_allow, NULL, 0,
                                     &NEUTRAL_TUNNEL_V6);
}

TEST(acl_v6_embedded_v4_forms)
{
    ASSERT_EQ(acl_v6_literal("64:ff9b::7f00:1", NULL, 0), 0);    /* NAT64 -> 127.0.0.1 */
    ASSERT_EQ(acl_v6_literal("64:ff9b::a00:5", NULL, 0), 0);     /* NAT64 -> 10.0.0.5 */
    ASSERT_EQ(acl_v6_literal("64:ff9b::a9fe:a9fe", NULL, 0), 0); /* -> 169.254.169.254 */
    ASSERT_EQ(acl_v6_literal("64:ff9b::808:808", NULL, 0), 1);   /* -> 8.8.8.8 */
    ASSERT_EQ(acl_v6_literal("2002:7f00:1::1", NULL, 0), 0);     /* 6to4 -> 127.0.0.1 */
    ASSERT_EQ(acl_v6_literal("2002:c0a8:101::1", NULL, 0), 0);   /* 6to4 -> 192.168.1.1 */
    ASSERT_EQ(acl_v6_literal("2002:808:808::1", NULL, 0), 1);    /* 6to4 -> 8.8.8.8 */
    ASSERT_EQ(acl_v6_literal("2001:0:4136:e378:8000:63bf:3fff:fdd2", NULL, 0),
              0);                                                /* Teredo */
    ASSERT_EQ(acl_v6_literal("64:ff9b:1::808:808", NULL, 0), 0); /* NAT64 local-use */

    /* An EgressAllow entry for the embedded IPv4 range (or the v6 form
     * itself) punches the hole, like for the direct form. */
    mqvpn_cidr_entry_t allow4 = {4, 8, {10}};
    ASSERT_EQ(acl_v6_literal("64:ff9b::a00:5", &allow4, 1), 1);
    mqvpn_cidr_entry_t allow6 = {6, 32, {0x20, 0x01, 0x00, 0x00}};
    ASSERT_EQ(acl_v6_literal("2001:0:4136:e378:8000:63bf:3fff:fdd2", &allow6, 1), 1);
}

/* The server's own interface addresses are denied unless EgressAllow
 * covers them. The process-wide cache is seeded with a TEST-NET address
 * standing in for a public interface address, so the default table alone
 * would allow it. */
static void
harness_cfg_allow_198_51_100_7_short_timeout(mqvpn_config_t *cfg)
{
    const char *allow[] = {"198.51.100.7/32"};
    if (mqvpn_config_set_hybrid_egress_acl(cfg, allow, 1, NULL, 0) != MQVPN_OK ||
        mqvpn_config_set_hybrid_connect_timeout(cfg, 1) != MQVPN_OK) {
        printf("FAIL\n    hybrid egress config rejected valid input\n");
        exit(1);
    }
}

static void
seed_local_addr_198_51_100_7(void)
{
    memset(s_local_addrs, 0, sizeof(s_local_addrs));
    s_local_addrs[0].family = 4;
    s_local_addrs[0].addr[0] = 198;
    s_local_addrs[0].addr[1] = 51;
    s_local_addrs[0].addr[2] = 100;
    s_local_addrs[0].addr[3] = 7;
    s_n_local_addrs = 1;
    s_local_addrs_loaded = 1;
    s_local_addrs_at_us = svr_now_us(); /* fresh: no refresh during the test */
}

TEST(mqvpn_tcp_own_interface_address_denied)
{
    seed_local_addr_198_51_100_7();
    char status[16] = {0};
    ASSERT_EQ(run_dispatch_probe_with_path("mqvpn-tcp", 9,
                                           "/.well-known/mqvpn/tcp/198.51.100.7/80/",
                                           NULL, status, sizeof(status)),
              0);
    ASSERT_STREQ(status, "403");
    /* The NAT64 form of the same address. */
    seed_local_addr_198_51_100_7();
    status[0] = '\0';
    ASSERT_EQ(run_dispatch_probe_with_path(
                  "mqvpn-tcp", 9, "/.well-known/mqvpn/tcp/64:ff9b::c633:6407/80/", NULL,
                  status, sizeof(status)),
              0);
    ASSERT_STREQ(status, "403");

    /* Covered by EgressAllow: the ACL lets it through to a real connect
     * (which then fails or times out — anything but the 403). */
    seed_local_addr_198_51_100_7();
    status[0] = '\0';
    ASSERT_EQ(run_dispatch_probe_with_path(
                  "mqvpn-tcp", 9, "/.well-known/mqvpn/tcp/198.51.100.7/80/",
                  harness_cfg_allow_198_51_100_7_short_timeout, status, sizeof(status)),
              0);
    ASSERT_EQ(strcmp(status, "403") != 0, 1);

    /* Back to the real interface list. */
    s_local_addrs_loaded = 0;
    uint8_t lo[16] = {127, 0, 0, 1};
    ASSERT_EQ(svr_tcp_egress_is_local_addr(4, lo), 1);
    uint8_t testnet[16] = {192, 0, 2, 1};
    ASSERT_EQ(svr_tcp_egress_is_local_addr(4, testnet), 0);
}

TEST(parse_path_accepts_valid)
{
    const char *path = "/.well-known/mqvpn/tcp/192.168.1.1/8080/";
    char host[16] = {0};
    uint16_t port = 0;
    int rc = svr_tcp_egress_parse_path(path, strlen(path), host, sizeof(host), &port);
    ASSERT_EQ(rc, 0);
    ASSERT_STREQ(host, "192.168.1.1");
    ASSERT_EQ(port, 8080);
}

TEST(parse_path_rejects_oversized_host)
{
    /* 16 chars do not fit a 16-byte buffer: rejected, not truncated. */
    const char *path = "/.well-known/mqvpn/tcp/1255.255.255.255/80/";
    char host[16];
    uint16_t port;
    int rc = svr_tcp_egress_parse_path(path, strlen(path), host, sizeof(host), &port);
    ASSERT_EQ(rc == 0, 0);
}

TEST(parse_path_rejects_missing_port)
{
    const char *path = "/.well-known/mqvpn/tcp/1.2.3.4/";
    char host[16];
    uint16_t port;
    int rc = svr_tcp_egress_parse_path(path, strlen(path), host, sizeof(host), &port);
    ASSERT_EQ(rc == 0, 0);

    const char *path2 = "/.well-known/mqvpn/tcp/1.2.3.4/notanumber/";
    rc = svr_tcp_egress_parse_path(path2, strlen(path2), host, sizeof(host), &port);
    ASSERT_EQ(rc == 0, 0);
}

TEST(parse_path_rejects_port_out_of_range)
{
    char host[16];
    uint16_t port;

    /* Port 0 is not a connectable port. */
    const char *p0 = "/.well-known/mqvpn/tcp/1.2.3.4/0/";
    ASSERT_EQ(svr_tcp_egress_parse_path(p0, strlen(p0), host, sizeof(host), &port) == 0,
              0);

    /* One past the max — must be rejected, not wrapped to 0. */
    const char *p65536 = "/.well-known/mqvpn/tcp/1.2.3.4/65536/";
    ASSERT_EQ(
        svr_tcp_egress_parse_path(p65536, strlen(p65536), host, sizeof(host), &port) == 0,
        0);
}

TEST(parse_path_rejects_trailing_bytes)
{
    /* The trailing '/' must be the last byte. */
    const char *path = "/.well-known/mqvpn/tcp/1.2.3.4/443/x";
    char host[16];
    uint16_t port;
    int rc = svr_tcp_egress_parse_path(path, strlen(path), host, sizeof(host), &port);
    ASSERT_EQ(rc == 0, 0);
}

TEST(parse_path_rejects_wrong_prefix)
{
    const char *path = "/probe";
    char host[16];
    uint16_t port;
    int rc = svr_tcp_egress_parse_path(path, strlen(path), host, sizeof(host), &port);
    ASSERT_EQ(rc == 0, 0);
}

TEST(parse_path_rejects_empty)
{
    char host[16];
    uint16_t port;
    int rc = svr_tcp_egress_parse_path("", 0, host, sizeof(host), &port);
    ASSERT_EQ(rc == 0, 0);
}

TEST(parse_path_accepts_v6_literal_45_chars)
{
    /* The longest IPv6 text form is 45 chars: INET6_ADDRSTRLEN (46) fits it. */
    const char *host_literal = "ffff:ffff:ffff:ffff:ffff:ffff:255.255.255.255";
    ASSERT_EQ(strlen(host_literal), 45);

    char path[128];
    snprintf(path, sizeof(path), "/.well-known/mqvpn/tcp/%s/443/", host_literal);

    char host[INET6_ADDRSTRLEN];
    uint16_t port = 0;
    int rc = svr_tcp_egress_parse_path(path, strlen(path), host, sizeof(host), &port);
    ASSERT_EQ(rc, 0);
    ASSERT_STREQ(host, host_literal);
    ASSERT_EQ(port, 443);
}

int
main(void)
{
    printf("test_tcp_egress: server mqvpn-tcp dispatch tests\n");

    run_unrecognized_protocol_gets_501();
    run_mqvpn_tcp_bad_path_gets_400();
    run_mqvpn_tcp_acl_denied_gets_403();
    run_mqvpn_tcp_v6_loopback_denied_gets_403();
    run_mqvpn_tcp_v6_tunnel_subnet_denied_gets_403();
    run_mqvpn_tcp_translated_v4_denied_gets_403();
    run_mqvpn_tcp_acl_refusal_is_logged();
    run_mqvpn_tcp_acl_refusal_names_the_user();
    run_hybrid_disabled_gets_501();
    run_mqvpn_tcp_acl_allow_hole_reaches_real_connect();
    run_mqvpn_tcp_own_address_denied_gets_403();
    run_mqvpn_tcp_own_address_old_struct_size_ignores_callback();
    run_mqvpn_tcp_own_address_allow_hole_reaches_real_connect();
    run_mqvpn_tcp_allowed_flow_logs_no_refusal();
    run_mqvpn_tcp_connect_timeout_gets_504();
    run_mqvpn_tcp_global_cap_gets_503();
    run_mqvpn_tcp_invalid_hybrid_field_sanitized_acl_survives();
    run_mqvpn_tcp_echo_roundtrip();
    run_mqvpn_tcp_uplink_relay_stops_at_budget();
    run_mqvpn_tcp_egress_eof_becomes_h3_fin();
    run_mqvpn_tcp_h3_fin_becomes_shut_wr();
    run_mqvpn_tcp_bodiless_fin_becomes_shut_wr();
    run_mqvpn_tcp_downlink_backpressure_pause_resume();
    run_mqvpn_tcp_paused_flow_backpressures_client();
    run_mqvpn_tcp_relay_error_stops_fd_dispatch();
    run_mqvpn_tcp_uplink_backlog_stops_at_unsent_cap();
    run_mqvpn_tcp_closing_notify_idempotent();
    run_mqvpn_tcp_active_idle_timeout_evicts();
    run_mqvpn_tcp_two_flow_same_conn_idle_eviction();
    run_mqvpn_tcp_parked_flow_idle_eviction();
    run_mqvpn_tcp_rejected_request_body_is_discarded();
    run_mqvpn_tcp_connecting_body_relayed_after_connect();
    run_mqvpn_tcp_connecting_body_over_cap_resets();
    run_mqvpn_tcp_reentrant_teardown_during_200();
    run_mqvpn_tcp_reentrant_teardown_during_uplink_send();
    run_mqvpn_tcp_fd_interest_registered_only_on_change();
    run_mqvpn_tcp_uplink_stalled_destination_is_bounded();
    run_mqvpn_tcp_downlink_stalled_probe_resumes();
#if !MQVPN_TEST_MSAN
    run_mqvpn_tcp_hol_one_stalled_flow();
    run_mqvpn_tcp_hol_three_stalled_flows();
    run_mqvpn_tcp_hol_rtt_drop();
#endif
    run_errno_to_status_maps_known_codes();
    run_non_tunnel_close_keeps_tunnel_established();
    run_connect_ip_v6_address_assign_is_slash_128();
    run_acl_blocks_rfc1918();
    run_acl_blocks_loopback();
    run_acl_allow_punches_hole();
    run_acl_blocks_own_tunnel_subnet();
    run_acl_default_allows_public_ip();
    run_acl_blocks_this_network();
    run_acl_blocks_reserved_240();
    run_acl_deny_blocks_public_ip();
    run_acl_allow_beats_deny();
    run_acl_v6_blocks_loopback();
    run_acl_v6_blocks_link_local();
    run_acl_v6_allows_just_outside_link_local();
    run_acl_v6_blocks_ula_fc00();
    run_acl_v6_blocks_ula_fd00();
    run_acl_v6_allows_just_outside_ula();
    run_acl_v6_blocks_multicast();
    run_acl_v6_blocks_unspecified();
    run_acl_v6_blocks_v4_mapped();
    run_acl_v6_allows_just_outside_v4_mapped();
    run_acl_v6_default_allows_public_gua();
    run_acl_v6_allow_punches_hole();
    run_acl_v6_blocks_own_tunnel_subnet();
    run_acl_v6_deny_blocks_public_ip();
    run_acl_v6_allow_beats_deny();
    run_acl_v6_tunnel_unset_allows_public_gua();
    run_acl_v6_ungated_prefix0_would_deny_all_regression();
    run_acl_target_translated_v4_meets_default_deny();
    run_acl_target_translated_v4_meets_deny_and_tunnel();
    run_acl_target_allow_and_deny_follow_each_destination();
    run_acl_target_ipv6_rules_still_bind_the_translated_form();
    run_acl_target_teredo_is_refused();
    run_acl_target_ipv4_is_never_read_as_6to4();
    run_acl_target_prefix_neighbours_are_plain_ipv6();
    run_acl_target_other_targets_unchanged();
    run_acl_target_own_address_refused_unless_allowed();
    run_acl_target_own_address_inside_translated_v4();
    run_egress_dst_is_local_null_callback_means_not_local();
    run_get_egress_policy_v6_tunnel_unset_without_subnet6();
    run_get_egress_policy_v6_tunnel_set_when_subnet6_configured();
    run_acl_v6_embedded_v4_forms();
    run_mqvpn_tcp_own_interface_address_denied();
    run_parse_path_accepts_valid();
    run_parse_path_rejects_oversized_host();
    run_parse_path_rejects_missing_port();
    run_parse_path_rejects_port_out_of_range();
    run_parse_path_rejects_trailing_bytes();
    run_parse_path_rejects_wrong_prefix();
    run_parse_path_rejects_empty();
    run_parse_path_accepts_v6_literal_45_chars();

    printf("\n  %d/%d tests passed\n", g_tests_passed, g_tests_run);
    return (g_tests_passed == g_tests_run) ? 0 : 1;
}

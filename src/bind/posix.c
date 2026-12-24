// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2026 mp0rta and mqvpn contributors

/* Bundled POSIX transport (see include/mqvpn_bind_posix.h). With posix_offload.c
 * and src/hybrid/tcp_egress.c, the only library code that issues socket
 * syscalls (the sans-I/O lint's named exclusions). */

#define _GNU_SOURCE /* sendmmsg / struct mmsghdr via posix_offload.h (Linux) */
#include "mqvpn_bind_posix.h"
#include "bind/posix_offload.h"
#include "mqvpn_internal.h" /* mqvpn_tx_batch_enabled — the single batching rule */
#include "log.h"
#include "compat/socket_compat.h"

#include <assert.h>
#include <errno.h>
#include <stddef.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <netinet/in.h>
#include <sys/socket.h>

#ifdef MQVPN_OFFLOAD_TEST_SEAM
/* Allocation seam for the unit tests (NO_MEMORY constructor paths). */
void *mqvpn_seam_calloc(size_t n, size_t sz);
#  define BIND_CALLOC mqvpn_seam_calloc
/* Single-datagram send seam for the unit tests (a datagram the kernel
 * refuses); the tests' definition is the real sendto() unless armed. */
ssize_t mqvpn_seam_sendto(int fd, const void *buf, size_t len, int flags,
                          const struct sockaddr *to, socklen_t tolen);
#  define BIND_SENDTO mqvpn_seam_sendto
#else
#  define BIND_CALLOC calloc
#  define BIND_SENDTO sendto
#endif

/* SO_SNDBUF/SO_RCVBUF when opts leave it 0 */
#define BIND_POSIX_DEFAULT_SOCKBUF (7 * 1024 * 1024)
/* one receive, large enough for a GRO burst */
#define BIND_POSIX_RX_BUF 65536
/* accepted-prefix cap; the core re-offers the rest */
#define BIND_POSIX_MAX_BATCH 32

#if !defined(__linux__)
/* No pktinfo outside Linux: the family stays 0, the kernel picks sources. */
typedef struct {
    int family;
} mqvpn_udp_local_t;
#endif

/* ── shared ctx state ── */

typedef struct {
    int fd; /* borrowed */
    char tag[16];
    int gso_allowed; /* mqvpn_tx_batch_enabled(opts.udp_gso) on Linux, else 0 */
    int gro_enabled;
    int gro_errno;
    mqvpn_transport_stats_t tx;
    uint64_t rx_receives;
    uint64_t rx_datagrams;
    uint64_t rx_queue_drops; /* summed from the kernel's 32-bit counter */
    uint32_t rx_queue_last;  /* last value counted; stale values are skipped */
    int send_errno_logged;   /* errno of the last hard send failure logged; 0 = none */
} bind_common_t;

typedef struct {
    bind_common_t c;
    int gso_disabled; /* sticky classifying errno; per path (one destination) */
} bind_path_ctx_t;

/* Open-addressed hash (linear probing, backward-shift deletion) of the scopes
 * whose GSO is disabled. Only failed scopes are stored, so the common case
 * costs one probe. Key 0 marks an empty slot. */
typedef struct {
    mqvpn_server_tx_scope_t scope;
    int gso_disabled;
} bind_scope_entry_t;

/* Where a peer last sent to (src_learn / src_find). */
typedef struct {
    uint16_t family, port;
    uint8_t addr[16];
} bind_src_key_t;

typedef struct {
    bind_src_key_t key; /* family 0 = empty */
    mqvpn_udp_local_t local;
    uint64_t used; /* src_clock at the last packet from the peer */
} bind_src_entry_t;

/* 4096 peers (a 4-way set-associative cache, ~200 KiB once the first packet
 * comes): bounded, so spoofed sources cannot grow it. A peer missing from it
 * gets the kernel's source, as before sources were set. */
#define BIND_SRC_WAYS 4
#define BIND_SRC_SETS 1024

typedef struct {
    bind_common_t c;
    bind_scope_entry_t *tab;
    size_t cap; /* power of two; 0 until the first insert */
    size_t n;
    /* OOM fallback: sticky for EVERY scope (never retries a known-bad path) */
    int gso_disabled_all;
    int scope0_warned; /* scope 0 never goes sticky, so its WARN needs its own one-shot */
    /* Bound to a wildcard address with pktinfo on: replies leave from the
     * address each peer sent to. Otherwise the kernel picks the source by
     * route, which on a multi-homed host can be another of its addresses,
     * and a client drops packets from an address it did not send to (RFC
     * 9000 §9: the server's address does not change). */
    int pktinfo;
    bind_src_entry_t *src; /* BIND_SRC_SETS * BIND_SRC_WAYS, NULL until used */
    uint64_t src_clock;
} bind_server_ctx_t;

#if defined(__linux__)
/* Process-wide UDP_SEGMENT capability. Probed once, by the first ctx whose
 * policy allows GSO, on the tick thread. */
static int g_gso_probed;
static int g_gso_available;
#endif

static const char *
bind_label(const bind_common_t *c, char *buf, size_t buflen)
{
    if (c->tag[0]) return c->tag;
    snprintf(buf, buflen, "fd=%d", c->fd);
    return buf;
}

static void
bind_apply_sockbuf(int fd, int bytes, const char *label)
{
    if (bytes < 0) return; /* -1: leave untouched */
    if (bytes == 0) bytes = BIND_POSIX_DEFAULT_SOCKBUF;
    int rc = 0;
    rc |= setsockopt(fd, SOL_SOCKET, SO_SNDBUF, (const char *)&bytes, sizeof(bytes));
    rc |= setsockopt(fd, SOL_SOCKET, SO_RCVBUF, (const char *)&bytes, sizeof(bytes));
#ifdef SO_SNDBUFFORCE
    /* Privileged raise past net.core.*mem_max; failure is expected unprivileged. */
    (void)setsockopt(fd, SOL_SOCKET, SO_SNDBUFFORCE, (const char *)&bytes, sizeof(bytes));
    (void)setsockopt(fd, SOL_SOCKET, SO_RCVBUFFORCE, (const char *)&bytes, sizeof(bytes));
#endif
    if (rc != 0) LOG_WRN("bind-posix: socket buffers on %s: %s", label, strerror(errno));
    int snd = 0, rcv = 0;
    socklen_t optlen = sizeof(snd);
    if (getsockopt(fd, SOL_SOCKET, SO_SNDBUF, &snd, &optlen) == 0 &&
        (optlen = sizeof(rcv), getsockopt(fd, SOL_SOCKET, SO_RCVBUF, &rcv, &optlen) == 0))
        LOG_INF("bind-posix: socket buffers on %s: SO_SNDBUF=%d SO_RCVBUF=%d", label, snd,
                rcv);
}

/* GRO segment walk on Linux; a single-iteration walk elsewhere (seg == 0). */
static size_t
gro_seg_len_portable(size_t len, size_t seg, size_t off)
{
#if defined(__linux__)
    return mqvpn_gro_seg_len(len, seg, off);
#else
    (void)seg;
    return off >= len ? 0 : len - off;
#endif
}

/* Sets DF on @fd if opts ask for it. Called before anything else touches the
 * fd, so a failure leaves it as it was. 0, or -1 with errno set. */
static int
bind_apply_dontfrag(int fd, const mqvpn_bind_posix_opts_t *opts)
{
    if (opts->struct_size < offsetof(mqvpn_bind_posix_opts_t, dont_fragment) +
                                sizeof(opts->dont_fragment) ||
        !opts->dont_fragment)
        return 0;
    struct sockaddr_storage ss;
    socklen_t ss_len = sizeof(ss);
    if (getsockname(fd, (struct sockaddr *)&ss, &ss_len) < 0) return -1;
    return mqvpn_socket_set_dontfrag(fd, ss.ss_family);
}

static void
bind_common_init(bind_common_t *c, int fd, const mqvpn_bind_posix_opts_t *opts_in)
{
    /* Field-guarded prefix copy: a field is taken only when the caller's
     * struct_size covers it whole (udp_gso presence is validated earlier). */
    mqvpn_bind_posix_opts_t o;
    memset(&o, 0, sizeof(o));
#define OPT_HAS(f) \
    (opts_in->struct_size >= offsetof(mqvpn_bind_posix_opts_t, f) + sizeof(opts_in->f))
    o.udp_gso = opts_in->udp_gso;
    if (OPT_HAS(udp_gro)) o.udp_gro = opts_in->udp_gro;
    if (OPT_HAS(socket_buf_bytes)) o.socket_buf_bytes = opts_in->socket_buf_bytes;
    if (OPT_HAS(tag)) memcpy(o.tag, opts_in->tag, sizeof(o.tag));
    if (OPT_HAS(dont_fragment)) o.dont_fragment = opts_in->dont_fragment;
#undef OPT_HAS

    c->fd = fd;
    memcpy(c->tag, o.tag, sizeof(c->tag));
    c->tag[sizeof(c->tag) - 1] = '\0';
    char lbl[32];
    const char *label = bind_label(c, lbl, sizeof(lbl));

    bind_apply_sockbuf(fd, o.socket_buf_bytes, label);
#if defined(__linux__)
    /* Best effort and silent: only the rx_queue_drops counter depends on it. */
    (void)mqvpn_udp_rxq_ovfl_enable(fd);
    if (o.udp_gro) {
        if (mqvpn_udp_gro_enable(fd) == 0)
            c->gro_enabled = 1;
        else
            c->gro_errno = errno;
    }
    c->gso_allowed = mqvpn_tx_batch_enabled(o.udp_gso);
    if (c->gso_allowed && !g_gso_probed) {
        g_gso_probed = 1;
        g_gso_available = mqvpn_udp_gso_probe();
        /* Logged only when GSO is allowed: e2e asserts its absence otherwise. */
        LOG_INF("%s", g_gso_available ? MQVPN_UDP_GSO_MARKER_ENABLED
                                      : MQVPN_UDP_GSO_MARKER_UNAVAILABLE);
    }
#else
    (void)label;
#endif
}

static int
bind_opts_valid(int fd, const mqvpn_bind_posix_opts_t *opts, void **out_ctx)
{
    if (fd < 0 || !opts || !out_ctx) return 0;
    if (opts->struct_size < offsetof(mqvpn_bind_posix_opts_t, udp_gso) + sizeof(int))
        return 0;
    return 1;
}

/* ── TX ── */

/* The kernel dropped the datagram but the socket still works: a netfilter or
 * eBPF verdict (EPERM), or no buffer or memory (ENOBUFS, ENOMEM). Treat it as
 * a lost packet: as a hard error xquic would close the connection. Route and
 * socket errors stay hard errors. */
static int
send_errno_drops_datagram(int e)
{
    return e == EPERM || e == ENOBUFS || e == ENOMEM;
}

/* Counts the dropped datagram as sent; logs only when the errno differs from
 * the last one logged on this socket. */
static int
bind_send_dropped(bind_common_t *c, int e)
{
    if (e != c->send_errno_logged) {
        c->send_errno_logged = e;
        char lbl[32];
        LOG_WRN("bind-posix: send on %s: %s, datagram dropped",
                bind_label(c, lbl, sizeof(lbl)), strerror(e));
    }
    return 1;
}

/* Send up to BIND_POSIX_MAX_BATCH datagrams; returns the sent prefix length.
 * gso_disabled is the caller's sticky slot (per path / per scope). warned makes
 * the fallback WARN one-shot when the slot is not sticky (server scope 0);
 * NULL otherwise. */
static int
bind_send(bind_common_t *c, int *gso_disabled, int *warned, const mqvpn_datagram_t *bufs,
          unsigned n, const struct sockaddr *peer, socklen_t peer_len,
          const mqvpn_udp_local_t *src)
{
    if (n == 0) return MQVPN_TX_FAILED; /* precondition violated */
    if (n > BIND_POSIX_MAX_BATCH) n = BIND_POSIX_MAX_BATCH;
#if defined(__linux__)
    int use_gso = c->gso_allowed && g_gso_available;
    if (n == 1) {
        /* Plain sendto(): a run of one never uses GSO. */
        ssize_t r;
        if (src && src->family) {
            r = mqvpn_udp_send_one_from(c->fd, bufs[0].data, bufs[0].len, peer, peer_len,
                                        src);
        } else {
            do {
                r = BIND_SENDTO(c->fd, bufs[0].data, bufs[0].len, MSG_DONTWAIT, peer,
                                peer_len);
            } while (r < 0 && errno == EINTR);
        }
        if (r >= 0) {
            c->tx.tx_sends++;
            c->tx.tx_datagrams++;
            return 1;
        }
        if (errno == EAGAIN || errno == EWOULDBLOCK) return MQVPN_TX_WOULD_BLOCK;
        /* too large for the interface with DF set (PMTUD): a lost packet */
        if (errno == EMSGSIZE) return 1;
        int e = errno;
        if (send_errno_drops_datagram(e)) return bind_send_dropped(c, e);
        /* Hard failure. Log only a change of errno: a dead interface fails
         * every packet. */
        if (e != c->send_errno_logged) {
            c->send_errno_logged = e;
            char lbl1[32];
            LOG_ERR("bind-posix: send on %s: %s", bind_label(c, lbl1, sizeof(lbl1)),
                    strerror(e));
        }
        return MQVPN_TX_FAILED;
    }
    struct iovec iov[BIND_POSIX_MAX_BATCH];
    for (unsigned i = 0; i < n; i++) {
        iov[i].iov_base = (void *)bufs[i].data;
        iov[i].iov_len = bufs[i].len;
    }
    mqvpn_tx_counters_t tx = {0};
    int was_gso = use_gso && !*gso_disabled;
    ssize_t r = mqvpn_udp_send_batch_from(c->fd, iov, n, peer, peer_len, use_gso,
                                          gso_disabled, &tx, src);
    /* Captured before any LOG_* call: the log write path can clobber errno,
     * and the hard-error branch below is the only diagnostic that reports
     * it. Meaningful only when r == MQVPN_SEND_ERR. */
    int send_errno = errno;
    if (was_gso && *gso_disabled && !(warned && *warned)) {
        /* Once per sticky slot (per ctx for scope 0); never when GSO is off. */
        if (warned) *warned = 1;
        char lbl[32];
        LOG_WRN("udp-gso: runtime GSO failure (%s), sticky fallback to sendmmsg on %s",
                strerror(*gso_disabled), bind_label(c, lbl, sizeof(lbl)));
    }
    c->tx.tx_sends += tx.sends;
    c->tx.tx_datagrams += tx.datagrams;
    if (r > 0) return (int)r;
    if (r == MQVPN_SEND_EAGAIN) return MQVPN_TX_WOULD_BLOCK;
    /* The first datagram was turned away: that one is lost. */
    if (send_errno_drops_datagram(send_errno)) return bind_send_dropped(c, send_errno);
    /* The only log of a hard batch errno (xquic's line has none). Log only a
     * change of errno, as above. */
    if (send_errno != c->send_errno_logged) {
        c->send_errno_logged = send_errno;
        char errlbl[32];
        LOG_ERR("bind-posix: batch send on %s: %s", bind_label(c, errlbl, sizeof(errlbl)),
                strerror(send_errno));
    }
    return MQVPN_TX_FAILED;
#else
    (void)gso_disabled;
    (void)warned;
    (void)src;
    unsigned sent = 0;
    for (; sent < n; sent++) {
        ssize_t r;
        do {
            r = BIND_SENDTO(c->fd, bufs[sent].data, bufs[sent].len, MSG_DONTWAIT, peer,
                            peer_len);
        } while (r < 0 && errno == EINTR);
        /* too large for the interface with DF set (PMTUD): a lost packet */
        if (r < 0 && errno == EMSGSIZE) continue;
        if (r < 0 && send_errno_drops_datagram(errno)) {
            bind_send_dropped(c, errno);
            continue;
        }
        if (r < 0) break;
        c->tx.tx_sends++;
        c->tx.tx_datagrams++;
    }
    if (sent > 0) return (int)sent;
    return (errno == EAGAIN || errno == EWOULDBLOCK) ? MQVPN_TX_WOULD_BLOCK
                                                     : MQVPN_TX_FAILED;
#endif
}

/* ── RX ── */

typedef void (*bind_deliver_fn)(void *arg, const uint8_t *pkt, size_t len,
                                const struct sockaddr *peer, socklen_t peer_len);

/* One receive into buf (BIND_POSIX_RX_BUF bytes); deliver == NULL drains
 * without delivering. Returns 1/0/-1 per the header contract and reports the
 * delivered-datagram count for the caller's budget accounting. Truncated
 * aggregates are dropped (counted as one unit of work, delivered 0) exactly
 * as the platform loop did. The caller owns buf so that a drain loop reserves
 * the 64 KiB once, not once per receive (with -fstack-clash-protection each
 * reservation writes to all 16 of its pages). */
/* @local (nullable) gets the address the datagram arrived at before it is
 * delivered, so that replies sent during the delivery can leave from it. */
static int
bind_recv_one(bind_common_t *c, uint8_t *buf, bind_deliver_fn deliver, void *arg,
              unsigned *delivered, mqvpn_udp_local_t *local)
{
    struct sockaddr_storage peer;
    socklen_t peer_len = sizeof(peer);
    size_t seg = 0;
    ssize_t n;
    *delivered = 0;
#if defined(__linux__)
    uint32_t drops = c->rx_queue_last;
    // codeql[cpp/uncontrolled-allocation-size] caller buffer of BIND_POSIX_RX_BUF bytes
    n = mqvpn_udp_recv_segmented_to(c->fd, buf, BIND_POSIX_RX_BUF,
                                    (struct sockaddr *)&peer, &peer_len, &seg, &drops,
                                    local);
    /* The kernel reports a wrapping 32-bit total; sum its forward steps. Since
     * Linux 6.18 an older total can arrive after a newer one (per-NUMA reads),
     * so a backward step (signed 32-bit difference) is skipped. */
    int32_t d = (int32_t)(drops - c->rx_queue_last);
    if (d > 0) {
        c->rx_queue_drops += (uint32_t)d;
        c->rx_queue_last = drops;
    }
    if (n == MQVPN_RECV_DROP) {
        char dlbl[32];
        LOG_DBG("bind-posix: truncated datagram dropped on %s",
                bind_label(c, dlbl, sizeof(dlbl)));
        return 1;
    }
#else
    if (local) local->family = 0;
    do {
        n = recvfrom(c->fd, buf, BIND_POSIX_RX_BUF, MSG_DONTWAIT,
                     (struct sockaddr *)&peer, &peer_len);
    } while (n < 0 && errno == EINTR);
#endif
    if (n < 0) return (errno == EAGAIN || errno == EWOULDBLOCK) ? 0 : -1;
    if (n == 0) return 0;
    if (!deliver) return 1; /* consumed, not delivered: one unit of work, no counters */

    c->rx_receives++;
    size_t sl;
    for (size_t off = 0; (sl = gro_seg_len_portable((size_t)n, seg, off)) > 0;
         off += sl) {
        deliver(arg, buf + off, sl, (const struct sockaddr *)&peer, peer_len);
        c->rx_datagrams++;
        (*delivered)++;
    }
    return 1;
}

static int
bind_drain(bind_common_t *c, bind_deliver_fn deliver, void *arg, int budget,
           mqvpn_udp_local_t *local)
{
    uint8_t buf[BIND_POSIX_RX_BUF];
    int receives = 0;
    while (budget > 0) {
        unsigned delivered = 0;
        int r = bind_recv_one(c, buf, deliver, arg, &delivered, local);
        if (r < 0) return -1;
        if (r == 0) break;
        receives++;
        budget -= delivered > 0 ? (int)delivered : 1;
    }
    return receives;
}

/* ── client path ops ── */

typedef struct {
    mqvpn_client_t *client;
    mqvpn_path_handle_t handle;
} path_deliver_arg_t;

static void
path_deliver(void *arg, const uint8_t *pkt, size_t len, const struct sockaddr *peer,
             socklen_t peer_len)
{
    path_deliver_arg_t *a = (path_deliver_arg_t *)arg;
    mqvpn_client_on_socket_recv(a->client, a->handle, pkt, len, peer, peer_len);
}

static int
path_ops_send(void *vctx, const mqvpn_datagram_t *bufs, unsigned n,
              const struct sockaddr *peer, socklen_t peer_len)
{
    bind_path_ctx_t *ctx = (bind_path_ctx_t *)vctx;
    if (!ctx) return MQVPN_TX_FAILED;
    return bind_send(&ctx->c, &ctx->gso_disabled, NULL, bufs, n, peer, peer_len, NULL);
}

static int
path_ops_get_stats(void *vctx, mqvpn_transport_stats_t *out)
{
    bind_path_ctx_t *ctx = (bind_path_ctx_t *)vctx;
    if (!ctx) return MQVPN_ERR_INVALID_ARG;
    *out = ctx->c.tx;
    return MQVPN_OK;
}

static void
path_ops_release(void *vctx)
{
    free(vctx); /* never closes the borrowed fd */
}

int
mqvpn_bind_posix_path_new(int fd, const mqvpn_bind_posix_opts_t *opts, void **out_ctx)
{
    if (!bind_opts_valid(fd, opts, out_ctx)) return MQVPN_ERR_INVALID_ARG;
    bind_path_ctx_t *ctx = BIND_CALLOC(1, sizeof(*ctx));
    if (!ctx) return MQVPN_ERR_NO_MEMORY;
    if (bind_apply_dontfrag(fd, opts) < 0) {
        LOG_ERR("bind-posix: cannot set DF on fd %d: %s", fd, strerror(errno));
        free(ctx);
        return MQVPN_ERR_INVALID_STATE;
    }
    bind_common_init(&ctx->c, fd, opts);
    *out_ctx = ctx;
    return MQVPN_OK;
}

const mqvpn_path_ops_t *
mqvpn_bind_posix_path_ops(void)
{
    static const mqvpn_path_ops_t ops = {
        .struct_size = sizeof(mqvpn_path_ops_t),
        .send = path_ops_send,
        .get_stats = path_ops_get_stats,
        .release = path_ops_release,
    };
    return &ops;
}

void
mqvpn_bind_posix_path_free(void *ctx)
{
    path_ops_release(ctx);
}

int
mqvpn_bind_posix_path_gro_enabled(const void *ctx)
{
    return ctx ? ((const bind_path_ctx_t *)ctx)->c.gro_enabled : 0;
}

int
mqvpn_bind_posix_path_gro_errno(const void *ctx)
{
    return ctx ? ((const bind_path_ctx_t *)ctx)->c.gro_errno : 0;
}

static void
bind_fill_stats(const bind_common_t *c, mqvpn_bind_posix_stats_t *out)
{
    /* NULL is a programming error. struct_size comes from a possibly older
     * caller: below sizeof(uint32_t) even the write-back would overflow. */
    assert(c != NULL && out != NULL && "bind-posix: get_stats called with NULL");
    if (!c || !out || out->struct_size < sizeof(uint32_t)) return;
    mqvpn_bind_posix_stats_t full = {
        .struct_size = sizeof(full),
        .tx = c->tx,
        .rx_receives = c->rx_receives,
        .rx_datagrams = c->rx_datagrams,
        .rx_queue_drops = c->rx_queue_drops,
    };
    size_t copy = out->struct_size < sizeof(full) ? out->struct_size : sizeof(full);
    memcpy(out, &full, copy);
    out->struct_size = (uint32_t)copy;
}

void
mqvpn_bind_posix_path_get_stats(const void *ctx, mqvpn_bind_posix_stats_t *out)
{
    bind_fill_stats(ctx ? &((const bind_path_ctx_t *)ctx)->c : NULL, out);
}

int
mqvpn_bind_posix_path_recv_one(void *vctx, mqvpn_client_t *client,
                               mqvpn_path_handle_t handle)
{
    bind_path_ctx_t *ctx = (bind_path_ctx_t *)vctx;
    if (!ctx || !client) return -1;
    path_deliver_arg_t a = {client, handle};
    uint8_t buf[BIND_POSIX_RX_BUF];
    unsigned delivered;
    return bind_recv_one(&ctx->c, buf, handle >= 0 ? path_deliver : NULL, &a, &delivered,
                         NULL);
}

int
mqvpn_bind_posix_path_drain(void *vctx, mqvpn_client_t *client,
                            mqvpn_path_handle_t handle, int budget)
{
    bind_path_ctx_t *ctx = (bind_path_ctx_t *)vctx;
    if (!ctx || !client) return -1;
    path_deliver_arg_t a = {client, handle};
    return bind_drain(&ctx->c, handle >= 0 ? path_deliver : NULL, &a, budget, NULL);
}

/* ── server transport ops ── */

static size_t
scope_hash(uint64_t k, size_t cap)
{
    k ^= k >> 33; /* splitmix-style finaliser: scopes are sequential integers */
    k *= 0xff51afd7ed558ccdULL;
    k ^= k >> 33;
    return (size_t)k & (cap - 1);
}

static bind_scope_entry_t *
scope_find(bind_server_ctx_t *s, mqvpn_server_tx_scope_t scope)
{
    if (!s->cap) return NULL;
    for (size_t i = scope_hash(scope, s->cap);; i = (i + 1) & (s->cap - 1)) {
        if (s->tab[i].scope == 0) return NULL;
        if (s->tab[i].scope == scope) return &s->tab[i];
    }
}

static int
scope_grow(bind_server_ctx_t *s)
{
    size_t ncap = s->cap ? s->cap * 2 : 16;
    bind_scope_entry_t *nt = BIND_CALLOC(ncap, sizeof(*nt));
    if (!nt) return -1;
    for (size_t i = 0; i < s->cap; i++) {
        if (s->tab[i].scope == 0) continue;
        size_t j = scope_hash(s->tab[i].scope, ncap);
        while (nt[j].scope)
            j = (j + 1) & (ncap - 1);
        nt[j] = s->tab[i];
    }
    free(s->tab);
    s->tab = nt;
    s->cap = ncap;
    return 0;
}

static void
scope_insert(bind_server_ctx_t *s, mqvpn_server_tx_scope_t scope, int gso_disabled)
{
    if ((s->n + 1) * 2 > s->cap && scope_grow(s) < 0) {
        /* Out of memory: GSO off for every scope rather than retry a known-bad
         * path on every send. */
        s->gso_disabled_all = gso_disabled;
        LOG_WRN("udp-gso: scope table allocation failed, GSO disabled for all peers");
        return;
    }
    /* 0 is the empty-slot marker; callers never insert it. */
    assert(scope != 0);
    size_t i = scope_hash(scope, s->cap);
    while (s->tab[i].scope)
        i = (i + 1) & (s->cap - 1);
    s->tab[i].scope = scope;
    s->tab[i].gso_disabled = gso_disabled;
    s->n++;
}

static void
scope_remove(bind_server_ctx_t *s, mqvpn_server_tx_scope_t scope)
{
    if (!s->cap) return;
    size_t i = scope_hash(scope, s->cap);
    while (s->tab[i].scope != scope) {
        if (s->tab[i].scope == 0) return;
        i = (i + 1) & (s->cap - 1);
    }
    /* Backward-shift deletion: pull later entries of the same probe run
     * back so lookups never cross an empty slot they must not. */
    size_t j = i;
    for (;;) {
        j = (j + 1) & (s->cap - 1);
        if (s->tab[j].scope == 0) break;
        size_t h = scope_hash(s->tab[j].scope, s->cap);
        int home_in_gap = (i <= j) ? (h > i && h <= j) : (h > i || h <= j);
        if (!home_in_gap) {
            s->tab[i] = s->tab[j];
            i = j;
        }
    }
    s->tab[i].scope = 0;
    s->tab[i].gso_disabled = 0;
    s->n--;
}

/* 0 with @k set for an IPv4 or IPv6 peer, else -1. */
static int
src_key(const struct sockaddr *peer, bind_src_key_t *k)
{
    memset(k, 0, sizeof(*k));
    if (peer->sa_family == AF_INET) {
        const struct sockaddr_in *a = (const struct sockaddr_in *)peer;
        k->port = a->sin_port;
        memcpy(k->addr, &a->sin_addr, 4);
    } else if (peer->sa_family == AF_INET6) {
        const struct sockaddr_in6 *a = (const struct sockaddr_in6 *)peer;
        k->port = a->sin6_port;
        memcpy(k->addr, &a->sin6_addr, 16);
    } else {
        return -1;
    }
    k->family = peer->sa_family;
    return 0;
}

static bind_src_entry_t *
src_set(bind_server_ctx_t *s, const bind_src_key_t *k)
{
    uint64_t h = 0xcbf29ce484222325ULL; /* FNV-1a */
    const uint8_t *p = (const uint8_t *)k;
    for (size_t i = 0; i < sizeof(*k); i++)
        h = (h ^ p[i]) * 0x100000001b3ULL;
    return &s->src[(h & (BIND_SRC_SETS - 1)) * BIND_SRC_WAYS];
}

/* @peer sent to @local: replies to it leave from there. Replaces the entry
 * of the set's peer heard from longest ago. */
static void
src_learn(bind_server_ctx_t *s, const struct sockaddr *peer,
          const mqvpn_udp_local_t *local)
{
    bind_src_key_t k;
    if (!local->family || src_key(peer, &k) < 0) return;
    if (!s->src) {
        s->src = BIND_CALLOC(BIND_SRC_SETS * BIND_SRC_WAYS, sizeof(*s->src));
        if (!s->src) {
            s->pktinfo = 0; /* the kernel's sources, as before */
            LOG_WRN(
                "bind-posix: source table allocation failed, replies use routed sources");
            return;
        }
    }
    bind_src_entry_t *set = src_set(s, &k), *e = &set[0];
    for (int i = 0; i < BIND_SRC_WAYS; i++) {
        if (memcmp(&set[i].key, &k, sizeof(k)) == 0) {
            e = &set[i];
            break;
        }
        if (set[i].used < e->used) e = &set[i];
    }
    e->key = k;
    e->local = *local;
    e->used = ++s->src_clock;
}

/* The address @peer last sent to, NULL when not known. */
static const mqvpn_udp_local_t *
src_find(bind_server_ctx_t *s, const struct sockaddr *peer)
{
    bind_src_key_t k;
    if (!s->pktinfo || !s->src || src_key(peer, &k) < 0) return NULL;
    bind_src_entry_t *set = src_set(s, &k);
    for (int i = 0; i < BIND_SRC_WAYS; i++)
        if (memcmp(&set[i].key, &k, sizeof(k)) == 0) return &set[i].local;
    return NULL;
}

static int
server_ops_send(void *vctx, mqvpn_server_tx_scope_t scope, const mqvpn_datagram_t *bufs,
                unsigned n, const struct sockaddr *peer, socklen_t peer_len)
{
    bind_server_ctx_t *s = (bind_server_ctx_t *)vctx;
    if (!s) return MQVPN_TX_FAILED;
    bind_scope_entry_t *e = scope != 0 ? scope_find(s, scope) : NULL;
    int disabled = s->gso_disabled_all ? s->gso_disabled_all : (e ? e->gso_disabled : 0);
    int r = bind_send(&s->c, &disabled, scope == 0 ? &s->scope0_warned : NULL, bufs, n,
                      peer, peer_len, src_find(s, peer));
    /* Persist a new sticky failure ONLY for a real scope; scope 0 gets the
     * per-call fallback and no entry (release_scope(0) is never called). */
    if (disabled && !e && scope != 0 && !s->gso_disabled_all)
        scope_insert(s, scope, disabled);
    return r;
}

static void
server_ops_release_scope(void *vctx, mqvpn_server_tx_scope_t scope)
{
    bind_server_ctx_t *s = (bind_server_ctx_t *)vctx;
    if (!s || scope == 0) return;
    scope_remove(s, scope);
}

static int
server_ops_get_stats(void *vctx, mqvpn_transport_stats_t *out)
{
    bind_server_ctx_t *s = (bind_server_ctx_t *)vctx;
    if (!s) return MQVPN_ERR_INVALID_ARG;
    *out = s->c.tx;
    return MQVPN_OK;
}

static void
server_ops_release(void *vctx)
{
    bind_server_ctx_t *s = (bind_server_ctx_t *)vctx;
    if (!s) return;
    free(s->tab);
    free(s->src);
    free(s);
}

int
mqvpn_bind_posix_server_new(int fd, const mqvpn_bind_posix_opts_t *opts, void **out_ctx)
{
    if (!bind_opts_valid(fd, opts, out_ctx)) return MQVPN_ERR_INVALID_ARG;
    bind_server_ctx_t *s = BIND_CALLOC(1, sizeof(*s));
    if (!s) return MQVPN_ERR_NO_MEMORY;
    if (bind_apply_dontfrag(fd, opts) < 0) {
        LOG_ERR("bind-posix: cannot set DF on fd %d: %s", fd, strerror(errno));
        free(s);
        return MQVPN_ERR_INVALID_STATE;
    }
    bind_common_init(&s->c, fd, opts);
#if defined(__linux__)
    /* Bound to one address, the kernel already sends from it. */
    struct sockaddr_storage ss;
    socklen_t ss_len = sizeof(ss);
    if (getsockname(fd, (struct sockaddr *)&ss, &ss_len) == 0) {
        int wild = (ss.ss_family == AF_INET &&
                    ((struct sockaddr_in *)&ss)->sin_addr.s_addr == htonl(INADDR_ANY)) ||
                   (ss.ss_family == AF_INET6 &&
                    IN6_IS_ADDR_UNSPECIFIED(&((struct sockaddr_in6 *)&ss)->sin6_addr));
        if (wild && mqvpn_udp_pktinfo_enable(fd, ss.ss_family) == 0)
            s->pktinfo = 1;
        else if (wild)
            LOG_WRN("bind-posix: no pktinfo (%s): replies use routed sources",
                    strerror(errno));
    }
#endif
    *out_ctx = s;
    return MQVPN_OK;
}

const mqvpn_server_transport_ops_t *
mqvpn_bind_posix_server_ops(void)
{
    static const mqvpn_server_transport_ops_t ops = {
        .struct_size = sizeof(mqvpn_server_transport_ops_t),
        .send = server_ops_send,
        .release_scope = server_ops_release_scope,
        .get_stats = server_ops_get_stats,
        .release = server_ops_release,
    };
    return &ops;
}

void
mqvpn_bind_posix_server_free(void *ctx)
{
    server_ops_release(ctx);
}

int
mqvpn_bind_posix_server_gro_enabled(const void *ctx)
{
    return ctx ? ((const bind_server_ctx_t *)ctx)->c.gro_enabled : 0;
}

int
mqvpn_bind_posix_server_gro_errno(const void *ctx)
{
    return ctx ? ((const bind_server_ctx_t *)ctx)->c.gro_errno : 0;
}

void
mqvpn_bind_posix_server_get_stats(const void *ctx, mqvpn_bind_posix_stats_t *out)
{
    bind_fill_stats(ctx ? &((const bind_server_ctx_t *)ctx)->c : NULL, out);
}

typedef struct {
    bind_server_ctx_t *s;
    mqvpn_server_t *server;
    mqvpn_udp_local_t local; /* where the datagram being delivered arrived */
} server_deliver_arg_t;

static void
server_deliver(void *arg, const uint8_t *pkt, size_t len, const struct sockaddr *peer,
               socklen_t peer_len)
{
    server_deliver_arg_t *a = (server_deliver_arg_t *)arg;
    /* Before the delivery, whose replies may be sent at once. */
    if (a->local.family) src_learn(a->s, peer, &a->local);
    mqvpn_server_on_socket_recv(a->server, pkt, len, peer, peer_len);
}

int
mqvpn_bind_posix_server_recv_one(void *vctx, mqvpn_server_t *server)
{
    bind_server_ctx_t *s = (bind_server_ctx_t *)vctx;
    if (!s || !server) return -1;
    uint8_t buf[BIND_POSIX_RX_BUF];
    unsigned delivered;
    server_deliver_arg_t a = {s, server, {0}};
    return bind_recv_one(&s->c, buf, server_deliver, &a, &delivered,
                         s->pktinfo ? &a.local : NULL);
}

int
mqvpn_bind_posix_server_drain(void *vctx, mqvpn_server_t *server, int budget)
{
    bind_server_ctx_t *s = (bind_server_ctx_t *)vctx;
    if (!s || !server) return -1;
    server_deliver_arg_t a = {s, server, {0}};
    return bind_drain(&s->c, server_deliver, &a, budget, s->pktinfo ? &a.local : NULL);
}

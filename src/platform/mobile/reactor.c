// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2026 mp0rta and mqvpn contributors

/* reactor.c — see reactor.h. The OS-independent core: the OS half
 * (reactor_<os>.c) supplies the wait, the wake and the TUN I/O through
 * reactor_os.h. */

#include "reactor.h"
#include "reactor_os.h"

#include "log.h"
#include "mqvpn_bind_posix.h"

#include <assert.h>
#include <errno.h>
#include <fcntl.h>
#include <inttypes.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>

#define RX_LINE_FMT "reactor: udp-rx: receives=%" PRIu64 " datagrams=%" PRIu64

static reactor_entry_t *
find_entry(mqvpn_mobile_reactor_t *r, mqvpn_path_handle_t handle)
{
    for (int i = 0; i < MQVPN_MAX_PATHS; i++) {
        if (r->e[i].state != MQVPN_REACTOR_ENTRY_FREE && r->e[i].handle == handle)
            return &r->e[i];
    }
    return NULL;
}

static void
read_rx(const reactor_entry_t *e, uint64_t *receives, uint64_t *datagrams)
{
    mqvpn_bind_posix_stats_t st;
    memset(&st, 0, sizeof(st));
    st.struct_size = sizeof(st);
    mqvpn_bind_posix_path_get_stats(e->ctx, &st);
    *receives = st.rx_receives;
    *datagrams = st.rx_datagrams;
}

mqvpn_mobile_reactor_t *
mqvpn_mobile_reactor_new(void)
{
    mqvpn_mobile_reactor_t *r = calloc(1, sizeof(*r));
    if (!r) return NULL;
    if (reactor_os_open(r) < 0) {
        free(r);
        return NULL;
    }
    r->tun_fd = -1;
    return r;
}

void
mqvpn_mobile_reactor_free(mqvpn_mobile_reactor_t *r)
{
    if (!r) return;
    int live = 0;
    for (int i = 0; i < MQVPN_MAX_PATHS; i++)
        if (r->e[i].state != MQVPN_REACTOR_ENTRY_FREE) live++;
    assert(live == 0 && "reactor: freed with live entries; destroy the client first");
    if (live)
        LOG_WRN("reactor: freed with %d live entries (leaked, never freed here)", live);
    reactor_os_close(r);
    free(r);
}

int
mqvpn_mobile_reactor_wake(mqvpn_mobile_reactor_t *r)
{
    return reactor_os_wake(r);
}

static int
tun_readable(const mqvpn_client_t *client)
{
    mqvpn_interest_t in = {.struct_size = sizeof(in)};
    return mqvpn_client_get_interest(client, &in) == MQVPN_OK && in.tun_readable;
}

/* Left alone, a dead TUN reports an event on every wait: it is no longer
 * read, written or watched, and the library is told. */
static void
give_up_tun(mqvpn_mobile_reactor_t *r, mqvpn_client_t *client, const char *why)
{
    LOG_WRN("reactor: tun: fd %d: %s; no longer read or written", r->tun_fd, why);
    reactor_os_unwatch_tun(r);
    r->tun_fd = -1;
    (void)mqvpn_client_set_tun_active(client, 0, -1);
}

/* Up to one budget of packets from the TUN into the client. Returns 1 if a
 * packet was read. */
static int
drain_tun(mqvpn_mobile_reactor_t *r, mqvpn_client_t *client)
{
    int got = 0;
    for (int i = 0; i < REACTOR_DRAIN_BUDGET; i++) {
        /* r->tun_fd, not the number that was polled: a callback the library
         * fired from a path drain in this same wait() (tunnel_config_ready on
         * a reconnect) may have replaced the TUN and closed the previous one. */
        ssize_t len = reactor_os_tun_read(r->tun_fd, r->tun_buf, sizeof(r->tun_buf));
        if (len > 0) {
            got = 1;
            if (mqvpn_client_on_tun_packet(client, r->tun_buf, (size_t)len) ==
                MQVPN_ERR_AGAIN)
                break;
            continue;
        }
        if (len == REACTOR_TUN_SKIP) continue;
        if (len < 0 && errno == EINTR) continue;
        if (len < 0 && (errno == EAGAIN || errno == EWOULDBLOCK)) break;
        give_up_tun(r, client, len == 0 ? "end of file" : strerror(errno));
        break;
    }
    return got;
}

int
mqvpn_mobile_reactor_wait(mqvpn_mobile_reactor_t *r, mqvpn_client_t *client,
                          int timeout_ms)
{
    if (!client) {
        for (int i = 0; i < MQVPN_MAX_PATHS; i++)
            if (r->e[i].state == MQVPN_REACTOR_ENTRY_ATTACHED)
                return -1; /* contract: NULL client only with nothing attached */
    }
    int tun_wanted = client && r->tun_fd >= 0 && tun_readable(client);
    reactor_ready_t ready;
    memset(&ready, 0, sizeof(ready));
    if (reactor_os_wait(r, tun_wanted, timeout_ms, &ready) < 0) return -1;

    int drains = 0;
    for (int i = 0; i < MQVPN_MAX_PATHS; i++) { /* table order, as the wait set was */
        reactor_entry_t *e = &r->e[i];
        if (ready.path[i] == REACTOR_PATH_GONE) {
            /* The number is no longer open: someone closed it behind the
             * platform. Stop polling it; the platform learns the handle from
             * take_bad_fd() and finishes the removal without closing. */
            e->state = MQVPN_REACTOR_ENTRY_INVALID;
            LOG_WRN("reactor: path[%" PRId64 "] (%s): fd %d is not open (POLLNVAL); "
                    "removed from the poll set",
                    e->handle, e->tag, e->fd);
            continue;
        }
        if (ready.path[i] == REACTOR_PATH_READY) {
            /* Only set_tun may run from a callback inside a drain, so an entry
             * reported READY is still ATTACHED. */
            assert(e->state == MQVPN_REACTOR_ENTRY_ATTACHED &&
                   "reactor: lifecycle call from a drain callback");
            if (e->state != MQVPN_REACTOR_ENTRY_ATTACHED) continue;
            /* A pending socket error is consumed only by a receive; draining
             * on POLLIN alone would spin. Hard errors are ignored, as on
             * Linux: the network monitor owns drop detection. */
            (void)mqvpn_bind_posix_path_drain(e->ctx, client, e->handle,
                                              REACTOR_DRAIN_BUDGET);
            drains++;
        }
    }
    if (ready.wake) reactor_os_consume_wake(r); /* after the drains */
    /* A failed filter change means the TUN's registration is gone (closed
     * behind the reactor): sent again, it would end every wait at once. */
    if (ready.tun_err) {
        give_up_tun(r, client, strerror(ready.tun_err));
    } else if (ready.tun) {
        /* Any event, an error included: the read tells a packet from a dead
         * TUN. */
        drains += drain_tun(r, client);
    }
    return drains;
}

mqvpn_path_handle_t
mqvpn_mobile_reactor_take_bad_fd(mqvpn_mobile_reactor_t *r)
{
    for (int i = 0; i < MQVPN_MAX_PATHS; i++) {
        if (r->e[i].state == MQVPN_REACTOR_ENTRY_INVALID) {
            r->e[i].state = MQVPN_REACTOR_ENTRY_DETACHED;
            return r->e[i].handle;
        }
    }
    return -1;
}

mqvpn_path_handle_t
mqvpn_mobile_reactor_add_path(mqvpn_mobile_reactor_t *r, mqvpn_client_t *client, int fd,
                              const char *iface, int gso_policy, int gro_policy,
                              uint32_t path_flags, mqvpn_add_path_outcome_t *outcome)
{
    reactor_entry_t *e = NULL;
    for (int i = 0; i < MQVPN_MAX_PATHS; i++) {
        if (r->e[i].state == MQVPN_REACTOR_ENTRY_FREE) {
            e = &r->e[i];
            break;
        }
    }
    if (!e) {
        LOG_ERR("reactor: add_path(%s): table full", iface ? iface : "");
        return -1;
    }
    memset(e, 0, sizeof(*e));
    snprintf(e->tag, sizeof(e->tag), "%s", (iface && iface[0]) ? iface : "path");

    mqvpn_path_desc_t desc;
    memset(&desc, 0, sizeof(desc));
    desc.struct_size = sizeof(desc);
    snprintf(desc.iface, sizeof(desc.iface), "%s", iface ? iface : "");
    desc.flags = path_flags; /* MQVPN_PATH_FLAG_* */
    struct sockaddr_storage ss;
    socklen_t ss_len = sizeof(ss);
    /* On failure xquic learns the local address from the first packet. */
    if (getsockname(fd, (struct sockaddr *)&ss, &ss_len) != 0) {
        LOG_WRN("reactor: add_path(%s): getsockname: %s", e->tag, strerror(errno));
    } else if (ss_len > sizeof(desc.local_addr) || ss_len > sizeof(ss)) {
        /* Succeeded, so errno is stale: report the length instead. */
        LOG_WRN("reactor: add_path(%s): getsockname: address length %u too large", e->tag,
                (unsigned)ss_len);
    } else {
        memcpy(desc.local_addr, &ss, ss_len);
        desc.local_addr_len = ss_len;
    }

    mqvpn_bind_posix_opts_t bopts;
    memset(&bopts, 0, sizeof(bopts));
    bopts.struct_size = sizeof(bopts);
    bopts.udp_gso = gso_policy;
    bopts.udp_gro = gro_policy;
    bopts.socket_buf_bytes = 0; /* 0 = the bind's default 7 MiB request */
    snprintf(bopts.tag, sizeof(bopts.tag), "%s", e->tag);
    bopts.dont_fragment = mqvpn_client_pmtud_enabled(client);

    void *ctx = NULL;
    int brc = mqvpn_bind_posix_path_new(fd, &bopts, &ctx);
    if (brc != MQVPN_OK) {
        LOG_ERR("reactor: add_path(%s): transport setup failed: %s", e->tag,
                mqvpn_error_string(brc));
        memset(e, 0, sizeof(*e));
        return -1;
    }

    /* Watched before the library can use the path: a socket that cannot be
     * watched never becomes a library path. */
    if (reactor_os_watch_path(r, (int)(e - r->e), fd) < 0) {
        LOG_WRN("reactor: path (%s): fd %d cannot be watched: %s", e->tag, fd,
                strerror(errno));
        mqvpn_bind_posix_path_free(ctx);
        memset(e, 0, sizeof(*e));
        return -1;
    }

    mqvpn_add_path_outcome_t oc = MQVPN_ADD_PATH_OK;
    mqvpn_path_handle_t h =
        mqvpn_client_add_path(client, &desc, mqvpn_bind_posix_path_ops(), ctx, &oc);
    if (h < 0) {
        LOG_ERR("reactor: add_path(%s): library refused the path", e->tag);
        reactor_os_unwatch_path(r, fd);
        mqvpn_bind_posix_path_free(ctx); /* add failed: still ours */
        memset(e, 0, sizeof(*e));
        return -1;
    }
    e->state = MQVPN_REACTOR_ENTRY_ATTACHED;
    e->fd = fd;
    e->handle = h;
    e->ctx = ctx;
    if (outcome) *outcome = oc;
    if (oc != MQVPN_ADD_PATH_OK) {
        /* The ctx is library-owned now and the path is kept: the library's
         * retry timer or the platform's next Lost resolves it (the same
         * policy as the iOS PathBinder). */
        LOG_WRN("reactor: path[%" PRId64 "] (%s) activation outcome=%d, kept", h, e->tag,
                (int)oc);
    }
    if (gro_policy) {
        if (mqvpn_bind_posix_path_gro_enabled(ctx)) {
            LOG_INF("udp-gro: enabled on path[%" PRId64 "]", h);
        } else {
            LOG_INF("udp-gro: unavailable on path[%" PRId64
                    "] (%s); receiving one datagram per syscall",
                    h, strerror(mqvpn_bind_posix_path_gro_errno(ctx)));
        }
    }
    return h;
}

int
mqvpn_mobile_reactor_remove_path(mqvpn_mobile_reactor_t *r, mqvpn_client_t *client,
                                 mqvpn_path_handle_t handle)
{
    reactor_entry_t *e = find_entry(r, handle);
    if (!e || e->state == MQVPN_REACTOR_ENTRY_POISONED) return MQVPN_ERR_INVALID_ARG;
    /* Every non-FREE state reaches the library: on the bad-fd chain this is
     * the call that moves the slot to CLOSED_DROPPED so the core stops
     * sending; the library ignores a repeat. */
    if (e->state == MQVPN_REACTOR_ENTRY_ATTACHED) reactor_os_unwatch_path(r, e->fd);
    int rc = mqvpn_client_remove_path(client, handle);
    e->state = MQVPN_REACTOR_ENTRY_DETACHED;
    return rc;
}

int
mqvpn_mobile_reactor_path_released(mqvpn_mobile_reactor_t *r, mqvpn_client_t *client,
                                   mqvpn_path_handle_t handle)
{
    reactor_entry_t *e = find_entry(r, handle);
    if (!e || e->state != MQVPN_REACTOR_ENTRY_DETACHED) return MQVPN_ERR_INVALID_ARG;

    /* Read BEFORE the notification (the library finalises the ctx inside it)
     * and add only on MQVPN_OK, so a refused release cannot count twice at
     * the destroy-time harvest. */
    uint64_t rx_r, rx_d;
    read_rx(e, &rx_r, &rx_d);

    int rc = mqvpn_client_on_platform_path_released(client, handle);
    if (rc == MQVPN_OK) {
        r->rx_receives += rx_r;
        r->rx_datagrams += rx_d;
        LOG_INF("reactor: path[%" PRId64 "] (%s) released: receives=%" PRIu64
                " datagrams=%" PRIu64,
                handle, e->tag, rx_r, rx_d);
        memset(e, 0, sizeof(*e)); /* FREE; the library finalised the ctx */
        return MQVPN_OK;
    }
    if (rc == MQVPN_ERR_INVALID_ARG) {
        /* The library does not know a handle this table holds: ledger
         * corruption. Whether it still holds the ctx cannot be known here,
         * so the entry is never polled, dereferenced or reused again; the
         * caller ends the session (destroy clears the entry). */
        LOG_ERR("reactor: path[%" PRId64 "] (%s): unknown to the library; entry "
                "poisoned, session must end",
                handle, e->tag);
        e->state = MQVPN_REACTOR_ENTRY_POISONED;
        return MQVPN_REACTOR_POISONED;
    }
    LOG_WRN("reactor: path[%" PRId64 "] (%s): path_released returned %s; transport "
            "stays library-owned",
            handle, e->tag, mqvpn_error_string(rc));
    return rc;
}

int
mqvpn_mobile_reactor_set_tun(mqvpn_mobile_reactor_t *r, mqvpn_client_t *client, int fd)
{
    if (!client) return MQVPN_ERR_INVALID_ARG;
    int fl = fd >= 0 ? fcntl(fd, F_GETFL) : -1;
    if (fl < 0 || fcntl(fd, F_SETFL, fl | O_NONBLOCK) < 0) {
        LOG_ERR("reactor: tun: fd %d refused: %s", fd,
                fd >= 0 ? strerror(errno) : "not a descriptor");
        return MQVPN_ERR_INVALID_ARG;
    }
    /* The same fd again keeps its registration. */
    if (fd != r->tun_fd && reactor_os_watch_tun(r, fd) < 0) {
        LOG_ERR("reactor: tun: fd %d refused: cannot be watched: %s", fd,
                strerror(errno));
        return MQVPN_ERR_INVALID_ARG;
    }
    r->tun_fd = fd;
    r->tun_write_err_logged = 0;
    LOG_INF("reactor: tun: fd %d attached", fd);
    return mqvpn_client_set_tun_active(client, 1, fd);
}

void
mqvpn_mobile_reactor_tun_write(mqvpn_mobile_reactor_t *r, const uint8_t *pkt, size_t len)
{
    if (r->tun_fd < 0) return;
    int rc = reactor_os_tun_write(r->tun_fd, pkt, len);
    if (rc > 0) {
        r->tun_written++;
        return;
    }
    r->tun_dropped++; /* a full queue (0) is expected under load: not logged */
    if (rc < 0 && !r->tun_write_err_logged) {
        r->tun_write_err_logged = 1;
        LOG_WRN("reactor: tun: write to fd %d failed: %s", r->tun_fd, strerror(errno));
    }
}

/* Empties the table, forgets the TUN and zeroes the counters. */
static void
reset_table(mqvpn_mobile_reactor_t *r)
{
    memset(r->e, 0, sizeof(r->e));
    r->rx_receives = 0;
    r->rx_datagrams = 0;
    r->tun_fd = -1;
    r->tun_written = 0;
    r->tun_dropped = 0;
}

void
mqvpn_mobile_reactor_client_destroy(mqvpn_mobile_reactor_t *r, mqvpn_client_t *client)
{
    if (!client) {
        /* No client: nothing to harvest or destroy, the table is just cleared. */
        for (int i = 0; i < MQVPN_MAX_PATHS; i++)
            if (r->e[i].state == MQVPN_REACTOR_ENTRY_ATTACHED)
                reactor_os_unwatch_path(r, r->e[i].fd);
        if (r->tun_fd >= 0) reactor_os_unwatch_tun(r);
        reset_table(r);
        return;
    }
    uint64_t receives = r->rx_receives, datagrams = r->rx_datagrams;
    for (int i = 0; i < MQVPN_MAX_PATHS; i++) {
        reactor_entry_t *e = &r->e[i];
        if (e->state == MQVPN_REACTOR_ENTRY_ATTACHED) {
            reactor_os_unwatch_path(r, e->fd);
            e->state = MQVPN_REACTOR_ENTRY_DETACHED;
        }
        if (e->state == MQVPN_REACTOR_ENTRY_DETACHED ||
            e->state == MQVPN_REACTOR_ENTRY_INVALID) {
            /* Still library-owned: readable now, dangling after destroy. */
            uint64_t rx_r, rx_d;
            read_rx(e, &rx_r, &rx_d);
            receives += rx_r;
            datagrams += rx_d;
        }
        /* POISONED: never dereferenced. */
    }
    LOG_INF(RX_LINE_FMT, receives, datagrams);
    mqvpn_client_destroy(client); /* finalises every still-attached ctx */
    /* After the destroy: it can still write to the TUN (the hybrid lane resets
     * each live flow), and those packets count too. */
    LOG_INF("reactor: tun: written=%" PRIu64 " dropped=%" PRIu64, r->tun_written,
            r->tun_dropped);
    if (r->tun_fd >= 0) reactor_os_unwatch_tun(r);
    reset_table(r); /* forget_all: no pointer is followed */
}

int
mqvpn_mobile_reactor_entry_state(const mqvpn_mobile_reactor_t *r,
                                 mqvpn_path_handle_t handle)
{
    const reactor_entry_t *e = find_entry((mqvpn_mobile_reactor_t *)r, handle);
    return e ? (int)e->state : -1;
}

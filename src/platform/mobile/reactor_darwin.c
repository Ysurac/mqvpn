// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2026 mp0rta and mqvpn contributors

/* reactor_darwin.c — the reactor's OS half on Darwin (the iOS Network
 * Extension; the test runs it on macOS): a kqueue with an EVFILT_USER wake,
 * kevent() for the wait, and the utun's framing on the TUN (a 4-byte
 * address family in network byte order before every packet). See
 * reactor_os.h.
 *
 * Events are told apart by filter and descriptor, never by udata alone:
 * every change rewrites a knote's udata, so the TUN's EV_ENABLE with a NULL
 * udata would read as entry 0.
 *
 * How a failed change is seen: the watch and unwatch calls pass no event
 * list, so a failed change makes kevent() return -1 with errno (the unwatch
 * calls ignore it). The wait passes one, so its only change, the TUN's
 * EV_ENABLE or EV_DISABLE, fails as an EV_ERROR event with the errno in
 * data. */

#include "reactor_os.h"

#include "log.h"

#include <arpa/inet.h>
#include <errno.h>
#include <stdint.h>
#include <string.h>
#include <sys/event.h>
#include <sys/socket.h>
#include <sys/time.h>
#include <sys/uio.h>
#include <unistd.h>

/* One EVFILT_READ change on fd, with no event list: 0, or -1 with errno. */
static int
read_filter_change(int kq, int fd, int flags, void *udata)
{
    struct kevent ch;
    EV_SET(&ch, (uintptr_t)fd, EVFILT_READ, flags, 0, 0, udata);
    return kevent(kq, &ch, 1, NULL, 0, NULL);
}

int
reactor_os_open(mqvpn_mobile_reactor_t *r)
{
    r->os_fd = kqueue();
    if (r->os_fd < 0) {
        LOG_ERR("reactor: kqueue: %s", strerror(errno));
        return -1;
    }
    struct kevent ch;
    EV_SET(&ch, 0, EVFILT_USER, EV_ADD | EV_CLEAR, 0, 0, NULL);
    if (kevent(r->os_fd, &ch, 1, NULL, 0, NULL) < 0) {
        LOG_ERR("reactor: kqueue: %s", strerror(errno));
        close(r->os_fd);
        return -1;
    }
    r->os_tun_watched = -1;
    r->os_tun_on = 0;
    return 0;
}

void
reactor_os_close(mqvpn_mobile_reactor_t *r)
{
    close(r->os_fd);
}

int
reactor_os_wake(mqvpn_mobile_reactor_t *r)
{
    struct kevent ch;
    EV_SET(&ch, 0, EVFILT_USER, 0, NOTE_TRIGGER, 0, NULL);
    for (;;) {
        if (kevent(r->os_fd, &ch, 1, NULL, 0, NULL) == 0) return 0;
        if (errno == EINTR) continue;
        /* Any thread: the once-only latch is an atomic exchange. */
        if (!__atomic_exchange_n(&r->wake_err_logged, 1, __ATOMIC_RELAXED))
            LOG_ERR("reactor: wake: %s", strerror(errno));
        return -1;
    }
}

void
reactor_os_consume_wake(mqvpn_mobile_reactor_t *r)
{
    /* EV_CLEAR: the event that reported the wake already reset it. */
    (void)r;
}

int
reactor_os_watch_path(mqvpn_mobile_reactor_t *r, int slot, int fd)
{
    /* Level-triggered: a drain cut by the budget fires again. Paths get no
     * later change, so their udata stays the slot. */
    return read_filter_change(r->os_fd, fd, EV_ADD, (void *)(intptr_t)slot);
}

void
reactor_os_unwatch_path(mqvpn_mobile_reactor_t *r, int fd)
{
    (void)read_filter_change(r->os_fd, fd, EV_DELETE, NULL);
}

int
reactor_os_watch_tun(mqvpn_mobile_reactor_t *r, int fd)
{
    /* Disabled until the wait sees the library wants it read. */
    if (read_filter_change(r->os_fd, fd, EV_ADD | EV_DISABLE, NULL) < 0) return -1;
    if (r->os_tun_watched >= 0 && r->os_tun_watched != fd)
        (void)read_filter_change(r->os_fd, r->os_tun_watched, EV_DELETE, NULL);
    r->os_tun_watched = fd;
    r->os_tun_on = 0;
    return 0;
}

void
reactor_os_unwatch_tun(mqvpn_mobile_reactor_t *r)
{
    (void)read_filter_change(r->os_fd, r->os_tun_watched, EV_DELETE, NULL);
    r->os_tun_watched = -1;
    r->os_tun_on = 0;
}

int
reactor_os_wait(mqvpn_mobile_reactor_t *r, int tun_wanted, int timeout_ms,
                reactor_ready_t *ready)
{
    /* The TUN's filter follows tun_wanted. os_tun_on is -1 after an
     * interrupted or failed kevent(), whose change may or may not have been
     * applied: it differs from both values, so the next wait sends the
     * change again (enabling an enabled filter changes nothing). */
    struct kevent ch;
    int nch = 0;
    if (r->os_tun_watched >= 0 && tun_wanted != r->os_tun_on) {
        EV_SET(&ch, (uintptr_t)r->os_tun_watched, EVFILT_READ,
               tun_wanted ? EV_ENABLE : EV_DISABLE, 0, 0, NULL);
        nch = 1;
    }
    struct timespec ts;
    struct timespec *tsp = NULL;
    if (timeout_ms >= 0) {
        ts.tv_sec = timeout_ms / 1000;
        ts.tv_nsec = (long)(timeout_ms % 1000) * 1000000L;
        tsp = &ts;
    }

    struct kevent ev[MQVPN_MAX_PATHS + 2];
    int n = kevent(r->os_fd, &ch, nch, ev, MQVPN_MAX_PATHS + 2, tsp);
    if (n < 0) {
        r->os_tun_on = -1;
        if (errno == EINTR) return 0;
        if (!r->wait_err_logged) {
            r->wait_err_logged = 1;
            LOG_ERR("reactor: kevent: %s", strerror(errno));
        }
        return -1;
    }
    /* A failed change shows as EV_ERROR below; the core then gives the TUN
     * up and unwatches it, so nothing is sent again. */
    r->os_tun_on = tun_wanted;

    for (int i = 0; i < n; i++) {
        if (ev[i].flags & EV_ERROR) {
            /* Only the TUN's change is in the list. Logged by the core. */
            ready->tun_err = (int)ev[i].data;
        } else if (ev[i].filter == EVFILT_USER) {
            ready->wake = 1;
        } else if (ev[i].filter == EVFILT_READ &&
                   ev[i].ident == (uintptr_t)r->os_tun_watched) {
            if (tun_wanted) ready->tun = 1;
        } else if (ev[i].filter == EVFILT_READ) {
            /* Never REACTOR_PATH_GONE: a descriptor closed behind the
             * platform leaves the kqueue silently. */
            ready->path[(intptr_t)ev[i].udata] = REACTOR_PATH_READY;
        }
    }
    return 0;
}

ssize_t
reactor_os_tun_read(int fd, uint8_t *buf, size_t cap)
{
    uint32_t af;
    struct iovec iov[2] = {
        {.iov_base = &af, .iov_len = sizeof(af)},
        {.iov_base = buf, .iov_len = cap},
    };
    ssize_t n = readv(fd, iov, 2);
    if (n <= 0) return n; /* -1 with errno, or 0 end of file */
    if (n <= (ssize_t)sizeof(af)) return REACTOR_TUN_SKIP;
    return n - (ssize_t)sizeof(af);
}

int
reactor_os_tun_write(int fd, const uint8_t *pkt, size_t len)
{
    uint32_t af = htonl((pkt[0] >> 4) == 6 ? AF_INET6 : AF_INET);
    struct iovec iov[2] = {
        {.iov_base = &af, .iov_len = sizeof(af)},
        {.iov_base = (void *)pkt, .iov_len = len},
    };
    /* All or nothing: the utun control socket is a PR_ATOMIC datagram socket. */
    if (writev(fd, iov, 2) >= 0) return 1;
    if (errno == EAGAIN || errno == EWOULDBLOCK || errno == ENOBUFS || errno == ENOSPC)
        return 0;
    return -1;
}

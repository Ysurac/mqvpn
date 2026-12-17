// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2026 mp0rta and mqvpn contributors

/* reactor_linux.c — the reactor's OS half on Linux (Android is Linux): an
 * eventfd for the wake, poll() for the wait, read()/write() on the TUN. See
 * reactor_os.h. */

#include "reactor_os.h"

#include "log.h"

#include <errno.h>
#include <poll.h>
#include <string.h>
#include <sys/eventfd.h>
#include <unistd.h>

int
reactor_os_open(mqvpn_mobile_reactor_t *r)
{
    r->os_fd = eventfd(0, EFD_NONBLOCK | EFD_CLOEXEC);
    if (r->os_fd < 0) {
        LOG_ERR("reactor: eventfd: %s", strerror(errno));
        return -1;
    }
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
    const uint64_t one = 1;
    for (;;) {
        ssize_t n = write(r->os_fd, &one, sizeof(one));
        if (n == (ssize_t)sizeof(one)) return 0;
        if (n < 0 && errno == EINTR) continue;
        if (n < 0 && (errno == EAGAIN || errno == EWOULDBLOCK))
            return 0; /* already pending */
        /* Any thread: the once-only latch is an atomic exchange. */
        if (!__atomic_exchange_n(&r->wake_err_logged, 1, __ATOMIC_RELAXED))
            LOG_ERR("reactor: wake: %s", n < 0 ? strerror(errno) : "short write");
        return -1;
    }
}

void
reactor_os_consume_wake(mqvpn_mobile_reactor_t *r)
{
    /* A non-EFD_SEMAPHORE eventfd read returns the whole counter and resets
     * it atomically: one read consumes every pending wake; a second one
     * would only report EAGAIN. POLLIN was reported, so the result needs no
     * handling: on EAGAIN there is nothing to consume, and an EINTR leaves
     * the counter set, so the next poll() returns at once. Assigned, not
     * cast to void: gcc's -Wunused-result (read() under _FORTIFY_SOURCE)
     * ignores a (void) cast. */
    uint64_t v;
    ssize_t n = read(r->os_fd, &v, sizeof(v));
    (void)n;
}

int
reactor_os_watch_path(mqvpn_mobile_reactor_t *r, int slot, int fd)
{
    /* Nothing to register: poll() takes the ATTACHED entries on every wait. */
    (void)r;
    (void)slot;
    (void)fd;
    return 0;
}

void
reactor_os_unwatch_path(mqvpn_mobile_reactor_t *r, int fd)
{
    /* Nothing registered: poll() takes only the ATTACHED entries. */
    (void)r;
    (void)fd;
}

int
reactor_os_watch_tun(mqvpn_mobile_reactor_t *r, int fd)
{
    /* Nothing to register: poll() takes r->tun_fd on every wait. */
    (void)r;
    (void)fd;
    return 0;
}

void
reactor_os_unwatch_tun(mqvpn_mobile_reactor_t *r)
{
    /* Nothing registered: poll() stops taking the TUN once tun_fd is -1. */
    (void)r;
}

int
reactor_os_wait(mqvpn_mobile_reactor_t *r, int tun_wanted, int timeout_ms,
                reactor_ready_t *ready)
{
    struct pollfd pfd[MQVPN_MAX_PATHS + 2];
    int slot[MQVPN_MAX_PATHS];
    int n = 0;
    for (int i = 0; i < MQVPN_MAX_PATHS; i++) {
        if (r->e[i].state != MQVPN_REACTOR_ENTRY_ATTACHED) continue;
        pfd[n].fd = r->e[i].fd;
        pfd[n].events = POLLIN;
        pfd[n].revents = 0;
        slot[n] = i;
        n++;
    }
    pfd[n].fd = r->os_fd;
    pfd[n].events = POLLIN;
    pfd[n].revents = 0;
    if (tun_wanted) {
        pfd[n + 1].fd = r->tun_fd;
        pfd[n + 1].events = POLLIN;
        pfd[n + 1].revents = 0;
    }

    int rc = poll(pfd, (nfds_t)(n + 1 + tun_wanted), timeout_ms);
    if (rc < 0) {
        if (errno == EINTR) return 0;
        if (!r->wait_err_logged) {
            r->wait_err_logged = 1;
            LOG_ERR("reactor: poll: %s", strerror(errno));
        }
        return -1;
    }

    for (int k = 0; k < n; k++) {
        if (pfd[k].revents == 0) continue;
        if (pfd[k].revents & POLLNVAL) {
            /* The number is no longer open: someone closed it behind the
             * platform. */
            ready->path[slot[k]] = REACTOR_PATH_GONE;
            continue;
        }
        /* A pending socket error is consumed only by a receive; draining
         * on POLLIN alone would spin. */
        if (pfd[k].revents & (POLLIN | POLLERR | POLLHUP))
            ready->path[slot[k]] = REACTOR_PATH_READY;
    }
    ready->wake = (pfd[n].revents & POLLIN) != 0;
    ready->tun = tun_wanted && pfd[n + 1].revents;
    return 0;
}

ssize_t
reactor_os_tun_read(int fd, uint8_t *buf, size_t cap)
{
    return read(fd, buf, cap);
}

int
reactor_os_tun_write(int fd, const uint8_t *pkt, size_t len)
{
    ssize_t n = write(fd, pkt, len);
    if (n >= 0) return 1;
    if (errno == EAGAIN || errno == EWOULDBLOCK) return 0;
    return -1;
}

// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2026 mp0rta and mqvpn contributors

/* reactor_os.h — internal: the seam between the reactor core (reactor.c)
 * and its OS half (reactor_<os>.c: reactor_linux.c on Android,
 * reactor_darwin.c on iOS). Included only by those files, never by the JNI
 * layer, the iOS extension or the test.
 *
 * The OS half owns the wait object, the wait itself and the TUN's read and
 * write. It reads the entry table (state, fd) but never changes an entry,
 * never touches the RX totals and never calls libmqvpn: the ledger stays in
 * the core. */
#ifndef MQVPN_MOBILE_REACTOR_OS_H
#define MQVPN_MOBILE_REACTOR_OS_H

#include "reactor.h"

#include <stddef.h>
#include <stdint.h>
#include <sys/types.h>

#define REACTOR_DRAIN_BUDGET 64    /* the BULK_READ_COUNT every platform uses */
#define REACTOR_TUN_BUF      65536 /* the largest IP packet: a read never truncates */
/* reactor_os_tun_read: a frame that carried no packet was consumed */
#define REACTOR_TUN_SKIP (-2)

typedef struct {
    mqvpn_mobile_reactor_entry_state_t state;
    int fd;
    mqvpn_path_handle_t handle;
    void *ctx; /* posix bind ctx; library-owned while the entry is not FREE */
    char tag[16];
} reactor_entry_t;

struct mqvpn_mobile_reactor {
    int os_fd; /* the OS half's wait object (Linux: the eventfd; Darwin: the kqueue) */
    int os_tun_watched; /* kqueue: the TUN fd registered, -1 none */
    int os_tun_on;      /* kqueue: its filter enabled 1, disabled 0, unknown -1 */
    reactor_entry_t e[MQVPN_MAX_PATHS];
    int wake_err_logged;
    int wait_err_logged;
    uint64_t rx_receives; /* totals of released paths (added on MQVPN_OK) */
    uint64_t rx_datagrams;
    int tun_fd; /* borrowed; -1 = none */
    int tun_write_err_logged;
    uint64_t tun_written; /* packets the TUN accepted since the last client_destroy */
    uint64_t tun_dropped; /* packets it refused (a full queue or an error) */
    uint8_t tun_buf[REACTOR_TUN_BUF];
};

typedef enum {
    REACTOR_PATH_IDLE = 0,
    REACTOR_PATH_READY, /* readable, or a pending error to consume: drain it */
    REACTOR_PATH_GONE,  /* the fd is no longer open (Linux: POLLNVAL) */
} reactor_path_ev_t;

typedef struct {
    /* reactor_path_ev_t per table slot, only for slots ATTACHED when the
     * wait began */
    uint8_t path[MQVPN_MAX_PATHS];
    int wake; /* the wake fired */
    /* only when tun_wanted: the TUN reported an event (data, end of file or
     * an error) */
    int tun;
    int tun_err; /* kqueue: the TUN's filter change failed with this errno */
} reactor_ready_t;

/* 0, or -1 after one ERR line. On -1 it has released everything it
 * acquired: the core does not call reactor_os_close() after a failed open. */
int reactor_os_open(mqvpn_mobile_reactor_t *r);
void reactor_os_close(mqvpn_mobile_reactor_t *r);
/* Any thread. 0, or -1 (logged once). */
int reactor_os_wake(mqvpn_mobile_reactor_t *r);
/* Waits on the ATTACHED entries, the wake and, when tun_wanted, the TUN.
 * tun_wanted is 0 or 1. The caller zeroes *ready; the OS half marks only
 * what fired, so on EINTR and on -1 *ready stays all zero.
 * 0 (EINTR: 0 with nothing ready), or -1 (logged once). */
int reactor_os_wait(mqvpn_mobile_reactor_t *r, int tun_wanted, int timeout_ms,
                    reactor_ready_t *ready);
/* Consumes every pending wake. Called after the path drains, and only when
 * the wait reported wake. A wake that arrives after the wait returned is
 * never lost: it is either consumed here or makes the next wait return at
 * once. */
void reactor_os_consume_wake(mqvpn_mobile_reactor_t *r);
/* Called from add_path before the library sees the path: the entry at slot
 * is still FREE and does not record fd yet, so fd comes as an argument. From
 * here on the OS half reports slot in the wait's ready set whenever fd is
 * readable or has a pending error. 0, or -1 with errno set and nothing left
 * watched; the core then frees the bind and never adds the path. */
int reactor_os_watch_path(mqvpn_mobile_reactor_t *r, int slot, int fd);
/* Called with an fd that reactor_os_watch_path() accepted, when its path is
 * refused by the library, removed, or torn down with the client, before the
 * platform closes fd. Stops reporting it. Never fails: an error (fd closed
 * behind the platform) is ignored. The core never unwatches an entry the OS
 * half reported REACTOR_PATH_GONE: that entry is no longer ATTACHED. */
void reactor_os_unwatch_path(mqvpn_mobile_reactor_t *r, int fd);
/* Called from set_tun only for an fd that is not the current TUN, after it
 * was made non-blocking; r->tun_fd is still the previous TUN (-1: none). On
 * 0, fd replaces the previous TUN as the watched one and the previous one
 * is no longer watched. On -1 with errno set, the previous TUN stays watched
 * and nothing of fd is kept; the core then refuses fd. */
int reactor_os_watch_tun(mqvpn_mobile_reactor_t *r, int fd);
/* Called while r->tun_fd is the watched TUN, just before the core sets it
 * to -1 (the TUN given up, or the client torn down). Forgets it. Never
 * fails. */
void reactor_os_unwatch_tun(mqvpn_mobile_reactor_t *r);
/* > 0 packet length, 0 end of file only, REACTOR_TUN_SKIP a frame that
 * carried no packet was consumed (the core reads on), -1 with errno set; an
 * empty queue is -1 with errno EAGAIN or EWOULDBLOCK. The length and cap are
 * those of the bare IP packet. */
ssize_t reactor_os_tun_read(int fd, uint8_t *buf, size_t cap);
/* 1 the OS accepted the packet (Linux: any write() result >= 0), 0 dropped
 * (queue full), -1 with errno left set for the caller's log line. */
int reactor_os_tun_write(int fd, const uint8_t *pkt, size_t len);

#endif /* MQVPN_MOBILE_REACTOR_OS_H */

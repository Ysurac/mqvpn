// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2026 mp0rta and mqvpn contributors

/* reactor.h — the mobile platforms' reactor.
 *
 * One reactor core (reactor.c) for the mobile platforms; each OS supplies
 * reactor_<os>.c behind the internal reactor_os.h (Android:
 * reactor_linux.c, poll() and an eventfd; iOS: reactor_darwin.c, a kqueue
 * with an EVFILT_USER wake and the utun's framing).
 *
 * Platform code, never in libmqvpn (the library keeps no event loop): built
 * into libmqvpn_jni.so and tests/test_mobile_reactor. One wake object, a
 * fixed table of MQVPN_MAX_PATHS entries {fd, handle, bind ctx, state} and
 * one TUN fd. The lifecycle composites live here so the host test covers the
 * real code; the JNI layer only marshals.
 *
 * Threads: every call is tick-thread only, except mqvpn_mobile_reactor_wake()
 * (any thread). _new() may run before the poller thread exists; _free() runs
 * on it after its loop exits. The caller keeps wake() from running with or
 * after _free() (Android: the Kotlin waiter's lock). Not asserted: the
 * poller's one dedicated thread is the guarantee.
 *
 * Logging goes through the global mqvpn_log() (src/log.h), so it reaches
 * logcat through the sink the JNI installs and a capturing sink in the test. */
#ifndef MQVPN_MOBILE_REACTOR_H
#define MQVPN_MOBILE_REACTOR_H

#include "libmqvpn.h"

#ifdef __cplusplus
extern "C" {
#endif

typedef struct mqvpn_mobile_reactor mqvpn_mobile_reactor_t;

/* Returned by mqvpn_mobile_reactor_path_released() when the library reports
 * MQVPN_ERR_INVALID_ARG for a handle this table holds: ledger corruption.
 * Distinct from every MQVPN_ERR_* value. The entry is poisoned (never polled,
 * dereferenced or reused again); the platform treats it as session-fatal. */
#define MQVPN_REACTOR_POISONED (-100)

typedef enum {
    MQVPN_REACTOR_ENTRY_FREE = 0,
    MQVPN_REACTOR_ENTRY_ATTACHED, /* polled; ctx library-owned */
    MQVPN_REACTOR_ENTRY_DETACHED, /* not polled; ctx still library-owned */
    MQVPN_REACTOR_ENTRY_INVALID,  /* POLLNVAL seen (Linux); waiting for take_bad_fd */
    MQVPN_REACTOR_ENTRY_POISONED, /* ledger corruption; cleared only by destroy */
} mqvpn_mobile_reactor_entry_state_t;

/* NULL on a failed eventfd or kqueue, or a failed allocation. */
mqvpn_mobile_reactor_t *mqvpn_mobile_reactor_new(void);
/* Closes the wake object. Never touches a ctx: a non-empty table is a bug in the
 * caller's shutdown order (asserted in Debug, leaked with a WARN in Release —
 * only client_destroy may finalise a ctx). */
void mqvpn_mobile_reactor_free(mqvpn_mobile_reactor_t *r);

/* Any thread. EINTR retried; EAGAIN (a wake already pending) is success.
 * Returns 0, or -1 on any other error (logged once). */
int mqvpn_mobile_reactor_wake(mqvpn_mobile_reactor_t *r);

/* One wait over the ATTACHED fds and the wake (Linux: poll() + eventfd;
 * Darwin: kevent()), then one pass:
 *   - each readable path (or one with a pending error) is drained with
 *     mqvpn_bind_posix_path_drain(…, 64); hard errors are ignored, the
 *     network monitor owns drop detection;
 *   - pending wakes are consumed, after the drains (a wake never has priority
 *     over RX, or sustained enqueue would starve receive);
 *   - Linux: a POLLNVAL entry becomes INVALID (unpolled, WARN, ctx kept).
 *     Darwin has no POLLNVAL, so no entry becomes INVALID there.
 *   - the TUN is watched only while mqvpn_client_get_interest() reports
 *     tun_readable (the library alone decides; no pause state here). Up to 64
 *     packets go to mqvpn_client_on_tun_packet(); only MQVPN_ERR_AGAIN ends
 *     the pass, so a down tunnel still empties the TUN. A TUN at end of file
 *     or with a read error other than EAGAIN / EINTR (or, on Darwin, a failed
 *     filter change) is given up: WARN, unwatched,
 *     mqvpn_client_set_tun_active(client, 0), tun_write() a no-op until the
 *     next set_tun().
 * The caller ticks next. Returns the number of drains (a TUN pass that read a
 * packet counts as one); 0 on EINTR; -1 on any other wait error (logged
 * once). client == NULL only while no entry is ATTACHED, else -1 at once.
 * Only set_tun() may run from a library callback fired inside a drain
 * (tunnel_config_ready on a reconnect); add, remove, path_released and
 * client_destroy may not. */
int mqvpn_mobile_reactor_wait(mqvpn_mobile_reactor_t *r, mqvpn_client_t *client,
                              int timeout_ms);

/* The next INVALID entry's handle, or -1 (always on Darwin). INVALID ->
 * DETACHED, so each handle comes once. The platform then runs remove_path,
 * forgets the fd WITHOUT closing it, and calls path_released.
 * shortcut: an fd closed behind the platform and reused before the next
 * poll() is drained as the path; no caller closes an fd the reactor polls. */
mqvpn_path_handle_t mqvpn_mobile_reactor_take_bad_fd(mqvpn_mobile_reactor_t *r);

/* Build a posix bind ctx on the BORROWED fd (udp_gso = gso_policy, udp_gro =
 * gro_policy, default 7 MiB buffers, tag = iface), watch the fd and call
 * mqvpn_client_add_path(). Returns the handle (the entry is ATTACHED whatever
 * the activation outcome; *outcome, if non-NULL, gets it), or -1: table full,
 * bind failure, an fd the OS half cannot watch, or the library refusing the
 * path (ctx freed here). On failure the caller closes the fd. The entry is
 * marked only after the library returns, so no reactor call may re-enter
 * from a callback fired inside add_path. */
mqvpn_path_handle_t mqvpn_mobile_reactor_add_path(mqvpn_mobile_reactor_t *r,
                                                  mqvpn_client_t *client, int fd,
                                                  const char *iface, int gso_policy,
                                                  int gro_policy, uint32_t path_flags,
                                                  mqvpn_add_path_outcome_t *outcome);

/* mqvpn_client_remove_path() for every entry that is not FREE or POISONED
 * (ATTACHED, INVALID or already DETACHED — the library call is idempotent);
 * the entry becomes DETACHED whatever the library returns, and the library's
 * code is returned. FREE or POISONED -> MQVPN_ERR_INVALID_ARG, nothing
 * called. The socket is not touched: the platform closes it after this call
 * (never on the bad-fd chain). */
int mqvpn_mobile_reactor_remove_path(mqvpn_mobile_reactor_t *r, mqvpn_client_t *client,
                                     mqvpn_path_handle_t handle);

/* Entry must be DETACHED (else MQVPN_ERR_INVALID_ARG from here, nothing
 * called). Reads the bind's stats, then mqvpn_client_on_platform_path_released():
 *   MQVPN_OK            -> RX totals logged and accumulated, entry FREE
 *   MQVPN_ERR_INVALID_ARG (ledger corruption) -> entry POISONED, returns
 *                          MQVPN_REACTOR_POISONED (session-fatal for the caller)
 *   anything else (INVALID_STATE: drop/remove did not precede) -> WARN, the
 *                          entry stays DETACHED and the ctx library-owned
 *                          until destroy; the library's code is returned. */
int mqvpn_mobile_reactor_path_released(mqvpn_mobile_reactor_t *r, mqvpn_client_t *client,
                                       mqvpn_path_handle_t handle);

/* Makes fd the client's TUN, replacing the current one (a reconnect opens the
 * next TUN before closing the previous). fd is borrowed: the platform closes
 * it only after a later set_tun() or client_destroy(). fd becomes
 * non-blocking, then mqvpn_client_set_tun_active(client, 1, fd), whose code
 * is returned. MQVPN_ERR_INVALID_ARG for a NULL client, a bad fd, or one the
 * OS half cannot watch; the current TUN is then kept. */
int mqvpn_mobile_reactor_set_tun(mqvpn_mobile_reactor_t *r, mqvpn_client_t *client,
                                 int fd);

/* The client's tun_output callback: one write to the TUN (Darwin: with the
 * utun's 4-byte address family in front), nothing while there is none.
 * Every packet handed to a TUN is counted once, as written or as dropped
 * (client_destroy logs the counts). A packet the kernel refuses is dropped;
 * the first such error on a TUN is logged (a full queue is not: nothing is
 * wrong with the TUN). */
void mqvpn_mobile_reactor_tun_write(mqvpn_mobile_reactor_t *r, const uint8_t *pkt,
                                    size_t len);

/* Whole-client teardown (libmqvpn.h's destroy contract): stop polling, log
 * the RX totals harvested from the remaining ctxs, mqvpn_client_destroy()
 * (it may still write to the TUN), log the TUN counters, then reset the
 * table, the TUN and the counters without dereferencing anything. A NULL
 * client only resets. Afterwards wait(r, NULL, …) is legal again. */
void mqvpn_mobile_reactor_client_destroy(mqvpn_mobile_reactor_t *r,
                                         mqvpn_client_t *client);

/* Observability (tests, logging): the entry's state, or -1 if no non-FREE
 * entry carries this handle. */
int mqvpn_mobile_reactor_entry_state(const mqvpn_mobile_reactor_t *r,
                                     mqvpn_path_handle_t handle);

#ifdef __cplusplus
}
#endif
#endif /* MQVPN_MOBILE_REACTOR_H */

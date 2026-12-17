// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2026 mp0rta and mqvpn contributors

/* reactor.h — the mobile platforms' reactor.
 *
 * One reactor core (reactor.c) for the mobile platforms; each OS supplies
 * reactor_<os>.c behind the internal reactor_os.h (Android:
 * reactor_linux.c, poll() and an eventfd; iOS: reactor_darwin.c, a kqueue
 * with an EVFILT_USER wake and the utun's framing).
 *
 * Platform code, not library code: compiled into libmqvpn_jni.so by the JNI
 * CMake and into tests/test_mobile_reactor on Linux and macOS hosts, never
 * into libmqvpn (the library keeps no event loop). One wake object (Linux:
 * an eventfd; Darwin: the kqueue's EVFILT_USER), a fixed table of
 * MQVPN_MAX_PATHS entries {fd, handle, bind ctx, state} and one TUN fd. The
 * lifecycle composites (add / remove / released / destroy / set_tun) live
 * here so the host test covers the real code; the JNI layer only marshals.
 *
 * Threads: every call is tick-thread only, except mqvpn_mobile_reactor_wake()
 * (any thread). _new() may run before the poller thread exists; _free() runs
 * on the poller thread after its loop has exited. No wake() may run
 * concurrently with or after _free(): the caller excludes them (on Android,
 * the Kotlin waiter's lock shared by wake and close does). The reactor
 * asserts nothing about threads: the poller's one dedicated thread is the
 * guarantee.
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

/* One wait over the ATTACHED fds plus the wake (Linux: poll() with the
 * eventfd; Darwin: kevent() on the kqueue), in one pass: every path that is
 * readable or has a pending error is drained with
 * mqvpn_bind_posix_path_drain(…, 64) (a hard error is ignored — the platform's
 * network monitor owns drop detection); every pending wake is consumed at
 * once; on Linux a POLLNVAL entry becomes INVALID (out of the poll set, WARN,
 * ctx untouched). Darwin has no POLLNVAL: a descriptor closed behind the
 * platform leaves the kqueue silently, and no entry becomes INVALID.
 * The TUN is watched only while mqvpn_client_get_interest() reports
 * tun_readable, asked before every wait: the library alone decides when
 * the TUN may be read (libmqvpn.h, mqvpn_client_on_tun_packet), so no pause
 * state lives here. When readable, up to 64 packets go to
 * mqvpn_client_on_tun_packet(); MQVPN_ERR_AGAIN ends the pass (the library
 * dropped that packet), any other code does not (while the tunnel is down
 * the library refuses every packet, and the TUN is still emptied). The
 * caller ticks next, which sends what was accepted. A TUN that reports end
 * of file or a read error other than EAGAIN / EINTR (its interface was
 * deleted, or the fd was closed behind the platform; on Darwin also a TUN
 * whose filter can no longer be changed) is given up: WARN, no longer
 * watched, mqvpn_client_set_tun_active(client, 0), and tun_write() becomes a
 * no-op until the next set_tun().
 * The wake never has priority over RX: returning early on a pending wake
 * would starve receive under sustained enqueue.
 * Returns the number of drains performed (>= 0; a TUN pass that read a packet
 * counts as one); EINTR returns 0; any other wait error returns -1 (logged
 * once). client == NULL is accepted only while no entry is ATTACHED,
 * otherwise -1 without waiting.
 * Re-entrancy: of the reactor's calls, only set_tun() may run from a library
 * callback fired inside a drain (tunnel_config_ready on a reconnect); add,
 * remove, path_released and client_destroy may not (Debug asserts that a
 * reported entry is still ATTACHED). */
int mqvpn_mobile_reactor_wait(mqvpn_mobile_reactor_t *r, mqvpn_client_t *client,
                              int timeout_ms);

/* The next INVALID entry's handle, or -1 (always -1 on Darwin, where no
 * entry becomes INVALID). Consumes it: INVALID -> DETACHED, so a handle is
 * delivered once. The platform then runs remove_path -> (drops the fd from
 * its ledger WITHOUT closing it) -> path_released. Limitation, on purpose:
 * POLLNVAL is reported only for a closed number; an fd closed behind the
 * platform AND reused before the next poll() is indistinguishable from the
 * path and is drained as if it were the path. No production caller closes
 * an fd the reactor still polls. */
mqvpn_path_handle_t mqvpn_mobile_reactor_take_bad_fd(mqvpn_mobile_reactor_t *r);

/* Pick a FREE entry, which stays unmarked (still FREE) until the library
 * returns, then build a posix bind ctx on the BORROWED fd (udp_gso =
 * gso_policy, udp_gro = gro_policy, 7 MiB buffer request, tag = iface),
 * watch the fd, and register it with mqvpn_client_add_path(). Returns the
 * library handle (>= 0; the entry is ATTACHED whatever the activation
 * outcome was — the ctx is library-owned and the path is kept), or -1:
 * table full (nothing built), bind construction failure, an fd the OS half
 * cannot watch (WARN), or the library refusing the path (the fd unwatched,
 * the ctx freed here, the entry left FREE). outcome may be NULL; it is
 * written only when a handle is returned, with the library's activation
 * outcome. The fd is never touched on failure: the caller closes it. No
 * reactor call may re-enter from a callback the library fires synchronously
 * inside add_path (a path_event, say): the entry is not marked yet, so a
 * nested add_path would pick it again and a call for this handle would not
 * find it. */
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

/* The TUN: one fd, borrowed like a path socket. The reactor reads it (in
 * wait()) and writes it (tun_write()) and never closes it; the platform
 * closes it only once it is no longer the reactor's TUN, that is after a
 * later set_tun() or after client_destroy().
 *
 * Makes fd the client's TUN, in place of the current one if there is one (a
 * reconnect creates the next TUN while the previous one is still open, and
 * closes the previous one after this returns): fd becomes non-blocking, then
 * mqvpn_client_set_tun_active(client, 1, fd), whose code is returned.
 * MQVPN_ERR_INVALID_ARG if client is NULL or fd is negative or not open, or
 * if the OS half cannot watch fd; the current TUN is then kept. There is no
 * call to take the TUN away: the session keeps it until client_destroy(). */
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

/* Whole-client teardown (the destroy contract of libmqvpn.h — the platform
 * quiesces RX, destroys, then closes its sockets): stop polling the paths,
 * harvest every remaining ctx's RX counters (one log line of totals),
 * mqvpn_client_destroy() (the library finalises every still-attached ctx;
 * the TUN is still the client's, so what the destroy writes to it is
 * written), log the TUN counters (reactor: tun: written=W dropped=D, which
 * include those packets), then stop watching the TUN, clear the table
 * without dereferencing anything, forget the TUN and zero the counters. A
 * NULL client only stops polling and clears the table, the TUN and the
 * counters (no harvest, no log line).
 * Afterwards the table is empty and wait(r, NULL, …) is legal again. */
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

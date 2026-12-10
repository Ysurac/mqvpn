// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2026 mp0rta and mqvpn contributors

/*
 * control_socket.h — TCP control API for mqvpn server
 *
 * Listens on a TCP port (default: 127.0.0.1 only) and accepts JSON commands.
 * All I/O is driven by the same libevent loop as the VPN — no locking needed.
 *
 * Protocol: one JSON object per connection. The first non-whitespace byte
 * must be '{' (anything else, e.g. an HTTP request, gets
 * {"ok":false,"error":"invalid request"}); the request ends at the object's
 * matching '}' (or EOF), and only that object is parsed. The whole exchange
 * must finish within 5 s of accept.
 * Response: one JSON object followed by a newline, then connection closes.
 *
 * Example:
 *   echo '{"cmd":"add_user","name":"carol","key":"carol-secret"}' \
 *       | nc 127.0.0.1 9090
 */

#ifndef MQVPN_CONTROL_SOCKET_H
#define MQVPN_CONTROL_SOCKET_H

#include "addr_pool.h"
#include "libmqvpn.h"

/* Forward-decl so consumers that only want CTRL_MAX_RESP_BYTES (e.g.
 * a standalone test or tool) don't transitively pull libevent
 * headers. The control_socket.c implementation itself includes
 * <event2/event.h> directly. */
struct event_base;

/* Maximum response size: 512 bytes per (client, path) pair. Worst-case
 * get_status with 64 clients on 8 paths produced ~210 KB against 256 KB; it
 * scales linearly in both caps (~1 MiB budget at 254 x 8, upstream's size,
 * ~2 MiB at 254 x 16 on Linux x86_64). The buffer is on the heap. The exact
 * bound is verified by tests/test_control_socket.c; --status reads up to
 * STATUS_BUF_MAX (src/platform/posix/status.c). */
#define CTRL_MAX_RESP_BYTES (MQVPN_ADDR_POOL_MAX * MQVPN_MAX_PATHS * 512)

typedef struct ctrl_socket_s ctrl_socket_t;

/* Receive-side UDP offload counters are owned by the platform's transport
 * ctx (mqvpn_bind_posix), so the control socket asks for them at request
 * time through this getter instead of borrowing pointers. rx_ctx is
 * opaque; fn may be NULL (reported as 0). No synchronization: the getter
 * runs on the same libevent loop as the RX path. */
typedef void (*ctrl_rx_stats_fn)(void *rx_ctx, uint64_t *receives, uint64_t *datagrams,
                                 uint64_t *queue_drops);

/* addr defaults to "127.0.0.1" when NULL.
 * server and cli_ctx are both optional (pass NULL when not applicable).
 * At least one must be non-NULL.
 *
 * rx_stats reports the live receive-side UDP offload counters, emitted by
 * get_stats as udp_rx_*. They come in as a callback rather than through
 * mqvpn_stats_t because RX offload is a transport-implementation detail
 * (mqvpn_bind_posix), not a library concept: the library's mqvpn_stats_t
 * carries the transport-agnostic TX pair only. The transmit-side pair does
 * cross that ABI (mqvpn_stats_t.udp_tx_*) precisely because the library
 * issues those sends itself. */
ctrl_socket_t *ctrl_socket_create(struct event_base *eb, const char *addr, int port,
                                  mqvpn_server_t *server, void *cli_ctx,
                                  ctrl_rx_stats_fn rx_stats, void *rx_ctx);

void ctrl_socket_destroy(ctrl_socket_t *cs);

#endif /* MQVPN_CONTROL_SOCKET_H */

// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2026 mp0rta and mqvpn contributors

/* Server side of connect-tcp (`:protocol == "mqvpn-tcp"`): auth, egress ACL,
 * connect and relay, called from mqvpn_server.c's H3 dispatch. */
#ifndef MQVPN_HYBRID_TCP_EGRESS_H
#define MQVPN_HYBRID_TCP_EGRESS_H

#include "libmqvpn.h"              /* mqvpn_server_t */
#include "hybrid/classifier.h"     /* mqvpn_cidr_entry_t */
#include "mqvpn_server_internal.h" /* svr_req_headers_t */

#include <stdint.h>

#include <xquic/xquic.h>
#include <xquic/xqc_http3.h>

/* Most bytes one readable event relays from one egress socket before
 * svr_tcp_egress_on_relay_ready yields (four TCP_EGRESS_RELAY_CHUNKs; here
 * because tests/test_tcp_egress.c uses it).
 * A busy socket never empties, so the loop stops only when xquic's send
 * queue fills, and xquic frees that queue in steps (sndq_packets_used_max /
 * XQC_SNDQ_RELEASE_ENOUGH_SPACE_TH, 1638 packets for mqvpn's 16384). Without
 * a budget the first flow takes each whole step and the other flows on the
 * connection stall; the total is the same, the split is not.
 * The quantum must stay well below one step divided by the flows sharing
 * it; smaller just makes a lone flow yield more often for nothing. */
#define TCP_EGRESS_RELAY_BUDGET 65536

/* A CONNECT request with :protocol mqvpn-tcp: auth -> ACL -> connect ->
 * relay. `stream` is the caller's opaque svr_stream_t*; the flow hangs off
 * its tcp_egress_flow slot. */
int svr_tcp_egress_on_request(mqvpn_server_t *server, void *stream,
                              xqc_h3_request_t *h3_request,
                              const svr_req_headers_t *hdrs);
int svr_tcp_egress_on_body(mqvpn_server_t *server, void *stream,
                           xqc_h3_request_t *h3_request);

/* H3 stream writable: flush the uplink stash (then read the socket again)
 * and retry a pending FIN after egress EOF. No-op for an unknown flow. */
void svr_tcp_egress_on_h3_writable(mqvpn_server_t *server, void *stream);

/* Body of mqvpn_server_on_egress_fd_ready (libmqvpn.h). fd_ctx is the flow.
 * Handles connect completion and relay events. */
void svr_tcp_egress_fd_ready(mqvpn_server_t *server, int fd, void *fd_ctx, int readable,
                             int writable);

/* Per mqvpn_server_tick(): fail a flow still connecting past its deadline
 * (504), and reset the stream of an ACTIVE flow idle longer than
 * tcp_idle_timeout_sec (0 = never; no 5xx, the 200 was already sent). */
void svr_tcp_egress_tick(mqvpn_server_t *server, uint64_t now_us);

/* Full teardown for exactly one flow: unregisters the fd from the platform
 * reactor (if a callback was ever registered), close()s it, unlinks it
 * from the D3 tick list, decrements both the per-connection and global
 * in-flight-connect counters, NULLs the owning stream's tcp_egress_flow
 * slot, and frees the flow. This is the ONLY place any of that bookkeeping
 * happens — every teardown site (synchronous connect() error, failed
 * connect completion, connect timeout, and the owning stream closing
 * early) funnels through here so a live flow is counted exactly once and
 * torn down exactly once regardless of which site gets there first. Safe
 * to call from a stream-close path: this function never touches
 * h3_request. `flow` is a svr_tcp_egress_flow_t*, opaque outside this
 * file. When called while tcp_egress.c is still inside one of its own
 * entry points for this flow (an xquic send there ran the engine, which
 * delivered this close), the bookkeeping above happens immediately but the
 * memory is freed when that entry point returns; a second call in the
 * meantime is a no-op. */
void svr_tcp_egress_flow_destroy(mqvpn_server_t *server, void *flow);

/* Destroy every remaining flow, for mqvpn_server_destroy: xqc_engine_destroy
 * may not fire every close notify, which would leak fds. */
void svr_tcp_egress_destroy_all(mqvpn_server_t *server);

/* connect() errno -> response :status. Exported for tests. */
int svr_tcp_egress_errno_to_status(int err);

/* Parse an untrusted :path of exactly "/.well-known/mqvpn/tcp/<ip>/<port>/"
 * (the form mqvpn_tcp_lane_format_connect_path writes; IPv6 unbracketed).
 * Splits on '/' only and does not validate the address (inet_pton does,
 * later). A host that does not fit out_host is rejected, never truncated;
 * use INET6_ADDRSTRLEN. Returns 0, or -1 on bad input. Exported for tests. */
int svr_tcp_egress_parse_path(const char *path, size_t path_len, char *out_host,
                              size_t out_host_cap, uint16_t *out_port);

/* Pure ACL decision core for ONE address — the request path goes through
 * svr_tcp_egress_acl_decide_target below, which also judges the IPv4
 * address inside a NAT64/6to4 target. No live mqvpn_server_t needed, so unit
 * tests can exercise the default-deny table and allow/deny precedence
 * directly with plain parsed inputs. `addr` is network-byte-order, 16 bytes, v4 in [0..3]
 * (same layout as mqvpn_flow_key_t / mqvpn_cidr_entry_t.net); `allow`/`deny`
 * may be NULL when n_allow/n_deny are 0. `tunnel` must be a valid (non-NULL)
 * pointer to a single entry — "no tunnel subnet configured" is expressed as
 * family == 0 (the unset sentinel mqvpn_cidr_match already treats as a
 * guaranteed non-match), not a NULL pointer. Returns 1 = allowed, 0 =
 * denied. Family-aware: family == 4 walks DEFAULT_DENY_V4, family == 6
 * walks DEFAULT_DENY_V6 (loopback/link-local/ULA/multicast/unspecified/
 * v4-mapped/Teredo/NAT64 local-use) — the array AND its element count are selected
 * together from the same branch (see the comment at the selection site), so a v6 call
 * never partially reuses the v4 table.
 *
 * Evaluation order (do not reorder without updating the docstring AND the
 * self-review note in the task that introduced this):
 *   1. tunnel subnet   -> always denied, even if also present in `allow`
 *   2. egress_allow    -> punches holes through the default-deny below
 *   3. built-in default-deny ranges, family-selected (loopback/RFC1918/
 *      link-local/CGNAT/multicast/broadcast for v4; loopback/link-local/
 *      ULA/multicast/unspecified/v4-mapped for v6)
 *   4. egress_deny     -> extra blocks past the built-in set
 *   5. IPv6 forms carrying an IPv4 destination at a fixed position (NAT64
 *      64:ff9b::/96, 6to4 2002::/16) -> the embedded IPv4 address goes
 *      through steps 2-4 as family 4 (Teredo 2001::/32 and NAT64 local-use
 *      64:ff9b:1::/48 are in the step-3 table outright)
 *   6. default allow — this is a general-purpose egress proxy, not a
 *      walled garden; only enumerated private/special ranges are blocked
 *      by default.
 * The server-bound wrapper (svr_tcp_egress_acl_allowed) additionally
 * denies the v4 tunnel subnet for an embedded IPv4 address, and any of the
 * server's own interface addresses (direct or embedded) that no
 * egress_allow entry covers. */
int svr_tcp_egress_acl_decide(uint8_t family, const uint8_t addr[16],
                              const mqvpn_cidr_entry_t *allow, int n_allow,
                              const mqvpn_cidr_entry_t *deny, int n_deny,
                              const mqvpn_cidr_entry_t *tunnel);

/* The request path's ACL decision (pure). A NAT64 or 6to4 target also
 * reaches the IPv4 address inside it (mqvpn_embedded_v4), so both addresses
 * must pass svr_tcp_egress_acl_decide with their own family's tunnel
 * subnet; the IPv4 one meets the same rules as if written directly
 * (RFC 6052 §5.3): EgressAllow ::/0 does not open 64:ff9b::7f00:1,
 * EgressAllow 10.0.5.0/24 opens 64:ff9b::a00:505, EgressDeny 64:ff9b::/96
 * still refuses it. tunnels is [0] v4, [1] v6.
 * is_local[0] / [1]: the address / its embedded IPv4 is the server's own
 * (from egress_dst_is_local). That is one more built-in deny, opened only
 * by egress_allow. Returns 1 allowed, 0 denied. */
int svr_tcp_egress_acl_decide_target(uint8_t family, const uint8_t addr[16],
                                     const mqvpn_cidr_entry_t *allow, int n_allow,
                                     const mqvpn_cidr_entry_t *deny, int n_deny,
                                     const mqvpn_cidr_entry_t tunnels[2],
                                     const uint8_t is_local[2]);

#endif /* MQVPN_HYBRID_TCP_EGRESS_H */

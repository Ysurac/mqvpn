// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2026 mp0rta and mqvpn contributors

/* UDP offload (Linux): GSO-batched send used by the write_mmsg_ex callbacks
 * (TX) and GRO-coalesced receive used by the platform read loops (RX). Pure
 * syscall/mechanics layer — no xquic types, no client or server state.
 * (issue #167) */
#ifndef MQVPN_BIND_POSIX_OFFLOAD_H
#define MQVPN_BIND_POSIX_OFFLOAD_H

#if defined(__linux__)

#  include <netinet/in.h>
#  include <stddef.h>
#  include <stdint.h>
#  include <sys/socket.h>
#  include <sys/uio.h>

#  ifdef MQVPN_OFFLOAD_TEST_SEAM
/* Fault-injection seam, defined only by tests/test_bind_posix_offload.c. Declared
 * here so the test's definitions are checked against the signatures
 * posix_offload.c calls. struct mmsghdr needs _GNU_SOURCE, which both TUs define. */
ssize_t mqvpn_seam_sendmsg(int fd, const struct msghdr *msg, int flags);
int mqvpn_seam_sendmmsg(int fd, struct mmsghdr *msgvec, unsigned int vlen, int flags);
ssize_t mqvpn_seam_recvmsg(int fd, struct msghdr *msg, int flags);
#  endif

/* mqvpn_udp_send_batch() results when 0 datagrams were sent. Disjoint from
 * XQC_SOCKET_ERROR (-1) / XQC_SOCKET_EAGAIN (-2) so a raw return can't be
 * mistaken for an xquic code; the callbacks map them explicitly. */
#  define MQVPN_SEND_EAGAIN (-3) /* would block; caller maps to XQC_SOCKET_EAGAIN */
#  define MQVPN_SEND_ERR    (-4) /* hard socket error; caller decides fate */

/* sendmmsg batch cap. Matches XQC_MAX_SEND_MSG_ONCE (_Static_assert next to
 * mqvpn_tx_batch_register). */
#  define MQVPN_OFFLOAD_MAX_BATCH 32

/* Does the kernel accept UDP_SEGMENT? Stateless; callers keep the result. */
int mqvpn_udp_gso_probe(void);

/* Logged once per process when the first GSO-allowed ctx is built. e2e marker:
 * scripts/ci_e2e/run_udp_gso_config_test.sh and run_udp_gso_bench.sh grep it. */
#  define MQVPN_UDP_GSO_MARKER_ENABLED     "udp-gso: GSO enabled"
#  define MQVPN_UDP_GSO_MARKER_UNAVAILABLE "udp-gso: GSO unavailable, using sendmmsg"

/* TX counters filled by mqvpn_udp_send_batch(). `datagrams / sends` is the
 * achieved batching factor (the GSO marker only reports the capability).
 * Failed syscalls add nothing. Logged at teardown as the "udp-tx: " line. */
typedef struct {
    uint64_t bytes;     /* bytes the kernel accepted */
    uint64_t sends;     /* send syscalls that accepted >= 1 datagram */
    uint64_t datagrams; /* datagrams the kernel accepted */
} mqvpn_tx_counters_t;

/* Length of the GSO run at iov[0]: equal-size datagrams, optionally closed by
 * one shorter one (kernel rule). cnt >= 1, every iov_len >= 1. */
size_t mqvpn_gso_run_len(const struct iovec *iov, size_t cnt);

/* Send cnt datagrams to peer on fd. Returns the count of the contiguous prefix
 * the kernel took; never sends past a failed run.
 *   - use_gso && !*gso_disabled: one sendmsg + UDP_SEGMENT cmsg per run
 *     (single-datagram runs skip the cmsg). EIO, EINVAL or ENOTSUP on a run > 1
 *     sets *gso_disabled to that errno; if nothing was sent yet the batch is
 *     retried with sendmmsg in this call. EMSGSIZE on a run > 1 resends it one
 *     by one and disables GSO only if every datagram then fit.
 *   - otherwise: one sendmmsg for the whole batch.
 *   - EMSGSIZE on a single datagram drops it (DF set: QUIC sees a loss).
 *   - 0 sent: MQVPN_SEND_EAGAIN on EAGAIN, else MQVPN_SEND_ERR.
 *   - EINTR is retried; all syscalls use MSG_DONTWAIT.
 *   - *tx counts only syscalls that succeeded.
 * cnt >= 1 and every iov_len >= 1.
 *
 * No run splitting: 32 x 1452 B stays under the ~64 KB GSO limit because
 * mqvpn_tx_batch_enabled() requires MQVPN_XQC_MAX_PKT_OUT_SIZE <= 1500. Raising
 * that limit needs splitting here, or EMSGSIZE would wrongly disable GSO. */
ssize_t mqvpn_udp_send_batch(int fd, const struct iovec *iov, unsigned int cnt,
                             const struct sockaddr *peer, socklen_t peerlen, int use_gso,
                             int *gso_disabled, mqvpn_tx_counters_t *tx);

/* A local address: the one a datagram arrived at (IP_PKTINFO / IPV6_PKTINFO
 * on receive), and the source to send from. family 0 = none: the kernel picks
 * the source by route, which on a multi-homed host bound to a wildcard
 * address can differ from the address the peer sent to. */
typedef struct {
    sa_family_t family; /* 0, AF_INET or AF_INET6 */
    int ifindex;        /* arrival interface; used to send only for IPv6 link-local */
    union {
        struct in_addr v4;
        struct in6_addr v6;
    } addr;
} mqvpn_udp_local_t;

/* Has @fd (of @family) report the local address of each datagram received.
 * 0, or -1 with errno set. */
int mqvpn_udp_pktinfo_enable(int fd, int family);

/* mqvpn_udp_send_batch() from @src (NULL or family 0: the kernel's choice). */
ssize_t mqvpn_udp_send_batch_from(int fd, const struct iovec *iov, unsigned int cnt,
                                  const struct sockaddr *peer, socklen_t peerlen,
                                  int use_gso, int *gso_disabled, mqvpn_tx_counters_t *tx,
                                  const mqvpn_udp_local_t *src);

/* One datagram from @src, as sendto() returns. */
ssize_t mqvpn_udp_send_one_from(int fd, const void *buf, size_t len,
                                const struct sockaddr *peer, socklen_t peerlen,
                                const mqvpn_udp_local_t *src);

/* ── RX ─────────────────────────────────────────────────────────────── */

/* mqvpn_udp_recv_segmented(): datagram truncated and dropped; keep draining.
 * Disjoint from -1, 0 and the MQVPN_SEND_* codes. */
#  define MQVPN_RECV_DROP (-5)

/* Enable UDP_GRO on fd. Returns 0, or -1 with errno set (ENOPROTOOPT before
 * Linux 5.0). */
int mqvpn_udp_gro_enable(int fd);

/* Length of the GRO segment at offset `off` in a `len`-byte buffer of `seg`-byte
 * segments (seg == 0: one datagram). Returns 0 at the end of the buffer. */
size_t mqvpn_gro_seg_len(size_t len, size_t seg, size_t off);

/* Ask the kernel to report fd's receive-queue drop counter with every
 * datagram once it is non-zero (SOL_SOCKET/SO_RXQ_OVFL, Linux 2.6.33).
 * Returns 0 on success, -1 with errno preserved. */
int mqvpn_udp_rxq_ovfl_enable(int fd);

/* Receive one datagram or GRO burst from fd into buf.
 *   - Returns bytes (> 0), 0 for an empty datagram, -1 on error (errno set;
 *     EAGAIN = drained), or MQVPN_RECV_DROP on truncation.
 *   - *seg_size: UDP_GRO segment size, 0 if none; pass to mqvpn_gro_seg_len().
 *   - *rxq_drops (nullable): cumulative queue drops, set only when reported.
 *   - *peerlen is value-result.
 *   - EINTR is retried; MSG_DONTWAIT.
 * A malformed GRO cmsg is ignored: the buffer is delivered as one datagram. */
ssize_t mqvpn_udp_recv_segmented(int fd, void *buf, size_t buflen, struct sockaddr *peer,
                                 socklen_t *peerlen, size_t *seg_size,
                                 uint32_t *rxq_drops);

/* mqvpn_udp_recv_segmented() that also reports, in @local (nullable), the
 * address the datagram arrived at; family 0 when the socket gave none
 * (mqvpn_udp_pktinfo_enable() not called). */
ssize_t mqvpn_udp_recv_segmented_to(int fd, void *buf, size_t buflen,
                                    struct sockaddr *peer, socklen_t *peerlen,
                                    size_t *seg_size, uint32_t *rxq_drops,
                                    mqvpn_udp_local_t *local);

#endif /* __linux__ */
#endif /* MQVPN_BIND_POSIX_OFFLOAD_H */

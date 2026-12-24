// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2026 mp0rta and mqvpn contributors

/* Thin static inline wrappers over Berkeley/Winsock differences. Header-only:
 * each wrapper is small enough to inline at every call site. */
#ifndef COMPAT_SOCKET_COMPAT_H
#define COMPAT_SOCKET_COMPAT_H

#include <errno.h>
#include <stdio.h>
#include <string.h>

#ifdef _WIN32
#  include <winsock2.h>
#  include <ws2tcpip.h>
#else
#  include <unistd.h>
#  include <fcntl.h>
#  include <sys/socket.h>
#  include <netinet/in.h>
#endif

#if defined(_MSC_VER)
#  define MQVPN_TLS __declspec(thread)
#else
#  define MQVPN_TLS _Thread_local
#endif

/* MSG_NOSIGNAL is Linux/POSIX-2008-only. Darwin has no such send() flag —
 * SIGPIPE suppression there is per-socket via SO_NOSIGPIPE, applied in
 * mqvpn_socket_tcp_nonblock_new() below. Windows has no SIGPIPE at all.
 * Callers pass MQVPN_MSG_NOSIGNAL in send() flags unconditionally. */
#ifdef MSG_NOSIGNAL
#  define MQVPN_MSG_NOSIGNAL MSG_NOSIGNAL
#else
#  define MQVPN_MSG_NOSIGNAL 0
#endif

/* Set socket to non-blocking mode. Returns 0 on success, -1 on failure.
 * The caller logs and decides what to do; this helper is silent. */
static inline int
mqvpn_socket_set_nonblock(int fd)
{
#ifdef _WIN32
    u_long nb = 1;
    return (ioctlsocket((SOCKET)fd, FIONBIO, &nb) == 0) ? 0 : -1;
#else
    int flags = fcntl(fd, F_GETFL, 0);
    if (flags < 0) return -1;
    return fcntl(fd, F_SETFL, flags | O_NONBLOCK);
#endif
}

/* Send with DF set and never fragment locally, so a datagram that does not
 * fit the path is lost instead of fragmented: what PMTUD probes rely on.
 * On Linux the kernel's cached path MTU is ignored (PMTUDISC_PROBE): QUIC
 * sizes its own packets. Returns 0 on success, -1 on failure. */
#ifdef _WIN32
static inline int
mqvpn_socket_set_dontfrag(SOCKET fd, int af) /* SOCKET is pointer-sized */
#else
static inline int
mqvpn_socket_set_dontfrag(int fd, int af)
#endif
{
#if defined(__linux__)
    if (af == AF_INET6) {
        int old = 0;
        socklen_t old_len = sizeof(old);
        if (getsockopt(fd, IPPROTO_IPV6, IPV6_MTU_DISCOVER, &old, &old_len) < 0)
            return -1;
        int v = IPV6_PMTUDISC_PROBE;
        if (setsockopt(fd, IPPROTO_IPV6, IPV6_MTU_DISCOVER, &v, sizeof(v)) < 0) return -1;
        /* a dual-stack socket also carries IPv4-mapped traffic */
        int v6only = 0;
        socklen_t len = sizeof(v6only);
        if (getsockopt(fd, IPPROTO_IPV6, IPV6_V6ONLY, &v6only, &len) == 0 && v6only)
            return 0;
        int v4 = IP_PMTUDISC_PROBE;
        if (setsockopt(fd, IPPROTO_IP, IP_MTU_DISCOVER, &v4, sizeof(v4)) == 0) return 0;
        /* half set: put the IPv6 option back, so a failure changes nothing */
        int err = errno;
        (void)setsockopt(fd, IPPROTO_IPV6, IPV6_MTU_DISCOVER, &old, sizeof(old));
        errno = err;
        return -1;
    }
    int v = IP_PMTUDISC_PROBE;
    return setsockopt(fd, IPPROTO_IP, IP_MTU_DISCOVER, &v, sizeof(v));
#elif defined(__APPLE__)
/* <netinet6/in6.h> declares it only under __APPLE_USE_RFC_3542, which must
 * come before the first include of <netinet/in.h> in each file */
#  ifndef IPV6_DONTFRAG
#    define IPV6_DONTFRAG 62
#  endif
    int on = 1;
    if (af == AF_INET6)
        return setsockopt(fd, IPPROTO_IPV6, IPV6_DONTFRAG, &on, sizeof(on));
    return setsockopt(fd, IPPROTO_IP, IP_DONTFRAG, &on, sizeof(on));
#elif defined(_WIN32)
    DWORD on = 1;
    if (af == AF_INET6)
        return setsockopt(fd, IPPROTO_IPV6, IPV6_DONTFRAG, (const char *)&on,
                          sizeof(on)) == 0
                   ? 0
                   : -1;
    return setsockopt(fd, IPPROTO_IP, IP_DONTFRAGMENT, (const char *)&on, sizeof(on)) == 0
               ? 0
               : -1;
#else
    (void)fd;
    (void)af;
    return -1;
#endif
}

/* Close a socket. Idempotent for fd<0. Errors are not reported. */
static inline void
mqvpn_socket_close(int fd)
{
    if (fd < 0) return;
#ifdef _WIN32
    closesocket((SOCKET)fd);
#else
    close(fd);
#endif
}

/* Create a non-blocking TCP socket, or -1 with errno set. Sets SO_NOSIGPIPE
 * where it exists (Darwin), the only SIGPIPE suppression there. */
static inline int
mqvpn_socket_tcp_nonblock_new(int domain)
{
#ifdef SOCK_NONBLOCK
    int fd = socket(domain, SOCK_STREAM | SOCK_NONBLOCK, 0);
    if (fd < 0) return -1;
#else
    int fd = (int)socket(domain, SOCK_STREAM, 0);
    if (fd < 0) return -1;
    if (mqvpn_socket_set_nonblock(fd) < 0) {
        int saved = errno;
        mqvpn_socket_close(fd);
        errno = saved;
        return -1;
    }
#endif
#ifdef SO_NOSIGPIPE
    int one = 1;
    (void)setsockopt(fd, SOL_SOCKET, SO_NOSIGPIPE, &one, sizeof(one));
#endif
    return fd;
}

/* Printable string for the last socket error: strerror(errno), or "WSA <code>"
 * in a thread-local buffer on Windows. Valid until the next call on the same
 * thread, so never use it twice in one expression. */
static inline const char *
mqvpn_socket_strerror(void)
{
#ifdef _WIN32
    static MQVPN_TLS char buf[32];
    snprintf(buf, sizeof(buf), "WSA %d", WSAGetLastError());
    return buf;
#else
    return strerror(errno);
#endif
}

#endif /* COMPAT_SOCKET_COMPAT_H */

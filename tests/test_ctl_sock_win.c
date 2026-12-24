// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2026 mp0rta and mqvpn contributors

/* tests/test_ctl_sock_win.c — Windows only. The wait that ends mqvpnctl's
 * connect (connect_wait() in src/cli/ctl_sock_win.c, included here) on real
 * AF_UNIX sockets, with the endpoint acting between connect() and that wait.
 * Own CHECK, not assert(): the Windows job builds Release. Elsewhere the test
 * is skipped. */

#include <stdio.h>

#ifndef _WIN32

int
main(void)
{
    printf("skipped\n");
    return 0;
}

#else

#  include "../src/cli/ctl_sock_win.c"

static int g_failed;

#  define CHECK(c)                                                                  \
      do {                                                                          \
          if (!(c)) {                                                               \
              fprintf(stderr, "%s:%d: CHECK failed: %s\n", __FILE__, __LINE__, #c); \
              g_failed = 1;                                                         \
          }                                                                         \
      } while (0)

#  define BUSY_LINE "{\"jsonrpc\":\"2.0\",\"id\":null,\"error\":{\"code\":-32004}}"

static char g_path[MAX_PATH];

static void
fill_addr(SOCKADDR_UN *sa)
{
    memset(sa, 0, sizeof(*sa));
    sa->sun_family = AF_UNIX;
    memcpy(sa->sun_path, g_path, strlen(g_path));
}

static SOCKET
listener(void)
{
    SOCKADDR_UN sa;
    SOCKET l = socket(AF_UNIX, SOCK_STREAM, 0);
    fill_addr(&sa);
    DeleteFileA(g_path);
    CHECK(l != INVALID_SOCKET);
    CHECK(bind(l, (SOCKADDR *)&sa, sizeof(sa)) == 0);
    CHECK(listen(l, 4) == 0);
    return l;
}

/* What ctl_sock_connect() does before connect_wait(). */
static SOCKET
connect_begin(void)
{
    SOCKADDR_UN sa;
    u_long one = 1;
    SOCKET c = socket(AF_UNIX, SOCK_STREAM, 0);
    fill_addr(&sa);
    CHECK(c != INVALID_SOCKET);
    CHECK(ioctlsocket(c, FIONBIO, &one) == 0);
    CHECK(connect(c, (SOCKADDR *)&sa, sizeof(sa)) == SOCKET_ERROR &&
          WSAGetLastError() == WSAEWOULDBLOCK);
    return c;
}

static short
poll_now(SOCKET c)
{
    WSAPOLLFD p;
    memset(&p, 0, sizeof(p));
    p.fd = c;
    p.events = POLLWRNORM;
    return WSAPoll(&p, 1, 1000) == 1 ? p.revents : 0;
}

/* The usual order: the wait ends before the endpoint accepts. */
static void
wait_before_accept(void)
{
    SOCKET l = listener(), c = connect_begin(), s;
    puts("wait_before_accept");
    CHECK(connect_wait(c, g_path, 2000) == CTL_SOCK_OK);
    s = accept(l, NULL, NULL);
    CHECK(s != INVALID_SOCKET);
    closesocket(s);
    closesocket(c);
    closesocket(l);
}

/* A full endpoint can answer busy and shut down its side before the wait: WSAPoll
 * then adds POLLHUP to POLLWRNORM, the connection is made and the line is there. */
static void
wait_after_busy_line(void)
{
    static const char busy[] = BUSY_LINE "\n";
    SOCKET l = listener(), c = connect_begin(), s;
    ctl_sock_t cs;
    const char *line = NULL;
    size_t len = 0;
    puts("wait_after_busy_line");
    s = accept(l, NULL, NULL);
    CHECK(s != INVALID_SOCKET);
    CHECK(send(s, busy, (int)strlen(busy), 0) == (int)strlen(busy));
    CHECK(shutdown(s, SD_SEND) == 0);
    CHECK((poll_now(c) & (POLLHUP | POLLERR)) == POLLHUP);
    CHECK(connect_wait(c, g_path, 2000) == CTL_SOCK_OK);
    memset(&cs, 0, sizeof(cs));
    cs.fd = (intptr_t)c;
    CHECK(ctl_sock_recv_line(&cs, 1024, 2000, &line, &len) == CTL_SOCK_OK);
    CHECK(line && len == strlen(BUSY_LINE) && memcmp(line, BUSY_LINE, len) == 0);
    CHECK(ctl_sock_recv_line(&cs, 1024, 2000, &line, &len) == CTL_SOCK_E_EOF);
    ctl_sock_close(&cs);
    closesocket(s);
    closesocket(l);
}

/* The listener goes away with the connection still pending: WSAPoll reports
 * POLLERR (SO_ERROR stays 0), and nothing listens any more. */
static void
wait_after_listener_closed(void)
{
    SOCKET l = listener(), c = connect_begin();
    puts("wait_after_listener_closed");
    closesocket(l);
    CHECK(poll_now(c) & POLLERR);
    CHECK(connect_wait(c, g_path, 2000) == CTL_SOCK_E_REFUSED);
    closesocket(c);
}

int
main(void)
{
    WSADATA wsa;
    char tmp[MAX_PATH];
    DWORD tl;
    CHECK(WSAStartup(MAKEWORD(2, 2), &wsa) == 0);
    tl = GetTempPathA(sizeof(tmp), tmp);
    CHECK(tl > 0 && tl < sizeof(tmp));
    snprintf(g_path, sizeof(g_path), "%smqvpn-ctlsock-%lu.sock", tmp,
             (unsigned long)GetCurrentProcessId());
    CHECK(strlen(g_path) < ctl_sock_max_path());
    /* Every case copies g_path into sun_path unchecked. */
    if (g_failed) {
        fprintf(stderr, "test_ctl_sock_win: setup failed\n");
        return 1;
    }
    wait_before_accept();
    wait_after_busy_line();
    wait_after_listener_closed();
    DeleteFileA(g_path);
    WSACleanup();
    if (g_failed) {
        fprintf(stderr, "test_ctl_sock_win: failed\n");
        return 1;
    }
    puts("test_ctl_sock_win: all passed");
    return 0;
}

#endif /* _WIN32 */

// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2026 mp0rta and mqvpn contributors

/* Substitute the DLL entry points, keeping the real wait and socket pair. */
#undef NDEBUG
#include <assert.h>
#include "tun_wintun.c"

static BYTE packets[] = {1, 2, 3, 4, 5};
static int available, received, delivered, released;

static BYTE *WINAPI
receive_packet(WINTUN_SESSION_HANDLE session, DWORD *len)
{
    (void)session;
    if (received == available) {
        SetLastError(ERROR_NO_MORE_ITEMS);
        return NULL;
    }
    *len = 1;
    return &packets[received++];
}

static void WINAPI
release_packet(WINTUN_SESSION_HANDLE session, const BYTE *pkt)
{
    (void)session;
    assert(pkt == &packets[released]);
    released++;
}

int
mqvpn_client_on_tun_packet(mqvpn_client_t *client, const uint8_t *pkt, size_t len)
{
    (void)client;
    assert(len == 1 && pkt == &packets[delivered]);
    assert(released == delivered);
    delivered++;
    return delivered == 3 ? MQVPN_ERR_AGAIN : MQVPN_OK;
}

static int
readable(SOCKET sock, long seconds)
{
    fd_set reads;
    FD_ZERO(&reads);
    FD_SET(sock, &reads);
    struct timeval timeout = {seconds, 0};
    return select(0, &reads, NULL, NULL, &timeout);
}

int
main(void)
{
    WSADATA data;
    assert(WSAStartup(MAKEWORD(2, 2), &data) == 0);
    WintunReceivePacket = receive_packet;
    WintunReleaseReceivePacket = release_packet;
    mqvpn_tun_win_t tun = {0};
    tun.read_event = CreateEvent(NULL, FALSE, FALSE, NULL);
    assert(tun.read_event);
    available = 4;
    assert(mqvpn_tun_win_start_wait(&tun) == 0);

    /* A budget stop and a backpressure stop both leave work ready without
     * another driver signal. The refused packet is released, never retried. */
    assert(readable(tun.wake_rd, 2) == 1);
    mqvpn_tun_win_drain(&tun, NULL, 2);
    assert(received == 2 && released == 2);
    assert(readable(tun.wake_rd, 0) == 1);
    mqvpn_tun_win_drain(&tun, NULL, 2);
    assert(received == 3 && released == 3);
    assert(readable(tun.wake_rd, 0) == 1);
    mqvpn_tun_win_drain(&tun, NULL, 2);
    assert(released == 4 && readable(tun.wake_rd, 0) == 0);

    /* Empty ring: only the next notification wakes the engine. */
    available++;
    SetEvent(tun.read_event);
    assert(readable(tun.wake_rd, 2) == 1);
    mqvpn_tun_win_drain(&tun, NULL, 2);
    assert(released == 5 && delivered == 5 && readable(tun.wake_rd, 0) == 0);

    SetEvent(tun.read_event);
    mqvpn_tun_win_destroy(&tun);
    CloseHandle(tun.read_event);
    WSACleanup();
    return 0;
}

// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2026 mp0rta and mqvpn contributors

/* utun_fd.h — Darwin only: find the Network Extension's utun descriptor, so
 * the reactor reads and writes it directly (mqvpn_mobile_reactor_set_tun). */
#ifndef MQVPN_MOBILE_UTUN_FD_H
#define MQVPN_MOBILE_UTUN_FD_H

/* The Network Extension's utun control socket, or -1 with errno set
 * (ENOENT when none of this process's descriptors is one). Borrowed: the
 * Network Extension owns it and keeps it open for the whole session; the
 * caller never closes it. */
int mqvpn_mobile_utun_fd(void);

#endif /* MQVPN_MOBILE_UTUN_FD_H */

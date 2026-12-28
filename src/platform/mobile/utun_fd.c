// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2026 mp0rta and mqvpn contributors

/* utun_fd.c — see utun_fd.h. The extension's sandbox does not allow opening
 * a new PF_SYSTEM socket, so the utun control socket is found among the
 * descriptors the process already has, the way WireGuard's iOS adapter
 * finds it. */

#include "utun_fd.h"

#include "log.h"

#include <errno.h>
#include <net/if.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>
#include <sys/ioctl.h>
#include <sys/socket.h>
#include <sys/types.h>
#include <unistd.h>

#if __has_include(<sys/kern_control.h>)
#  include <sys/kern_control.h>
#else
/* The iOS SDK lacks <sys/kern_control.h>: the declarations WireGuard's
 * WireGuardKitC.h copies from it. */
#  define CTLIOCGINFO 0xc0644e03UL
struct ctl_info {
    u_int32_t ctl_id;
    char ctl_name[96];
};
struct sockaddr_ctl {
    u_char sc_len;
    u_char sc_family;
    u_int16_t ss_sysaddr;
    u_int32_t sc_id;
    u_int32_t sc_unit;
    u_int32_t sc_reserved[5];
};
#endif
/* The copy's sizes, checked on macOS against the real header. */
_Static_assert(sizeof(struct ctl_info) == 100, "struct ctl_info");
_Static_assert(sizeof(struct sockaddr_ctl) == 32, "struct sockaddr_ctl");

/* <sys/sys_domain.h> and <net/if_utun.h> are not in the iOS SDK either. */
#ifndef SYSPROTO_CONTROL
#  define SYSPROTO_CONTROL 2
#endif
#ifndef UTUN_OPT_IFNAME
#  define UTUN_OPT_IFNAME 2
#endif

int
mqvpn_mobile_utun_fd(void)
{
    u_int32_t utun_id = 0;
    int have_id = 0;
    int max = getdtablesize();
    for (int fd = 0; fd < max; fd++) {
        struct sockaddr_ctl addr;
        socklen_t len = sizeof(addr);
        memset(&addr, 0, sizeof(addr));
        /* ENOTSOCK, EBADF or ENOTCONN: not the one. */
        if (getpeername(fd, (struct sockaddr *)&addr, &len) != 0 ||
            addr.sc_family != AF_SYSTEM)
            continue;
        if (!have_id) {
            struct ctl_info info;
            memset(&info, 0, sizeof(info));
            snprintf(info.ctl_name, sizeof(info.ctl_name), "%s",
                     "com.apple.net.utun_control");
            if (ioctl(fd, CTLIOCGINFO, &info) != 0) continue;
            utun_id = info.ctl_id;
            have_id = 1;
        }
        if (addr.sc_id != utun_id) continue;
        char ifname[IFNAMSIZ];
        socklen_t iflen = sizeof(ifname);
        if (getsockopt(fd, SYSPROTO_CONTROL, UTUN_OPT_IFNAME, ifname, &iflen) != 0)
            snprintf(ifname, sizeof(ifname), "?");
        LOG_INF("reactor: tun: utun fd %d (%s)", fd, ifname);
        return fd;
    }
    errno = ENOENT;
    return -1;
}

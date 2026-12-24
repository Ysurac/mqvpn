#ifndef MQVPN_LWIPOPTS_H
#define MQVPN_LWIPOPTS_H

#define NO_SYS               1
#define LWIP_TIMERS          0 /* mqvpn drives tcp_tmr()/ip_reass_tmr() manually from tick() */
#define SYS_LIGHTWEIGHT_PROT 0 /* single-threaded, all lwIP calls on the tick thread */

/* Darwin already defines htons & co. as macros, so lwIP's aliases would
 * trip -Wmacro-redefined. Nothing here needs them. */
#define LWIP_DONT_PROVIDE_BYTEORDER_FUNCTIONS 1

#define LWIP_NETCONN  0
#define LWIP_SOCKET   0
#define LWIP_DHCP     0
#define LWIP_DNS      0
#define LWIP_AUTOIP   0
#define LWIP_IGMP     0
#define PPP_SUPPORT   0
#define LWIP_ARP      0 /* TUN is L3 */
#define LWIP_ETHERNET 0
#define LWIP_UDP      0 /* UDP stays on the DATAGRAM lane */

#define LWIP_IPV4 1
#define LWIP_IPV6 1
/* The pretend netif sends nothing of its own: no RS, SLAAC or MLD (all
 * default to on with LWIP_IPV6). */
#define LWIP_IPV6_MLD                 0
#define LWIP_IPV6_AUTOCONFIG          0
#define LWIP_IPV6_SEND_ROUTER_SOLICIT 0

/* mem_malloc (pbuf payloads) uses libc malloc. MEMP_MEM_MALLOC stays 0 so
 * the MEMP_NUM_* pools (pcbs, segments) remain hard caps. */
#define MEM_LIBC_MALLOC 1
#define MEMP_MEM_MALLOC 0

/* Upper bound for the 9000 MTU ceiling. lwIP has no per-pcb MSS setter: it
 * uses min(TCP_MSS, netif->mtu - 40, peer MSS), so lwip_glue.c sets
 * netif->mtu from the TUN MTU. */
#define TCP_MSS 8960 /* 9000 - 40 */

#include "mqvpn_lwip_profile.h"

#define LWIP_WND_SCALE 1
/* TCP_WND is the scaled window in bytes (opt.h); the header carries
 * TCP_WND >> TCP_RCV_SCALE. Scale 3 gives 524,280 (512 KiB). */
#ifdef MQVPN_LWIP_IOS_PROFILE
/* iOS: the on-device hop needs only a small window; WAN data in flight is
 * held by QUIC. */
#  define TCP_RCV_SCALE MQVPN_LWIP_IOS_RCV_SCALE
#  define TCP_SND_BUF   (65536 << MQVPN_LWIP_IOS_RCV_SCALE)
#else
#  define TCP_RCV_SCALE MQVPN_LWIP_RCV_SCALE /* shift count, range [0..14] */
#  define TCP_SND_BUF   (2 * 1024 * 1024)
#endif
/* PBUF_POOL_SIZE: smallest power of two passing lwIP's init.c check
 * TCP_WND <= PBUF_POOL_SIZE * (PBUF_POOL_BUFSIZE - headers), for any scale
 * (bench_router_window.sh sweeps it): scale 2 -> 32, 3 -> 64, 4 -> 128,
 * 5 -> 256. Above 6 that check fails the build. Only the check needs the
 * pool: ingress uses PBUF_RAM (mqvpn_lwip_input), since per-packet pool
 * pbufs let one stalled flow starve the others. */
#define MQVPN_LWIP_PBUF_NEED (((65535 << TCP_RCV_SCALE) / 8900) + 1)
#if MQVPN_LWIP_PBUF_NEED <= 32
#  define PBUF_POOL_SIZE 32
#elif MQVPN_LWIP_PBUF_NEED <= 64
#  define PBUF_POOL_SIZE 64
#elif MQVPN_LWIP_PBUF_NEED <= 128
#  define PBUF_POOL_SIZE 128
#elif MQVPN_LWIP_PBUF_NEED <= 256
#  define PBUF_POOL_SIZE 256
#else
#  define PBUF_POOL_SIZE 512
#endif
/* Pool sizes come from mqvpn_lwip_profile.h. */
#define MEMP_NUM_TCP_PCB MQVPN_LWIP_TCP_PCB_POOL
#define MEMP_NUM_TCP_SEG MQVPN_LWIP_TCP_SEG_POOL
#define TCP_WND          (65535 << TCP_RCV_SCALE)
/* Unused without netconn/sockets, but the default (TCP_SND_BUF / 2) fails
 * init.c's u16 check; one MSS passes. */
#define TCP_SNDLOWAT     (TCP_MSS)
#define TCP_SND_QUEUELEN ((4 * (TCP_SND_BUF) + (TCP_MSS - 1)) / (TCP_MSS))
/* SACK-out is implemented by the vendored lwIP 2.2.1. */
#define LWIP_TCP_SACK_OUT 1

/* The pcb pool sets the flow ceiling: mqvpn_tcp_lane_new clamps
 * tcp_max_flows to MEMP_NUM_TCP_PCB / 2 (desktop 4096, Android 256, iOS 64);
 * the default stays 256. The segment pool is shared by all flows; when it
 * runs out tcp_write() returns ERR_MEM, which the downlink relay treats as
 * backpressure, so it limits throughput, not correctness. */
#define PBUF_POOL_BUFSIZE LWIP_MEM_ALIGN_SIZE(TCP_MSS + 40 + PBUF_LINK_ENCAPSULATION_HLEN)

/* Checksums stay on. CHECK_* is #ifndef only so the fuzz build
 * (lwip_core_fuzz) can turn ingress checks off and reach the TCP state
 * machine. */
#ifndef CHECKSUM_CHECK_IP
#  define CHECKSUM_CHECK_IP 1
#endif
#ifndef CHECKSUM_CHECK_TCP
#  define CHECKSUM_CHECK_TCP 1
#endif
#define CHECKSUM_GEN_IP       1
#define CHECKSUM_GEN_TCP      1
#define LWIP_CHECKSUM_ON_COPY 1

#define TCP_QUEUE_OOSEQ     1
#define LWIP_TCP_TIMESTAMPS 0

/* Per-pcb bounds on the out-of-order queue. Bytes cannot exceed the window
 * anyway; the pbuf count is what an inner peer sending tiny out-of-order
 * segments would otherwise inflate (each is a whole PBUF_RAM packet
 * allocation, lwip_glue.c) — one pbuf per KiB of window still admits a
 * full window of ordinary segments. */
#define TCP_OOSEQ_MAX_BYTES TCP_WND
#define TCP_OOSEQ_MAX_PBUFS (TCP_WND / 1024)

#define MEM_ALIGNMENT 8
#define LWIP_STATS    0
/* LWIP_DEBUG is tested with #ifdef, so leave it undefined (not 0). */

#endif /* MQVPN_LWIPOPTS_H */

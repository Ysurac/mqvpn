// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2026 mp0rta and mqvpn contributors

/* lwIP TCP-lane sizing profile: the one source for values lwipopts.h and
 * tcp_lane.h both derive from. Two axes:
 *   - window (TCP_RCV_SCALE, TCP_SND_BUF, PBUF_POOL_SIZE in lwipopts.h):
 *     iOS vs the rest, chosen by the MQVPN_LWIP_IOS_PROFILE CMake option;
 *     MQVPN_LWIP_IOS_RCV_SCALE (default 2, ~256 KiB) is its only override.
 *   - pools (below): iOS / Android / desktop. The pcb pool bounds the flow
 *     cap (mqvpn_tcp_lane_new clamps tcp_max_flows to pool / 2).
 * Android keys on __ANDROID__, not a CMake option, so every target that
 * includes this (lwip_core, mqvpn_lib, tests, fuzz) sees the same profile. */

#ifndef MQVPN_LWIP_PROFILE_H
#define MQVPN_LWIP_PROFILE_H

/* Old names would silently fall back to the desktop profile (64x the flow
 * cap) inside the iOS memory limit, so fail the build instead. */
#if defined(MQVPN_LWIP_MOBILE_PROFILE) || defined(MQVPN_LWIP_MOBILE_RCV_SCALE)
#  error \
      "MQVPN_LWIP_MOBILE_{PROFILE,RCV_SCALE} were renamed to MQVPN_LWIP_IOS_{PROFILE,RCV_SCALE}"
#endif

#ifdef MQVPN_LWIP_IOS_PROFILE
#  ifndef MQVPN_LWIP_IOS_RCV_SCALE
#    define MQVPN_LWIP_IOS_RCV_SCALE 2
#  endif
/* lwIP requires MEMP_NUM_TCP_SEG (512) >= TCP_SND_QUEUELEN: scale <= 4. */
#  if MQVPN_LWIP_IOS_RCV_SCALE > 4
#    error "iOS profile: scale > 4 violates MEMP_NUM_TCP_SEG >= TCP_SND_QUEUELEN"
#  endif
/* iOS NE (~50 MB resident ceiling): flow cap 64. */
#  define MQVPN_LWIP_TCP_PCB_POOL 128
#  define MQVPN_LWIP_TCP_SEG_POOL 512
#elif defined(__ANDROID__)
/* Android: flow cap 256. A handset has far fewer flows than a router, and
 * the pools are .bss touched at lwip_init(), so a larger pool is pure cost. */
#  define MQVPN_LWIP_TCP_PCB_POOL 512
#  define MQVPN_LWIP_TCP_SEG_POOL 2048
#else
/* Desktop / router: flow cap 4096, since a router (OpenMPTCProuter) puts a
 * whole LAN behind one tunnel. The pools are .bss touched only once a lane
 * starts (lwip_init() is lazy), so hybrid off costs nothing resident. The
 * seg pool is shared by all flows and must hold at least one segment per
 * flow, or tcp_write() hits ERR_MEM at full occupancy. */
#  define MQVPN_LWIP_TCP_PCB_POOL 8192
#  define MQVPN_LWIP_TCP_SEG_POOL 8192
#endif

/* Window scale for desktop/router and Android. 3 = 512 KiB TCP_WND, enough
 * for 4.2 Gbit/s over a 1 ms LAN; measured against 2 MiB with no loss
 * (docs/hybrid_h2_memory_budget.md §5d). Overridable for
 * benchmarks/bench_router_window.sh. Per-flow memory is TCP_WND +
 * MQVPN_TCP_LANE_BP_HIGH_WATER (§3). Here the watermarks are fixed, so the
 * guard below keeps TCP_WND above the high-water mark tcp_lane.h needs. */
#ifndef MQVPN_LWIP_RCV_SCALE
#  define MQVPN_LWIP_RCV_SCALE 3
#endif
#if (65535 << MQVPN_LWIP_RCV_SCALE) <= 262144
#  error "MQVPN_LWIP_RCV_SCALE too low: TCP_WND <= BP_HIGH_WATER breaks HIGH < TCP_WND"
#endif

#endif /* MQVPN_LWIP_PROFILE_H */

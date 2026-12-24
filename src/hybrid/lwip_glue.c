// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2026 mp0rta and mqvpn contributors

/* Hybrid TCP lane: NO_SYS=1 lwIP driver. Everything runs on the tick thread
 * (SYS_LIGHTWEIGHT_PROT=0). lwIP is built with LWIP_TIMERS=0, so this file
 * drives tcp_tmr (250 ms) and ip_reass_tmr (1000 ms) itself. */

#include "hybrid/lwip_glue.h"

#include <stdarg.h>
#include <stdio.h>
#include <stdlib.h>

#include "lwip/init.h"
#include "lwip/ip.h"
#include "lwip/ip4_frag.h" /* ip_reass_tmr, IP_TMR_INTERVAL */
#include "lwip/netif.h"
#include "lwip/pbuf.h"
#include "lwip/priv/tcp_priv.h" /* tcp_tmr, tcp_active_pcbs, tcp_tw_pcbs */
#include "lwip/tcp.h"

#include "log.h"

/* Pin each profile's derived values. MEMP_NUM_TCP_PCB / 2 is the TcpMaxFlows
 * ceiling (mqvpn_tcp_lane_new clamps to it), so a pool edit that moves it
 * fails the build. tests/check_lwip_profile_invariance.sh checks the same
 * values; this assert covers Android under the real NDK. A TU that misses
 * the profile define is caught by tests/check_profile_propagation.py. */
#ifdef MQVPN_LWIP_IOS_PROFILE
_Static_assert(TCP_WND == (65535 << MQVPN_LWIP_IOS_RCV_SCALE),
               "iOS profile: TCP_WND derivation drifted");
_Static_assert(MEMP_NUM_TCP_PCB / 2 == 64, "iOS profile: flow ceiling drifted");
#elif defined(__ANDROID__)
_Static_assert(TCP_WND == (65535 << MQVPN_LWIP_RCV_SCALE),
               "Android profile: TCP_WND drifted");
_Static_assert(MEMP_NUM_TCP_PCB / 2 == 256, "Android profile: flow ceiling drifted");
#else
_Static_assert(TCP_WND == (65535 << MQVPN_LWIP_RCV_SCALE),
               "desktop/router profile: TCP_WND drifted");
_Static_assert(MEMP_NUM_TCP_PCB / 2 == 4096,
               "desktop/router profile: flow ceiling drifted");
#endif

/* Max lwIP-emitted IP packet: netif->mtu is clamped to 9216 in
 * mqvpn_lwip_ctx_new and TCP_MSS is 8960. */
#define MQVPN_LWIP_OUT_BUF 9500

struct mqvpn_lwip_ctx {
    struct netif netif;
    mqvpn_lwip_clock_fn clock_fn;
    void *clock_ctx;
    mqvpn_lwip_output_fn output_fn; /* delivers lwIP output to the TUN */
    void *output_ctx;
    struct tcp_pcb *listen_pcb;
    u16_t mtu;              /* real TUN MTU; applied in the netif init cb */
    u32_t tcp_tmr_last_ms;  /* sys_now() of the last tcp_tmr() run */
    u32_t ip_reass_last_ms; /* sys_now() of the last ip_reass_tmr() run */
};

/* sys_now() takes no ctx, so one ctx per process (same single-client
 * assumption as s_xqc_clock_fn in mqvpn_client.c). */
static mqvpn_lwip_ctx_t *s_lwip_ctx_for_sys_now;

/* LWIP_PLATFORM_DIAG sink (declared in lwip_port/arch/cc.h), so the lwIP
 * TUs need not include src/log.h. */
void
mqvpn_lwip_platform_diag(const char *fmt, ...)
{
    char buf[256];
    va_list ap;
    va_start(ap, fmt);
    vsnprintf(buf, sizeof(buf), fmt, ap);
    va_end(ap);
    LOG_WRN("lwip: %s", buf);
}

u32_t
sys_now(void)
{
    if (!s_lwip_ctx_for_sys_now || !s_lwip_ctx_for_sys_now->clock_fn) return 0;
    uint64_t us = s_lwip_ctx_for_sys_now->clock_fn(s_lwip_ctx_for_sys_now->clock_ctx);
    return (u32_t)(us / 1000);
}

/* Pretend netif (heiher/lwip): NETIF_FLAG_PRETEND plus the wildcard listener
 * accepts SYNs for any destination; the netif still transmits normally.
 * Shared by the v4 and v6 output callbacks: the pbuf already carries the
 * destination, so the ipaddr argument is unused. */
static err_t
mqvpn_tcp_lane_netif_emit(struct netif *netif, struct pbuf *p)
{
    mqvpn_lwip_ctx_t *ctx = (mqvpn_lwip_ctx_t *)netif->state;
    if (!ctx->output_fn) return ERR_OK; /* no sink configured — drop, don't crash */

    uint8_t buf[MQVPN_LWIP_OUT_BUF];
    if (p->tot_len > sizeof(buf)) {
        LOG_WRN("lwip: dropping oversized output packet (%u bytes)",
                (unsigned)p->tot_len);
        return ERR_OK;
    }
    u16_t len = pbuf_copy_partial(p, buf, sizeof(buf), 0);
    ctx->output_fn(buf, (size_t)len, ctx->output_ctx);
    return ERR_OK;
}

static err_t
mqvpn_tcp_lane_netif_output(struct netif *netif, struct pbuf *p, const ip4_addr_t *ipaddr)
{
    (void)ipaddr;
    return mqvpn_tcp_lane_netif_emit(netif, p);
}

static err_t
mqvpn_tcp_lane_netif_output_ip6(struct netif *netif, struct pbuf *p,
                                const ip6_addr_t *ipaddr)
{
    (void)ipaddr;
    return mqvpn_tcp_lane_netif_emit(netif, p);
}

static err_t
mqvpn_tcp_lane_netif_init(struct netif *netif)
{
    /* netif_add() zeroes mtu/flags/output just before calling this. */
    mqvpn_lwip_ctx_t *ctx = (mqvpn_lwip_ctx_t *)netif->state;
    netif->name[0] = 'p';
    netif->name[1] = 'r';
    netif->output = mqvpn_tcp_lane_netif_output;
    /* Without this, netif_add's default stub silently drops all v6 output. */
    netif->output_ip6 = mqvpn_tcp_lane_netif_output_ip6;
    netif->mtu = ctx->mtu; /* per-pcb MSS derives from this; netif_add copies
                            * it to mtu6 after this callback returns */
    netif->flags |= NETIF_FLAG_PRETEND;
    return ERR_OK;
}

mqvpn_lwip_ctx_t *
mqvpn_lwip_ctx_new(mqvpn_lwip_clock_fn clock_fn, void *clock_ctx,
                   mqvpn_lwip_output_fn output_fn, void *output_ctx, int tun_mtu)
{
    /* One live ctx per process: sys_now() has a single global slot, and
     * lwIP's pcb lists/pools are process-global anyway. */
    if (s_lwip_ctx_for_sys_now) {
        LOG_ERR("lwip: ctx already exists (single instance per process)");
        return NULL;
    }

    mqvpn_lwip_ctx_t *ctx = calloc(1, sizeof(*ctx));
    if (!ctx) return NULL;
    ctx->clock_fn = clock_fn;
    ctx->clock_ctx = clock_ctx;
    ctx->output_fn = output_fn;
    ctx->output_ctx = output_ctx;
    if (tun_mtu < 576) tun_mtu = 576; /* sane TCP floor; caller passes >= 68 */
    if (tun_mtu > 9216)
        tun_mtu = 9216; /* project jumbo ceiling — also what
                         * makes MQVPN_LWIP_OUT_BUF a bound */
    ctx->mtu = (u16_t)tun_mtu;
    s_lwip_ctx_for_sys_now = ctx; /* before lwip_init so sys_now() works */

    /* lwip_init() once per process: rerunning it would wipe the pools, and
     * pcbs (e.g. TIME-WAIT) can outlive a previous ctx. */
    static int s_lwip_inited;
    if (!s_lwip_inited) {
        lwip_init();
        s_lwip_inited = 1;
    }

    /* The fork's ip4_input_accept() PRETEND branch only runs on a netif with
     * an IPv4 address. This link-local /32 is a placeholder that never
     * appears on the wire: accepted flows use the inner dst as local_ip. */
    ip4_addr_t addr, mask, gw;
    IP4_ADDR(&addr, 169, 254, 0, 1);
    IP4_ADDR(&mask, 255, 255, 255, 255);
    ip4_addr_set_zero(&gw);
    if (!netif_add(&ctx->netif, &addr, &mask, &gw, ctx, mqvpn_tcp_lane_netif_init,
                   ip_input)) {
        LOG_ERR("lwip: netif_add failed");
        goto fail;
    }
    netif_set_up(&ctx->netif);
    netif_set_link_up(&ctx->netif);
    /* Needed for MSS: tcp_eff_send_mss at accept time goes through
     * ip_route(), which finds arbitrary inner addresses only via the default
     * netif. */
    netif_set_default(&ctx->netif);

    /* IPADDR_TYPE_ANY: a single-family listener drops the other family's
     * SYNs. */
    ctx->listen_pcb = tcp_new_ip_type(IPADDR_TYPE_ANY);
    if (!ctx->listen_pcb) {
        LOG_ERR("lwip: tcp_new_ip_type failed (pcb pool exhausted?)");
        goto fail_netif;
    }
    /* tcp_bind_netif must come first: the fork's wildcard intercept in
     * tcp_bind() needs the netif already bound, else this becomes an
     * ordinary ANY bind with an ephemeral port. */
    tcp_bind_netif(ctx->listen_pcb, &ctx->netif);
    err_t err = tcp_bind(ctx->listen_pcb, NULL, 0); /* NULL, not IP4_ADDR_ANY:
        the intercept keys off NULL */
    if (err != ERR_OK) {
        LOG_ERR("lwip: wildcard tcp_bind failed (err=%d)", (int)err);
        goto fail_pcb;
    }
    struct tcp_pcb *lpcb = tcp_listen(ctx->listen_pcb);
    if (!lpcb) {
        LOG_ERR("lwip: tcp_listen failed (listen pcb pool exhausted?)");
        goto fail_pcb; /* on failure the original pcb is untouched */
    }
    ctx->listen_pcb = lpcb;
    /* The caller registers accept via mqvpn_lwip_ctx_set_accept_cb. */

    ctx->tcp_tmr_last_ms = sys_now();
    ctx->ip_reass_last_ms = ctx->tcp_tmr_last_ms;
    return ctx;

fail_pcb:
    tcp_close(ctx->listen_pcb); /* CLOSED/bound pcb: frees immediately */
    ctx->listen_pcb = NULL;
fail_netif:
    netif_remove(&ctx->netif);
fail:
    s_lwip_ctx_for_sys_now = NULL;
    free(ctx);
    return NULL;
}

void
mqvpn_lwip_ctx_free(mqvpn_lwip_ctx_t *ctx)
{
    if (!ctx) return;
    /* tcp_lane must abort its accepted pcbs first; a survivor would point at
     * the removed netif. A half-open SYN_RCVD pcb (not yet accepted, so
     * tcp_lane cannot see it) also trips this; lwIP reaps those itself. */
    if (tcp_active_pcbs)
        LOG_WRN("lwip: ctx_free with active pcbs — tcp_lane must abort flows first "
                "(or a half-open pre-accept SYN_RCVD pcb, which is expected/bounded)");
    if (ctx->listen_pcb) {
        tcp_close(ctx->listen_pcb); /* LISTEN pcb: closes + frees */
        ctx->listen_pcb = NULL;
    }
    netif_remove(&ctx->netif);
    if (s_lwip_ctx_for_sys_now == ctx) s_lwip_ctx_for_sys_now = NULL;
    free(ctx);
}

void
mqvpn_lwip_ctx_set_accept_cb(mqvpn_lwip_ctx_t *ctx, mqvpn_lwip_accept_fn cb, void *arg)
{
    /* Accepted pcbs inherit the listener's arg. */
    tcp_arg(ctx->listen_pcb, arg);
    tcp_accept(ctx->listen_pcb, cb);
}

int
mqvpn_lwip_input(mqvpn_lwip_ctx_t *ctx, const uint8_t *pkt, size_t len)
{
    if (len == 0 || len > 0xFFFF) return -1;
    /* PBUF_RAM (exact-size heap), not PBUF_POOL: each packet would take a
     * ~9 KB slot from the small shared pool, and one backpressured flow
     * could exhaust it and stall every other flow (see PBUF_POOL_SIZE in
     * lwipopts.h). Per-flow memory stays bounded by TCP_WND. */
    struct pbuf *p = pbuf_alloc(PBUF_RAW, (u16_t)len, PBUF_RAM);
    if (!p) return -1;
    pbuf_take(p, pkt, (u16_t)len); /* cannot fail: p was sized for len */
    if (ctx->netif.input(p, &ctx->netif) != ERR_OK) {
        pbuf_free(p);
        return -1;
    }
    return 0;
}

void
mqvpn_lwip_tick(mqvpn_lwip_ctx_t *ctx)
{
    u32_t now = sys_now();

    /* tcp_tmr() only while an active or TIME-WAIT pcb exists (as lwIP's own
     * tcp_timer_needed does); when idle, reset the phase so the first tick
     * after idle does not fire at once. */
    if (tcp_active_pcbs || tcp_tw_pcbs) {
        if ((u32_t)(now - ctx->tcp_tmr_last_ms) >= TCP_TMR_INTERVAL) {
            ctx->tcp_tmr_last_ms = now;
            tcp_tmr();
        }
    } else {
        ctx->tcp_tmr_last_ms = now;
    }

    /* Fragments go RAW, so reassembly should never be queued; run the timer
     * anyway so a stray fragment cannot pin pbufs. Not in next_timeout_ms(),
     * so it never causes a wakeup. */
    if ((u32_t)(now - ctx->ip_reass_last_ms) >= IP_TMR_INTERVAL) {
        ctx->ip_reass_last_ms = now;
        ip_reass_tmr();
    }
}

int
mqvpn_lwip_next_timeout_ms(mqvpn_lwip_ctx_t *ctx)
{
    if (!tcp_active_pcbs && !tcp_tw_pcbs) return -1; /* idle — no timer */
    u32_t elapsed = sys_now() - ctx->tcp_tmr_last_ms;
    if (elapsed >= TCP_TMR_INTERVAL) return 0; /* due now */
    return (int)(TCP_TMR_INTERVAL - elapsed);
}

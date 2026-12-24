// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2026 mp0rta and mqvpn contributors

/*
 * mqvpn_conn_settings.c — implementation. See mqvpn_conn_settings.h for
 * the contract; tests/test_conn_settings.c pins the asymmetric fields.
 */

#include "mqvpn_conn_settings.h"

#include "libmqvpn.h"
#include "dgram_ctx.h"
#include "mqvpn_internal.h"
#include "mqvpn_scheduler.h"
#include "mqvpn_sched_names.h"
#include "mqvpn_config_rules.h"

#include <string.h>

#include <xquic/xquic.h>

/* xquic send-queue cap (sndq_packets_used_max). */
#define XQC_SNDQ_MAX_PKTS 16384

void
mqvpn_apply_scheduler(xqc_conn_settings_t *cs, mqvpn_scheduler_t sched)
{
    /* Out-of-range values fall back to MINRTT. Checked before the switch so
     * it needs no `default:` and -Wswitch flags an enumerator without a case. */
    if (!mqvpn_sched_is_valid(sched)) {
        cs->scheduler_callback = xqc_minrtt_scheduler_cb;
        return;
    }

    switch (sched) {
    case MQVPN_SCHED_WLB:
    case MQVPN_SCHED_WLB_UDP_PIN: cs->scheduler_callback = xqc_wlb_scheduler_cb; break;
    case MQVPN_SCHED_BACKUP: cs->scheduler_callback = xqc_backup_scheduler_cb; break;
    case MQVPN_SCHED_RAP: cs->scheduler_callback = xqc_rap_scheduler_cb; break;
    case MQVPN_SCHED_WRTT: cs->scheduler_callback = xqc_wrtt_scheduler_cb; break;
    case MQVPN_SCHED_WRR: cs->scheduler_callback = xqc_wrr_scheduler_cb; break;
    case MQVPN_SCHED_REDUNDANT:
        cs->scheduler_callback = xqc_redundant_scheduler_cb;
        break;
    case MQVPN_SCHED_DSCP: cs->scheduler_callback = xqc_dscp_scheduler_cb; break;
    case MQVPN_SCHED_BACKUP_FEC:
#if defined(XQC_ENABLE_FEC) && defined(XQC_ENABLE_XOR)
        cs->scheduler_callback = xqc_backup_fec_scheduler_cb;
        cs->enable_encode_fec = 1;
        cs->enable_decode_fec = 1;
        cs->fec_params.fec_encoder_schemes_num = 1;
        cs->fec_params.fec_encoder_schemes[0] = MQVPN_FEC_SCHEME;
        cs->fec_params.fec_decoder_schemes_num = 1;
        cs->fec_params.fec_decoder_schemes[0] = MQVPN_FEC_SCHEME;
        cs->fec_params.fec_code_rate = MQVPN_FEC_CODE_RATE;
        cs->fec_params.fec_max_symbol_num_per_block = MQVPN_FEC_BLOCK_SIZE;
        cs->fec_params.fec_mp_mode = XQC_FEC_MP_USE_STB;
        /* fec_callback intentionally left zero — xqc_set_valid_*_scheme_cb()
           fills it after FEC scheme negotiation completes. */
#else
        /* Built without FEC: fall back to MINRTT. The CLI refuses
           "backup_fec" in such a build; library callers (JSON config
           included) get here. */
        cs->scheduler_callback = xqc_minrtt_scheduler_cb;
#endif
        break;
    case MQVPN_SCHED_MINRTT: cs->scheduler_callback = xqc_minrtt_scheduler_cb; break;
    }
}

/* Wires the stock xquic reinjection ctls. Scheduler and reinjection are
 * independent, so this never touches scheduler_callback, and xquic's
 * datagram_redundancy switch is not used because it overrides the scheduler. */
static void
mqvpn_apply_reinjection(const mqvpn_conn_settings_input_t *in, xqc_conn_settings_t *cs)
{
    /* Out-of-range values fall back to OFF, as in mqvpn_apply_scheduler. */
    mqvpn_reinjection_t mode = in->reinjection;
    if (!mqvpn_reinj_is_valid(mode)) mode = MQVPN_REINJ_OFF;

    switch (mode) {
    case MQVPN_REINJ_OFF: break;
    case MQVPN_REINJ_IDLE:
        cs->reinj_ctl_callback = xqc_default_reinj_ctl_cb;
        cs->mp_enable_reinjection = XQC_REINJ_UNACK_AFTER_SCHED;
        break;
    case MQVPN_REINJ_DEADLINE:
        cs->reinj_ctl_callback = xqc_deadline_reinj_ctl_cb;
        /* AFTER_SEND set explicitly rather than relying on xquic's
         * BEFORE_SCHED auto-add (xqc_conn.c) so the intent is visible here. */
        cs->mp_enable_reinjection =
            XQC_REINJ_UNACK_BEFORE_SCHED | XQC_REINJ_UNACK_AFTER_SEND;
        cs->reinj_flexible_deadline_srtt_factor =
            (in->reinj_srtt_factor_pct > 0 ? in->reinj_srtt_factor_pct
                                           : MQVPN_REINJ_SRTT_FACTOR_PCT_DEFAULT) /
            100.0;
        cs->reinj_hard_deadline = (uint64_t)(in->reinj_hard_deadline_ms > 0
                                                 ? in->reinj_hard_deadline_ms
                                                 : MQVPN_REINJ_HARD_DEADLINE_MS_DEFAULT) *
                                  1000;
        cs->reinj_deadline_lower_bound =
            (uint64_t)(in->reinj_deadline_lower_bound_ms > 0
                           ? in->reinj_deadline_lower_bound_ms
                           : MQVPN_REINJ_DEADLINE_LOWER_BOUND_MS_DEFAULT) *
            1000;
        /* xquic computes max(min(factor*min_srtt, hard), lower): keep lower
         * <= hard so hard stays the upper bound. */
        if (cs->reinj_deadline_lower_bound > cs->reinj_hard_deadline) {
            cs->reinj_deadline_lower_bound = cs->reinj_hard_deadline;
        }
        break;
    }
}

uint64_t
mqvpn_tcp_stream_recv_rate(uint64_t conn_recv_rate)
{
    if (conn_recv_rate == 0) return 0;
    /* max(1, ...): a rate of 0 means "no rate" and would give the stream a
     * 16 MiB window. */
    uint64_t r = conn_recv_rate / 4;
    return r ? r : 1;
}

void
mqvpn_build_conn_settings(const mqvpn_conn_settings_input_t *in, xqc_conn_settings_t *out)
{
    memset(out, 0, sizeof(*out));

    /* --- shared hardcoded fields --- */
    out->max_datagram_frame_size = 65535;
    out->proto_version = XQC_VERSION_V1;
    out->pacing_on = 1;
    out->max_pkt_out_size = mqvpn_pkt_out_size(in->path_mtu);
    /* Advertise what a smaller PathMTU can receive (max_udp_payload_size),
     * so a server with a bigger one sizes its packets for this client: xquic
     * caps a server's packets to it minus the ACK and tag room, which gives
     * back the size this side sends. At the cap the default (1500) is kept. */
    if (in->path_mtu > 0 && out->max_pkt_out_size < MQVPN_XQC_MAX_PKT_OUT_SIZE)
        out->max_udp_payload_size = out->max_pkt_out_size + MQVPN_PKT_OUT_OVERHEAD;
    /* PMTUD: start at the smallest size that gives an IPv6 inner MTU of 1280
     * (plus the reorder or dedup header when either may be negotiated) and let
     * xquic grow it up to the PathMTU size, or the xquic cap without one.
     * xquic falls back to this size when a path shrinks. */
    if (in->pmtud) {
        size_t cap =
            in->path_mtu > 0 ? out->max_pkt_out_size : MQVPN_XQC_MAX_PKT_OUT_SIZE;
        size_t base = MQVPN_PMTUD_BASE_PKT_OUT_SIZE +
                      mqvpn_dgram_ext_overhead(in->reorder, in->dedup);

        out->enable_pmtud = 0x3;
        out->probing_pkt_out_size = cap;
        if (out->max_pkt_out_size > base) out->max_pkt_out_size = base;
    }
    out->sndq_packets_used_max = XQC_SNDQ_MAX_PKTS;
    out->so_sndbuf = 8 * 1024 * 1024;
    out->idle_time_out = 120000;
    out->init_idle_time_out = 10000;

    /* --- stream backlog cap ---
     * A stream write frames as much as the peer's window allows (16 MiB per
     * stream), far more than a path carries in one RTT. On the hybrid TCP
     * lane the excess waits unsent in the send queue and every later packet,
     * DATAGRAM lane included, waits behind it (eight flows on a 30 Mbit/s
     * pair: ~6 s of tunnel ping). Capping the unsent part leaves throughput
     * to cwnd and the windows.
     *
     * 1024 packets (~1.4 MB), on a shaped two-path pair: eight flows on
     * 20+10 Mbit/s keep their throughput at ~0.7 s of ping; one lossy flow
     * on 40+100 and four on 300+80 keep theirs. Cost: upload over a 1.5
     * Gbit/s path loses 5-10%. 256 cut the ping further but lost 13-46% of
     * the throughput. Measured before mqvpn/xquic#85 changed app-limited
     * marking, not re-measured since. */
    out->max_stream_unsent_packets = MQVPN_STREAM_UNSENT_PACKETS;

    /* --- datagram backlog cap ---
     * Tunnelled IP packets are DATAGRAMs, and they were only bounded by
     * sndq_packets_used_max. When the paths left carry less than the
     * tunnel is offered, e.g. after the busy WAN goes down and a slow one
     * remains, up to 16384 packets (~23 MB) waited unsent: over a minute
     * of tunnel delay at 3 Mbit/s, with no loss for the inner transports
     * to react to, until something restarted the client. At the cap
     * xquic returns -XQC_EAGAIN and the TUN read stops, so the excess is
     * dropped at the TUN queue instead.
     *
     * A fixed count could not serve both ends: on 2x500 Mbit/s netns
     * paths, 256 packets lost 35-45% of the uncapped UDP and TCP
     * throughput, while 1024 still meant ~4 s of wait on a 3 Mbit/s
     * path. So the cap follows the paths' bandwidth estimate: 50 ms of
     * it, never under 64 packets, never over 4096. 20, 50 and 100 ms all
     * kept the 2x500 Mbit/s throughput; with 50 ms the 3 Mbit/s case
     * kept tunnel ping at ~0.7 s instead of growing to 40 s and more.
     * When xquic refuses a datagram at the cap, both sides hold it in a
     * per-flow queue (dgram_fq.h) and send it from dgram_write_notify; when
     * that queue is full the largest flow loses its own packets. */
    out->max_dgram_unsent_packets = MQVPN_DGRAM_UNSENT_PACKETS;
    out->max_dgram_unsent_delay_ms = MQVPN_DGRAM_UNSENT_DELAY_MS;

    /* --- connection receive window (hybrid TCP lane) ---
     * A flow whose app stops reading holds up to its 16 MiB stream window
     * unread, counted against the connection window. At xquic's default
     * 32 MiB two such flows stop every other transfer in that direction,
     * and new TCP flows cannot open. 128 MiB keeps the rest going with six
     * unread flows, at the cost of up to 128 MiB unread per direction.
     * Without the lane xquic's default stays. */
    if (in->hybrid) out->max_buffered_stream_frames = MQVPN_HYBRID_STREAM_FRAMES;

#ifdef MQVPN_XQUIC_HAS_DEFER_SEND_FLUSH
    /* Caller-gated, never derived here: see the field comment in
     * mqvpn_conn_settings.h for why this must equal the batched-send
     * registration decision rather than any locally recomputed condition.
     * Guarded: some pinned xquic forks predate this field (see the
     * MQVPN_XQUIC_HAS_DEFER_SEND_FLUSH probe in CMakeLists.txt) — omitting
     * it only forgoes the deferred-flush optimization, never a correctness
     * issue, since mqvpn's own tx_batch bookkeeping is independent of it. */
    out->defer_send_flush = in->defer_send_flush ? 1 : 0;
#endif

    /* --- congestion control ---
     * Out-of-range values fall back to BBR2, checked before the switch as in
     * mqvpn_apply_scheduler. */
    mqvpn_cc_t cc = in->cc;
    if (!mqvpn_cc_is_valid(cc)) cc = MQVPN_CC_BBR2;
#ifndef XQC_ENABLE_UNLIMITED
    /* Built without UNLIMITED: NONE falls back to BBR2. The CLI refuses
     * "none" in such a build; library callers get here. */
    if (cc == MQVPN_CC_NONE) cc = MQVPN_CC_BBR2;
#endif
    switch (cc) {
    case MQVPN_CC_BBR:
        out->cong_ctrl_callback = xqc_bbr_cb;
        /* Without it, a link whose RTT swings past twice its min_rtt is held
         * below its rate by a cwnd sized for min_rtt. */
        out->cc_params.cc_optimization_flags = XQC_BBR_FLAG_RTTVAR_COMPENSATION;
        break;
    case MQVPN_CC_CUBIC: out->cong_ctrl_callback = xqc_cubic_cb; break;
    case MQVPN_CC_NEW_RENO:
#ifdef XQC_ENABLE_RENO
        out->cong_ctrl_callback = xqc_reno_cb;
#else
        out->cong_ctrl_callback = xqc_bbr2_cb;
#endif
        break;
    case MQVPN_CC_COPA:
#ifdef XQC_ENABLE_COPA
        out->cong_ctrl_callback = xqc_copa_cb;
#else
        out->cong_ctrl_callback = xqc_bbr2_cb;
#endif
        break;
    case MQVPN_CC_UNLIMITED:
#ifdef XQC_ENABLE_UNLIMITED
        out->cong_ctrl_callback = xqc_unlimited_cc_cb;
#else
        out->cong_ctrl_callback = xqc_bbr2_cb;
#endif
        break;
    case MQVPN_CC_NONE:
#ifdef XQC_ENABLE_UNLIMITED
        out->cong_ctrl_callback = xqc_unlimited_cc_cb;
#endif
        /* unreachable when UNLIMITED is off (normalized above); the case
         * label stays so -Wswitch coverage holds in both build configs. */
        break;
    case MQVPN_CC_BBR2:
        out->cong_ctrl_callback = xqc_bbr2_cb;
        out->cc_params.cc_optimization_flags =
            (in->disable_bbr2_rttvar_compensation ? 0
                                                  : XQC_BBR2_FLAG_RTTVAR_COMPENSATION) |
            (in->disable_bbr2_fast_convergence ? 0 : XQC_BBR2_FLAG_FAST_CONVERGENCE);
        break;
    }

    out->max_body_buf_per_stream = MQVPN_STREAM_BODY_BUF_BYTES;

    /* Both ends grant path IDs up to the same cap. The server's grant is
     * what the client creates paths against; the client needs the value
     * too, because xquic mirrors the server's MAX_PATH_ID only up to the
     * client's own grant cap (128 when unset). */
    out->max_path_id_grant_max_value = MQVPN_MAX_PATH_ID_GRANT;

    /* --- client/server asymmetry, pinned by test_asymmetry_server_vs_client
     * (tests/test_conn_settings.c) --- */
    if (in->is_server) {
        /* The server always allows multipath; the client opts in. The
         * draft-21 §3.2.1 PATHS_BLOCKED auto-grant fires only here in
         * practice, since the client creates the paths. */
        out->enable_multipath = 1;
        out->mp_ping_on = 1;
    } else {
        /* The client sends the keep-alive PINGs. */
        out->enable_multipath = in->enable_multipath ? 1 : 0;
        out->mp_ping_on = in->enable_multipath ? 1 : 0;
        out->ping_on = 1;

        if (in->recv_rate_bytes_per_sec) {
            out->recv_rate_bytes_per_sec = in->recv_rate_bytes_per_sec;
            out->enable_stream_rate_limit = 1;
            out->init_recv_window = MQVPN_STREAM_INIT_RECV_WINDOW;
        }
    }

    /* --- scheduler / FEC params --- */
    mqvpn_apply_scheduler(out, in->scheduler);

    /* --- reinjection --- */
    mqvpn_apply_reinjection(in, out);

    /* init_max_path_id: 0 = xquic default (XQC_DEFAULT_INIT_MAX_PATH_ID, 8) */
    if (in->init_max_path_id > 0) {
        out->init_max_path_id = in->init_max_path_id;
    }
}

xqc_log_level_t
mqvpn_xqc_log_level(mqvpn_log_level_t level)
{
    /* mqvpn INFO maps to xquic WARN (DD §5): xquic INFO logs every packet,
     * which floods slow consoles. --log-level debug gives the xquic detail. */
    switch (level) {
    case MQVPN_LOG_DEBUG: return XQC_LOG_DEBUG;
    case MQVPN_LOG_INFO: return XQC_LOG_WARN;
    case MQVPN_LOG_WARN: return XQC_LOG_WARN;
    case MQVPN_LOG_ERROR: return XQC_LOG_ERROR;
    default: return XQC_LOG_WARN;
    }
}

#if defined(__linux__)

/* The bundled binds accept at most 32 datagrams per send (BIND_POSIX_MAX_BATCH
 * in src/bind/posix.c == MQVPN_OFFLOAD_MAX_BATCH); a bigger xquic burst would
 * be re-offered in two calls and quietly halve the batching factor. */
_Static_assert(XQC_MAX_SEND_MSG_ONCE <= 32,
               "raise the bundled binds' batch cap with xquic's burst");

int
mqvpn_tx_batch_register(int udp_gso, xqc_send_mmsg_ex_pt cb,
                        xqc_transport_callbacks_t *tcbs, xqc_config_t *xconfig)
{
    /* mqvpn_tx_batch_enabled's MQVPN_XQC_MAX_PKT_OUT_SIZE <= 1500 term keeps a
     * full burst far below the ~64 KB GSO limit, so the bind need not split
     * runs. It can go once the bind splits them itself. */
    if (!mqvpn_tx_batch_enabled(udp_gso)) return 0;
    tcbs->write_mmsg_ex = cb;
    xconfig->sendmmsg_on = 1;
    return 1;
}

#endif /* __linux__ */

// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2026 mp0rta and mqvpn contributors

/*
 * mqvpn_scheduler.h — Scheduler dispatch helper + FEC tuning knobs.
 *
 * NOT part of the public API. Do not install. xquic-dependent.
 */
#ifndef MQVPN_SCHEDULER_H
#define MQVPN_SCHEDULER_H

#include "mqvpn_internal.h"
#include <xquic/xquic.h> /* brings in xqc_configure.h with XQC_ENABLE_* defines */
#include <stdlib.h>      /* getenv */
#include <string.h>      /* strcmp */

/* ===========================================================================
 * MQVPN_SCHED_BACKUP_FEC tuning knobs (only meaningful on FEC-enabled builds)
 *
 * Defaults match xquic's reference client (third_party/xquic/tests/test_client.c
 * main(), the g_enable_fec block). xquic computes per-block repair count as
 *   repair_n = max(1, BLOCK_SIZE * CODE_RATE)
 * With defaults (BLOCK_SIZE=3, CODE_RATE=0.1) the floor dominates:
 *   max(1, 3 * 0.1) = max(1, 0.3) = 1 repair / 3 source ≈ 33% overhead.
 * Lowering CODE_RATE further has no effect until BLOCK_SIZE grows past 1/CODE_RATE.
 *
 * TODO: warn at ESTABLISHED when FEC was not negotiated, once xquic has a
 * public API to query it after the handshake.
 * =========================================================================== */
#if defined(XQC_ENABLE_FEC) && defined(XQC_ENABLE_XOR)
#  define MQVPN_FEC_SCHEME     XQC_XOR_CODE
#  define MQVPN_FEC_CODE_RATE  0.1f /* repair-to-source ratio (xquic semantic) */
#  define MQVPN_FEC_BLOCK_SIZE 3    /* max source symbols per FEC block */
#endif

/* Apply scheduler-specific xquic conn settings (callback + FEC params). */
MQVPN_INTERNAL void mqvpn_apply_scheduler(xqc_conn_settings_t *cs,
                                          mqvpn_scheduler_t sched);

/* Schedulers whose secondary paths are created STANDBY (backup paths). */
static inline bool
mqvpn_sched_secondary_standby(mqvpn_scheduler_t s)
{
    return s == MQVPN_SCHED_BACKUP_FEC || s == MQVPN_SCHED_FAILOVER;
}

/* The scheduler a connection actually runs: backup_fec degrades to minrtt on
 * builds without FEC (same condition as mqvpn_apply_scheduler). */
static inline mqvpn_scheduler_t
mqvpn_sched_effective(mqvpn_scheduler_t s)
{
#if defined(XQC_ENABLE_FEC) && defined(XQC_ENABLE_XOR)
    return s;
#else
    return s == MQVPN_SCHED_BACKUP_FEC ? MQVPN_SCHED_MINRTT : s;
#endif
}

/* DATAGRAM QoS level for a scheduler. xquic FEC-encodes DATAGRAMs only when
 * qos > XQC_DATA_QOS_HIGH (xqc_write_datagram_frame_to_packet()), so
 * backup_fec gets NORMAL on FEC builds; everything else gets HIGH.
 */
static inline xqc_data_qos_level_t
mqvpn_dgram_qos_level(mqvpn_scheduler_t s)
{
#ifdef MQVPN_DEBUG_QOS_OVERRIDE
    {
        const char *override = getenv("MQVPN_DGRAM_QOS_OVERRIDE");
        if (override) {
            if (strcmp(override, "high") == 0) return XQC_DATA_QOS_HIGH;
            if (strcmp(override, "medium") == 0) return XQC_DATA_QOS_MEDIUM;
            if (strcmp(override, "normal") == 0) return XQC_DATA_QOS_NORMAL;
            if (strcmp(override, "low") == 0) return XQC_DATA_QOS_LOW;
            if (strcmp(override, "lowest") == 0) return XQC_DATA_QOS_LOWEST;
        }
    }
#endif
#if defined(XQC_ENABLE_FEC) && defined(XQC_ENABLE_XOR)
    if (s == MQVPN_SCHED_BACKUP_FEC) {
        return XQC_DATA_QOS_NORMAL;
    }
#endif
    (void)s;
    return XQC_DATA_QOS_HIGH;
}

#endif /* MQVPN_SCHEDULER_H */

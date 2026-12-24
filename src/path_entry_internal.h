// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2026 mp0rta and mqvpn contributors

/* src/path_entry_internal.h — internal path slot definition, not public ABI.
 *
 * Include policy (enforced by scripts/lint/check_lifecycle_field_writes.sh):
 *   ALLOWED:    mqvpn_client.c, path_state_machine.h (which re-exports it to
 *               path_state_machine.c and formal/oracle/oracle_abs.h),
 *               tests/test_path_state_machine.c
 *   FORBIDDEN:  everything else - platform layers, binds, scheduler, public
 *               headers, other modules and tests - and #including any .c
 *               file named above as a translation unit */

#ifndef MQVPN_PATH_ENTRY_INTERNAL_H
#define MQVPN_PATH_ENTRY_INTERNAL_H

#include "libmqvpn.h"
#include "mqvpn_path_fail.h"
#include <stdint.h>
#ifdef _WIN32
#  include <winsock2.h>
#  include <ws2tcpip.h>
#else
#  include <sys/socket.h>
#endif

/* Internal 9-state lifecycle; path_public_status_from_lifecycle() maps it to
 * the public 5-state mqvpn_path_status_t. Public PENDING covers never tried /
 * retry armed / validating, and public CLOSED covers retries exhausted /
 * dropped awaiting cleanup / free. */
typedef enum {
    PATH_LC_PENDING = 0,
    PATH_LC_CREATE_WAIT, /* attempt failed; auto retry timer armed */
    PATH_LC_VALIDATING,  /* xqc_conn_create_path ok; awaiting validation */
    PATH_LC_ACTIVE,
    PATH_LC_STANDBY,
    PATH_LC_DEGRADED,
    PATH_LC_CLOSED_RECOVERABLE,
    PATH_LC_CLOSED_DROPPED,
    PATH_LC_CLOSED_FREE,
} path_lifecycle_t;

typedef struct path_entry_s {
    mqvpn_path_handle_t handle;
    /* Transport (ABI 3). ops is a copy (send != NULL iff a transport is
     * installed); transport_ctx may legally be NULL, so only the two flags
     * carry lifecycle meaning:
     *   transport_attached  platform currently provides I/O for this slot
     *   transport_released  no ctx is owed a release (fresh slot, or the ctx
     *                       was finalised after the platform stopped I/O) */
    mqvpn_path_ops_t ops;
    void *transport_ctx;
    int transport_attached;
    int transport_released;
    char name[16];
    mqvpn_path_status_t status;
    path_lifecycle_t state; /* status == path_public_status_from_lifecycle(state) */
    struct sockaddr_storage local_addr;
    uint32_t local_addr_len;
    int64_t platform_net_id;
    uint32_t flags;
    uint32_t weight; /* WRR scheduler weight from mqvpn_path_desc_t (0 = default/1) */
    uint64_t
        dscp_mask; /* DSCP scheduler class bitmask from mqvpn_path_desc_t (0 = none) */
    uint64_t xqc_path_id;
    int xquic_path_live;
    int srtt_ms;
    uint64_t bytes_tx;
    uint64_t bytes_rx;
    uint64_t recreate_after_us;
    int recreate_retries;
    uint64_t path_stable_since_us;
    uint64_t state_entered_at_us;       /* residence timer start; 0 = never entered */
    uint64_t last_residence_warn_at_us; /* residence-warn debounce */
    uint64_t send_fail_log_at_us;       /* last "send failed" report; 0 = none yet */
    uint32_t send_fail_unlogged;        /* failures since that report, not logged */
    /* Why the path did not come up or was closed, for the management API.
     * The client sets it and drops a SEND when a connection attempt starts;
     * the FSM clears it on reaching ACTIVE/STANDBY. */
    mqvpn_path_fail_t fail;
    mqvpn_platform_reason_t drop_reason; /* meaningful when fail == DROPPED */
} path_entry_t;

#endif /* MQVPN_PATH_ENTRY_INTERNAL_H */

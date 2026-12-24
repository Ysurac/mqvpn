// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2026 mp0rta and mqvpn contributors
#include <stdint.h>
#include "reorder.h"

/* 14 counters + 12 histogram buckets + residence_max_us + window_slide_count
 * = 28 * 8 bytes. If this fails the struct changed: check the iOS extension's
 * reader (ios/app/PacketTunnel), then update this assert. */
_Static_assert(MQVPN_REORDER_STATS_LAYOUT_ID != 0, "layout id must be non-zero");
_Static_assert(sizeof(mqvpn_reorder_stats_t) == 28 * sizeof(uint64_t),
               "mqvpn_reorder_stats_t layout changed");
int
main(void)
{
    return 0;
}

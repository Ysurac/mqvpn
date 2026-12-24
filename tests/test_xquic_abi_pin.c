// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2026 mp0rta and mqvpn contributors

/*
 * test_xquic_abi_pin.c — compile-time pins; the _Static_asserts are the test.
 *
 * xquic's public header types xqc_path_metrics_t.path_state as a bare
 * uint8_t, but mqvpn uses every value of the private xqc_path_state_t
 * (mqvpn_path_state_label(), the client's validation poll, and the raw value
 * in the public mqvpn_path_stat_t.state). mqvpn_internal.h mirrors them as
 * MQVPN_XQC_PATH_STATE_*; this TU alone includes the private
 * src/transport/xqc_multipath.h to check each mirror, so an xquic merge that
 * renumbers the enum fails to compile here.
 */

#include "mqvpn_internal.h"              /* MQVPN_XQC_PATH_STATE_* */
#include "src/transport/xqc_multipath.h" /* xqc_path_state_t (private)  */

#define PIN_PATH_STATE(mirror, real)                                                 \
    _Static_assert((mirror) == (real), "mqvpn " #mirror " drifted from xquic " #real \
                                       " — update the mirror in mqvpn_internal.h")

PIN_PATH_STATE(MQVPN_XQC_PATH_STATE_INIT, XQC_PATH_STATE_INIT);
PIN_PATH_STATE(MQVPN_XQC_PATH_STATE_VALIDATING, XQC_PATH_STATE_VALIDATING);
PIN_PATH_STATE(MQVPN_XQC_PATH_STATE_ACTIVE, XQC_PATH_STATE_ACTIVE);
PIN_PATH_STATE(MQVPN_XQC_PATH_STATE_CLOSING, XQC_PATH_STATE_CLOSING);
PIN_PATH_STATE(MQVPN_XQC_PATH_STATE_CLOSED, XQC_PATH_STATE_CLOSED);

/* ── mqvpn public-ABI freeze pins (kindred purpose, different source) ──
 * Constants baked into public struct LAYOUT: changing one silently breaks
 * callers built against the older header (the library writes these arrays
 * bounded by its own compiled-in value — see the ABI-FROZEN comments in
 * libmqvpn.h). This assert turns the comment into enforcement: a bump
 * cannot compile without touching this pin, forcing the SemVer/layout
 * conversation the comment asks for. */
#if defined(__linux__) && defined(__x86_64__) && !defined(__ANDROID__)
_Static_assert(MQVPN_MAX_PATHS == 16,
               "MQVPN_MAX_PATHS is ABI-frozen (embedded in mqvpn_client_info_t "
               "layout) — see libmqvpn.h before changing this pin");
#else
_Static_assert(MQVPN_MAX_PATHS == 8,
               "MQVPN_MAX_PATHS is ABI-frozen (embedded in mqvpn_client_info_t "
               "layout) — see libmqvpn.h before changing this pin");
#endif

int
main(void)
{
    return 0;
}

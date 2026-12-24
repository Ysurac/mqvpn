// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2026 mp0rta and mqvpn contributors

/*
 * mqvpn_sched_names.h — the one string<->enum table for scheduler, CC and
 * reinjection names. Parsers and status/log formatters use these helpers.
 * xquic-free, so code and tests that do not link xquic can include it.
 *
 * The XQC_ENABLE_FEC gate on "backup_fec" stays at the call site: the CLI
 * (main.c) applies it, the JSON config (mqvpn_config.c) does not, and the
 * config format is a compatibility surface, so do not unify them.
 */
#ifndef MQVPN_SCHED_NAMES_H
#define MQVPN_SCHED_NAMES_H

#include "libmqvpn.h"

#include <string.h>

/* X-macro row: X(enum_value, "canonical_name"). Extra accepted spellings go
 * in MQVPN_SCHED_ALIAS_LIST, which only the from_name() helpers read:
 * to_name() and is_valid() switch on the value, so a value may appear in
 * MQVPN_SCHED_LIST only once. */
#define MQVPN_SCHED_LIST(X)                   \
    X(MQVPN_SCHED_MINRTT, "minrtt")           \
    X(MQVPN_SCHED_WLB, "wlb")                 \
    X(MQVPN_SCHED_BACKUP, "backup")           \
    X(MQVPN_SCHED_BACKUP_FEC, "backup_fec")   \
    X(MQVPN_SCHED_RAP, "rap")                 \
    X(MQVPN_SCHED_WLB_UDP_PIN, "wlb_udp_pin") \
    X(MQVPN_SCHED_WRTT, "wrtt")               \
    X(MQVPN_SCHED_WRR, "wrr")                 \
    X(MQVPN_SCHED_REDUNDANT, "redundant")     \
    X(MQVPN_SCHED_DSCP, "dscp")

/* "failover" is upstream mqvpn's name for the backup scheduler. */
#define MQVPN_SCHED_ALIAS_LIST(X) X(MQVPN_SCHED_BACKUP, "failover")

#define MQVPN_CC_LIST(X)               \
    X(MQVPN_CC_BBR2, "bbr2")           \
    X(MQVPN_CC_BBR, "bbr")             \
    X(MQVPN_CC_CUBIC, "cubic")         \
    X(MQVPN_CC_NEW_RENO, "new_reno")   \
    X(MQVPN_CC_COPA, "copa")           \
    X(MQVPN_CC_UNLIMITED, "unlimited") \
    X(MQVPN_CC_NONE, "none")

#define MQVPN_REINJ_LIST(X)             \
    X(MQVPN_REINJ_OFF, "off")           \
    X(MQVPN_REINJ_DEADLINE, "deadline") \
    X(MQVPN_REINJ_IDLE, "idle")

/* mqvpn_sched_from_name: returns the enum value, or -1 if unrecognized. */
static inline int
mqvpn_sched_from_name(const char *s)
{
    if (!s) return -1;
#define MQVPN_SCHED_FROM_NAME_CASE(enum_val, str) \
    if (strcmp(s, str) == 0) return (int)(enum_val);
    MQVPN_SCHED_LIST(MQVPN_SCHED_FROM_NAME_CASE)
    MQVPN_SCHED_ALIAS_LIST(MQVPN_SCHED_FROM_NAME_CASE)
#undef MQVPN_SCHED_FROM_NAME_CASE
    return -1;
}

/* mqvpn_sched_from_name_n: like from_name() for a non-NUL-terminated token of
 * exactly len bytes (header value). Exact match, no trimming; never reads
 * past len. Returns the enum value, or -1. */
static inline int
mqvpn_sched_from_name_n(const char *s, size_t len)
{
    if (!s) return -1;
#define MQVPN_SCHED_FROM_NAME_N_CASE(enum_val, str) \
    if (len == sizeof(str) - 1 && memcmp(s, str, len) == 0) return (int)(enum_val);
    MQVPN_SCHED_LIST(MQVPN_SCHED_FROM_NAME_N_CASE)
    MQVPN_SCHED_ALIAS_LIST(MQVPN_SCHED_FROM_NAME_N_CASE)
#undef MQVPN_SCHED_FROM_NAME_N_CASE
    return -1;
}

/* mqvpn_sched_to_name: canonical name for status/log use. Returns "unknown"
 * for any value outside the table. */
static inline const char *
mqvpn_sched_to_name(mqvpn_scheduler_t sched)
{
    switch (sched) {
#define MQVPN_SCHED_TO_NAME_CASE(enum_val, str) \
case enum_val: return str;
        MQVPN_SCHED_LIST(MQVPN_SCHED_TO_NAME_CASE)
#undef MQVPN_SCHED_TO_NAME_CASE
    default: return "unknown";
    }
}

static inline int
mqvpn_sched_is_valid(mqvpn_scheduler_t sched)
{
    switch (sched) {
#define MQVPN_SCHED_VALID_CASE(enum_val, str) \
case enum_val: return 1;
        MQVPN_SCHED_LIST(MQVPN_SCHED_VALID_CASE)
#undef MQVPN_SCHED_VALID_CASE
    default: return 0;
    }
}

static inline int
mqvpn_cc_from_name(const char *s)
{
    if (!s) return -1;
#define MQVPN_CC_FROM_NAME_CASE(enum_val, str) \
    if (strcmp(s, str) == 0) return (int)(enum_val);
    MQVPN_CC_LIST(MQVPN_CC_FROM_NAME_CASE)
#undef MQVPN_CC_FROM_NAME_CASE
    return -1;
}

static inline const char *
mqvpn_cc_to_name(mqvpn_cc_t cc)
{
    switch (cc) {
#define MQVPN_CC_TO_NAME_CASE(enum_val, str) \
case enum_val: return str;
        MQVPN_CC_LIST(MQVPN_CC_TO_NAME_CASE)
#undef MQVPN_CC_TO_NAME_CASE
    default: return "unknown";
    }
}

static inline int
mqvpn_cc_is_valid(mqvpn_cc_t cc)
{
    switch (cc) {
#define MQVPN_CC_VALID_CASE(enum_val, str) \
case enum_val: return 1;
        MQVPN_CC_LIST(MQVPN_CC_VALID_CASE)
#undef MQVPN_CC_VALID_CASE
    default: return 0;
    }
}

/* mqvpn_reinj_from_name: returns the enum value, or -1 if unrecognized. */
static inline int
mqvpn_reinj_from_name(const char *s)
{
    if (!s) return -1;
#define MQVPN_REINJ_FROM_NAME_CASE(enum_val, str) \
    if (strcmp(s, str) == 0) return (int)(enum_val);
    MQVPN_REINJ_LIST(MQVPN_REINJ_FROM_NAME_CASE)
#undef MQVPN_REINJ_FROM_NAME_CASE
    return -1;
}

/* mqvpn_reinj_to_name: canonical name for status/log use. Returns "unknown"
 * for any value outside the table. */
static inline const char *
mqvpn_reinj_to_name(mqvpn_reinjection_t reinj)
{
    switch (reinj) {
#define MQVPN_REINJ_TO_NAME_CASE(enum_val, str) \
case enum_val: return str;
        MQVPN_REINJ_LIST(MQVPN_REINJ_TO_NAME_CASE)
#undef MQVPN_REINJ_TO_NAME_CASE
    default: return "unknown";
    }
}

static inline int
mqvpn_reinj_is_valid(mqvpn_reinjection_t reinj)
{
    switch (reinj) {
#define MQVPN_REINJ_VALID_CASE(enum_val, str) \
case enum_val: return 1;
        MQVPN_REINJ_LIST(MQVPN_REINJ_VALID_CASE)
#undef MQVPN_REINJ_VALID_CASE
    default: return 0;
    }
}

/* Never called. With no `default`, clang's -Wswitch and the sanitizer
 * build's -Werror fail the build when an enumerator in libmqvpn.h has no row
 * in its list; a row naming no enumerator fails to compile. */
static inline void
mqvpn_sched_list_covers_enum_(mqvpn_scheduler_t sched)
{
    switch (sched) {
#define MQVPN_SCHED_COVERAGE_CASE(enum_val, str) \
case enum_val: break;
        MQVPN_SCHED_LIST(MQVPN_SCHED_COVERAGE_CASE)
#undef MQVPN_SCHED_COVERAGE_CASE
    }
}

static inline void
mqvpn_cc_list_covers_enum_(mqvpn_cc_t cc)
{
    switch (cc) {
#define MQVPN_CC_COVERAGE_CASE(enum_val, str) \
case enum_val: break;
        MQVPN_CC_LIST(MQVPN_CC_COVERAGE_CASE)
#undef MQVPN_CC_COVERAGE_CASE
    }
}

static inline void
mqvpn_reinj_list_covers_enum_(mqvpn_reinjection_t reinj)
{
    switch (reinj) {
#define MQVPN_REINJ_COVERAGE_CASE(enum_val, str) \
case enum_val: break;
        MQVPN_REINJ_LIST(MQVPN_REINJ_COVERAGE_CASE)
#undef MQVPN_REINJ_COVERAGE_CASE
    }
}

/* CONNECT-IP header that carries the scheduler name (request and response). */
#define MQVPN_SCHED_HDR_NAME "mqvpn-scheduler"

typedef enum {
    MQVPN_SCHED_NEG_NONE = 0, /* no request header: nothing to do */
    MQVPN_SCHED_NEG_APPLY,
    MQVPN_SCHED_NEG_DISABLED,
    MQVPN_SCHED_NEG_INVALID,
    MQVPN_SCHED_NEG_BACKUP_FEC,
    MQVPN_SCHED_NEG_SERVER_BACKUP_FEC,
    MQVPN_SCHED_NEG_ALREADY_SET,
} mqvpn_sched_neg_t;

/* Server-side decision for a client scheduler request. `requested` is the
 * from_name_n() result (-1 when the value is not a known name). */
static inline mqvpn_sched_neg_t
mqvpn_sched_negotiate(int allow, mqvpn_scheduler_t server_default, int has_request,
                      int requested, int already_swapped)
{
    if (!has_request) return MQVPN_SCHED_NEG_NONE;
    if (!allow) return MQVPN_SCHED_NEG_DISABLED;
    if (requested < 0) return MQVPN_SCHED_NEG_INVALID;
    if (requested == (int)MQVPN_SCHED_BACKUP_FEC) return MQVPN_SCHED_NEG_BACKUP_FEC;
    if (server_default == MQVPN_SCHED_BACKUP_FEC)
        return MQVPN_SCHED_NEG_SERVER_BACKUP_FEC;
    if (already_swapped) return MQVPN_SCHED_NEG_ALREADY_SET;
    return MQVPN_SCHED_NEG_APPLY;
}

/* Log token for a refusal; "" for NONE/APPLY. */
static inline const char *
mqvpn_sched_neg_reason(mqvpn_sched_neg_t n)
{
    switch (n) {
    case MQVPN_SCHED_NEG_DISABLED: return "disabled";
    case MQVPN_SCHED_NEG_INVALID: return "invalid";
    case MQVPN_SCHED_NEG_BACKUP_FEC: return "backup_fec";
    case MQVPN_SCHED_NEG_SERVER_BACKUP_FEC: return "server_backup_fec";
    case MQVPN_SCHED_NEG_ALREADY_SET: return "already_set";
    default: return "";
    }
}

#endif /* MQVPN_SCHED_NAMES_H */

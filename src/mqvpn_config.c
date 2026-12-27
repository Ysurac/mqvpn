// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2026 mp0rta and mqvpn contributors

/*
 * mqvpn_config.c — Configuration builder (opaque handle + setter pattern)
 *
 * Part of libmqvpn public API. No platform dependencies.
 */

#include "libmqvpn.h"
#include "mqvpn_config_rules.h"
#include "mqvpn_internal.h"
#include "mqvpn_sched_names.h"
#include "redundant_tx.h"
#include "json_util.h"
#include "mqvpn_pin.h"
#include "user_route.h"

#include <stdlib.h>
#include <string.h>
#include <stdio.h>

int mqvpn_config_add_user(mqvpn_config_t *cfg, const char *username, const char *key);

/* String key: absent, not a string, or holding an embedded NUL leaves out
 * unchanged and returns 0 (lenient, like the other keys); a string that does
 * not fit out fails the load (-1) instead of being stored shortened. */
static int
json_str_key(yyjson_val *root, const char *key, char *out, size_t out_len)
{
    yyjson_val *v = yyjson_obj_get(root, key);
    if (!yyjson_is_str(v)) return 0;
    if (yyjson_get_len(v) >= out_len) return -1;
    (void)json_copy_str(v, out, out_len);
    return 0;
}

static int
json_add_user_cb(void *ctx, const char *name, const char *key, const char *ip)
{
    return (mqvpn_config_add_user_ip((mqvpn_config_t *)ctx, name, key, ip) == MQVPN_OK)
               ? 0
               : -1;
}

static int
json_read_users(mqvpn_config_t *cfg, yyjson_val *v)
{
    if (!cfg || !yyjson_is_arr(v)) return MQVPN_ERR_INVALID_ARG;
    cfg->n_users = 0;
    return (mqvpn_json_parse_users(v, cfg, json_add_user_cb) == 0)
               ? MQVPN_OK
               : MQVPN_ERR_INVALID_ARG;
}

/* JSON path deliberately does NOT gate "backup_fec" on XQC_ENABLE_FEC (that
 * gate lives only at the main.c CLI call site) — known, intentional drift
 * per mqvpn_sched_names.h's header comment; config format is a compat
 * surface, do not unify. */
static int
parse_scheduler_name(const char *s, mqvpn_scheduler_t *out)
{
    if (!s || !out) return MQVPN_ERR_INVALID_ARG;
    int v = mqvpn_sched_from_name(s);
    if (v < 0) return MQVPN_ERR_INVALID_ARG;
    *out = (mqvpn_scheduler_t)v;
    return MQVPN_OK;
}

static int
parse_cc_name(const char *s, mqvpn_cc_t *out)
{
    if (!s || !out) return MQVPN_ERR_INVALID_ARG;
    int v = mqvpn_cc_from_name(s);
    if (v < 0) return MQVPN_ERR_INVALID_ARG;
    *out = (mqvpn_cc_t)v;
    return MQVPN_OK;
}

static int
parse_reinj_name(const char *s, mqvpn_reinjection_t *out)
{
    if (!s || !out) return MQVPN_ERR_INVALID_ARG;
    int v = mqvpn_reinj_from_name(s);
    if (v < 0) return MQVPN_ERR_INVALID_ARG;
    *out = (mqvpn_reinjection_t)v;
    return MQVPN_OK;
}

static int
is_valid_scheduler(mqvpn_scheduler_t sched)
{
    return mqvpn_sched_is_valid(sched);
}

static int
is_valid_cc(mqvpn_cc_t cc)
{
    return mqvpn_cc_is_valid(cc);
}

/* ─── Config new/free ─── */

mqvpn_config_t *
mqvpn_config_new(void)
{
    mqvpn_config_t *cfg = calloc(1, sizeof(*cfg));
    if (!cfg) return NULL;

    /* Defaults */
    cfg->server_port = 443;
    cfg->scheduler = MQVPN_SCHEDULER_DEFAULT;
    cfg->cc = MQVPN_CC_DEFAULT;
    cfg->reinjection = MQVPN_REINJECTION_DEFAULT;
    cfg->fec_scheme = MQVPN_FEC_SCHEME_REED_SOLOMON;
    cfg->log_level = MQVPN_LOG_INFO;
    cfg->multipath = 1;
    cfg->redundant_dedup = 1;
    cfg->reconnect_enable = MQVPN_RECONNECT_DEFAULT;
    cfg->reconnect_interval_sec = MQVPN_RECONNECT_INTERVAL_SEC_DEFAULT;
    cfg->max_clients = MQVPN_MAX_CLIENTS_DEFAULT;
    cfg->listen_port = 443;
    cfg->init_max_path_id = 0; /* 0 = use xquic default (8) */
    cfg->bbr2_fast_convergence = MQVPN_BBR2_FAST_CONVERGENCE_DEFAULT;
    cfg->bbr2_rttvar_compensation = MQVPN_BBR2_RTTVAR_COMPENSATION_DEFAULT;
    cfg->tun_mtu = 0;                     /* 0 = auto */
    cfg->udp_gso = MQVPN_UDP_GSO_DEFAULT; /* TX GSO/batch */
    cfg->sync_path_labels =
        1; /* server: adopt / client: announce weight+dscp, both by default */
    cfg->push_path_labels =
        0; /* server: push / client: adopt an operator pin — opt-in, both sides */

    /* §16: reorder shim defaults (mode OFF until explicitly enabled). */
    mqvpn_reorder_config_default(&cfg->reorder);

    /* H1: hybrid classifier defaults (disabled until explicitly enabled). */
    mqvpn_hybrid_config_default(&cfg->hybrid);

    return cfg;
}

void
mqvpn_config_free(mqvpn_config_t *cfg)
{
    if (!cfg) return;
    free(cfg);
}

/* ─── Setters ─── */

int
mqvpn_config_set_server(mqvpn_config_t *cfg, const char *host, int port)
{
    if (!cfg || !host) return MQVPN_ERR_INVALID_ARG;

    snprintf(cfg->server_host, sizeof(cfg->server_host), "%s", host);
    cfg->server_port = port;
    return MQVPN_OK;
}

int
mqvpn_config_set_tls_server_name(mqvpn_config_t *cfg, const char *name)
{
    if (!cfg) return MQVPN_ERR_INVALID_ARG;
    if (name)
        snprintf(cfg->tls_server_name, sizeof(cfg->tls_server_name), "%s", name);
    else
        cfg->tls_server_name[0] = '\0';
    return MQVPN_OK;
}

int
mqvpn_config_set_auth_key(mqvpn_config_t *cfg, const char *key)
{
    if (!cfg || !key) return MQVPN_ERR_INVALID_ARG;

    snprintf(cfg->auth_key, sizeof(cfg->auth_key), "%s", key);
    return MQVPN_OK;
}

int
mqvpn_config_set_auth_username(mqvpn_config_t *cfg, const char *username)
{
    if (!cfg || !username) return MQVPN_ERR_INVALID_ARG;

    /* "" clears the username; anything else follows the user-name rule (it
     * is sent as a request header and echoed by the control API). */
    if (username[0] != '\0' && !mqvpn_user_name_ok(username, sizeof(cfg->auth_username)))
        return MQVPN_ERR_INVALID_ARG;

    snprintf(cfg->auth_username, sizeof(cfg->auth_username), "%s", username);
    return MQVPN_OK;
}

int
mqvpn_config_add_user(mqvpn_config_t *cfg, const char *username, const char *key)
{
    return mqvpn_config_add_user_ip(cfg, username, key, NULL);
}

int
mqvpn_config_add_user_ip(mqvpn_config_t *cfg, const char *username, const char *key,
                         const char *ip)
{
    if (!cfg || !username || !key || username[0] == '\0' || key[0] == '\0' ||
        strlen(username) >= sizeof(cfg->users[0].name)) {
        return MQVPN_ERR_INVALID_ARG;
    }

    /* Reject characters that would break JSON serialization in control API,
     * and names/keys that would only fit shortened. */
    if (!mqvpn_user_name_ok(username, sizeof(cfg->users[0].name)) ||
        strlen(key) >= sizeof(cfg->users[0].key))
        return MQVPN_ERR_INVALID_ARG;

    struct in_addr a = {0};
    if (ip) {
        if (inet_pton(AF_INET, ip, &a) != 1 || a.s_addr == 0)
            return MQVPN_ERR_INVALID_ARG;
        /* Global-key logins are named "(global)"; that name must not own an address. */
        if (strcmp(username, "(global)") == 0) return MQVPN_ERR_INVALID_ARG;
    }

    int idx = -1;
    for (int i = 0; i < cfg->n_users; i++) {
        if (strcmp(cfg->users[i].name, username) == 0) idx = i;
    }
    if (ip) {
        for (int i = 0; i < cfg->n_users; i++) {
            if (i != idx && cfg->users[i].ip4 == a.s_addr) return MQVPN_ERR_INVALID_ARG;
        }
    }

    if (idx < 0) {
        if (cfg->n_users >= MQVPN_MAX_USERS) return MQVPN_ERR_MAX_CLIENTS;
        idx = cfg->n_users++;
        snprintf(cfg->users[idx].name, sizeof(cfg->users[idx].name), "%s", username);
        /* A new user starts dynamic, whatever a previous occupant of the slot had. */
        cfg->users[idx].ip4 = 0;
    }
    snprintf(cfg->users[idx].key, sizeof(cfg->users[idx].key), "%s", key);
    if (ip) cfg->users[idx].ip4 = a.s_addr;
    return MQVPN_OK;
}

int
mqvpn_config_remove_user(mqvpn_config_t *cfg, const char *username)
{
    if (!cfg || !username || username[0] == '\0') {
        return MQVPN_ERR_INVALID_ARG;
    }

    for (int i = 0; i < cfg->n_users; i++) {
        if (strcmp(cfg->users[i].name, username) == 0) {
            cfg->n_users--;
            memmove(&cfg->users[i], &cfg->users[i + 1],
                    (size_t)(cfg->n_users - i) * sizeof(cfg->users[0]));
            /* Clear the vacated last slot (key included) so nothing of the
             * old occupant survives into the next add. */
            memset(&cfg->users[cfg->n_users], 0, sizeof(cfg->users[0]));
            return MQVPN_OK;
        }
    }

    return MQVPN_ERR_INVALID_ARG;
}

int
mqvpn_config_set_user_fixed_ip(mqvpn_config_t *cfg, const char *username, const char *ip)
{
    if (!cfg || !username || !ip || username[0] == '\0') return MQVPN_ERR_INVALID_ARG;

    /* "" clears the address; anything else must be a usable IPv4 address. */
    struct in_addr a = {0};
    if (ip[0] != '\0' && (inet_pton(AF_INET, ip, &a) != 1 || a.s_addr == 0))
        return MQVPN_ERR_INVALID_ARG;

    for (int i = 0; i < cfg->n_users; i++) {
        if (strcmp(cfg->users[i].name, username) == 0) {
            cfg->users[i].ip4 = a.s_addr;
            return MQVPN_OK;
        }
    }

    return MQVPN_ERR_INVALID_ARG; /* user not found */
}

/* Persisted per-(user,iface) downlink weight/dscp_mask override — see
 * struct mqvpn_config_s's path_policy_* fields (mqvpn_internal.h) and
 * config.h's mqvpn_path_policy_t (its JSON-file counterpart, bridged in via
 * main.c/platform_linux.c). At least one of has_weight/has_dscp_mask must be
 * set; an existing (username, iface) entry is updated in place, matching
 * mqvpn_config_add_user()'s update-if-exists behavior. */
int
mqvpn_config_add_path_policy(mqvpn_config_t *cfg, const char *username, const char *iface,
                             int has_weight, uint32_t weight, int has_dscp_mask,
                             uint64_t dscp_mask)
{
    if (!cfg || !username || !iface || username[0] == '\0' || iface[0] == '\0')
        return MQVPN_ERR_INVALID_ARG;
    if (!has_weight && !has_dscp_mask) return MQVPN_ERR_INVALID_ARG;

    for (int i = 0; i < cfg->n_path_policy; i++) {
        if (strcmp(cfg->path_policy_user[i], username) == 0 &&
            strcmp(cfg->path_policy_iface[i], iface) == 0) {
            cfg->path_policy_has_weight[i] = has_weight;
            cfg->path_policy_weight[i] = weight;
            cfg->path_policy_has_dscp_mask[i] = has_dscp_mask;
            cfg->path_policy_dscp_mask[i] = dscp_mask;
            return MQVPN_OK;
        }
    }

    if (cfg->n_path_policy >= MQVPN_MAX_PATH_POLICY) return MQVPN_ERR_INVALID_ARG;

    int i = cfg->n_path_policy;
    snprintf(cfg->path_policy_user[i], sizeof(cfg->path_policy_user[i]), "%s", username);
    snprintf(cfg->path_policy_iface[i], sizeof(cfg->path_policy_iface[i]), "%s", iface);
    cfg->path_policy_has_weight[i] = has_weight;
    cfg->path_policy_weight[i] = weight;
    cfg->path_policy_has_dscp_mask[i] = has_dscp_mask;
    cfg->path_policy_dscp_mask[i] = dscp_mask;
    cfg->n_path_policy++;
    return MQVPN_OK;
}

/* A prefix routed to a user's tunnel — see struct mqvpn_config_s's
 * user_route_* fields (mqvpn_internal.h) and config.h's "user_routes" (its
 * JSON-file counterpart). The prefix is checked here; the overlap with the
 * tunnel subnet, which needs the pool, by the server. A repeated
 * (username, prefix) is kept once. */
int
mqvpn_config_add_user_route(mqvpn_config_t *cfg, const char *username, const char *prefix)
{
    mqvpn_prefix_t p;
    if (!cfg || !username || !prefix ||
        !mqvpn_user_name_ok(username, sizeof(cfg->user_route_user[0])) ||
        strlen(prefix) >= sizeof(cfg->user_route_prefix[0]) ||
        mqvpn_prefix_parse(prefix, &p) < 0)
        return MQVPN_ERR_INVALID_ARG;

    for (int i = 0; i < cfg->n_user_routes; i++) {
        if (strcmp(cfg->user_route_user[i], username) == 0 &&
            strcmp(cfg->user_route_prefix[i], prefix) == 0)
            return MQVPN_OK;
    }
    if (cfg->n_user_routes >= MQVPN_MAX_USER_ROUTES) return MQVPN_ERR_INVALID_ARG;

    int i = cfg->n_user_routes++;
    snprintf(cfg->user_route_user[i], sizeof(cfg->user_route_user[i]), "%s", username);
    snprintf(cfg->user_route_prefix[i], sizeof(cfg->user_route_prefix[i]), "%s", prefix);
    return MQVPN_OK;
}

int
mqvpn_config_load_json(mqvpn_config_t *cfg, const char *json_text)
{
    if (!cfg || !json_text) return MQVPN_ERR_INVALID_ARG;

    yyjson_doc *doc = yyjson_read_opts((char *)json_text, strlen(json_text),
                                       YYJSON_READ_NOFLAG, NULL, NULL);
    if (!doc) return MQVPN_ERR_INVALID_ARG;

    int rc = MQVPN_ERR_INVALID_ARG;
    yyjson_val *root = yyjson_doc_get_root(doc);
    yyjson_val *v = NULL;
    char tmp[256];
    int iv = 0;
    if (!yyjson_is_obj(root)) goto out;

    size_t ki, kmax;
    yyjson_val *kk, *kv;
    yyjson_obj_foreach(root, ki, kmax, kk, kv)
    {
        (void)kv;
        if (mqvpn_pin_key_is_miscased(yyjson_get_str(kk))) goto out;
    }

    /* Lenient keys: a value of the wrong type leaves the field unchanged
     * (json_str_key / json_get_int write nothing on failure). Strict keys
     * fail the whole call instead, and so does a string too long for its
     * field (never stored shortened). */
    if (json_str_key(root, "server_host", cfg->server_host, sizeof(cfg->server_host)) < 0)
        goto out;

    if (json_get_int(yyjson_obj_get(root, "server_port"), &iv) == 0) {
        cfg->server_port = iv;
    }

    if (json_str_key(root, "tls_server_name", cfg->tls_server_name,
                     sizeof(cfg->tls_server_name)) < 0 ||
        json_str_key(root, "auth_key", cfg->auth_key, sizeof(cfg->auth_key)) < 0 ||
        json_str_key(root, "listen_addr", cfg->listen_addr, sizeof(cfg->listen_addr)) < 0)
        goto out;

    if (json_get_int(yyjson_obj_get(root, "listen_port"), &iv) == 0) {
        cfg->listen_port = iv;
    }

    if (json_str_key(root, "subnet", cfg->subnet, sizeof(cfg->subnet)) < 0 ||
        json_str_key(root, "subnet6", cfg->subnet6, sizeof(cfg->subnet6)) < 0 ||
        json_str_key(root, "tls_cert", cfg->tls_cert, sizeof(cfg->tls_cert)) < 0 ||
        json_str_key(root, "tls_key", cfg->tls_key, sizeof(cfg->tls_key)) < 0)
        goto out;

    /* "ciphers" and "cipher" are aliases of "tls_ciphers"; the last one wins. */
    size_t ciphers_len = sizeof(cfg->tls_ciphers);
    if (json_str_key(root, "tls_ciphers", cfg->tls_ciphers, ciphers_len) < 0 ||
        json_str_key(root, "ciphers", cfg->tls_ciphers, ciphers_len) < 0 ||
        json_str_key(root, "cipher", cfg->tls_ciphers, ciphers_len) < 0)
        goto out;

    /* A mistyped value is skipped; an out-of-range number fails the call, as
     * for the range-checked keys below. */
    if (json_get_int(yyjson_obj_get(root, "max_clients"), &iv) == 0 &&
        mqvpn_config_set_max_clients(cfg, iv) != MQVPN_OK)
        goto out;

    if (json_get_int(yyjson_obj_get(root, "max_sessions_per_user"), &iv) == 0 &&
        iv >= 0) {
        cfg->max_sessions_per_user = iv;
    }

    v = yyjson_obj_get(root, "insecure");
    if (yyjson_is_bool(v)) cfg->insecure = yyjson_get_bool(v);

    v = yyjson_obj_get(root, "pinned_pubkey");
    if (v) {
        if (!yyjson_is_str(v) || yyjson_get_len(v) >= sizeof(tmp) ||
            json_copy_str(v, tmp, sizeof(tmp)) != 0 ||
            mqvpn_config_set_pinned_pubkey(cfg, tmp) != MQVPN_OK)
            goto out;
    }

    /* Strict: a malformed pin must never silently become an unpinned config. */
    v = yyjson_obj_get(root, "pin");
    if (v) {
        if (!yyjson_is_str(v) || yyjson_get_len(v) != MQVPN_PIN_STR_LEN ||
            strlen(yyjson_get_str(v)) != MQVPN_PIN_STR_LEN || /* embedded NUL */
            mqvpn_config_set_server_pin(cfg, yyjson_get_str(v)) != MQVPN_OK)
            goto out;
    }

    int multipath_explicitly_set = 0;
    v = yyjson_obj_get(root, "multipath");
    if (yyjson_is_bool(v)) {
        cfg->multipath = yyjson_get_bool(v);
        multipath_explicitly_set = 1;
    }

    v = yyjson_obj_get(root, "scheduler");
    if (yyjson_is_str(v)) {
        mqvpn_scheduler_t sched = MQVPN_SCHED_WLB;
        if (json_copy_str(v, tmp, sizeof(tmp)) != 0 ||
            parse_scheduler_name(tmp, &sched) != MQVPN_OK) {
            goto out;
        }
        cfg->scheduler = sched;
    }

    v = yyjson_obj_get(root, "allow_client_scheduler");
    if (yyjson_is_bool(v)) cfg->allow_client_scheduler = yyjson_get_bool(v);

    v = yyjson_obj_get(root, "request_server_scheduler");
    if (yyjson_is_bool(v)) cfg->request_server_scheduler = yyjson_get_bool(v);

    v = yyjson_obj_get(root, "cc");
    if (yyjson_is_str(v)) {
        mqvpn_cc_t cc = MQVPN_CC_BBR2;
        if (json_copy_str(v, tmp, sizeof(tmp)) != 0 ||
            parse_cc_name(tmp, &cc) != MQVPN_OK) {
            goto out;
        }
        cfg->cc = cc;
    }

    /* Reinjection — hard error on unrecognized mode / out-of-range numeric
     * params (unlike the INI/main.c surface, which warns and falls back to
     * "off"; the JSON surface follows the same hard-error precedent as
     * "scheduler"/"cc" above). Absent keys keep the off/110/500/20 defaults. */
    int reinjection_set = 0;
    v = yyjson_obj_get(root, "reinjection");
    if (yyjson_is_str(v)) {
        mqvpn_reinjection_t reinj = MQVPN_REINJ_OFF;
        if (json_copy_str(v, tmp, sizeof(tmp)) != 0 ||
            parse_reinj_name(tmp, &reinj) != MQVPN_OK) {
            goto out;
        }
        cfg->reinjection = reinj;
        reinjection_set = 1;
    }

    v = yyjson_obj_get(root, "reinjection_srtt_factor_pct");
    if (v) {
        if (json_get_int(v, &iv) != 0 || !mqvpn_reinj_srtt_factor_pct_ok(iv)) goto out;
        cfg->reinj_srtt_factor_pct = iv;
    }

    v = yyjson_obj_get(root, "reinjection_hard_deadline_ms");
    if (v) {
        if (json_get_int(v, &iv) != 0 || !mqvpn_reinj_deadline_ms_ok(iv)) goto out;
        cfg->reinj_hard_deadline_ms = iv;
    }

    v = yyjson_obj_get(root, "reinjection_deadline_lower_bound_ms");
    if (v) {
        if (json_get_int(v, &iv) != 0 || !mqvpn_reinj_deadline_ms_ok(iv)) goto out;
        cfg->reinj_deadline_lower_bound_ms = iv;
    }

    v = yyjson_obj_get(root, "redundant");
    if (yyjson_is_bool(v)) cfg->redundant = yyjson_get_bool(v);

    v = yyjson_obj_get(root, "redundant_dedup");
    if (yyjson_is_bool(v)) cfg->redundant_dedup = yyjson_get_bool(v);

    /* The list is validated whenever the key is present, regardless of
     * "redundant"; a decoded length that fills rp[] counts as too long. */
    v = yyjson_obj_get(root, "redundant_ports");
    if (v) {
        char rp[1024];
        uint16_t ports[MQVPN_REDUNDANT_MAX_PORTS];
        if (json_copy_str(v, rp, sizeof(rp)) != 0 || yyjson_get_len(v) >= sizeof(rp) - 1)
            goto out;
        const char *t = rp;
        while (*t == ' ' || *t == '\t' || *t == '\r' || *t == '\n')
            t++;
        size_t tl = strlen(t);
        while (tl > 0 && (t[tl - 1] == ' ' || t[tl - 1] == '\t' || t[tl - 1] == '\r' ||
                          t[tl - 1] == '\n'))
            tl--;
        if (tl >= 255) goto out;
        int n = mqvpn_redundant_parse_ports(t, ports, MQVPN_REDUNDANT_MAX_PORTS);
        if (n < 0) goto out;
        memcpy(cfg->redundant_ports, ports, sizeof(ports));
        cfg->n_redundant_ports = n;
    }

    v = yyjson_obj_get(root, "reconnect_enable");
    if (yyjson_is_bool(v)) cfg->reconnect_enable = yyjson_get_bool(v);

    /* Back-compat aliases for the old (pre-unification) reinjection_enable +
     * reinjection_mode/reinj_ctl pair: translated into the modern
     * mqvpn_reinjection_t enum above, ignored if "reinjection" was already
     * set explicitly. "default" maps to IDLE — the closest modern
     * equivalent of the old always-on, xqc_default_reinj_ctl_cb behavior —
     * and so does "dgram", whose mode was removed. */
    if (!reinjection_set) {
        int legacy_enable = 0;
        v = yyjson_obj_get(root, "reinjection_enable");
        if (yyjson_is_bool(v)) legacy_enable = yyjson_get_bool(v);
        v = yyjson_obj_get(root, "reinjection_control");
        if (yyjson_is_bool(v)) legacy_enable = yyjson_get_bool(v);

        v = yyjson_obj_get(root, "reinj_ctl");
        if (!v) v = yyjson_obj_get(root, "reinjection_mode");
        if (legacy_enable && yyjson_is_str(v)) {
            if (yyjson_get_len(v) >= sizeof(tmp)) goto out;
            if (json_copy_str(v, tmp, sizeof(tmp)) == 0 && strcmp(tmp, "deadline") == 0)
                cfg->reinjection = MQVPN_REINJ_DEADLINE;
            else
                cfg->reinjection = MQVPN_REINJ_IDLE;
        } else if (legacy_enable) {
            cfg->reinjection = MQVPN_REINJ_IDLE;
        }
    }

    v = yyjson_obj_get(root, "fec_enable");
    if (yyjson_is_bool(v)) cfg->fec_enable = yyjson_get_bool(v);

    v = yyjson_obj_get(root, "fec");
    if (yyjson_is_bool(v)) cfg->fec_enable = yyjson_get_bool(v);

    v = yyjson_obj_get(root, "fec_scheme");
    if (yyjson_is_str(v)) {
        if (yyjson_get_len(v) >= sizeof(tmp) || json_copy_str(v, tmp, sizeof(tmp)) != 0)
            goto out;
        if (strcmp(tmp, "xor") == 0) {
            cfg->fec_scheme = MQVPN_FEC_SCHEME_XOR;
        } else if (strcmp(tmp, "packet_mask") == 0 || strcmp(tmp, "packet_maskn") == 0) {
            cfg->fec_scheme = MQVPN_FEC_SCHEME_PACKET_MASK;
        } else if (strcmp(tmp, "galois_calculation") == 0) {
            cfg->fec_scheme = MQVPN_FEC_SCHEME_GALOIS_CALCULATION;
        } else {
            cfg->fec_scheme = MQVPN_FEC_SCHEME_REED_SOLOMON;
        }
    }

    if (json_get_int(yyjson_obj_get(root, "reconnect_interval_sec"), &iv) == 0) {
        cfg->reconnect_interval_sec = iv;
    }

    v = yyjson_obj_get(root, "killswitch_hint");
    if (yyjson_is_bool(v)) cfg->killswitch_hint = yyjson_get_bool(v);

    /* The setters below hold the range checks. */
    v = yyjson_obj_get(root, "init_max_path_id");
    if (v) {
        uint64_t uv = 0;
        if (json_get_u64(v, &uv) != 0 ||
            mqvpn_config_set_init_max_path_id(cfg, uv) != MQVPN_OK)
            goto out;
    }

    v = yyjson_obj_get(root, "mtu");
    if (v) {
        if (json_get_int(v, &iv) != 0 || mqvpn_config_set_tun_mtu(cfg, iv) != MQVPN_OK)
            goto out;
    }

    v = yyjson_obj_get(root, "tun_mtu");
    if (v) {
        if (json_get_int(v, &iv) != 0 || mqvpn_config_set_tun_mtu(cfg, iv) != MQVPN_OK)
            goto out;
    }

    v = yyjson_obj_get(root, "path_mtu");
    if (v) {
        if (json_get_int(v, &iv) != 0 || mqvpn_config_set_path_mtu(cfg, iv) != MQVPN_OK)
            goto out;
    }

    v = yyjson_obj_get(root, "pmtud");
    if (v) {
        if (!yyjson_is_bool(v)) goto out;
        mqvpn_config_set_pmtud(cfg, yyjson_get_bool(v));
    }

    v = yyjson_obj_get(root, "routed_lan");
    if (v) {
        if (!yyjson_is_bool(v)) goto out;
        mqvpn_config_set_routed_lan(cfg, yyjson_get_bool(v));
    }

    /* "paths" auto-enables multipath only if it wasn't explicitly set.
     * Individual interface names are not stored in the opaque config —
     * callers must configure interface binding separately via the platform
     * layer. A malformed array is ignored, as before. */
    v = yyjson_obj_get(root, "paths");
    if (yyjson_is_arr(v) && yyjson_arr_size(v) <= MQVPN_MAX_PATHS) {
        int all_str = 1;
        yyjson_arr_iter it = yyjson_arr_iter_with(v);
        yyjson_val *el;
        while ((el = yyjson_arr_iter_next(&it)) != NULL) {
            if (!yyjson_is_str(el)) all_str = 0;
        }
        if (all_str && !multipath_explicitly_set && yyjson_arr_size(v) > 1) {
            cfg->multipath = 1;
        }
    }

    v = yyjson_obj_get(root, "users");
    if (v && json_read_users(cfg, v) != MQVPN_OK) goto out;

    rc = MQVPN_OK;
out:
    yyjson_doc_free(doc);
    return rc;
}

int
mqvpn_config_set_insecure(mqvpn_config_t *cfg, int insecure)
{
    if (!cfg) return MQVPN_ERR_INVALID_ARG;
    cfg->insecure = insecure;
    return MQVPN_OK;
}

int
mqvpn_config_set_pinned_pubkey(mqvpn_config_t *cfg, const char *pins)
{
    if (!cfg) return MQVPN_ERR_INVALID_ARG;
    if (!pins || pins[0] == '\0') {
        cfg->n_pinned_pubkeys = 0;
        return MQVPN_OK;
    }
    uint8_t parsed[MQVPN_MAX_PINNED_PUBKEYS][MQVPN_PIN_LEN];
    int n = 0;
    if (mqvpn_cert_pin_parse(pins, parsed, &n) < 0) return MQVPN_ERR_INVALID_ARG;
    memcpy(cfg->pinned_pubkeys, parsed, sizeof(parsed));
    cfg->n_pinned_pubkeys = n;
    return MQVPN_OK;
}

int
mqvpn_config_set_scheduler(mqvpn_config_t *cfg, mqvpn_scheduler_t sched)
{
    if (!cfg) return MQVPN_ERR_INVALID_ARG;
    if (!is_valid_scheduler(sched)) return MQVPN_ERR_INVALID_ARG;
    cfg->scheduler = sched;
    return MQVPN_OK;
}

int
mqvpn_config_set_cc(mqvpn_config_t *cfg, mqvpn_cc_t cc)
{
    if (!cfg) return MQVPN_ERR_INVALID_ARG;
    if (!is_valid_cc(cc)) return MQVPN_ERR_INVALID_ARG;
    cfg->cc = cc;
    return MQVPN_OK;
}

int
mqvpn_config_set_reinjection(mqvpn_config_t *cfg, mqvpn_reinjection_t mode)
{
    if (!cfg) return MQVPN_ERR_INVALID_ARG;
    if (!mqvpn_reinj_is_valid(mode)) return MQVPN_ERR_INVALID_ARG;
    cfg->reinjection = mode;
    return MQVPN_OK;
}

int
mqvpn_config_set_fec(mqvpn_config_t *cfg, int enable)
{
    if (!cfg) return MQVPN_ERR_INVALID_ARG;
    cfg->fec_enable = enable ? 1 : 0;
    return MQVPN_OK;
}

int
mqvpn_config_set_fec_scheme(mqvpn_config_t *cfg, mqvpn_fec_scheme_t scheme)
{
    if (!cfg) return MQVPN_ERR_INVALID_ARG;
    cfg->fec_scheme = scheme;
    return MQVPN_OK;
}

int
mqvpn_config_set_reinjection_deadline_params(mqvpn_config_t *cfg, int srtt_factor_pct,
                                             int hard_deadline_ms,
                                             int deadline_lower_bound_ms)
{
    if (!cfg) return MQVPN_ERR_INVALID_ARG;
    if (!mqvpn_reinj_srtt_factor_pct_ok(srtt_factor_pct)) return MQVPN_ERR_INVALID_ARG;
    if (!mqvpn_reinj_deadline_ms_ok(hard_deadline_ms)) return MQVPN_ERR_INVALID_ARG;
    if (!mqvpn_reinj_deadline_ms_ok(deadline_lower_bound_ms))
        return MQVPN_ERR_INVALID_ARG;
    cfg->reinj_srtt_factor_pct = srtt_factor_pct;
    cfg->reinj_hard_deadline_ms = hard_deadline_ms;
    cfg->reinj_deadline_lower_bound_ms = deadline_lower_bound_ms;
    return MQVPN_OK;
}

int
mqvpn_config_set_redundant(mqvpn_config_t *cfg, int enabled, const uint16_t *ports,
                           size_t n_ports)
{
    if (!cfg || n_ports > MQVPN_REDUNDANT_MAX_PORTS || (n_ports > 0 && !ports))
        return MQVPN_ERR_INVALID_ARG;
    uint16_t out[MQVPN_REDUNDANT_MAX_PORTS];
    int n = 0;
    for (size_t i = 0; i < n_ports; i++) {
        if (ports[i] == 0) return MQVPN_ERR_INVALID_ARG;
        int dup = 0;
        for (int j = 0; j < n; j++)
            if (out[j] == ports[i]) dup = 1;
        if (!dup) out[n++] = ports[i];
    }
    cfg->redundant = enabled ? 1 : 0;
    memcpy(cfg->redundant_ports, out, sizeof(out));
    cfg->n_redundant_ports = n;
    return MQVPN_OK;
}

int
mqvpn_config_set_redundant_dedup(mqvpn_config_t *cfg, int enabled)
{
    if (!cfg) return MQVPN_ERR_INVALID_ARG;
    cfg->redundant_dedup = enabled ? 1 : 0;
    return MQVPN_OK;
}

int
mqvpn_config_set_init_max_path_id(mqvpn_config_t *cfg, uint64_t v)
{
    if (!cfg) return MQVPN_ERR_INVALID_ARG;
    if (v > MQVPN_INIT_MAX_PATH_ID_MAX) return MQVPN_ERR_INVALID_ARG;
    cfg->init_max_path_id = v;
    return MQVPN_OK;
}

int
mqvpn_config_set_mtu(mqvpn_config_t *cfg, int mtu)
{
    if (!cfg) return MQVPN_ERR_INVALID_ARG;
    if (mtu != 0 && (mtu < 68 || mtu > 65535)) return MQVPN_ERR_INVALID_ARG;
    cfg->tun_mtu = mtu;
    return MQVPN_OK;
}

int
mqvpn_config_set_bbr2_fast_convergence(mqvpn_config_t *cfg, int on)
{
    if (!cfg) return MQVPN_ERR_INVALID_ARG;
    cfg->bbr2_fast_convergence = on ? 1 : 0;
    return MQVPN_OK;
}

int
mqvpn_config_set_bbr2_rttvar_compensation(mqvpn_config_t *cfg, int on)
{
    if (!cfg) return MQVPN_ERR_INVALID_ARG;
    cfg->bbr2_rttvar_compensation = on ? 1 : 0;
    return MQVPN_OK;
}

int
mqvpn_config_set_log_level(mqvpn_config_t *cfg, mqvpn_log_level_t level)
{
    if (!cfg) return MQVPN_ERR_INVALID_ARG;
    cfg->log_level = level;
    return MQVPN_OK;
}

int
mqvpn_config_set_multipath(mqvpn_config_t *cfg, int enable)
{
    if (!cfg) return MQVPN_ERR_INVALID_ARG;
    cfg->multipath = enable;
    return MQVPN_OK;
}

int
mqvpn_config_set_reconnect(mqvpn_config_t *cfg, int enable, int interval_sec)
{
    if (!cfg) return MQVPN_ERR_INVALID_ARG;
    cfg->reconnect_enable = enable;
    cfg->reconnect_interval_sec = mqvpn_reconnect_interval_ok(interval_sec)
                                      ? interval_sec
                                      : MQVPN_RECONNECT_INTERVAL_SEC_DEFAULT;
    return MQVPN_OK;
}

int
mqvpn_config_set_killswitch_hint(mqvpn_config_t *cfg, int enable)
{
    if (!cfg) return MQVPN_ERR_INVALID_ARG;
    cfg->killswitch_hint = enable;
    return MQVPN_OK;
}

int
mqvpn_config_set_clock(mqvpn_config_t *cfg, mqvpn_clock_fn clock_fn, void *clock_ctx)
{
    if (!cfg) return MQVPN_ERR_INVALID_ARG;
    cfg->clock_fn = clock_fn;
    cfg->clock_ctx = clock_ctx;
    return MQVPN_OK;
}

int
mqvpn_config_set_cert_verifier(mqvpn_config_t *cfg, mqvpn_cert_verify_fn fn, void *ctx)
{
    if (!cfg) return MQVPN_ERR_INVALID_ARG;
    cfg->cert_verify_fn = fn;
    cfg->cert_verify_ctx =
        fn ? ctx : NULL; /* no dangling ctx behind a cleared verifier */
    return MQVPN_OK;
}

int
mqvpn_config_set_server_pin(mqvpn_config_t *cfg, const char *pin)
{
    if (!cfg) return MQVPN_ERR_INVALID_ARG;
    if (!pin || !pin[0]) {
        cfg->has_server_pin = 0;
        memset(cfg->server_pin, 0, sizeof(cfg->server_pin));
        return MQVPN_OK;
    }
    uint8_t raw[MQVPN_PIN_LEN];
    if (mqvpn_pin_decode(pin, raw) != 0) return MQVPN_ERR_INVALID_ARG;
    memcpy(cfg->server_pin, raw, sizeof(raw));
    cfg->has_server_pin = 1;
    return MQVPN_OK;
}

int
mqvpn_config_set_listen(mqvpn_config_t *cfg, const char *addr, int port)
{
    if (!cfg || !addr) return MQVPN_ERR_INVALID_ARG;
    snprintf(cfg->listen_addr, sizeof(cfg->listen_addr), "%s", addr);
    cfg->listen_port = port;
    return MQVPN_OK;
}

int
mqvpn_config_set_subnet(mqvpn_config_t *cfg, const char *cidr)
{
    if (!cfg || !cidr) return MQVPN_ERR_INVALID_ARG;
    snprintf(cfg->subnet, sizeof(cfg->subnet), "%s", cidr);
    return MQVPN_OK;
}

int
mqvpn_config_set_subnet6(mqvpn_config_t *cfg, const char *cidr6)
{
    if (!cfg || !cidr6) return MQVPN_ERR_INVALID_ARG;
    snprintf(cfg->subnet6, sizeof(cfg->subnet6), "%s", cidr6);
    return MQVPN_OK;
}

int
mqvpn_config_set_tls_cert(mqvpn_config_t *cfg, const char *cert, const char *key)
{
    if (!cfg || !cert || !key) return MQVPN_ERR_INVALID_ARG;
    snprintf(cfg->tls_cert, sizeof(cfg->tls_cert), "%s", cert);
    snprintf(cfg->tls_key, sizeof(cfg->tls_key), "%s", key);
    return MQVPN_OK;
}

int
mqvpn_config_set_tls_ciphers(mqvpn_config_t *cfg, const char *ciphers)
{
    if (!cfg || !ciphers) return MQVPN_ERR_INVALID_ARG;
    snprintf(cfg->tls_ciphers, sizeof(cfg->tls_ciphers), "%s", ciphers);
    return MQVPN_OK;
}

int
mqvpn_config_set_max_clients(mqvpn_config_t *cfg, int max)
{
    if (!cfg || !mqvpn_max_clients_ok(max)) return MQVPN_ERR_INVALID_ARG;
    cfg->max_clients = max;
    return MQVPN_OK;
}

int
mqvpn_config_set_max_sessions_per_user(mqvpn_config_t *cfg, int max)
{
    if (!cfg || max < 0) return MQVPN_ERR_INVALID_ARG;
    cfg->max_sessions_per_user = max;
    return MQVPN_OK;
}

int
mqvpn_config_set_tun_mtu(mqvpn_config_t *cfg, int mtu)
{
    if (!cfg || !mqvpn_mtu_ok(mtu)) return MQVPN_ERR_INVALID_ARG;
    cfg->tun_mtu = mtu;
    return MQVPN_OK;
}

int
mqvpn_config_set_path_mtu(mqvpn_config_t *cfg, int mtu)
{
    if (!cfg || !mqvpn_mtu_ok(mtu)) return MQVPN_ERR_INVALID_ARG;
    cfg->path_mtu = mtu;
    return MQVPN_OK;
}

int
mqvpn_config_set_pmtud(mqvpn_config_t *cfg, int enable)
{
    if (!cfg) return MQVPN_ERR_INVALID_ARG;
    cfg->pmtud = enable ? 1 : 0;
    return MQVPN_OK;
}

int
mqvpn_config_set_routed_lan(mqvpn_config_t *cfg, int enable)
{
    if (!cfg) return MQVPN_ERR_INVALID_ARG;
    cfg->routed_lan = enable ? 1 : 0;
    return MQVPN_OK;
}

/* ─── Reorder setters (§16.1) ───
 *
 * These write the corresponding field(s) of the embedded reorder config. They
 * do NOT enforce cross-side invariants (ingress < egress, cap power-of-two);
 * that is mqvpn_reorder_config_validate()'s job, run by the consumer when the
 * config is applied. AUTO and eval_force_no_demotion are intentionally not
 * exposed (AUTO is a later phase; eval_force_no_demotion is an internal test
 * knob). */

int
mqvpn_config_set_reorder_enabled(mqvpn_config_t *cfg, mqvpn_reorder_mode_t mode)
{
    if (!cfg) return MQVPN_ERR_INVALID_ARG;
    if (mode != MQVPN_REORDER_OFF && mode != MQVPN_REORDER_ON) {
        return MQVPN_ERR_INVALID_ARG;
    }
    cfg->reorder.mode = mode;
    return MQVPN_OK;
}

int
mqvpn_config_set_reorder_wait(mqvpn_config_t *cfg, uint32_t max_wait_ms)
{
    if (!cfg) return MQVPN_ERR_INVALID_ARG;
    cfg->reorder.max_wait_ms = max_wait_ms;
    cfg->reorder.has_explicit_wait = 1;
    return MQVPN_OK;
}

int
mqvpn_config_set_reorder_cap(mqvpn_config_t *cfg, uint32_t cap_packets,
                             uint64_t max_bytes_per_flow)
{
    if (!cfg) return MQVPN_ERR_INVALID_ARG;
    cfg->reorder.cap_packets_per_flow = cap_packets;
    cfg->reorder.max_buffer_bytes_per_flow = max_bytes_per_flow;
    cfg->reorder.has_explicit_cap = 1;
    return MQVPN_OK;
}

int
mqvpn_config_set_reorder_classify(mqvpn_config_t *cfg, uint16_t window,
                                  uint16_t max_large, uint32_t small_threshold)
{
    if (!cfg) return MQVPN_ERR_INVALID_ARG;
    cfg->reorder.classify_window = window;
    cfg->reorder.ack_demote_max_large_packets = max_large;
    cfg->reorder.small_packet_threshold_bytes = small_threshold;
    return MQVPN_OK;
}

int
mqvpn_config_set_reorder_reset(mqvpn_config_t *cfg, uint32_t mark_packets,
                               uint32_t idle_grace_ms)
{
    if (!cfg) return MQVPN_ERR_INVALID_ARG;
    cfg->reorder.reset_mark_packets = mark_packets;
    cfg->reorder.reset_idle_grace_ms = idle_grace_ms;
    return MQVPN_OK;
}

int
mqvpn_config_set_reorder_limits(mqvpn_config_t *cfg, uint32_t max_flows,
                                uint64_t global_max_bytes, uint32_t ingress_idle_sec,
                                uint32_t egress_idle_sec)
{
    if (!cfg) return MQVPN_ERR_INVALID_ARG;
    cfg->reorder.max_flows = max_flows;
    cfg->reorder.global_max_buffer_bytes = global_max_bytes;
    cfg->reorder.ingress_idle_timeout_sec = ingress_idle_sec;
    cfg->reorder.egress_idle_timeout_sec = egress_idle_sec;
    return MQVPN_OK;
}

int
mqvpn_config_add_reorder_rule(mqvpn_config_t *cfg, uint8_t proto, uint16_t port,
                              mqvpn_reorder_profile_t profile)
{
    if (!cfg) return MQVPN_ERR_INVALID_ARG;
    /* Bound BOTH ends: the lower bound rejects a negative enum-cast, the upper
     * bound the last valid profile. A single (<= FIBER_LTE) test would admit
     * negatives. */
    if (profile < MQVPN_RPROF_QUIC_BULK || profile > MQVPN_RPROF_FIBER_LTE) {
        return MQVPN_ERR_INVALID_ARG;
    }
    if (cfg->reorder.n_rules >= MQVPN_REORDER_MAX_RULES) {
        return MQVPN_ERR_INVALID_ARG;
    }
    mqvpn_reorder_rule_t *r = &cfg->reorder.rules[cfg->reorder.n_rules];
    /* Zero every field first (per-rule params = unset; finalize's precedence
     * depends on explicit_*==0), then set the caller's intent fields. */
    memset(r, 0, sizeof(*r));
    r->proto = proto;
    r->port = port;
    r->profile = profile;
    cfg->reorder.n_rules++;
    return MQVPN_OK;
}

void
mqvpn_config_apply_reorder(mqvpn_config_t *cfg, const mqvpn_reorder_config_t *src)
{
    if (!cfg || !src) return;
    int eval = cfg->reorder.eval_force_no_demotion; /* internal-only, not bridged */
    cfg->reorder = *src; /* scalars, has_explicit_*, rules incl. explicit_*, n_rules */
    cfg->reorder.eval_force_no_demotion = eval;
}

/* ─── Hybrid setters (H1) ───
 *
 * The public setters take plain int/uint32_t so libmqvpn.h stays free of the
 * internal hybrid/classifier.h enum. The 0/1/2 ↔ enum mapping is pinned below. */

_Static_assert(MQVPN_HYBRID_TCP_STREAM == 0 && MQVPN_HYBRID_TCP_RAW == 1 &&
                   MQVPN_HYBRID_TCP_AUTO == 2,
               "public setter doc pins tcp mode values 0=stream 1=raw 2=auto");

int
mqvpn_config_set_allow_client_scheduler(mqvpn_config_t *cfg, int enabled)
{
    if (!cfg) return MQVPN_ERR_INVALID_ARG;
    cfg->allow_client_scheduler = enabled ? 1 : 0;
    return MQVPN_OK;
}

int
mqvpn_config_set_request_server_scheduler(mqvpn_config_t *cfg, int enabled)
{
    if (!cfg) return MQVPN_ERR_INVALID_ARG;
    cfg->request_server_scheduler = enabled ? 1 : 0;
    return MQVPN_OK;
}

int
mqvpn_config_set_hybrid_enabled(mqvpn_config_t *cfg, int enabled)
{
    if (!cfg) return MQVPN_ERR_INVALID_ARG;
    cfg->hybrid.enabled = enabled ? 1 : 0;
    return MQVPN_OK;
}

int
mqvpn_config_set_hybrid_tcp_mode(mqvpn_config_t *cfg, int mode)
{
    if (!cfg) return MQVPN_ERR_INVALID_ARG;
    /* Range-check the raw int BEFORE casting to the internal enum. */
    if (mode < 0 || mode > (int)MQVPN_HYBRID_TCP_AUTO) return MQVPN_ERR_INVALID_ARG;
    cfg->hybrid.tcp_mode = (mqvpn_hybrid_tcp_mode_t)mode;
    return MQVPN_OK;
}

int
mqvpn_config_set_hybrid_limits(mqvpn_config_t *cfg, uint32_t tcp_max_flows,
                               uint32_t tcp_idle_timeout_sec)
{
    if (!cfg) return MQVPN_ERR_INVALID_ARG;
    /* mqvpn_hybrid_config_validate semantics: max_flows == 0 is invalid. */
    if (tcp_max_flows == 0) return MQVPN_ERR_INVALID_ARG;
    cfg->hybrid.tcp_max_flows = tcp_max_flows;
    cfg->hybrid.tcp_idle_timeout_sec = tcp_idle_timeout_sec;
    return MQVPN_OK;
}

int
mqvpn_config_set_recv_rate_limit(mqvpn_config_t *cfg, uint64_t bytes_per_sec)
{
    if (!cfg) return MQVPN_ERR_INVALID_ARG;
    /* Over-range rates overflow the transport's rate x srtt(us) u64
     * window product — see MQVPN_RECV_RATE_LIMIT_MAX (libmqvpn.h). */
    if (bytes_per_sec > MQVPN_RECV_RATE_LIMIT_MAX) return MQVPN_ERR_INVALID_ARG;
    cfg->recv_rate_limit = bytes_per_sec;
    return MQVPN_OK;
}

int
mqvpn_config_set_udp_gso(mqvpn_config_t *cfg, int enabled)
{
    if (!cfg) return MQVPN_ERR_INVALID_ARG;
    cfg->udp_gso = enabled ? 1 : 0;
    return MQVPN_OK;
}

int
mqvpn_config_set_sync_path_labels(mqvpn_config_t *cfg, int enabled)
{
    if (!cfg) return MQVPN_ERR_INVALID_ARG;
    cfg->sync_path_labels = enabled ? 1 : 0;
    return MQVPN_OK;
}

int
mqvpn_config_set_push_path_labels(mqvpn_config_t *cfg, int enabled)
{
    if (!cfg) return MQVPN_ERR_INVALID_ARG;
    cfg->push_path_labels = enabled ? 1 : 0;
    return MQVPN_OK;
}

void
mqvpn_config_apply_hybrid(mqvpn_config_t *cfg, const mqvpn_hybrid_config_t *src)
{
    if (!cfg || !src) return;
    cfg->hybrid = *src;
}

int
mqvpn_config_set_hybrid_connect_timeout(mqvpn_config_t *cfg, uint32_t sec)
{
    if (!cfg) return MQVPN_ERR_INVALID_ARG;
    if (sec == 0) return MQVPN_ERR_INVALID_ARG;
    cfg->hybrid.tcp_connect_timeout_sec = sec;
    return MQVPN_OK;
}

int
mqvpn_config_set_hybrid_max_global_flows(mqvpn_config_t *cfg, uint32_t max_flows)
{
    if (!cfg) return MQVPN_ERR_INVALID_ARG;
    /* Same not-zero rule as tcp_max_flows/tcp_connect_timeout above: this is
     * an admission cap, not an idle-style opt-out field, so 0 (admit
     * nothing, server-wide) is rejected as a misconfiguration rather than
     * accepted as "disabled". */
    if (max_flows == 0) return MQVPN_ERR_INVALID_ARG;
    cfg->hybrid.tcp_max_global_flows = max_flows;
    return MQVPN_OK;
}

int
mqvpn_config_set_hybrid_egress_acl(mqvpn_config_t *cfg, const char **allow, int n_allow,
                                   const char **deny, int n_deny)
{
    if (!cfg) return MQVPN_ERR_INVALID_ARG;
    if (n_allow < 0 || n_allow > MQVPN_EGRESS_ACL_MAX || n_deny < 0 ||
        n_deny > MQVPN_EGRESS_ACL_MAX)
        return MQVPN_ERR_INVALID_ARG;
    if ((n_allow > 0 && !allow) || (n_deny > 0 && !deny)) return MQVPN_ERR_INVALID_ARG;

    /* Validate into scratch buffers first: the whole call is atomic, so a
     * malformed entry anywhere must leave cfg untouched. */
    mqvpn_cidr_entry_t parsed_allow[MQVPN_EGRESS_ACL_MAX];
    mqvpn_cidr_entry_t parsed_deny[MQVPN_EGRESS_ACL_MAX];
    for (int i = 0; i < n_allow; i++) {
        if (mqvpn_parse_cidr(allow[i], &parsed_allow[i]) < 0)
            return MQVPN_ERR_INVALID_ARG;
    }
    for (int i = 0; i < n_deny; i++) {
        if (mqvpn_parse_cidr(deny[i], &parsed_deny[i]) < 0) return MQVPN_ERR_INVALID_ARG;
    }

    if (n_allow > 0)
        memcpy(cfg->hybrid.egress_allow, parsed_allow,
               sizeof(parsed_allow[0]) * (size_t)n_allow);
    cfg->hybrid.n_egress_allow = n_allow;
    if (n_deny > 0)
        memcpy(cfg->hybrid.egress_deny, parsed_deny,
               sizeof(parsed_deny[0]) * (size_t)n_deny);
    cfg->hybrid.n_egress_deny = n_deny;
    return MQVPN_OK;
}

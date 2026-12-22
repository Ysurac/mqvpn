// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2026 mp0rta and mqvpn contributors

/*
 * config.h — INI-style configuration file parser for mqvpn
 *
 * Sections: [Interface], [Server], [TLS], [Auth], [Multipath]
 * Mode is inferred from keys:
 *   [Interface] Listen → server mode
 *   [Server] Address   → client mode
 */
#ifndef MQVPN_CONFIG_H
#define MQVPN_CONFIG_H

#include <stddef.h> /* size_t */

#include "libmqvpn.h"          /* for MQVPN_MAX_PATHS, MQVPN_MAX_USERS */
#include "user_spec.h"         /* mqvpn_user_spec_t */
#include "mqvpn_pin.h"         /* MQVPN_PIN_STR_LEN */
#include "reorder.h"           /* for embedded mqvpn_reorder_config_t (§16.1 INI) */
#include "hybrid/classifier.h" /* for embedded mqvpn_hybrid_config_t ([Hybrid]) */
#include "mqvpn_path_label.h" /* for MQVPN_PATH_LABEL_IFACE_MAX (path_policy.iface cap) */

#define MQVPN_CONFIG_MAX_PATHS MQVPN_MAX_PATHS
#define MQVPN_CONFIG_MAX_DNS   4
#define MQVPN_CONFIG_MAX_USERS 254
/* A Windows adapter alias is at most 256 UTF-16 units, at most 768 UTF-8
 * bytes. Other platforms cut to IFNAMSIZ at their own boundary. */
#define MQVPN_CONFIG_IFNAME_MAX 1024
_Static_assert(MQVPN_CONFIG_MAX_PATHS == MQVPN_MAX_PATHS,
               "Config path cap must equal library cap (libmqvpn.h)");
_Static_assert(MQVPN_CONFIG_MAX_USERS == MQVPN_MAX_USERS,
               "Config user cap must equal library cap (libmqvpn.h)");

/* [Multipath] — persisted per-(user,iface) downlink weight/dscp_mask
 * overrides, JSON-only (array of objects; no INI equivalent yet, same as
 * reorder_rules). */
#define MQVPN_CONFIG_MAX_PATH_POLICY 128
_Static_assert(MQVPN_CONFIG_MAX_PATH_POLICY == MQVPN_MAX_PATH_POLICY,
               "Config path_policy cap must equal library cap (libmqvpn.h)");

typedef struct {
    char user[64]; /* matches mqvpn_user_spec_t.name */
    char iface[MQVPN_PATH_LABEL_IFACE_MAX + 1];
    int has_weight;
    uint32_t weight;
    int has_dscp_mask;
    uint64_t dscp_mask;
} mqvpn_path_policy_t;

/* Server-only: a prefix routed to a user's tunnel (routed mode), JSON
 * "user_routes" array only, no INI equivalent (as path_policy). The prefix is
 * checked by mqvpn_config_add_user_route() when the server is set up. */
#define MQVPN_CONFIG_MAX_USER_ROUTES 64
_Static_assert(MQVPN_CONFIG_MAX_USER_ROUTES == MQVPN_MAX_USER_ROUTES,
               "Config user_routes cap must equal library cap (libmqvpn.h)");

typedef struct {
    char user[64];   /* matches users[].name[64] */
    char prefix[64]; /* "192.168.100.0/24", "fd00:1::/64" */
} mqvpn_user_route_t;

typedef struct mqvpn_file_config_s {
    /* [Interface] — common */
    char tun_name[MQVPN_CONFIG_IFNAME_MAX];
    char log_level[16];

    /* [Interface] — server */
    char listen[280]; /* "bind:port" */
    char subnet[32];
    char subnet6[64]; /* IPv6 tunnel subnet CIDR (e.g. "fd00:abcd::/112") */

    /* [Interface] — client */
    char dns_servers[MQVPN_CONFIG_MAX_DNS][64];
    int n_dns;

    /* [Server] — client */
    char server_addr[280]; /* "host:port" */
    char tls_server_name[256];
    int insecure;
    char pinned_pubkey[256];                /* PinnedPubkey: up to 4 ';'-separated pins */
    char server_pin[MQVPN_PIN_STR_LEN + 1]; /* Pin: "" = no pin */

    /* [Auth] — client */
    char auth_key[256];
    char auth_username[64]; /* client username (x-user header) */

    /* [TLS] — server */
    char cert_file[256];
    char key_file[256];
    char tls_ciphers[256]; /* TLS cipher suites list */

    /* [Auth] — server */
    char server_auth_key[256];
    mqvpn_user_spec_t users[MQVPN_CONFIG_MAX_USERS];
    int n_users;
    int max_clients;
    int max_sessions_per_user; /* [Auth] MaxSessionsPerUser; 0 = unlimited */

    /* [Control] — client and server */
    char control_listen[280]; /* "addr:port" — empty string when control API disabled */

    /* [ClientManagement] — client; Enabled defaults to off */
    int client_mgmt_enabled;
    int client_mgmt_persistent; /* stay resident without a session; needs Enabled */
    char client_mgmt_endpoint[280];
    int client_mgmt_socket_mode;       /* permission bits; default 0660 */
    char client_mgmt_socket_group[33]; /* 32-char group name + NUL */

    /* [Multipath] */
    char paths[MQVPN_CONFIG_MAX_PATHS][MQVPN_CONFIG_IFNAME_MAX];
    int path_backup[MQVPN_CONFIG_MAX_PATHS]; /* 1 = BackupPath / backup_paths */
    int n_paths;
    char scheduler[16];
    int reinjection_control;      /* 1=enable reinjection, 0=off */
    char reinjection_mode[16];    /* default|deadline|dgram */
    int fec_enable;               /* 1=enable FEC, 0=off */
    char fec_scheme[32];          /* galois_calculation|packet_mask|reed_solomon|xor */
    int allow_client_scheduler;   /* server */
    int request_server_scheduler; /* client */
    char cc[16]; /* congestion control: bbr2 (default), bbr, cubic, none */

    /* Server-only: auto-adopt the client's self-announced PATH_LABEL
     * weight/dscp_mask for the server's own downlink scheduling (see
     * mqvpn_path_label.h); 1 (default) = historical always-on behavior,
     * 0 = client and server weight/dscp_mask are configured independently. */
    int sync_path_labels;

    /* Reverse direction of sync_path_labels above: push an operator-pinned
     * per-(user,iface) weight/dscp_mask SERVER -> CLIENT so it also
     * governs that client's own uplink scheduling (see mqvpn_path_label.h's
     * "Problem 3" and MQVPN_CAPSULE_PATH_LABEL_PUSH). 0 (default) =
     * pre-existing behavior, a server-side pin never reaches the client.
     * Server: whether to ever push. Client: whether to adopt a push it
     * receives. Unlike sync_path_labels, BOTH sides must opt in. */
    int push_path_labels;

    /* Server-only: persisted per-(user,iface) weight/dscp_mask overrides —
     * see mqvpn_path_policy_t's doc comment above. */
    mqvpn_path_policy_t path_policy[MQVPN_CONFIG_MAX_PATH_POLICY];
    int n_path_policy;

    /* Server-only: routed prefixes — see mqvpn_user_route_t above. */
    mqvpn_user_route_t user_routes[MQVPN_CONFIG_MAX_USER_ROUTES];
    int n_user_routes;

    char reinjection[16];                    /* "off" | "deadline" | "idle" */
    int reinjection_srtt_factor_pct;         /* deadline mode only; [100,1000] */
    int reinjection_hard_deadline_ms;        /* deadline mode only; [1,60000] */
    int reinjection_deadline_lower_bound_ms; /* deadline mode only; [1,60000] */
    int redundant;                           /* client: send UDP on every path */
    int redundant_dedup;                     /* both: drop duplicate copies (default 1) */
    char redundant_ports[256];               /* "4200,9000"; empty = all UDP */
    int redundant_ports_err;                 /* 1 = RedundantPorts invalid */

    /* draft-21 §4.6 initial Maximum Path Identifier TP, 0 = use xquic default 8 */
    unsigned long long init_max_path_id;

    /* TUN MTU override; 0 = auto */
    int mtu;
    /* [Multipath] Bbr2FastConvergence / Bbr2RttvarCompensation — xquic's two
     * BBRv2 extensions that mqvpn has always enabled. 1 (default) = enabled,
     * unchanged; 0 = standard BBRv2 behaviour for that aspect. Ignored
     * unless CC is bbr2. */
    int bbr2_fast_convergence;
    int bbr2_rttvar_compensation;

    /* [Interface] — client reconnection */
    int reconnect;          /* 1=auto-reconnect (default), 0=exit on disconnect */
    int reconnect_interval; /* base interval in seconds (default 5) */
    int status_interval;    /* [STATUS] log period in seconds, 0=off (default 30) */
    int kill_switch;        /* 1=block traffic outside tunnel, 0=off (default) */
    int route_via_server;   /* 1=default via server tunnel IP, 0=0/1+128/1 trick (default)
                             */
    int no_routes;          /* 1=skip automatic route setup entirely, 0=auto (default) */
    int manage_routes;      /* 1=manage host routes (default), 0=same as no_routes=1 */

    /* [Control] Port / Addr — client and server (see
     * mqvpn_resolve_control_endpoint_ex for the merge with Listen) */
    int control_port;      /* TCP port for JSON control API (0 = disabled) */
    char control_addr[64]; /* bind address for control API (default "127.0.0.1") */

    int tun_mtu;  /* [Interface] MTU — 0=auto, >0=cap (floor 1280) */
    int path_mtu; /* [Interface] PathMTU — 0=default packet size */
    int pmtud;    /* [Interface] PMTUD — discover the path MTU, PathMTU is the cap */
    int routed_lan; /* [Interface] RoutedLan — client sends from addresses other
                       than its tunnel one (a router's LAN, routed mode) */

    /* [Reorder] / repeated [ReorderRule] — flow-aware reorder shim (§16.1).
     * Seeded with mqvpn_reorder_config_default() in mqvpn_config_defaults(). */
    mqvpn_reorder_config_t reorder;

    /* [Hybrid] — hybrid-mode ingress classifier policy (H1).
     * Seeded with mqvpn_hybrid_config_default() in mqvpn_config_defaults(). */
    mqvpn_hybrid_config_t hybrid;

    /* [Advanced] — cross-cutting QUIC transport knobs. recv_rate_limit:
     * conn-level receive-rate cap in bytes/sec, 0 = library default (off).
     * CLIENT-ONLY by policy — see mqvpn_conn_settings.c. */
    uint64_t recv_rate_limit;

    /* [Advanced] UdpGso — Linux TX UDP GSO/batched send; 1 (default) =
     * engage when the kernel supports it, 0 = per-packet send path. Applies
     * to both client and server (unlike recv_rate_limit). */
    int udp_gso;

    /* [Advanced] UdpGro — Linux RX UDP GRO (kernel-coalesced receive);
     * 1 (default) = set SOL_UDP/UDP_GRO on every path/listen socket when the
     * kernel supports it, 0 = one datagram per recvmsg. Applies to both
     * client and server. Platform-side only: unlike udp_gso it never crosses
     * the library ABI. */
    int udp_gro;

    /* [Advanced] TunOffload — Linux TUN with the virtio header and TSO/USO
     * reads; 1 (default) = use it when the kernel accepts it, 0 = plain TUN.
     * TunGro — coalesce TCP and UDP written to that TUN; no effect when
     * tun_offload is 0. Both apply to client and server and stay
     * platform-side. */
    int tun_offload;
    int tun_gro;

    /* Inferred mode: 1=server, 0=client */
    int is_server;
} mqvpn_file_config_t;

/* Fill cfg with default values */
void mqvpn_config_defaults(mqvpn_file_config_t *cfg);

/* Parse INI file at path into cfg. Returns 0 on success, -1 on error. */
int mqvpn_config_load(mqvpn_file_config_t *cfg, const char *path);

/* Parse JSON text into CLI cfg. Returns 0 on success, -1 on error. */
int mqvpn_config_load_json_filecfg(mqvpn_file_config_t *cfg, const char *json_text);

/* 1 if Windows can take name as the TUN name: netsh gets it inside double
 * quotes, so a name with '"' is refused. */
int mqvpn_config_win_tun_name_ok(const char *name);

/* 1 if addr is an IPv4 or IPv6 address. DNS servers reach root's commands and
 * files (resolv.conf, netsh), so a client refuses anything else. */
int mqvpn_config_dns_server_ok(const char *addr);

/* Parse HOST:PORT / [HOST]:PORT without truncation; port must be 1..65535. */
int mqvpn_parse_host_port(const char *str, char *host, size_t host_len, int *port);

/*
 * Resolve the effective control-API endpoint by merging INI/JSON config
 * with CLI flags. Pure: no I/O, no globals. Precedence per field, lowest
 * first: [Control] Listen, then [Control] Addr / Port (when set: non-empty /
 * > 0), then --control-addr / --control-port. Used for both client and
 * server mode.
 *
 *   file_listen   : file_cfg.control_listen — "" or NULL if absent
 *   file_addr     : file_cfg.control_addr — "" or NULL if absent
 *   file_port     : file_cfg.control_port — 0 if absent
 *   cli_addr      : CLI --control-addr value — NULL if not passed
 *   cli_port      : CLI --control-port value (only meaningful when cli_port_set != 0)
 *   cli_port_set  : 1 iff --control-port was passed (so 0 means explicit disable)
 *   addr_buf      : caller-provided storage; *out_addr may point into it on return
 *   addr_buf_len  : capacity of addr_buf, must be >= 1
 *
 *   *out_addr     : NULL (control_socket defaults to 127.0.0.1) or a pointer
 *                   that lives at least as long as addr_buf and cli_addr
 *   *out_port     : 0 → control API disabled; >0 → bind on this port
 *
 * Returns 0 on success, -1 if file_listen is set but malformed.
 */
int mqvpn_resolve_control_endpoint_ex(const char *file_listen, const char *file_addr,
                                      int file_port, const char *cli_addr, int cli_port,
                                      int cli_port_set, char *addr_buf,
                                      size_t addr_buf_len, const char **out_addr,
                                      int *out_port);

#endif /* MQVPN_CONFIG_H */

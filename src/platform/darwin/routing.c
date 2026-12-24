// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2026 mp0rta and mqvpn contributors

/*
 * routing.c — Split tunnel routing for Darwin
 *
 * route(8) counterpart of linux/routing.c:
 *   - Pin server route via original gateway
 *   - Catch-all 0.0.0.0/1 + 128.0.0.0/1 via TUN
 *   - IPv6 catch-all ::/1 + 8000::/1 via TUN
 */

#include "platform_internal.h"
#include "log.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>
#include <errno.h>
#include <signal.h>
#include <sys/wait.h>

/* This runs as root: exec route(8) by absolute path, never through the
 * caller's PATH. The PATH-stub unit tests (tests/fake_cmd.h) build with
 * MQVPN_DARWIN_EXEC_VIA_PATH so their fakes are found through PATH. */
#ifdef MQVPN_DARWIN_EXEC_VIA_PATH
#  define MQVPN_ROUTE_BIN "route"
#else
#  define MQVPN_ROUTE_BIN "/sbin/route"
#endif

static int
run_route_cmd(const char *const argv[])
{
    pid_t pid = fork();
    if (pid < 0) return -1;
    if (pid == 0) {
        /* Child inherits the client's process-wide SIGPIPE ignore (SIG_IGN
         * survives exec) DELIBERATELY: during shutdown our stdout/stderr
         * can be a dead pipe (`| tee` whose reader Ctrl-C killed first),
         * and route(8) writing any diagnostic there must get EPIPE, not
         * die mid-cleanup — hardware-reproduced: a SIG_DFL reset here made
         * cleanup's pfctl die on its ALTQ banner, leaving the kill switch
         * loaded after exit. */
        execvp(MQVPN_ROUTE_BIN, (char *const *)argv);
        _exit(127);
    }
    int status = 0;
    while (waitpid(pid, &status, 0) < 0)
        if (errno != EINTR) return -1;
    return (WIFEXITED(status) && WEXITSTATUS(status) == 0) ? 0 : -1;
}

/* `route -n get [-inet6] <dest>` output parsing.
 *
 * Verified on macOS 26.5 (arm64): indented "key: value" lines, then a
 * metrics table without colons (skipped), e.g.:
 *
 *      route to: 160.251.143.149
 *   destination: default
 *          mask: default
 *       gateway: 192.168.1.1
 *     interface: en0
 *         flags: <UP,GATEWAY,DONE,STATIC,PRCLONING,GLOBAL>
 *      recvpipe  sendpipe  ...
 *             0         0  ...
 *
 * (tests/test_route_parse_darwin.c case (a)).
 *
 * With `-n` a usable gateway is always an IP literal. Anything else
 * ("link#N", an lladdr MAC) means on-link, and `gateway` is left empty.
 * Not yet checked on hardware: real on-link outputs and zoned v6 gateways.
 *
 * Input past 1023 bytes is truncated (route_get_and_parse never passes
 * more).
 */
int
mqvpn_parse_route_get_output(const char *out, char *gateway, size_t gw_len, char *iface,
                             size_t if_len)
{
    gateway[0] = '\0';
    iface[0] = '\0';

    char buf[1024];
    snprintf(buf, sizeof(buf), "%s", out);

    char *saveptr = NULL;
    for (char *line = strtok_r(buf, "\r\n", &saveptr); line;
         line = strtok_r(NULL, "\r\n", &saveptr)) {
        char *colon = strchr(line, ':');
        if (!colon) continue;
        *colon = '\0';

        char *key = line;
        while (*key == ' ' || *key == '\t')
            key++;
        size_t klen = strlen(key);
        while (klen > 0 && (key[klen - 1] == ' ' || key[klen - 1] == '\t'))
            key[--klen] = '\0';

        char *value = colon + 1;
        while (*value == ' ' || *value == '\t')
            value++;
        size_t vlen = strlen(value);
        while (vlen > 0 && (value[vlen - 1] == ' ' || value[vlen - 1] == '\t'))
            value[--vlen] = '\0';

        if (strcmp(key, "gateway") == 0) {
            /* Test "fe80::1%en0" without the zone (inet_pton rejects it),
             * but keep the zoned value: route(8) accepts it. */
            const char *zone = strchr(value, '%');
            size_t ip_len = zone ? (size_t)(zone - value) : strlen(value);
            char ip_part[INET6_ADDRSTRLEN];
            if (ip_len > 0 && ip_len < sizeof(ip_part)) {
                memcpy(ip_part, value, ip_len);
                ip_part[ip_len] = '\0';
                unsigned char scratch[sizeof(struct in6_addr)];
                if (inet_pton(AF_INET, ip_part, scratch) == 1 ||
                    inet_pton(AF_INET6, ip_part, scratch) == 1)
                    snprintf(gateway, gw_len, "%s", value);
            }
        } else if (strcmp(key, "interface") == 0) {
            snprintf(iface, if_len, "%s", value);
        }
    }
    return iface[0] ? 0 : -1;
}

/* Run a `route -n get ...` command and parse its stdout into gateway/iface. */
static int
route_get_and_parse(const char *const argv[], char *gateway, size_t gw_len, char *iface,
                    size_t if_len)
{
    int fds[2];
    if (pipe(fds) < 0) return -1;

    pid_t pid = fork();
    if (pid < 0) {
        close(fds[0]);
        close(fds[1]);
        return -1;
    }

    if (pid == 0) {
        close(fds[0]);
        if (dup2(fds[1], STDOUT_FILENO) < 0) _exit(127);
        close(fds[1]);
        /* SIGPIPE stays SIG_IGN (inherited) — see run_route_cmd. */
        execvp(MQVPN_ROUTE_BIN, (char *const *)argv);
        _exit(127);
    }

    close(fds[1]);

    /* Read to EOF and fail on overflow: a truncated capture can lose the
     * "gateway:" or "interface:" line. */
    char out[1024];
    size_t used = 0;
    int read_failed = 0, overflowed = 0;
    for (;;) {
        if (used >= sizeof(out) - 1) {
            /* Buffer full: probe one byte to tell "exact fit" from overflow. */
            char probe;
            ssize_t r = read(fds[0], &probe, 1);
            if (r < 0) {
                if (errno == EINTR) continue;
                read_failed = 1;
            } else if (r > 0) {
                overflowed = 1;
            }
            break;
        }
        ssize_t r = read(fds[0], out + used, sizeof(out) - 1 - used);
        if (r < 0) {
            if (errno == EINTR) continue;
            read_failed = 1;
            break;
        }
        if (r == 0) break; /* EOF */
        used += (size_t)r;
    }
    close(fds[0]);

    int status = 0;
    while (waitpid(pid, &status, 0) < 0)
        if (errno != EINTR) return -1;
    if (read_failed || overflowed || !WIFEXITED(status) || WEXITSTATUS(status) != 0 ||
        used == 0)
        return -1;

    out[used] = '\0';
    return mqvpn_parse_route_get_output(out, gateway, gw_len, iface, if_len);
}

static int
discover_route(const char *server_ip, sa_family_t af, char *gateway, size_t gw_len,
               char *iface, size_t if_len)
{
    const char *const a4[] = {"route", "-n", "get", server_ip, NULL};
    const char *const a6[] = {"route", "-n", "get", "-inet6", server_ip, NULL};
    return route_get_and_parse((af == AF_INET6) ? a6 : a4, gateway, gw_len, iface,
                               if_len);
}

/* ── Per-interface scoped server pins (multipath) ──
 *
 * The unscoped server pin goes via one interface's gateway, and the kernel
 * flushes it when that interface goes down. The server then resolves
 * through the utun catch-all, and xnu's scoped lookup for an IP_BOUND_IF
 * socket rejects that route without falling back to the interface's own
 * default: every send fails ENETUNREACH and the path never validates
 * (seen on macOS 26.5).
 *
 * So every path interface gets its own RTF_IFSCOPE host route to the
 * server. The kernel flushes it with the interface; route_mon.c's pre-readd
 * and pre-reactivate adapters put it back. */

/* Gateway of ifname's own (scoped) default route, via
 * `route -n get [-inet6] -ifscope <if> default`. Empty gateway = on-link
 * upstream (link#N / lladdr rendering, same filter as discover_route).
 * Returns 0 on success, -1 if the interface has no default route. */
static int
discover_scoped_gateway(const char *ifname, sa_family_t af, char *gateway, size_t gw_len)
{
    char gw_iface[IFNAMSIZ];
    const char *const a4[] = {"route", "-n", "get", "-ifscope", ifname, "default", NULL};
    const char *const a6[] = {"route",    "-n",   "get",     "-inet6",
                              "-ifscope", ifname, "default", NULL};
    if (route_get_and_parse((af == AF_INET6) ? a6 : a4, gateway, gw_len, gw_iface,
                            sizeof(gw_iface)) < 0)
        return -1;
    /* A scoped default get answers for exactly this interface; a reply
     * naming another iface means there is no usable default via ifname. */
    if (strcmp(gw_iface, ifname) != 0) return -1;
    return 0;
}

int
darwin_scoped_server_pin(platform_ctx_t *p, const char *ifname)
{
    if (!p->routing_configured) return -1;

    sa_family_t af = p->server_addr.ss_family;
    char host_cidr[INET6_ADDRSTRLEN + 5];
    snprintf(host_cidr, sizeof(host_cidr), "%s/%d", p->server_ip_str,
             mqvpn_sa_host_prefix(&p->server_addr));

    char gw[INET6_ADDRSTRLEN];
    if (discover_scoped_gateway(ifname, af, gw, sizeof(gw)) < 0) {
        LOG_WRN("scoped server pin: no default route via %s", ifname);
        return -1;
    }

    /* add, then change: see setup_routes. */
    const char *argv[10];
    int n = 0;
    argv[n++] = "route";
    argv[n++] = "-n";
    argv[n++] = "add";
    if (af == AF_INET6) argv[n++] = "-inet6";
    argv[n++] = "-ifscope";
    argv[n++] = ifname;
    argv[n++] = host_cidr;
    if (gw[0] != '\0') {
        argv[n++] = gw;
    } else {
        /* On-link upstream: pin via the interface itself. */
        argv[n++] = "-interface";
        argv[n++] = ifname;
    }
    argv[n] = NULL;

    int ok = (run_route_cmd(argv) == 0);
    if (!ok) {
        argv[2] = "change";
        ok = (run_route_cmd(argv) == 0);
    }
    if (!ok) {
        LOG_WRN("scoped server pin for %s failed", ifname);
        return -1;
    }
    LOG_INF("scoped server pin: %s via %s dev %s", p->server_ip_str,
            gw[0] ? gw : "on-link", ifname);
    return 0;
}

/* Best effort: a pin already flushed with its interface just fails. */
static void
scoped_server_pin_delete(platform_ctx_t *p, const char *ifname)
{
    sa_family_t af = p->server_addr.ss_family;
    char host_cidr[INET6_ADDRSTRLEN + 5];
    snprintf(host_cidr, sizeof(host_cidr), "%s/%d", p->server_ip_str,
             mqvpn_sa_host_prefix(&p->server_addr));

    const char *argv[8];
    int n = 0;
    argv[n++] = "route";
    argv[n++] = "-n";
    argv[n++] = "delete";
    if (af == AF_INET6) argv[n++] = "-inet6";
    argv[n++] = "-ifscope";
    argv[n++] = ifname;
    argv[n++] = host_cidr;
    argv[n] = NULL;
    (void)run_route_cmd(argv);
}

int
setup_routes(platform_ctx_t *p)
{
    sa_family_t af = p->server_addr.ss_family;
    int prefix = mqvpn_sa_host_prefix(&p->server_addr);
    mqvpn_sa_ntop(&p->server_addr, p->server_ip_str, sizeof(p->server_ip_str));
    p->server_pin_owned = 0;

    if (discover_route(p->server_ip_str, af, p->orig_gateway, sizeof(p->orig_gateway),
                       p->orig_iface, sizeof(p->orig_iface)) < 0) {
        LOG_WRN("could not determine original iface for %s", p->server_ip_str);
        return -1;
    }

    char host_cidr[INET6_ADDRSTRLEN + 5];
    snprintf(host_cidr, sizeof(host_cidr), "%s/%d", p->server_ip_str, prefix);

    if (p->orig_gateway[0] != '\0') {
        LOG_INF("split tunnel: server %s via %s dev %s", p->server_ip_str,
                p->orig_gateway, p->orig_iface);

        /* macOS route(8) has no `replace` verb (unlike Linux `ip route
         * replace`): add, and on failure try `change`. UNVERIFIED on real
         * macOS. run_route_cmd only observes the child's exit status, so
         * the `change` serves as the existence probe: it succeeds only if a
         * host route to the server is already there — and then it is a
         * no-op, because `route get` above resolved through that very
         * route, so orig_gateway is its own gateway. Such a route is not
         * ours: it is used as is and never deleted (server_pin_owned = 0).
         * A genuinely bad gateway/iface fails both and falls through to the
         * LOG_WRN below. */
        int added, pin_ok;
        if (af == AF_INET6) {
            const char *const add6[] = {"route",         "-n", "add", "-inet6", host_cidr,
                                        p->orig_gateway, NULL};
            const char *const chg6[] = {
                "route", "-n", "change", "-inet6", host_cidr, p->orig_gateway, NULL};
            added = (run_route_cmd(add6) == 0);
            pin_ok = added || (run_route_cmd(chg6) == 0);
        } else {
            const char *const add4[] = {"route",         "-n", "add", host_cidr,
                                        p->orig_gateway, NULL};
            const char *const chg4[] = {"route",         "-n", "change", host_cidr,
                                        p->orig_gateway, NULL};
            added = (run_route_cmd(add4) == 0);
            pin_ok = added || (run_route_cmd(chg4) == 0);
        }
        if (!pin_ok) {
            LOG_WRN("failed to pin server route");
            return -1;
        }
        p->server_pin_owned = added;
        if (!added) LOG_INF("server route %s already exists, left unmanaged", host_cidr);
    } else {
        LOG_INF("split tunnel: server %s on-link dev %s", p->server_ip_str,
                p->orig_iface);
    }

    /* `-interface` catch-all routes on a utun point-to-point interface are
     * UNVERIFIED on real macOS hardware. */
    const char *const low[] = {"route",     "-n",         "add",       "-net",
                               "0.0.0.0/1", "-interface", p->tun.name, NULL};
    const char *const high[] = {"route",       "-n",         "add",       "-net",
                                "128.0.0.0/1", "-interface", p->tun.name, NULL};
    if (run_route_cmd(low) < 0 || run_route_cmd(high) < 0) {
        LOG_WRN("failed to set catch-all routes via %s", p->tun.name);
        const char *u1[] = {"route",     "-n",         "delete",    "-net",
                            "0.0.0.0/1", "-interface", p->tun.name, NULL};
        const char *u2[] = {"route",       "-n",         "delete",    "-net",
                            "128.0.0.0/1", "-interface", p->tun.name, NULL};
        (void)run_route_cmd(u1);
        (void)run_route_cmd(u2);
        if (p->orig_gateway[0] && p->server_pin_owned) {
            if (af == AF_INET6) {
                const char *u3[] = {"route",         "-n", "delete", "-inet6", host_cidr,
                                    p->orig_gateway, NULL};
                (void)run_route_cmd(u3);
            } else {
                const char *u3[] = {"route",         "-n", "delete", host_cidr,
                                    p->orig_gateway, NULL};
                (void)run_route_cmd(u3);
            }
        }
        return -1;
    }
    p->routing_configured = 1;

    /* IPv6 catch-all routes */
    if (p->has_v6) {
        const char *v6l[] = {"route", "-n",         "add",       "-inet6",
                             "::/1",  "-interface", p->tun.name, NULL};
        const char *v6h[] = {"route",    "-n",         "add",       "-inet6",
                             "8000::/1", "-interface", p->tun.name, NULL};
        if (run_route_cmd(v6l) == 0) {
            if (run_route_cmd(v6h) == 0) {
                p->routing6_configured = 1;
                LOG_INF("IPv6 catch-all routes set via %s", p->tun.name);
            } else {
                /* cleanup_routes() skips v6 while routing6_configured is
                 * 0, so remove the ::/1 now. */
                const char *v6u[] = {"route", "-n",         "delete",    "-inet6",
                                     "::/1",  "-interface", p->tun.name, NULL};
                (void)run_route_cmd(v6u);
                LOG_WRN("failed to set IPv6 catch-all routes (continuing IPv4-only)");
            }
        } else {
            LOG_WRN("failed to set IPv6 catch-all routes (continuing IPv4-only)");
        }
    }

    /* Scoped pin per path interface (see darwin_scoped_server_pin). Best
     * effort: one without upstream yet gets it at re-add/reactivate. */
    for (int i = 0; i < p->n_paths; i++) {
        if (p->paths[i].iface[0] == '\0') continue;
        (void)darwin_scoped_server_pin(p, p->paths[i].iface);
    }
    return 0;
}

void
cleanup_routes(platform_ctx_t *p)
{
    if (!p->routing_configured) return;

    for (int i = 0; i < p->n_paths; i++) {
        if (p->paths[i].iface[0] == '\0') continue;
        scoped_server_pin_delete(p, p->paths[i].iface);
    }

    if (p->routing6_configured) {
        const char *d1[] = {"route", "-n",         "delete",    "-inet6",
                            "::/1",  "-interface", p->tun.name, NULL};
        const char *d2[] = {"route",    "-n",         "delete",    "-inet6",
                            "8000::/1", "-interface", p->tun.name, NULL};
        (void)run_route_cmd(d1);
        (void)run_route_cmd(d2);
        p->routing6_configured = 0;
    }

    const char *d3[] = {"route",     "-n",         "delete",    "-net",
                        "0.0.0.0/1", "-interface", p->tun.name, NULL};
    const char *d4[] = {"route",       "-n",         "delete",    "-net",
                        "128.0.0.0/1", "-interface", p->tun.name, NULL};
    (void)run_route_cmd(d3);
    (void)run_route_cmd(d4);

    if (p->orig_gateway[0] && p->server_pin_owned) {
        int pfx = mqvpn_sa_host_prefix(&p->server_addr);
        char hc[INET6_ADDRSTRLEN + 5];
        snprintf(hc, sizeof(hc), "%s/%d", p->server_ip_str, pfx);
        if (p->server_addr.ss_family == AF_INET6) {
            const char *d5[] = {"route",         "-n", "delete", "-inet6", hc,
                                p->orig_gateway, NULL};
            (void)run_route_cmd(d5);
        } else {
            const char *d5[] = {"route", "-n", "delete", hc, p->orig_gateway, NULL};
            (void)run_route_cmd(d5);
        }
    }
    p->server_pin_owned = 0;
    p->routing_configured = 0;
    LOG_INF("split tunnel routes cleaned up");
}

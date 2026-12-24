// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2026 mp0rta and mqvpn contributors

/*
 * killswitch.c — pf anchor kill switch for Darwin, twin of
 * linux/killswitch.c (iptables).
 *
 * Blocks all outbound traffic outside the VPN tunnel via a pf anchor
 * ("com.apple/250.mqvpn") loaded through `pfctl -a <anchor> -f -`: allow
 * lo0, allow the tun, allow UDP to the server, allow DHCP and ICMPv6
 * router/neighbor discovery (so the physical links keep their leases and
 * neighbors while everything else is blocked), drop the rest — for IPv4
 * and, always, IPv6: a v4-only tunnel no longer leaves native IPv6 routing
 * around it.
 *
 * Lifecycle: the anchor is loaded (and pf enabled) before the first
 * connect, as soon as the server address is known, and stays loaded through
 * every RECONNECTING. setup_killswitch() on an active kill switch reloads
 * the ruleset in place (one atomic `-f -` replace), which is how the tun
 * pass rule follows the utun: added at tunnel-up, dropped when the utun is
 * destroyed. cleanup_killswitch() runs on final shutdown only.
 *
 * The anchor lives in the kernel and outlives a crash (fail-closed, like
 * the Linux iptables rules). kill_switch_flush_stale_anchor() removes it at
 * startup (restore_stale_host_state in platform_darwin.c).
 */

#include "platform_internal.h"
#include "log.h"

#include <stdio.h>
#include <string.h>
#include <unistd.h>
#include <errno.h>
#include <fcntl.h>
#include <signal.h>
#include <sys/wait.h>

#define MQVPN_PF_ANCHOR "com.apple/250.mqvpn"

/* This runs as root: exec pfctl(8) by absolute path, never through the
 * caller's PATH. The PATH-stub unit tests (tests/fake_cmd.h) build with
 * MQVPN_DARWIN_EXEC_VIA_PATH so their fakes are found through PATH. */
#ifdef MQVPN_DARWIN_EXEC_VIA_PATH
#  define MQVPN_PFCTL_BIN "pfctl"
#else
#  define MQVPN_PFCTL_BIN "/sbin/pfctl"
#endif

/* ------------------------------------------------------------------ */
/* exec helpers (like routing.c's, for pfctl)                          */
/* ------------------------------------------------------------------ */

static int
run_pfctl(const char *const argv[])
{
    pid_t pid = fork();
    if (pid < 0) return -1;
    if (pid == 0) {
        /* Child inherits the client's process-wide SIGPIPE ignore (SIG_IGN
         * survives exec) DELIBERATELY. This helper runs the cleanup-path
         * anchor flush, whose stderr can be a dead pipe at shutdown
         * (`| tee` whose reader Ctrl-C killed first) — pfctl writes its
         * "No ALTQ support" banner there BEFORE acting, so a default
         * SIGPIPE disposition kills it pre-flush and leaves the kill
         * switch loaded after exit (hardware-reproduced on macOS 26.5).
         * With SIG_IGN inherited the banner write fails with EPIPE, pfctl
         * ignores it and the flush still executes. */
        execvp(MQVPN_PFCTL_BIN, (char *const *)argv);
        _exit(127);
    }
    int status = 0;
    while (waitpid(pid, &status, 0) < 0)
        if (errno != EINTR) return -1;
    return (WIFEXITED(status) && WEXITSTATUS(status) == 0) ? 0 : -1;
}

/* Pipes `text` into the child's stdin (for `pfctl -a <anchor> -f -`). */
static int
run_pfctl_stdin(const char *const argv[], const char *text)
{
    int fds[2];
    if (pipe(fds) < 0) return -1;

    /* A child that exits before reading (exec failure, not root) would raise
     * SIGPIPE on our write. The process ignores SIGPIPE already; this keeps
     * the helper safe without relying on that. */
    if (fcntl(fds[1], F_SETNOSIGPIPE, 1) < 0) {
        close(fds[0]);
        close(fds[1]);
        return -1;
    }

    pid_t pid = fork();
    if (pid < 0) {
        close(fds[0]);
        close(fds[1]);
        return -1;
    }

    if (pid == 0) {
        close(fds[1]);
        if (dup2(fds[0], STDIN_FILENO) < 0) _exit(127);
        close(fds[0]);
        /* SIGPIPE stays SIG_IGN (inherited) — see run_pfctl. */
        execvp(MQVPN_PFCTL_BIN, (char *const *)argv);
        _exit(127);
    }

    close(fds[0]);

    size_t len = strlen(text);
    size_t off = 0;
    int write_failed = 0;
    while (off < len) {
        ssize_t w = write(fds[1], text + off, len - off);
        if (w < 0) {
            if (errno == EINTR) continue;
            /* EPIPE or other error: fail after reaping the child. */
            write_failed = 1;
            break;
        }
        off += (size_t)w;
    }
    close(fds[1]); /* EOF for the child */

    int status = 0;
    while (waitpid(pid, &status, 0) < 0)
        if (errno != EINTR) return -1;

    if (write_failed) return -1;
    return (WIFEXITED(status) && WEXITSTATUS(status) == 0) ? 0 : -1;
}

/* Runs argv and captures stdout and stderr together (the `pfctl -E` token
 * is on stderr). A full buffer just stops the read: a truncated capture
 * loses only the token, which setup_killswitch tolerates. */
static int
run_pfctl_capture(const char *const argv[], char *out, size_t outlen)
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
        if (dup2(fds[1], STDERR_FILENO) < 0) _exit(127);
        close(fds[1]);
        /* SIGPIPE stays SIG_IGN (inherited) — see run_pfctl. */
        execvp(MQVPN_PFCTL_BIN, (char *const *)argv);
        _exit(127);
    }

    close(fds[1]);

    size_t used = 0;
    int read_failed = 0;
    for (;;) {
        if (used >= outlen - 1)
            break; /* stop before overflowing `out`; see comment above */
        ssize_t r = read(fds[0], out + used, outlen - 1 - used);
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

    if (read_failed) return -1;
    out[used] = '\0';
    return (WIFEXITED(status) && WEXITSTATUS(status) == 0) ? 0 : -1;
}

/* ------------------------------------------------------------------ */
/* rule text builder                                                    */
/* ------------------------------------------------------------------ */

/* Builds the pf ruleset text for the anchor. pf's `quick` keyword makes
 * each anchor a first-match-wins list, so every "pass" line for a family
 * MUST precede that family's trailing "block" line; the relative order
 * *among* the pass lines is otherwise inert (they match disjoint traffic),
 * so this builder always emits them as: lo0 pass, [tun pass], link
 * maintenance pass, [server pass], block — same shape for inet and inet6.
 *
 * Both families are always emitted (a v4-only tunnel must not leave native
 * IPv6 open):
 *   - the tun pass lines exist only while the utun does (tun.fd >= 0): the
 *     ruleset is loaded before the first connect and reloaded when the utun
 *     goes away, and a stale pass rule naming a destroyed utun would let
 *     through whatever reuses that name; the inet6 one also needs `has_v6`;
 *   - the server pass line goes in the server's family only;
 *   - link maintenance: DHCPv4 (68 -> 67), DHCPv6 (546 -> 547) and ICMPv6
 *     RS/RA/NS/NA (133-136).
 *
 * Uses a plain host match ("to <ip>") rather than Linux's explicit
 * "<ip>/<prefix>" CIDR for the server exception — pf's `to <addr>` with no
 * mask already matches that single host only (default /32 or /128), so
 * this is a syntax simplification, not a policy change.
 *
 * Returns 0 on success, -1 if `buf` was too small (defensive; 1024 bytes
 * is generous for the <= 11 lines this ever produces).
 */
static int
build_pf_rules(const platform_ctx_t *p, char *buf, size_t buflen)
{
    int is_v6 = (p->server_addr.ss_family == AF_INET6);
    size_t off = 0;
    int n;

    /* An empty host makes the server pass match ANY destination. */
    if (p->server_ip_str[0] == '\0') {
        LOG_ERR("kill switch: server IP string is empty; refusing to emit a "
                "match-any pass rule");
        return -1;
    }

#define APPEND(...)                                         \
    do {                                                    \
        n = snprintf(buf + off, buflen - off, __VA_ARGS__); \
        if (n < 0 || (size_t)n >= buflen - off) return -1;  \
        off += (size_t)n;                                   \
    } while (0)

    int tun_exists = (p->tun.fd >= 0 && p->tun.name[0] != '\0');

    APPEND("pass out quick on lo0 inet\n");
    if (tun_exists) APPEND("pass out quick on %s inet\n", p->tun.name);
    APPEND("pass out quick inet proto udp from any port 68 to any port 67\n");
    if (!is_v6)
        APPEND("pass out quick inet proto udp to %s port = %d\n", p->server_ip_str,
               p->server_port);
    APPEND("block drop out quick inet\n");

    APPEND("pass out quick on lo0 inet6\n");
    if (tun_exists && p->has_v6) APPEND("pass out quick on %s inet6\n", p->tun.name);
    APPEND("pass out quick inet6 proto udp from any port 546 to any port 547\n");
    APPEND("pass out quick inet6 proto icmp6 icmp6-type { 133, 134, 135, 136 }\n");
    if (is_v6)
        APPEND("pass out quick inet6 proto udp to %s port = %d\n", p->server_ip_str,
               p->server_port);
    APPEND("block drop out quick inet6\n");

#undef APPEND
    return 0;
}

/* ------------------------------------------------------------------ */
/* public API                                                           */
/* ------------------------------------------------------------------ */

int
setup_killswitch(platform_ctx_t *p)
{
    if (!p->killswitch_enabled) return 0;

    char rules[2048];
    if (build_pf_rules(p, rules, sizeof(rules)) < 0) {
        LOG_WRN("failed to build pf kill switch rule text");
        return -1;
    }

    if (p->killswitch_active) {
        /* Already loaded and pf already enabled (token held): replace the
         * ruleset in place so the tun pass rule tracks the current utun. A
         * failed replace leaves the previous ruleset loaded — still
         * blocking — and is the caller's to judge; never unwind here, that
         * would drop the block. */
        const char *reload_argv[] = {"pfctl", "-a", MQVPN_PF_ANCHOR, "-f", "-", NULL};
        if (run_pfctl_stdin(reload_argv, rules) < 0) {
            LOG_WRN("failed to update pf kill switch rules in anchor %s",
                    MQVPN_PF_ANCHOR);
            return -1;
        }
        LOG_DBG("kill switch rules updated (pf anchor %s)", MQVPN_PF_ANCHOR);
        return 0;
    }

    /* `-f -` replaces the ruleset atomically, but a -1 here does not prove
     * nothing loaded (e.g. a partial write that still parsed). Mark active
     * on any failure so cleanup_killswitch flushes the anchor. */
    p->ks_pf_token[0] = '\0'; /* before the failure path below can reach cleanup */
    const char *load_argv[] = {"pfctl", "-a", MQVPN_PF_ANCHOR, "-f", "-", NULL};
    if (run_pfctl_stdin(load_argv, rules) < 0) {
        LOG_WRN("failed to load pf kill switch rules into anchor %s", MQVPN_PF_ANCHOR);
        p->killswitch_active = 1;
        cleanup_killswitch(p);
        return -1;
    }

    /* The anchor is loaded: set killswitch_active before cleanup_killswitch
     * on any failure below, or the cleanup would skip the flush. */
    char cap[256];
    const char *enable_argv[] = {"pfctl", "-E", NULL};
    if (run_pfctl_capture(enable_argv, cap, sizeof(cap)) < 0) {
        LOG_WRN("failed to enable pf (pfctl -E)");
        p->killswitch_active = 1;
        cleanup_killswitch(p);
        return -1;
    }

    /* Strict match on "Token : " (item 2, file header); any other format
     * takes the non-fatal empty-token path. */
    const char *tok = strstr(cap, "Token : ");
    if (tok) {
        tok += strlen("Token : ");
        size_t toklen = strlen(tok);
        size_t i = 0;
        while (i < toklen && i < sizeof(p->ks_pf_token) - 1 && tok[i] >= '0' &&
               tok[i] <= '9') {
            p->ks_pf_token[i] = tok[i];
            i++;
        }
        p->ks_pf_token[i] = '\0';
        /* Truncated token: drop it, since `pfctl -X` with a wrong token
         * could release someone else's reference. */
        if (i == sizeof(p->ks_pf_token) - 1 && i < toklen && tok[i] >= '0' &&
            tok[i] <= '9')
            p->ks_pf_token[0] = '\0';
    }
    if (p->ks_pf_token[0] == '\0') {
        /* Non-fatal: the kill switch is active; only cleanup loses the
         * token (see cleanup_killswitch). */
        LOG_WRN("pfctl -E enabled pf but no reference token could be parsed from its "
                "output; kill switch remains active with an empty token");
    }

    p->killswitch_active = 1;
    LOG_INF("kill switch enabled (pf anchor %s)", MQVPN_PF_ANCHOR);
    return 0;
}

void
cleanup_killswitch(platform_ctx_t *p)
{
    if (!p->killswitch_active) return;

    /* Flushing an empty or absent anchor is harmless; ignore failures. */
    const char *flush_argv[] = {"pfctl", "-a", MQVPN_PF_ANCHOR, "-F", "all", NULL};
    (void)run_pfctl(flush_argv);

    if (p->ks_pf_token[0] != '\0') {
        const char *disable_argv[] = {"pfctl", "-X", p->ks_pf_token, NULL};
        (void)run_pfctl(disable_argv);
        p->ks_pf_token[0] = '\0';
    } else {
        /* No token: leak our enable reference (harmless with the anchor
         * flushed; item 3, file header). Never `pfctl -d`: it disables pf
         * for every other holder too. */
        LOG_WRN("kill switch cleanup: no pf enable token captured; flushed anchor %s "
                "but leaving pf's enable reference count as-is (leaked +1, harmless — "
                "no filtering rules remain after the flush)",
                MQVPN_PF_ANCHOR);
    }

    p->killswitch_active = 0;
    LOG_INF("kill switch rules removed");
}

void
kill_switch_flush_stale_anchor(void)
{
    /* Unconditional flush, independent of any platform_ctx_t state — see
     * the file header's crash-residue note. This is deliberately a startup
     * step (client_session_start's stale-recovery block) and NOT
     * part of setup_killswitch(), for two reasons:
     *   (a) setup_killswitch first runs only after the server name is
     *       resolved, and a stale blocking anchor can prevent that
     *       resolution (or, if this run's server differs from the one the
     *       stale rules whitelist, the connection) from ever happening;
     *   (b) a restart WITHOUT --kill-switch never calls setup_killswitch
     *       at all, yet must still recover the host's connectivity.
     * A nonexistent/empty anchor failing this call is the NORMAL case
     * (most starts are not recovering from a crash), so failures are
     * logged at DBG, not WRN/ERR. */
    const char *argv[] = {"pfctl", "-a", MQVPN_PF_ANCHOR, "-F", "all", NULL};
    if (run_pfctl(argv) < 0)
        LOG_DBG("pf anchor %s flush at startup: no-op (anchor empty/absent) or pfctl "
                "unavailable",
                MQVPN_PF_ANCHOR);
}

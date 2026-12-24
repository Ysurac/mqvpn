// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2026 mp0rta and mqvpn contributors

/*
 * dns.c — networksetup(8)-driven DNS override for the Darwin (macOS) client
 *
 * macOS sets DNS per network service (`networksetup -setdnsservers`), and the
 * change is persistent: it survives a crash and a reboot. Hence, unlike
 * linux/dns.c:
 *   - the backup lives in persistent /var/db, not /var/run;
 *   - mqvpn_dns_restore_stale() at startup is the only crash recovery;
 *   - the backup spans N services, so a partial restore is a real state.
 *
 * State (mqvpn_dns_t):
 *   active   — 1 iff system DNS may carry our changes.
 *   lock_fd  — flock() fd on lock_path, held exactly while active; -1 if not.
 *   backup_path existing on disk is the third piece of state.
 */
#include "dns.h"
#include "log.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>
#include <fcntl.h>
#include <sys/file.h>
#include <sys/stat.h>
#include <sys/wait.h>
#include <signal.h>
#include <errno.h>
#include <arpa/inet.h>

/* This runs as root: exec networksetup(8) by absolute path, never through the
 * caller's PATH. The PATH-stub unit tests (tests/fake_cmd.h) build with
 * MQVPN_DARWIN_EXEC_VIA_PATH so their fakes are found through PATH. */
#ifdef MQVPN_DARWIN_EXEC_VIA_PATH
#  define MQVPN_NETWORKSETUP_BIN "networksetup"
#else
#  define MQVPN_NETWORKSETUP_BIN "/usr/sbin/networksetup"
#endif

/* Service names as reported by `networksetup -listallnetworkservices`. */
#define MQVPN_DNS_SVC_MAX 128
/* `-listallnetworkservices` output capture (one name per line). */
#define MQVPN_DNS_LIST_CAP 4096
/* `-getdnsservers <service>` output capture / joined-servers value. */
#define MQVPN_DNS_GETDNS_CAP 512
/* One backup line: "<service>\t<servers>\n" + NUL, with one spare byte. */
#define MQVPN_DNS_BACKUP_LINE (MQVPN_DNS_SVC_MAX + MQVPN_DNS_GETDNS_CAP + 2)
/* Generous; truncation only logs a warning. */
#define MQVPN_DNS_MAX_SERVICES 64
/* Max server tokens in a restored value. The user's original config is not
 * bounded by MQVPN_DNS_MAX_SERVERS, which caps only the VPN's servers. */
#define MQVPN_DNS_RESTORE_MAX_TOKENS 16
/* "<backup_path>.tmp" scratch buffer. */
#define MQVPN_DNS_TMP_PATH_MAX 512

struct dns_service {
    char name[MQVPN_DNS_SVC_MAX];
};

/* ------------------------------------------------------------------ */
/* exec helpers (like routing.c's, for networksetup)                   */
/* ------------------------------------------------------------------ */

static int
run_networksetup(const char *const argv[])
{
    pid_t pid = fork();
    if (pid < 0) return -1;
    if (pid == 0) {
        /* Child inherits the client's process-wide SIGPIPE ignore (SIG_IGN
         * survives exec) DELIBERATELY: during shutdown our stdout/stderr
         * can be a dead pipe, and networksetup(8) writing diagnostics
         * there must get EPIPE, not die before restoring DNS — same
         * rationale as routing.c's run_route_cmd. */
        execvp(MQVPN_NETWORKSETUP_BIN, (char *const *)argv);
        _exit(127);
    }
    int status = 0;
    while (waitpid(pid, &status, 0) < 0)
        if (errno != EINTR) return -1;
    return (WIFEXITED(status) && WEXITSTATUS(status) == 0) ? 0 : -1;
}

static int
run_networksetup_capture(const char *const argv[], char *out, size_t outlen)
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
        /* SIGPIPE stays SIG_IGN (inherited) — see run_networksetup. */
        execvp(MQVPN_NETWORKSETUP_BIN, (char *const *)argv);
        _exit(127);
    }

    close(fds[1]);

    /* Read to EOF and fail on overflow: a partial `-getdnsservers` capture
     * could back up a real config as "Empty", and restoring that would
     * clear the user's DNS. */
    size_t used = 0;
    int read_failed = 0;
    int overflowed = 0;
    for (;;) {
        if (used >= outlen - 1) {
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
    if (read_failed || overflowed) {
        LOG_ERR("dns: networksetup output capture %s",
                overflowed ? "overflowed the buffer" : "read failed");
        return -1;
    }
    if (!WIFEXITED(status) || WEXITSTATUS(status) != 0) return -1;

    out[used] = '\0';
    return 0;
}

/* ------------------------------------------------------------------ */
/* durability                                                           */
/* ------------------------------------------------------------------ */

static int
durability_flush(int fd)
{
    /* On macOS fsync() stops at the drive's volatile cache; F_FULLFSYNC
     * flushes the drive too. */
    if (fcntl(fd, F_FULLFSYNC) == 0) return 0;

    if (errno == ENOTSUP || errno == EINVAL || errno == ENOTTY) {
        /* Filesystem lacks F_FULLFSYNC: fall back to fsync(). Any other
         * error is a real I/O error and is returned. */
        return fsync(fd);
    }
    return -1;
}

/* Parent directory of `path`, for fsync-ing the directory entry after a
 * rename(). Falls back to "." if `path` has no '/'. */
static void
parent_dir(const char *path, char *out, size_t outlen)
{
    const char *slash = strrchr(path, '/');
    if (!slash) {
        snprintf(out, outlen, ".");
        return;
    }
    if (slash == path) {
        snprintf(out, outlen, "/");
        return;
    }
    size_t len = (size_t)(slash - path);
    if (len >= outlen) len = outlen - 1;
    memcpy(out, path, len);
    out[len] = '\0';
}

static int
write_all(int fd, const char *buf, size_t len)
{
    size_t off = 0;
    while (off < len) {
        ssize_t w = write(fd, buf + off, len - off);
        if (w < 0) {
            if (errno == EINTR) continue;
            return -1;
        }
        off += (size_t)w;
    }
    return 0;
}

/* ------------------------------------------------------------------ */
/* backup line format (declared in dns.h for the unit tests)           */
/* ------------------------------------------------------------------ */

int
mqvpn_dns_backup_format_line(char *buf, size_t buflen, const char *service,
                             const char *servers)
{
    if (!buf || buflen == 0 || !service || !servers) return -1;
    if (service[0] == '\0') return -1;
    /* TAB separates fields and newline ends a record, so neither may
     * appear in `service`; `servers` must not contain a newline. */
    if (strchr(service, '\t') || strchr(service, '\n')) return -1;
    if (strchr(servers, '\n')) return -1;

    int n = snprintf(buf, buflen, "%s\t%s\n", service, servers);
    if (n < 0 || (size_t)n >= buflen) return -1;
    return 0;
}

int
mqvpn_dns_backup_parse_line(const char *line, char *service, size_t svc_len,
                            char *servers, size_t srv_len)
{
    if (!line || !service || !servers || svc_len == 0 || srv_len == 0) return -1;

    const char *tab = strchr(line, '\t');
    if (!tab) return -1;

    size_t slen = (size_t)(tab - line);
    if (slen == 0 || slen >= svc_len) return -1;
    memcpy(service, line, slen);
    service[slen] = '\0';

    const char *val = tab + 1;
    size_t vlen = strlen(val);
    while (vlen > 0 && (val[vlen - 1] == '\n' || val[vlen - 1] == '\r'))
        vlen--;
    if (vlen >= srv_len) return -1;
    memcpy(servers, val, vlen);
    servers[vlen] = '\0';
    return 0;
}

/* ------------------------------------------------------------------ */
/* service enumeration                                                  */
/* ------------------------------------------------------------------ */

static int
list_services(struct dns_service *out, int max_out)
{
    const char *argv[] = {"networksetup", "-listallnetworkservices", NULL};
    char cap[MQVPN_DNS_LIST_CAP];
    if (run_networksetup_capture(argv, cap, sizeof(cap)) < 0) {
        LOG_ERR("dns: networksetup -listallnetworkservices failed");
        return -1;
    }

    /* Output (macOS 26.5): one header line, then one service per line;
     * a leading '*' marks a disabled service. Skip both. */
    int n = 0;
    int first = 1;
    char *saveptr = NULL;
    for (char *line = strtok_r(cap, "\r\n", &saveptr); line;
         line = strtok_r(NULL, "\r\n", &saveptr)) {
        if (first) {
            first = 0;
            continue;
        }
        if (line[0] == '\0' || line[0] == '*') continue;

        if (n >= max_out) {
            LOG_WRN("dns: more than %d network services enumerated, truncating", max_out);
            break;
        }
        if (strlen(line) >= sizeof(out[n].name)) {
            /* The truncated name makes later networksetup calls fail
             * safely; this log is what makes that diagnosable. */
            LOG_WRN("dns: service name longer than %zu bytes truncated: '%s'",
                    sizeof(out[n].name) - 1, line);
        }
        snprintf(out[n].name, sizeof(out[n].name), "%s", line);
        n++;
    }
    return n;
}

/* Fetch the current DNS servers for `service` and format them into `out`
 * as the backup "servers" value: space-joined IP literals, or the literal
 * "Empty" for an unset/unrecognized state. */
static int
get_dns_servers(const char *service, char *out, size_t outlen)
{
    const char *argv[] = {"networksetup", "-getdnsservers", service, NULL};
    char cap[MQVPN_DNS_GETDNS_CAP];
    if (run_networksetup_capture(argv, cap, sizeof(cap)) < 0) {
        LOG_ERR("dns: networksetup -getdnsservers '%s' failed", service);
        return -1;
    }

    /* Anything other than a list of IP literals, one per line, counts as
     * "Empty". The "no servers" output is a sentence that may be localized,
     * so it is not matched literally. */
    char joined[MQVPN_DNS_GETDNS_CAP];
    joined[0] = '\0';
    size_t used = 0;
    int have_any = 0;
    int all_ip = 1;

    char *saveptr = NULL;
    for (char *line = strtok_r(cap, "\r\n", &saveptr); line;
         line = strtok_r(NULL, "\r\n", &saveptr)) {
        while (*line == ' ' || *line == '\t')
            line++;
        if (line[0] == '\0') continue;

        unsigned char scratch[sizeof(struct in6_addr)];
        if (inet_pton(AF_INET, line, scratch) != 1 &&
            inet_pton(AF_INET6, line, scratch) != 1) {
            all_ip = 0;
            break;
        }
        have_any = 1;

        size_t llen = strlen(line);
        size_t need = used + (used > 0 ? 1 : 0) + llen;
        if (need >= sizeof(joined)) {
            /* A truncated snapshot would corrupt the only restore record;
             * failing here aborts apply() before any DNS is changed. */
            LOG_ERR("dns: DNS server list for service '%s' exceeds %zu bytes; "
                    "refusing lossy backup",
                    service, sizeof(joined));
            return -1;
        }
        if (used > 0) joined[used++] = ' ';
        memcpy(joined + used, line, llen);
        used += llen;
        joined[used] = '\0';
    }

    if (!have_any || !all_ip) {
        snprintf(out, outlen, "Empty");
        return 0;
    }
    if (used >= outlen) {
        /* Same loud-failure rule for the caller-supplied buffer. */
        LOG_ERR("dns: DNS server list for service '%s' exceeds %zu bytes; "
                "refusing lossy backup",
                service, outlen);
        return -1;
    }
    snprintf(out, outlen, "%s", joined);
    return 0;
}

/* ------------------------------------------------------------------ */
/* lock                                                                  */
/* ------------------------------------------------------------------ */

static int
acquire_lock(mqvpn_dns_t *dns)
{
    /* Already held (a failed restore() left it, and apply() is retried):
     * reuse it. A second open + flock() would fail against our own lock. */
    if (dns->lock_fd >= 0) return 0;

    int lfd = open(dns->lock_path, O_CREAT | O_RDWR, 0644);
    if (lfd < 0) {
        /* Apple Libc has no %m, so this file uses strerror(). Unlike
         * linux/dns.c, fail without the lock: it guards the only backup. */
        int e = errno;
        LOG_ERR("dns: cannot open lock file %s: %s", dns->lock_path, strerror(e));
        return -1;
    }
    if (flock(lfd, LOCK_EX | LOCK_NB) < 0) {
        LOG_ERR("dns: another mqvpn instance is managing DNS (lock: %s)", dns->lock_path);
        close(lfd);
        return -1;
    }
    dns->lock_fd = lfd;
    return 0;
}

static void
release_lock(mqvpn_dns_t *dns)
{
    if (dns->lock_fd < 0) return;
    close(dns->lock_fd);
    dns->lock_fd = -1;
    unlink(dns->lock_path);
}

/* FAILURE POLICY for every mqvpn_dns_apply() abort: the lock is held
 * exactly while `active` is 1. Abort with active 0 releases it; abort with
 * active 1 (rollback failed, or a retry after a failed restore) keeps it. */
static void
release_lock_if_inactive(mqvpn_dns_t *dns)
{
    if (!dns->active) release_lock(dns);
}

/* ------------------------------------------------------------------ */
/* backup file: validate / write / restore-from                        */
/* ------------------------------------------------------------------ */

static int
validate_existing_backup(const mqvpn_dns_t *dns)
{
    FILE *fp = fopen(dns->backup_path, "r");
    if (!fp) {
        int e = errno;
        LOG_ERR("dns: backup %s exists but could not be opened: %s", dns->backup_path,
                strerror(e));
        return -1;
    }

    char line[MQVPN_DNS_BACKUP_LINE];
    char svc[MQVPN_DNS_SVC_MAX], srv[MQVPN_DNS_GETDNS_CAP];
    int lineno = 0;
    while (fgets(line, sizeof(line), fp)) {
        lineno++;
        /* Buffer filled without '\n' (not at EOF): the line is overlong. */
        if (!strchr(line, '\n') && !feof(fp)) {
            LOG_ERR("dns: existing backup %s line %d exceeds %d bytes — it may be the "
                    "only copy of your original DNS settings; inspect or move the file "
                    "manually, then retry",
                    dns->backup_path, lineno, MQVPN_DNS_BACKUP_LINE - 1);
            fclose(fp);
            return -1;
        }
        if (mqvpn_dns_backup_parse_line(line, svc, sizeof(svc), srv, sizeof(srv)) < 0) {
            LOG_ERR("dns: existing backup %s line %d is unparseable — it may be the "
                    "only copy of your original DNS settings; inspect or move the file "
                    "manually, then retry",
                    dns->backup_path, lineno);
            fclose(fp);
            return -1;
        }
    }
    /* A read error ends the loop early; unread lines are not validated. */
    if (ferror(fp)) {
        LOG_ERR("dns: read error while validating backup %s", dns->backup_path);
        fclose(fp);
        return -1;
    }
    fclose(fp);
    return 0;
}

static int
write_backup(const mqvpn_dns_t *dns, const char *tmp_path, const struct dns_service *svcs,
             int n)
{
    /* Any error but ENOENT means O_EXCL below could not create the file. */
    if (unlink(tmp_path) < 0 && errno != ENOENT) {
        int e = errno;
        LOG_ERR("dns: cannot remove stale %s: %s", tmp_path, strerror(e));
        return -1;
    }

    int fd = open(tmp_path, O_CREAT | O_EXCL | O_WRONLY, 0600);
    if (fd < 0) {
        int e = errno;
        LOG_ERR("dns: cannot create %s: %s", tmp_path, strerror(e));
        return -1;
    }

    for (int i = 0; i < n; i++) {
        char servers_val[MQVPN_DNS_GETDNS_CAP];
        if (get_dns_servers(svcs[i].name, servers_val, sizeof(servers_val)) < 0) {
            close(fd);
            unlink(tmp_path);
            return -1;
        }
        char line[MQVPN_DNS_BACKUP_LINE];
        if (mqvpn_dns_backup_format_line(line, sizeof(line), svcs[i].name, servers_val) <
            0) {
            LOG_ERR("dns: cannot format backup line for service '%s'", svcs[i].name);
            close(fd);
            unlink(tmp_path);
            return -1;
        }
        if (write_all(fd, line, strlen(line)) < 0) {
            int e = errno;
            LOG_ERR("dns: write to %s failed: %s", tmp_path, strerror(e));
            close(fd);
            unlink(tmp_path);
            return -1;
        }
    }

    if (durability_flush(fd) < 0) {
        int e = errno;
        LOG_ERR("dns: durability flush of %s failed: %s", tmp_path, strerror(e));
        close(fd);
        unlink(tmp_path);
        return -1;
    }
    close(fd);

    if (rename(tmp_path, dns->backup_path) < 0) {
        int e = errno;
        LOG_ERR("dns: rename %s -> %s failed: %s", tmp_path, dns->backup_path,
                strerror(e));
        unlink(tmp_path);
        return -1;
    }

    /* Flush the directory too, so the rename itself survives a crash. */
    char dirbuf[MQVPN_DNS_TMP_PATH_MAX];
    parent_dir(dns->backup_path, dirbuf, sizeof(dirbuf));
    int dirfd = open(dirbuf, O_RDONLY);
    if (dirfd < 0) {
        int e = errno;
        LOG_ERR("dns: cannot open %s for durability flush: %s", dirbuf, strerror(e));
        return -1;
    }
    int rc = durability_flush(dirfd);
    int flush_errno = errno; /* capture before close() can clobber it */
    close(dirfd);
    if (rc < 0) {
        LOG_ERR("dns: durability flush of %s failed: %s", dirbuf, strerror(flush_errno));
        return -1;
    }
    return 0;
}

/* Does the pre-existing backup (already validated) have a line for `name`?
 * Used by mqvpn_dns_apply step 4: a service without one could never be
 * restored. */
static int
backup_has_service(const mqvpn_dns_t *dns, const char *name)
{
    FILE *fp = fopen(dns->backup_path, "r");
    if (!fp) return 0;

    char line[MQVPN_DNS_BACKUP_LINE];
    char svc[MQVPN_DNS_SVC_MAX], srv[MQVPN_DNS_GETDNS_CAP];
    int found = 0;
    while (!found && fgets(line, sizeof(line), fp)) {
        if (mqvpn_dns_backup_parse_line(line, svc, sizeof(svc), srv, sizeof(srv)) == 0 &&
            strcmp(svc, name) == 0)
            found = 1;
    }
    fclose(fp);
    return found;
}

/* Restore one backup value: "Empty" or space-joined IP literals.
 * That "Empty" clears the override is from networksetup(8), not yet
 * verified on a real Mac. */
static int
restore_one(const char *service, const char *servers)
{
    const char *argv[3 + MQVPN_DNS_RESTORE_MAX_TOKENS + 1];
    int argc = 0;
    argv[argc++] = "networksetup";
    argv[argc++] = "-setdnsservers";
    argv[argc++] = service;

    char buf[MQVPN_DNS_GETDNS_CAP];
    snprintf(buf, sizeof(buf), "%s", servers);

    if (strcmp(buf, "Empty") == 0) {
        argv[argc++] = "Empty";
    } else {
        char *saveptr = NULL;
        for (char *tok = strtok_r(buf, " ", &saveptr); tok;
             tok = strtok_r(NULL, " ", &saveptr)) {
            if (argc >= (int)(sizeof(argv) / sizeof(argv[0])) - 1) {
                /* Never restore a prefix; failing keeps the backup. */
                LOG_ERR("dns: backup entry for service '%s' has more than %d server "
                        "tokens; refusing lossy restore",
                        service, MQVPN_DNS_RESTORE_MAX_TOKENS);
                return -1;
            }
            argv[argc++] = tok;
        }
    }
    argv[argc] = NULL;

    if (run_networksetup(argv) < 0) {
        LOG_ERR("dns: networksetup -setdnsservers restore failed for service '%s'",
                service);
        return -1;
    }
    return 0;
}

/* Restore every service in the backup, or only those in filter[0..filter_n)
 * (apply()'s fresh-path rollback; see step 5 of mqvpn_dns_apply()).
 * A bad line counts as a failure but the remaining lines are still tried.
 * Returns 0 iff every attempted restore succeeded. */
static int
restore_from_backup_file(const mqvpn_dns_t *dns, const struct dns_service *filter,
                         int filter_n)
{
    FILE *fp = fopen(dns->backup_path, "r");
    if (!fp) {
        int e = errno;
        LOG_ERR("dns: cannot open backup %s: %s", dns->backup_path, strerror(e));
        return -1;
    }

    int ok = 1;
    char line[MQVPN_DNS_BACKUP_LINE];
    int lineno = 0;
    while (fgets(line, sizeof(line), fp)) {
        lineno++;
        /* Overlong line: skip the rest of it so its tail is not read as
         * the next record. */
        if (!strchr(line, '\n') && !feof(fp)) {
            LOG_ERR("dns: backup %s line %d exceeds %d bytes, skipping that service",
                    dns->backup_path, lineno, MQVPN_DNS_BACKUP_LINE - 1);
            ok = 0;
            int c;
            while ((c = fgetc(fp)) != EOF && c != '\n')
                ;
            continue;
        }
        char svc[MQVPN_DNS_SVC_MAX], srv[MQVPN_DNS_GETDNS_CAP];
        if (mqvpn_dns_backup_parse_line(line, svc, sizeof(svc), srv, sizeof(srv)) < 0) {
            LOG_ERR("dns: backup %s line %d is unparseable, skipping that service",
                    dns->backup_path, lineno);
            ok = 0;
            continue;
        }

        if (filter) {
            int found = 0;
            for (int i = 0; i < filter_n; i++) {
                if (strcmp(filter[i].name, svc) == 0) {
                    found = 1;
                    break;
                }
            }
            if (!found) continue;
        }

        if (restore_one(svc, srv) < 0) ok = 0;
    }
    /* A read error leaves later lines unrestored: not a success. */
    if (ferror(fp)) {
        LOG_ERR("dns: read error while restoring from backup %s", dns->backup_path);
        ok = 0;
    }
    fclose(fp);
    return ok ? 0 : -1;
}

/* ------------------------------------------------------------------ */
/* public API                                                           */
/* ------------------------------------------------------------------ */

void
mqvpn_dns_init(mqvpn_dns_t *dns)
{
    memset(dns, 0, sizeof(*dns));
    dns->lock_fd = -1;

    /* No resolv.conf on Darwin; DNS is set per service. */
    dns->resolv_path = NULL;
    dns->use_resolvectl = 0;

    /* Persistent, unlike /var/run (cleared at boot): the DNS changes
     * survive a reboot, so the backup must too. */
    dns->backup_path = "/var/db/mqvpn-dns.bak";

    /* flock() dies with the process, so the lock can be volatile. */
    dns->lock_path = "/var/run/mqvpn-dns.lock";
}

int
mqvpn_dns_apply(mqvpn_dns_t *dns)
{
    if (dns->n_servers == 0) return 0; /* nothing to do */

    /* Only IP literals become networksetup arguments: a configured value
     * like "Empty" or "-foo" would be read as a keyword or an option. */
    for (int i = 0; i < dns->n_servers; i++) {
        unsigned char scratch[sizeof(struct in6_addr)];
        if (inet_pton(AF_INET, dns->servers[i], scratch) != 1 &&
            inet_pton(AF_INET6, dns->servers[i], scratch) != 1) {
            LOG_ERR("dns: '%s' is not an IP address; not applying the DNS override",
                    dns->servers[i]);
            return -1;
        }
    }

    /* Step 1: exclusive lock, protecting against a second mqvpn instance
     * destroying our backup (or us destroying its backup). Reuses an
     * already-held lock instead of re-acquiring — see acquire_lock(). */
    if (acquire_lock(dns) < 0) return -1;

    /* Step 2: enumerate the enabled services. */
    struct dns_service svcs[MQVPN_DNS_MAX_SERVICES];
    int n = list_services(svcs, MQVPN_DNS_MAX_SERVICES);
    if (n < 0) {
        release_lock_if_inactive(dns);
        return -1;
    }
    if (n == 0) {
        /* Nothing to configure: fail rather than report success. */
        LOG_ERR("dns: no network services enumerated, nothing to configure");
        release_lock_if_inactive(dns);
        return -1;
    }

    char tmp_path[MQVPN_DNS_TMP_PATH_MAX];
    if (snprintf(tmp_path, sizeof(tmp_path), "%s.tmp", dns->backup_path) >=
        (int)sizeof(tmp_path)) {
        LOG_ERR("dns: backup path too long");
        release_lock_if_inactive(dns);
        return -1;
    }

    /* Step 3: an existing backup is the original from an earlier,
     * incomplete run and is never overwritten (GUARD path). Otherwise
     * snapshot a fresh one (FRESH path). Step 5's rollback scope depends
     * on which. */
    int preexisting_backup = 0;
    if (access(dns->backup_path, F_OK) == 0) {
        preexisting_backup = 1;
        /* (a) Remove a stale .tmp. */
        if (unlink(tmp_path) < 0 && errno != ENOENT) {
            int e = errno;
            LOG_ERR("dns: cannot remove stale %s: %s", tmp_path, strerror(e));
            release_lock_if_inactive(dns);
            return -1;
        }
        /* (b) Validate every line: it may be the only copy of the
         * original settings, so change nothing if it is unreadable. */
        if (validate_existing_backup(dns) < 0) {
            release_lock_if_inactive(dns);
            return -1;
        }
    } else {
        /* Snapshot every service, atomically and durably. Never change
         * DNS without this backup on disk. */
        if (write_backup(dns, tmp_path, svcs, n) < 0) {
            release_lock_if_inactive(dns);
            return -1;
        }
    }

    /* Step 4: set the VPN's DNS servers on every enumerated service. */
    int applied;
    int set_count = 0;
    for (applied = 0; applied < n; applied++) {
        /* GUARD path: a service added after the backup was written has
         * no restore record, so leave it alone. */
        if (preexisting_backup && !backup_has_service(dns, svcs[applied].name)) {
            LOG_WRN("dns: service '%s' has no line in pre-existing backup %s; "
                    "leaving its DNS untouched",
                    svcs[applied].name, dns->backup_path);
            continue;
        }

        const char *argv[3 + MQVPN_DNS_MAX_SERVERS + 1];
        int argc = 0;
        argv[argc++] = "networksetup";
        argv[argc++] = "-setdnsservers";
        argv[argc++] = svcs[applied].name;
        for (int i = 0; i < dns->n_servers; i++)
            argv[argc++] = dns->servers[i];
        argv[argc] = NULL;

        if (run_networksetup(argv) < 0) {
            LOG_ERR("dns: networksetup -setdnsservers failed for service '%s'",
                    svcs[applied].name);
            break;
        }
        /* DNS may carry our changes from the first successful set. */
        dns->active = 1;
        set_count++;
    }

    if (applied == n) {
        if (set_count == 0) {
            /* GUARD skipped every service: nothing changed, but this is
             * not a success; the stale backup is left for a later restore. */
            LOG_WRN("dns: pre-existing backup %s covers none of the %d enumerated "
                    "service(s); DNS left untouched",
                    dns->backup_path, n);
            release_lock_if_inactive(dns);
            return -1;
        }
        LOG_INF("dns: configured %d server(s) across %d network service(s), backup at %s",
                dns->n_servers, set_count, dns->backup_path);
        return 0;
    }

    /* Step 5: a set failed mid-loop; roll back from the backup.
     *   FRESH path: only services [0, applied] can differ from the snapshot
     *   (the failed one too: a killed networksetup may still have changed
     *   it), so restore just those.
     *   GUARD path: services outside that range may still carry changes
     *   from the earlier run, so restore the whole backup. */
    LOG_WRN("dns: apply failed after %d/%d service(s); rolling back", applied, n);
    int rolled_back;
    if (preexisting_backup)
        rolled_back = restore_from_backup_file(dns, NULL, 0);
    else
        rolled_back = restore_from_backup_file(dns, svcs, applied + 1);
    if (rolled_back == 0) {
        dns->active = 0;
        unlink(dns->backup_path);
        release_lock_if_inactive(dns);
        return -1;
    }

    /* Rollback failed: keep backup, active and lock (FAILURE POLICY) so
     * mqvpn_dns_restore() at disconnect or shutdown can retry. */
    dns->active = 1;
    LOG_ERR("dns: rollback failed; backup and lock retained for retry via restore");
    return -1;
}

void
mqvpn_dns_restore(mqvpn_dns_t *dns)
{
    if (!dns->active) return;

    if (restore_from_backup_file(dns, NULL, 0) == 0) {
        unlink(dns->backup_path);
        dns->active = 0;
        release_lock(dns);
        LOG_INF("dns: restored original DNS settings from %s", dns->backup_path);
        return;
    }

    /* Unlike linux/dns.c, keep `active`, the backup and the lock on
     * failure: some services may still carry our DNS, so a later call can
     * retry. */
    LOG_ERR("dns: restore incomplete; some service(s) could not be reverted — backup "
            "retained at %s for retry",
            dns->backup_path);
}

int
mqvpn_dns_has_stale_backup(const mqvpn_dns_t *dns)
{
    return !dns->active && access(dns->backup_path, F_OK) == 0;
}

void
mqvpn_dns_restore_stale(mqvpn_dns_t *dns)
{
    if (!mqvpn_dns_has_stale_backup(dns)) return;

    /* The only crash recovery: the changes survive a reboot. */
    LOG_WRN("dns: stale backup found at %s (crash or unclean shutdown), restoring at "
            "startup",
            dns->backup_path);

    /* active is 0 at startup, so mqvpn_dns_restore() would do nothing. */
    if (acquire_lock(dns) < 0) {
        LOG_ERR("dns: cannot acquire lock for stale-backup restore, leaving backup in "
                "place for the next attempt");
        return;
    }

    if (restore_from_backup_file(dns, NULL, 0) == 0) {
        unlink(dns->backup_path);
        LOG_INF("dns: restored original DNS settings from stale backup %s",
                dns->backup_path);
    } else {
        LOG_ERR("dns: stale-backup restore incomplete; some service(s) could not be "
                "reverted — backup retained at %s for the next attempt",
                dns->backup_path);
    }

    /* active stays 0 here, so the lock is released even on failure; the
     * backup stays for the next startup. */
    release_lock(dns);
}

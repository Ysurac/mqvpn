// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2026 mp0rta and mqvpn contributors

/*
 * fake_cmd.h — PATH-injected fake commands for the Darwin and Linux platform
 * tests. The platform code runs networksetup / route / pfctl / ip / iptables
 * through fork+execvp, so a "#!/bin/sh" script of the same name in a temp dir
 * prepended to PATH replaces the real command. Each script:
 *
 *   - appends one '|'-joined line (name, then every argv element) to
 *     $MQVPN_FAKE_LOG; '|' keeps an arg with a space ("Thunderbolt Bridge")
 *     unambiguous;
 *   - exits 1 before its body when $MQVPN_FAKE_FAIL_SUBSTR is a non-empty
 *     substring of that line, or when $MQVPN_FAKE_FAIL_NTH equals the 1-based
 *     invocation count in $MQVPN_FAKE_COUNT_FILE (one counter for every
 *     script under one fake_cmd_env_t);
 *   - otherwise runs the caller-supplied body and exits 0.
 *
 * Tests set these variables with setenv() before the call under test; the
 * forked child inherits them.
 */
#ifndef MQVPN_TEST_FAKE_CMD_H
#define MQVPN_TEST_FAKE_CMD_H

#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>
#include <fcntl.h>
#include <sys/stat.h>

#define FAKE_CMD_PATH_MAX 512

typedef struct {
    char dir[FAKE_CMD_PATH_MAX];        /* mkdtemp'd scratch dir */
    char log_path[FAKE_CMD_PATH_MAX];   /* $MQVPN_FAKE_LOG */
    char count_path[FAKE_CMD_PATH_MAX]; /* $MQVPN_FAKE_COUNT_FILE */
} fake_cmd_env_t;

/* fopen(path, "w") with an explicit mode instead of the umask-dependent 0666. */
__attribute__((unused)) static FILE *
fake_fopen_w(const char *path, mode_t mode)
{
    int fd = open(path, O_WRONLY | O_CREAT | O_TRUNC, mode);
    if (fd < 0) return NULL;
    FILE *fp = fdopen(fd, "w");
    if (!fp) close(fd);
    return fp;
}

/* PATH before the first fake_cmd_env_init(), so repeated inits do not keep
 * prepending to it. */
static char fake_cmd_g_orig_path[8192];
static int fake_cmd_g_orig_path_saved = 0;

__attribute__((unused)) static void
fake_cmd_save_orig_path(void)
{
    if (fake_cmd_g_orig_path_saved) return;
    const char *p = getenv("PATH");
    snprintf(fake_cmd_g_orig_path, sizeof(fake_cmd_g_orig_path), "%s", p ? p : "");
    fake_cmd_g_orig_path_saved = 1;
}

/* Creates the scratch dir + control files and prepends the dir to PATH.
 * Returns 0 on success, -1 on failure (mkdtemp/fopen). */
__attribute__((unused)) static int
fake_cmd_env_init(fake_cmd_env_t *e)
{
    fake_cmd_save_orig_path();

    char tmpl[] = "/tmp/mqvpn_fakecmd_XXXXXX";
    char *dir = mkdtemp(tmpl);
    if (!dir) return -1;
    snprintf(e->dir, sizeof(e->dir), "%s", dir);
    snprintf(e->log_path, sizeof(e->log_path), "%s/log", e->dir);
    snprintf(e->count_path, sizeof(e->count_path), "%s/count", e->dir);

    FILE *fp = fake_fopen_w(e->log_path, 0600);
    if (fp) fclose(fp);
    fp = fake_fopen_w(e->count_path, 0600);
    if (fp) fclose(fp);

    setenv("MQVPN_FAKE_LOG", e->log_path, 1);
    setenv("MQVPN_FAKE_COUNT_FILE", e->count_path, 1);
    unsetenv("MQVPN_FAKE_FAIL_SUBSTR");
    unsetenv("MQVPN_FAKE_FAIL_NTH");

    char newpath[8192];
    snprintf(newpath, sizeof(newpath), "%s:%s", e->dir, fake_cmd_g_orig_path);
    setenv("PATH", newpath, 1);
    return 0;
}

/* Writes an executable fake script for `cmd` (e.g. "networksetup") into
 * e->dir. `body` is POSIX sh, appended after the shared logging +
 * fail-injection boilerplate; it sees the same "$1" "$2" ... positions as
 * the real command's argv[1], argv[2], ... . Returns 0 on success. */
__attribute__((unused)) static int
fake_cmd_install(fake_cmd_env_t *e, const char *cmd, const char *body)
{
    char path[FAKE_CMD_PATH_MAX];
    snprintf(path, sizeof(path), "%s/%s", e->dir, cmd);

    /* Created 0700, then made 0755 with fchmod on the open fd (no path race). */
    FILE *fp = fake_fopen_w(path, 0700);
    if (!fp) return -1;
    fprintf(
        fp,
        "#!/bin/sh\n"
        "line=\"%s\"\n"
        "for a in \"$@\"; do line=\"$line|$a\"; done\n"
        "echo \"$line\" >> \"$MQVPN_FAKE_LOG\"\n"
        "count=0\n"
        "[ -s \"$MQVPN_FAKE_COUNT_FILE\" ] && count=$(cat \"$MQVPN_FAKE_COUNT_FILE\")\n"
        "count=$((count+1))\n"
        "echo \"$count\" > \"$MQVPN_FAKE_COUNT_FILE\"\n"
        "if [ -n \"$MQVPN_FAKE_FAIL_SUBSTR\" ]; then\n"
        "  case \"$line\" in\n"
        "    *\"$MQVPN_FAKE_FAIL_SUBSTR\"*) exit 1 ;;\n"
        "  esac\n"
        "fi\n"
        "if [ -n \"$MQVPN_FAKE_FAIL_NTH\" ] && [ \"$count\" = \"$MQVPN_FAKE_FAIL_NTH\" "
        "]; "
        "then\n"
        "  exit 1\n"
        "fi\n"
        "%s\n"
        "exit 0\n",
        cmd, body);
    fchmod(fileno(fp), 0755);
    fclose(fp);
    return 0;
}

/* Truncates the log/count files and clears fail-injection vars between
 * scenarios; the installed scripts and PATH are left as-is. */
__attribute__((unused)) static void
fake_cmd_reset(fake_cmd_env_t *e)
{
    FILE *fp = fake_fopen_w(e->log_path, 0600);
    if (fp) fclose(fp);
    fp = fake_fopen_w(e->count_path, 0600);
    if (fp) fclose(fp);
    unsetenv("MQVPN_FAKE_FAIL_SUBSTR");
    unsetenv("MQVPN_FAKE_FAIL_NTH");
}

__attribute__((unused)) static void
fake_cmd_set_fail_substr(const char *substr)
{
    setenv("MQVPN_FAKE_FAIL_SUBSTR", substr, 1);
}

__attribute__((unused)) static void
fake_cmd_set_fail_nth(int n)
{
    char buf[16];
    snprintf(buf, sizeof(buf), "%d", n);
    setenv("MQVPN_FAKE_FAIL_NTH", buf, 1);
}

__attribute__((unused)) static void
fake_cmd_clear_fail(void)
{
    unsetenv("MQVPN_FAKE_FAIL_SUBSTR");
    unsetenv("MQVPN_FAKE_FAIL_NTH");
}

/* Reads the whole log file into buf (NUL-terminated). Returns the number
 * of bytes read, or -1 if the file couldn't be opened. */
__attribute__((unused)) static int
fake_cmd_read_log(fake_cmd_env_t *e, char *buf, size_t bufsize)
{
    FILE *fp = fopen(e->log_path, "r");
    if (!fp) return -1;
    size_t n = fread(buf, 1, bufsize - 1, fp);
    buf[n] = '\0';
    fclose(fp);
    return (int)n;
}

/* Checks that `needles[0..n)` appear in `log` in that order. Returns 0, or
 * prints the first missing needle (tagged `tag`) to stderr and returns -1. */
__attribute__((unused)) static int
fake_cmd_log_order(const char *log, const char *const *needles, int n, const char *tag)
{
    const char *pos = log;
    for (int i = 0; i < n; i++) {
        const char *found = strstr(pos, needles[i]);
        if (!found) {
            fprintf(stderr, "FAIL [%s]: missing or out-of-order needle #%d: '%s'\n", tag,
                    i, needles[i]);
            return -1;
        }
        pos = found + strlen(needles[i]);
    }
    return 0;
}

/* Writes `content` to e->dir/`name` (a file a fake script `cat`s) and returns
 * its path in `out_path`. Returns 0 on success. */
__attribute__((unused)) static int
fake_cmd_write_content_file(fake_cmd_env_t *e, const char *name, const char *content,
                            char *out_path, size_t out_path_len)
{
    snprintf(out_path, out_path_len, "%s/%s", e->dir, name);
    FILE *fp = fake_fopen_w(out_path, 0600);
    if (!fp) return -1;
    fputs(content, fp);
    fclose(fp);
    return 0;
}

/* Removes the scratch dir and everything in it (a handful of small script
 * and control files — a shallow `rm -rf` via system() is simplest here). */
__attribute__((unused)) static void
fake_cmd_env_cleanup(fake_cmd_env_t *e)
{
    char cmd[FAKE_CMD_PATH_MAX + 16];
    snprintf(cmd, sizeof(cmd), "rm -rf '%s'", e->dir);
    if (system(cmd) != 0) {
        /* Best-effort cleanup only; a leaked /tmp dir across test runs is
         * not worth failing the test suite over. */
    }
}

#endif /* MQVPN_TEST_FAKE_CMD_H */

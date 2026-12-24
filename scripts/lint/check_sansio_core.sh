#!/usr/bin/env bash
# SPDX-License-Identifier: Apache-2.0
# Copyright (c) 2026 mp0rta and mqvpn contributors
# scripts/lint/check_sansio_core.sh [build-dir]        (default build-dir: build)
#
# libmqvpn's core is sans-I/O: it never issues a socket syscall, never holds
# an fd or SOCKET, and never sees UDP_SEGMENT/UDP_GRO. Every send goes out
# through a transport ops table (include/libmqvpn.h, ABI 3); every receive is
# pushed in by the platform. This gate keeps it that way.
#
# What it enforces:
#
#  1. Core sources - the resolved mqvpn_lib source list CMake writes to
#     <build-dir>/mqvpn_lib_sources.txt (so the hybrid lane files count) -
#     must contain none of:
#       * sendto|sendmsg|sendmmsg|recvfrom|recvmsg|recvmmsg|
#         setsockopt|getsockopt|socket|close   immediately followed by `(`
#       * the bare token SOCKET, UDP_SEGMENT or UDP_GRO
#       * an #include of a bind header (udp_offload.h, bind/posix_offload.h,
#         mqvpn_bind_posix.h, mqvpn_bind_winsock.h) in either delimiter,
#         "..." or <...> - the core is bind-agnostic
#     Exclusions, only these two:
#       src/bind/*                the bundled transport implementations
#       src/hybrid/tcp_egress.c   the server egress lane owns its TCP sockets
#                                 (out of scope by design; see AGENTS.md)
#     A listed source that is missing, or an entry with a stray CR, fails.
#
#  2. Public header - include/libmqvpn.h must not contain the token SOCKET,
#     nor an `int fd` / `int tun_fd` parameter unless egress_fd_register,
#     egress_fd_unregister, mqvpn_server_on_egress_fd_ready (hybrid egress,
#     out of scope) or mqvpn_client_set_tun_active (a TUN fd the core
#     discards) is on that line or the two above (clang-format wraps them).
#
# The scanned tree is the one the build dir was configured from
# (CMAKE_HOME_DIRECTORY), falling back to the git toplevel, then the
# script's location. It is printed on every run.
#
# Limits:
#   * Comments match too, on purpose.
#   * Word boundaries, so XQC_SOCKET_EAGAIN, cb_write_socket( and
#     xqc_conn_close( do NOT match.
#   * A token gate: I/O through a macro or function pointer is invisible.
#   * Only the library target; CLI files such as
#     src/platform/posix/path_table.c and src/config.c are not core.
#   * Only the literal `int fd` / `int tun_fd`; `int *fd`, `int sock` or a
#     struct member is left to review.
#   * A new fd parameter within two lines of an allowed declaration passes.
#   * Scanning zero files or failing to read one is "cannot run", not a pass.
#
# Exit status: 0 clean, 1 violation(s) reported, 2 cannot run.
set -euo pipefail

HDR_FD_LOOKBACK=2

# grep whose read errors (status >= 2) are fatal instead of "no match", so an
# unreadable file never scores clean. Sets GREP_OUT; returns 0 on match, 1 on
# none.
GREP_OUT=
grep_checked() {
    local file=$1
    shift
    local st
    set +e
    GREP_OUT=$(grep "$@" -- "$file")
    st=$?
    set -e
    if [ "$st" -ge 2 ]; then
        echo "sansio-gate: cannot scan $file (grep exited $st) - refusing to report clean"
        exit 2
    fi
    return "$st"
}

BUILD_DIR=${1:-build}
LIST="$BUILD_DIR/mqvpn_lib_sources.txt"

# -f, then -r: a directory is not a list, and an unreadable one would exit 1
# under `set -e` instead of 2.
if [ ! -f "$LIST" ]; then
    echo "sansio-gate: source list not found: $LIST (cwd $PWD)"
    echo "sansio-gate: configure the build first, e.g. cmake -S . -B $BUILD_DIR"
    exit 2
fi
if [ ! -r "$LIST" ]; then
    echo "sansio-gate: source list not readable: $LIST"
    exit 2
fi

# Absolute before the cd below, so a relative <build-dir> still resolves.
list_dir=$(cd -- "$(dirname -- "$LIST")" && pwd -P) || {
    echo "sansio-gate: cannot resolve the directory of $LIST"
    exit 2
}
LIST="$list_dir/$(basename -- "$LIST")"

# The tree the list describes is the one CMake configured from, not the cwd.
CACHE="$list_dir/CMakeCache.txt"
REPO_ROOT=
root_from=
if [ -r "$CACHE" ]; then
    REPO_ROOT=$(sed -n 's/^CMAKE_HOME_DIRECTORY:INTERNAL=//p' "$CACHE" | tail -n 1)
    if [ -n "$REPO_ROOT" ]; then
        root_from="CMAKE_HOME_DIRECTORY in $CACHE"
    fi
fi
# Fallback 1: the caller's repository, checked so a git failure does not exit
# 128 or make the cwd the root.
if [ -z "$REPO_ROOT" ]; then
    REPO_ROOT=$(git rev-parse --show-toplevel 2>/dev/null || true)
    if [ -n "$REPO_ROOT" ]; then
        root_from="git rev-parse --show-toplevel"
    fi
fi
# Fallback 2: scripts/lint/ -> repo root, for an invocation by absolute path
# from outside any checkout.
if [ -z "$REPO_ROOT" ]; then
    REPO_ROOT=$(dirname -- "$(dirname -- "$(dirname -- "$0")")")
    root_from="the location of $0"
fi
REPO_ROOT=$(cd -- "$REPO_ROOT" && pwd -P) || {
    echo "sansio-gate: cannot enter the repository root (from $root_from)"
    exit 2
}
cd "$REPO_ROOT"

HDR=include/libmqvpn.h

# Validate the root before scanning, so a wrong one is one clear line rather
# than a listed-source-missing report per core file.
if [ ! -f "$HDR" ]; then
    echo "sansio-gate: $REPO_ROOT does not look like an mqvpn checkout ($HDR missing)"
    echo "sansio-gate: root came from $root_from"
    exit 2
fi

echo "sansio-gate: scanning $REPO_ROOT (root from $root_from)"
echo "sansio-gate: source list $LIST"

PATTERNS='\b(sendto|sendmsg|sendmmsg|recvfrom|recvmsg|recvmmsg|setsockopt|getsockopt|socket|close)\(|\bSOCKET\b|\bUDP_SEGMENT\b|\bUDP_GRO\b|#[[:space:]]*include[[:space:]]*["<](udp_offload|bind/posix_offload|mqvpn_bind_posix|mqvpn_bind_winsock)\.h[">]'
HDR_FD_ALLOW='egress_fd_register|egress_fd_unregister|mqvpn_server_on_egress_fd_ready|mqvpn_client_set_tun_active'

rc=0
checked=0
excluded=0

# `|| [ -n "$src" ]`: also scan a last line without a trailing newline.
while IFS= read -r src || [ -n "$src" ]; do
    [ -n "$src" ] || continue
    case "$src" in
        *$'\r')
            echo "sansio-gate: stray CR at the end of a list entry (CRLF list?): '${src%$'\r'}'"
            echo "    from $LIST"
            rc=1
            continue
            ;;
    esac
    case "$src" in
        /*) abs=$src ;;
        *) abs="$REPO_ROOT/$src" ;;
    esac
    # Fall back to the unresolved path when realpath is absent or the entry
    # does not exist; the existence check below then reports it.
    abs=$(realpath -- "$abs" 2>/dev/null || printf '%s' "$abs")
    rel=${abs#"$REPO_ROOT"/}
    # Both spellings of every exclusion: `rel` is repo-relative when the
    # strip above succeeded, and still absolute when it could not.
    case "$rel" in
        src/bind/* | */src/bind/* | src/hybrid/tcp_egress.c | */src/hybrid/tcp_egress.c)
            excluded=$((excluded + 1))
            continue
            ;;
    esac
    if [ ! -f "$abs" ]; then
        echo "sansio-gate: listed source is missing: $rel"
        echo "    listed in $LIST as: '$src'"
        rc=1
        continue
    fi
    checked=$((checked + 1))
    if grep_checked "$abs" -nE "$PATTERNS"; then
        echo "sansio-gate: forbidden socket I/O in core file $rel:"
        printf '%s\n' "$GREP_OUT" | sed 's/^/    /'
        rc=1
    fi
done < "$LIST"

# A gate that scanned nothing must not report success.
if [ "$checked" -eq 0 ]; then
    echo "sansio-gate: no core files were scanned - $LIST holds $(wc -l <"$LIST") line(s),"
    echo "sansio-gate: all of them excluded, missing or malformed; re-configure $BUILD_DIR"
    exit 2
fi

if grep_checked "$HDR" -nE '\bSOCKET\b'; then
    echo "sansio-gate: SOCKET token in $HDR:"
    printf '%s\n' "$GREP_OUT" | sed 's/^/    /'
    rc=1
fi

fd_matches=
if grep_checked "$HDR" -nE '\bint (fd|tun_fd)\b'; then
    fd_matches=$GREP_OUT
fi
if [ -n "$fd_matches" ]; then
    # A window per hit: a wrapped declaration's name can sit up to
    # HDR_FD_LOOKBACK lines above its parameter.
    while IFS= read -r m; do
        ln=${m%%:*}
        start=$((ln > HDR_FD_LOOKBACK ? ln - HDR_FD_LOOKBACK : 1))
        window=$(awk -v a="$start" -v b="$ln" 'NR >= a && NR <= b {printf "%d:%s\n", NR, $0}' "$HDR")
        if [ -z "$window" ]; then
            echo "sansio-gate: cannot read lines $start-$ln of $HDR - refusing to report"
            exit 2
        fi
        if [[ ! $window =~ $HDR_FD_ALLOW ]]; then
            echo "sansio-gate: unexpected fd parameter in $HDR:"
            printf '%s\n' "$window" | sed 's/^/    /'
            echo "    none of these appears in the ${HDR_FD_LOOKBACK}-line window above it:"
            echo "    $HDR_FD_ALLOW"
            rc=1
        fi
    done <<<"$fd_matches"
fi

if [ "$rc" -eq 0 ]; then
    echo "sansio-gate: OK ($checked core files checked, $excluded excluded)"
else
    echo "sansio-gate: FAILED ($checked core files checked, $excluded excluded)"
    echo "sansio-gate: see the report(s) above - the core reaches the network"
    echo "sansio-gate: only through the ABI 3 transport ops, never directly"
fi
exit "$rc"

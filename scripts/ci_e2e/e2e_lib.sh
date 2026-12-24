#!/bin/bash
# SPDX-License-Identifier: Apache-2.0
# Copyright (c) 2026 mp0rta and mqvpn contributors
#
# e2e_lib.sh — shared helpers for the netns e2e drivers. Sourced (not
# executed): `source "$(dirname "$0")/e2e_lib.sh"` — same idiom as
# sanitizer_check.sh.
#
# Not used by run_dellink_test.sh (case-insensitive -qiE grep) or
# tests/test_e2e_*.sh (40s default timeout); fold them in only by keeping
# those semantics.

# wait_for_log <log_file> <extended-regex> [timeout_sec=15]
# Polls once per second until the pattern appears anywhere in the file.
# Returns 0 on match, 1 on timeout.
wait_for_log() {
    local log_file="$1" pattern="$2" timeout="${3:-15}"
    local elapsed=0
    while [ "$elapsed" -lt "$timeout" ]; do
        if grep -qE "$pattern" "$log_file" 2>/dev/null; then
            return 0
        fi
        sleep 1
        elapsed=$((elapsed + 1))
    done
    return 1
}

# wait_for_log_after <log_file> <extended-regex> <start_line> [timeout_sec=15]
# Like wait_for_log, but only matches lines after <start_line>, to see an
# event recur after a marker rather than re-matching the first one.
# `tail | grep -q` is safe only because no consumer sets pipefail: under it,
# an early-exiting grep can SIGPIPE the writer and turn a match into a
# timeout. Rework the pipe before a pipefail script sources this.
wait_for_log_after() {
    local log_file="$1" pattern="$2" start_line="$3" timeout="${4:-15}"
    local elapsed=0
    while [ "$elapsed" -lt "$timeout" ]; do
        if tail -n "+$((start_line + 1))" "$log_file" 2>/dev/null \
                | grep -qE "$pattern"; then
            return 0
        fi
        sleep 1
        elapsed=$((elapsed + 1))
    done
    return 1
}

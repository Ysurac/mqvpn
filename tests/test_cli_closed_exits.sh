#!/bin/bash
# SPDX-License-Identifier: Apache-2.0
# Copyright (c) 2026 mp0rta and mqvpn contributors
#
# test_cli_closed_exits.sh — a client that reaches CLOSED by itself must exit.
#
# An unrequested CLOSED means the library will not retry (--no-reconnect here;
# a rejected certificate does the same). The client must exit non-zero and say
# why, so a supervisor (systemd, the desktop GUI) sees the failure.
#
# No root, server or TUN needed: --no-reconnect plus a server address nothing
# answers on makes cb_h3_conn_close take its no-retry branch.
#
# Usage: test_cli_closed_exits.sh [path-to-mqvpn-binary]

set -u

MQVPN="${1:-${MQVPN:-./mqvpn}}"
# Any loopback UDP port without a QUIC server. If one answers, the test fails
# below and says so.
PORT="${MQVPN_TEST_DEAD_PORT:-39547}"
EXIT_WAIT=40 # seconds to wait for the failed handshake and the exit

if [ ! -x "$MQVPN" ]; then
    echo "FAIL: mqvpn binary not found or not executable: $MQVPN" >&2
    exit 1
fi

WORK_DIR="$(mktemp -d)"
LOG="${WORK_DIR}/client.log"
PID=""

cleanup() {
    if [ -n "$PID" ] && kill -0 "$PID" 2>/dev/null; then
        kill -KILL "$PID" 2>/dev/null || true
        wait "$PID" 2>/dev/null || true
    fi
    rm -rf "$WORK_DIR"
}
trap cleanup EXIT

"$MQVPN" --mode client --server "127.0.0.1:${PORT}" --insecure --no-reconnect \
    --log-level info >"$LOG" 2>&1 &
PID=$!

for _ in $(seq 1 $((EXIT_WAIT * 2))); do
    sleep 0.5
    kill -0 "$PID" 2>/dev/null || break
done

if kill -0 "$PID" 2>/dev/null; then
    if grep -qE '\[INF\] state: .* CLOSED$' "$LOG"; then
        echo "FAIL: client reached CLOSED but is still running" >&2
    else
        echo "FAIL: client never reached CLOSED within ${EXIT_WAIT}s" >&2
        echo "       (is something answering UDP ${PORT}? set MQVPN_TEST_DEAD_PORT)" >&2
    fi
    tail -20 "$LOG" >&2
    exit 1
fi

wait "$PID" 2>/dev/null
status=$?
PID=""

# Sanitizers also exit 1, and their report comes after the "exiting" line, so
# look for the reports themselves (as run_setup_abort_exit_test.sh does).
SAN_RE='ERROR: (Address|Leak|Memory|Thread)Sanitizer|runtime error:|SUMMARY: (Address|Leak|Memory|Thread|Undefined)'
if grep -qE "$SAN_RE" "$LOG"; then
    echo "FAIL: sanitizer diagnostic on the exit path (status ${status})" >&2
    grep -nE "$SAN_RE" "$LOG" | head -5 >&2
    tail -40 "$LOG" >&2
    exit 1
fi
if ! grep -q 'exiting: connection closed' "$LOG"; then
    echo "FAIL: client exited (status ${status}) without 'exiting: connection closed'" >&2
    tail -20 "$LOG" >&2
    exit 1
fi
if [ "$status" -ne 1 ]; then
    echo "FAIL: client exited with status ${status} at CLOSED, want 1" >&2
    tail -20 "$LOG" >&2
    exit 1
fi

echo "PASS: client exited by itself at CLOSED (exit ${status})"
exit 0

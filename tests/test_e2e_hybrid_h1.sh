#!/bin/bash
# SPDX-License-Identifier: Apache-2.0
# Copyright (c) 2026 mp0rta and mqvpn contributors
#
# test_e2e_hybrid_h1.sh — Netns e2e test for the hybrid ingress classifier
# and the client's "lanes tcp/dgram/raw=" [STATUS] counters. Each phase uses
# a fresh server+client, ping, and a byte-compared TCP transfer.
#   Phase 1 (Tcp=stream): tcp == 0, raw nonzero. The probe targets the
#     tunnel subnet, which the classifier keeps on RAW (client_tunnel_subnet)
#     because the server's egress ACL denies that subnet. The TCP lane
#     itself is covered by test_e2e_hybrid_h2.sh Test 1.
#   Phase 2 (Tcp=raw): raw nonzero.
#   Phase 3 (Enabled=false, the default): lanes read exactly 0/0/0.
#
# [STATUS] prints every 30s (STATUS_INTERVAL_SEC) and may print 0 before
# the traffic runs, so phases 1-2 wait 40s for a nonzero field. Counters
# are cumulative.
# [Hybrid] has no CLI flag, so it goes in a small --config INI.
#
# Requires: root, netns support, netcat-openbsd.
# Usage:    sudo ./test_e2e_hybrid_h1.sh [mqvpn-binary]

set -eu

SCRIPT_DIR="$(cd "$(dirname "$0")" && pwd)"
# Default to build-debug; the harness default ../build/mqvpn may be a stale
# binary. $1 / $MQVPN override.
MQVPN="${MQVPN:-${SCRIPT_DIR}/../build-debug/mqvpn}"
# shellcheck source=../benchmarks/bench_env_setup.sh
source "${SCRIPT_DIR}/../benchmarks/bench_env_setup.sh"

MQVPN="${1:-${MQVPN}}"
N_PATHS=1
CTRL_PORT=9095
INNER_TCP_PORT=5401   # inner TCP listener port (server netns, tunnel IP)

CLIENT_LOG_P1="$(mktemp)"
SERVER_LOG_P1="$(mktemp)"
CLIENT_LOG_P2="$(mktemp)"
SERVER_LOG_P2="$(mktemp)"
CLIENT_LOG_P3="$(mktemp)"
SERVER_LOG_P3="$(mktemp)"
INI_P1="$(mktemp --suffix=.ini)"
INI_P2="$(mktemp --suffix=.ini)"
INI_P3="$(mktemp --suffix=.ini)"
SENT_FILE="$(mktemp)"
RECV_FILE="$(mktemp)"

trap 'bench_cleanup; rm -f "$CLIENT_LOG_P1" "$SERVER_LOG_P1" "$CLIENT_LOG_P2" \
    "$SERVER_LOG_P2" "$CLIENT_LOG_P3" "$SERVER_LOG_P3" \
    "$INI_P1" "$INI_P2" "$INI_P3" "$SENT_FILE" "$RECV_FILE"' EXIT

fail=0

echo "[hybrid-h1] N=$N_PATHS binary=$MQVPN inner-tcp-port=$INNER_TCP_PORT"
bench_check_test_deps nc

# ── Phase INIs ──
cat >"$INI_P1" <<EOF
[Hybrid]
Enabled = true
Tcp = stream
EOF

cat >"$INI_P2" <<EOF
[Hybrid]
Enabled = true
Tcp = raw
EOF

cat >"$INI_P3" <<EOF
[Hybrid]
Enabled = false
EOF

# ── Topology: single path, no netem ──
bench_setup_netns_n "$N_PATHS"
bench_add_server_host_routes "$N_PATHS"

# $1 = log file, $2 = grep -E pattern, $3 = timeout seconds (default 40).
wait_for_log() {
    local logfile="$1"
    local pattern="$2"
    local timeout="${3:-40}"
    local elapsed=0
    while [ "$elapsed" -lt "$timeout" ]; do
        if grep -qE "$pattern" "$logfile" 2>/dev/null; then
            return 0
        fi
        sleep 1
        elapsed=$((elapsed + 1))
    done
    return 1
}

# Start server + client. $1 = INI path, $2 = server log, $3 = client log
hybrid_run() {
    local ini="$1" slog="$2" clog="$3"
    bench_start_vpn_server "--control-port ${CTRL_PORT} --config ${ini}" "$slog"

    local paths_arg=""
    local i
    for (( i=0; i<N_PATHS; i++ )); do
        paths_arg="${paths_arg} --path $(bench_path_veth_client "$i")"
    done
    bench_start_vpn_client "${paths_arg} --config ${ini}" "$clog"

    bench_wait_tunnel 25
}

# Ping plus a 64KB TCP transfer to the tunnel IP. The received bytes are
# compared, since nc exits 0 even when nothing was delivered.
run_inner_traffic() {
    if ! ip netns exec "$NS_CLIENT" ping -c 5 -i 0.2 -W 2 "$TUNNEL_SERVER_IP" \
            >/dev/null 2>&1; then
        echo "  (tunnel ping failed)" >&2
        return 1
    fi

    head -c 65536 /dev/urandom >"$SENT_FILE"
    ip netns exec "$NS_SERVER" timeout 20 nc -l "$INNER_TCP_PORT" \
        >"$RECV_FILE" 2>/dev/null &
    local lpid=$!
    sleep 1
    if ! ip netns exec "$NS_CLIENT" timeout 15 nc -N "$TUNNEL_SERVER_IP" \
            "$INNER_TCP_PORT" <"$SENT_FILE" >/dev/null 2>&1; then
        echo "  (inner TCP transfer failed)" >&2
        kill "$lpid" 2>/dev/null || true
        wait "$lpid" 2>/dev/null || true
        return 1
    fi
    wait "$lpid" 2>/dev/null || true

    if ! cmp -s "$SENT_FILE" "$RECV_FILE"; then
        echo "  (byte mismatch: sent $(wc -c <"$SENT_FILE") bytes, received $(wc -c <"$RECV_FILE") bytes)" >&2
        return 1
    fi
    return 0
}

# Parse the last client "lanes tcp/dgram/raw=<t>/<d>/<r>" into LANE_TCP /
# LANE_DGRAM / LANE_RAW. Returns 1 if there is none.
LANE_TCP=0; LANE_DGRAM=0; LANE_RAW=0
parse_lanes() {
    local clog="$1"
    local counts
    counts="$(grep -oE 'lanes tcp/dgram/raw=[0-9]+/[0-9]+/[0-9]+' "$clog" \
        | tail -1 | cut -d= -f2)"
    [ -n "$counts" ] || return 1
    LANE_TCP="${counts%%/*}"
    LANE_RAW="${counts##*/}"
    LANE_DGRAM="${counts#*/}"; LANE_DGRAM="${LANE_DGRAM%%/*}"
    return 0
}

# ─── Phase 1: Enabled=true / Tcp=stream ────────────────────────────────────
echo ""
echo "=== Phase 1: hybrid ON, Tcp=stream (tunnel-subnet TCP stays RAW) ==="
hybrid_run "$INI_P1" "$SERVER_LOG_P1" "$CLIENT_LOG_P1"

if run_inner_traffic; then
    echo "PASS: inner traffic byte-identical with hybrid ON / Tcp=stream"
else
    echo "FAIL: inner traffic failed with hybrid ON / Tcp=stream"
    fail=1
fi

# Wait for a nonzero raw field (see the header); tcp must stay 0.
if wait_for_log "$CLIENT_LOG_P1" \
        'lanes tcp/dgram/raw=[0-9]+/[0-9]+/[1-9][0-9]*' 40; then
    parse_lanes "$CLIENT_LOG_P1" || true
    echo "PASS: [STATUS] reports nonzero raw lane (tcp=$LANE_TCP dgram=$LANE_DGRAM raw=$LANE_RAW)"
    if [ "$LANE_TCP" -eq 0 ]; then
        echo "PASS: tcp lane == 0 (tunnel-subnet TCP excluded from the lane)"
    else
        echo "FAIL: tcp lane nonzero for tunnel-subnet-only TCP (tcp=$LANE_TCP)"
        fail=1
    fi
else
    echo "FAIL: no [STATUS] line with nonzero raw lane within 40s"
    parse_lanes "$CLIENT_LOG_P1" \
        && echo "      last lanes line: tcp=$LANE_TCP dgram=$LANE_DGRAM raw=$LANE_RAW" \
        || echo "      (no lanes line at all)"
    fail=1
fi

bench_stop_vpn

# ─── Phase 2: Enabled=true / Tcp=raw ───────────────────────────────────────
echo ""
echo "=== Phase 2: hybrid ON, Tcp=raw (TCP counts as raw) ==="
hybrid_run "$INI_P2" "$SERVER_LOG_P2" "$CLIENT_LOG_P2"

if run_inner_traffic; then
    echo "PASS: traffic works with hybrid ON / Tcp=raw"
else
    echo "FAIL: traffic failed with hybrid ON / Tcp=raw"
    fail=1
fi

# Nonzero raw field; tcp is not asserted.
if wait_for_log "$CLIENT_LOG_P2" \
        'lanes tcp/dgram/raw=[0-9]+/[0-9]+/[1-9][0-9]*' 40; then
    parse_lanes "$CLIENT_LOG_P2" || true
    echo "PASS: [STATUS] reports nonzero raw lane (tcp=$LANE_TCP dgram=$LANE_DGRAM raw=$LANE_RAW)"
else
    echo "FAIL: no [STATUS] line with nonzero raw lane within 40s"
    parse_lanes "$CLIENT_LOG_P2" \
        && echo "      last lanes line: tcp=$LANE_TCP dgram=$LANE_DGRAM raw=$LANE_RAW" \
        || echo "      (no lanes line at all)"
    fail=1
fi

bench_stop_vpn

# ─── Phase 3: Enabled=false (default no-op) ────────────────────────────────
echo ""
echo "=== Phase 3: hybrid OFF (counters must stay 0/0/0) ==="
hybrid_run "$INI_P3" "$SERVER_LOG_P3" "$CLIENT_LOG_P3"

if run_inner_traffic; then
    echo "PASS: traffic works with hybrid OFF"
else
    echo "FAIL: traffic failed with hybrid OFF"
    fail=1
fi

# Wait for any lanes line, then require every one to read 0/0/0.
if wait_for_log "$CLIENT_LOG_P3" 'lanes tcp/dgram/raw=' 40; then
    nonzero="$(grep -E 'lanes tcp/dgram/raw=' "$CLIENT_LOG_P3" \
        | grep -vE 'lanes tcp/dgram/raw=0/0/0' || true)"
    if [ -z "$nonzero" ]; then
        echo "PASS: all [STATUS] lanes lines read 0/0/0 with hybrid disabled"
    else
        echo "FAIL: nonzero lane counters despite Enabled=false:"
        echo "$nonzero" | sed 's/^/      /'
        fail=1
    fi
else
    echo "FAIL: no [STATUS] lanes line within 40s with hybrid OFF"
    fail=1
fi

# ─── Verdict ───────────────────────────────────────────────────────────────
echo ""
if [ "$fail" -ne 0 ]; then
    echo "RESULT: FAIL"
    echo "--- Client log P1 (last 20) ---"; tail -20 "$CLIENT_LOG_P1"
    echo "--- Client log P2 (last 20) ---"; tail -20 "$CLIENT_LOG_P2"
    echo "--- Client log P3 (last 20) ---"; tail -20 "$CLIENT_LOG_P3"
    echo "--- Server log P1 (last 10) ---"; tail -10 "$SERVER_LOG_P1"
    exit 1
fi
echo "RESULT: PASS"
exit 0

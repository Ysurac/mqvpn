#!/bin/bash
# SPDX-License-Identifier: Apache-2.0
# Copyright (c) 2026 mp0rta and mqvpn contributors
#
# test_e2e_hybrid_mixed.sh — Netns e2e test for the build-gate split
# LANE=ON / EGRESS=OFF (MQVPN_HYBRID_TCP_LANE_BUILD vs
# MQVPN_HYBRID_TCP_EGRESS_BUILD): a lane-capable client against an
# egress-less server.
#   Phase 1 (Tcp=stream): the server answers connect-tcp with 501
#     (svr_masque_send_501, its only responder in this build); the client
#     RSTs that one flow (mqvpn_tcp_lane_on_stream_rejected), stays up, and
#     the tunnel still carries ping and RAW TCP. Server get_stats reports
#     tcp_flows_total and tcp_flows_rejected as 0.
#   Phase 2 (Tcp=raw): external TCP still works; RAW never uses lane/egress.
#
# The client never logs the HTTP status, so "501, not 503" is pinned by the
# build instead: with egress compiled out, svr_tcp_egress_on_request (the
# only 503 source and the only code that bumps these counters) does not
# exist. Both counters at 0 therefore mean no egress code ran.
# The symbol-absence check belongs in the build-gate CI job; this script
# stays behavioural.
#
# Requires: root, netns support, netcat-openbsd, jq, ss.
# Usage:    sudo ./test_e2e_hybrid_mixed.sh [mqvpn-binary]

set -eu

SCRIPT_DIR="$(cd "$(dirname "$0")" && pwd)"
# Default to the LANE=ON/EGRESS=OFF build tree (build-egoff); the harness
# default ../build/mqvpn may be a stale binary. $1 / $MQVPN override.
MQVPN="${MQVPN:-${SCRIPT_DIR}/../build-egoff/mqvpn}"
# shellcheck source=../benchmarks/bench_env_setup.sh
source "${SCRIPT_DIR}/../benchmarks/bench_env_setup.sh"

MQVPN="${1:-${MQVPN}}"
N_PATHS=1
# Distinct from h1 (9095), h2 (9096) and the benchmarks' 9097.
CTRL_PORT=9098

# /32 loopback alias in NS_SERVER; see HTTP_TARGET_IP in
# test_e2e_hybrid_h2.sh for why this address.
EXTERNAL_TARGET_IP="10.222.0.1"
EXTERNAL_TARGET_PORT=8090

INNER_TCP_PORT=5403   # distinct from h1's 5401 and h2's 5402

CLIENT_LOG_P1="$(mktemp)"
SERVER_LOG_P1="$(mktemp)"
CLIENT_LOG_P2="$(mktemp)"
SERVER_LOG_P2="$(mktemp)"
INI_P1="$(mktemp --suffix=.ini)"
INI_P2="$(mktemp --suffix=.ini)"
SENT_FILE="$(mktemp)"
RECV_FILE="$(mktemp)"

# Only the /32 alias persists; the listeners are one-shot.
cleanup_external_target() {
    ip netns exec "$NS_SERVER" ip addr del "${EXTERNAL_TARGET_IP}/32" dev lo 2>/dev/null || true
}

trap 'cleanup_external_target; bench_cleanup; rm -f "$CLIENT_LOG_P1" "$SERVER_LOG_P1" \
    "$CLIENT_LOG_P2" "$SERVER_LOG_P2" "$INI_P1" "$INI_P2" "$SENT_FILE" "$RECV_FILE"' EXIT

fail=0

echo "[hybrid-mixed] N=$N_PATHS binary=$MQVPN inner-tcp-port=$INNER_TCP_PORT external-target=${EXTERNAL_TARGET_IP}:${EXTERNAL_TARGET_PORT}"
bench_check_test_deps nc jq ss

# ── Phase INIs. EgressAllow is inert on this server but kept so the same
#    INI works against a LANE=ON/EGRESS=ON binary, where the default deny
#    (DEFAULT_DENY_V4) would otherwise 403 the target.
cat >"$INI_P1" <<EOF
[Hybrid]
Enabled = true
Tcp = stream
EgressAllow = 10.222.0.0/24
EOF

cat >"$INI_P2" <<EOF
[Hybrid]
Enabled = true
Tcp = raw
EgressAllow = 10.222.0.0/24
EOF

# ── Topology: single path, no netem. ──
bench_setup_netns_n "$N_PATHS"
bench_add_server_host_routes "$N_PATHS"

# No long-lived listener on the target: the one-shot `nc -l` in
# run_external_byte_identical_transfer is the only one (a second listener
# would hit EADDRINUSE).
ip netns exec "$NS_SERVER" ip addr add "${EXTERNAL_TARGET_IP}/32" dev lo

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

# Wait up to ~10s for listener $3 to be alive and bound on port $2 in netns
# $1. A missing listener would let Phase 1's "transfer failed" pass for the
# wrong reason, so failure aborts the run as a harness error.
wait_listener_ready() {
    local ns="$1" port="$2" lpid="$3"
    local i
    for (( i=0; i<20; i++ )); do
        if ! kill -0 "$lpid" 2>/dev/null; then
            break
        fi
        if ip netns exec "$ns" ss -ltn 2>/dev/null | grep -q ":${port} "; then
            # If $lpid died, the bound socket is someone else's.
            kill -0 "$lpid" 2>/dev/null || break
            return 0
        fi
        sleep 0.5
    done
    echo "ERROR: test listener (pid $lpid) failed to start on port ${port} in ${ns} — environment, not product" >&2
    exit 1
}

# Start server + client with INI $1, logs $2 (server) and $3 (client).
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

# Parse the last client "lanes tcp/dgram/raw=<t>/<d>/<r>".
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

# Parse the last client "flows act/tot/rej=<a>/<t>/<r>".
FLOWS_ACT=0; FLOWS_TOT=0; FLOWS_REJ=0
parse_flows() {
    local clog="$1"
    local counts
    counts="$(grep -oE 'flows act/tot/rej=[0-9]+/[0-9]+/[0-9]+' "$clog" \
        | tail -1 | cut -d= -f2)"
    [ -n "$counts" ] || return 1
    FLOWS_ACT="${counts%%/*}"
    FLOWS_REJ="${counts##*/}"
    FLOWS_TOT="${counts#*/}"; FLOWS_TOT="${FLOWS_TOT%%/*}"
    return 0
}

# Byte-identical TCP transfer to $TUNNEL_SERVER_IP through the CONNECT-IP
# tunnel. $1 = sent file, $2 = recv file.
run_tunnel_byte_identical_transfer() {
    local sent="$1" recv="$2"
    head -c 65536 /dev/urandom >"$sent"

    ip netns exec "$NS_SERVER" timeout 20 nc -l "$INNER_TCP_PORT" \
        >"$recv" 2>/dev/null &
    local lpid=$!
    wait_listener_ready "$NS_SERVER" "$INNER_TCP_PORT" "$lpid"
    if ! ip netns exec "$NS_CLIENT" timeout 15 nc -N "$TUNNEL_SERVER_IP" \
            "$INNER_TCP_PORT" <"$sent" >/dev/null 2>&1; then
        echo "  (inner TCP transfer failed)" >&2
        kill "$lpid" 2>/dev/null || true
        wait "$lpid" 2>/dev/null || true
        return 1
    fi
    wait "$lpid" 2>/dev/null || true

    if ! cmp -s "$sent" "$recv"; then
        echo "  (byte mismatch: sent $(wc -c <"$sent") bytes, received $(wc -c <"$recv") bytes)" >&2
        return 1
    fi
    return 0
}

# Byte-identical TCP transfer to the external target. $1 = sent file, which
# the caller fills (empty files would `cmp` equal); $2 = recv file.
run_external_byte_identical_transfer() {
    local sent="$1" recv="$2"
    [ -s "$sent" ] || { echo "ERROR: empty sent-payload file — harness bug" >&2; exit 1; }

    ip netns exec "$NS_SERVER" timeout 20 nc -l "$EXTERNAL_TARGET_IP" "$EXTERNAL_TARGET_PORT" \
        >"$recv" 2>/dev/null &
    local lpid=$!
    wait_listener_ready "$NS_SERVER" "$EXTERNAL_TARGET_PORT" "$lpid"
    if ! ip netns exec "$NS_CLIENT" timeout 15 nc -N "$EXTERNAL_TARGET_IP" \
            "$EXTERNAL_TARGET_PORT" <"$sent" >/dev/null 2>&1; then
        echo "  (external TCP transfer failed)" >&2
        kill "$lpid" 2>/dev/null || true
        wait "$lpid" 2>/dev/null || true
        return 1
    fi
    wait "$lpid" 2>/dev/null || true

    if ! cmp -s "$sent" "$recv"; then
        echo "  (byte mismatch: sent $(wc -c <"$sent") bytes, received $(wc -c <"$recv") bytes)" >&2
        return 1
    fi
    return 0
}

# ─── Phase 1: Enabled=true / Tcp=stream against an egress-less server ─────
echo ""
echo "=== Phase 1: LANE=ON client, EGRESS=OFF server, Tcp=stream (expect 501 + inner RST) ==="
hybrid_run "$INI_P1" "$SERVER_LOG_P1" "$CLIENT_LOG_P1"

# 1) The transfer must fail: a non-2xx reply makes cli_connect_tcp_on_headers
#    reject the flow before any payload crosses. Judged by byte compare, not
#    nc's exit code.
head -c 65536 /dev/urandom >"$SENT_FILE"
if run_external_byte_identical_transfer "$SENT_FILE" "$RECV_FILE"; then
    echo "FAIL: external TCP transfer unexpectedly succeeded byte-identical (egress-less server should 501-reject)"
    fail=1
else
    recv_bytes="$(wc -c <"$RECV_FILE" 2>/dev/null || echo 0)"
    sent_bytes="$(wc -c <"$SENT_FILE")"
    if [ "$recv_bytes" != "$sent_bytes" ]; then
        echo "PASS: external TCP transfer failed as expected (sent ${sent_bytes} bytes, received ${recv_bytes} bytes)"
    else
        echo "FAIL: byte counts matched despite a reported transfer failure — inconclusive rejection"
        fail=1
    fi
fi

# 2) The [STATUS] tcp lane count must be nonzero: tun_decide_lane counts the
#    packet when it is handed to lwIP, before the rejection is known.
#    [STATUS] prints every 30s (STATUS_INTERVAL_SEC), so wait 40s.
if wait_for_log "$CLIENT_LOG_P1" 'lanes tcp/dgram/raw=[1-9][0-9]*/' 40; then
    parse_lanes "$CLIENT_LOG_P1" || true
    echo "PASS: [STATUS] reports nonzero tcp lane despite the rejection (tcp=$LANE_TCP dgram=$LANE_DGRAM raw=$LANE_RAW)"
else
    echo "FAIL: no [STATUS] line with nonzero tcp lane within 40s"
    parse_lanes "$CLIENT_LOG_P1" \
        && echo "      last lanes line: tcp=$LANE_TCP dgram=$LANE_DGRAM raw=$LANE_RAW" \
        || echo "      (no lanes line at all)"
    fail=1
fi

# 3) [STATUS] flows tot must be >= 1: mqvpn_tcp_lane_on_syn counts the flow
#    at creation, before the 501 arrives.
if wait_for_log "$CLIENT_LOG_P1" 'flows act/tot/rej=[0-9]+/[1-9][0-9]*/' 40; then
    parse_flows "$CLIENT_LOG_P1" || true
    echo "PASS: [STATUS] reports nonzero tcp_flows_total (act=$FLOWS_ACT tot=$FLOWS_TOT rej=$FLOWS_REJ)"
else
    echo "FAIL: no [STATUS] line with nonzero tcp_flows_total within 40s"
    parse_flows "$CLIENT_LOG_P1" \
        && echo "      last flows line: act=$FLOWS_ACT tot=$FLOWS_TOT rej=$FLOWS_REJ" \
        || echo "      (no flows line at all)"
    fail=1
fi

# 4) The client must still be alive: the rejection tears down one flow
#    (tcp_lane_teardown_flow), not the connection.
if [ -n "$_BENCH_CLIENT_PID" ] && kill -0 "$_BENCH_CLIENT_PID" 2>/dev/null; then
    echo "PASS: client process still alive after the connect-tcp rejection"
else
    echo "FAIL: client process is not alive after the connect-tcp rejection"
    fail=1
fi

# 5)+6) Both server counters must read exactly 0 (see the header). `// -1`
#    makes a missing key fail distinctly from a zero value.
stats_json_p1="$(bench_query_control "$CTRL_PORT" get_stats)"
srv_tot_p1="$(echo "$stats_json_p1" | jq -r '.tcp_flows_total // -1' 2>/dev/null || echo -1)"
if [ "$srv_tot_p1" = "0" ]; then
    echo "PASS: server get_stats reports tcp_flows_total=0 (egress module absent)"
elif [ "$srv_tot_p1" = "-1" ]; then
    echo "FAIL: server get_stats is missing the tcp_flows_total key entirely (contract violation)"
    echo "      raw response: $stats_json_p1"
    fail=1
else
    echo "FAIL: server get_stats reports tcp_flows_total=$srv_tot_p1 (expected 0)"
    echo "      raw response: $stats_json_p1"
    fail=1
fi

srv_rej_p1="$(echo "$stats_json_p1" | jq -r '.tcp_flows_rejected // -1' 2>/dev/null || echo -1)"
if [ "$srv_rej_p1" = "0" ]; then
    echo "PASS: server get_stats reports tcp_flows_rejected=0 (503-cap path unreachable in this binary)"
elif [ "$srv_rej_p1" = "-1" ]; then
    echo "FAIL: server get_stats is missing the tcp_flows_rejected key entirely (contract violation)"
    echo "      raw response: $stats_json_p1"
    fail=1
else
    echo "FAIL: server get_stats reports tcp_flows_rejected=$srv_rej_p1 (expected 0)"
    echo "      raw response: $stats_json_p1"
    fail=1
fi

# 7) The tunnel is still healthy after the rejection. Probe $TUNNEL_SERVER_IP:
#    the classifier keeps tunnel-subnet TCP on RAW (client_tunnel_subnet),
#    so it avoids the rejecting lane.
if ip netns exec "$NS_CLIENT" ping -c 5 -i 0.2 -W 2 "$TUNNEL_SERVER_IP" \
        >/dev/null 2>&1; then
    echo "PASS: tunnel ping to ${TUNNEL_SERVER_IP} succeeds after the connect-tcp rejection"
else
    echo "FAIL: tunnel ping to ${TUNNEL_SERVER_IP} failed after the connect-tcp rejection"
    fail=1
fi

if run_tunnel_byte_identical_transfer "$SENT_FILE" "$RECV_FILE"; then
    echo "PASS: tunnel-subnet TCP transfer byte-identical after the connect-tcp rejection"
else
    echo "FAIL: tunnel-subnet TCP transfer NOT byte-identical after the connect-tcp rejection"
    fail=1
fi

cleanup_external_target
bench_stop_vpn

# ─── Phase 2: fresh pair, Tcp=raw — RAW mode never touches lane/egress ────
echo ""
echo "=== Phase 2: fresh server+client, Tcp=raw (RAW mode bypasses lane/egress entirely) ==="
ip netns exec "$NS_SERVER" ip addr add "${EXTERNAL_TARGET_IP}/32" dev lo
hybrid_run "$INI_P2" "$SERVER_LOG_P2" "$CLIENT_LOG_P2"

head -c 65536 /dev/urandom >"$SENT_FILE"
if run_external_byte_identical_transfer "$SENT_FILE" "$RECV_FILE"; then
    echo "PASS: external TCP transfer byte-identical under Tcp=raw (never reaches the lane/egress code at all)"
else
    echo "FAIL: external TCP transfer NOT byte-identical under Tcp=raw"
    fail=1
fi

cleanup_external_target
bench_stop_vpn

# ─── Verdict ───────────────────────────────────────────────────────────────
echo ""
if [ "$fail" -ne 0 ]; then
    echo "RESULT: FAIL"
    echo "--- Client log P1 (last 20) ---"; tail -20 "$CLIENT_LOG_P1"
    echo "--- Server log P1 (last 10) ---"; tail -10 "$SERVER_LOG_P1"
    echo "--- Client log P2 (last 20) ---"; tail -20 "$CLIENT_LOG_P2"
    echo "--- Server log P2 (last 10) ---"; tail -10 "$SERVER_LOG_P2"
    exit 1
fi
echo "RESULT: PASS"
exit 0

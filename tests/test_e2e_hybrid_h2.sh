#!/bin/bash
# SPDX-License-Identifier: Apache-2.0
# Copyright (c) 2026 mp0rta and mqvpn contributors
#
# test_e2e_hybrid_h2.sh — netns e2e test for the hybrid TCP lane: client-side
# lwIP termination <-> server-side egress relay over a live tunnel.
#
#   Test 1   Tcp=stream: curl a file through the TCP lane and compare it byte for
#            byte; [STATUS] must show a nonzero tcp lane and tcp_flows_total, and
#            session rx must follow the paths' rx.
#   Test 1b  TcpMaxFlows=1: the client rejects the second concurrent flow
#            (client tcp_flows_rejected); the server sees exactly 1 flow.
#   Test 1c  TcpMaxGlobalFlows=1: the server rejects the second flow with a
#            cap-503 (server tcp_flows_rejected).
#   Test 7   Byte-identical inner TCP with Enabled=false (A) and Enabled=true,
#            Tcp=raw (B). B also requires the tcp lane to stay 0 and the
#            server's tcp_flows_active to read 0 (see LANE_TCP_ASSERTION).
#   Test 2   Single path, unshaped: stream lane throughput within 20% of RAW
#            (hard gate only in the perf phase; see HYBRID_H2_PHASES).
#   Test 3   Two paths under asymmetric netem: both live paths must carry load,
#            the lighter >=20% of the heavier (hard gate); multipath >=1.5x the
#            best single leg is advisory.
#   Test 4   Half-close: shutdown(SHUT_WR) must survive lwIP and the egress
#            relay; the target replies only after it sees the FIN.
#   Test 5   RST: a SO_LINGER{1,0} target aborts a flowing connection; the
#            client must see data first and tear down in <5s (idle timeout is
#            300s), proving the RST maps through RESET_STREAM.
#   Test 6   Tcp=auto: the lane is chosen once per flow at SYN time
#            (hybrid_tcp_syn_policy) and never re-evaluated. flow_a opens with
#            one path up and must stay sticky-RAW after path 1 comes up live;
#            flow_b opens with two paths and must take the TCP lane.
#   Test 8   Inner IPv6 over the TCP lane on two netem-shaped paths: load share
#            as in Test 3, then a long-lived flow must survive path 0 going down.
#            v6-only traffic, so the family-blind lane/flow counters prove v6 use.
#
# Test 6 tells the lanes apart by the peer address the target sees: a sticky-RAW
# flow is forwarded unmodified (no NAT here) and carries the client's tunnel
# address; a TCP-lane flow comes from the server's own connect()
# (svr_tcp_egress_start_connect). A flow wrongly re-evaluated mid-life stalls
# (lwIP drops non-SYN packets for a 5-tuple it never saw), so each flow's byte
# count must keep growing.
#
# Test 3 and Test 8 shape the paths because TCP-lane packets carry
# po_flow_hash == 0 and so take WLB's MinRTT fallback, which uses a second path
# only while the fastest one is cwnd-blocked; on an unshaped veth pair one path
# carrying everything is correct behaviour.
#
# HTTP target addressing: the client routes everything into the TUN except a /32
# to the VPN server and the on-link veth subnets, and the ACL rejects targets
# inside the tunnel subnet. So the target is a /32 loopback alias in the server
# netns (10.222.0.1), and EgressAllow opens it through DEFAULT_DENY_V4's RFC1918
# deny (src/hybrid/tcp_egress.c). Test 8 does the same in v6: fd00:c9::1 is
# outside Subnet6 and inside the ULA deny of DEFAULT_DENY_V6, so it needs its
# own EgressAllow.
#
# Requires: root, netns support, netcat-openbsd, curl, python3, jq.
# Usage:    sudo ./test_e2e_hybrid_h2.sh [mqvpn-binary]

set -eu

SCRIPT_DIR="$(cd "$(dirname "$0")" && pwd)"
# Default to build-debug; the harness default (../build/mqvpn) may be stale.
MQVPN="${MQVPN:-${SCRIPT_DIR}/../build-debug/mqvpn}"
# shellcheck source=../benchmarks/bench_env_setup.sh
source "${SCRIPT_DIR}/../benchmarks/bench_env_setup.sh"

MQVPN="${1:-${MQVPN}}"
N_PATHS=1
CTRL_PORT=9096   # distinct from h1's 9095 — same CI job may run both

# HTTP target: a /32 loopback alias in NS_SERVER (see the addressing note above).
HTTP_TARGET_IP="10.222.0.1"
HTTP_TARGET_PORT=8070
HTTP_DOCROOT="$(mktemp -d)"
HTTP_TESTFILE="testfile.bin"
HTTP_PID=""

INNER_TCP_PORT=5402   # distinct from h1's 5401 — same CI job may run both

# Test 4 / Test 5 targets, on HTTP_TARGET_IP.
HALFCLOSE_PORT=8071
RST_PORT=8072

# Test 6: one port per flow so the two connections cannot be confused.
LANE_PORT_A=8073
LANE_PORT_B=8074

# Test 8: v6 tunnel subnet (server ::1, client ::2) and the v6 egress target,
# a /128 loopback alias in NS_SERVER outside that subnet.
V6_SUBNET6="fd00:a6::/112"
V6_TUNNEL_SERVER_IP="fd00:a6::1"
V6_EGRESS_NET="fd00:c9::/64"
V6_EGRESS_IP="fd00:c9::1"
V6_LANE_PORT=8076

CLIENT_LOG_T1="$(mktemp)"
SERVER_LOG_T1="$(mktemp)"
CLIENT_LOG_T1B="$(mktemp)"
SERVER_LOG_T1B="$(mktemp)"
CLIENT_LOG_T1C="$(mktemp)"
SERVER_LOG_T1C="$(mktemp)"
CLIENT_LOG_T7A="$(mktemp)"
SERVER_LOG_T7A="$(mktemp)"
CLIENT_LOG_T7B="$(mktemp)"
SERVER_LOG_T7B="$(mktemp)"
CLIENT_LOG_T2A="$(mktemp)"
SERVER_LOG_T2A="$(mktemp)"
CLIENT_LOG_T2B="$(mktemp)"
SERVER_LOG_T2B="$(mktemp)"
CLIENT_LOG_T3A="$(mktemp)"
SERVER_LOG_T3A="$(mktemp)"
CLIENT_LOG_T3B="$(mktemp)"
SERVER_LOG_T3B="$(mktemp)"
CLIENT_LOG_T4="$(mktemp)"
SERVER_LOG_T4="$(mktemp)"
CLIENT_LOG_T5="$(mktemp)"
SERVER_LOG_T5="$(mktemp)"
RST_CLIENT_OUT="$(mktemp)"
CLIENT_LOG_T6="$(mktemp)"
SERVER_LOG_T6="$(mktemp)"
CLIENT_LOG_T8="$(mktemp)"
SERVER_LOG_T8="$(mktemp)"
INI_T1="$(mktemp --suffix=.ini)"
INI_T1B="$(mktemp --suffix=.ini)"
INI_T1C="$(mktemp --suffix=.ini)"
INI_T7A="$(mktemp --suffix=.ini)"
INI_T7B="$(mktemp --suffix=.ini)"
INI_T2A="$(mktemp --suffix=.ini)"
INI_STREAM="$(mktemp --suffix=.ini)"   # shared by Test 2 Phase B and Test 3
INI_T6="$(mktemp --suffix=.ini)"
INI_T8="$(mktemp --suffix=.ini)"
CURL_OUT="$(mktemp)"
SENT_FILE_A="$(mktemp)"
RECV_FILE_A="$(mktemp)"
SENT_FILE_B="$(mktemp)"
RECV_FILE_B="$(mktemp)"
LANE_PEER_A_FILE="$(mktemp)"
LANE_BYTES_A_FILE="$(mktemp)"
LANE_PEER_B_FILE="$(mktemp)"
LANE_BYTES_B_FILE="$(mktemp)"
V6_BYTES_FILE="$(mktemp)"

cleanup_http_server() {
    if [ -n "$HTTP_PID" ] && kill -0 "$HTTP_PID" 2>/dev/null; then
        kill "$HTTP_PID" 2>/dev/null || true
        wait "$HTTP_PID" 2>/dev/null || true
    fi
    ip netns exec "$NS_SERVER" ip addr del "${HTTP_TARGET_IP}/32" dev lo 2>/dev/null || true
}

# Background helper PIDs, reaped by the EXIT trap if a test aborts mid-run.
HALFCLOSE_RESPONDER_PID=""
RST_TARGET_PID=""
RST_CLIENT_PID=""
LANE_RESPONDER_A_PID=""
LANE_RESPONDER_B_PID=""
LANE_SENDER_A_PID=""
LANE_SENDER_B_PID=""
LANE_CAP_PID1=""
LANE_CAP_PID2=""
V6_SINK_PID=""
V6_SOURCE_PID=""
cleanup_bg_procs() {
    local pid
    for pid in "$HALFCLOSE_RESPONDER_PID" "$RST_TARGET_PID" "$RST_CLIENT_PID" \
        "$LANE_RESPONDER_A_PID" "$LANE_RESPONDER_B_PID" \
        "$LANE_SENDER_A_PID" "$LANE_SENDER_B_PID" \
        "$LANE_CAP_PID1" "$LANE_CAP_PID2" \
        "$V6_SINK_PID" "$V6_SOURCE_PID"; do
        if [ -n "$pid" ] && kill -0 "$pid" 2>/dev/null; then
            kill "$pid" 2>/dev/null || true
            wait "$pid" 2>/dev/null || true
        fi
    done
}

trap 'cleanup_bg_procs; cleanup_http_server; bench_cleanup; rm -rf "$HTTP_DOCROOT"; rm -f \
    "$CLIENT_LOG_T1" "$SERVER_LOG_T1" "$CLIENT_LOG_T1B" "$SERVER_LOG_T1B" \
    "$CLIENT_LOG_T1C" "$SERVER_LOG_T1C" \
    "$CLIENT_LOG_T7A" "$SERVER_LOG_T7A" \
    "$CLIENT_LOG_T7B" "$SERVER_LOG_T7B" \
    "$CLIENT_LOG_T2A" "$SERVER_LOG_T2A" "$CLIENT_LOG_T2B" "$SERVER_LOG_T2B" \
    "$CLIENT_LOG_T3A" "$SERVER_LOG_T3A" "$CLIENT_LOG_T3B" "$SERVER_LOG_T3B" \
    "$CLIENT_LOG_T4" "$SERVER_LOG_T4" "$CLIENT_LOG_T5" "$SERVER_LOG_T5" \
    "$CLIENT_LOG_T6" "$SERVER_LOG_T6" "$CLIENT_LOG_T8" "$SERVER_LOG_T8" \
    "$RST_CLIENT_OUT" \
    "$INI_T1" "$INI_T1B" "$INI_T1C" "$INI_T7A" "$INI_T7B" "$INI_T2A" "$INI_STREAM" "$INI_T6" "$INI_T8" \
    "$CURL_OUT" "$SENT_FILE_A" "$RECV_FILE_A" "$SENT_FILE_B" "$RECV_FILE_B" \
    "$LANE_PEER_A_FILE" "$LANE_BYTES_A_FILE" "$LANE_PEER_B_FILE" "$LANE_BYTES_B_FILE" \
    "$V6_BYTES_FILE"' EXIT

fail=0

# ─── Phase filter ─────────────────────────────────────────────────────────
# "all" (default) runs everything. CI runs "part1" (Tests 1-1c, 7, and 2) and
# "part2" (Tests 3-6, 8) in parallel on a Debug build so asserts stay live, and
# "perf" (Test 2 only) on a Release build.
#
# Test 2's 20 % ratio gates only in "perf". RAW runs mostly in vendored xquic,
# while the stream lane runs lwIP per segment, so at -O0 the ratio measures the
# compiler. Measured, single path, ~1 Gbit/s RAW:
#
#   Debug   clang  19.5 / 19.9 / 22.0 / 22.0 / 24.4 %   <- straddles the gate
#   Debug   gcc    14.6 / 15.1 %
#   Release clang   9.0 /  9.1 %
#   Release gcc    -1.1 /  3.8 %
#
# Other phases print the ratio as advisory; Test 2's sample floor and lane
# checks gate everywhere.
HYBRID_H2_PHASES="${HYBRID_H2_PHASES:-all}"
case "$HYBRID_H2_PHASES" in
    all | perf | part1 | part2) ;;
    *)
        echo "error: HYBRID_H2_PHASES must be 'all', 'perf', 'part1' or 'part2' (got '$HYBRID_H2_PHASES')" >&2
        exit 2
        ;;
esac
echo "[hybrid-h2] phases=${HYBRID_H2_PHASES}"

echo "[hybrid-h2] N=$N_PATHS binary=$MQVPN inner-tcp-port=$INNER_TCP_PORT http-target=${HTTP_TARGET_IP}:${HTTP_TARGET_PORT}"
bench_check_test_deps nc curl python3 jq iperf3 ss

# ── Phase INIs ──
cat >"$INI_T1" <<EOF
[Hybrid]
Enabled = true
Tcp = stream
EgressAllow = 10.222.0.0/24
EOF

cat >"$INI_T7A" <<EOF
[Hybrid]
Enabled = false
EOF

cat >"$INI_T7B" <<EOF
[Hybrid]
Enabled = true
Tcp = raw
EOF

# INI_T2A: same policy as INI_T7B, kept separate for Test 2.
cat >"$INI_T2A" <<EOF
[Hybrid]
Enabled = true
Tcp = raw
EOF

# INI_STREAM: shared by Test 2 Phase B and Tests 3-5.
cat >"$INI_STREAM" <<EOF
[Hybrid]
Enabled = true
Tcp = stream
EgressAllow = 10.222.0.0/24
EOF

# INI_T6: Tcp=auto, the only phase that exercises the auto threshold.
cat >"$INI_T6" <<EOF
[Hybrid]
Enabled = true
Tcp = auto
EgressAllow = 10.222.0.0/24
EOF

# INI_T8: Subnet6 so the client gets a v6 address, and only a v6 EgressAllow
# because Test 8 runs v6-only traffic.
cat >"$INI_T8" <<EOF
[Interface]
Subnet6 = ${V6_SUBNET6}

[Hybrid]
Enabled = true
Tcp = stream
EgressAllow = ${V6_EGRESS_NET}
EOF

# ── Topology: single path, no netem (Tests 1, 7, 2 check transport, not
#    scheduling). ──
bench_setup_netns_n "$N_PATHS"
bench_add_server_host_routes "$N_PATHS"

ip netns exec "$NS_SERVER" ip addr add "${HTTP_TARGET_IP}/32" dev lo

# Known-content docroot file (non-trivial content so a truncated or zeroed
# relay would be caught; 2 MiB so the TCP lane dominates Test 1's rx bytes).
head -c $((2 * 1024 * 1024)) /dev/urandom >"${HTTP_DOCROOT}/${HTTP_TESTFILE}"

# Runs in NS_SERVER, where the server's egress connect() runs.
ip netns exec "$NS_SERVER" python3 -m http.server "$HTTP_TARGET_PORT" \
    --bind "$HTTP_TARGET_IP" --directory "$HTTP_DOCROOT" >/dev/null 2>&1 &
HTTP_PID=$!

http_ready=0
for _ in $(seq 1 20); do
    if ip netns exec "$NS_SERVER" curl -s --max-time 1 -o /dev/null \
            "http://${HTTP_TARGET_IP}:${HTTP_TARGET_PORT}/${HTTP_TESTFILE}" 2>/dev/null; then
        http_ready=1
        break
    fi
    sleep 0.5
done
if [ "$http_ready" -ne 1 ]; then
    echo "ERROR: HTTP test server never became ready" >&2
    exit 1
fi
echo "OK: HTTP test server ready at ${HTTP_TARGET_IP}:${HTTP_TARGET_PORT}"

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

# Start server and client with one INI and wait for the tunnel (copy of
# test_e2e_hybrid_h1.sh's hybrid_run).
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

# Parse the LAST client "lanes tcp/dgram/raw=<t>/<d>/<r>".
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

# Parse the LAST client "flows act/tot/rej=<a>/<t>/<r>"
# (tcp_flows_active/total/rejected).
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

# Parse the LAST client [STATUS] block: the session line ("paths=N ... rx=")
# and its N "pathI=... rx=" lines are separate log lines, so fail (return 1)
# until the newest block is complete. Sets STATUS_RX (session) and
# STATUS_PATH_RX (sum of the path lines).
STATUS_RX=0; STATUS_PATH_RX=0
parse_status_rx() {
    local clog="$1"
    local v
    v="$(awk '
        /\[STATUS\] state=/ {
            out = ""; n = 0; seen = 0; sum = 0
            if (match($0, /paths=[0-9]+/)) n = substr($0, RSTART + 6, RLENGTH - 6) + 0
            if (match($0, / rx=[0-9]+/)) srx = substr($0, RSTART + 4, RLENGTH - 4)
            next
        }
        /\[STATUS\] +path[0-9]+=/ && match($0, / rx=[0-9]+/) {
            sum += substr($0, RSTART + 4, RLENGTH - 4); seen++
            if (n > 0 && seen == n) out = sprintf("%s %.0f", srx, sum)
        }
        END { if (out != "") print out }' "$clog")"
    [ -n "$v" ] || return 1
    STATUS_RX="${v% *}"
    STATUS_PATH_RX="${v#* }"
    return 0
}

# Parse the LAST client "raw_markers=<n>" — the count of sticky-RAW markers
# currently held in the TCP-lane flow table.
RAW_MARKERS=0
parse_raw_markers() {
    local clog="$1"
    local v
    v="$(grep -oE 'raw_markers=[0-9]+' "$clog" | tail -1 | cut -d= -f2)"
    [ -n "$v" ] || return 1
    RAW_MARKERS="$v"
    return 0
}

# Inner TCP transfer through the CONNECT-IP tunnel (Test 7), compared byte
# for byte. $1 = sent file, $2 = recv file.
run_byte_identical_transfer() {
    local sent="$1" recv="$2"
    head -c 65536 /dev/urandom >"$sent"

    ip netns exec "$NS_SERVER" timeout 20 nc -l "$INNER_TCP_PORT" \
        >"$recv" 2>/dev/null &
    local lpid=$!
    sleep 1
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

# A sample below this floor (Mbps) is a broken measurement: a 0.0 in a
# denominator series would make the ratio gates easier. Retried once, then
# fails the owning test.
IPERF_MIN_MBPS=1.0

# One iperf3 TCP flow to $1 for $2 seconds; echoes Mbps, or "0.0" on any
# failure. `iperf3 -s -1` waits forever for a connection, so the client runs
# under `timeout` and the server is killed before the wait: a broken tunnel
# gives "0.0" and a FAIL, not a hang.
run_iperf3_through_tunnel() {
    local target="$1"
    local duration="${2:-6}"
    local json
    json="$(mktemp)"

    ip netns exec "$NS_SERVER" iperf3 -s -B "$target" -1 &>/dev/null &
    local ipid=$!
    sleep 1

    ip netns exec "$NS_CLIENT" timeout $((duration + 15)) \
        iperf3 -c "$target" -t "$duration" -P 1 --json >"$json" 2>&1 || true

    kill "$ipid" 2>/dev/null || true
    wait "$ipid" 2>/dev/null || true

    local mbps
    mbps="$(python3 -c "
import json
try:
    with open('${json}') as f:
        data = json.load(f)
    end = data.get('end', {})
    if 'sum_received' in end:
        print(f\"{end['sum_received']['bits_per_second'] / 1e6:.1f}\")
    else:
        print('0.0')
except Exception:
    print('0.0')
")"
    rm -f "$json"
    echo "$mbps"
}

# run_iperf3_through_tunnel with -6 on both ends (Test 8).
run_iperf3_v6_through_tunnel() {
    local target="$1"
    local duration="${2:-6}"
    local json
    json="$(mktemp)"

    ip netns exec "$NS_SERVER" iperf3 -s -6 -B "$target" -1 &>/dev/null &
    local ipid=$!
    sleep 1

    ip netns exec "$NS_CLIENT" timeout $((duration + 15)) \
        iperf3 -c "$target" -6 -t "$duration" -P 1 --json >"$json" 2>&1 || true

    kill "$ipid" 2>/dev/null || true
    wait "$ipid" 2>/dev/null || true

    local mbps
    mbps="$(python3 -c "
import json
try:
    with open('${json}') as f:
        data = json.load(f)
    end = data.get('end', {})
    if 'sum_received' in end:
        print(f\"{end['sum_received']['bits_per_second'] / 1e6:.1f}\")
    else:
        print('0.0')
except Exception:
    print('0.0')
")"
    rm -f "$json"
    echo "$mbps"
}

# Run run_iperf3_through_tunnel $3 times against $1 (duration $2, label $4)
# and print the samples space-separated. A sample still below IPERF_MIN_MBPS
# after one retry is kept so assert_series_floor fails the test.
run_iperf3_repeated() {
    local target="$1" duration="$2" repeats="$3" label="$4"
    local i mbps
    local results=()
    for (( i=0; i<repeats; i++ )); do
        mbps="$(run_iperf3_through_tunnel "$target" "$duration")"
        if awk -v m="$mbps" -v f="$IPERF_MIN_MBPS" 'BEGIN{exit !(m<f)}'; then
            echo "    [$label] run $((i + 1))/${repeats}: ${mbps} Mbps (below floor ${IPERF_MIN_MBPS}, retrying once)" >&2
            mbps="$(run_iperf3_through_tunnel "$target" "$duration")"
        fi
        echo "    [$label] run $((i + 1))/${repeats}: ${mbps} Mbps" >&2
        results+=("$mbps")
    done
    echo "${results[@]}"
}

# Arithmetic mean of the given numbers (arguments); "0.0" if none given.
avg_of() {
    python3 -c "
import sys
vals = [float(x) for x in sys.argv[1:]]
print(f'{sum(vals) / len(vals):.2f}' if vals else '0.0')
" "$@"
}

# Set fail=1 if any sample ($2..) is below IPERF_MIN_MBPS. $1 = label.
assert_series_floor() {
    local label="$1"; shift
    local bad
    bad="$(python3 -c "
import sys
f = ${IPERF_MIN_MBPS}
vals = [float(x) for x in sys.argv[1:]]
print(' '.join(str(v) for v in vals if v < f))
" "$@")"
    if [ -n "$bad" ]; then
        echo "FAIL: [$label] sub-floor iperf3 sample(s) (<${IPERF_MIN_MBPS} Mbps): $bad — measurement broken"
        fail=1
        return 1
    fi
    return 0
}

# Require a [STATUS] line with a nonzero tcp lane: without it, traffic that
# fell back to RAW would still flow and pass. Call before bench_stop_vpn.
assert_stream_lane_used() {
    local clog="$1" phase="$2"
    if wait_for_log "$clog" 'lanes tcp/dgram/raw=[1-9][0-9]*/' 40; then
        parse_lanes "$clog" || true
        echo "PASS: [$phase] stream lane exercised (tcp=$LANE_TCP dgram=$LANE_DGRAM raw=$LANE_RAW)"
    else
        echo "FAIL: [$phase] no [STATUS] line with nonzero tcp lane within 40s (stream lane not used?)"
        parse_lanes "$clog" \
            && echo "      last lanes line: tcp=$LANE_TCP dgram=$LANE_DGRAM raw=$LANE_RAW" \
            || echo "      (no lanes line at all)"
        fail=1
    fi
}

# Apply netem to one path slot's veth pair. bench_apply_netem needs both
# Path A and Path B, so it fails on N_PATHS=1 topologies.
apply_path_netem() {
    local idx="$1" netem="$2"
    local vc vs
    vc="$(bench_path_veth_client "$idx")"
    vs="$(bench_path_veth_server "$idx")"
    ip netns exec "$NS_CLIENT" tc qdisc del dev "$vc" root 2>/dev/null || true
    ip netns exec "$NS_SERVER" tc qdisc del dev "$vs" root 2>/dev/null || true
    ip netns exec "$NS_CLIENT" tc qdisc add dev "$vc" root netem ${netem}
    ip netns exec "$NS_SERVER" tc qdisc add dev "$vs" root netem ${netem}
}

# Wait until a TCP listener is up on $2 in netns $1 ($3 s, default 20). Uses
# ss, not a probe connect: the responders accept() exactly once.
wait_for_listening_port() {
    local ns="$1" port="$2" timeout="${3:-20}"
    local i
    for (( i=0; i<timeout*2; i++ )); do
        if ip netns exec "$ns" ss -ltn 2>/dev/null | grep -q ":${port} "; then
            return 0
        fi
        sleep 0.5
    done
    return 1
}

# Wait until $1 is non-empty ($2 s, default 20).
wait_for_nonempty_file() {
    local f="$1" timeout="${2:-20}"
    local i
    for (( i=0; i<timeout*2; i++ )); do
        if [ -s "$f" ]; then
            return 0
        fi
        sleep 0.5
    done
    return 1
}

# Hold one TCP connection from NS_CLIENT to $1:$2 open for $3 s (default 50)
# and echo its PID. One python process, so killing the PID leaks nothing
# (`sleep N | nc` would orphan the sleep).
start_held_conn() {
    local host="$1" port="$2" hold="${3:-50}"
    ip netns exec "$NS_CLIENT" python3 -c "
import socket, time
s = socket.create_connection(('${host}', ${port}), timeout=10)
time.sleep(${hold})
" >/dev/null 2>&1 &
    echo $!
}

# ─── Functional phases, part 1 of 2 (Tests 1-1c, 7A, 7B) ──────────────────
# Runs under "all" and "part1". The body is not indented because it holds
# indentation-sensitive inline python; the closing `fi` is marked.
if [ "$HYBRID_H2_PHASES" = all ] || [ "$HYBRID_H2_PHASES" = part1 ]; then

# ─── Test 1: curl body correctness, Enabled=true / Tcp=stream ─────────────
echo ""
echo "=== Test 1: curl through the tunnel's TCP lane (body byte-for-byte) ==="
hybrid_run "$INI_T1" "$SERVER_LOG_T1" "$CLIENT_LOG_T1"

if ip netns exec "$NS_CLIENT" curl -sS --max-time 15 \
        -o "$CURL_OUT" "http://${HTTP_TARGET_IP}:${HTTP_TARGET_PORT}/${HTTP_TESTFILE}"; then
    if cmp -s "$CURL_OUT" "${HTTP_DOCROOT}/${HTTP_TESTFILE}"; then
        echo "PASS: curl body byte-for-byte matches the source file"
    else
        echo "FAIL: curl body mismatch (fetched $(wc -c <"$CURL_OUT") bytes," \
            "expected $(wc -c <"${HTTP_DOCROOT}/${HTTP_TESTFILE}") bytes)"
        fail=1
    fi
else
    echo "FAIL: curl through the tunnel failed (exit $?)"
    fail=1
fi

# The TCP lane, not some other route, must have carried the curl. Wait:
# [STATUS] fires every 30s and may predate the curl.
if wait_for_log "$CLIENT_LOG_T1" 'lanes tcp/dgram/raw=[1-9][0-9]*/' 40; then
    parse_lanes "$CLIENT_LOG_T1" || true
    echo "PASS: [STATUS] reports nonzero tcp lane (tcp=$LANE_TCP dgram=$LANE_DGRAM raw=$LANE_RAW)"
else
    echo "FAIL: no [STATUS] line with nonzero tcp lane within 40s"
    parse_lanes "$CLIENT_LOG_T1" \
        && echo "      last lanes line: tcp=$LANE_TCP dgram=$LANE_DGRAM raw=$LANE_RAW" \
        || echo "      (no lanes line at all)"
    fail=1
fi

# tcp_flows_total, not tcp_flows_active: the curl flow has likely closed by
# the next [STATUS] line (Test 6 checks active on a long-lived flow).
if wait_for_log "$CLIENT_LOG_T1" 'flows act/tot/rej=[0-9]+/[1-9][0-9]*/' 40; then
    parse_flows "$CLIENT_LOG_T1" || true
    echo "PASS: [STATUS] reports nonzero tcp_flows_total (act=$FLOWS_ACT tot=$FLOWS_TOT rej=$FLOWS_REJ)"
else
    echo "FAIL: no [STATUS] line with nonzero tcp_flows_total within 40s"
    parse_flows "$CLIENT_LOG_T1" \
        && echo "      last flows line: act=$FLOWS_ACT tot=$FLOWS_TOT rej=$FLOWS_REJ" \
        || echo "      (no flows line at all)"
    fail=1
fi

# Session rx counts every lane at the socket, like the paths' rx (both wire
# counters here), so the TCP-lane download above must show in both.
status_ok=0
for _ in $(seq 1 10); do
    if parse_status_rx "$CLIENT_LOG_T1"; then status_ok=1; break; fi
    sleep 0.5
done
if [ "$status_ok" -eq 1 ] && [ "$STATUS_PATH_RX" -gt 0 ] \
        && [ $((STATUS_RX * 100)) -ge $((STATUS_PATH_RX * 95)) ]; then
    echo "PASS: [STATUS] session rx follows the paths (session rx=$STATUS_RX, path rx sum=$STATUS_PATH_RX)"
else
    echo "FAIL: [STATUS] session rx < 0.95 x path rx sum, or no complete block" \
        "(status_ok=$status_ok session rx=$STATUS_RX path rx sum=$STATUS_PATH_RX)"
    fail=1
fi

bench_stop_vpn

# ─── Test 1b: CLIENT-side tcp_flows_rejected wiring (TcpMaxFlows=1) ────────
# The client caps TCP-lane flows at 1, so the second SYN is rejected before
# lwIP (c->tcp_flows_rejected) and falls back to RAW; the server sees only
# the admitted flow. Test 1c covers the server-side counter.
echo ""
echo "=== Test 1b: CLIENT tcp_flows_rejected wiring (TcpMaxFlows=1, 2 concurrent flows) ==="
cat >"$INI_T1B" <<EOF
[Hybrid]
Enabled = true
Tcp = stream
TcpMaxFlows = 1
EgressAllow = 10.222.0.0/24
EOF
hybrid_run "$INI_T1B" "$SERVER_LOG_T1B" "$CLIENT_LOG_T1B"

LANE_CAP_PID1="$(start_held_conn "$HTTP_TARGET_IP" "$HTTP_TARGET_PORT")"
sleep 1
LANE_CAP_PID2="$(start_held_conn "$HTTP_TARGET_IP" "$HTTP_TARGET_PORT")"

if wait_for_log "$CLIENT_LOG_T1B" 'flows act/tot/rej=[0-9]+/[0-9]+/[1-9][0-9]*' 40; then
    parse_flows "$CLIENT_LOG_T1B" || true
    echo "PASS: client [STATUS] reports nonzero tcp_flows_rejected under TcpMaxFlows=1 (act=$FLOWS_ACT tot=$FLOWS_TOT rej=$FLOWS_REJ)"
else
    echo "FAIL: no client [STATUS] line with nonzero tcp_flows_rejected within 40s"
    parse_flows "$CLIENT_LOG_T1B" \
        && echo "      last flows line: act=$FLOWS_ACT tot=$FLOWS_TOT rej=$FLOWS_REJ" \
        || echo "      (no flows line at all)"
    fail=1
fi

# While both are held, the server must count exactly the 1 admitted flow.
stats_json_t1b="$(bench_query_control "$CTRL_PORT" get_stats)"
srv_flows_active_t1b="$(echo "$stats_json_t1b" | jq -r '.tcp_flows_active // -1' 2>/dev/null || echo -1)"
if [ "$srv_flows_active_t1b" = "1" ]; then
    echo "PASS: server get_stats reports tcp_flows_active=1 while the admitted flow is held open"
else
    echo "FAIL: server get_stats reports tcp_flows_active=$srv_flows_active_t1b (expected 1)"
    echo "      raw response: $stats_json_t1b"
    fail=1
fi

kill "$LANE_CAP_PID1" "$LANE_CAP_PID2" 2>/dev/null || true
wait "$LANE_CAP_PID1" "$LANE_CAP_PID2" 2>/dev/null || true
LANE_CAP_PID1=""; LANE_CAP_PID2=""
bench_stop_vpn

# ─── Test 1c: SERVER-side tcp_flows_rejected wiring (TcpMaxGlobalFlows=1) ──
# TcpMaxGlobalFlows is server-only: the client admits both flows, and the
# server's cap of 1 rejects the second with a 503 (server tcp_flows_rejected).
echo ""
echo "=== Test 1c: SERVER tcp_flows_rejected wiring (TcpMaxGlobalFlows=1, 2 concurrent flows) ==="
cat >"$INI_T1C" <<EOF
[Hybrid]
Enabled = true
Tcp = stream
TcpMaxGlobalFlows = 1
EgressAllow = 10.222.0.0/24
EOF
hybrid_run "$INI_T1C" "$SERVER_LOG_T1C" "$CLIENT_LOG_T1C"

LANE_CAP_PID1="$(start_held_conn "$HTTP_TARGET_IP" "$HTTP_TARGET_PORT")"
sleep 1
LANE_CAP_PID2="$(start_held_conn "$HTTP_TARGET_IP" "$HTTP_TARGET_PORT")"

# Give the second flow's H3 request time to reach the server and get 503'd.
sleep 2
stats_json_t1c="$(bench_query_control "$CTRL_PORT" get_stats)"
srv_rej_t1c="$(echo "$stats_json_t1c" | jq -r '.tcp_flows_rejected // -1' 2>/dev/null || echo -1)"
srv_tot_t1c="$(echo "$stats_json_t1c" | jq -r '.tcp_flows_total // -1' 2>/dev/null || echo -1)"
srv_act_t1c="$(echo "$stats_json_t1c" | jq -r '.tcp_flows_active // -1' 2>/dev/null || echo -1)"
if [ "$srv_rej_t1c" -ge 1 ] 2>/dev/null && [ "$srv_tot_t1c" -ge 1 ] 2>/dev/null \
        && [ "$srv_act_t1c" = "1" ]; then
    echo "PASS: server get_stats reports cap-503 rejection (rejected=$srv_rej_t1c total=$srv_tot_t1c active=$srv_act_t1c) under TcpMaxGlobalFlows=1"
else
    echo "FAIL: server get_stats did not show the expected cap rejection (rejected=$srv_rej_t1c total=$srv_tot_t1c active=$srv_act_t1c; expected rejected>=1, total>=1, active=1)"
    echo "      raw response: $stats_json_t1c"
    fail=1
fi

kill "$LANE_CAP_PID1" "$LANE_CAP_PID2" 2>/dev/null || true
wait "$LANE_CAP_PID1" "$LANE_CAP_PID2" 2>/dev/null || true
LANE_CAP_PID1=""; LANE_CAP_PID2=""
bench_stop_vpn

# ─── Test 7 Phase A: Enabled=false (byte-identical baseline) ──────────────
echo ""
echo "=== Test 7 Phase A: hybrid OFF (byte-identical baseline) ==="
hybrid_run "$INI_T7A" "$SERVER_LOG_T7A" "$CLIENT_LOG_T7A"

if run_byte_identical_transfer "$SENT_FILE_A" "$RECV_FILE_A"; then
    echo "PASS: inner TCP transfer byte-identical with hybrid OFF"
else
    echo "FAIL: inner TCP transfer NOT byte-identical with hybrid OFF"
    fail=1
fi

bench_stop_vpn

# ─── Test 7 Phase B: Enabled=true / Tcp=raw (byte-identical + no lwIP) ────
echo ""
echo "=== Test 7 Phase B: hybrid ON / Tcp=raw (byte-identical + nothing reaches lwIP) ==="
hybrid_run "$INI_T7B" "$SERVER_LOG_T7B" "$CLIENT_LOG_T7B"

if run_byte_identical_transfer "$SENT_FILE_B" "$RECV_FILE_B"; then
    echo "PASS: inner TCP transfer byte-identical with hybrid ON / Tcp=raw"
else
    echo "FAIL: inner TCP transfer NOT byte-identical with hybrid ON / Tcp=raw"
    fail=1
fi

# LANE_TCP_ASSERTION: under Tcp=raw mqvpn_hybrid_classify never returns
# LANE_TCP, so the tcp lane must stay 0 (nothing reached lwIP) while the raw
# lane counts the TCP traffic.
if wait_for_log "$CLIENT_LOG_T7B" \
        'lanes tcp/dgram/raw=[0-9]+/[0-9]+/[1-9][0-9]*' 40; then
    parse_lanes "$CLIENT_LOG_T7B" || true
    if [ "$LANE_TCP" -eq 0 ]; then
        echo "PASS: tcp lane stayed 0 under Tcp=raw (tcp=$LANE_TCP dgram=$LANE_DGRAM raw=$LANE_RAW) — nothing reached lwIP"
    else
        echo "FAIL: tcp lane nonzero under Tcp=raw (tcp=$LANE_TCP dgram=$LANE_DGRAM raw=$LANE_RAW) — classifier regression"
        fail=1
    fi
else
    echo "FAIL: no [STATUS] line with nonzero raw lane within 40s"
    parse_lanes "$CLIENT_LOG_T7B" \
        && echo "      last lanes line: tcp=$LANE_TCP dgram=$LANE_DGRAM raw=$LANE_RAW" \
        || echo "      (no lanes line at all)"
    fail=1
fi

# Every lanes line in the run, not only the last, must show tcp == 0.
nonzero_tcp="$(grep -oE 'lanes tcp/dgram/raw=[0-9]+/' "$CLIENT_LOG_T7B" \
    | grep -vE 'lanes tcp/dgram/raw=0/' || true)"
if [ -z "$nonzero_tcp" ]; then
    echo "PASS: every [STATUS] line shows tcp lane == 0 under Tcp=raw"
else
    echo "FAIL: a [STATUS] line showed nonzero tcp lane under Tcp=raw:"
    echo "$nonzero_tcp" | sed 's/^/      /'
    fail=1
fi

# Under Tcp=raw nothing reaches the server's egress connect(), so
# tcp_flows_active must read 0 (Test 1b checks the nonzero case).
stats_json="$(bench_query_control "$CTRL_PORT" get_stats)"
tcp_flows_active="$(echo "$stats_json" | jq -r '.tcp_flows_active // -1' 2>/dev/null || echo -1)"
if [ "$tcp_flows_active" = "0" ]; then
    echo "PASS: server get_stats reports tcp_flows_active=0"
else
    echo "FAIL: server get_stats reports tcp_flows_active=$tcp_flows_active (expected 0)"
    echo "      raw response: $stats_json"
    fail=1
fi

bench_stop_vpn

fi # ← end of functional phases, part 1 (opened before Test 1)

# ─── Test 2: single-path throughput, stream lane within 20% of RAW ───────
# Runs in every phase but "part2"; the ratio gates only in "perf" (see
# HYBRID_H2_PHASES).
if [ "$HYBRID_H2_PHASES" != part2 ]; then
echo ""
echo "=== Test 2: single-path throughput (stream lane vs RAW) ==="
IPERF_DURATION_T2=6
IPERF_REPEATS_T2=3

echo "-- Phase A: RAW baseline (Enabled=true / Tcp=raw, unshaped) --"
hybrid_run "$INI_T2A" "$SERVER_LOG_T2A" "$CLIENT_LOG_T2A"
RAW_RESULTS=($(run_iperf3_repeated "$TUNNEL_SERVER_IP" "$IPERF_DURATION_T2" "$IPERF_REPEATS_T2" RAW))
bench_stop_vpn
assert_series_floor RAW "${RAW_RESULTS[@]}"
RAW_MBPS="$(avg_of "${RAW_RESULTS[@]}")"
echo "  RAW_MBPS: avg=${RAW_MBPS} samples=(${RAW_RESULTS[*]})"

echo "-- Phase B: stream lane (Enabled=true / Tcp=stream + EgressAllow, unshaped) --"
hybrid_run "$INI_STREAM" "$SERVER_LOG_T2B" "$CLIENT_LOG_T2B"
STREAM_RESULTS=($(run_iperf3_repeated "$HTTP_TARGET_IP" "$IPERF_DURATION_T2" "$IPERF_REPEATS_T2" STREAM))
assert_stream_lane_used "$CLIENT_LOG_T2B" "Test2B stream"
bench_stop_vpn
assert_series_floor STREAM "${STREAM_RESULTS[@]}"
STREAM_MBPS="$(avg_of "${STREAM_RESULTS[@]}")"
echo "  STREAM_MBPS: avg=${STREAM_MBPS} samples=(${STREAM_RESULTS[*]})"

if awk -v r="$RAW_MBPS" 'BEGIN{exit !(r>0)}'; then
    DEGRADATION_PCT="$(awk -v r="$RAW_MBPS" -v s="$STREAM_MBPS" 'BEGIN{printf "%.1f", (r-s)/r*100}')"
    echo "  degradation: ${DEGRADATION_PCT}% (threshold <=20.0%)"
    if awk -v d="$DEGRADATION_PCT" 'BEGIN{exit !(d<=20.0)}'; then
        echo "PASS: stream lane within 20% of RAW (degradation=${DEGRADATION_PCT}%)"
    elif [ "$HYBRID_H2_PHASES" = perf ]; then
        echo "FAIL: stream lane degraded ${DEGRADATION_PCT}% vs RAW (threshold 20.0%)"
        fail=1
    else
        # Advisory on Debug builds (see HYBRID_H2_PHASES).
        echo "ADVISORY: stream lane degraded ${DEGRADATION_PCT}% vs RAW on this"
        echo "          DEBUG build — not gated here; the RELEASE perf phase gates it"
    fi
else
    echo "FAIL: RAW_MBPS=0 — iperf3 RAW baseline measurement failed, cannot compute degradation"
    fail=1
fi

fi # ← end of Test 2

# ─── Functional phases, part 2 of 2 (Tests 3-6, 8) ────────────────────────
# Runs under "all" and "part2"; not indented, as in part 1.
if [ "$HYBRID_H2_PHASES" = all ] || [ "$HYBRID_H2_PHASES" = part2 ]; then

# ─── Test 3: multipath aggregation, stream lane >= 1.5x best single path ──
echo ""
echo "=== Test 3: multipath aggregation under asymmetric netem (stream lane) ==="
NETEM_PROFILE="lte_starlink"
NETEM_SPEC="${BENCH_ENV_NETEM[$NETEM_PROFILE]}"
NETEM_A="${NETEM_SPEC%%|*}"
NETEM_B="${NETEM_SPEC#*|}"
echo "  profile=${NETEM_PROFILE} pathA='${NETEM_A}' pathB='${NETEM_B}'"
IPERF_DURATION_T3=8
IPERF_REPEATS_T3=3

# Rebuild with 2 paths. This recreates NS_SERVER, so stop the HTTP server
# (not needed past Test 1) and re-add only the alias, iperf3's target.
cleanup_http_server
bench_setup_netns_n 2
bench_add_server_host_routes 2
ip netns exec "$NS_SERVER" ip addr add "${HTTP_TARGET_IP}/32" dev lo

# Baseline = the faster of the two legs, each measured alone on path slot 0
# under its own netem. Against Path A alone, a scheduler that put everything
# on Path B would clear 1.5x without aggregating.
N_PATHS=1

echo "-- Baseline leg A: single path under Path A netem --"
apply_path_netem 0 "$NETEM_A"
hybrid_run "$INI_STREAM" "$SERVER_LOG_T3A" "$CLIENT_LOG_T3A"
BASE_A_RESULTS=($(run_iperf3_repeated "$HTTP_TARGET_IP" "$IPERF_DURATION_T3" "$IPERF_REPEATS_T3" BASE-A))
assert_stream_lane_used "$CLIENT_LOG_T3A" "Test3 baseline-A stream"
bench_stop_vpn
assert_series_floor BASE-A "${BASE_A_RESULTS[@]}"
BASE_A_MBPS="$(avg_of "${BASE_A_RESULTS[@]}")"
echo "  BASE_A_MBPS: avg=${BASE_A_MBPS} samples=(${BASE_A_RESULTS[*]})"

echo "-- Baseline leg B: single path under Path B netem --"
apply_path_netem 0 "$NETEM_B"
hybrid_run "$INI_STREAM" "$SERVER_LOG_T3A" "$CLIENT_LOG_T3A"
BASE_B_RESULTS=($(run_iperf3_repeated "$HTTP_TARGET_IP" "$IPERF_DURATION_T3" "$IPERF_REPEATS_T3" BASE-B))
bench_stop_vpn
assert_series_floor BASE-B "${BASE_B_RESULTS[@]}"
BASE_B_MBPS="$(avg_of "${BASE_B_RESULTS[@]}")"
echo "  BASE_B_MBPS: avg=${BASE_B_MBPS} samples=(${BASE_B_RESULTS[*]})"

BEST_SINGLE_MBPS="$(python3 -c "print(f'{max(${BASE_A_MBPS}, ${BASE_B_MBPS}):.2f}')")"
echo "  BEST_SINGLE_MBPS = max(A=${BASE_A_MBPS}, B=${BASE_B_MBPS}) = ${BEST_SINGLE_MBPS}"

echo "-- Multipath: both paths active, same profile --"
N_PATHS=2
bench_apply_netem "$NETEM_A" "$NETEM_B"
hybrid_run "$INI_STREAM" "$SERVER_LOG_T3B" "$CLIENT_LOG_T3B"

# bench_wait_tunnel only confirms path 0; require 2 validated paths.
observed_paths=$(bench_wait_for_n_paths 2 20 "$CTRL_PORT") && pc_rc=0 || pc_rc=$?
if [ "$pc_rc" -eq 0 ]; then
    echo "PASS: server control API confirms n_paths=${observed_paths}"
else
    echo "FAIL: server control API reports n_paths=${observed_paths} (expected >=2, rc=$pc_rc)"
    fail=1
fi

MULTI_RESULTS=($(run_iperf3_repeated "$HTTP_TARGET_IP" "$IPERF_DURATION_T3" "$IPERF_REPEATS_T3" MULTI))
assert_stream_lane_used "$CLIENT_LOG_T3B" "Test3 multipath stream"

# Hard aggregation gate: from the server's per-path bytes (tx+rx, so the
# direction does not matter), both live paths must carry more than FLOOR
# (100 KB, above handshake/probe noise) and the lighter >=20% of the heavier.
stats_mp="$(bench_query_control "$CTRL_PORT" get_status)"
agg_check="$(echo "$stats_mp" | python3 -c "
import sys, json
FLOOR = 100000
try:
    d = json.load(sys.stdin)
    # A path that closed (e.g. replaced after a failed validation) stays in
    # the list with the bytes it had, and one that is closing is not live
    # either; only live paths show the spread.
    paths = [p for p in d['clients'][0]['paths']
             if p.get('state_label') not in ('closing', 'closed')]
except Exception as e:
    print('FAIL parse: %s' % e); sys.exit()
loads = sorted(p.get('bytes_tx', 0) + p.get('bytes_rx', 0) for p in paths)
if len(loads) < 2:
    print('FAIL len<2 loads=%s' % loads); sys.exit()
lo, hi = loads[0], loads[-1]
share = (lo / hi) if hi else 0.0
if lo < FLOOR:
    print('FAIL underused lo=%d hi=%d (floor=%d)' % (lo, hi, FLOOR)); sys.exit()
if lo < 0.2 * hi:
    print('FAIL imbalanced lo=%d hi=%d minshare=%.2f' % (lo, hi, share)); sys.exit()
print('OK lo=%d hi=%d minshare=%.2f' % (lo, hi, share))
")"
echo "  per-path load (tx+rx): ${agg_check}"
if [ "${agg_check#OK}" != "$agg_check" ]; then
    echo "PASS: both paths carried meaningful load — aggregation confirmed (${agg_check})"
else
    echo "FAIL: per-path utilization check failed — traffic did not spread across paths (${agg_check})"
    echo "      raw get_status: $stats_mp"
    fail=1
fi

bench_stop_vpn
assert_series_floor MULTI "${MULTI_RESULTS[@]}"
MULTI_MBPS="$(avg_of "${MULTI_RESULTS[@]}")"
echo "  MULTI_MBPS: avg=${MULTI_MBPS} samples=(${MULTI_RESULTS[*]})"

# The 1.5x ratio is advisory: in the container the same good build measured
# 1.11x-1.72x from CPU contention alone. The minshare check above is the hard
# gate. Make it a gate again once a less contended baseline exists.
if awk -v b="$BEST_SINGLE_MBPS" 'BEGIN{exit !(b>0)}'; then
    AGG_RATIO="$(awk -v m="$MULTI_MBPS" -v b="$BEST_SINGLE_MBPS" 'BEGIN{printf "%.2f", m/b}')"
    echo "  ratio (multi/best_single): ${AGG_RATIO}x (advisory target >=1.5x, baseline=max-of-legs)"
    if awk -v r="$AGG_RATIO" 'BEGIN{exit !(r>=1.5)}'; then
        echo "ADVISORY PASS: multipath aggregation >= 1.5x best single path (ratio=${AGG_RATIO}x)"
    else
        echo "WARNING: multipath aggregation ${AGG_RATIO}x < 1.5x advisory target (container CPU-contention flake; minshare gate above is the hard proof — not failing the suite)"
    fi
else
    # A zero baseline is a broken measurement, not a flake.
    echo "FAIL: BEST_SINGLE_MBPS=0 — baseline iperf3 measurement failed, cannot compute ratio"
    fail=1
fi

# ─── Test 4/5 setup: rebuild single-path topology ─────────────────────────
# Tests 4 and 5 check close mapping, not scheduling: back to one path
# (bench_setup_netns_n recreates NS_SERVER, so re-add the alias).
cleanup_http_server
bench_setup_netns_n 1
bench_add_server_host_routes 1
ip netns exec "$NS_SERVER" ip addr add "${HTTP_TARGET_IP}/32" dev lo
N_PATHS=1

# ─── Test 4: TCP half-close (asymmetric-close row: shutdown(SHUT_WR)) ─────
echo ""
echo "=== Test 4: TCP half-close survives end-to-end (shutdown(SHUT_WR)) ==="
hybrid_run "$INI_STREAM" "$SERVER_LOG_T4" "$CLIENT_LOG_T4"

# The responder replies only after it sees the peer's FIN, so the reply
# arrives only if the half-close was not turned into a full close.
ip netns exec "$NS_SERVER" python3 -c "
import socket
s = socket.socket()
s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
s.bind(('0.0.0.0', ${HALFCLOSE_PORT}))
s.listen(1)
# Timeouts are the whole point of the blocker fix: if the tunnel is down or
# the half-close regression this test hunts eats the FIN, accept()/recv()
# would otherwise block forever and hang the suite (the unconditional
# 'wait' below can't return, the trap never fires, no tail-20 dump). A
# raised socket.timeout kills this process instead -> wait returns -> the
# client-side result mismatch is reported as a clean FAIL. The reply is only
# ever sent on the socket (never printed to stdout), so an exception path
# cannot accidentally emit 'reply-after-halfclose'.
s.settimeout(30)
conn, _ = s.accept()
conn.settimeout(30)
buf = b''
while True:
    chunk = conn.recv(4096)
    if not chunk:
        break  # peer FIN observed
    buf += chunk
conn.sendall(b'reply-after-halfclose\n')
conn.close()
" &
HALFCLOSE_RESPONDER_PID=$!

# Poll with ss, not a probe connect: the responder accepts exactly once.
halfclose_ready=0
for _ in $(seq 1 20); do
    if ip netns exec "$NS_SERVER" ss -ltn 2>/dev/null | grep -q ":${HALFCLOSE_PORT} "; then
        halfclose_ready=1
        break
    fi
    sleep 0.5
done

if [ "$halfclose_ready" -ne 1 ]; then
    echo "FAIL: half-close responder never became ready (port ${HALFCLOSE_PORT} not listening)"
    fail=1
    kill "$HALFCLOSE_RESPONDER_PID" 2>/dev/null || true
    wait "$HALFCLOSE_RESPONDER_PID" 2>/dev/null || true
    HALFCLOSE_RESPONDER_PID=""
else
    HALFCLOSE_RESULT="$(ip netns exec "$NS_CLIENT" timeout 20 python3 \
        "${SCRIPT_DIR}/hybrid_h2_halfclose_client.py" \
        "$HTTP_TARGET_IP" "$HALFCLOSE_PORT" 2>/dev/null || true)"
    wait "$HALFCLOSE_RESPONDER_PID" 2>/dev/null || true
    HALFCLOSE_RESPONDER_PID=""

    if [ "$HALFCLOSE_RESULT" = "reply-after-halfclose" ]; then
        echo "PASS: half-close reply received after peer FIN was observed server-side (reply-after-halfclose)"
    else
        echo "FAIL: half-close reply mismatch (got: '${HALFCLOSE_RESULT}')"
        fail=1
    fi
fi

# A RAW fallback would hide a half-close bug.
assert_stream_lane_used "$CLIENT_LOG_T4" "Test4 half-close stream"

bench_stop_vpn

# ─── Test 5: RST propagation (abortive-close row: RESET_STREAM) ──────────
echo ""
echo "=== Test 5: RST propagation (SO_LINGER{1,0} -> prompt client teardown) ==="
hybrid_run "$INI_STREAM" "$SERVER_LOG_T5" "$CLIENT_LOG_T5"

ip netns exec "$NS_SERVER" python3 "${SCRIPT_DIR}/hybrid_h2_rst_target.py" \
    "$RST_PORT" &
RST_TARGET_PID=$!

rst_target_ready=0
for _ in $(seq 1 20); do
    if ip netns exec "$NS_SERVER" ss -ltn 2>/dev/null | grep -q ":${RST_PORT} "; then
        rst_target_ready=1
        break
    fi
    sleep 0.5
done

if [ "$rst_target_ready" -ne 1 ]; then
    echo "FAIL: RST target never became ready (port ${RST_PORT} not listening)"
    fail=1
    kill "$RST_TARGET_PID" 2>/dev/null || true
    wait "$RST_TARGET_PID" 2>/dev/null || true
    RST_TARGET_PID=""
else
    # `timeout 10` turns a missed RST into a FAIL, not a hang. `</dev/null`:
    # some nc variants linger on an open stdin.
    ip netns exec "$NS_CLIENT" timeout 10 nc "$HTTP_TARGET_IP" "$RST_PORT" \
        </dev/null >"$RST_CLIENT_OUT" 2>/dev/null &
    RST_CLIENT_PID=$!

    # Let data flow first: a reader that never connected would also exit in <5s.
    sleep 1

    # A reader already dead (e.g. a graceful close, no RST) would read as a
    # fast teardown; fail here and skip the elapsed check.
    reader_alive=1
    if ! kill -0 "$RST_CLIENT_PID" 2>/dev/null; then
        echo "FAIL: Test 5 reader died before RST (spurious teardown during warm-up?)"
        fail=1
        reader_alive=0
    fi

    kill -TERM "$RST_TARGET_PID" 2>/dev/null || true
    RST_KILL_TS="$(date +%s.%N)"

    nc_rc=0
    wait "$RST_CLIENT_PID" 2>/dev/null || nc_rc=$?
    RST_CLIENT_PID=""
    RST_DONE_TS="$(date +%s.%N)"
    wait "$RST_TARGET_PID" 2>/dev/null || true
    RST_TARGET_PID=""

    RST_ELAPSED="$(awk -v a="$RST_KILL_TS" -v b="$RST_DONE_TS" 'BEGIN{printf "%.2f", b-a}')"
    RST_DATA_LINES="$(grep -c '^data$' "$RST_CLIENT_OUT" 2>/dev/null || true)"
    [ -n "$RST_DATA_LINES" ] || RST_DATA_LINES=0

    echo "  reader: exit_code=${nc_rc} (0=clean EOF, nonzero=reset/error — either is a valid abortive-close teardown)"
    echo "  reader: data_lines_before_teardown=${RST_DATA_LINES} elapsed=${RST_ELAPSED}s (threshold <5.0s)"

    if [ "$RST_DATA_LINES" -lt 1 ]; then
        echo "FAIL: client reader saw no data before teardown — can't distinguish RST-cut-a-live-flow from never-connected"
        fail=1
    else
        echo "PASS: client reader saw data flowing before the abort (${RST_DATA_LINES} lines)"
    fi

    if [ "$reader_alive" -ne 1 ]; then
        echo "  (skipping elapsed assertion — reader was already dead before the RST, see FAIL above)"
    elif awk -v e="$RST_ELAPSED" 'BEGIN{exit !(e<5.0)}'; then
        echo "PASS: client-side teardown was prompt (${RST_ELAPSED}s < 5.0s, well under the 300s idle-eviction default)"
    else
        echo "FAIL: client-side teardown took ${RST_ELAPSED}s (>=5.0s) — RST may not have propagated, client may have hung toward the idle sweep"
        fail=1
    fi
fi

assert_stream_lane_used "$CLIENT_LOG_T5" "Test5 RST stream"

bench_stop_vpn

# ─── Test 6: tcp=auto sticky per-flow lane decision across a live path
#      bring-up ───────────────────────────────────────────────────────────
echo ""
echo "=== Test 6: tcp=auto sticky per-flow lane decision across a live path bring-up ==="

# Two paths, but path 1's client link starts down: the client accepts a
# --path whose interface exists but is down, and a down link cannot complete
# PATH_CHALLENGE, so active_paths_count() stays 1 until the test brings it up.
cleanup_http_server
bench_setup_netns_n 2
bench_add_server_host_routes 2
ip netns exec "$NS_SERVER" ip addr add "${HTTP_TARGET_IP}/32" dev lo

LANE_PATH1_CLIENT_VETH="$(bench_path_veth_client 1)"
ip netns exec "$NS_CLIENT" ip link set "$LANE_PATH1_CLIENT_VETH" down

N_PATHS=2
hybrid_run "$INI_T6" "$SERVER_LOG_T6" "$CLIENT_LOG_T6"

# The client's tunnel address (default TUN mqvpn0): the peer a sticky-RAW
# flow shows at the target.
CLIENT_TUN_IP="$(ip netns exec "$NS_CLIENT" ip -4 addr show dev mqvpn0 \
    | grep -oP 'inet \K[0-9.]+' | head -1)"
if [ -z "$CLIENT_TUN_IP" ]; then
    echo "FAIL: could not determine the client's tunnel-assigned address (dev mqvpn0)"
    fail=1
else
    echo "  client tunnel address: ${CLIENT_TUN_IP}"
fi

# ── flow_a: opened while only path 0 is up — tcp=auto must route it RAW ──
ip netns exec "$NS_SERVER" python3 "${SCRIPT_DIR}/hybrid_h2_lane_responder.py" \
    "$LANE_PORT_A" "$LANE_PEER_A_FILE" "$LANE_BYTES_A_FILE" &
LANE_RESPONDER_A_PID=$!

if ! wait_for_listening_port "$NS_SERVER" "$LANE_PORT_A" 20; then
    echo "FAIL: Test 6 flow_a responder never became ready (port ${LANE_PORT_A} not listening)"
    fail=1
else
    ip netns exec "$NS_CLIENT" python3 "${SCRIPT_DIR}/hybrid_h2_lane_sender.py" \
        "$HTTP_TARGET_IP" "$LANE_PORT_A" &
    LANE_SENDER_A_PID=$!

    if ! wait_for_nonempty_file "$LANE_PEER_A_FILE" 20; then
        echo "FAIL: flow_a's connection never reached the target within 20s"
        fail=1
    else
        LANE_PEER_A="$(cat "$LANE_PEER_A_FILE")"
        echo "  flow_a peer address observed at target: ${LANE_PEER_A}"
        if [ -n "$CLIENT_TUN_IP" ] && [ "$LANE_PEER_A" = "$CLIENT_TUN_IP" ]; then
            echo "PASS: flow_a arrived as an unmodified forwarded packet (peer == client tunnel address) — sticky-RAW with 1 path, as tcp=auto requires"
        else
            echo "FAIL: flow_a peer ($LANE_PEER_A) != client tunnel address ($CLIENT_TUN_IP) — flow_a did NOT take the RAW path with only 1 active path"
            fail=1
        fi
    fi
fi

# flow_a's sticky-RAW verdict leaves a marker in the client's flow table.
if wait_for_log "$CLIENT_LOG_T6" 'raw_markers=[1-9][0-9]*' 40; then
    parse_raw_markers "$CLIENT_LOG_T6" || true
    echo "PASS: [STATUS] reports nonzero raw_markers_active (raw_markers=$RAW_MARKERS) after flow_a's sticky-RAW verdict"
else
    echo "FAIL: no [STATUS] line with nonzero raw_markers_active within 40s"
    parse_raw_markers "$CLIENT_LOG_T6" \
        && echo "      last raw_markers value: $RAW_MARKERS" \
        || echo "      (no raw_markers line at all)"
    fail=1
fi

# flow_a's byte count before path 1 comes up.
sleep 1
LANE_BYTES_A_BEFORE="$(cat "$LANE_BYTES_A_FILE" 2>/dev/null || echo 0)"
[ -n "$LANE_BYTES_A_BEFORE" ] || LANE_BYTES_A_BEFORE=0
echo "  flow_a bytes received at target before path bring-up: ${LANE_BYTES_A_BEFORE}"

# ── Bring path 1 up live ──
ip netns exec "$NS_CLIENT" ip link set "$LANE_PATH1_CLIENT_VETH" up
# Taking the link down flushed path 1's /32 route to the server; restore it.
# Not bench_add_server_host_routes: its `ip addr add` fails under set -e when
# the address already exists.
ip netns exec "$NS_CLIENT" ip route replace "${IP_A_SERVER_ADDR}/32" \
    via "$(bench_path_server_ip 1)" dev "$LANE_PATH1_CLIENT_VETH" \
    metric 101 2>/dev/null || true

if wait_for_log "$CLIENT_LOG_T6" 'path\[1\] activated' 60; then
    echo "PASS: path 1 activated live (control-API-free signal — the client runs no control port; see Step 0 investigation)"
else
    echo "FAIL: no \"path[1] activated\" log line within 60s of bringing path 1 up"
    fail=1
fi

# ── With path 1 up and before flow_b exists, flow_a must keep growing:
#    re-evaluating it would stall it (see the header). ──
sleep 2
LANE_BYTES_A_MID="$(cat "$LANE_BYTES_A_FILE" 2>/dev/null || echo 0)"
[ -n "$LANE_BYTES_A_MID" ] || LANE_BYTES_A_MID=0
echo "  flow_a bytes received at target after path bring-up (flow_b not yet open): ${LANE_BYTES_A_MID}"
if [ "$LANE_BYTES_A_MID" -gt "$LANE_BYTES_A_BEFORE" ]; then
    echo "PASS: flow_a kept making progress after path 1 came up, alone (sticky RAW held, not re-evaluated)"
else
    echo "FAIL: flow_a stalled after path 1 came up (${LANE_BYTES_A_BEFORE} -> ${LANE_BYTES_A_MID}) — possible reclassification breaking the flow"
    fail=1
fi

# ── flow_b: opened with 2 paths active — tcp=auto must use the TCP lane ──
ip netns exec "$NS_SERVER" python3 "${SCRIPT_DIR}/hybrid_h2_lane_responder.py" \
    "$LANE_PORT_B" "$LANE_PEER_B_FILE" "$LANE_BYTES_B_FILE" &
LANE_RESPONDER_B_PID=$!

if ! wait_for_listening_port "$NS_SERVER" "$LANE_PORT_B" 20; then
    echo "FAIL: Test 6 flow_b responder never became ready (port ${LANE_PORT_B} not listening)"
    fail=1
else
    ip netns exec "$NS_CLIENT" python3 "${SCRIPT_DIR}/hybrid_h2_lane_sender.py" \
        "$HTTP_TARGET_IP" "$LANE_PORT_B" &
    LANE_SENDER_B_PID=$!

    if ! wait_for_nonempty_file "$LANE_PEER_B_FILE" 20; then
        echo "FAIL: flow_b's connection never reached the target within 20s"
        fail=1
    else
        LANE_PEER_B="$(cat "$LANE_PEER_B_FILE")"
        echo "  flow_b peer address observed at target: ${LANE_PEER_B}"
        if [ -n "$CLIENT_TUN_IP" ] && [ "$LANE_PEER_B" != "$CLIENT_TUN_IP" ]; then
            echo "PASS: flow_b arrived via the server's own egress connect() (peer != client tunnel address) — real TCP lane with 2 paths, as tcp=auto requires"
        else
            echo "FAIL: flow_b peer ($LANE_PEER_B) == client tunnel address ($CLIENT_TUN_IP) — flow_b did NOT take the TCP lane with 2 active paths"
            fail=1
        fi
    fi

    sleep 1
    LANE_BYTES_B="$(cat "$LANE_BYTES_B_FILE" 2>/dev/null || echo 0)"
    [ -n "$LANE_BYTES_B" ] || LANE_BYTES_B=0
    if [ "$LANE_BYTES_B" -gt 0 ]; then
        echo "PASS: flow_b is exchanging data on the TCP lane (${LANE_BYTES_B} bytes)"
    else
        echo "FAIL: flow_b's TCP-lane connection accepted but never exchanged data"
        fail=1
    fi

    # flow_b is long-lived, so tcp_flows_active must be nonzero now.
    if wait_for_log "$CLIENT_LOG_T6" 'flows act/tot/rej=[1-9][0-9]*/' 40; then
        parse_flows "$CLIENT_LOG_T6" || true
        echo "PASS: [STATUS] reports nonzero tcp_flows_active (act=$FLOWS_ACT tot=$FLOWS_TOT rej=$FLOWS_REJ) while flow_b is open"
    else
        echo "FAIL: no [STATUS] line with nonzero tcp_flows_active within 40s"
        parse_flows "$CLIENT_LOG_T6" \
            && echo "      last flows line: act=$FLOWS_ACT tot=$FLOWS_TOT rej=$FLOWS_REJ" \
            || echo "      (no flows line at all)"
        fail=1
    fi
fi

# ── flow_a must still be sticky-RAW and growing alongside flow_b. ──
sleep 2
LANE_BYTES_A_AFTER="$(cat "$LANE_BYTES_A_FILE" 2>/dev/null || echo 0)"
[ -n "$LANE_BYTES_A_AFTER" ] || LANE_BYTES_A_AFTER=0
LANE_PEER_A_FINAL="$(cat "$LANE_PEER_A_FILE" 2>/dev/null || echo "")"
echo "  flow_a bytes received at target after flow_b opened: ${LANE_BYTES_A_AFTER} (peer still: ${LANE_PEER_A_FINAL})"
if [ "$LANE_BYTES_A_AFTER" -gt "$LANE_BYTES_A_MID" ] && [ "$LANE_PEER_A_FINAL" = "$CLIENT_TUN_IP" ]; then
    echo "PASS: flow_a stayed sticky-RAW and kept flowing for the whole test, even alongside a real TCP-lane flow"
else
    echo "FAIL: flow_a did not keep flowing as a stable sticky-RAW flow to the end (${LANE_BYTES_A_MID} -> ${LANE_BYTES_A_AFTER}, peer=${LANE_PEER_A_FINAL})"
    fail=1
fi

# ── flow_a's sticky-RAW packets must count in the raw lane. It sends
#    ~5 pkt/s for the whole test, so raw >= 10 (`[1-9][0-9]+`) is well above
#    the few tunnel-setup pings. ──
if wait_for_log "$CLIENT_LOG_T6" 'lanes tcp/dgram/raw=[0-9]+/[0-9]+/[1-9][0-9]+' 40; then
    parse_lanes "$CLIENT_LOG_T6" || true
    echo "PASS: [STATUS] raw lane counts flow_a's sticky-RAW TCP packets (tcp=$LANE_TCP dgram=$LANE_DGRAM raw=$LANE_RAW) — tcp+dgram+raw partition holds"
else
    echo "FAIL: raw lane never reached >=10 despite a continuous sticky-RAW flow — TCP-candidate-to-RAW packets not counted (partition broken)"
    parse_lanes "$CLIENT_LOG_T6" \
        && echo "      last lanes line: tcp=$LANE_TCP dgram=$LANE_DGRAM raw=$LANE_RAW" \
        || echo "      (no lanes line at all)"
    fail=1
fi

for pid in "$LANE_SENDER_A_PID" "$LANE_SENDER_B_PID" \
    "$LANE_RESPONDER_A_PID" "$LANE_RESPONDER_B_PID"; do
    if [ -n "$pid" ] && kill -0 "$pid" 2>/dev/null; then
        kill "$pid" 2>/dev/null || true
        wait "$pid" 2>/dev/null || true
    fi
done
LANE_SENDER_A_PID=""; LANE_SENDER_B_PID=""
LANE_RESPONDER_A_PID=""; LANE_RESPONDER_B_PID=""

bench_stop_vpn

# ─── Test 8: IPv6 TCP lane (aggregation across 2 paths + failover) ───────
echo ""
echo "=== Test 8: IPv6 TCP lane (aggregation across 2 paths + failover) ==="

cleanup_http_server
bench_setup_netns_n 2
bench_add_server_host_routes 2

# Some container images disable IPv6 by sysctl.
ip netns exec "$NS_SERVER" sysctl -w net.ipv6.conf.all.disable_ipv6=0 >/dev/null 2>&1 || true
ip netns exec "$NS_CLIENT" sysctl -w net.ipv6.conf.all.disable_ipv6=0 >/dev/null 2>&1 || true

ip netns exec "$NS_SERVER" ip -6 addr add "${V6_EGRESS_IP}/128" dev lo

# Shape both legs, or the load-share check below is a coin flip (see the
# header on the MinRTT fallback). Measured: unshaped minshare 0.00-0.39 and
# sensitive to the lwIP window; shaped 0.72-0.86 against the 0.2 threshold.
# Apply after bench_setup_netns_n (it recreates the qdiscs) and before the
# tunnel. The profile is read again here so Test 8 does not depend on Test 3.
NETEM_PROFILE_T8="lte_starlink"
NETEM_SPEC_T8="${BENCH_ENV_NETEM[$NETEM_PROFILE_T8]}"
echo "  profile=${NETEM_PROFILE_T8} pathA='${NETEM_SPEC_T8%%|*}' pathB='${NETEM_SPEC_T8#*|}'"
bench_apply_netem "${NETEM_SPEC_T8%%|*}" "${NETEM_SPEC_T8#*|}"

N_PATHS=2
hybrid_run "$INI_T8" "$SERVER_LOG_T8" "$CLIENT_LOG_T8"

# Require 2 QUIC-validated paths, as in Test 3.
observed_paths_t8=$(bench_wait_for_n_paths 2 20 "$CTRL_PORT") && pc_rc_t8=0 || pc_rc_t8=$?
if [ "$pc_rc_t8" -eq 0 ]; then
    echo "PASS: server control API confirms n_paths=${observed_paths_t8}"
else
    echo "FAIL: server control API reports n_paths=${observed_paths_t8} (expected >=2, rc=$pc_rc_t8)"
    fail=1
fi

# The v6 ADDRESS_ASSIGN can arrive after bench_wait_tunnel's v4 check.
v6_ready=0
for _ in $(seq 1 20); do
    if ip netns exec "$NS_CLIENT" ping -6 -c 1 -W 1 "$V6_TUNNEL_SERVER_IP" >/dev/null 2>&1; then
        v6_ready=1
        break
    fi
    sleep 1
done
if [ "$v6_ready" -ne 1 ]; then
    echo "FAIL: IPv6 tunnel address never became reachable (ping6 to ${V6_TUNNEL_SERVER_IP} failed after 20s)"
    fail=1
else
    echo "OK: IPv6 tunnel reachable (${V6_TUNNEL_SERVER_IP})"
fi

# ── Aggregation: one iperf3 -6 burst, then Test 3's load-share check with a
#    floor of 50 KB (a single burst moves fewer bytes). ──
IPERF_DURATION_T8=6
V6_IPERF_MBPS="$(run_iperf3_v6_through_tunnel "$V6_EGRESS_IP" "$IPERF_DURATION_T8")"
echo "  IPv6 iperf3 (both paths active): ${V6_IPERF_MBPS} Mbps"
if awk -v m="$V6_IPERF_MBPS" 'BEGIN{exit !(m>0)}'; then
    echo "OK: IPv6 iperf3 measurement produced a nonzero sample"
else
    echo "FAIL: IPv6 iperf3 measurement returned 0.0 Mbps — measurement broken"
    fail=1
fi

assert_stream_lane_used "$CLIENT_LOG_T8" "Test8 v6 stream"

stats_t8="$(bench_query_control "$CTRL_PORT" get_status)"
agg_check_t8="$(echo "$stats_t8" | python3 -c "
import sys, json
# Half of Test 3's 100000 floor: this phase is a single ~6s iperf3 burst,
# not Test 3's repeated run_iperf3_repeated series, so fewer per-path bytes
# accumulate before the get_status snapshot — while still being far above
# handshake/probe noise (an idle path can't reach 50 KB on control frames).
# Measured under the netem profile applied above: the LIGHTER path carried
# 31.9-33.5 MB across 4 runs, so the floor sits ~640x below the observed
# value and is doing what it is meant to do (catch a dead path), not
# gatekeeping throughput.
FLOOR = 50000
try:
    d = json.load(sys.stdin)
    # A path that closed (e.g. replaced after a failed validation) stays in
    # the list with the bytes it had, and one that is closing is not live
    # either; only live paths show the spread.
    paths = [p for p in d['clients'][0]['paths']
             if p.get('state_label') not in ('closing', 'closed')]
except Exception as e:
    print('FAIL parse: %s' % e); sys.exit()
loads = sorted(p.get('bytes_tx', 0) + p.get('bytes_rx', 0) for p in paths)
if len(loads) < 2:
    print('FAIL len<2 loads=%s' % loads); sys.exit()
lo, hi = loads[0], loads[-1]
share = (lo / hi) if hi else 0.0
if lo < FLOOR:
    print('FAIL underused lo=%d hi=%d (floor=%d)' % (lo, hi, FLOOR)); sys.exit()
if lo < 0.2 * hi:
    print('FAIL imbalanced lo=%d hi=%d minshare=%.2f' % (lo, hi, share)); sys.exit()
print('OK lo=%d hi=%d minshare=%.2f' % (lo, hi, share))
")"
echo "  per-path load (tx+rx) after IPv6 iperf3 burst: ${agg_check_t8}"
if [ "${agg_check_t8#OK}" != "$agg_check_t8" ]; then
    echo "PASS: both paths carried meaningful load from IPv6 TCP-lane traffic (${agg_check_t8})"
else
    echo "FAIL: per-path utilization check failed for IPv6 traffic (${agg_check_t8})"
    echo "      raw get_status: $stats_t8"
    fail=1
fi

# ── Failover: a long-lived v6 TCP-lane flow must keep flowing after path 0's
#    link goes down. ──
ip netns exec "$NS_SERVER" python3 "${SCRIPT_DIR}/hybrid_h2_lane_responder.py" \
    "$V6_LANE_PORT" "" "$V6_BYTES_FILE" "$V6_EGRESS_IP" &
V6_SINK_PID=$!

if ! wait_for_listening_port "$NS_SERVER" "$V6_LANE_PORT" 20; then
    echo "FAIL: Test 8 IPv6 sink never became ready (port ${V6_LANE_PORT} not listening)"
    fail=1
else
    ip netns exec "$NS_CLIENT" python3 "${SCRIPT_DIR}/hybrid_h2_lane_sender.py" \
        "$V6_EGRESS_IP" "$V6_LANE_PORT" 4096 0.05 &
    V6_SOURCE_PID=$!

    if ! wait_for_nonempty_file "$V6_BYTES_FILE" 20; then
        echo "FAIL: Test 8 IPv6 flow never started exchanging data within 20s"
        fail=1
    else
        # Long-lived flow, so tcp_flows_active must be nonzero.
        if wait_for_log "$CLIENT_LOG_T8" 'flows act/tot/rej=[1-9][0-9]*/' 40; then
            parse_flows "$CLIENT_LOG_T8" || true
            echo "PASS: [STATUS] reports nonzero tcp_flows_active (act=$FLOWS_ACT tot=$FLOWS_TOT rej=$FLOWS_REJ) for the open IPv6 flow"
        else
            echo "FAIL: no [STATUS] line with nonzero tcp_flows_active within 40s"
            parse_flows "$CLIENT_LOG_T8" \
                && echo "      last flows line: act=$FLOWS_ACT tot=$FLOWS_TOT rej=$FLOWS_REJ" \
                || echo "      (no flows line at all)"
            fail=1
        fi

        stats_json_t8="$(bench_query_control "$CTRL_PORT" get_stats)"
        srv_active_t8="$(echo "$stats_json_t8" | jq -r '.tcp_flows_active // -1' 2>/dev/null || echo -1)"
        if [ "$srv_active_t8" -ge 1 ] 2>/dev/null; then
            echo "PASS: server get_stats reports tcp_flows_active=${srv_active_t8} (>=1) for the IPv6 egress flow"
        else
            echo "FAIL: server get_stats reports tcp_flows_active=${srv_active_t8} (expected >=1)"
            echo "      raw response: $stats_json_t8"
            fail=1
        fi

        sleep 1
        V6_BYTES_BEFORE="$(cat "$V6_BYTES_FILE" 2>/dev/null || echo 0)"
        [ -n "$V6_BYTES_BEFORE" ] || V6_BYTES_BEFORE=0
        echo "  IPv6 flow bytes received before failover: ${V6_BYTES_BEFORE}"

        # Path 0's link down; path 1 must carry the connection on.
        ip netns exec "$NS_CLIENT" ip link set "$(bench_path_veth_client 0)" down
        sleep 3

        V6_BYTES_AFTER="$(cat "$V6_BYTES_FILE" 2>/dev/null || echo 0)"
        [ -n "$V6_BYTES_AFTER" ] || V6_BYTES_AFTER=0
        echo "  IPv6 flow bytes received after path 0 down: ${V6_BYTES_AFTER}"
        if [ "$V6_BYTES_AFTER" -gt "$V6_BYTES_BEFORE" ]; then
            echo "PASS: IPv6 TCP-lane flow kept flowing after path 0 was dropped (failover, no stall)"
        else
            echo "FAIL: IPv6 TCP-lane flow stalled after path 0 was dropped (${V6_BYTES_BEFORE} -> ${V6_BYTES_AFTER})"
            fail=1
        fi

        # Restore path 0 for bench_cleanup.
        ip netns exec "$NS_CLIENT" ip link set "$(bench_path_veth_client 0)" up
    fi
fi

for pid in "$V6_SOURCE_PID" "$V6_SINK_PID"; do
    if [ -n "$pid" ] && kill -0 "$pid" 2>/dev/null; then
        kill "$pid" 2>/dev/null || true
        wait "$pid" 2>/dev/null || true
    fi
done
V6_SOURCE_PID=""; V6_SINK_PID=""

bench_stop_vpn

fi # ← end of functional phases, part 2 (opened before Test 3)

# ─── Verdict ───────────────────────────────────────────────────────────────
echo ""
if [ "$fail" -ne 0 ]; then
    echo "RESULT: FAIL"
    echo "--- Client log Test1 (last 20) ---"; tail -20 "$CLIENT_LOG_T1"
    echo "--- Server log Test1 (last 20) ---"; tail -20 "$SERVER_LOG_T1"
    echo "--- Client log T1B (last 20) ---"; tail -20 "$CLIENT_LOG_T1B"
    echo "--- Server log T1B (last 20) ---"; tail -20 "$SERVER_LOG_T1B"
    echo "--- Client log T1C (last 20) ---"; tail -20 "$CLIENT_LOG_T1C"
    echo "--- Server log T1C (last 20) ---"; tail -20 "$SERVER_LOG_T1C"
    echo "--- Client log T7A (last 20) ---"; tail -20 "$CLIENT_LOG_T7A"
    echo "--- Client log T7B (last 20) ---"; tail -20 "$CLIENT_LOG_T7B"
    echo "--- Server log T7B (last 20) ---"; tail -20 "$SERVER_LOG_T7B"
    echo "--- Client log T2A (last 20) ---"; tail -20 "$CLIENT_LOG_T2A"
    echo "--- Client log T2B (last 20) ---"; tail -20 "$CLIENT_LOG_T2B"
    echo "--- Client log T3A (last 20) ---"; tail -20 "$CLIENT_LOG_T3A"
    echo "--- Client log T3B (last 20) ---"; tail -20 "$CLIENT_LOG_T3B"
    echo "--- Server log T3B (last 20) ---"; tail -20 "$SERVER_LOG_T3B"
    echo "--- Client log T4 (last 20) ---"; tail -20 "$CLIENT_LOG_T4"
    echo "--- Server log T4 (last 20) ---"; tail -20 "$SERVER_LOG_T4"
    echo "--- Client log T5 (last 20) ---"; tail -20 "$CLIENT_LOG_T5"
    echo "--- Server log T5 (last 20) ---"; tail -20 "$SERVER_LOG_T5"
    echo "--- Client log T6 (last 30) ---"; tail -30 "$CLIENT_LOG_T6"
    echo "--- Server log T6 (last 20) ---"; tail -20 "$SERVER_LOG_T6"
    echo "--- Client log T8 (last 30) ---"; tail -30 "$CLIENT_LOG_T8"
    echo "--- Server log T8 (last 20) ---"; tail -20 "$SERVER_LOG_T8"
    exit 1
fi
echo "RESULT: PASS"
exit 0

#!/bin/bash
# SPDX-License-Identifier: Apache-2.0
# Copyright (c) 2026 mp0rta and mqvpn contributors
# run_udp_gso_bench.sh — UdpGso / UdpGro A/B/C/D benchmark: throughput,
# CPU cost, receive-side counters, and latency
#
# Compares `udp_gso` (TX GSO / batched send, src/bind/posix_offload.c) and
# `udp_gro` (RX GRO, mqvpn_udp_gro_enable()) as runtime toggles on the same
# binary, so no arm differs by build; the binary path and sha256 are printed.
#
# Arms (2-path netns topology of run_udp_gso_config_test.sh, fresh each run):
#   A. "default"   — no -C; both knobs default to true.
#   B. "disabled"  — UdpGso=false (same INI as run_udp_gso_config_test.sh Arm B).
#   C. "gro_off"   — UdpGro=false (same INI as run_udp_gso_config_test.sh Arm C).
#   D. "both_off"  — both false: neither offload wired.
# Each run checks both logs for the "udp-gso: " and "udp-gro: " markers, so
# the table shows which code path actually ran, not just which flags were set.
#
# Per run:
#   - iperf3 TCP upload (client -> server). Upload drives the client's UDP TX
#     path (GSO) and the server's UDP RX path (GRO).
#   - CPU of both mqvpn processes over the iperf3 window: pidstat when
#     present, else /proc/[pid]/stat utime+stime. Both count all threads.
#   - "udp-tx: sends=N datagrams=M" teardown line from both logs:
#     datagrams/sends is the achieved batching factor. The startup "udp-gso: "
#     marker only reports the kernel probe, so this is the only evidence GSO
#     batched anything.
#   - "udp-rx: receives=N datagrams=M" teardown line (read after the process
#     is reaped; missing means the run carried no traffic, reported as "NA"),
#     Udp InErrors/RcvbufErrors deltas from /proc/net/snmp, and the effective
#     SO_RCVBUF from `ss -uln -m` (Linux clamps the unchecked request to
#     rmem_max). Diagnostic only, never a gate.
#   - Latency under load, arms "default" and "gro_off" only (the pair that
#     isolates UdpGro; GRO cannot change anything on an idle link): ping runs
#     during iperf3, its rtt summary is recorded, raw output kept in
#     ${LOG_DIR}/ping_<tag>.txt.
#   - N runs per arm (default 3), medians for throughput/CPU. Arms alternate
#     run by run to spread drift (thermal, warmup) evenly.
#
# Output: tables on stdout, also appended under ci_sweep_results/ (transient;
# this script does not write bench_results/).
#
# REQUIRES: root, iperf3, python3, openssl, ping. pidstat is optional.
#
# Local maintainer tool, not in CI. Numbers never fail the run, but it exits
# nonzero after printing if a sanitizer error fired, a "udp-gso: " /
# "udp-gro: " marker did not match its arm (see MARKER_FAIL), or every run
# failed.
#
# --- Optional shaped mode (UDP_GSO_BENCH_NETEM=1) ---
# On a bare netns sends never block, so write_mmsg_ex only sees vlen==1 and
# GSO cannot win. With netem delay + rate cap, cwnd/pacing queue datagrams
# into real batches. Same profile on both paths and directions; one
# invocation is all shaped or all unshaped. With the link saturated, compare
# CPU% at equal throughput, not raw throughput.
#
# Usage:
#   sudo bash scripts/ci_e2e/run_udp_gso_bench.sh [path/to/mqvpn] [duration_s] [runs]
# Defaults: build/mqvpn, 10 s, 3 runs per arm.
# Env: IPERF_STREAMS (default 4) — iperf3 -P.
# Env: UDP_GSO_BENCH_NETEM (default 0) — 1 enables shaped mode.
# Env: NETEM_DELAY (default 20ms), NETEM_RATE (default 300mbit) — shaped mode only.

set -e

SCRIPT_DIR="$(cd "$(dirname "$0")" && pwd)"
source "${SCRIPT_DIR}/sanitizer_check.sh"
source "${SCRIPT_DIR}/../../benchmarks/bench_env_setup.sh"

MQVPN="${1:-${MQVPN:-${SCRIPT_DIR}/../../build/mqvpn}}"
DURATION="${2:-10}"
RUNS="${3:-3}"
IPERF_STREAMS="${IPERF_STREAMS:-4}"
UDP_GSO_BENCH_NETEM="${UDP_GSO_BENCH_NETEM:-0}"
NETEM_DELAY="${NETEM_DELAY:-20ms}"
NETEM_RATE="${NETEM_RATE:-300mbit}"

if [[ "$EUID" -ne 0 ]]; then
    echo "ERROR: must run as root (sudo)" >&2
    exit 2
fi

if ! [[ "$DURATION" =~ ^[0-9]+$ ]] || [ "$DURATION" -lt 1 ]; then
    echo "ERROR: duration_s must be a positive integer, got '$DURATION'" >&2
    exit 2
fi
if ! [[ "$RUNS" =~ ^[0-9]+$ ]] || [ "$RUNS" -lt 1 ]; then
    echo "ERROR: runs must be a positive integer, got '$RUNS'" >&2
    exit 2
fi
if [[ "$UDP_GSO_BENCH_NETEM" != "0" && "$UDP_GSO_BENCH_NETEM" != "1" ]]; then
    echo "ERROR: UDP_GSO_BENCH_NETEM must be 0 or 1, got '$UDP_GSO_BENCH_NETEM'" >&2
    exit 2
fi

# Same profile on both paths and directions; no per-path asymmetry here.
NETEM_PROFILE="delay ${NETEM_DELAY} rate ${NETEM_RATE}"

# Resolves $MQVPN to a realpath and checks each dep is on PATH.
bench_check_test_deps iperf3 python3 openssl ping

HAVE_PIDSTAT=0
if command -v pidstat >/dev/null 2>&1; then
    HAVE_PIDSTAT=1
fi
CLK_TCK="$(getconf CLK_TCK)"

LOG_DIR="$(mktemp -d)"
RAW_RESULTS="$(mktemp)"
SANITIZER_FAIL=0
# Set by check_offload_marker() when a "udp-gso: " / "udp-gro: " marker does
# not match its arm: that run measured the wrong code path. Checked at exit.
MARKER_FAIL=0

OUT_DIR="${SCRIPT_DIR}/../../ci_sweep_results"
mkdir -p "$OUT_DIR"
RESULT_FILE="${OUT_DIR}/udp_gso_bench_$(date +%Y%m%d_%H%M%S).txt"
: > "$RESULT_FILE"

# Echo to stdout and the file without a pipe (a pipe can SIGPIPE the writer
# under pipefail).
log_line() {
    printf '%s\n' "$1"
    printf '%s\n' "$1" >> "$RESULT_FILE"
}

# Preserve logs on failure, reap netns/procs, and fail the run on any
# sanitizer error even if every arm's own checks passed.
cleanup() {
    local _rc=$?
    bench_cleanup
    # MARKER_FAIL / SANITIZER_FAIL can be set while $_rc is 0, so keep the
    # logs for those too.
    if (( _rc != 0 || MARKER_FAIL != 0 || SANITIZER_FAIL != 0 )); then
        echo "Logs preserved at: $LOG_DIR" >&2
    else
        rm -rf "$LOG_DIR"
    fi
    rm -f "$RAW_RESULTS"
    if (( MARKER_FAIL != 0 )); then
        echo "FAIL: udp-gso/udp-gro marker mismatch detected in one or more runs (see FAIL lines above)" >&2
        exit 1
    fi
    if (( SANITIZER_FAIL != 0 )); then
        echo "FAIL: sanitizer errors detected" >&2
        exit 1
    fi
}
trap cleanup EXIT
echo "Logs: $LOG_DIR"

# --- Header facts: binary identity. Every launch below execs this file. ---
BIN_SHA256="$(sha256sum "$MQVPN" | awk '{print $1}')"
KERNEL="$(uname -r)"
RUN_DATE="$(date -Iseconds)"

# --- Per-arm INIs, same as run_udp_gso_config_test.sh's Arm B/C fixtures. ---
DISABLED_INI="${LOG_DIR}/udp_gso_false.ini"
cat >"$DISABLED_INI" <<EOF
[Advanced]
UdpGso = false
EOF

GRO_OFF_INI="${LOG_DIR}/udp_gro_false.ini"
cat >"$GRO_OFF_INI" <<EOF
[Advanced]
UdpGro = false
EOF

# both_off is the true pre-#167 baseline: neither offload wired at all.
BOTH_OFF_INI="${LOG_DIR}/udp_both_off.ini"
cat >"$BOTH_OFF_INI" <<EOF
[Advanced]
UdpGso = false
UdpGro = false
EOF

# --- Arm sequence: default, disabled, gro_off, both_off, repeated RUNS
#     times, to spread drift evenly. ---
ARM_SEQUENCE=()
for (( i = 0; i < RUNS; i++ )); do
    ARM_SEQUENCE+=("default" "disabled" "gro_off" "both_off")
done

log_line "================================================================"
log_line " UdpGso / UdpGro A/B/C/D bench (throughput + CPU + receive-side)"
log_line " Binary:   $MQVPN"
log_line " SHA256:   $BIN_SHA256"
log_line " Kernel:   $KERNEL"
log_line " Date:     $RUN_DATE"
log_line " Duration: ${DURATION}s per run, iperf3 TCP -P ${IPERF_STREAMS}, ${RUNS} runs/arm"
log_line " CPU tool: $([ "$HAVE_PIDSTAT" -eq 1 ] && echo "pidstat" || echo "/proc/[pid]/stat fallback (pidstat not found)")"
if [ "$UDP_GSO_BENCH_NETEM" -eq 1 ]; then
    log_line " Netem:    ON  (both paths, both directions: ${NETEM_PROFILE})"
    log_line " NOTE:     shaped mode: compare CPU% at equal tput; expect GSO/GRO arms lower"
else
    log_line " Netem:    OFF (unshaped netns — set UDP_GSO_BENCH_NETEM=1 to shape)"
fi
log_line " Arm order (alternating): ${ARM_SEQUENCE[*]}"
log_line "================================================================"

# --- Client launcher with extra-flags support ---
# bench_start_vpn_client takes no extra flags, so -C cannot go through it.
# Same flags as bench_start_vpn_client plus an extra_flags passthrough.
start_client() {
    local extra_flags="$1"
    local client_log="$2"

    if [ -n "$_BENCH_CLIENT_PID" ] && kill -0 "$_BENCH_CLIENT_PID" 2>/dev/null; then
        kill "$_BENCH_CLIENT_PID" 2>/dev/null || true
        wait "$_BENCH_CLIENT_PID" 2>/dev/null || true
        _BENCH_CLIENT_PID=""
    fi

    # shellcheck disable=SC2086  # extra_flags is intentionally word-split
    ip netns exec "$NS_CLIENT" "$MQVPN" \
        --mode client \
        --server "${IP_A_SERVER_ADDR}:${VPN_LISTEN_PORT}" \
        --path "$VETH_A0" --path "$VETH_B0" \
        --auth-key "$_BENCH_PSK" \
        --scheduler "$BENCH_SCHEDULER" \
        --insecure \
        --log-level "$BENCH_LOG_LEVEL" \
        $extra_flags \
        >"$client_log" 2>&1 &
    _BENCH_CLIENT_PID=$!
    sleep 2

    if ! kill -0 "$_BENCH_CLIENT_PID" 2>/dev/null; then
        echo "  ERROR: client process died; tail of $client_log:" >&2
        tail -30 "$client_log" >&2
        return 1
    fi
    return 0
}

# Sanitizer-check both endpoints and clear the PID vars so the next
# bench_cleanup does not re-kill a reaped process. A sanitizer failure sets
# SANITIZER_FAIL (checked at exit) instead of dropping the run's data.
finish_run() {
    local desc="$1" server_log="$2" client_log="$3"
    stop_and_check_sanitizer "$_BENCH_CLIENT_PID" "${desc} client" "$client_log" \
        || SANITIZER_FAIL=1
    stop_and_check_sanitizer "$_BENCH_SERVER_PID" "${desc} server" "$server_log" \
        || SANITIZER_FAIL=1
    _BENCH_CLIENT_PID=""
    _BENCH_SERVER_PID=""
}

# --- CPU measurement helpers ---
#
# pidstat's "Average:" line is `Average: UID PID %usr %system %guest %wait
# %CPU CPU Command`, so %CPU is awk $8. It has no timestamp field; the
# S_TIME_FORMAT=ISO is only for reading the raw per-sample files by hand.
# Both pidstat and /proc/[pid]/stat count all threads of the PID.
CLIENT_PIDSTAT_PID=""
CLIENT_PIDSTAT_OUT=""
CLIENT_T0=""
CLIENT_TS0=""
SERVER_PIDSTAT_PID=""
SERVER_PIDSTAT_OUT=""
SERVER_T0=""
SERVER_TS0=""

# Cumulative CPU ticks (utime+stime) for a PID, from /proc/[pid]/stat.
# comm (field 2) may contain ')', so split after the last ') '; then utime
# and stime are 0-indexed fields 11 and 12.
# Echoes 0 and returns 1 if the pid is gone; callers must check the status.
proc_cpu_ticks() {
    local pid="$1" line rest
    line="$(cat "/proc/${pid}/stat" 2>/dev/null)"
    if [ -z "$line" ]; then
        echo 0
        return 1
    fi
    rest="${line##*) }"
    local -a f
    read -r -a f <<< "$rest"
    echo "$(( ${f[11]:-0} + ${f[12]:-0} ))"
}

cpu_start_client() {
    local pid="$1" tag="$2"
    if [ "$HAVE_PIDSTAT" -eq 1 ]; then
        CLIENT_PIDSTAT_OUT="${LOG_DIR}/pidstat_client_${tag}.out"
        ( LC_ALL=C S_TIME_FORMAT=ISO pidstat -p "$pid" 1 "$DURATION" \
            >"$CLIENT_PIDSTAT_OUT" 2>/dev/null ) &
        CLIENT_PIDSTAT_PID=$!
    else
        CLIENT_T0="$(proc_cpu_ticks "$pid")" || true
        CLIENT_TS0="$(date +%s%N)"
    fi
}

cpu_start_server() {
    local pid="$1" tag="$2"
    if [ "$HAVE_PIDSTAT" -eq 1 ]; then
        SERVER_PIDSTAT_OUT="${LOG_DIR}/pidstat_server_${tag}.out"
        ( LC_ALL=C S_TIME_FORMAT=ISO pidstat -p "$pid" 1 "$DURATION" \
            >"$SERVER_PIDSTAT_OUT" 2>/dev/null ) &
        SERVER_PIDSTAT_PID=$!
    else
        SERVER_T0="$(proc_cpu_ticks "$pid")" || true
        SERVER_TS0="$(date +%s%N)"
    fi
}

# Echoes a %CPU float. On failure echoes "0.0" so the table stays well-formed,
# after printing the real failure to stderr.
cpu_finish_client() {
    local pid="$1"
    if [ "$HAVE_PIDSTAT" -eq 1 ]; then
        wait "$CLIENT_PIDSTAT_PID" 2>/dev/null || true
        local pct
        pct="$(awk '/^Average:/ {print $8}' "$CLIENT_PIDSTAT_OUT" 2>/dev/null)" || true
        if [ -z "$pct" ]; then
            echo "WARN: no pidstat Average line for client pid $pid; raw output:" >&2
            cat "$CLIENT_PIDSTAT_OUT" >&2 2>/dev/null || true
            echo "0.0"
            return
        fi
        echo "$pct"
    else
        local t1 ts1 rc=0
        t1="$(proc_cpu_ticks "$pid")" || rc=$?
        ts1="$(date +%s%N)"
        if [ "$rc" -ne 0 ]; then
            echo "WARN: /proc/${pid}/stat unreadable at measurement end (client pid $pid gone)" >&2
            echo "0.0"
            return
        fi
        python3 -c "
clk = ${CLK_TCK}
dticks = ${t1} - ${CLIENT_T0}
dns = ${ts1} - ${CLIENT_TS0}
pct = (100.0 * dticks / clk / (dns / 1e9)) if dns > 0 else 0.0
print(f'{max(pct, 0.0):.1f}')
"
    fi
}

cpu_finish_server() {
    local pid="$1"
    if [ "$HAVE_PIDSTAT" -eq 1 ]; then
        wait "$SERVER_PIDSTAT_PID" 2>/dev/null || true
        local pct
        pct="$(awk '/^Average:/ {print $8}' "$SERVER_PIDSTAT_OUT" 2>/dev/null)" || true
        if [ -z "$pct" ]; then
            echo "WARN: no pidstat Average line for server pid $pid; raw output:" >&2
            cat "$SERVER_PIDSTAT_OUT" >&2 2>/dev/null || true
            echo "0.0"
            return
        fi
        echo "$pct"
    else
        local t1 ts1 rc=0
        t1="$(proc_cpu_ticks "$pid")" || rc=$?
        ts1="$(date +%s%N)"
        if [ "$rc" -ne 0 ]; then
            echo "WARN: /proc/${pid}/stat unreadable at measurement end (server pid $pid gone)" >&2
            echo "0.0"
            return
        fi
        python3 -c "
clk = ${CLK_TCK}
dticks = ${t1} - ${SERVER_T0}
dns = ${ts1} - ${SERVER_TS0}
pct = (100.0 * dticks / clk / (dns / 1e9)) if dns > 0 else 0.0
print(f'{max(pct, 0.0):.1f}')
"
    fi
}

# --- Offload marker helpers (udp-gso: / udp-gro:) ---
#
# offload_marker_state <marker> <server_log> <client_log>
# Echoes "present" (both ends), "absent" (neither), or "MIXED(s=X,c=Y)".
# Greps the files directly: a pipefail'd `writer | grep -q` can fail on a
# match via SIGPIPE. No globals touched, so command substitution is fine.
offload_marker_state() {
    local marker="$1" server_log="$2" client_log="$3"
    local server_hits client_hits
    server_hits=$(grep -c "$marker" "$server_log" 2>/dev/null || true)
    client_hits=$(grep -c "$marker" "$client_log" 2>/dev/null || true)
    server_hits="${server_hits:-0}"
    client_hits="${client_hits:-0}"
    if [ "$server_hits" -gt 0 ] && [ "$client_hits" -gt 0 ]; then
        echo "present"
    elif [ "$server_hits" -eq 0 ] && [ "$client_hits" -eq 0 ]; then
        echo "absent"
    else
        echo "MIXED(s=${server_hits},c=${client_hits})"
    fi
    return 0
}

# check_offload_marker <label> <state> <expect_present:0|1> <server_log> <client_log>
# Sets MARKER_FAIL when <state> does not match the arm. Call it directly,
# not via $(...): a subshell would lose the assignment. The row stays in the
# table with the observed state, and the script fails at exit.
check_offload_marker() {
    local label="$1" state="$2" expect_present="$3" server_log="$4" client_log="$5"
    local expect_state="absent"
    if [ "$expect_present" -eq 1 ]; then
        expect_state="present"
    fi
    if [ "$state" != "$expect_state" ]; then
        echo "  FAIL: expected ${label} marker ${expect_state}, got ${state}" >&2
        echo "  --- server log tail ($server_log) ---" >&2
        tail -30 "$server_log" >&2 2>/dev/null
        echo "  --- client log tail ($client_log) ---" >&2
        tail -30 "$client_log" >&2 2>/dev/null
        MARKER_FAIL=1
    fi
    return 0
}

# --- Receive-side diagnostic helpers (not a pass/fail gate) ---
#
# snmp_udp_counters <netns>
# Echoes "InErrors RcvbufErrors" from /proc/net/snmp's Udp: section, finding
# the columns by header name. Echoes "0 0" when unavailable.
snmp_udp_counters() {
    local ns="$1" out
    out="$(ip netns exec "$ns" awk '
        $1 == "Udp:" && !hdr_done { for (i = 2; i <= NF; i++) col[$i] = i; hdr_done = 1; next }
        $1 == "Udp:" { print $col["InErrors"], $col["RcvbufErrors"]; exit }
    ' /proc/net/snmp 2>/dev/null)"
    if [ -z "$out" ]; then
        echo "0 0"
    else
        echo "$out"
    fi
}

# effective_rcvbuf <netns>
# Echoes the largest effective SO_RCVBUF ("rb" from `ss -uln -m`) over the
# UDP sockets in the netns (a client opens one per path), or "NA".
effective_rcvbuf() {
    local ns="$1" max
    max="$(ip netns exec "$ns" ss -uln -m 2>/dev/null | awk '
        match($0, /rb[0-9]+/) {
            v = substr($0, RSTART + 2, RLENGTH - 2) + 0
            if (v > max) max = v
        }
        END { if (max > 0) print max; else print "NA" }
    ')"
    if [ -z "$max" ]; then
        max="NA"
    fi
    echo "$max"
}

# --- One arm/run: netns + server + client + marker checks + iperf3 + CPU
#     + receive-side counters + (default/gro_off only) latency ---
run_one() {
    local arm_label="$1" expect_gso="$2" expect_gro="$3" extra_flags="$4" run_idx="$5"
    local tag="${arm_label}_r${run_idx}"
    local server_log="${LOG_DIR}/${tag}_server.log"
    local client_log="${LOG_DIR}/${tag}_client.log"

    echo ""
    echo "--- ${arm_label} run ${run_idx}/${RUNS} ---"

    bench_cleanup
    bench_setup_netns

    # Shaped mode: netem on both path veths, before the server starts so the
    # handshake is shaped too. bench_cleanup removes the qdisc.
    if [ "$UDP_GSO_BENCH_NETEM" -eq 1 ]; then
        if ! bench_apply_netem "$NETEM_PROFILE" "$NETEM_PROFILE"; then
            echo "  FAIL: tc netem apply failed" >&2
            return 1
        fi
    fi

    # shellcheck disable=SC2086  # extra_flags is intentionally word-split
    if ! bench_start_vpn_server "$extra_flags" "$server_log"; then
        echo "  FAIL: server did not start; tail of $server_log:" >&2
        tail -30 "$server_log" >&2 2>/dev/null
        return 1
    fi

    if ! start_client "$extra_flags" "$client_log"; then
        return 1
    fi

    if ! bench_wait_tunnel 15; then
        echo "  FAIL: tunnel did not come up" >&2
        return 1
    fi

    # Marker wording comes from MQVPN_UDP_GSO_MARKER_* (posix_offload.h) and
    # platform_linux.c's udp-gro log; keep run_udp_gso_config_test.sh in sync.
    # check_offload_marker is called directly so MARKER_FAIL survives.
    local gso_state gro_state
    gso_state="$(offload_marker_state "udp-gso: " "$server_log" "$client_log")"
    gro_state="$(offload_marker_state "udp-gro: " "$server_log" "$client_log")"
    check_offload_marker "udp-gso" "$gso_state" "$expect_gso" "$server_log" "$client_log"
    check_offload_marker "udp-gro" "$gro_state" "$expect_gro" "$server_log" "$client_log"

    # Sample while both sockets are live; the SNMP "before" sample brackets
    # the traffic window below. Diagnostic only.
    local c_rcvbuf s_rcvbuf gro_flush_c gro_flush_s
    c_rcvbuf="$(effective_rcvbuf "$NS_CLIENT")"
    s_rcvbuf="$(effective_rcvbuf "$NS_SERVER")"
    gro_flush_c="$(ip netns exec "$NS_CLIENT" cat "/sys/class/net/${VETH_A0}/gro_flush_timeout" 2>/dev/null || true)"
    gro_flush_s="$(ip netns exec "$NS_SERVER" cat "/sys/class/net/${VETH_A1}/gro_flush_timeout" 2>/dev/null || true)"
    [ -z "$gro_flush_c" ] && gro_flush_c="NA"
    [ -z "$gro_flush_s" ] && gro_flush_s="NA"

    local c_inerr0 c_rberr0 s_inerr0 s_rberr0
    read -r c_inerr0 c_rberr0 <<< "$(snmp_udp_counters "$NS_CLIENT")"
    read -r s_inerr0 s_rberr0 <<< "$(snmp_udp_counters "$NS_SERVER")"

    # iperf3 TCP upload (client -> server, no -R; see header for why).
    ip netns exec "$NS_SERVER" iperf3 -s -B "$TUNNEL_SERVER_IP" -1 &>/dev/null &
    local iperf_srv_pid=$!
    sleep 1

    cpu_start_client "$_BENCH_CLIENT_PID" "$tag"
    cpu_start_server "$_BENCH_SERVER_PID" "$tag"

    # Latency only for the "default" / "gro_off" pair (see header). The file
    # name is per run so repeats of an arm do not overwrite each other.
    local ping_out="" PING_PID=""
    if [ "$arm_label" = "default" ] || [ "$arm_label" = "gro_off" ]; then
        ping_out="${LOG_DIR}/ping_${tag}.txt"
        ip netns exec "$NS_CLIENT" ping -c "$((DURATION * 10))" -i 0.1 -W 1 \
            "$TUNNEL_SERVER_IP" >"$ping_out" 2>&1 &
        PING_PID=$!
    fi

    local iperf_json
    iperf_json="$(mktemp)"
    ip netns exec "$NS_CLIENT" iperf3 \
        -c "$TUNNEL_SERVER_IP" -t "$DURATION" -P "$IPERF_STREAMS" --json \
        >"$iperf_json" 2>/dev/null || true

    # `iperf3 -s -1` exits only after serving a client; if the client failed,
    # wait would hang forever, so kill first (a no-op on success).
    kill "$iperf_srv_pid" 2>/dev/null || true
    wait "$iperf_srv_pid" 2>/dev/null || true

    # ping prints its rtt summary only at exit, so reap it before parsing;
    # it must also not outlive netns teardown.
    if [ -n "$PING_PID" ]; then
        wait "$PING_PID" 2>/dev/null || true
    fi

    local client_cpu server_cpu
    client_cpu="$(cpu_finish_client "$_BENCH_CLIENT_PID")"
    server_cpu="$(cpu_finish_server "$_BENCH_SERVER_PID")"

    local mbps
    mbps="$(python3 -c "
import json
try:
    with open('${iperf_json}') as f:
        data = json.load(f)
    end = data.get('end', {})
    if 'sum_received' in end:
        print(f\"{end['sum_received']['bits_per_second'] / 1e6:.1f}\")
    elif 'sum' in end:
        print(f\"{end['sum']['bits_per_second'] / 1e6:.1f}\")
    else:
        print('0.0')
except Exception:
    print('0.0')
")"
    rm -f "$iperf_json"

    # SNMP counters are netns-wide and survive the mqvpn exit, so sampling
    # here scopes them to the traffic window.
    local c_inerr1 c_rberr1 s_inerr1 s_rberr1
    read -r c_inerr1 c_rberr1 <<< "$(snmp_udp_counters "$NS_CLIENT")"
    read -r s_inerr1 s_rberr1 <<< "$(snmp_udp_counters "$NS_SERVER")"
    local c_inerr_d=$(( c_inerr1 - c_inerr0 ))
    local c_rberr_d=$(( c_rberr1 - c_rberr0 ))
    local s_inerr_d=$(( s_inerr1 - s_inerr0 ))
    local s_rberr_d=$(( s_rberr1 - s_rberr0 ))

    # Field 4 of "rtt min/avg/max/mdev = a/b/c/d ms" is one token; the full
    # output stays in $ping_out.
    local rtt="NA"
    if [ -n "$ping_out" ] && [ -f "$ping_out" ]; then
        rtt="$(awk '/^rtt/ {print $4}' "$ping_out" 2>/dev/null)"
        [ -z "$rtt" ] && rtt="NA"
    fi

    echo "  tput=${mbps}Mbps  client_cpu=${client_cpu}%  server_cpu=${server_cpu}%" \
         "  gso=${gso_state}  gro=${gro_state}  rtt=${rtt}"
    echo "  rcvbuf: client=${c_rcvbuf}B server=${s_rcvbuf}B" \
         "  gro_flush_timeout: client=${gro_flush_c} server=${gro_flush_s}" \
         "  snmp_delta(InErrors/RcvbufErrors): client=${c_inerr_d}/${c_rberr_d}" \
         "server=${s_inerr_d}/${s_rberr_d}"

    # The udp-rx line is written at process exit, so reap first.
    finish_run "$tag" "$server_log" "$client_log"

    # udp-rx: emitted at teardown by both endpoints, also with UdpGro off
    # (gro_config=0). Missing means the run carried no traffic: "NA".
    local c_rx c_receives c_datagrams c_gro_cfg
    local s_rx s_receives s_datagrams s_gro_cfg
    c_rx="$(grep "udp-rx: " "$client_log" 2>/dev/null | tail -1 || true)"
    s_rx="$(grep "udp-rx: " "$server_log" 2>/dev/null | tail -1 || true)"
    if [ -n "$c_rx" ]; then
        c_receives="$(echo "$c_rx" | sed -n 's/.*receives=\([0-9]*\).*/\1/p')"
        c_datagrams="$(echo "$c_rx" | sed -n 's/.*datagrams=\([0-9]*\).*/\1/p')"
        c_gro_cfg="$(echo "$c_rx" | sed -n 's/.*gro_config=\([0-9]*\).*/\1/p')"
    else
        c_receives="NA"; c_datagrams="NA"; c_gro_cfg="NA"
    fi
    if [ -n "$s_rx" ]; then
        s_receives="$(echo "$s_rx" | sed -n 's/.*receives=\([0-9]*\).*/\1/p')"
        s_datagrams="$(echo "$s_rx" | sed -n 's/.*datagrams=\([0-9]*\).*/\1/p')"
        s_gro_cfg="$(echo "$s_rx" | sed -n 's/.*gro_config=\([0-9]*\).*/\1/p')"
    else
        s_receives="NA"; s_datagrams="NA"; s_gro_cfg="NA"
    fi
    [ -z "$c_receives" ] && c_receives="NA"
    [ -z "$c_datagrams" ] && c_datagrams="NA"
    [ -z "$c_gro_cfg" ] && c_gro_cfg="NA"
    [ -z "$s_receives" ] && s_receives="NA"
    [ -z "$s_datagrams" ] && s_datagrams="NA"
    [ -z "$s_gro_cfg" ] && s_gro_cfg="NA"
    echo "  udp-rx: client receives=${c_receives} datagrams=${c_datagrams} gro_config=${c_gro_cfg}" \
         " server receives=${s_receives} datagrams=${s_datagrams} gro_config=${s_gro_cfg}"

    # udp-tx: emitted at teardown by both endpoints, also with UdpGso off
    # (gso_config=0). datagrams/sends 1.0 means no batching. Same NA rule.
    local c_tx c_sends c_tx_dgrams c_gso_cfg
    local s_tx s_sends s_tx_dgrams s_gso_cfg
    c_tx="$(grep "udp-tx: " "$client_log" 2>/dev/null | tail -1 || true)"
    s_tx="$(grep "udp-tx: " "$server_log" 2>/dev/null | tail -1 || true)"
    if [ -n "$c_tx" ]; then
        c_sends="$(echo "$c_tx" | sed -n 's/.*sends=\([0-9]*\).*/\1/p')"
        c_tx_dgrams="$(echo "$c_tx" | sed -n 's/.*datagrams=\([0-9]*\).*/\1/p')"
        c_gso_cfg="$(echo "$c_tx" | sed -n 's/.*gso_config=\([0-9]*\).*/\1/p')"
    else
        c_sends="NA"; c_tx_dgrams="NA"; c_gso_cfg="NA"
    fi
    if [ -n "$s_tx" ]; then
        s_sends="$(echo "$s_tx" | sed -n 's/.*sends=\([0-9]*\).*/\1/p')"
        s_tx_dgrams="$(echo "$s_tx" | sed -n 's/.*datagrams=\([0-9]*\).*/\1/p')"
        s_gso_cfg="$(echo "$s_tx" | sed -n 's/.*gso_config=\([0-9]*\).*/\1/p')"
    else
        s_sends="NA"; s_tx_dgrams="NA"; s_gso_cfg="NA"
    fi
    [ -z "$c_sends" ] && c_sends="NA"
    [ -z "$c_tx_dgrams" ] && c_tx_dgrams="NA"
    [ -z "$c_gso_cfg" ] && c_gso_cfg="NA"
    [ -z "$s_sends" ] && s_sends="NA"
    [ -z "$s_tx_dgrams" ] && s_tx_dgrams="NA"
    [ -z "$s_gso_cfg" ] && s_gso_cfg="NA"
    echo "  udp-tx: client sends=${c_sends} datagrams=${c_tx_dgrams} gso_config=${c_gso_cfg}" \
         " server sends=${s_sends} datagrams=${s_tx_dgrams} gso_config=${s_gso_cfg}"

    # Every field is whitespace-free. Field order MUST match FIELD_NAMES in
    # the PYEOF block below.
    printf '%s %s %s %s %s %s %s %s %s %s %s %s %s %s %s %s %s %s %s %s %s %s %s %s %s %s %s %s\n' \
        "$arm_label" "$run_idx" "$mbps" "$client_cpu" "$server_cpu" \
        "$gso_state" "$gro_state" \
        "$c_receives" "$c_datagrams" "$c_gro_cfg" \
        "$s_receives" "$s_datagrams" "$s_gro_cfg" \
        "$c_sends" "$c_tx_dgrams" "$c_gso_cfg" \
        "$s_sends" "$s_tx_dgrams" "$s_gso_cfg" \
        "$c_inerr_d" "$c_rberr_d" "$s_inerr_d" "$s_rberr_d" \
        "$c_rcvbuf" "$s_rcvbuf" "$gro_flush_c" "$gro_flush_s" "$rtt" \
        >> "$RAW_RESULTS"

    return 0
}

# --- Main loop: alternate arms, RUNS launches per arm ---
# An unknown arm name is a hard error (the *) branch).
declare -A ARM_RUN_COUNT=( [default]=0 [disabled]=0 [gro_off]=0 [both_off]=0 )
for arm in "${ARM_SEQUENCE[@]}"; do
    ARM_RUN_COUNT[$arm]=$(( ARM_RUN_COUNT[$arm] + 1 ))
    run_idx="${ARM_RUN_COUNT[$arm]}"

    case "$arm" in
        default)
            expect_gso=1
            expect_gro=1
            extra_flags=""
            ;;
        disabled)
            expect_gso=0
            expect_gro=1
            extra_flags="-C $DISABLED_INI"
            ;;
        gro_off)
            expect_gso=1
            expect_gro=0
            extra_flags="-C $GRO_OFF_INI"
            ;;
        both_off)
            expect_gso=0
            expect_gro=0
            extra_flags="-C $BOTH_OFF_INI"
            ;;
        *)
            echo "ERROR: unknown arm '$arm' in ARM_SEQUENCE" >&2
            exit 2
            ;;
    esac

    if ! run_one "$arm" "$expect_gso" "$expect_gro" "$extra_flags" "$run_idx"; then
        echo "  WARN: run ${arm} #${run_idx} did not complete cleanly (see $LOG_DIR)" >&2
        # run_one returns before finish_run on setup failure; run it here so
        # a sanitizer error that killed the run still fails the script. An
        # empty PID is a no-op.
        finish_run "${arm} #${run_idx} (failed run)" \
            "${LOG_DIR}/${arm}_r${run_idx}_server.log" \
            "${LOG_DIR}/${arm}_r${run_idx}_client.log"
    fi
    sleep 2
done

if [ ! -s "$RAW_RESULTS" ]; then
    echo "ERROR: no successful runs — nothing to report" >&2
    exit 1
fi

# --- Compact table + medians, echoed AND appended to $RESULT_FILE ---
python3 - "$RAW_RESULTS" "$RESULT_FILE" "$MQVPN" "$BIN_SHA256" "$KERNEL" "$RUN_DATE" \
    "$IPERF_STREAMS" "$DURATION" "$UDP_GSO_BENCH_NETEM" "$NETEM_DELAY" "$NETEM_RATE" \
    "${ARM_SEQUENCE[@]}" <<'PYEOF'
import sys
import statistics

argv = sys.argv[1:]
(raw_file, result_file, mqvpn, sha, kernel, run_date, streams, duration,
 netem_on, netem_delay, netem_rate) = argv[:11]
arm_seq = argv[11:]

# Field order MUST match the printf in run_one() (scripts/ci_e2e/
# run_udp_gso_bench.sh's RAW_RESULTS row) exactly — this list is the
# single source of truth for both sides, named rather than positional so
# an insert/reorder on one side is a visible mismatch, not a silent
# column transposition.
FIELD_NAMES = [
    "arm", "run", "mbps", "ccpu", "scpu",
    "gso", "gro",
    "c_receives", "c_datagrams", "c_gro_cfg",
    "s_receives", "s_datagrams", "s_gro_cfg",
    "c_sends", "c_tx_dgrams", "c_gso_cfg",
    "s_sends", "s_tx_dgrams", "s_gso_cfg",
    "c_inerr_d", "c_rberr_d", "s_inerr_d", "s_rberr_d",
    "c_rcvbuf", "s_rcvbuf",
    "gro_flush_c", "gro_flush_s",
    "rtt",
]

# Four arms — must stay in sync with ARM_SEQUENCE and the bash `case`
# above (same silent-drop hazard, restated there).
ARM_ORDER = ("default", "disabled", "gro_off", "both_off")


def _int_or_na(x):
    """Receive- and transmit-side counters are either an integer or the
    literal "NA" (arm failed before carrying traffic, or the sysfs/proc
    source was unavailable — see run_one()'s comments). Pass non-numeric
    values through unchanged rather than raising."""
    try:
        return int(x)
    except ValueError:
        return x


def _ratio(dgrams, sends):
    """Batching factor datagrams/sends as a short string, or "NA" when
    either operand is non-numeric ("NA" from a failed arm) or no send was
    ever made — which would otherwise divide by zero on an arm that died
    before carrying traffic."""
    if not isinstance(dgrams, int) or not isinstance(sends, int) or sends == 0:
        return "NA"
    return f"{dgrams / sends:.2f}"


rows = []
with open(raw_file) as f:
    for line in f:
        parts = line.split()
        if len(parts) != len(FIELD_NAMES):
            # Never drop a row silently: a short row means a helper emitted an
            # empty field, and the only symptom downstream would be a smaller
            # (n=...) in the medians.
            print("WARN: skipping malformed result row (%d fields, expected %d): %s"
                  % (len(parts), len(FIELD_NAMES), line.rstrip()), file=sys.stderr)
            continue
        r = dict(zip(FIELD_NAMES, parts))
        r["run"] = int(r["run"])
        r["mbps"] = float(r["mbps"])
        r["ccpu"] = float(r["ccpu"])
        r["scpu"] = float(r["scpu"])
        for k in ("c_receives", "c_datagrams", "c_gro_cfg",
                  "s_receives", "s_datagrams", "s_gro_cfg",
                  "c_sends", "c_tx_dgrams", "c_gso_cfg",
                  "s_sends", "s_tx_dgrams", "s_gso_cfg",
                  "c_inerr_d", "c_rberr_d", "s_inerr_d", "s_rberr_d",
                  "c_rcvbuf", "s_rcvbuf", "gro_flush_c", "gro_flush_s"):
            r[k] = _int_or_na(r[k])
        rows.append(r)

lines = []
lines.append("=" * 72)
lines.append("UdpGso / UdpGro A/B/C/D bench result")
lines.append(f"Binary:   {mqvpn}")
lines.append(f"SHA256:   {sha}")
lines.append(f"Kernel:   {kernel}")
lines.append(f"Date:     {run_date}")
lines.append(f"Duration: {duration}s per run, iperf3 TCP -P {streams}")
if netem_on == "1":
    lines.append(f"Netem:    ON  (both paths, both directions: delay {netem_delay} rate {netem_rate})")
    lines.append("NOTE:     shaped mode: compare CPU% at equal tput; expect GSO/GRO arms lower")
else:
    lines.append("Netem:    OFF (unshaped netns)")
lines.append(f"Arm order (alternating): {' '.join(arm_seq)}")
lines.append("=" * 72)
lines.append("")
lines.append(
    f"{'arm':<10}{'run':<5}{'tput(Mbps)':<12}{'client%':<10}{'server%':<10}"
    f"{'gso':<10}{'gro':<10}{'rtt(ms)':<20}"
)
for r in rows:
    lines.append(
        f"{r['arm']:<10}{r['run']:<5}{r['mbps']:<12.1f}"
        f"{r['ccpu']:<10.1f}{r['scpu']:<10.1f}"
        f"{r['gso']:<10}{r['gro']:<10}{r['rtt']:<20}"
    )

lines.append("")
lines.append("Medians (throughput/CPU only — receive-side counters and rtt are")
lines.append("per-run diagnostics, not medianed; see the detail table below):")
for arm in ARM_ORDER:
    vals = [r for r in rows if r["arm"] == arm]
    if not vals:
        lines.append(f"  {arm}: no data (all runs failed — see log dir)")
        continue
    med_mbps = statistics.median(v["mbps"] for v in vals)
    med_ccpu = statistics.median(v["ccpu"] for v in vals)
    med_scpu = statistics.median(v["scpu"] for v in vals)
    lines.append(
        f"  {arm:<10} tput={med_mbps:.1f}Mbps  "
        f"client_cpu={med_ccpu:.1f}%  server_cpu={med_scpu:.1f}%  (n={len(vals)})"
    )

lines.append("")
lines.append("Receive-side detail (diagnostic only — never a pass/fail gate; a")
lines.append('missing udp-rx counter ("NA") means the arm failed before carrying')
lines.append("traffic. datagrams > receives is the direct evidence the kernel")
lines.append("actually coalesced. *_inErrD/*_rbErrD are before/after deltas of")
lines.append("/proc/net/snmp's Udp: InErrors/RcvbufErrors, bulk UDP through netns")
lines.append("can legitimately drop in any arm. *_rcvbuf is the effective")
lines.append("SO_RCVBUF in bytes, possibly clamped well below the requested size.")
lines.append("*_flush is /sys/class/net/<path-A-veth>/gro_flush_timeout, sampled")
lines.append("once per run.)")
lines.append(
    f"{'arm':<10}{'run':<5}"
    f"{'c_recv':<9}{'c_dgram':<9}{'c_groC':<8}"
    f"{'s_recv':<9}{'s_dgram':<9}{'s_groC':<8}"
    f"{'c_inErrD':<10}{'c_rbErrD':<10}{'s_inErrD':<10}{'s_rbErrD':<10}"
    f"{'c_rcvbuf':<10}{'s_rcvbuf':<10}{'c_flush':<9}{'s_flush':<9}"
)
for r in rows:
    lines.append(
        f"{r['arm']:<10}{r['run']:<5}"
        f"{r['c_receives']!s:<9}{r['c_datagrams']!s:<9}{r['c_gro_cfg']!s:<8}"
        f"{r['s_receives']!s:<9}{r['s_datagrams']!s:<9}{r['s_gro_cfg']!s:<8}"
        f"{r['c_inerr_d']!s:<10}{r['c_rberr_d']!s:<10}{r['s_inerr_d']!s:<10}{r['s_rberr_d']!s:<10}"
        f"{r['c_rcvbuf']!s:<10}{r['s_rcvbuf']!s:<10}{r['gro_flush_c']!s:<9}{r['gro_flush_s']!s:<9}"
    )

lines.append("")
lines.append("Transmit-side detail (diagnostic only — never a pass/fail gate; a")
lines.append('missing udp-tx counter ("NA") means the arm failed before carrying')
lines.append("traffic. ratio = datagrams/sends is the achieved batching factor:")
lines.append("1.00 means every datagram cost its own send syscall, the state the")
lines.append('startup "udp-gso: GSO enabled" marker cannot distinguish from a')
lines.append("fully batched run because it only reports the kernel capability")
lines.append("probe. *_gsoC is the UdpGso value the endpoint actually ran with.)")
lines.append(
    f"{'arm':<10}{'run':<5}"
    f"{'c_sends':<10}{'c_dgram':<10}{'c_ratio':<9}{'c_gsoC':<8}"
    f"{'s_sends':<10}{'s_dgram':<10}{'s_ratio':<9}{'s_gsoC':<8}"
)
for r in rows:
    lines.append(
        f"{r['arm']:<10}{r['run']:<5}"
        f"{r['c_sends']!s:<10}{r['c_tx_dgrams']!s:<10}"
        f"{_ratio(r['c_tx_dgrams'], r['c_sends']):<9}{r['c_gso_cfg']!s:<8}"
        f"{r['s_sends']!s:<10}{r['s_tx_dgrams']!s:<10}"
        f"{_ratio(r['s_tx_dgrams'], r['s_sends']):<9}{r['s_gso_cfg']!s:<8}"
    )

text = "\n".join(lines)
print(text)
with open(result_file, "a") as f:
    f.write(text + "\n")
PYEOF

echo ""
echo "Result file: $RESULT_FILE"
exit 0

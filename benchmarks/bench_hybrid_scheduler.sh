#!/bin/bash
# SPDX-License-Identifier: Apache-2.0
# Copyright (c) 2026 mp0rta and mqvpn contributors
#
# bench_hybrid_scheduler.sh — Hybrid TCP lane on/off × scheduler benchmark.
#
# Compares hybrid mode (TCP on the STREAM lane) with the plain CONNECT-IP
# tunnel (raw IP over DATAGRAM) for MinRTT and WLB over 2 paths, sweeping the
# iperf3 stream count P. The "single" arm (path A only, no hybrid) is the
# baseline for what bonding adds.
#
# Target 10.222.0.1 is a /32 loopback alias in the server netns, outside the
# tunnel subnet and every client on-link subnet (same addressing as
# test_e2e_hybrid_h2.sh). An in-subnet target would stay RAW and silently
# benchmark the tunnel under a "hybrid on" label.
#   - on:  [Hybrid] Tcp=stream, EgressAllow=10.222.0.0/24 (punches through the
#          default RFC1918 deny); the server connect()s to the target.
#   - off: no --config; TCP rides the tunnel as raw IP to the same target.
#
# Each rep is checked through the server control API (the client's [STATUS]
# line ticks every 30 s, too rarely for a 15 s run):
#   - NO_LANE: hybrid on but get_stats tcp_flows_total == 0.
#   - 1PATH: the lighter path carried < 5% of the bytes.
#   - NOT_SINGLE: the single arm did not have exactly one path.
# VPN_FAIL / ZERO_BW / NO_LANE / NOT_SINGLE reps are left out of the mean;
# 1PATH and NO_PATHDATA count but are flagged (MinRTT may legitimately use
# one path at low P).
#
# Output: bench_results/hybrid_mode/hybrid_mode_<epoch>.csv + stdout summary.
#
# Usage: sudo [MQVPN=/path/to/mqvpn] ./bench_hybrid_scheduler.sh
# Env:   REPEAT=3 PVALUES="1 2 4 8 16" SCHEDULERS="minrtt wlb"
#        NETEM="delay 25ms rate 100mbit limit 2000" DURATION=15 CTRL_PORT=9097
#        NETEM_HI=<netem of path B; default: the same as NETEM>
#        CLIENT_LOG=<prefix to keep client logs>
set -u

source "$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)/bench_env_setup.sh"

REPEAT="${REPEAT:-3}"
PVALUES="${PVALUES:-1 2 4 8 16}"
SCHEDULERS="${SCHEDULERS:-minrtt wlb}"
# limit 2000 ≈ 5×BDP (≈ 420 pkts at 100mbit/50ms): no steady-state tail drop,
# but not so deep that the two arms' CC fill it differently.
NETEM="${NETEM:-delay 25ms rate 100mbit limit 2000}"
DURATION="${DURATION:-15}"
CTRL_PORT="${CTRL_PORT:-9097}"
TARGET="10.222.0.1"

if [ "$(id -u)" -ne 0 ]; then echo "error: needs root (netns/tc). sudo." >&2; exit 1; fi
bench_check_test_deps iperf3 python3 nc jq openssl tc || exit 1

RESULTS_DIR="${RESULTS_DIR:-${BENCH_DIR}/../bench_results/hybrid_mode}"
mkdir -p "$RESULTS_DIR"
CSV="${RESULTS_DIR}/hybrid_mode_$(date +%s).csv"
echo "scheduler,hybrid,P,rep,bw_mbps,path_lo_bytes,path_hi_bytes,tcp_flows_total,status" >"$CSV"

WORK="$(mktemp -d)"
INI_ON="${WORK}/hybrid_on.ini"
cat >"$INI_ON" <<EOF
[Hybrid]
Enabled = true
Tcp = stream
EgressAllow = 10.222.0.0/24

[Advanced]
RecvRateLimit = 125000000
EOF

declare -A R_BW R_SP

trap 'bench_cleanup; rm -rf "$WORK"' EXIT

# ── helpers ─────────────────────────────────────────────────────────────────

# run_iperf_p <target> <duration> <P> — echo receiver Mbps ("0.0" on failure).
# Client stderr → /dev/null so a warning line can't corrupt the JSON parse.
run_iperf_p() {
    local target="$1" duration="$2" P="$3" json ipid
    json="$(mktemp)"
    ip netns exec "$NS_SERVER" iperf3 -s -B "$target" -1 &>/dev/null &
    ipid=$!
    sleep 1
    # -O 3: skip the CC ramp, which differs between the two arms.
    ip netns exec "$NS_CLIENT" timeout $((duration + 20)) \
        iperf3 -c "$target" -t "$duration" -O 3 -P "$P" ${IPERF_EXTRA:-} --json >"$json" 2>/dev/null || true
    kill "$ipid" 2>/dev/null || true; wait "$ipid" 2>/dev/null || true
    python3 -c "
import json
try:
    e=json.load(open('$json')).get('end',{})
    print(f\"{e['sum_received']['bits_per_second']/1e6:.1f}\" if 'sum_received' in e else '0.0')
except Exception: print('0.0')"
    rm -f "$json"
}

# server_tcp_flows_total <ctrl_port> — egress TCP flows the server opened
# (cumulative). >0 proves the STREAM lane carried TCP. pkts_lane_tcp is
# client-side only (always 0 on the server). Query while the server is alive.
server_tcp_flows_total() {
    bench_query_control "$1" get_stats | python3 -c "
import sys, json
try: print(json.load(sys.stdin).get('tcp_flows_total',0))
except Exception: print(0)"
}

# server_path_count <ctrl_port> — number of paths the server sees for the
# client ("0" if unavailable). Query while server alive.
server_path_count() {
    bench_query_control "$1" get_status | python3 -c "
import sys, json
try: print(len(json.load(sys.stdin)['clients'][0]['paths']))
except Exception: print(0)"
}

# perpath_bytes <ctrl_port> — server-side per-path load (tx+rx), ascending, as
# "lo hi"; empty string if unavailable / <2 paths. Query while server alive.
perpath_bytes() {
    bench_query_control "$1" get_status | python3 -c "
import sys, json
try:
    ps=json.load(sys.stdin)['clients'][0]['paths']
    L=sorted(p.get('bytes_tx',0)+p.get('bytes_rx',0) for p in ps)
    print(f'{L[0]} {L[-1]}' if len(L)>=2 else '')
except Exception: print('')"
}

# _stats <list> — "mean min max n" in one pass ("- - - 0" when empty).
_stats() {
    awk '{for(i=1;i<=NF;i++){v=$i;s+=v;n++; if(n==1||v<mn)mn=v; if(n==1||v>mx)mx=v}}
         END{ if(!n){print "- - - 0";exit}
              printf "%.1f %.1f %.1f %d", s/n, mn, mx, n }' <<<"$1"
}

# ── one cell (all reps) ─────────────────────────────────────────────────────

# run_cell <scheduler> <hybrid:single|off|on> <P>
run_cell() {
    local sched="$1" hybrid="$2" P="$3"
    local key="${sched}_${hybrid}_P${P}"
    BENCH_SCHEDULER="$sched"
    local cfg=""; [ "$hybrid" = "on" ] && cfg="--config $INI_ON"
    local paths="--path $(bench_path_veth_client 0)"
    if [ "$hybrid" != "single" ]; then paths="$paths --path $(bench_path_veth_client 1)"; fi

    local rep
    for rep in $(seq 1 "$REPEAT"); do
        printf "    %-6s hybrid=%-3s P=%-2s rep %d/%d ... " \
            "$sched" "$hybrid" "$P" "$rep" "$REPEAT"

        # Server log for the failure tail; client log only when CLIENT_LOG is set.
        local slog; slog="$(mktemp)"
        if ! bench_start_vpn_server "--control-port $CTRL_PORT $cfg" "$slog" >/dev/null 2>&1 \
           || ! bench_start_vpn_client "$paths $cfg" "${CLIENT_LOG:+${CLIENT_LOG}.${key}.rep${rep}}" >/dev/null 2>&1 \
           || ! bench_wait_tunnel 25 >/dev/null 2>&1; then
            echo "VPN_FAIL"; { echo "      ── server log tail ──"; tail -5 "$slog"; } >&2
            echo "${sched},${hybrid},${P},${rep},,,,,VPN_FAIL" >>"$CSV"
            bench_stop_vpn >/dev/null 2>&1; rm -f "$slog"; continue
        fi
        if [ "$hybrid" != "single" ]; then
            bench_wait_for_n_paths 2 20 "$CTRL_PORT" >/dev/null 2>&1 || true
        fi

        local bw; bw="$(run_iperf_p "$TARGET" "$DURATION" "$P")"
        # Query server counters while it is still alive.
        local flows_total; flows_total="$(server_tcp_flows_total "$CTRL_PORT")"
        local plo="" phi="" npaths=""
        if [ "$hybrid" = "single" ]; then
            npaths="$(server_path_count "$CTRL_PORT")"
        else
            read -r plo phi <<<"$(perpath_bytes "$CTRL_PORT")"
        fi
        bench_stop_vpn >/dev/null 2>&1; rm -f "$slog"

        # Status precedence: ZERO_BW > NOT_SINGLE > NO_LANE > NO_PATHDATA > 1PATH > OK.
        local status="OK"
        if ! awk -v b="$bw" 'BEGIN{exit !(b+0>0)}'; then
            status="ZERO_BW"
        elif [ "$hybrid" = "single" ]; then
            if [ "$npaths" != "1" ]; then status="NOT_SINGLE"; fi
        elif [ "$hybrid" = "on" ] && [ "${flows_total:-0}" = "0" ]; then
            status="NO_LANE"
        elif [ -z "${plo:-}" ] || [ -z "${phi:-}" ]; then
            status="NO_PATHDATA"
        elif awk -v a="$plo" -v b="$phi" 'BEGIN{t=a+b; exit !(t>0 && a<0.05*t)}'; then
            status="1PATH"
        fi

        echo "${sched},${hybrid},${P},${rep},${bw},${plo:-},${phi:-},${flows_total},${status}" >>"$CSV"
        case "$status" in
            OK|1PATH|NO_PATHDATA) R_BW["$key"]="${R_BW[$key]:-} ${bw}" ;;
        esac
        [ "$status" = "1PATH" ] && R_SP["$key"]=$(( ${R_SP[$key]:-0} + 1 ))

        printf "%6s Mbps  path=%s/%s  flows=%s  [%s]\n" \
            "$bw" "${plo:-–}" "${phi:-–}" "${flows_total:-0}" "$status"
    done
}

# ── main ────────────────────────────────────────────────────────────────────

echo "================================================================"
echo "  mqvpn Hybrid TCP-lane × Scheduler Benchmark"
echo "  Binary:   $MQVPN  ($("$MQVPN" --version 2>/dev/null))"
if [ -n "${NETEM_HI:-}" ] && [ "${NETEM_HI}" != "$NETEM" ]; then
    echo "  Link:     A=${NETEM} / B=${NETEM_HI} per leg, asymmetric, 2 paths"
else
    echo "  Link:     ${NETEM} per leg, symmetric, 2 paths (RTT ≈ 2×delay)"
fi
echo "  Target:   ${TARGET} (out-of-tunnel egress, STREAM-lane eligible)"
echo "  iperf3:   TCP uplink -P {${PVALUES// /,}} -t ${DURATION}s, ${REPEAT} reps"
echo "  Sched:    ${SCHEDULERS}"
echo "  CSV:      $CSV"
echo "  Date:     $(date '+%Y-%m-%d %H:%M')"
echo "================================================================"

bench_setup_netns_n 2
bench_add_server_host_routes 2
ip netns exec "$NS_SERVER" ip addr add "${TARGET}/32" dev lo
bench_apply_netem "$NETEM" "${NETEM_HI:-$NETEM}" || { echo "FATAL: tc netem apply failed" >&2; exit 1; }

for sched in $SCHEDULERS; do
    for hybrid in single off on; do
        echo ""
        echo "━━━ scheduler=${sched}  hybrid=${hybrid} ━━━"
        for P in $PVALUES; do
            run_cell "$sched" "$hybrid" "$P"
        done
    done
done

# ── summary ─────────────────────────────────────────────────────────────────

echo ""; echo ""
echo "================================================================"
echo "  Results — receiver throughput (Mbps), mean of valid reps"
echo "================================================================"
echo ""
printf "  %-6s │ %-2s │ %-22s │ %-22s │ %-22s │ %-5s │ %s\n" \
    "sched" "P" "single   mean(min-max) n" "hyb=off  mean(min-max) n" "hyb=on   mean(min-max) n" "gain" "sp o/n"
printf '  %s\n' "$(printf '─%.0s' $(seq 1 104))"
for sched in $SCHEDULERS; do
    for P in $PVALUES; do
        read -r sm sl sh sn <<<"$(_stats "${R_BW[${sched}_single_P${P}]:-}")"
        read -r om onl oh no <<<"$(_stats "${R_BW[${sched}_off_P${P}]:-}")"
        read -r nm onn nh nn <<<"$(_stats "${R_BW[${sched}_on_P${P}]:-}")"
        gain="-"
        if [[ "$om" =~ ^[0-9] ]] && [[ "$nm" =~ ^[0-9] ]]; then
            gain=$(awk "BEGIN{ if($om>0) printf \"%+.0f%%\", ($nm/$om-1)*100; else print \"-\" }")
        fi
        printf "  %-6s │ %-2s │ %6s (%5s-%5s) %d │ %6s (%5s-%5s) %d │ %6s (%5s-%5s) %d │ %-5s │ %d/%d\n" \
            "$sched" "$P" "$sm" "$sl" "$sh" "$sn" "$om" "$onl" "$oh" "$no" "$nm" "$onn" "$nh" "$nn" "$gain" \
            "${R_SP[${sched}_off_P${P}]:-0}" "${R_SP[${sched}_on_P${P}]:-0}"
    done
    printf '  %s\n' "$(printf '─%.0s' $(seq 1 104))"
done
echo ""
echo "  single = path A alone, no hybrid: what one link gives."
echo "  n = valid reps of ${REPEAT} (VPN_FAIL / ZERO_BW / NO_LANE / NOT_SINGLE excluded; see CSV)."
echo "  sp o/n = reps that used a single path (off/on), counted not excluded —"
echo "     expected for minrtt at low P: a single flow does not stripe across paths."
echo "  gain% is the intended hybrid A/B, NOT pure lane efficiency: the RAW (off)"
echo "     baseline also pays the datagram packet-reorder penalty (a single TCP"
echo "     flow striped across two 25ms legs backs off on reorder), which the"
echo "     in-order STREAM lane avoids — so gain% widens as fewer flows spread load."
echo "  Scope: TCP uplink (client→server) only; iperf -O 3 warmup (steady-state)."
echo "  CSV: $CSV"
echo "================================================================"

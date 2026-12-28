#!/bin/bash
# SPDX-License-Identifier: Apache-2.0
# Copyright (c) 2026 mp0rta and mqvpn contributors
# bench_aggregate.sh — Netns bandwidth aggregation N-sweep
#
# Measures throughput for single-path vs multipath across varying
# parallel stream counts: [1, 2, 4, 8, 16, 32].
#
# Output: bench_results/aggregate_netns_<timestamp>.json
#
# Usage: sudo ./bench_aggregate.sh [-s scheduler] [-p streams] [path-to-mqvpn-binary]
#   -s  Scheduler: wlb or minrtt (default: wlb)
#   -p  Comma-separated parallel stream counts (default: 1,2,4,8,16,32,64)
#       Example: -p 64  or  -p 1,4,16,64
# Env: REPEAT  runs per stream count (default: 3); the result holds their mean
#      and each run.
#      NETEM_A / NETEM_B  tc netem of path A / path B. Default: the asymmetric
#      pair. The symmetric pair of bench_hybrid_scheduler.sh:
#      NETEM_A="delay 25ms rate 100mbit limit 2000" NETEM_B="$NETEM_A"

set -e

SCRIPT_DIR="$(cd "$(dirname "$0")" && pwd)"
source "${SCRIPT_DIR}/bench_env_setup.sh"

IPERF_DURATION=10
REPEAT="${REPEAT:-3}"
NETEM_A="${NETEM_A:-delay 10ms rate 300mbit}"
NETEM_B="${NETEM_B:-delay 30ms rate 80mbit}"
STREAM_COUNTS=(1 2 4 8 16 32 64)
IPERF_SERVER_PID=""

while getopts "s:p:" opt; do
    case "$opt" in
        s) BENCH_SCHEDULER="$OPTARG" ;;
        p) IFS=',' read -ra STREAM_COUNTS <<< "$OPTARG" ;;
        *) echo "Usage: $0 [-s scheduler] [-p streams] [mqvpn-binary]"; exit 1 ;;
    esac
done
shift $((OPTIND - 1))

MQVPN="${1:-${MQVPN}}"

trap bench_cleanup EXIT

bench_check_deps

echo "================================================================"
echo "  mqvpn Bandwidth Aggregation Benchmark (netns)"
echo "  Binary:    $MQVPN"
echo "  Scheduler: $BENCH_SCHEDULER"
echo "  Streams:   ${STREAM_COUNTS[*]} (${REPEAT} runs each)"
echo "  Date:      $(date '+%Y-%m-%d %H:%M')"
echo "================================================================"

# --- Setup ---
bench_setup_netns
bench_apply_netem "$NETEM_A" "$NETEM_B"
bench_start_vpn_server

# --- Collect results ---
# Store results as lines of "streams single_mbps multi_mbps"
RESULTS_TMP="$(mktemp)"

RUNS=()
for N in "${STREAM_COUNTS[@]}"; do
    for _ in $(seq 1 "$REPEAT"); do RUNS+=("$N"); done
done

for N in "${RUNS[@]}"; do
    echo ""
    echo "━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━"
    echo "  Streams: $N"
    echo "━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━"

    # --- Single-path measurement ---
    echo "  [1/2] single-path (Path A only)..."
    bench_start_vpn_client "--path $VETH_A0"
    bench_wait_tunnel 15

    ip netns exec "$NS_SERVER" iperf3 -s -B "$TUNNEL_SERVER_IP" -1 &>/dev/null &
    IPERF_SERVER_PID=$!
    sleep 1

    SINGLE_JSON="$(mktemp)"
    ip netns exec "$NS_CLIENT" iperf3 \
        -c "$TUNNEL_SERVER_IP" -t "$IPERF_DURATION" \
        -P "$N" --json \
        > "$SINGLE_JSON" 2>&1 || true

    wait "$IPERF_SERVER_PID" 2>/dev/null || true
    IPERF_SERVER_PID=""

    SINGLE_MBPS=$(python3 -c "
import json, sys
try:
    with open('${SINGLE_JSON}') as f:
        data = json.load(f)
    end = data.get('end', {})
    if 'sum_received' in end:
        print(f\"{end['sum_received']['bits_per_second'] / 1e6:.1f}\")
    else:
        print('0.0')
except Exception:
    print('0.0')
")
    rm -f "$SINGLE_JSON"
    echo "        single-path: ${SINGLE_MBPS} Mbps"

    bench_stop_vpn_client
    sleep 3

    # --- Multipath measurement ---
    echo "  [2/2] multipath (Path A + Path B)..."
    bench_start_vpn_client "--path $VETH_A0 --path $VETH_B0"
    bench_wait_tunnel 15

    ip netns exec "$NS_SERVER" iperf3 -s -B "$TUNNEL_SERVER_IP" -1 &>/dev/null &
    IPERF_SERVER_PID=$!
    sleep 1

    MULTI_JSON="$(mktemp)"
    ip netns exec "$NS_CLIENT" iperf3 \
        -c "$TUNNEL_SERVER_IP" -t "$IPERF_DURATION" \
        -P "$N" --json \
        > "$MULTI_JSON" 2>&1 || true

    wait "$IPERF_SERVER_PID" 2>/dev/null || true
    IPERF_SERVER_PID=""

    MULTI_MBPS=$(python3 -c "
import json, sys
try:
    with open('${MULTI_JSON}') as f:
        data = json.load(f)
    end = data.get('end', {})
    if 'sum_received' in end:
        print(f\"{end['sum_received']['bits_per_second'] / 1e6:.1f}\")
    else:
        print('0.0')
except Exception:
    print('0.0')
")
    rm -f "$MULTI_JSON"
    echo "        multipath:   ${MULTI_MBPS} Mbps"

    echo "$N $SINGLE_MBPS $MULTI_MBPS" >> "$RESULTS_TMP"

    bench_stop_vpn_client
    sleep 3
done

# --- Generate output JSON ---
TIMESTAMP="$(date -Iseconds)"
OUTPUT_FILE="${RESULTS_DIR}/aggregate_netns_$(date +%Y%m%d_%H%M%S).json"

python3 -c "
import json, re

def path(netem):
    delay = int(re.search(r'delay (\d+)ms', netem).group(1))
    rate = int(re.search(r'rate (\d+)mbit', netem).group(1))
    return {'one_way_delay_ms': delay, 'rtt_ms': 2 * delay, 'rate_mbit': rate, 'netem': netem}

path_a = path('${NETEM_A}')
path_b = path('${NETEM_B}')
runs = {}
with open('${RESULTS_TMP}') as f:
    for line in f:
        parts = line.strip().split()
        if len(parts) == 3:
            single_mbps, multi_mbps = float(parts[1]), float(parts[2])
            if single_mbps <= 0 or multi_mbps <= 0:
                # a failed iperf3 run reads 0.0 and would pull the mean down unseen
                raise SystemExit(f'ERROR: a run with {parts[0]} streams measured 0 Mbps; rerun the sweep')
            single, multi = runs.setdefault(int(parts[0]), ([], []))
            single.append(single_mbps)
            multi.append(multi_mbps)

mean = lambda v: round(sum(v) / len(v), 1)
results = [{'streams': n,
            'single_path_mbps': mean(single), 'multipath_mbps': mean(multi),
            'single_path_runs': single, 'multipath_runs': multi}
           for n, (single, multi) in runs.items()]

output = {
    'test': 'aggregate',
    'env': 'netns',
    'scheduler': '${BENCH_SCHEDULER}',
    'timestamp': '${TIMESTAMP}',
    'netem': {'path_a': path_a, 'path_b': path_b},
    'theoretical_max_mbps': path_a['rate_mbit'] + path_b['rate_mbit'],
    'results': results
}

with open('${OUTPUT_FILE}', 'w') as f:
    json.dump(output, f, indent=2)

print()
print('Results summary:')
print(f\"{'Streams':>8}  {'Single':>10}  {'Multi':>10}  {'Gain':>8}\")
for r in results:
    gain = (r['multipath_mbps'] / r['single_path_mbps'] - 1) * 100 if r['single_path_mbps'] > 0 else 0
    print(f\"{r['streams']:>8}  {r['single_path_mbps']:>8.1f} M  {r['multipath_mbps']:>8.1f} M  {gain:>+7.1f}%\")
"

rm -f "$RESULTS_TMP"

echo ""
echo "================================================================"
echo "  Result: ${OUTPUT_FILE}"
echo "================================================================"

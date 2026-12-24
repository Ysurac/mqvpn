#!/bin/bash
# SPDX-License-Identifier: Apache-2.0
# Copyright (c) 2026 mp0rta and mqvpn contributors
#
# bench_router_window.sh — lwIP receive-window sweep on the ROUTER topology.
#
# Kept separate from sweep_single_path.sh: the other sweeps run iperf3 in the
# same netns as lwIP (the on-device case of docs/hybrid_h2_memory_budget.md
# §5a, no inner BDP to fill). On a router (OpenMPTCProuter) the inner TCP peer
# is another LAN machine, so the lwIP window must cover a real LAN BDP:
#
#   [bench-lan]  iperf3 client, 192.168.50.2
#        | veth-lan0/1  (+ netem: the LAN hop under test)
#   [bench-client]  = the ROUTER: ip_forward + MASQUERADE into the tunnel,
#        |            mqvpn client, lwIP TCP lane terminates the inner TCP here
#        | veth-a0/b0 (+ netem: the two WAN legs)
#   [bench-server]  mqvpn server + iperf3 target 10.222.0.1 (OUT of tunnel)
#
# It sweeps MQVPN_LWIP_RCV_SCALE over that topology.
#
# Usage:
#   sudo -E benchmarks/bench_router_window.sh
# Env:
#   SCALES     window scales to compare, first = reference   (default "5 4 3")
#   LAN_NETEM  LAN hop profiles, ';'-separated tc netem args
#              (default "delay 0.5ms rate 1000mbit limit 5000;delay 4ms rate 1000mbit limit 5000")
#   REPEAT     reps per cell (default 3)
#   DURATION   iperf3 seconds per rep (default 15)
#   PVALUES    parallel inner streams (default "1 8")
#   BUILD_DIR  where per-scale builds are staged (default build-winsweep)
#   XQUIC_BUILD_DIR  prebuilt xquic (default third_party/xquic/build)
#
# Two traps that silently measure RAW (see bench_hybrid_scheduler.sh):
#   1. The target must be out of the tunnel subnet (10.222.0.1 + EgressAllow).
#   2. Lane use is read from get_stats tcp_flows_total, not the client's
#      [STATUS] line (every 30 s, so a short run has none).
set -uo pipefail

BENCH_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
ROOT="$(cd "$BENCH_DIR/.." && pwd)"

SCALES="${SCALES:-5 4 3}"
LAN_NETEM="${LAN_NETEM:-delay 0.5ms rate 1000mbit limit 5000;delay 4ms rate 1000mbit limit 5000}"
REPEAT="${REPEAT:-3}"
DURATION="${DURATION:-15}"
PVALUES="${PVALUES:-1 8}"
BUILD_DIR="${BUILD_DIR:-$ROOT/build-winsweep}"
XQUIC_BUILD_DIR="${XQUIC_BUILD_DIR:-$ROOT/third_party/xquic/build}"
CTRL_PORT="${CTRL_PORT:-9098}"
TARGET="10.222.0.1"

NS_LAN="bench-lan"
LAN_VETH_L="veth-lan0"   # in NS_LAN
LAN_VETH_R="veth-lan1"   # in NS_CLIENT (router side)
LAN_IP_CLIENT="192.168.50.2"
LAN_IP_ROUTER="192.168.50.1"

if [ "$(id -u)" -ne 0 ]; then
    echo "error: needs root for netns (run under sudo -E)" >&2; exit 1
fi

OUT="${RESULTS_DIR:-$ROOT/ci_sweep_results/router-window-$(date +%m%d-%H%M%S)}"
mkdir -p "$OUT"
CSV="$OUT/router_window.csv"
echo "scale,lan_profile,P,rep,bw_mbps,tcp_flows_total,status" >"$CSV"
echo "output: $OUT"

# ── build one mqvpn per scale ───────────────────────────────────────────────
# One build dir per scale: rebuilding in place could mix two window sizes.
for s in $SCALES; do
    bdir="$BUILD_DIR/s$s"
    # Always rebuild (incremental, cheap): a cached binary from an older tree
    # would be measured under this commit's label.
    echo "=== building scale $s -> $bdir ==="
    cmake -S "$ROOT" -B "$bdir" -DCMAKE_BUILD_TYPE=Release \
        -DMQVPN_ENABLE_HYBRID_TCP_LANE=ON \
        -DXQUIC_BUILD_DIR="$XQUIC_BUILD_DIR" \
        -DCMAKE_C_FLAGS="-DMQVPN_LWIP_RCV_SCALE=$s" >"$OUT/build-s$s.log" 2>&1 \
      && cmake --build "$bdir" -j"$(nproc)" >>"$OUT/build-s$s.log" 2>&1 \
      || { echo "BUILD FAILED for scale $s — see $OUT/build-s$s.log"; exit 1; }
    # Check the -D actually reached lwipopts.h.
    got=$(cc -E -dM -DMQVPN_LWIP_RCV_SCALE=$s -I"$ROOT/src" -I"$ROOT/src/hybrid" \
              -I"$ROOT/src/hybrid/lwip_port" -I"$ROOT/third_party/lwip/src/include" \
              -include "$ROOT/src/hybrid/lwip_port/lwipopts.h" -x c /dev/null \
          | awk '/^#define MQVPN_LWIP_RCV_SCALE /{print $3}')
    [ "$got" = "$s" ] || { echo "scale pin mismatch: wanted $s got '$got'"; exit 1; }
    echo "scale $s: TCP_WND = $(( 65535 << s )) B"
done

source "$BENCH_DIR/bench_env_setup.sh"

WORK="$(mktemp -d)"
INI="$WORK/hybrid.ini"
cat >"$INI" <<EOF
[Hybrid]
Enabled = true
Tcp = stream
EgressAllow = 10.222.0.0/24
EOF

lan_teardown() {
    ip netns del "$NS_LAN" 2>/dev/null || true
}
trap 'lan_teardown; bench_cleanup; rm -rf "$WORK"' EXIT

# ── LAN leg ─────────────────────────────────────────────────────────────────
# Run after the tunnel is up: the MASQUERADE rule and route use the TUN device.
lan_setup() {
    local netem="$1" tun
    lan_teardown
    ip netns add "$NS_LAN"
    ip link add "$LAN_VETH_L" type veth peer name "$LAN_VETH_R"
    ip link set "$LAN_VETH_L" netns "$NS_LAN"
    ip link set "$LAN_VETH_R" netns "$NS_CLIENT"
    ip netns exec "$NS_LAN" ip addr add "$LAN_IP_CLIENT/24" dev "$LAN_VETH_L"
    ip netns exec "$NS_LAN" ip link set "$LAN_VETH_L" up
    ip netns exec "$NS_LAN" ip link set lo up
    ip netns exec "$NS_LAN" ip route add default via "$LAN_IP_ROUTER"
    ip netns exec "$NS_CLIENT" ip addr add "$LAN_IP_ROUTER/24" dev "$LAN_VETH_R"
    ip netns exec "$NS_CLIENT" ip link set "$LAN_VETH_R" up

    # netem on the router side shapes router->LAN, the measured direction.
    # shellcheck disable=SC2086
    ip netns exec "$NS_CLIENT" tc qdisc add dev "$LAN_VETH_R" root netem $netem
    # shellcheck disable=SC2086
    ip netns exec "$NS_LAN" tc qdisc add dev "$LAN_VETH_L" root netem $netem

    ip netns exec "$NS_CLIENT" sysctl -qw net.ipv4.ip_forward=1
    tun="$(ip netns exec "$NS_CLIENT" ip -o link show \
           | awk -F': ' '/mqvpn|tun/{print $2; exit}')"
    [ -n "$tun" ] || { echo "  ERROR: no TUN in $NS_CLIENT"; return 1; }
    # MASQUERADE, as a real router does: packets enter the tunnel with the
    # client's tunnel IP, so the server side matches every other bench.
    ip netns exec "$NS_CLIENT" iptables -t nat -A POSTROUTING -o "$tun" \
        -s "192.168.50.0/24" -j MASQUERADE || return 1
    echo "  LAN leg up via $tun (netem: $netem)"
}

# run_iperf_lan <P> [duration] — receiver Mbps measured FROM THE LAN NETNS
# ("0.0" on error). Duration is an argument so the pre-flight can pass a short one.
run_iperf_lan() {
    local P="$1" dur="${2:-$DURATION}" json ipid
    json="$(mktemp)"
    ip netns exec "$NS_SERVER" iperf3 -s -B "$TARGET" -1 &>/dev/null &
    ipid=$!
    sleep 1
    # -O 3: skip the CC ramp, which differs per window size.
    ip netns exec "$NS_LAN" timeout $((dur + 20)) \
        iperf3 -c "$TARGET" -t "$dur" -O 3 -P "$P" --json >"$json" 2>/dev/null || true
    kill "$ipid" 2>/dev/null || true; wait "$ipid" 2>/dev/null || true
    python3 -c "
import json
try:
    e=json.load(open('$json')).get('end',{})
    print(f\"{e['sum_received']['bits_per_second']/1e6:.1f}\" if 'sum_received' in e else '0.0')
except Exception: print('0.0')"
    rm -f "$json"
}

server_flows() {
    bench_query_control "$CTRL_PORT" get_stats | python3 -c "
import sys, json
try: print(json.load(sys.stdin).get('tcp_flows_total',0))
except Exception: print(0)"
}

# ── sweep ───────────────────────────────────────────────────────────────────
lan_idx=0
IFS=';' read -ra LAN_PROFILES <<<"$LAN_NETEM"
for netem in "${LAN_PROFILES[@]}"; do
    lan_idx=$((lan_idx + 1))
    for s in $SCALES; do
        echo "=== scale $s | LAN '$netem' ($(date '+%H:%M:%S')) ==="
        # Read by bench_start_vpn_{server,client}.
        # shellcheck disable=SC2034
        MQVPN="$BUILD_DIR/s$s/mqvpn"
        bench_cleanup >/dev/null 2>&1 || true
        bench_setup_netns >/dev/null || { echo "  netns setup failed"; continue; }
        bench_apply_netem >/dev/null 2>&1 || true
        bench_add_server_host_routes 2 >/dev/null 2>&1 || true
        # The egress target. Without it connect-tcp fails ENETUNREACH but
        # tcp_flows_total still ticks, so the lane check passes at 0 Mbps.
        ip netns exec "$NS_SERVER" ip addr add "${TARGET}/32" dev lo 2>/dev/null || true
        bench_start_vpn_server "--control-port $CTRL_PORT --config $INI" \
            "$OUT/server-s$s-l$lan_idx.log" >/dev/null || { echo "  server failed"; continue; }
        bench_start_vpn_client "--path $VETH_A0 --path $VETH_B0 --config $INI" \
            "$OUT/client-s$s-l$lan_idx.log" >/dev/null || { echo "  client failed"; continue; }
        bench_wait_tunnel 20 >/dev/null || { echo "  tunnel not up"; continue; }
        lan_setup "$netem" || { echo "  LAN setup failed"; continue; }

        # Pre-flight, once per cell: a 3 s probe on the measured path, so a
        # setup fault aborts now instead of filling the matrix with 0.0 rows.
        probe=$(run_iperf_lan 1 3)
        if [ "$probe" = "0.0" ]; then
            echo "  PRE-FLIGHT FAILED (0 Mbps over the LAN path)."
            echo "  Check: $TARGET alias on server lo, ip_forward/MASQUERADE," \
                 "tunnel state. Logs: $OUT/{server,client}-s$s-l$lan_idx.log"
            exit 1
        fi
        echo "  pre-flight OK (${probe} Mbps)"

        for P in $PVALUES; do
            for rep in $(seq 1 "$REPEAT"); do
                before=$(server_flows)
                bw=$(run_iperf_lan "$P")
                after=$(server_flows)
                delta=$((after - before))
                status=OK
                # Trap 2: bw > 0 with delta == 0 went RAW; do not average it.
                [ "$delta" -gt 0 ] || status=NO_LANE
                [ "$bw" = "0.0" ] && status=ZERO_BW
                echo "$s,$lan_idx,$P,$rep,$bw,$delta,$status" >>"$CSV"
                echo "  scale=$s lan=$lan_idx P=$P rep=$rep  ${bw} Mbps  flows=$delta  $status"
            done
        done
        bench_cleanup >/dev/null 2>&1 || true
        lan_teardown
    done
done

echo
echo "=== summary (OK rows only; first scale in SCALES is the reference) ==="
python3 - "$CSV" "$SCALES" <<'PY'
import csv, sys, statistics as st
rows=[r for r in csv.DictReader(open(sys.argv[1])) if r['status']=='OK']
scales=sys.argv[2].split(); ref=scales[0]
agg={}
for r in rows:
    agg.setdefault((r['scale'],r['lan_profile'],r['P']),[]).append(float(r['bw_mbps']))
if not agg:
    print("NO OK ROWS — every cell failed the lane gate; check the logs."); sys.exit(1)
print(f"{'lan':>4} {'P':>3} " + " ".join(f"{'s'+s:>10}" for s in scales) + "   worst vs ref")
worst=0.0
for lan in sorted({k[1] for k in agg}):
    for P in sorted({k[2] for k in agg}, key=int):
        base=agg.get((ref,lan,P))
        cells=[]
        for s in scales:
            v=agg.get((s,lan,P))
            cells.append(f"{st.mean(v):10.1f}" if v else f"{'-':>10}")
        d=""
        if base:
            for s in scales[1:]:
                v=agg.get((s,lan,P))
                if v:
                    pct=(st.mean(v)-st.mean(base))/st.mean(base)*100
                    worst=min(worst,pct); d+=f" s{s}:{pct:+.1f}%"
        print(f"{lan:>4} {P:>3} " + " ".join(cells) + "  " + d)
print(f"\nworst cell vs reference: {worst:+.1f}%   (gate: -5%)")
if worst <= -5.0:
    print("FAIL"); sys.exit(1)
print("PASS")
PY
echo "csv: $CSV"

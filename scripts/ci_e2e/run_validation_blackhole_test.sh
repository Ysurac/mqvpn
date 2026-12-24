#!/bin/bash
# SPDX-License-Identifier: Apache-2.0
# Copyright (c) 2026 mp0rta and mqvpn contributors
# run_validation_blackhole_test.sh — E2E test for PATH_CHALLENGE black-hole
# abandon + recovery.
#
# Idle recovery: no iperf/ping during the fault and recovery phases.
# Background socket reads would drive the xquic engine and hide a missing
# tick() wake-up, so the latency assertions need an idle tunnel.
#
# A re-added path whose validation is black-holed must not stay VALIDATING
# forever. xquic retransmits PATH_CHALLENGE in PTO probes and, at the
# validation deadline (3 x the larger PTO, RFC 9000 Section 8.2.4), abandons
# the path with a WARN containing "G-P3 validation timeout". The FSM moves
# the slot VALIDATING -> CREATE_WAIT (reason=XQUIC_REMOVED) and schedules a
# backoff retry; once the black hole is gone, a retry re-validates the path.
#
# The black hole drops what the server sends out Path A (`tc netem loss
# 100%`), so PATH_CHALLENGE arrives but PATH_RESPONSE never returns, as with
# a broken NAT. netem drops after the write succeeded, like a lossy wire; an
# iptables OUTPUT DROP fails sendto() with EPERM instead (see
# run_send_drop_test.sh).
#
# A client link down/up without an address flush forces a new validation:
# the address gate is already met, so the re-add fires at link-up.
#
# Topology (dual-path multipath):
#   vpn-client-vb                 vpn-server-vb
#     veth-a0-vb ───────────────── veth-a1-vb    Path A (10.100.0.0/24)
#     veth-b0-vb ───────────────── veth-b1-vb    Path B (10.200.0.0/24)
#
# Test steps:
#   1. Establish dual-path VPN tunnel (both paths up)
#   2. Black-hole server->client on Path A only
#      (tc qdisc add dev veth-a1-vb root netem loss 100% in the server netns)
#   3. Force a fresh validation on Path A: link down, sleep 2, link up
#      (address NOT flushed)
#   4. within 20s of link-up the client logs "G-P3 validation timeout"
#      AND an FSM "-> CREATE_WAIT" transition for veth-a0-vb
#   5. between link-up and the first G-P3 line, count PATH_CHALLENGE
#      packet-send lines on the abandoned path
#      (xquic "|<==|...|path:N|...|frame:...PATH_CHALLENGE"):
#      expect >= 3 (the first send and its PTO probe copies)
#   6. Remove the black hole ~25s after link-up (within the retry budget)
#   7. Recovery: within 45s of removal the path returns to ACTIVE/STANDBY
#
# Usage: sudo ./run_validation_blackhole_test.sh [path-to-mqvpn-binary] [--log-level LEVEL]
#        (use --log-level debug: FSM transitions and PATH_CHALLENGE sends
#         are only logged at debug)

set -e

source "$(dirname "$0")/sanitizer_check.sh"
# Shared wait helpers (wait_for_log / wait_for_log_after).
source "$(dirname "$0")/e2e_lib.sh"

SCRIPT_DIR="$(cd "$(dirname "$0")" && pwd)"
MQVPN=""
LOG_LEVEL="debug"

while [ $# -gt 0 ]; do
    case "$1" in
        --log-level) LOG_LEVEL="$2"; shift 2 ;;
        *) [ -z "$MQVPN" ] && MQVPN="$1"; shift ;;
    esac
done

MQVPN="${MQVPN:-${SCRIPT_DIR}/../../build/mqvpn}"

if [ ! -f "$MQVPN" ]; then
    echo "error: mqvpn binary not found at $MQVPN"
    echo "Build first: mkdir build && cd build && cmake .. && make"
    exit 1
fi

if ! command -v tc >/dev/null 2>&1; then
    echo "error: tc (iproute2) not found (needed to install the netem black hole)"
    exit 1
fi

MQVPN="$(realpath "$MQVPN")"
WORK_DIR="$(mktemp -d)"

# Unique names so this test runs alongside other e2e tests
NS_SERVER="vpn-server-vb"
NS_CLIENT="vpn-client-vb"
VETH_A0="veth-a0-vb"
VETH_A1="veth-a1-vb"
VETH_B0="veth-b0-vb"
VETH_B1="veth-b1-vb"

IP_A_CLIENT="10.100.0.2/24"
IP_A_SERVER="10.100.0.1/24"
IP_B_CLIENT="10.200.0.2/24"
IP_B_SERVER="10.200.0.1/24"
SERVER_ADDR="10.100.0.1"
TUNNEL_IP="10.0.0.1"

SERVER_PID=""
CLIENT_PID=""
SANITIZER_FAIL=0

cleanup() {
    echo ""
    echo "Cleaning up..."
    # Remove the black hole if still installed (netns teardown drops it
    # too, but be explicit and tolerant of it already being gone).
    ip netns exec "$NS_SERVER" tc qdisc del dev "$VETH_A1" root netem \
        2>/dev/null || true
    stop_and_check_sanitizer "$CLIENT_PID" "client" \
        "${WORK_DIR}/client.log" || SANITIZER_FAIL=1
    stop_and_check_sanitizer "$SERVER_PID" "server" \
        "${WORK_DIR}/server.log" || SANITIZER_FAIL=1
    sleep 1
    ip netns del "$NS_SERVER" 2>/dev/null || true
    ip netns del "$NS_CLIENT" 2>/dev/null || true
    ip link del "$VETH_A0" 2>/dev/null || true
    ip link del "$VETH_B0" 2>/dev/null || true
    # Optional: preserve logs for post-mortem (set MQVPN_E2E_LOG_DIR)
    if [ -n "${MQVPN_E2E_LOG_DIR:-}" ]; then
        mkdir -p "$MQVPN_E2E_LOG_DIR"
        cp "${WORK_DIR}/client.log" \
            "${MQVPN_E2E_LOG_DIR}/blackhole-client.log" 2>/dev/null || true
        cp "${WORK_DIR}/server.log" \
            "${MQVPN_E2E_LOG_DIR}/blackhole-server.log" 2>/dev/null || true
    fi
    rm -rf "$WORK_DIR"
    if [ "$SANITIZER_FAIL" -ne 0 ]; then
        echo "FAIL: sanitizer errors detected"
        exit 1
    fi
}
trap cleanup EXIT

# Clean leftovers (only our -vb suffixed resources)
ip netns del "$NS_SERVER" 2>/dev/null || true
ip netns del "$NS_CLIENT" 2>/dev/null || true
ip link del "$VETH_A0" 2>/dev/null || true
ip link del "$VETH_B0" 2>/dev/null || true


# ─── Setup ───
PSK=$("$MQVPN" --genkey 2>/dev/null)
openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:prime256v1 \
    -keyout "${WORK_DIR}/server.key" -out "${WORK_DIR}/server.crt" \
    -days 365 -nodes -subj "/CN=mqvpn-blackhole-test" 2>/dev/null

ip netns add "$NS_SERVER"
ip netns add "$NS_CLIENT"

ip link add "$VETH_A0" type veth peer name "$VETH_A1"
ip link set "$VETH_A0" netns "$NS_CLIENT"
ip link set "$VETH_A1" netns "$NS_SERVER"
ip netns exec "$NS_CLIENT" ip addr add "$IP_A_CLIENT" dev "$VETH_A0"
ip netns exec "$NS_SERVER" ip addr add "$IP_A_SERVER" dev "$VETH_A1"
ip netns exec "$NS_CLIENT" ip link set "$VETH_A0" up
ip netns exec "$NS_SERVER" ip link set "$VETH_A1" up

ip link add "$VETH_B0" type veth peer name "$VETH_B1"
ip link set "$VETH_B0" netns "$NS_CLIENT"
ip link set "$VETH_B1" netns "$NS_SERVER"
ip netns exec "$NS_CLIENT" ip addr add "$IP_B_CLIENT" dev "$VETH_B0"
ip netns exec "$NS_SERVER" ip addr add "$IP_B_SERVER" dev "$VETH_B1"
ip netns exec "$NS_CLIENT" ip link set "$VETH_B0" up
ip netns exec "$NS_SERVER" ip link set "$VETH_B1" up

ip netns exec "$NS_CLIENT" ip link set lo up
ip netns exec "$NS_SERVER" ip link set lo up

ip netns exec "$NS_SERVER" sysctl -w net.ipv4.ip_forward=1 >/dev/null
ip netns exec "$NS_SERVER" ip addr add "${SERVER_ADDR}/32" dev lo
ip netns exec "$NS_CLIENT" ip route add 10.100.0.0/24 via 10.200.0.1 dev "$VETH_B0" metric 200

ip netns exec "$NS_CLIENT" ping -c 1 -W 2 "$SERVER_ADDR" >/dev/null
ip netns exec "$NS_CLIENT" ping -c 1 -W 2 10.200.0.1 >/dev/null

# ─── Server ───
ip netns exec "$NS_SERVER" "$MQVPN" \
    --mode server \
    --listen "0.0.0.0:4433" \
    --subnet 10.0.0.0/24 \
    --cert "${WORK_DIR}/server.crt" \
    --key "${WORK_DIR}/server.key" \
    --auth-key "$PSK" \
    --scheduler wlb \
    --log-level "$LOG_LEVEL" >"${WORK_DIR}/server.log" 2>&1 &
SERVER_PID=$!
sleep 2
if ! kill -0 "$SERVER_PID" 2>/dev/null; then
    echo "server died"
    cat "${WORK_DIR}/server.log"
    exit 1
fi

# ─── Client ───
ip netns exec "$NS_CLIENT" "$MQVPN" \
    --mode client \
    --server "${SERVER_ADDR}:4433" \
    --path "$VETH_A0" --path "$VETH_B0" \
    --auth-key "$PSK" \
    --insecure \
    --scheduler wlb \
    --log-level "$LOG_LEVEL" >"${WORK_DIR}/client.log" 2>&1 &
CLIENT_PID=$!
sleep 3
if ! kill -0 "$CLIENT_PID" 2>/dev/null; then
    echo "client died"
    cat "${WORK_DIR}/client.log"
    exit 1
fi

# Wait for tunnel up
ELAPSED=0
while [ "$ELAPSED" -lt 15 ]; do
    if ip netns exec "$NS_CLIENT" ping -c 1 -W 1 "$TUNNEL_IP" >/dev/null 2>&1; then
        break
    fi
    sleep 1
    ELAPSED=$((ELAPSED + 1))
done
if [ "$ELAPSED" -ge 15 ]; then
    echo "=== FAIL: Tunnel not reachable after 15s ==="
    cat "${WORK_DIR}/client.log"
    exit 1
fi
echo "OK: tunnel up (${ELAPSED}s)"

echo "Waiting for dual-path activation..."
if ! wait_for_log "${WORK_DIR}/client.log" \
        "activated:.*iface=${VETH_B0}|name=${VETH_B0}\].*-> (ACTIVE|STANDBY)" 15; then
    echo "=== FAIL: Secondary path not activated within 15s ==="
    cat "${WORK_DIR}/client.log"
    exit 1
fi
echo "OK: dual-path active"

# =================================================================
#  Black-hole Path A, then force a fresh validation cycle
# =================================================================
#
# Drop everything the server sends out Path A's interface.

echo ""
echo "=== Installing black hole: drop server->client on Path A (${VETH_A1}) ==="
ip netns exec "$NS_SERVER" tc qdisc add dev "$VETH_A1" root netem loss 100%
echo "OK: black hole installed"

# Bounce the client interface, address kept, so the re-add's
# PATH_CHALLENGE goes straight into the black hole.
echo ""
echo "=== Forcing fresh validation on Path A (link down/up, address kept) ==="
ip netns exec "$NS_CLIENT" ip link set "$VETH_A0" down
sleep 2

# Mark the log just before link-up so all assertions look only at the
# fresh validation cycle, never the initial connection-time validation.
LINKUP_MARK=$(wc -l <"${WORK_DIR}/client.log")
ip netns exec "$NS_CLIENT" ip link set "$VETH_A0" up
LINKUP_TS=$(date +%s)

# ─── Assertion 1: challenge abandoned, slot -> CREATE_WAIT ───
# xquic WARN: "|G-P3 validation timeout|path_id:N|"
# mqvpn DEBUG: "path[handle=N name=veth-a0-vb] VALIDATING -> CREATE_WAIT reason=XQUIC_REMOVED ..."
if ! wait_for_log_after "${WORK_DIR}/client.log" \
        "G-P3 validation timeout" "$LINKUP_MARK" 20; then
    echo "=== FAIL: black-holed PATH_CHALLENGE was not abandoned (no G-P3 timeout) ==="
    echo "--- Client log (post-link-up) ---"
    tail -n "+$((LINKUP_MARK + 1))" "${WORK_DIR}/client.log"
    exit 1
fi
echo "OK: black-holed challenge abandoned with G-P3 validation timeout"

# The CREATE_WAIT check is anchored at the first G-P3 line (only the
# abandon may satisfy it); assertion 2 counts the sends before it.
GP3_REL=$(tail -n "+$((LINKUP_MARK + 1))" "${WORK_DIR}/client.log" \
    | grep -nE "G-P3 validation timeout" | head -1 | cut -d: -f1)
GP3_LINE=$((LINKUP_MARK + GP3_REL))
GP3_PATH_ID=$(sed -n "${GP3_LINE}p" "${WORK_DIR}/client.log" \
    | sed -nE 's/.*G-P3 validation timeout\|path_id:([0-9]+)\|.*/\1/p')

# 30s is slack: after the abandon, xquic waits a draining backstop (3 x the
# remaining path's PTO, well under 1s here) before path_removed_notify.
if ! wait_for_log_after "${WORK_DIR}/client.log" \
        "name=${VETH_A0}\].*-> CREATE_WAIT.*reason=XQUIC_REMOVED" "$GP3_LINE" 30; then
    echo "=== FAIL: no abandon-driven -> CREATE_WAIT (reason=XQUIC_REMOVED) for ${VETH_A0} ==="
    echo "--- Client log (post-link-up) ---"
    tail -n "+$((LINKUP_MARK + 1))" "${WORK_DIR}/client.log"
    exit 1
fi
echo "OK: FSM transitioned Path A to CREATE_WAIT (reason=XQUIC_REMOVED)"

# Count PATH_CHALLENGE send lines ("|<==|") on the abandoned path between
# link-up and the first G-P3 line. Expect >= 3: the first send plus PTO
# probe copies.
CHALLENGE_COUNT=$(sed -n "$((LINKUP_MARK + 1)),${GP3_LINE}p" \
    "${WORK_DIR}/client.log" \
    | grep -cE "\|<==\|.*\|path:${GP3_PATH_ID}\|.*frame:.*PATH_CHALLENGE" || true)
echo "Path A PATH_CHALLENGE sends before abandon: ${CHALLENGE_COUNT}"
if [ "${CHALLENGE_COUNT:-0}" -lt 3 ]; then
    echo "=== FAIL: expected >= 3 PATH_CHALLENGE retransmits, saw ${CHALLENGE_COUNT} ==="
    echo "--- Client log (post-link-up) ---"
    tail -n "+$((LINKUP_MARK + 1))" "${WORK_DIR}/client.log"
    exit 1
fi
echo "OK: PATH_CHALLENGE retransmitted before the validation deadline"

# Keep the black hole until ~25s after link-up (a couple of backoff
# retries, still within the retry budget), then remove it.
NOW_TS=$(date +%s)
REMAIN=$((25 - (NOW_TS - LINKUP_TS)))
if [ "$REMAIN" -gt 0 ]; then
    echo "Holding black hole ${REMAIN}s more (let a couple of retries burn)..."
    sleep "$REMAIN"
fi

echo ""
echo "=== Removing black hole on Path A ==="
REMOVAL_MARK=$(wc -l <"${WORK_DIR}/client.log")
ip netns exec "$NS_SERVER" tc qdisc del dev "$VETH_A1" root netem
echo "OK: black hole removed"

# ─── Assertion 3 (recovery): path returns after the black hole lifts ───
# A post-removal retry re-validates Path A: either the FSM logs
# "... -> (ACTIVE|STANDBY)" or the activation INFO
# "path[N] activated: ... iface=veth-a0-vb state=(ACTIVE|STANDBY)".
RECOVER_PATTERN="activated:.*iface=${VETH_A0}.*state=(ACTIVE|STANDBY)|name=${VETH_A0}\].*-> (ACTIVE|STANDBY)"
if wait_for_log_after "${WORK_DIR}/client.log" "$RECOVER_PATTERN" "$REMOVAL_MARK" 45; then
    echo "OK: Path A recovered to ACTIVE/STANDBY after black hole lifted"
else
    echo "=== FAIL: Path A did not recover within 45s of black-hole removal ==="
    echo "--- Client log (post-removal) ---"
    tail -n "+$((REMOVAL_MARK + 1))" "${WORK_DIR}/client.log"
    exit 1
fi

if ip netns exec "$NS_CLIENT" ping -c 3 -W 2 "$TUNNEL_IP" >/dev/null 2>&1; then
    echo "OK: tunnel ping works after Path A recovery"
else
    echo "=== FAIL: Tunnel ping failed after Path A recovery ==="
    echo "--- Client log ---"
    cat "${WORK_DIR}/client.log"
    exit 1
fi

echo ""
echo "=== All validation black-hole tests PASSED ==="

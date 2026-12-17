#!/bin/bash
# SPDX-License-Identifier: Apache-2.0
# Copyright (c) 2026 mp0rta and mqvpn contributors
# run_send_drop_test.sh — E2E test: datagrams a firewall drops on their way
# out are lost packets, not a dead socket.
#
# An nft rule in the server's output hook drops the next three datagrams
# the server sends to the client, so those sends fail with EPERM. Pings
# through the tunnel go on, the server logs the drop, and the client keeps
# its connection; the server used to take the EPERM as a socket error, and
# xquic closed the connection. Then the same rule on the client's output.
#
# Usage: sudo ./run_send_drop_test.sh [path-to-mqvpn] [--log-level LEVEL]

set -e

source "$(dirname "$0")/sanitizer_check.sh"
source "$(dirname "$0")/e2e_lib.sh"

SCRIPT_DIR="$(cd "$(dirname "$0")" && pwd)"
MQVPN=""
LOG_LEVEL="info"

while [ $# -gt 0 ]; do
    case "$1" in
        --log-level) LOG_LEVEL="$2"; shift 2 ;;
        *) [ -z "$MQVPN" ] && MQVPN="$1"; shift ;;
    esac
done

MQVPN="${MQVPN:-${SCRIPT_DIR}/../../build/mqvpn}"

if [ ! -f "$MQVPN" ]; then
    echo "error: mqvpn binary not found at $MQVPN"
    exit 1
fi
if ! command -v nft >/dev/null 2>&1; then
    echo "error: nft not found"
    exit 1
fi

MQVPN="$(realpath "$MQVPN")"
WORK_DIR="$(mktemp -d)"
NS_C="vpn-client-sd"
NS_S="vpn-server-sd"
SERVER_PID=""
CLIENT_PID=""
SANITIZER_FAIL=0

cleanup() {
    echo ""
    echo "Cleaning up..."
    stop_and_check_sanitizer "$CLIENT_PID" "client" "${WORK_DIR}/client.log" || SANITIZER_FAIL=1
    stop_and_check_sanitizer "$SERVER_PID" "server" "${WORK_DIR}/server.log" || SANITIZER_FAIL=1
    ip netns del "$NS_S" 2>/dev/null || true
    ip netns del "$NS_C" 2>/dev/null || true
    rm -rf "$WORK_DIR"
    if [ "$SANITIZER_FAIL" -ne 0 ]; then
        echo "FAIL: sanitizer errors detected"
        exit 1
    fi
}
trap cleanup EXIT

fail() {
    echo "=== FAIL: $1 ==="
    echo "--- Server log (last 40 lines) ---"
    tail -n 40 "${WORK_DIR}/server.log"
    echo "--- Client log (last 40 lines) ---"
    tail -n 40 "${WORK_DIR}/client.log"
    exit 1
}

ip netns del "$NS_S" 2>/dev/null || true
ip netns del "$NS_C" 2>/dev/null || true
ip netns add "$NS_S"
ip netns add "$NS_C"
ip link add veth-sd-c type veth peer name veth-sd-s
ip link set veth-sd-c netns "$NS_C"
ip link set veth-sd-s netns "$NS_S"
ip netns exec "$NS_C" ip addr add 192.168.110.1/24 dev veth-sd-c
ip netns exec "$NS_S" ip addr add 192.168.110.2/24 dev veth-sd-s
for ns in "$NS_C" "$NS_S"; do
    ip netns exec "$ns" ip link set lo up
done
ip netns exec "$NS_C" ip link set veth-sd-c up
ip netns exec "$NS_S" ip link set veth-sd-s up
ip netns exec "$NS_S" sysctl -qw net.ipv4.ip_forward=1

PSK=$("$MQVPN" --genkey 2>/dev/null)
openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:prime256v1 \
    -keyout "${WORK_DIR}/server.key" -out "${WORK_DIR}/server.crt" \
    -days 1 -nodes -subj "/CN=mqvpn-test" 2>/dev/null

ip netns exec "$NS_S" "$MQVPN" --mode server --listen 192.168.110.2:4433 \
    --subnet 10.0.0.0/24 --cert "${WORK_DIR}/server.crt" --key "${WORK_DIR}/server.key" \
    --auth-key "$PSK" --log-level "$LOG_LEVEL" > "${WORK_DIR}/server.log" 2>&1 &
SERVER_PID=$!
wait_for_log "${WORK_DIR}/server.log" "server ready" 10 || fail "server did not start"

ip netns exec "$NS_C" "$MQVPN" --mode client --server 192.168.110.2:4433 \
    --auth-key "$PSK" --insecure --log-level "$LOG_LEVEL" > "${WORK_DIR}/client.log" 2>&1 &
CLIENT_PID=$!
wait_for_log "${WORK_DIR}/client.log" "→ ESTABLISHED" 20 || fail "tunnel not established"
ip netns exec "$NS_C" ping -c 3 -W 2 10.0.0.1 >/dev/null || fail "no ping through the tunnel"

# drop_next <ns> <udp port keyword>: the next three datagrams <ns> sends
# from/to port 4433 are dropped in its output hook (sendmsg: EPERM)
drop_next() {
    ip netns exec "$1" nft -f - <<EOF
table inet send_drop {
    chain out {
        type filter hook output priority 0;
        udp $2 4433 numgen inc mod 1000000 vmap { 0 : drop, 1 : drop, 2 : drop }
    }
}
EOF
}

for side in server client; do
    echo ""
    echo "=== $side: three datagrams dropped in its output hook ==="
    if [ "$side" = server ]; then
        ns="$NS_S" port=sport log="${WORK_DIR}/server.log"
    else
        ns="$NS_C" port=dport log="${WORK_DIR}/client.log"
    fi
    drop_next "$ns" "$port"
    # The pings make the sender send; the replies the drops took are lost
    # with them (the tunnel carries pings in QUIC DATAGRAM frames).
    rx=$(ip netns exec "$NS_C" ping -n -q -c 20 -i 0.2 -W 2 10.0.0.1 2>/dev/null \
        | sed -n 's/.* \([0-9]*\) received.*/\1/p')
    echo "pings answered: ${rx:-0}/20"
    ip netns exec "$ns" nft delete table inet send_drop
    kill -0 "$CLIENT_PID" 2>/dev/null || fail "client exited after the $side's drops"
    grep -q "reconnecting" "${WORK_DIR}/client.log" \
        && fail "client lost its connection after the $side's drops"
    grep -q "socket exception" "${WORK_DIR}/server.log" "${WORK_DIR}/client.log" \
        && fail "xquic took the $side's EPERM as a socket error"
    grep -q "Operation not permitted, datagram dropped" "$log" \
        || fail "$side did not log its dropped datagrams"
    [ "${rx:-0}" -ge 15 ] || fail "only ${rx:-0}/20 pings answered after the $side's drops"
    echo "=== PASS: $side keeps the tunnel ==="
done

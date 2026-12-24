#!/bin/bash
# SPDX-License-Identifier: Apache-2.0
# Copyright (c) 2026 mp0rta and mqvpn contributors
# run_udp_gso_config_test.sh — E2E test for the [Advanced] UdpGso and
# UdpGro config keys. The `udp_gso` filename stays because ci.yml and the
# bench scripts reference it.
#
# `udp_gso` (TX GSO / batched send, src/bind/posix_offload.c) and `udp_gro`
# (RX GRO, mqvpn_udp_gro_enable()) have no CLI flag; the INI [Advanced]
# section is their only input. Both default to true.
#
# Log wording is pinned (see AGENTS.md on e2e log markers). This script greps
# both endpoints' startup logs for two prefixes:
#   "udp-gso: GSO enabled" / "udp-gso: GSO unavailable, using sendmmsg"
#       (MQVPN_UDP_GSO_MARKER_* in src/bind/posix_offload.h, once per process)
#   "udp-gro: enabled[ on path[N]]" / "udp-gro: unavailable ..."
#       (platform_linux.c, per client path and once on the server)
# Reword either and update the greps here in the same change. The teardown
# lines use other prefixes and are emitted whatever the knob says, so they
# carry the state in a field instead (UDP_RX_LINE_FMT, MQVPN_UDP_TX_LINE_FMT):
#   "udp-rx: receives=%llu datagrams=%llu gro_config=%d"
#   "udp-tx: sends=%llu datagrams=%llu gso_config=%d"
# They exist only after the process exits; see check_teardown_line.
#
# Checking for an absent marker right after tunnel-up is race-free: both
# markers are logged while the binds are built, before the client calls
# mqvpn_client_connect() and before the server enters its event loop, and a
# working tunnel needs both. (A path re-added later by netlink_mon.c logs
# its own "udp-gro: " line, gated on the same UdpGro value.)
#
# Arms (fresh netns, PSK and cert each). Each arm checks both markers, so a
# regression in the other knob's wiring cannot pass:
#   A. default — no -C. Both markers present on both ends (enabled vs
#      unavailable depends on the runner's kernel).
#   B. -C with only UdpGso = false. "udp-gso: " absent (no GSO callback
#      registered at all), "udp-gro: " present.
#   C. -C with only UdpGro = false. "udp-gro: " absent (no GRO sockopt set),
#      "udp-gso: " present.
# Every arm then pings through the tunnel.
#
# REQUIRES: root (netns + TUN), openssl.
#
# Run manually:
#   sudo bash scripts/ci_e2e/run_udp_gso_config_test.sh [path/to/mqvpn]
#
# Exit code: 0 if all arms pass and no sanitizer error fired, 1 otherwise.

set -e

SCRIPT_DIR="$(cd "$(dirname "$0")" && pwd)"
source "${SCRIPT_DIR}/sanitizer_check.sh"
source "${SCRIPT_DIR}/../../benchmarks/bench_env_setup.sh"

MQVPN="${1:-${MQVPN:-${SCRIPT_DIR}/../../build/mqvpn}}"
LOG_DIR="$(mktemp -d)"
SANITIZER_FAIL=0

# Preserve logs on failure, reap netns/procs, and fail the run on any
# sanitizer error even if every arm's own check passed.
cleanup() {
    local _rc=$?
    bench_cleanup
    # SANITIZER_FAIL can be set while $_rc is 0, so keep the logs for it too.
    if (( _rc != 0 || SANITIZER_FAIL != 0 )); then
        echo "Logs preserved at: $LOG_DIR" >&2
    else
        rm -rf "$LOG_DIR"
    fi
    if (( SANITIZER_FAIL != 0 )); then
        echo "FAIL: sanitizer errors detected" >&2
        exit 1
    fi
}
trap cleanup EXIT
echo "Logs: $LOG_DIR"

# --- Preflight ---

if [[ "$EUID" -ne 0 ]]; then
    echo "ERROR: must run as root (sudo)" >&2
    exit 2
fi

# Resolves $MQVPN to a realpath and checks each dep is on PATH.
bench_check_test_deps openssl

PASS=0
FAIL=0

# --- run_test wrapper (copied from run_reinjection_test.sh / run_control_api_test.sh) ---

run_test() {
    local name="$1"
    shift
    echo ""
    echo "--- Test: $name ---"
    if "$@"; then
        echo "  PASS: $name"
        PASS=$((PASS + 1))
    else
        echo "  FAIL: $name"
        FAIL=$((FAIL + 1))
    fi
}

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

# Sanitizer-check both endpoints and clear the PID vars so the next arm's
# bench_cleanup does not re-kill a reaped process. A sanitizer failure sets
# SANITIZER_FAIL (checked at exit) instead of failing this arm.
finish_arm() {
    local desc="$1" server_log="$2" client_log="$3"
    stop_and_check_sanitizer "$_BENCH_CLIENT_PID" "${desc} client" "$client_log" \
        || SANITIZER_FAIL=1
    stop_and_check_sanitizer "$_BENCH_SERVER_PID" "${desc} server" "$server_log" \
        || SANITIZER_FAIL=1
    _BENCH_CLIENT_PID=""
    _BENCH_SERVER_PID=""
}

# check_marker <marker> <expect_present:0|1> <server_log> <client_log>
#
# Greps the files directly: a pipefail'd `writer | grep -q` can fail on a
# match via SIGPIPE. Ends on an explicit `return 0` so a false last test
# cannot trip a caller's `set -e`.
check_marker() {
    local marker="$1" expect_present="$2" server_log="$3" client_log="$4"
    local server_hits client_hits
    server_hits=$(grep -c "$marker" "$server_log" 2>/dev/null || true)
    client_hits=$(grep -c "$marker" "$client_log" 2>/dev/null || true)
    server_hits="${server_hits:-0}"
    client_hits="${client_hits:-0}"

    if [ "$expect_present" -eq 1 ]; then
        if [ "$server_hits" -eq 0 ] || [ "$client_hits" -eq 0 ]; then
            echo "  FAIL: '$marker' marker missing (server_hits=$server_hits client_hits=$client_hits)"
            echo "  --- server log tail ---"
            tail -30 "$server_log"
            echo "  --- client log tail ---"
            tail -30 "$client_log"
            return 1
        fi
        echo "  OK: '$marker' marker present on both ends:"
        grep "$marker" "$server_log" | sed 's/^/    server: /'
        grep "$marker" "$client_log" | sed 's/^/    client: /'
    else
        if [ "$server_hits" -ne 0 ] || [ "$client_hits" -ne 0 ]; then
            echo "  FAIL: '$marker' marker unexpectedly present (server_hits=$server_hits client_hits=$client_hits)"
            echo "  --- server log hits ---"
            grep "$marker" "$server_log" || true
            echo "  --- client log hits ---"
            grep "$marker" "$client_log" || true
            return 1
        fi
        echo "  OK: '$marker' marker absent on both ends (server_hits=0 client_hits=0)"
    fi
    return 0
}

# check_teardown_line <prefix> <expected_field> <server_log> <client_log>
#
# The "udp-rx: " / "udp-tx: " lines appear whatever the knob says, so check
# the field on the line (e.g. "gso_config=0") on both endpoints.
# Call only after finish_arm has reaped both: the lines are written at exit.
# Ends with `tail -1` (reads to EOF), not an early-exit reader that could
# SIGPIPE the writer under pipefail.
check_teardown_line() {
    local prefix="$1" field="$2" server_log="$3" client_log="$4"
    local rc=0 log line
    for log in "$server_log" "$client_log"; do
        line="$(grep "$prefix" "$log" 2>/dev/null | tail -1 || true)"
        if [ -z "$line" ]; then
            echo "  FAIL: '$prefix' teardown line missing from $log"
            rc=1
            continue
        fi
        case "$line" in
            *"$field"*)
                echo "  OK: $(basename "$log"): $line"
                ;;
            *)
                echo "  FAIL: '$prefix' line does not carry '$field' in $log:"
                echo "    $line"
                rc=1
                ;;
        esac
    done
    return $rc
}

# --- Shared arm body ---
#
# arm_id: short tag for log filenames.
# expect_gso: 1 = "udp-gso: " present in both logs, 0 = absent. Also checked
#             as "gso_config=<expect_gso>" on "udp-tx: ", which proves the
#             value reached the send path, not just startup registration.
# expect_gro: same for "udp-gro: " and "gro_config=" on "udp-rx: ".
# extra_flags: appended to both server and client (e.g. "-C <ini>").
run_arm() {
    local arm_id="$1" expect_gso="$2" expect_gro="$3" extra_flags="$4"
    local server_log="${LOG_DIR}/${arm_id}_server.log"
    local client_log="${LOG_DIR}/${arm_id}_client.log"

    bench_cleanup
    bench_setup_netns

    # Rolls a fresh PSK and cert, then starts the server with $extra_flags;
    # start_client reads the same $_BENCH_PSK.
    # shellcheck disable=SC2086  # extra_flags is intentionally word-split
    if ! bench_start_vpn_server "$extra_flags" "$server_log"; then
        echo "  FAIL: server did not start; tail of $server_log:"
        tail -30 "$server_log" 2>/dev/null
        return 1
    fi

    if ! start_client "$extra_flags" "$client_log"; then
        return 1
    fi

    # bench_wait_tunnel (benchmarks/bench_env_setup.sh): polls
    # ping to $TUNNEL_SERVER_IP from $NS_CLIENT up to the given timeout.
    if ! bench_wait_tunnel 15; then
        echo "  --- server log ---"
        cat "$server_log"
        echo "  --- client log ---"
        cat "$client_log"
        return 1
    fi

    # Tunnel is up, so a missing marker can no longer appear (see header).
    if ! check_marker "udp-gso: " "$expect_gso" "$server_log" "$client_log"; then
        return 1
    fi
    if ! check_marker "udp-gro: " "$expect_gro" "$server_log" "$client_log"; then
        return 1
    fi

    # Tunnel connectivity, same idiom as run_dellink_test.sh /
    # run_reconnect_test.sh: a few pings through the tunnel address.
    if ! ip netns exec "$NS_CLIENT" ping -c 3 -W 2 "$TUNNEL_SERVER_IP"; then
        echo "  FAIL: tunnel ping failed"
        echo "  --- server log ---"
        cat "$server_log"
        echo "  --- client log ---"
        cat "$client_log"
        return 1
    fi
    echo "  OK: tunnel connectivity verified"

    finish_arm "$arm_id" "$server_log" "$client_log"

    # Both endpoints are reaped, so the teardown lines exist now. They catch
    # a config value that reached startup registration but not the data path.
    if ! check_teardown_line "udp-tx: " "gso_config=${expect_gso}" \
        "$server_log" "$client_log"; then
        return 1
    fi
    if ! check_teardown_line "udp-rx: " "gro_config=${expect_gro}" \
        "$server_log" "$client_log"; then
        return 1
    fi
    return 0
}

# --- Arm A: default (UdpGso, UdpGro unset -> both true) ---

test_arm_default() {
    run_arm "default" 1 1 ""
}

# --- Arm B: UdpGso = false via -C (UdpGro stays default true) ---

test_arm_disabled() {
    # Only [Advanced] / UdpGso = false, same as tests/test_config.c's
    # test_advanced_udp_gso fixture. Everything else uses defaults + flags.
    local ini="${LOG_DIR}/udp_gso_false.ini"
    cat >"$ini" <<EOF
[Advanced]
UdpGso = false
EOF
    run_arm "disabled" 0 1 "-C $ini"
}

# --- Arm C: UdpGro = false via -C (UdpGso stays default true) ---

test_arm_gro_disabled() {
    # Only [Advanced] / UdpGro = false, same as tests/test_config.c's
    # test_advanced_udp_gro fixture.
    local ini="${LOG_DIR}/udp_gro_false.ini"
    cat >"$ini" <<EOF
[Advanced]
UdpGro = false
EOF
    run_arm "gro_disabled" 1 0 "-C $ini"
}

# --- Main runner ---

echo ""
echo "================================================================"
echo " UdpGso / UdpGro config-key E2E"
echo " Binary: $MQVPN"
echo "================================================================"

run_test "Arm A — default (UdpGso, UdpGro unset, true): both markers present" test_arm_default
run_test "Arm B — UdpGso = false via -C: gso marker absent, gro present"      test_arm_disabled
run_test "Arm C — UdpGro = false via -C: gro marker absent, gso present"      test_arm_gro_disabled

echo ""
echo "================================================================"
echo " Results: PASS=$PASS  FAIL=$FAIL"
echo "================================================================"

if (( FAIL > 0 )); then
    exit 1
fi
exit 0

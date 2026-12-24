#!/bin/bash
# SPDX-License-Identifier: Apache-2.0
# Copyright (c) 2026 mp0rta and mqvpn contributors
# run_install_script_uninstall_test.sh — what scripts/install.sh --uninstall
# does to the mqvpn-client@ instances
#
# Run only on a disposable host with systemd (a CI runner): the test puts the
# client template where install.sh installs it, enables and starts an
# instance that runs a sleep, links more instances the ways an admin can,
# runs install.sh --uninstall, and checks that the instance is stopped, that
# the links that enable instances of the template are gone, that a Requires=
# link stays, and that a unit file of the admin's own keeps its link.
#
# Usage: sudo scripts/ci_e2e/run_install_script_uninstall_test.sh

set -euo pipefail

ROOT=$(cd "$(dirname "$0")/../.." && pwd)
TEMPLATE=/lib/systemd/system/mqvpn-client@.service
CLIENT=mqvpn-client@ci.service
# More instances, none started: one enabled and masked at runtime, one linked
# with Requires=, one enabled with a relative link, and a unit file of the
# admin's own with an instance name.
CLIENT_RT=mqvpn-client@ci-runtime.service
CLIENT_RQ=mqvpn-client@ci-requires.service
CLIENT_REL=mqvpn-client@ci-relative.service
CLIENT_OWN=mqvpn-client@ci-own.service
# Started, and exits with an error when stopped, as a client does whose
# cleanup fails.
CLIENT_FAIL=mqvpn-client@ci-fail.service
MADE_ETC=0

pass() { echo "OK: $1"; }
fail() {
    echo ""
    echo "=== FAIL: $1 ==="
    systemctl status --no-pager "$CLIENT" 2>&1 | tail -n 20 || true
    exit 1
}
check() { # $1 = description, $2... = command
    local what=$1
    shift
    if "$@"; then pass "$what"; else fail "$what"; fi
}

cleanup() {
    systemctl stop "$CLIENT" >/dev/null 2>&1 || true
    systemctl unmask --runtime "$CLIENT_RT" >/dev/null 2>&1 || true
    rm -f /etc/systemd/system/*.wants/mqvpn-client@ci* /etc/systemd/system/*.requires/mqvpn-client@ci* \
        /run/systemd/system/*.wants/mqvpn-client@ci* "/etc/systemd/system/$CLIENT_OWN" "$TEMPLATE"
    rm -rf "/run/systemd/system/$CLIENT.d" "/run/systemd/system/$CLIENT_FAIL.d" "$OUT"
    systemctl reset-failed "$CLIENT_FAIL" >/dev/null 2>&1 || true
    if [ "$MADE_ETC" = 1 ]; then rm -rf /etc/mqvpn; fi
    systemctl daemon-reload || true
}

[ "$(id -u)" -eq 0 ] || { echo "run as root"; exit 1; }
[ -d /run/systemd/system ] || { echo "systemd is not running"; exit 1; }
[ ! -e "$TEMPLATE" ] || { echo "$TEMPLATE exists: run this on a disposable host only"; exit 1; }
# Only now: cleanup removes $TEMPLATE, which must not be one the host already had.
OUT=$(mktemp)
trap cleanup EXIT

client_active() { systemctl --quiet is-active "$CLIENT"; }
client_inactive() { ! client_active; }
client_enabled() { [ "$(systemctl is-enabled "$CLIENT" 2>/dev/null)" = enabled ]; }
own_enabled() { [ -L "/etc/systemd/system/multi-user.target.wants/$CLIENT_OWN" ]; }
out_has() { grep -qF "$1" "$OUT"; }
out_lacks() { ! out_has "$1"; }
# The symlinks to the client template in the .wants and .requires
# directories, persistent and runtime.
template_links() {
    local link
    for link in /etc/systemd/system/*.wants/mqvpn-client@* /etc/systemd/system/*.requires/mqvpn-client@* \
        /run/systemd/system/*.wants/mqvpn-client@* /run/systemd/system/*.requires/mqvpn-client@*; do
        if [ -L "$link" ] && [ "$(readlink -f "$link")" = "$TEMPLATE_REAL" ]; then echo "$link"; fi
    done
}
# After the uninstall: of the links to the template, only the Requires= one,
# and the admin's own unit still enabled. Says what is wrong.
links_after_uninstall() {
    local links rc=0
    links=$(template_links)
    if [ "$links" != "/etc/systemd/system/multi-user.target.requires/$CLIENT_RQ" ]; then
        echo "links to the template: ${links//$'\n'/ } (expected only the Requires= link of $CLIENT_RQ)"
        rc=1
    fi
    if ! own_enabled; then
        echo "$CLIENT_OWN is no longer enabled"
        rc=1
    fi
    return "$rc"
}

echo "=== install.sh --uninstall with client instances ==="
# The template as install.sh installs it from the release tarball.
sed 's|@CMAKE_INSTALL_PREFIX@|/usr/local|g' "$ROOT/systemd/mqvpn-client@.service.in" > "$TEMPLATE"
TEMPLATE_REAL=$(readlink -f "$TEMPLATE")
# The unit makes /etc/mqvpn read-only, so it must exist.
if [ ! -d /etc/mqvpn ]; then
    mkdir /etc/mqvpn
    MADE_ETC=1
fi
# A stand-in for a connected client: the instance runs a sleep, so the test
# needs no server, client configuration or TUN device.
mkdir -p "/run/systemd/system/$CLIENT.d"
printf '%s\n' '[Service]' 'ExecStartPre=' 'ExecStart=' 'ExecStart=/bin/sleep infinity' 'ReadWritePaths=' \
    > "/run/systemd/system/$CLIENT.d/ci.conf"
printf '%s\n' '[Service]' 'ExecStart=/bin/sleep infinity' '[Install]' 'WantedBy=multi-user.target' \
    > "/etc/systemd/system/$CLIENT_OWN"
systemctl daemon-reload
systemctl enable --now "$CLIENT" >/dev/null 2>&1 || fail "systemctl enable --now $CLIENT"
systemctl enable --runtime "$CLIENT_RT" >/dev/null 2>&1 || fail "systemctl enable --runtime $CLIENT_RT"
systemctl mask --runtime "$CLIENT_RT" >/dev/null 2>&1 || fail "systemctl mask --runtime $CLIENT_RT"
systemctl add-requires multi-user.target "$CLIENT_RQ" >/dev/null 2>&1 \
    || fail "systemctl add-requires multi-user.target $CLIENT_RQ"
ln -s "../../../..$TEMPLATE" "/etc/systemd/system/multi-user.target.wants/$CLIENT_REL"
systemctl enable "$CLIENT_OWN" >/dev/null 2>&1 || fail "systemctl enable $CLIENT_OWN"
mkdir -p "/run/systemd/system/$CLIENT_FAIL.d"
cat > "/run/systemd/system/$CLIENT_FAIL.d/ci.conf" <<'EOF'
[Service]
ExecStartPre=
ExecStart=
ExecStart=/bin/sh -c 'trap "exit 1" TERM; sleep infinity & wait'
ReadWritePaths=
EOF
systemctl daemon-reload
systemctl start "$CLIENT_FAIL" >/dev/null 2>&1 || fail "systemctl start $CLIENT_FAIL"
check "$CLIENT_FAIL is active" systemctl --quiet is-active "$CLIENT_FAIL"
check "$CLIENT is enabled" client_enabled
check "$CLIENT is active" client_active
check "$CLIENT, $CLIENT_RT, $CLIENT_RQ and $CLIENT_REL have one symlink each to the template" \
    test "$(template_links | wc -l)" -eq 4
check "$CLIENT_OWN is enabled" own_enabled

rc=0
bash "$ROOT/scripts/install.sh" --uninstall > "$OUT" 2>&1 || rc=$?
cat "$OUT"
[ "$rc" -eq 0 ] || fail "install.sh --uninstall exited with $rc"
check "the uninstall removed the template" test ! -e "$TEMPLATE"
check "the uninstall stopped $CLIENT" client_inactive
check "the uninstall said that $CLIENT_FAIL failed as it stopped" out_has "$CLIENT_FAIL failed as it stopped"
check "the uninstall said nothing about $CLIENT" out_lacks "$CLIENT failed"
check "the uninstall left only the Requires= link to the template and kept $CLIENT_OWN enabled" \
    links_after_uninstall

echo ""
echo "=== run_install_script_uninstall_test: PASS ==="

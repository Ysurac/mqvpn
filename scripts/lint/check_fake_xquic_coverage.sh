#!/usr/bin/env bash
# SPDX-License-Identifier: Apache-2.0
# Copyright (c) 2026 mp0rta and mqvpn contributors
# scripts/lint/check_fake_xquic_coverage.sh
#
# The model-based test (test_path_slot_mbt) runs the client against the
# scripted fake xquic: tests/fake_xquic_redirect.h renames the stateful xqc_*
# calls of the sources compiled through a tests/mbt_*_tu.c copy, and the real
# libxquic is linked for the rest. A stateful call the redirect misses hands a
# fake handle to the real libxquic. This fails when
#   - a redirected source calls an xqc_* function the header does not name
#     (faked, or classified as a real or non-xquic call), or has no TU copy;
#   - any other source linked into the MBT calls a function the fake owns.
set -euo pipefail

cd "$(git rev-parse --show-toplevel)"
redir=tests/fake_xquic_redirect.h
redirected=(src/mqvpn_client.c src/dgram_tx.c)
outside_mbt=(src/mqvpn_server.c src/hybrid/tcp_egress.c) # see test_path_slot_mbt in CMakeLists.txt

# Called xqc_* names, comments stripped, member accesses and types left out.
calls() {
    local code
    code=$(gcc -fpreprocessed -dD -E -P -w "$1") || return 1
    grep -oE '(^|[^.>[:alnum:]_])xqc_[a-z0-9_]+[[:space:]]*\(' <<<"$code" |
        grep -oE 'xqc_[a-z0-9_]+' | grep -v '_t$' | sort -u || true
}

faked=$(sed -nE 's/^#define (xqc_[a-z0-9_]+) +fake_\1$/\1/p' "$redir" | sort -u)
bad=0
for f in "${redirected[@]}"; do
    if ! grep -lqF "\"../$f\"" tests/mbt_*_tu.c; then
        echo "$f: no tests/mbt_*_tu.c compiles it through $redir" >&2
        bad=1
    fi
    names=$(calls "$f") || { echo "$f: cannot preprocess it" >&2; exit 1; }
    for fn in $names; do
        if ! grep -qw "$fn" "$redir"; then
            echo "$f: $fn is not classified in $redir" >&2
            bad=1
        fi
    done
done
for f in $(git ls-files 'src/*.c'); do
    case " ${redirected[*]} ${outside_mbt[*]} " in *" $f "*) continue ;; esac
    names=$(calls "$f") || { echo "$f: cannot preprocess it" >&2; exit 1; }
    for fn in $(comm -12 <(printf '%s\n' "$names") <(printf '%s\n' "$faked")); do
        echo "$f: calls $fn, which the fake owns, without the redirect" >&2
        bad=1
    done
done

if [[ $bad -ne 0 ]]; then
    echo "check_fake_xquic_coverage: FAIL" >&2
    exit 1
fi
echo "check_fake_xquic_coverage: OK"

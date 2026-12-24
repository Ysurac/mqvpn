#!/usr/bin/env bash
# SPDX-License-Identifier: Apache-2.0
# Copyright (c) 2026 mp0rta and mqvpn contributors
# scripts/lint/check_lifecycle_field_writes.sh
#
# Two checks guard the path_entry_t lifecycle fields; both always run.
#
# Check 1 - field writes.
# The path_entry_t lifecycle fields (FIELDS below, see path_entry_internal.h)
# are assigned only in src/path_state_machine.c or on a line tagged
# /* LINT-ALLOW */. Scans tracked .c/.h under src/ and tests/. formal/ is out
# of scope: the oracle and the CBMC harness build concrete slots to feed the
# FSM, which is not a way around it (Check 2 still covers formal/). The
# pointer names (POINTERS) keep `c->state` of mqvpn_client_t out.
#
# Check 2 - include policy.
# path_entry_t is defined in src/path_entry_internal.h and re-exported by
# src/path_state_machine.h. A file that cannot see it cannot write its
# fields, so INCLUDE_ALLOWLIST names the only files that may #include each
# guarded file (the harnesses reach the FSM through oracle_abs.h;
# tests/mbt_client_tu.c is the mbt test's copy of the client). Every name in
# the table is guarded by basename, so the listed .c files cannot be
# #included elsewhere. An allowlist entry that is not tracked, or a guarded
# basename no tracked file bears (a rename), is also a violation.
#
# Scans every tracked *.c *.h *.cc *.cpp *.m *.mm for lines starting with
# #include, #include_next or #import naming a guarded basename. Line-based:
# a macro include, -include flag, copied struct, backslash path or case
# variant gets past it, and a line inside #if 0 still counts.
#
# Rollout (the combined result of both checks):
#   LINT_MODE=warning (default) - exit 0 with the report on stdout
#   LINT_MODE=fail              - exit 1 on any violation of either check
#
set -eu

REPO_ROOT=$(git rev-parse --show-toplevel)
LINT_MODE=${LINT_MODE:-warning}

FIELDS='state|transport_attached|transport_released|xquic_path_live|xqc_path_id|recreate_after_us|recreate_retries|path_stable_since_us'
POINTERS='p|pp|entry|path|primary'
# Match `PTR->FIELD <optional ws> = <NOT another =>` - rejects `==` comparisons.
PATTERN="($POINTERS)->($FIELDS)[[:space:]]*=[^=]"

# The FSM module itself, and the server, whose path struct is different. The
# platform layers are scanned (platform_path_t has no such field names).
EXCLUDED_FILES='
src/path_state_machine.c
src/path_entry_internal.h
src/mqvpn_server.c
'

# Check 2: per line, a guarded file and one file allowed to #include it. The
# only source of the guarded set (every name, by basename).
INCLUDE_ALLOWLIST='
path_entry_internal.h src/mqvpn_client.c
path_entry_internal.h src/path_state_machine.h
path_entry_internal.h tests/test_path_state_machine.c
path_state_machine.h src/mqvpn_client.c
path_state_machine.h src/path_state_machine.c
path_state_machine.h tests/test_path_state_machine.c
path_state_machine.h formal/oracle/oracle_abs.h
oracle_abs.h tests/test_path_slot_oracle.c
oracle_abs.h tests/test_path_slot_mbt.c
oracle_abs.h formal/cbmc/harness_path_on_event.c
mqvpn_client.c tests/mbt_client_tu.c
'
# Every basename the table names, once each; then as one ERE alternation,
# dots escaped.
GUARDED_NAMES=$(awk '{ for (i = 1; i <= NF; i++) { n = split($i, part, "/"); print part[n] } }' \
    <<<"$INCLUDE_ALLOWLIST" | sort -u)
GUARDED=$(awk '{ gsub(/\./, "\\."); print }' <<<"$GUARDED_NAMES" | paste -s -d '|' -)
INCLUDE_PATTERN="^[[:space:]]*#[[:space:]]*(include|include_next|import)[[:space:]]*[\"<]([^\">]*/)?($GUARDED)[\">]"

cd "$REPO_ROOT"

# Both `src/*.c` and `src/**/*.c`: `**` does not match the top directory.
files=$(git ls-files \
        'src/*.c' 'src/*.h' 'src/**/*.c' 'src/**/*.h' \
        'tests/*.c' 'tests/*.h' 'tests/**/*.c' 'tests/**/*.h' \
        | grep -vxF -f <(printf '%s\n' $EXCLUDED_FILES))

violations=$(printf '%s\n' "$files" \
    | xargs -r grep -nHE "$PATTERN" 2>/dev/null \
    | grep -vF "LINT-ALLOW" \
    || true)

# Check 2. -o prints just `#include "dir/name"`: the basename follows the last
# /, " or < once the closing delimiter is dropped.
include_violations=
hits=$(git ls-files -z '*.c' '*.h' '*.cc' '*.cpp' '*.m' '*.mm' \
    | xargs -0 -r grep -nHoE "$INCLUDE_PATTERN" \
    || true)
while IFS=: read -r file line inc; do
    [ -n "$file" ] || continue
    inc=${inc%?}
    guarded=${inc##*[/\"<]}
    allowed=$(awk -v g="$guarded" '
        { n = split($1, part, "/") }
        part[n] == g { printf "%s%s", sep, $2; sep = ", " }' <<<"$INCLUDE_ALLOWLIST")
    case ", $allowed, " in
        *", $file, "*) continue ;;
    esac
    include_violations+="$file:$line: #includes $guarded; allowed only in: ${allowed:-nowhere}"$'\n'
done <<<"$hits"

tracked=$(git ls-files)
while read -r guarded file; do
    [ -n "$guarded" ] || continue
    if ! grep -qxF -- "$file" <<<"$tracked"; then
        include_violations+="allowlist entry $file for $guarded is not a tracked file"$'\n'
    fi
done <<<"$INCLUDE_ALLOWLIST"

# A guarded basename must still be borne by a tracked file, or renaming a
# guarded file would switch its guard off silently.
tracked_names=$(awk -F/ '{ print $NF }' <<<"$tracked")
while read -r name; do
    [ -n "$name" ] || continue
    if ! grep -qxF -- "$name" <<<"$tracked_names"; then
        include_violations+="guarded file $name is not the basename of any tracked file"$'\n'
    fi
done <<<"$GUARDED_NAMES"

if [ -z "$violations" ] && [ -z "$include_violations" ]; then
    echo "lint: check_lifecycle_field_writes: clean"
    exit 0
fi

if [ -n "$violations" ]; then
    echo "lint: check_lifecycle_field_writes - violation(s):"
    printf '%s\n' "$violations" | sed 's/^/  /'
fi
if [ -n "$include_violations" ]; then
    echo "lint: check_lifecycle_field_writes - include-policy violation(s):"
    printf '%s' "$include_violations" | sed 's/^/  /'
fi

if [ "$LINT_MODE" = "fail" ]; then
    exit 1
fi
echo "lint: warning mode (LINT_MODE=warning), not failing build"
exit 0

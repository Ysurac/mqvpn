#!/bin/sh
# SPDX-License-Identifier: Apache-2.0
# Copyright (c) 2026 mp0rta and mqvpn contributors
#
# formal/run_tlc.sh — check the TLA+ models and regenerate the transition
# oracle (formal/README.md).
#
#   formal/run_tlc.sh sany     parse and check every module
#   formal/run_tlc.sh safety   MqvpnPathSlot.cfg (invariants, action properties,
#                              no dead action)
#   formal/run_tlc.sh live     MqvpnPathSlot_live.cfg (liveness under fairness)
#   formal/run_tlc.sh oracle   regenerate formal/oracle/path_slot_oracle.inc
#   formal/run_tlc.sh mbt      regenerate formal/mbt/path_slot_traces.inc
#   formal/run_tlc.sh small    MqvpnPathTable_rotate.cfg and _standby.cfg: the
#                              small path table check (invariants, action
#                              properties, target actions reached, and the
#                              constants of the _live configurations)
#   formal/run_tlc.sh table    the path table's safety configurations but
#                              the deep ones: rotate, standby, wait, reuse
#                              and backup, each checked like small. Run by
#                              hand, not by the Formal workflow
#   formal/run_tlc.sh table-live
#                              MqvpnPathTable_standby_live.cfg and
#                              _rotate_live.cfg: liveness of the path table
#                              under LiveSpec. Run by hand, not by the
#                              Formal workflow, and not part of table
#   formal/run_tlc.sh table-deep
#                              MqvpnPathTable_wait_live.cfg (liveness
#                              across three slots), _deep.cfg (the bounds
#                              of the two-slot configurations at once) and
#                              _wait_backup.cfg (three slots with the
#                              backup schedulers). Hours long and memory
#                              hungry (below); run by hand, not part of
#                              any other subcommand
#   formal/run_tlc.sh all      sany, safety, live, oracle, mbt and small (the
#                              default; what the Formal workflow runs)
#
# Sizes on the 2026-12 model, in distinct states, with
# JAVA_TOOL_OPTIONS=-Xmx6g on a 32-thread desktop (TLC's optimistic
# fingerprint collision estimate in brackets): small is rotate 1,827,297
# (1.6E-6) and standby 1,646,832 (1.5E-6), about 4 minutes together
# with 4 workers and about 1 with 32; table adds, with 32 workers, wait
# 3,329,715 (3.3E-5) in about 4.5 minutes, reuse 14,137,477 (1.4E-4) in
# about 4.5 and backup 36,382,814 (8.5E-4), the largest, in about 12.
# table-live with 32 workers: standby_live 1,646,832 states (9,880,992
# nodes of the behaviour graph) in about 8 minutes, rotate_live 1,827,297
# (14,618,376) in about 13.
# table-deep, with 32 workers and JAVA_TOOL_OPTIONS set to -Xmx8g
# -XX:MaxDirectMemorySize=16g
# -Dtlc2.tool.fp.FPSet.impl=tlc2.tool.fp.OffHeapDiskFPSet (24 GB, the
# fingerprints kept off the heap), takes about 16 hours (in brackets both
# of TLC's collision estimates, the optimistic one and the one from the
# actual fingerprints): wait_live 3,329,715 states (19,978,290 nodes of
# the behaviour graph; 3.3E-5, 1.1E-7) in about 1 hour, deep 1,651,668,160
# (1.7, 0.13) in about 8 and wait_backup 397,858,794 (0.36, 0.023) in
# about 6.6. On the model before EnvIdWatchdog it used up to 49 GB in
# TMPDIR (sampled every 5 minutes), so allow more. An estimate near 1 means a state may have been skipped, and
# a second run with another -fp is how to strengthen a clean result.
# Liveness across three slots is checked only by table-deep: its
# MqvpnPathTable_wait_live.cfg run (about an hour, above) reaches two slots
# waiting for a path ID, or two PENDING on an established connection, at
# once, which table-live's two slots never do. It also reaches the case
# that WaitingEventuallyTried's operator assumption rules out: without the
# assumption the property fails on wait_live's constants. The part of
# TLC's counterexample that xquic's ordering allows is a cycle (an earlier
# slot reactivated between two grants is refused and joins the wait mask;
# the next waiting pass tries it first, and its creation fails after
# using up the path ID, so a later waiting slot is refused again): a
# witness in the model, not a realistic outage (formal/README.md). The
# property holds without the assumption on rotate_live's constants, since
# with two slots no path would be left to keep the connection up. No
# liveness configuration has three slots and a backup scheduler, which the
# two gaps in EnvQuietRearm's comment need; MqvpnPathTable_wait_backup.cfg
# reaches them for safety, where both gaps only add behaviours.
#
# Needs Java 11+, python3 and TLA2TOOLS_JAR = the tla2tools.jar of the
# tlaplus v1.7.4 release (TLC 2.19); the hash is checked because the oracle
# and the traces are generated from TLC's state dumps, whose format is not a
# stable interface.

set -eu

JAR=${TLA2TOOLS_JAR:?set TLA2TOOLS_JAR to the tla2tools.jar of tlaplus v1.7.4}
case $JAR in
/*) ;;
*) JAR=$PWD/$JAR ;;
esac
cd "$(dirname "$0")"
JAR_SHA256=936a262061c914694dfd669a543be24573c45d5aa0ff20a8b96b23d01e050e88
actual=$(sha256sum "$JAR" | cut -d' ' -f1)
if [ "$actual" != "$JAR_SHA256" ]; then
    echo "run_tlc.sh: $JAR is not tlaplus v1.7.4 (sha256 $actual)" >&2
    exit 1
fi

META=$(mktemp -d)
trap 'rm -rf "$META"' EXIT
# dash runs the EXIT trap on exit, not on a fatal signal.
trap 'exit 130' INT
trap 'exit 143' TERM

# A TLC warning fails the run: TLC only warns, and exits 0, when an EXCEPT
# names a field the record does not have (a misspelt field), leaving the
# record unchanged.
tlc() {
    name=$1
    shift
    log=$META/$name.log
    rc=0
    java -XX:+UseParallelGC -DTLA-Library="$PWD" -cp "$JAR" tlc2.TLC \
        -deadlock -metadir "$META/$name" "$@" >"$log" 2>&1 || rc=$?
    cat "$log"
    if [ "$rc" -ne 0 ]; then
        echo "run_tlc.sh: TLC ($name) exited with $rc" >&2
        exit "$rc"
    fi
    if grep '^Warning:' "$log" >&2; then
        echo "run_tlc.sh: TLC ($name) printed warnings" >&2
        exit 1
    fi
}

# SANY exits 0 on semantic errors (only a parse error is non-zero), so its
# report is checked too.
sany() {
    out=$(java -DTLA-Library="$PWD" -cp "$JAR" tla2sany.SANY \
        PathSlotFsm.tla MqvpnPathSlot.tla MqvpnPathTable.tla \
        oracle/PathSlotOracle.tla) || {
        echo "$out"
        exit 1
    }
    echo "$out"
    case $out in
    *"Semantic errors:"* | *"*** Errors:"*)
        echo "run_tlc.sh: SANY reported errors" >&2
        exit 1
        ;;
    esac
}

# A model's safety and liveness configurations must check the same model.
# They may differ only in their SPECIFICATION, INVARIANT(S) and
# PROPERTY/PROPERTIES sections; every other non-blank, non-comment line (the
# constants, in the one-line or the block form, and any other section) must
# match once whitespace is normalised. A line whose first word is all
# capitals starts a section, so an unknown keyword is compared too (fail
# closed).
cfg_model() { # cfg_model <cfg>: the lines of <cfg> that must match
    awk '
        { $1 = $1 }
        $0 == "" || $1 ~ /^\\\*/ { next }
        $1 ~ /^[A-Z_]+$/ {
            skip = ($1 ~ /^(SPECIFICATION|INVARIANTS?|PROPERT(Y|IES))$/)
        }
        !skip { print }
    ' "$1"
}

same_constants() { # same_constants <safety.cfg> <live.cfg>
    safety_model=$(cfg_model "$1")
    live_model=$(cfg_model "$2")
    if [ "$safety_model" != "$live_model" ]; then
        echo "run_tlc.sh: $1 and $2 differ" \
            "outside SPECIFICATION, INVARIANT and PROPERTY" >&2
        printf '%s:\n%s\n%s:\n%s\n' \
            "$1" "$safety_model" "$2" "$live_model" >&2
        exit 1
    fi
}

# Vacuity gate: every action of <module> must take a step in the run whose
# log is <log>, except the actions named as allowed to be dead (a
# configuration whose bounds make them unreachable); a dead action (a guard
# that never holds) passes every property unnoticed. An allowed name must be
# an action of the report that takes no step, so that a stale list (an
# action that has come alive, or a name that no longer exists) fails too.
# TLC's coverage report has one line per action,
# "<Name line ... of module <module>>: d:t" (d new distinct states,
# t steps taken). Only t is tested: an action may add no state of its own
# (EnvPathIdleReap is 0:t). awk reads the whole log and judges the last
# report only.
#
# The gate is action-level. A dead branch inside an action is not caught,
# since t also counts duplicate successors and stutters. ApiDrop and
# ApiRemove share the line of DropLike, so a guard on ev inside DropLike is
# not caught either; a guard written in ApiRemove itself gives ApiRemove a
# line of its own and is caught.
vacuity() { # vacuity <log> <module> [allowed-dead-action ...]
    run=${1##*/}
    run=${run%.log}
    module=$2
    log=$1
    shift 2
    rc=0
    bad=$(awk -v module="$module" -v allowed="$*" '
        BEGIN {
            na = split(allowed, a, " ")
            for (i = 1; i <= na; i++) ok[a[i]] = 1
            pat = "^<[A-Za-z0-9_]+ line .* of module " module ">: [0-9]+:[0-9]+$"
        }
        /^The coverage statistics/ {
            reports++; actions = 0; nbad = 0; split("", steps)
        }
        $0 ~ pat {
            actions++
            split($NF, n, ":")
            name = substr($1, 2)
            steps[name] = n[2]
            if (n[2] == 0 && !(name in ok))
                bad[++nbad] = "never takes a step: " $0
        }
        END {
            if (reports == 0 || actions == 0) exit 2
            for (i = 1; i <= na; i++) {
                if (!(a[i] in steps))
                    bad[++nbad] = "allowed dead, but no such action: " a[i]
                else if (steps[a[i]] != 0)
                    bad[++nbad] = "allowed dead, but takes " steps[a[i]] \
                        " steps: " a[i]
            }
            for (i = 1; i <= nbad; i++) print bad[i]
            if (nbad > 0) exit 1
        }' "$log") || rc=$?
    case $rc in
    0) ;;
    1)
        echo "$bad" >&2
        echo "run_tlc.sh: vacuity gate failed for $module in run $run" \
            "(allowed dead: ${*:-none})" >&2
        exit 1
        ;;
    *)
        echo "run_tlc.sh: vacuity gate: run $run has no coverage report of" \
            "$module's actions (awk exit $rc)" >&2
        exit 1
        ;;
    esac
    echo "run_tlc.sh: vacuity gate passed for $module in run $run" \
        "(allowed dead: ${*:-none})"
}

safety() {
    same_constants MqvpnPathSlot.cfg MqvpnPathSlot_live.cfg
    tlc safety -workers auto -coverage 60 -config MqvpnPathSlot.cfg \
        MqvpnPathSlot.tla
    vacuity "$META/safety.log" MqvpnPathSlot
}

live() {
    same_constants MqvpnPathSlot.cfg MqvpnPathSlot_live.cfg
    tlc live -workers auto -config MqvpnPathSlot_live.cfg MqvpnPathSlot.tla
}

# The table does not depend on the dump's order (the generator sorts the
# rows); one worker keeps that order the same from run to run, so two dumps
# can be diffed when debugging the generator.
oracle() {
    tlc oracle -workers 1 -dump "$META/oracle" \
        -config oracle/PathSlotOracle.cfg oracle/PathSlotOracle.tla
    python3 -B oracle/gen_oracle.py "$META/oracle.dump" oracle/path_slot_oracle.inc
    echo "run_tlc.sh: wrote formal/oracle/path_slot_oracle.inc"
}

# The client-glue traces: TLC writes the whole state graph (about 4 GB of DOT
# in the temporary directory) and gen_traces.py picks the traces from it. One
# worker keeps the dump's order fixed, though the output does not depend on
# it (the generator sorts by content).
mbt() {
    tlc mbt -workers 1 -dump dot,actionlabels "$META/mbt.dot" \
        -config mbt/MqvpnPathSlotMbt.cfg MqvpnPathSlot.tla
    python3 -B mbt/gen_traces.py "$META/mbt.dot" mbt/path_slot_traces.inc
    echo "run_tlc.sh: wrote formal/mbt/path_slot_traces.inc"
}

# Five configurations, each sized for one target: rotate (closes and
# reconnects; its gate shows the primary moving forward and wrapping
# around and the close that follows a refused abandon, but not that the
# second close matters: one close and a failed start reach the wrap), standby
# (StandbyAgrees under the failover and backup_fec schedulers, with and
# without the backup flag), wait (three slots, so that path-ID waiting
# crosses slots), reuse (one add into a used slot, a duplicated release)
# and backup (standby's schedulers and flags with one add into a used
# slot). The bounds of each, and of table-deep's wait_backup, rule out some
# actions, its allowed dead ones:
#   ApiAddReuse                   MaxReuses = 0 (rotate, standby, wait,
#                                 wait_backup)
#   PlatformDupRelease            DupReleaseCap = 0 (rotate, standby, wait,
#                                 backup, wait_backup)
#   DeliverReleaseStale           an earlier incarnation's handle needs a
#                                 reuse (rotate, standby, wait,
#                                 wait_backup)
#   EnvConnClose,
#   EnvConnCloseClosing           ConnCloseCap = 0 (standby, wait, reuse,
#                                 backup: they reconnect through
#                                 EnvConnIdleTimeout only)
#   EnvReconnectWrap              standby: without EnvConnClose a
#                                 connection ends only when a dropped path
#                                 idles out, and a dropped slot stays
#                                 detached until it is added again. With
#                                 two slots, moving the primary to slot 2
#                                 and back to slot 1 then needs a reuse
#   EnvRetryFire                  MaxRetries = 1 (standby, wait, backup,
#                                 wait_backup): the first failure reaches
#                                 the cap, so no slot is left with an
#                                 armed retry timer
#   EnvXqcSpontaneousAbandon,
#   EnvXqcRemoveActive            AbandonCap = 0 (wait, wait_backup)
#   EnvPathIdleReapSiblingFailing,
#   EnvQuietRearm,
#   EnvTunnelReadyMarked,
#   EnvTunnelReadyMarkFails,
#   EnvValidationPollStandby      no path is ever a backup under sched
#                                 "other", so none is marked or polled
#                                 STANDBY, or is a quiet standby (rotate,
#                                 wait, reuse)
# The liveness configurations (table-live's two and table-deep's
# wait_live) are checked against their bases here too, which costs no TLC
# run.
table_small() {
    same_constants MqvpnPathTable_rotate.cfg MqvpnPathTable_rotate_live.cfg
    same_constants MqvpnPathTable_standby.cfg MqvpnPathTable_standby_live.cfg
    same_constants MqvpnPathTable_wait.cfg MqvpnPathTable_wait_live.cfg
    tlc table_rotate -workers auto -coverage 60 \
        -config MqvpnPathTable_rotate.cfg MqvpnPathTable.tla
    vacuity "$META/table_rotate.log" MqvpnPathTable \
        ApiAddReuse PlatformDupRelease DeliverReleaseStale \
        EnvPathIdleReapSiblingFailing EnvQuietRearm \
        EnvTunnelReadyMarked EnvTunnelReadyMarkFails EnvValidationPollStandby
    tlc table_standby -workers auto -coverage 60 \
        -config MqvpnPathTable_standby.cfg MqvpnPathTable.tla
    vacuity "$META/table_standby.log" MqvpnPathTable \
        ApiAddReuse PlatformDupRelease DeliverReleaseStale \
        EnvConnClose EnvConnCloseClosing EnvReconnectWrap EnvRetryFire
}

table() {
    table_small
    tlc table_wait -workers auto -coverage 60 \
        -config MqvpnPathTable_wait.cfg MqvpnPathTable.tla
    vacuity "$META/table_wait.log" MqvpnPathTable \
        ApiAddReuse PlatformDupRelease DeliverReleaseStale \
        EnvConnClose EnvConnCloseClosing EnvRetryFire \
        EnvXqcSpontaneousAbandon EnvXqcRemoveActive \
        EnvPathIdleReapSiblingFailing EnvQuietRearm \
        EnvTunnelReadyMarked EnvTunnelReadyMarkFails EnvValidationPollStandby
    tlc table_reuse -workers auto -coverage 60 \
        -config MqvpnPathTable_reuse.cfg MqvpnPathTable.tla
    vacuity "$META/table_reuse.log" MqvpnPathTable \
        EnvConnClose EnvConnCloseClosing \
        EnvPathIdleReapSiblingFailing EnvQuietRearm \
        EnvTunnelReadyMarked EnvTunnelReadyMarkFails EnvValidationPollStandby
    tlc table_backup -workers auto -coverage 60 \
        -config MqvpnPathTable_backup.cfg MqvpnPathTable.tla
    vacuity "$META/table_backup.log" MqvpnPathTable \
        PlatformDupRelease EnvConnClose EnvConnCloseClosing EnvRetryFire
}

# Liveness of the path table under LiveSpec, each configuration with the
# constants of a safety one.
table_live() {
    for base in standby rotate; do
        same_constants MqvpnPathTable_$base.cfg MqvpnPathTable_${base}_live.cfg
        tlc table_${base}_live -workers auto \
            -config MqvpnPathTable_${base}_live.cfg MqvpnPathTable.tla
    done
}

# The deep configurations: wait_live, deep and wait_backup (table-deep
# in the usage above; deep's bounds rule out no action). Checkpoints are
# off, since the metadirectory goes with the run and nothing could resume
# from one. Each run's metadirectory is removed once the run has passed,
# as deep's queue alone takes tens of GB, and TLC's collision estimates
# are printed again at the end.
table_deep() {
    same_constants MqvpnPathTable_wait.cfg MqvpnPathTable_wait_live.cfg
    tlc table_wait_live -workers auto -checkpoint 0 \
        -config MqvpnPathTable_wait_live.cfg MqvpnPathTable.tla
    rm -rf "$META/table_wait_live"
    tlc table_deep -workers auto -checkpoint 0 -coverage 60 \
        -config MqvpnPathTable_deep.cfg MqvpnPathTable.tla
    rm -rf "$META/table_deep"
    vacuity "$META/table_deep.log" MqvpnPathTable
    tlc table_wait_backup -workers auto -checkpoint 0 -coverage 60 \
        -config MqvpnPathTable_wait_backup.cfg MqvpnPathTable.tla
    rm -rf "$META/table_wait_backup"
    vacuity "$META/table_wait_backup.log" MqvpnPathTable \
        ApiAddReuse PlatformDupRelease DeliverReleaseStale EnvRetryFire \
        EnvXqcSpontaneousAbandon EnvXqcRemoveActive
    for run in table_wait_live table_deep table_wait_backup; do
        grep -E 'calculated \(optimistic\)|based on the actual fingerprints' \
            "$META/$run.log" | sed "s/^ */run_tlc.sh: $run: /"
    done
}

case ${1:-all} in
sany) sany ;;
safety) safety ;;
live) live ;;
oracle) oracle ;;
mbt) mbt ;;
small) table_small ;;
table) table ;;
table-live) table_live ;;
table-deep) table_deep ;;
all)
    sany
    safety
    live
    oracle
    mbt
    table_small
    ;;
*)
    usage=sany\|safety\|live\|oracle\|mbt\|small\|table\|table-live
    echo "usage: $0 [$usage|table-deep|all]" >&2
    exit 2
    ;;
esac

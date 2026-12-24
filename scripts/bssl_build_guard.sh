#!/bin/bash
# SPDX-License-Identifier: Apache-2.0
# Copyright (c) 2026 mp0rta and mqvpn contributors
#
# BoringSSL build-dir provenance guard — source this, do not execute it.
#
# Consumers probe both BoringSSL archive layouts (<build>/ssl/ first, then the
# build root), so after an incremental pin bump stale old-layout archives
# would win and ship the previous revision. Each build dir therefore carries
# a stamp of the source it was built from; a missing or different stamp means
# stale.
#
# The stamp is a digest of source paths and contents, not the submodule
# commit: the commit is unreadable in a copied tree without .git (release
# tarball, android-repro's tar --exclude=.git) and ignores local
# modifications. Mtimes and modes are left out because a checkout and a
# container extraction differ in them. ~0.3 s over ~9.7k files.
#
# Usage (all three take <bssl_src_dir> <bssl_build_dir>):
#   bssl_guard_build_dir   before configuring/skip-checking: wipe on mismatch
#   bssl_stamp_build_dir   after a successful build: record provenance
#   bssl_verify_build_dir  consume-only paths (no rebuild available): fail
#                          loudly on mismatch instead of wiping

bssl_stamp_file() { echo "$2/.mqvpn-boringssl-provenance"; }

# macOS has shasum, not sha256sum. A command string, not a function, because
# xargs execs it.
bssl_hash_cmd() {
    if command -v sha256sum > /dev/null 2>&1; then
        echo "sha256sum"
    else
        echo "shasum -a 256"
    fi
}

# Digest of the source tree's paths and contents; fails with a message on
# stderr when the tree is missing or empty (submodule not checked out).
#
# The in-tree build dirs (build.sh's build/, ios/build-ios.sh's build-ios/)
# are excluded, or the stamp inside them would change the digest it records.
# They are named exactly: `-name build` would also drop util/build/. A new
# in-tree build dir must be added here (until then verify fails every run).
#
# POSIX find only (macOS runs this). `-name .git -prune` covers a gitlink
# file and a .git dir. The digest is stable however xargs splits the list.
bssl_source_digest() {
    local src="$1" list hasher
    hasher="$(bssl_hash_cmd)"
    if [ ! -d "$src" ]; then
        echo "bssl_source_digest: $src does not exist" >&2
        return 1
    fi
    list="$(cd "$src" && find . -name .git -prune \
        -o \( -type d \( -path './build' -o -path './build-ios' \) -prune \) \
        -o -type f -print | LC_ALL=C sort)"
    if [ -z "$list" ]; then
        echo "bssl_source_digest: $src has no files (submodule not checked out?)" >&2
        return 1
    fi
    # shellcheck disable=SC2086  # hasher may carry arguments ("shasum -a 256")
    printf '%s\n' "$list" | (cd "$src" && xargs $hasher) | $hasher | cut -d' ' -f1
}

bssl_guard_build_dir() {
    local src="$1" bdir="$2" want have
    [ -d "$bdir" ] || return 0
    want="$(bssl_source_digest "$src")" || return 1
    have="$(head -n 1 "$(bssl_stamp_file "$src" "$bdir")" 2> /dev/null || true)"
    if [ "$have" != "$want" ]; then
        echo "BoringSSL build dir is stale (built from '${have:-unknown}', source is $want) — wiping $bdir"
        rm -rf "$bdir"
    fi
}

bssl_stamp_build_dir() {
    local src="$1" bdir="$2" want commit
    want="$(bssl_source_digest "$src")" || return 1
    # Only line 1 (the digest) is compared; the commit, when known, is a
    # comment for humans and may not match a dirty tree.
    commit="$(git -C "$src" rev-parse HEAD 2> /dev/null || true)"
    # if/fi, not `&&`: a false test as the last command would return 1 and
    # abort callers under `set -e`.
    {
        printf '%s\n' "$want"
        if [ -n "$commit" ]; then
            printf '# commit %s\n' "$commit"
        fi
    } > "$(bssl_stamp_file "$src" "$bdir")"
}

bssl_verify_build_dir() {
    local src="$1" bdir="$2" want have
    want="$(bssl_source_digest "$src")" || return 1
    have="$(head -n 1 "$(bssl_stamp_file "$src" "$bdir")" 2> /dev/null || true)"
    if [ "$have" != "$want" ]; then
        echo "ERROR: BoringSSL build dir $bdir is stale or unstamped" >&2
        echo "       (built from '${have:-unknown}', source is $want)." >&2
        echo "       Re-run the BoringSSL build phase for this target." >&2
        return 1
    fi
}

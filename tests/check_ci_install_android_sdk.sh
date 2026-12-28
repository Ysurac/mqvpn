#!/usr/bin/env bash
# SPDX-License-Identifier: Apache-2.0
# Copyright (c) 2026 mp0rta and mqvpn contributors
#
# scripts/ci_install_android_sdk.sh behaviour, against a fake sdkmanager.
#
# The fake sits where the script runs the real one
# ($ANDROID_HOME/cmdline-tools/latest/bin/sdkmanager) and plays one outcome
# per call, from a plan: a whole install; what sdkmanager leaves when its
# download ends early, as it did on CI (exit 1, the package directory holding
# only its .installer state, the partial zip in $ANDROID_HOME/.temp); exit 0
# with a package that is not whole; or exit 1 with one that looks whole. A
# fake `sleep` ahead in PATH records the waits instead of waiting. No SDK, no
# network, no real waits.
set -euo pipefail
ROOT="$(cd "$(dirname "$0")/.." && pwd)"
SCRIPT="$ROOT/scripts/ci_install_android_sdk.sh"
WORK="$(mktemp -d)"
trap 'rm -rf "$WORK"' EXIT
fail=0

ok() { printf 'PASS: %s\n' "$1"; }
bad() {
    printf 'FAIL: %s\n' "$1"
    fail=1
}

NDK="ndk;30.0.16248370"
CMAKE="cmake;3.22.1"

mkdir -p "$WORK/bin"
cat > "$WORK/bin/sleep" << 'EOF'
#!/usr/bin/env bash
echo "$*" >> "$CASE/sleeps"
EOF
chmod +x "$WORK/bin/sleep"

cat > "$WORK/sdkmanager" << 'EOF'
#!/usr/bin/env bash
# Fake sdkmanager: takes the package as the real one does (`--install <pkg>`
# or `<pkg>`) and plays the first outcome left in $CASE/plan. Like the real
# one, it works in the SDK it is installed in, whatever ANDROID_HOME says.
set -euo pipefail
if [ "$1" = --install ]; then
    shift
fi
pkg="$1"
echo "$pkg" >> "$CASE/calls"
outcome="$(head -n 1 "$CASE/plan")"
sed -i 1d "$CASE/plan"
kind="${pkg%%;*}"
version="${pkg#*;}"
sdk="$(cd "$(dirname "$0")/../../.." && pwd)"
dir="$sdk/$kind/$version"

whole() {
    mkdir -p "$dir"
    printf 'Pkg.Desc = fake\nPkg.Revision = %s\n' "$1" > "$dir/source.properties"
    case "$kind" in
        ndk)
            mkdir -p "$dir/build/cmake" "$dir/toolchains/llvm/prebuilt/linux-x86_64/bin"
            echo "# toolchain" > "$dir/build/cmake/android.toolchain.cmake"
            printf '#!/bin/sh\n' > "$dir/toolchains/llvm/prebuilt/linux-x86_64/bin/clang"
            chmod +x "$dir/toolchains/llvm/prebuilt/linux-x86_64/bin/clang"
            ;;
        cmake)
            mkdir -p "$dir/bin"
            printf '#!/bin/sh\n' > "$dir/bin/cmake"
            printf '#!/bin/sh\n' > "$dir/bin/ninja"
            chmod +x "$dir/bin/cmake" "$dir/bin/ninja"
            ;;
    esac
    # sdkmanager writes package.xml once the install is complete.
    echo "<package/>" > "$dir/package.xml"
}

case "$outcome" in
    whole) whole "$version" ;;
    cut-download)
        tmp="$sdk/.temp/PackageOperation$(wc -l < "$CASE/calls")"
        mkdir -p "$tmp" "$dir/.installer"
        printf 'PK\003\004' > "$tmp/archive.zip"
        printf 'path=%s\nclass=BasicInstaller\n' "$tmp" > "$dir/.installer/.installData"
        echo "Warning: An error occurred while preparing SDK package $pkg: Error on ZipFile unknown archive."
        exit 1
        ;;
    no-binaries)
        whole "$version"
        rm -rf "$dir/toolchains" "$dir/bin"
        ;;
    other-revision) whole 0.0.1 ;;
    no-package-xml)
        whole "$version"
        rm "$dir/package.xml"
        ;;
    no-toolchain-file)
        whole "$version"
        rm "$dir/build/cmake/android.toolchain.cmake"
        ;;
    whole-but-failed)
        whole "$version"
        exit 1
        ;;
    not-executable)
        whole "$version"
        chmod -x "$dir/bin/cmake" "$dir/bin/ninja"
        ;;
    *)
        echo "fake sdkmanager: no outcome planned for $pkg" >&2
        exit 64
        ;;
esac
EOF
chmod +x "$WORK/sdkmanager"

# A fresh SDK with the fake sdkmanager, and an empty plan.
new_case() {
    CASE="$WORK/$1"
    SDK="$CASE/sdk"
    mkdir -p "$SDK/cmdline-tools/latest/bin"
    cp "$WORK/sdkmanager" "$SDK/cmdline-tools/latest/bin/sdkmanager"
    : > "$CASE/plan"
    : > "$CASE/calls"
    : > "$CASE/sleeps"
}

plan() { printf '%s\n' "$@" >> "$CASE/plan"; }

# Leaves in the SDK what a fake sdkmanager run with outcome $1 leaves for
# package $2, as an earlier step or run would have.
preinstall() {
    plan "$1"
    CASE="$CASE" ANDROID_HOME="$SDK" \
        "$SDK/cmdline-tools/latest/bin/sdkmanager" --install "$2" > /dev/null || true
    : > "$CASE/calls"
}

# Runs the script as the workflows do, with ANDROID_HOME set to $SDK or to
# $HOME_AS if set; echoes its exit status. The output lands in $CASE/out.
run_script() {
    local rc=0
    CASE="$CASE" ANDROID_HOME="${HOME_AS:-$SDK}" PATH="$WORK/bin:$PATH" \
        "$SCRIPT" "$@" > "$CASE/out" 2>&1 || rc=$?
    echo "$rc"
}

calls() { paste -sd ' ' "$CASE/calls"; }
sleeps() { paste -sd ' ' "$CASE/sleeps"; }
show_out() { sed 's/^/      /' "$CASE/out"; }

ndk_whole() {
    local d="$SDK/ndk/30.0.16248370"
    grep -qx 'Pkg.Revision = 30.0.16248370' "$d/source.properties" 2> /dev/null &&
        [ -f "$d/package.xml" ] && [ -f "$d/build/cmake/android.toolchain.cmake" ] &&
        [ -x "$d/toolchains/llvm/prebuilt/linux-x86_64/bin/clang" ]
}

cmake_whole() {
    local d="$SDK/cmake/3.22.1"
    grep -qx 'Pkg.Revision = 3.22.1' "$d/source.properties" 2> /dev/null &&
        [ -f "$d/package.xml" ] && [ -x "$d/bin/cmake" ] && [ -x "$d/bin/ninja" ]
}

# ── 1. whole installs are kept ───────────────────────────────────────────────
# The runner image ships the pinned NDK: no sdkmanager run, no download.
new_case kept
preinstall whole "$NDK"
preinstall whole "$CMAKE"
rc="$(run_script "$NDK" "$CMAKE")"
if [ "$rc" -ne 0 ] || [ -n "$(calls)" ] || [ -n "$(sleeps)" ]; then
    bad "whole installs were not kept as they are (rc=$rc, calls: '$(calls)')"
    show_out
else
    ok "whole installs are kept and sdkmanager does not run"
fi

# ── 2. the download ended early ──────────────────────────────────────────────
# The CI failure: sdkmanager reads less than the whole archive, cannot open
# the zip and exits 1.
new_case cut
plan cut-download whole whole
rc="$(run_script "$NDK" "$CMAKE")"
if [ "$rc" -ne 0 ] || ! ndk_whole || ! cmake_whole; then
    bad "an install whose download ended early was not retried to a whole one (rc=$rc)"
    show_out
elif [ "$(calls)" != "$NDK $NDK $CMAKE" ] || [ "$(sleeps)" != 15 ]; then
    bad "calls '$(calls)' and waits '$(sleeps)', expected two installs of the NDK 15 s apart, then CMake"
elif [ -e "$SDK/.temp/PackageOperation1" ]; then
    bad "the partial download of the failed attempt is still in .temp"
else
    ok "an install whose download ended early is removed and retried after 15 s"
fi

# ── 3. sdkmanager exits 0 but binaries are missing ───────────────────────────
new_case no-binaries
plan no-binaries whole
rc="$(run_script "$CMAKE")"
if [ "$rc" -ne 0 ] || ! cmake_whole || [ "$(calls)" != "$CMAKE $CMAKE" ]; then
    bad "an install without its binaries was not retried (rc=$rc, calls: '$(calls)')"
    show_out
else
    ok "an install without its binaries is retried, though sdkmanager exited 0"
fi

# ── 4. sdkmanager exits 0 but the binaries cannot run ────────────────────────
# The unzip sets the modes after it writes the files.
new_case not-executable
plan not-executable whole
rc="$(run_script "$CMAKE")"
if [ "$rc" -ne 0 ] || ! cmake_whole || [ "$(calls)" != "$CMAKE $CMAKE" ]; then
    bad "an install whose binaries are not executable was not retried (rc=$rc, calls: '$(calls)')"
    show_out
else
    ok "an install whose binaries are not executable is retried"
fi

# ── 5. sdkmanager exits 0 with another revision ──────────────────────────────
new_case other-revision
plan other-revision whole
rc="$(run_script "$NDK")"
if [ "$rc" -ne 0 ] || ! ndk_whole || [ "$(calls)" != "$NDK $NDK" ]; then
    bad "an install of another revision was not retried (rc=$rc, calls: '$(calls)')"
    show_out
else
    ok "an install of another revision is retried"
fi

# ── 6. sdkmanager exits 0 without package.xml ────────────────────────────────
# It writes package.xml once the files are in place. Without it, a later
# sdkmanager run would take the directory for a foreign one.
new_case no-package-xml
plan no-package-xml whole
rc="$(run_script "$NDK")"
if [ "$rc" -ne 0 ] || ! ndk_whole || [ "$(calls)" != "$NDK $NDK" ]; then
    bad "an install without package.xml was not retried (rc=$rc, calls: '$(calls)')"
    show_out
else
    ok "an install without package.xml is retried"
fi

# ── 7. the NDK without its CMake toolchain file ──────────────────────────────
# build_android.sh needs it.
new_case no-toolchain-file
plan no-toolchain-file whole
rc="$(run_script "$NDK")"
if [ "$rc" -ne 0 ] || ! ndk_whole || [ "$(calls)" != "$NDK $NDK" ]; then
    bad "an NDK without its CMake toolchain file was not retried (rc=$rc, calls: '$(calls)')"
    show_out
else
    ok "an NDK without its CMake toolchain file is retried"
fi

# ── 8. sdkmanager fails although the files look whole ────────────────────────
new_case whole-but-failed
plan whole-but-failed whole
rc="$(run_script "$CMAKE")"
if [ "$rc" -ne 0 ] || ! cmake_whole || [ "$(calls)" != "$CMAKE $CMAKE" ]; then
    bad "an install that sdkmanager reported as failed was kept (rc=$rc, calls: '$(calls)')"
    show_out
else
    ok "an install that sdkmanager reports as failed is retried, though its files look whole"
fi

# ── 9. every attempt fails ───────────────────────────────────────────────────
new_case exhausted
plan cut-download cut-download cut-download
rc="$(run_script "$NDK" "$CMAKE")"
leftovers="$(find "$SDK" -path "$SDK/cmdline-tools" -prune -o -type f -print)"
if [ "$rc" -eq 0 ]; then
    bad "the script succeeded although every attempt failed"
elif [ "$(calls)" != "$NDK $NDK $NDK" ] || [ "$(sleeps)" != "15 30" ]; then
    bad "calls '$(calls)' and waits '$(sleeps)', expected three NDK attempts 15 s and 30 s apart, and no CMake"
elif [ -e "$SDK/ndk/30.0.16248370" ] || [ -n "$leftovers" ]; then
    bad "failed attempts left files behind: $leftovers"
elif ! grep -q "ERROR: $NDK" "$CASE/out"; then
    bad "the script failed without naming the package"
    show_out
else
    ok "three failed attempts fail the step, name the package and leave nothing behind"
fi

# ── 10. an earlier run left a failed install ─────────────────────────────────
# A package directory holding only sdkmanager's state passed the
# `[ -d "$NDK_PATH" ]` checks the workflows used, so nothing reinstalled it.
# ANDROID_HOME ends with a slash here, which sdkmanager's state does not.
new_case leftover
preinstall cut-download "$NDK"
plan whole
rc="$(HOME_AS="$SDK/" run_script "$NDK")"
if [ "$rc" -ne 0 ] || ! ndk_whole || [ "$(calls)" != "$NDK" ] || [ -n "$(sleeps)" ]; then
    bad "a failed install left by an earlier run was not replaced (rc=$rc, calls: '$(calls)')"
    show_out
elif [ -e "$SDK/.temp/PackageOperation1" ]; then
    bad "the partial download left by the earlier run is still in .temp"
else
    ok "a failed install left by an earlier run is replaced"
fi

# ── 11. a package the script cannot check ────────────────────────────────────
new_case refused
rc="$(run_script "platforms;android-37")"
if [ "$rc" -eq 0 ] || [ -n "$(calls)" ]; then
    bad "a package the script has no check for was installed (rc=$rc)"
    show_out
else
    ok "a package the script has no check for is refused"
fi

if [ "$fail" -ne 0 ]; then
    echo "RESULT: FAIL"
    exit 1
fi
echo "RESULT: PASS"

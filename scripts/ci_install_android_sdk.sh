#!/usr/bin/env bash
# SPDX-License-Identifier: Apache-2.0
# Copyright (c) 2026 mp0rta and mqvpn contributors
#
# Install the Android SDK packages the CI builds pin (the NDK and CMake),
# check each install, and retry one that is not whole. The jobs that build
# the APK run it before Gradle, and run Gradle with
# -Pandroid.builder.sdkDownload=false, so that a package missing by then
# fails the build instead of being downloaded by Gradle without these checks.
#
# sdkmanager's downloader reads an archive until the connection ends, without
# comparing what it read with the archive's size, so a download that ends
# early only fails once the zip will not open ("Error on ZipFile unknown
# archive", "Archive is not a ZIP archive"). sdkmanager then exits 1 and
# leaves the package directory holding only its .installer state, with the
# partial zip in $ANDROID_HOME/.temp. Gradle's downloads go through the same
# code.
#
# A package counts as installed when its source.properties gives the
# requested Pkg.Revision, its package.xml is there (sdkmanager writes it once
# the install is complete) and so are the files the build uses. Anything else
# in the package directory is removed, together with the partial download its
# .installer state names, and the package is installed again: at most three
# attempts, 15 s before the second and 30 s before the third. Left in place,
# such a directory would stay as it is: sdkmanager takes one that has a
# package.xml for an installed package, and installs next to one that holds
# more than its .installer state (in <dir>-2), where Gradle does not look.
#
# Usage: ci_install_android_sdk.sh <package>...
#   <package>     ndk;<version> or cmake;<version>, as sdkmanager names them
#   ANDROID_HOME  the SDK, with sdkmanager in cmdline-tools/latest/bin, as on
#                 the GitHub-hosted Linux x86_64 runners
set -euo pipefail

SDK="${ANDROID_HOME:?ANDROID_HOME is not set}"
SDK="${SDK%/}"
SDKMANAGER="$SDK/cmdline-tools/latest/bin/sdkmanager"
ATTEMPTS=3
FIRST_DELAY=15

if [ "$#" -eq 0 ]; then
    echo "usage: ci_install_android_sdk.sh <ndk;version | cmake;version>..." >&2
    exit 2
fi

LOG="$(mktemp)"
trap 'rm -f "$LOG"' EXIT

# Sets FILES to the files of package kind $1 that the build uses; fails for a
# kind the script has no check for. The NDK's CMake toolchain file
# (build_android.sh) and clang (Gradle's JNI build), on a Linux x86_64 host;
# CMake's cmake and ninja (Gradle's JNI build).
files_of() {
    case "$1" in
        ndk) FILES=(build/cmake/android.toolchain.cmake toolchains/llvm/prebuilt/linux-x86_64/bin/clang) ;;
        cmake) FILES=(bin/cmake bin/ninja) ;;
        *) return 1 ;;
    esac
}

# Prints why directory $2 is not a whole install of version $1 of the kind
# files_of last set FILES for; prints nothing when it is one.
why_not_whole() {
    local version="$1" dir="$2" revision f
    if [ ! -f "$dir/source.properties" ]; then
        echo "no source.properties"
        return
    fi
    revision="$(sed -n 's/^Pkg\.Revision[[:space:]]*=[[:space:]]*\([^[:space:]]*\).*/\1/p' \
        "$dir/source.properties")"
    if [ "$revision" != "$version" ]; then
        echo "source.properties gives Pkg.Revision '$revision'"
        return
    fi
    if [ ! -f "$dir/package.xml" ]; then
        echo "no package.xml, sdkmanager did not complete the install"
        return
    fi
    for f in "${FILES[@]}"; do
        if [ ! -s "$dir/$f" ]; then
            echo "no $f"
            return
        fi
        case "/$f" in
            */bin/*)
                if [ ! -x "$dir/$f" ]; then
                    echo "$f is not executable"
                    return
                fi
                ;;
        esac
    done
}

# Removes package directory $1 and the partial download that sdkmanager's
# .installer state in it names (sdkmanager keeps both to resume a failed
# install).
remove_install() {
    local dir="$1" temp=""
    if [ -f "$dir/.installer/.installData" ]; then
        temp="$(sed -n 's/^path=//p' "$dir/.installer/.installData")"
    fi
    case "$temp" in
        "$SDK"/.temp/PackageOperation*) rm -rf -- "$temp" ;;
    esac
    rm -rf -- "$dir"
}

install_package() {
    local pkg="$1" kind="${1%%;*}" version="${1#*;}" dir why attempt status
    local delay="$FIRST_DELAY"
    if [ "$kind" = "$pkg" ] || [ -z "$version" ] || ! files_of "$kind"; then
        echo "ERROR: $pkg: expected ndk;<version> or cmake;<version>" >&2
        exit 2
    fi
    dir="$SDK/$kind/$version"
    why="$(why_not_whole "$version" "$dir")"
    if [ -z "$why" ]; then
        echo "$pkg: already installed in $dir"
        return
    fi
    if [ -e "$dir" ]; then
        echo "$pkg: removing $dir: $why"
        remove_install "$dir"
    fi
    for ((attempt = 1; ; attempt++)); do
        echo "$pkg: attempt $attempt of $ATTEMPTS: sdkmanager --install"
        status=0
        # `yes` accepts a license prompt, should one come. Without pipefail
        # the pipeline's status is sdkmanager's, not that of `yes`, which
        # fails once sdkmanager exits.
        (
            set +o pipefail
            yes 2> /dev/null | "$SDKMANAGER" --install "$pkg"
        ) > "$LOG" 2>&1 || status=$?
        why="$(why_not_whole "$version" "$dir")"
        if [ "$status" -eq 0 ] && [ -z "$why" ]; then
            echo "$pkg: installed in $dir"
            return
        fi
        echo "$pkg: attempt $attempt failed: sdkmanager exited with $status${why:+; $why}." \
            "The last lines it printed:"
        # sdkmanager redraws its progress bar with carriage returns.
        tr '\r' '\n' < "$LOG" | sed -e '/^[[:space:]]*$/d' | tail -n 20 | sed 's/^/    /'
        remove_install "$dir"
        if [ "$attempt" -ge "$ATTEMPTS" ]; then
            echo "ERROR: $pkg: not installed after $ATTEMPTS attempts" >&2
            exit 1
        fi
        echo "$pkg: retrying in $delay s"
        sleep "$delay"
        delay=$((delay * 2))
    done
}

for pkg in "$@"; do
    install_package "$pkg"
done

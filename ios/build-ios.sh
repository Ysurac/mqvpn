#!/usr/bin/env bash
# SPDX-License-Identifier: Apache-2.0
# Copyright (c) 2026 mp0rta and mqvpn contributors
# Cross-build BoringSSL -> xquic (static) -> libmqvpn (static) for iOS arm64.
# Usage: ./ios/build-ios.sh [boringssl|xquic|mqvpn|all]   (default: all)
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "$0")/.." && pwd)"   # repo root
PHASE="${1:-all}"

IOS_DEPLOYMENT_TARGET=15.0
IOS_ARCH=arm64
OUT_DIR="$SCRIPT_DIR/ios/build"
mkdir -p "$OUT_DIR"

IOS_CMAKE_FLAGS=(
    -DCMAKE_SYSTEM_NAME=iOS
    -DCMAKE_OSX_ARCHITECTURES=$IOS_ARCH
    -DCMAKE_OSX_SYSROOT=iphoneos
    -DCMAKE_OSX_DEPLOYMENT_TARGET=$IOS_DEPLOYMENT_TARGET
    -DCMAKE_BUILD_TYPE=Release
    -GNinja
)

BSSL_DIR="$SCRIPT_DIR/third_party/xquic/third_party/boringssl"
BSSL_BUILD="$BSSL_DIR/build-ios"
source "$SCRIPT_DIR/scripts/bssl_build_guard.sh"

if [ "$PHASE" = "boringssl" ] || [ "$PHASE" = "all" ]; then
    if [ ! -f "$BSSL_DIR/CMakeLists.txt" ]; then
        echo "ERROR: BoringSSL not found at $BSSL_DIR."
        echo "Run: git submodule update --init --recursive"
        exit 1
    fi
    echo "=== BoringSSL commit: $(git -C "$BSSL_DIR" rev-parse HEAD) ==="
    echo "=== Building BoringSSL (iOS) ==="
    # CMAKE_MACOSX_BUNDLE=OFF: iOS turns bundling on, and then the `bssl` CLI's
    # install() rule fails at configure time; we only need the static libs.
    # The guard catches a build dir from another pin, whose archives
    # resolve_bssl_libs would otherwise pick up (bssl_build_guard.sh).
    bssl_guard_build_dir "$BSSL_DIR" "$BSSL_BUILD"
    cmake -S "$BSSL_DIR" -B "$BSSL_BUILD" "${IOS_CMAKE_FLAGS[@]}" \
        -DCMAKE_MACOSX_BUNDLE=OFF
    cmake --build "$BSSL_BUILD" --target ssl crypto
    bssl_stamp_build_dir "$BSSL_DIR" "$BSSL_BUILD"
    # Check the archive itself is an optimized build with assembly.
    bash "$SCRIPT_DIR/scripts/ci_check_bssl_optimized.sh" "$BSSL_BUILD"
fi

# Newer BoringSSL puts the archives at the build root, older in ssl/ and
# crypto/: probe once.
resolve_bssl_libs() {
    # CI can restore the build dir from cache and skip the boringssl phase,
    # so a stale dir is caught here. No rebuild: this phase may lack its flags.
    bssl_verify_build_dir "$BSSL_DIR" "$BSSL_BUILD" || exit 1
    if [ -f "$BSSL_BUILD/ssl/libssl.a" ]; then
        SSL_A="$BSSL_BUILD/ssl/libssl.a"; CRYPTO_A="$BSSL_BUILD/crypto/libcrypto.a"
    else
        SSL_A="$BSSL_BUILD/libssl.a"; CRYPTO_A="$BSSL_BUILD/libcrypto.a"
    fi
    [ -f "$SSL_A" ] || { echo "libssl.a not found under $BSSL_BUILD" >&2; exit 1; }
}

XQUIC_DIR="$SCRIPT_DIR/third_party/xquic"
XQUIC_BUILD="$XQUIC_DIR/build-ios"

if [ "$PHASE" = "xquic" ] || [ "$PHASE" = "all" ]; then
    echo "=== Building xquic (iOS, static) ==="
    resolve_bssl_libs
    # SSL_INC_PATH + SSL_LIB_PATH make the fork's CMake use these paths as-is.
    # FEC/XOR must match build.sh: the core references FEC symbols, and a
    # FEC-off archive fails only at the Xcode extension link.
    # -Wno-unknown-warning-option: the fork always adds the GCC-only
    # -Wno-dangling-pointer, which AppleClang + -Werror would reject.
    cmake -S "$XQUIC_DIR" -B "$XQUIC_BUILD" "${IOS_CMAKE_FLAGS[@]}" \
        -DCMAKE_C_FLAGS=-Wno-unknown-warning-option \
        -DSSL_TYPE=boringssl \
        -DSSL_PATH="$BSSL_DIR" \
        -DSSL_INC_PATH="$BSSL_DIR/include" \
        -DSSL_LIB_PATH="$SSL_A;$CRYPTO_A" \
        -DXQC_ENABLE_BBR2=ON \
        -DXQC_ENABLE_UNLIMITED=ON \
        -DXQC_ENABLE_FEC=ON \
        -DXQC_ENABLE_XOR=ON \
        -DXQC_ENABLE_TESTING=OFF
    cmake --build "$XQUIC_BUILD" --target xquic-static
fi

MQVPN_BUILD="$SCRIPT_DIR/build-ios"

if [ "$PHASE" = "mqvpn" ] || [ "$PHASE" = "all" ]; then
    echo "=== Building libmqvpn (iOS, static) — clean build for ABI consistency ==="
    # Clean mqvpn's dir only, so every TU is compiled in one pass against one
    # reorder.h (no archive mixing struct layouts).
    rm -rf "$MQVPN_BUILD"
    # ANDROID_CROSS_COMPILE=ON skips libevent and the CLI. BORINGSSL_BUILD_DIR
    # must be the iOS build (the default is the host one). The iOS lwIP profile
    # fits the extension's memory limit. The compile database feeds
    # check_profile_propagation.py: a TU that missed the profile define passes
    # its own _Static_assert, so only the database shows it.
    cmake -S "$SCRIPT_DIR" -B "$MQVPN_BUILD" "${IOS_CMAKE_FLAGS[@]}" \
        -DANDROID_CROSS_COMPILE=ON \
        -DMQVPN_LWIP_IOS_PROFILE=ON \
        -DCMAKE_EXPORT_COMPILE_COMMANDS=ON \
        -DXQUIC_BUILD_DIR="$XQUIC_BUILD" \
        -DBORINGSSL_BUILD_DIR="$BSSL_BUILD"
    cmake --build "$MQVPN_BUILD" --target mqvpn_lib mqvpn_mobile_reactor

    echo "=== Checking iOS-profile propagation ==="
    python3 "$SCRIPT_DIR/tests/check_profile_propagation.py" "$MQVPN_BUILD"

    echo "=== Staging artifacts to $OUT_DIR ==="
    resolve_bssl_libs
    cp "$MQVPN_BUILD/libmqvpn.a" "$OUT_DIR/"
    cp "$MQVPN_BUILD/libmqvpn_mobile_reactor.a" "$OUT_DIR/"
    cp "$MQVPN_BUILD/liblwip_core.a" "$OUT_DIR/"
    cp "$XQUIC_BUILD/libxquic-static.a" "$OUT_DIR/"
    cp "$SSL_A" "$CRYPTO_A" "$OUT_DIR/"
    echo "=== Done ==="
    for a in libmqvpn.a libmqvpn_mobile_reactor.a liblwip_core.a libxquic-static.a libssl.a libcrypto.a; do
        [ -f "$OUT_DIR/$a" ] || { echo "missing staged archive: $a" >&2; exit 1; }
    done
    for a in libmqvpn.a libmqvpn_mobile_reactor.a liblwip_core.a libxquic-static.a libssl.a libcrypto.a; do
        lipo -info "$OUT_DIR/$a"
    done
fi

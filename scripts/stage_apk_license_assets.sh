#!/usr/bin/env bash
# SPDX-License-Identifier: Apache-2.0
# Copyright (c) 2026 mp0rta and mqvpn contributors
#
# Stage license texts into the APK's src/main/assets/ before the Gradle
# build: Apache-2.0 §4(a) and BSD-3-Clause require them for the statically
# linked xquic, BoringSSL and lwIP. Shared by release.yml and
# android-repro.yml so the reproducibility gate builds the same payload.
set -euo pipefail
cd "$(dirname "$0")/.."

ASSETS=android/app/src/main/assets
mkdir -p "$ASSETS/third-party"
cp LICENSE                                         "$ASSETS/LICENSE"
cp NOTICE                                          "$ASSETS/NOTICE"
cp third_party/xquic/LICENSE                       "$ASSETS/third-party/xquic.txt"
cp third_party/xquic/third_party/boringssl/LICENSE "$ASSETS/third-party/boringssl.txt"
cp third_party/lwip/LICENSE                        "$ASSETS/third-party/lwip.txt"

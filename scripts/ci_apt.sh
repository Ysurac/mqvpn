#!/usr/bin/env bash
# SPDX-License-Identifier: Apache-2.0
# Copyright (c) 2026 mp0rta and mqvpn contributors
#
# apt-get update, then apt-get with the arguments given, for the CI jobs on
# GitHub's Ubuntu runners. Run as root:
#   sudo scripts/ci_apt.sh install -y <package>...
#
# Only the Ubuntu archive is used: every source file that names neither it
# nor the runner's mirror list is deleted first, since e.g.
# packages.microsoft.com can fail apt-get update (403 on InRelease).
#
# apt retries a download and drops a connection stalled for 30 s; the
# update and the command as a whole are tried up to three times.
set -euo pipefail

opts=(
    -o Acquire::Retries=3
    -o Acquire::http::Timeout=30
    -o Acquire::https::Timeout=30
    -o DPkg::Lock::Timeout=60
)
export DEBIAN_FRONTEND=noninteractive

# The Azure mirror is often throttled and stalls apt for 10+ minutes.
if [ -f /etc/apt/apt-mirrors.txt ]; then
    sed -i '/azure.archive.ubuntu.com/d' /etc/apt/apt-mirrors.txt
fi
find /etc/apt/sources.list.d -type f ! -exec grep -qE 'ubuntu\.com|mirror\+file:' {} \; \
    -print -delete

for attempt in 1 2 3; do
    if apt-get "${opts[@]}" update && apt-get "${opts[@]}" "$@"; then
        exit 0
    fi
    if [ "$attempt" -lt 3 ]; then
        echo "apt-get failed (attempt $attempt of 3); retrying in 10 s" >&2
        sleep 10
    fi
done
exit 1

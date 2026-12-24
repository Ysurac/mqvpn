#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
# Copyright (c) 2026 mp0rta and mqvpn contributors
#
# hybrid_h2_lane_sender.py — continuous TCP sender for Test 6 (tcp=auto
# sticky lane, v4) and Test 8 (IPv6 TCP lane).
# Usage: host port [chunk_size=1] [cadence_s=0.2]
#
# Sends a chunk on a fixed cadence until the peer closes or the process is
# killed: the tests check that new bytes keep arriving on the same connection
# across a path change, which a one-shot sender could not show.
import socket
import sys
import time

host, port = sys.argv[1], int(sys.argv[2])
chunk_size = int(sys.argv[3]) if len(sys.argv) > 3 else 1
cadence = float(sys.argv[4]) if len(sys.argv) > 4 else 0.2
s = socket.create_connection((host, port), timeout=10)
chunk = b"x" * chunk_size
try:
    while True:
        s.sendall(chunk)
        time.sleep(cadence)
except (BrokenPipeError, ConnectionResetError, OSError):
    pass

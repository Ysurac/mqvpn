#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
# Copyright (c) 2026 mp0rta and mqvpn contributors
#
# hybrid_h2_rst_target.py — egress-side target of test_e2e_hybrid_h2.sh
# Test 5. Accepts one connection and trickles data so the caller sees it
# flowing. On SIGTERM it sets SO_LINGER{1, 0} and closes, so the kernel sends
# a real RST instead of a FIN. The caller checks the tunnelled reader then
# tears down promptly rather than waiting for idle eviction.
import signal
import socket
import struct
import sys
import time

port = int(sys.argv[1])
srv = socket.socket()
srv.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
srv.bind(("0.0.0.0", port))
srv.listen(1)
conn, _ = srv.accept()


def on_term(signum, frame):
    conn.setsockopt(socket.SOL_SOCKET, socket.SO_LINGER, struct.pack("ii", 1, 0))
    conn.close()
    sys.exit(0)


signal.signal(signal.SIGTERM, on_term)

while True:
    try:
        conn.sendall(b"data\n")
    except (BrokenPipeError, OSError):
        # Peer went away before our own SIGTERM fired — nothing left to do.
        sys.exit(0)
    time.sleep(0.1)

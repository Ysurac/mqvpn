#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
# Copyright (c) 2026 mp0rta and mqvpn contributors
#
# hybrid_h2_lane_responder.py — target-side TCP listener for Test 6
# (tcp=auto sticky lane, v4) and Test 8 (IPv6 TCP lane).
# Usage: port peer_file bytes_file [host]; peer_file "" skips peer recording,
# a host containing ':' listens on IPv6 (default 0.0.0.0).
#
# peer_file gets the peer address seen at accept(), which shows the lane a
# flow took: a sticky-RAW flow is forwarded unchanged and arrives from the
# client's tunnel address, while a TCP-lane flow arrives from the server's own
# connect() in svr_tcp_egress_start_connect.
#
# bytes_file holds the running received-byte total, so the caller can check a
# flow keeps progressing across a path bring-up. A flow reclassified mid-life
# would stall (lwIP has no pcb for a flow whose SYN it never saw).
import os
import socket
import sys
import tempfile

port = int(sys.argv[1])
peer_file = sys.argv[2]
bytes_file = sys.argv[3]
host = sys.argv[4] if len(sys.argv) > 4 else "0.0.0.0"

family = socket.AF_INET6 if ":" in host else socket.AF_INET
srv = socket.socket(family, socket.SOCK_STREAM)
srv.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
srv.bind((host, port))
srv.listen(1)
conn, addr = srv.accept()

if peer_file:
    with open(peer_file, "w") as f:
        f.write(addr[0])


def write_total(n):
    # Replace the file in one rename: rewriting it in place truncates it
    # first, and a caller reading between the truncation and the write gets
    # an empty file, which it takes as 0 bytes received.
    fd, tmp = tempfile.mkstemp(dir=os.path.dirname(bytes_file) or ".")
    with os.fdopen(fd, "w") as f:
        f.write(str(n))
    os.replace(tmp, bytes_file)


total = 0
write_total(0)

conn.settimeout(120)
try:
    while True:
        chunk = conn.recv(65536)
        if not chunk:
            break
        total += len(chunk)
        write_total(total)
except (socket.timeout, OSError):
    pass

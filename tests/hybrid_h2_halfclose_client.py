#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
# Copyright (c) 2026 mp0rta and mqvpn contributors
#
# hybrid_h2_halfclose_client.py — client side of test_e2e_hybrid_h2.sh Test 4.
# Sends a payload, half-closes (shutdown(SHUT_WR)) and prints what the peer
# sends back. The responder replies only after it sees our FIN, so any reply
# proves the half-close crossed the TCP-lane relay without becoming a full
# close.
#
# The sleep before shutdown() sends the FIN as a separate, later event instead
# of back-to-back with the data. xquic delivers a FIN-only body send through
# the normal read-body notify either way, so this is defense in depth; the
# exact notify shape is covered by test_tcp_egress.c
# (mqvpn_tcp_bodiless_fin_becomes_shut_wr).
import socket
import sys
import time

host, port = sys.argv[1], int(sys.argv[2])
s = socket.create_connection((host, port), timeout=10)
s.sendall(b"hello\n")
time.sleep(0.5)
s.shutdown(socket.SHUT_WR)  # half-close: no more writes, keep reading
data = b""
while True:
    chunk = s.recv(4096)
    if not chunk:
        break
    data += chunk
print(data.decode(), end="")
s.close()

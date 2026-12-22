# mqvpn Control API — Wire Protocol Reference

The mqvpn server exposes a JSON control API over TCP. This document is the
authoritative wire-protocol contract for all clients, including the Go
Prometheus exporter.

---

## 1. Overview

- **Transport:** TCP (plaintext, no TLS)
- **Framing:** one JSON object. The first non-whitespace byte must be `{`;
  the request ends at the object's matching closing `}` (a trailing newline,
  as `echo ... | nc` sends, is fine), or at EOF. Only that object is parsed;
  bytes after it are ignored. Any other input — an HTTP request, for
  example — is answered with `{"ok":false,"error":"invalid request"}` and
  the connection is closed without parsing anything.
- **Request:** one JSON object per connection (max 4 KB). A buffer that
  fills up without a complete object gets
  `{"ok":false,"error":"request too large"}`.
- **Response:** one JSON object, newline-terminated; server closes the
  connection after writing the response.
- **Deadline:** 5 seconds from accept — a connection that has not completed
  its request and received its reply within 5 seconds is closed (without a
  response if the request was incomplete). The limit is absolute: sending
  bytes slowly does not extend it.
- **Concurrency:** maximum 8 simultaneous control connections. A 9th connection
  receives `{"ok":false,"error":"too many connections"}` and is immediately
  closed.
- **Modes:** the same socket is available in server and client mode. User
  management commands are server-only; `add_path` / `remove_path` /
  `list_paths` are client-only (§5.11).

---

## 2. Connection

### Default endpoint

`127.0.0.1:9090`

The bind address defaults to `127.0.0.1`. Both IPv4 and IPv6 loopback
addresses are accepted.

### Configuration

```bash
# Enable the control API on port 9090 (loopback only)
sudo mqvpn --mode server ... --control-port 9090

# Bind to a specific address
sudo mqvpn --mode server ... --control-port 9090 --control-addr 127.0.0.1
```

From a config file (client or server mode), either form:

```ini
[Control]
Listen = 127.0.0.1:9090
```

```ini
[Control]
Port = 9090        ; alias ControlPort
Addr = 127.0.0.1   ; alias ControlAddr
```

JSON: `"control_listen": "127.0.0.1:9090"`, or `"control_port"` /
`"control_addr"`. Precedence per field: `Listen`, then `Port` / `Addr`, then
`--control-port` / `--control-addr`. `--control-port 0` disables the API
even when the file sets a port.

### Security

The control API has **no authentication and no TLS**. If you bind to a
non-loopback address, the server emits a startup `WARN` log:

```
control API: binding to non-loopback address <addr> — the control API has no authentication
```

Front with nginx or another authenticating proxy if you need to expose the
port beyond localhost.

---

## 3. Request Format

A single UTF-8 JSON object whose first non-whitespace byte is `{`,
terminated by its closing `}` brace (or EOF). Maximum size: **4 096 bytes**
(`CTRL_MAX_REQ`).

All requests must contain a top-level `"cmd"` string field. Keys are looked
up among the object's own members only: a `"cmd"` inside a nested object
does not count. Unknown commands return an error response rather than
closing the connection.

String values use standard JSON escapes (`\"`, `\\`, `\n`, `\uXXXX`, ...). A
string longer than the field allows (names 63 bytes, keys 255, interface
names 15) is rejected, never shortened. Numeric fields must be JSON numbers:
a quoted number, a sign where none is allowed, a fraction or trailing
characters are rejected.

```json
{"cmd":"<command>", ...}
```

---

## 4. Response Format

A single JSON object followed by a newline (`\n`). The server closes the TCP
connection immediately after writing the response.

```json
{"ok": true, ...}
{"ok": false, "error": "<reason>"}
```

- `ok` is always present and is a boolean.
- When `ok` is `false`, an `error` string is present describing the failure.
- Additional fields (documented per command) are present only when `ok` is
  `true`, unless noted otherwise.

**Overflow guard:** if an internal response would exceed
`CTRL_MAX_RESP_BYTES` (512 bytes per client per path for the 254 clients a
server holds: about 1 MiB, 2 MiB on Linux x86_64; worst-case `get_status`),
the server instead returns:

```json
{"ok":false,"error":"response too large"}
```

---

## 5. Commands

### 5.1 `add_user`

Add a user (name + pre-shared key) to the server's active auth table. If the
name already exists, the key is updated in place.

**Request**

```json
{"cmd":"add_user","name":"alice","key":"alice-secret","ip":"10.0.0.10"}
```

| Field      | Type   | Required | Description                                          |
|------------|--------|----------|------------------------------------------------------|
| `name`     | string | yes      | Username (1–63 UTF-8 bytes, no `"`, `\` or control characters) |
| `key`      | string | yes      | Pre-shared key (max 255 bytes)                       |
| `fixed_ip` | string | no       | IPv4 address reserved for this user (see §5.10)      |
| `ip`       | string | no       | Same as `fixed_ip` (upstream mqvpn's name); ignored when `fixed_ip` is present. Must be a string of at most 15 bytes |

With `fixed_ip` (or `ip`) the command is atomic: nothing changes unless the
address is accepted. For an existing user the address is applied first and
the key is left unchanged if it is refused; a new user is not kept if the
address is refused. Without either field an existing user keeps its fixed
address and only the key changes.

**Response — success**

```json
{"ok":true}
```

**Response — errors**

```json
{"ok":false,"error":"name and key required"}
{"ok":false,"error":"name exceeds 63 bytes"}
{"ok":false,"error":"ip must be an IPv4 address string"}
{"ok":false,"error":"add_user failed (-N)"}
{"ok":false,"error":"fixed_ip invalid or unavailable"}
```

- `"name and key required"` — one or both fields are missing or are not
  strings, or the key is too long.
- `"name exceeds 63 bytes"` — the decoded username exceeds 63 UTF-8 bytes.
  Overlong names are rejected rather than truncated; existing users and their
  keys are unchanged.
- `"ip must be an IPv4 address string"` — `ip` is present but is not a string,
  or is too long to be an IPv4 address.
- `"add_user failed (-N)"` — the underlying library call returned error code
  `-N` (for example an invalid name, or the user table is full); check server
  logs for details.
- `"fixed_ip invalid or unavailable"` — the address (`fixed_ip` or `ip`) is
  malformed, outside the client pool, or already reserved.
- `"ip must be an IPv4 address string"` — `ip` is not a string, or is 16
  bytes or longer.

---

### 5.2 `remove_user`

Remove a user from the auth table. The user's active sessions end before the
reply is sent, so `get_status` no longer shows them, and the server closes
their connections. Removing a user also frees its fixed address (§5.1 `ip`).

Removing the last credential does not turn authentication off: a server that
started with any key or user keeps requiring one, so with no key and no user
left every new connection is refused (403) until `add_user` adds one. The
server logs a warning when that happens.

**Request**

```json
{"cmd":"remove_user","name":"alice"}
```

| Field  | Type   | Required | Description |
|--------|--------|----------|-------------|
| `name` | string | yes      | Username (max 63 UTF-8 bytes) |

**Response — success**

```json
{"ok":true}
```

**Response — errors**

```json
{"ok":false,"error":"name required"}
{"ok":false,"error":"name exceeds 63 bytes"}
{"ok":false,"error":"user not found"}
```

- `"name required"` — the `name` field is missing or cannot be parsed.
- `"name exceeds 63 bytes"` — the decoded username exceeds 63 UTF-8 bytes.
  Overlong names do not remove a user with a matching prefix.
- `"user not found"` — no user with that name is registered.

---

### 5.3 `list_users`

Return the list of usernames currently registered in the auth table.

**Request**

```json
{"cmd":"list_users"}
```

**Response**

```json
{"ok":true,"users":["alice","bob"]}
```

| Field   | Type            | Description                        |
|---------|-----------------|------------------------------------|
| `users` | array of string | Registered usernames; may be empty |

---

### 5.4 `get_stats`

Return aggregate server statistics. Extended in v0.5.0 to include QUIC
datagram counters and uptime.

**Request**

```json
{"cmd":"get_stats"}
```

**Response**

```json
{
  "ok":true,
  "n_clients":2,
  "bytes_tx":12345678,"bytes_rx":9876543,
  "dgram_sent":89012,"dgram_recv":84551,
  "dgram_lost":421,"dgram_acked":88341,
  "pkts_lane_tcp":0,"pkts_lane_dgram":0,
  "pkts_lane_raw":0,"pkts_lane_tcp_dropped":0,
  "tcp_flows_active":1,"tcp_flows_total":7,
  "tcp_flows_rejected":2,"raw_markers_active":0,
  "udp_tx_sends":54120,"udp_tx_datagrams":889304,
  "udp_rx_receives":812004,"udp_rx_datagrams":1031887,
  "udp_rx_drops":0,
  "uptime_sec":3601
}
```

| Field        | Type    | Description                                                    |
|--------------|---------|----------------------------------------------------------------|
| `n_clients`  | integer | Number of currently connected clients. Client mode: `1` if the tunnel is established, `0` otherwise (this side only ever has one upstream connection). |
| `bytes_tx`   | uint64  | Total bytes written to the TUN interface (server → clients)    |
| `bytes_rx`   | uint64  | Total bytes read from the TUN interface (clients → server). Like `dgram_recv`, excludes redundant copies dropped by dedup. |
| `dgram_sent` | uint64  | QUIC datagrams the server successfully sent (xret == XQC_OK), all sessions |
| `dgram_recv` | uint64  | QUIC datagrams the server forwarded to the TUN interface, all sessions. Excludes datagrams dropped before forwarding (TTL ≤ 1, source-IP mismatch, malformed frame, a redundant copy dropped by dedup). |
| `dgram_lost` | uint64  | Total QUIC datagrams declared lost, all sessions               |
| `dgram_acked`| uint64  | Total QUIC datagrams acknowledged, all sessions                |
| `pkts_lane_tcp`   | uint64 | Hybrid mode: packets actually handed to the TCP lane (lwIP). Server-side: always 0 (the server does not classify TUN-ingress packets). |
| `pkts_lane_dgram` | uint64 | Hybrid mode: packets sent via the datagram lane. Server-side: always 0. |
| `pkts_lane_raw`   | uint64 | Hybrid mode: packets sent via the raw CONNECT-IP lane, including TCP candidates that fell back to RAW (sticky-RAW, cap-rejected, non-SYN on an unknown flow, lane-less build). `pkts_lane_tcp` + `pkts_lane_dgram` + `pkts_lane_raw` partitions every classified packet exactly once. Server-side: always 0. |
| `pkts_lane_tcp_dropped` | uint64 | Hybrid mode: TCP-lane packets lwIP refused (e.g. no matching pcb). Client-only; always 0 server-side. |
| `tcp_flows_active`   | uint64 | Hybrid mode: currently open TCP-lane flows. Client: the TCP-lane flow table's live count. Server: the whole-server count of open egress TCP flows. Both wired from real state. |
| `tcp_flows_total`    | uint64 | Hybrid mode: cumulative TCP-lane flows opened since start (never decrements). Client: SYNs the flow table admitted. Server: egress flows admitted. |
| `tcp_flows_rejected` | uint64 | Hybrid mode: cumulative flows refused by a cap. Client: SYNs rejected pre-lwIP (flow-table cap or alloc failure). Server: cap-503 rejections (whole-server fd-budget cap + per-session `TcpMaxFlows` cap; ACL 403s and 5xx syscall failures are not caps and are not counted). |
| `raw_markers_active` | uint64 | Hybrid mode: sticky-RAW markers currently held in the client's TCP-lane flow table (5-tuples pinned to RAW under `tcp=auto`). Client-only; always 0 server-side. |
| `udp_tx_sends` | uint64 | Outer-UDP send syscalls that placed at least one datagram on the wire. |
| `udp_tx_datagrams` | uint64 | Outer-UDP datagrams the kernel accepted. `udp_tx_datagrams / udp_tx_sends` is the achieved transmit batching factor; 1.0 means every datagram cost its own syscall. Exactly 1.0 with `UdpGso = false` and on platforms without the batched send path. |
| `udp_rx_receives` | uint64 | Outer-UDP receive syscalls that returned data. |
| `udp_rx_datagrams` | uint64 | Outer-UDP datagrams delivered to the library. `udp_rx_datagrams / udp_rx_receives` is the achieved receive coalescing factor. Exactly 1.0 with `UdpGro = false`; it also stays near 1.0 when the peer is not batching its sends, since the kernel then has nothing to coalesce, and over a loopback/veth path regardless of the peer. |
| `udp_rx_drops` | uint64 | Receive-queue drops on the listen socket (server) or the path sockets (client): outer-UDP datagrams the kernel discarded before mqvpn could read them, nearly always because the queue was full (a burst mqvpn could not read in time). With `UdpGro = true` one drop is a whole coalesced batch of up to 64 datagrams. They never reach QUIC, so no other field counts them, and inner packets carried in DATAGRAMs are lost for good (DATAGRAMs are not retransmitted). Learnt from the next datagram read after a drop (Linux `SO_RXQ_OVFL`); always 0 on other platforms. Assumes fewer than 2^31 drops between two datagrams read: the kernel's 32-bit count can arrive out of order, so a larger jump looks like a stale value and is not counted. |
| `uptime_sec` | uint64  | Seconds since `mqvpn_server_create` was called (server) / `mqvpn_client_new` was called (client) — process uptime, not "seconds connected". |

Notes:
- **All fields in this command are now wired for both modes** (fixed after
  being silently server-only for several releases — see §7). Previously,
  every field except `udp_rx_receives`/`udp_rx_datagrams` (sourced from the
  platform layer, not `mqvpn_stats_t`) read `0` in client mode regardless of
  real traffic, because the handler unconditionally read the server handle,
  which is `NULL` by design in client mode. Confirmed live on an
  OpenMPTCProuter client-mode router with a traffic-carrying tunnel.
- `bytes_tx`/`bytes_rx` are post-tunnel (TUN-layer) byte counts, not raw UDP
  wire bytes.
- `dgram_*` counters are server-wide aggregates across all active sessions
  (server mode); in client mode they are this connection's own counters.
- The eight hybrid-mode fields (`pkts_lane_*`, `tcp_flows_*`,
  `raw_markers_active`) are additive and stay 0 whenever the hybrid
  classifier is disabled. `tcp_flows_active`, `tcp_flows_total`, and
  `tcp_flows_rejected` are wired on both client and server (with the
  per-side semantics in the table above); `pkts_lane_*`,
  `pkts_lane_tcp_dropped`, and `raw_markers_active` are client-only
  concepts and always report 0 on the server. See §9 for background and a
  link to the `[Hybrid]` configuration reference.

---

### 5.5 `get_status`

Return per-client and per-path detail for all currently connected clients.

> **Monitoring caveat — per-user keys required for multi-client setups.**
> The `user` field reports the auth identity that matched. Clients
> authenticating with the server's global `auth_key` are reported as
> `"(global)"`. If multiple clients share a single key, every session is
> emitted with `user="(global)"`, so any consumer that uses `user` as a
> series label (Prometheus exporter, Grafana JSON datasource) cannot tell
> them apart and the duplicate label set typically drops the entire scrape.
>
> For multi-client monitoring give each client its own entry under
> `users` in `server.conf`, or register them at runtime via `add_user`
> (§5.1). Sharing one `auth_key` across multiple clients still works for
> the VPN data plane but is not supported by the monitoring path.

> **Client mode.** `clients` describes this client's own (single) upstream
> connection to the server, using the exact same shape the server uses for
> each of its connected clients: `user` is this client's own configured
> `auth_username` (or `"(self)"` if none is set), `endpoint` the server's
> resolved address, `connected_sec` seconds since *this* connection reached
> `MQVPN_STATE_ESTABLISHED` (resets on reconnect). `n_clients` is `0`
> (empty `clients` array — not an error, same as a server nobody has
> connected to) while not yet connected. This was fixed after being
> silently server-only for several releases — see §7.

**Request**

```json
{"cmd":"get_status"}
```

**Response**

```json
{
  "ok":true,
  "n_clients":1,
  "clients":[
    {
      "user":"alice","endpoint":"1.2.3.4:443",
      "vpn_ip":"10.0.0.2","vpn_ip6":"fd00::2","scheduler":"wlb",
      "connected_sec":42,
      "bytes_tx":1000,"bytes_rx":2000,
      "dedup_dropped":0,"dedup_too_old":0,
      "n_paths":1,"paths":[
        {
          "path_id":0,"srtt_ms":31,"min_rtt_ms":18,
          "cwnd":196608,"in_flight":1024,
          "bytes_tx":900,"bytes_rx":1900,
          "pkt_sent":50,"pkt_recv":49,"pkt_lost":1,
          "state":2,"state_label":"active",
          "reinject_tx_bytes":0
        }
      ]
    }
  ]
}
```

**Top-level fields**

| Field      | Type    | Description                         |
|------------|---------|-------------------------------------|
| `n_clients`| integer | Number of active client entries     |
| `clients`  | array   | Per-client objects (see below)      |

**Client object**

| Field           | Type   | Description                                        |
|-----------------|--------|----------------------------------------------------|
| `user`          | string | Username                                           |
| `endpoint`      | string | Client's remote address and port (`ip:port`)       |
| `vpn_ip`        | string | Client's IPv4 address inside the VPN. Added in v0.21.0. |
| `vpn_ip6`       | string | Client's IPv6 address inside the VPN, empty when the server has no IPv6 subnet. Added in v0.21.0. |
| `scheduler`     | string | Scheduler this client's connection uses for the server-to-client direction. Equals the server default unless the client asked for another one, `AllowClientScheduler` is on, and none of the exceptions in the configuration guide applied. Added in v0.18.0. |
| `connected_sec` | uint64 | Seconds since the session was established          |
| `bytes_tx`      | uint64 | TUN bytes sent to this client                      |
| `bytes_rx`      | uint64 | TUN bytes received from this client                |
| `dedup_dropped` | uint64 | Redundant-mode packets the server dropped this session because it had already received a packet with the same sequence number. Added in v0.22.0. |
| `dedup_too_old` | uint64 | Redundant-mode packets the server dropped this session because they arrived after the dedup window had moved past them. It cannot tell these from copies, so some may have been first copies. Added in v0.22.0. |
| `n_paths`       | int    | Number of entries in `paths`                       |
| `paths`         | array  | Per-path objects (see below), at most 8, in xquic's order: the paths that are not closed first, in the order they were created, then the closed ones, in the order they closed. A closed path stays in the connection until it ends, so a client can have more than 8: then every path that is not closed is listed (the first 8 if there are more), and the first closed ones fill the entries left. |

**Path object**

| Field        | Type   | Description                                              |
|--------------|--------|----------------------------------------------------------|
| `path_id`    | uint64 | xquic path identifier                                    |
| `srtt_ms`    | uint64 | Smoothed RTT in milliseconds (derived from µs)           |
| `min_rtt_ms` | uint64 | Minimum observed RTT in milliseconds (derived from µs)   |
| `cwnd`       | uint64 | Congestion window in bytes                               |
| `in_flight`  | uint64 | Bytes currently in flight                                |
| `bytes_tx`   | uint64 | Bytes sent on this path                                  |
| `bytes_rx`   | uint64 | Bytes received on this path                              |
| `pkt_sent`   | uint64 | QUIC packets sent on this path                           |
| `pkt_recv`   | uint64 | QUIC packets received on this path                       |
| `pkt_lost`     | uint64 | QUIC packets declared lost on this path                                                                            |
| `state`        | uint   | xquic transport path state (numeric). **Legacy** — prefer `state_label` for new code; the numeric value is the raw `xqc_path_state_t` and may shift if xquic re-orders the enum. |
| `state_label`  | string | Stable label for the state — one of `init`, `validating`, `active`, `closing`, `closed`, `unknown`. Added in v0.5.0. |
| `reinject_tx_bytes` | uint64 | Cumulative bytes speculatively duplicated onto this path by reinjection (`[Multipath] Reinjection`; see README). 0 when reinjection is `off` (the default). Added in v0.15.0. |

> **Note on `state`:** the numeric value is the raw xquic transport-layer path
> state, **not** the mqvpn scheduler's logical role (primary / standby / etc.).
> Treat it as an opaque integer for diagnostic purposes; do not map it to
> scheduler roles without consulting the xquic source.

---

### 5.6 `get_build_info` *(new in v0.5.0)*

Return build-time metadata: version string, active scheduler, and whether FEC
support was compiled in.

**Request**

```json
{"cmd":"get_build_info"}
```

**Response**

```json
{"ok":true,"version":"0.6.0","scheduler":"backup_fec","fec_enabled":1}
```

| Field        | Type    | Description                                                    |
|--------------|---------|----------------------------------------------------------------|
| `version`    | string  | Version string from `mqvpn_version_string()`                   |
| `scheduler`  | string  | Active multipath scheduler: `minrtt`, `wlb`, `wlb_udp_pin`, `backup_fec`, or `unknown`. Server mode: the server default (`Scheduler`); per-client values are in `get_status`. Client mode: the client's own configured `Scheduler`/`scheduler` setting (previously always reported `"unknown"` regardless of the real configured value — fixed, see §7). |
| `fec_enabled`| integer | `1` if built with `XQC_ENABLE_FEC`; `0` otherwise             |

---

### 5.7 `get_fec_stats` *(new in v0.5.0)*

Return per-user FEC and multipath statistics for an active session. Requires
that the server was built with `XQC_ENABLE_FEC`.

> **Client mode.** There is only ever one possible identity from this side —
> this client's own upstream connection — so `user` must match this
> client's own configured `auth_username` (or `"(self)"` if unset); any
> other value returns `"user not found"`, same as a genuinely unknown
> username would server-side. `mp_state`/`mp_state_label` are derived from
> this client's own `xqc_conn_stats_t` snapshot, same derivation as the
> server uses. Previously always failed with `"fec not built"` regardless
> of whether FEC was actually compiled in — fixed, see §7.

**Request**

```json
{"cmd":"get_fec_stats","user":"alice"}
```

| Field  | Type   | Required | Description                  |
|--------|--------|----------|------------------------------|
| `user` | string | yes      | Username of the active session (max 63 UTF-8 bytes) |

**Response — success**

```json
{
  "ok":true,"user":"alice",
  "enable_fec":1,"mp_state":1,"mp_state_label":"active_with_standby",
  "fec_send_cnt":142,"fec_recover_cnt":17,
  "lost_dgram_cnt":23,
  "total_app_bytes":9123456,"standby_app_bytes":421337
}
```

| Field               | Type    | Description                                                       |
|---------------------|---------|-------------------------------------------------------------------|
| `user`              | string  | Echoed username from the request                                  |
| `enable_fec`        | uint    | `1` if FEC is enabled for this session, `0` otherwise            |
| `mp_state`          | uint    | Raw `xqc_conn_stats_t.mp_state` (xquic). Takes only the values `0` (no multipath attempted: `create_path_count <= 1`), `1` (multipath established and validated: `create_path_count > 1 && validated_path_count > 1`), or `2` (multipath attempted but not validated: `create_path_count > 1 && validated_path_count <= 1`). **Legacy diagnostic only — prefer `mp_state_label` for alerts and dashboards.** |
| `mp_state_label`    | string  | mqvpn-derived label that walks `xqc_conn_stats_t.paths_info[]` and classifies the active paths by `path_app_status`. Independent of the numeric `mp_state`. One of `single_path` (no multipath or only one active path), `active_with_standby` (≥ 2 active paths, mix of available + standby — full redundancy), `standby_only` (≥ 1 standby and zero available — primary down, **degraded**), `active_only` (≥ 2 active paths, all available, no standby designated), or `unknown` (NULL stats). Added in v0.5.0. |
| `fec_send_cnt`      | uint64  | FEC repair packets sent (xquic uint32 widened to uint64)          |
| `fec_recover_cnt`   | uint64  | Packets recovered via FEC (xquic uint32 widened to uint64)        |
| `lost_dgram_cnt`    | uint64  | QUIC datagrams lost for this session                              |
| `total_app_bytes`   | uint64  | Total application bytes delivered via all paths                   |
| `standby_app_bytes` | uint64  | Application bytes delivered via the standby path                  |

**Response — errors**

```json
{"ok":false,"error":"user required"}
{"ok":false,"error":"name exceeds 63 bytes"}
{"ok":false,"error":"user not found"}
{"ok":false,"error":"fec not built"}
```

- `"user required"` — the `user` field is missing or cannot be parsed.
- `"name exceeds 63 bytes"` — the decoded username in `user` exceeds 63 UTF-8 bytes.
- `"user not found"` — no active session exists for that username.
- `"fec not built"` — the server was compiled without `XQC_ENABLE_FEC`, or an
  internal null-pointer guard was triggered. Check `get_build_info` first.

---

### 5.8 `get_all_fec_stats` *(new in v0.5.0)*

Bulk variant of `get_fec_stats`: returns one entry per active (tunnel-
established) session in a single response. Designed for scrapers (e.g. the
Prometheus exporter) that would otherwise issue one TCP connection per user
and risk hitting the `CTRL_MAX_CONNS=8` concurrency cap.

Requires that the server was built with `XQC_ENABLE_FEC`.

> **Client mode.** `n_clients`/`clients` describe this client's own
> connection (0 or 1 entries), same semantics as `get_status`'s client-mode
> behavior. Previously always failed with `"fec not built"` regardless of
> whether FEC was actually compiled in — fixed, see §7.

**Request**

```json
{"cmd":"get_all_fec_stats"}
```

**Response — success**

```json
{
  "ok":true,"n_clients":2,
  "clients":[
    {"user":"alice","enable_fec":1,"mp_state":1,"mp_state_label":"active_with_standby",
     "fec_send_cnt":142,"fec_recover_cnt":17,"lost_dgram_cnt":23,
     "total_app_bytes":9123456,"standby_app_bytes":421337},
    {"user":"bob","enable_fec":1,"mp_state":0,"mp_state_label":"single_path",
     "fec_send_cnt":0,"fec_recover_cnt":0,"lost_dgram_cnt":0,
     "total_app_bytes":555555,"standby_app_bytes":0}
  ]
}
```

| Field        | Type    | Description                                                                 |
|--------------|---------|-----------------------------------------------------------------------------|
| `n_clients`  | integer | Number of entries in `clients`. May be `0` if no sessions are active. Same nomenclature as `get_status` (a connected user is a "client"; "users" is reserved for `list_users`'s registered auth-table superset). |
| `clients`    | array   | One entry per active session. Each entry has the same fields as `get_fec_stats` minus the request echo, plus `mp_state_label`. |

**Response — errors**

```json
{"ok":false,"error":"fec not built"}
{"ok":false,"error":"response too large"}
```

- `"fec not built"` — same semantics as `get_fec_stats`. Consumers should
  stop probing FEC for the rest of this scrape.
- `"response too large"` — only possible if the client count grows beyond
  what fits in the response limit (`CTRL_MAX_RESP_BYTES`, which scales with
  the 254 clients a server holds, so it stays within budget).

---

### 5.9 `get_reorder_stats`

Return aggregate reorder-shim RX statistics (§17) — a fixed-shape object
covering every live connection that has a reorder engine active
(`[Reorder]`/`reorder.mode != OFF`). Available in both server and client
mode.

**Request**

```json
{"cmd":"get_reorder_stats"}
```

**Response — success**

```json
{
  "ok":true,
  "reorder":{
    "gap_count":12,"gap_filled_count":9,
    "gap_timeout_count":2,"gap_overflow_count":1,
    "gap_demote_count":0,"gap_reset_count":0,
    "ack_demote_count":3,
    "too_late_drop_count":0,"too_far_ahead_drop_count":0,
    "duplicate_drop_count":0,"pool_drop_count":0,
    "per_flow_limit_drop_count":0,"reset_discard_count":0,
    "delivered_count":10234,"window_slide_count":0,
    "added_latency_p99_ms":4.230,"added_latency_max_ms":18.500,
    "added_latency_buffered_p99_ms":2.100
  }
}
```

| Field                          | Type    | Description                                             |
|--------------------------------|---------|----------------------------------------------------------|
| `gap_count`                    | uint64  | Gap episodes opened (an out-of-order arrival started a hold) |
| `gap_filled_count`             | uint64  | Gaps closed by the missing packet arriving in time        |
| `gap_timeout_count`            | uint64  | Gaps closed by the hold timer expiring                    |
| `gap_overflow_count`           | uint64  | Gaps closed because the reorder buffer overflowed (pool or per-flow byte budget), or because a packet arrived beyond the window and moved it |
| `gap_demote_count`             | uint64  | Gaps closed by an ACK-driven demotion                      |
| `gap_reset_count`              | uint64  | Gaps closed by a connection/flow reset                     |
| `ack_demote_count`             | uint64  | Flows demoted by ACK signal (not gap-scoped)                |
| `too_late_drop_count`          | uint64  | Packets dropped: arrived after their sequence window closed |
| `too_far_ahead_drop_count`     | uint64  | Always 0: a packet too far ahead of the expected sequence moves the window instead of being dropped. Kept for compatibility |
| `duplicate_drop_count`         | uint64  | Duplicate packets dropped                                    |
| `pool_drop_count`              | uint64  | Packets dropped: reorder buffer pool exhausted                |
| `per_flow_limit_drop_count`    | uint64  | Packets dropped: per-flow buffering cap reached                |
| `reset_discard_count`          | uint64  | Buffered packets discarded on a flow/connection reset            |
| `window_slide_count`           | uint64  | Packets that arrived at or beyond the end of a flow's reorder window and moved the window |
| `delivered_count`              | uint64  | Packets successfully delivered through the reorder shim (in-order or after a filled gap) |
| `added_latency_p99_ms`         | double  | P99 latency added by buffering (milliseconds)                    |
| `added_latency_max_ms`         | double  | Max latency added by buffering (milliseconds)                    |
| `added_latency_buffered_p99_ms`| double  | P99 latency for packets that were actually held (excludes pass-through), milliseconds |

A server/client with no reorder-enabled connection returns an all-zero
`reorder` object — this is a valid result, not an error.

**Response — errors**

```json
{"ok":false,"error":"internal error"}
```

- `"internal error"` — the underlying getter returned failure (a NULL
  server/client handle; should not occur in practice). **Client mode: fixed
  in this release** — every client-mode `get_reorder_stats` request
  previously failed with this exact error unconditionally, regardless of
  whether reorder buffering was configured or a tunnel was even up. See §7.

---

### 5.10 `set_user_fixed_ip`

Assign, change or clear the fixed (pinned) IPv4 address of an existing user
at runtime. The address is removed from the dynamic pool and reserved for
that user from its next connection onward.

**Request**

```json
{"cmd":"set_user_fixed_ip","name":"carol","fixed_ip":"10.0.0.50"}
{"cmd":"set_user_fixed_ip","name":"carol","fixed_ip":""}
```

| Field      | Type   | Required | Description                                         |
|------------|--------|----------|-----------------------------------------------------|
| `name`     | string | yes      | Existing username                                   |
| `fixed_ip` | string | no       | IPv4 address inside the client pool; `""` or absent clears the reservation |

**Response**

```json
{"ok":true}
{"ok":false,"error":"name required"}
{"ok":false,"error":"set_user_fixed_ip failed (-N)"}
```

`"set_user_fixed_ip failed (-N)"` covers an unknown user, a malformed or
out-of-pool address, an address already reserved for someone else, and a
`fixed_ip` that is not a string or is too long.

---

### 5.11 Path commands (client mode, plus a server-mode form)

Keyed by the client's local interface name (`iface`, max 15 bytes).
`add_path`, `remove_path` and `list_paths` exist only in client mode; a
server answers `"not supported in server mode"`.

| Request | Success | Errors |
|---------|---------|--------|
| `{"cmd":"add_path","iface":"eth0"}` (optional `"backup":true` for a failover-only path) | `{"ok":true}` | `"iface required"`, `"add_path failed"` |
| `{"cmd":"remove_path","iface":"eth0"}` | `{"ok":true}` | `"iface required"`, `"path not found or last path"` |
| `{"cmd":"list_paths"}` | `{"ok":true,"paths":["eth0","wlan0"]}` | — |
| `{"cmd":"set_path_weight","iface":"eth0","weight":10}` | `{"ok":true}` | `"weight required"`, `"weight must be 0-65535"`, `"iface required"`, `"path not found"` |
| `{"cmd":"set_path_dscp_mask","iface":"eth0","dscp_mask":70368744177664}` | `{"ok":true}` | `"dscp_mask required"`, `"dscp_mask must be a non-negative integer"`, `"iface required"`, `"path not found"` |

- `weight` is a JSON number `0`–`65535` (used by the `wrtt` scheduler; `0`
  means the default weight). `dscp_mask` is a non-negative JSON number, or
  a bare `0x`-prefixed hexadecimal token (e.g. `0x400000000000`) as an
  mqvpn extension; bit *N* allows DSCP class *N* (used by the `dscp`
  scheduler).
- By default the client reports its own weight / DSCP mask to the server,
  which adopts it for its downlink too, so the client-side call is enough
  for both directions (see `SyncPathLabels` in the configuration guide).

**Server-mode form** of `set_path_weight` / `set_path_dscp_mask`: pins the
server's downlink value for one client path, overriding what the client
reports. It needs `user` plus either `iface` (persists across a path
re-creation and may be sent before the path exists) or `path_id` from
`get_status` (one-shot); `iface` wins if both are given.

```json
{"cmd":"set_path_weight","user":"alice","iface":"wlan0","weight":3}
{"cmd":"set_path_dscp_mask","user":"alice","path_id":2,"dscp_mask":70368744177664}
```

Additional errors: `"user required"`, `"iface or path_id required"`,
`"user not found"`, `"path not found"`.

---

### 5.12 `set_user_routes`

Replace the prefixes routed to an existing user's tunnel (routed mode, see
`user_routes` in the configuration guide). The server takes those sources
from the user's sessions and sends packets for a prefix to the session that
last sent from it. A prefix the user keeps keeps the session it follows.

**Request**

```json
{"cmd":"set_user_routes","name":"carol","routes":["192.168.1.0/24","fd00:1::/64"]}
{"cmd":"set_user_routes","name":"carol","routes":[]}
```

| Field    | Type             | Required | Description                                   |
|----------|------------------|----------|-----------------------------------------------|
| `name`   | string           | yes      | Existing username                             |
| `routes` | array of strings | yes      | IPv4 or IPv6 prefixes; `[]` removes them all  |

**Response**

```json
{"ok":true}
{"ok":false,"error":"name required"}
{"ok":false,"error":"routes must be an array of prefixes"}
{"ok":false,"error":"set_user_routes failed (-N)"}
```

All or nothing: `"set_user_routes failed (-N)"` covers an unknown user, a
malformed prefix, one shorter than /8 (IPv4) or /16 (IPv6), one that overlaps
the tunnel subnet, and more than 64 routed prefixes on the server; nothing is
changed then. Routes set here are not written back to the configuration file.

---

## 6. Error Reference

| Error string             | Returned by                                    |
|--------------------------|------------------------------------------------|
| `"missing cmd"`          | any request that is not a JSON object with a string `cmd` (unparseable JSON, a non-object root, a missing or non-string `cmd`) |
| `"unknown cmd"`          | any request with an unrecognised `cmd` value   |
| `"too many connections"` | connection accepted when 8 slots already used  |
| `"response too large"`   | any command (internal buffer overflow guard)   |
| `"name and key required"`| `add_user`                                     |
| `"name exceeds 63 bytes"`| `add_user`, `set_user_fixed_ip`, `remove_user`, `get_fec_stats` |
| `"ip must be an IPv4 address string"` | `add_user`                        |
| `"add_user failed (-N)"` | `add_user` (N = underlying error code)         |
| `"name required"`        | `remove_user`                                  |
| `"user not found"`       | `remove_user`, `get_fec_stats`, server-mode `set_path_weight` / `set_path_dscp_mask` |
| `"user required"`        | `get_fec_stats`, server-mode `set_path_weight` / `set_path_dscp_mask` |
| `"fec not built"`        | `get_fec_stats`, `get_all_fec_stats`           |
| `"internal error"`       | `get_reorder_stats`                            |
| `"invalid request"`      | any request whose first non-whitespace byte is not `{` |
| `"request too large"`    | any request that fills the 4 KB buffer without a complete object |
| `"fixed_ip invalid or unavailable"` | `add_user`                          |
| `"set_user_fixed_ip failed (-N)"` | `set_user_fixed_ip`                   |
| `"not supported in server mode"` | `add_path`, `remove_path`, `list_paths` |
| `"iface required"`       | path commands                                  |
| `"add_path failed"`      | `add_path`                                     |
| `"path not found or last path"` | `remove_path`                           |
| `"path not found"`       | `set_path_weight`, `set_path_dscp_mask`        |
| `"weight required"`, `"weight must be 0-65535"` | `set_path_weight`       |
| `"dscp_mask required"`, `"dscp_mask must be a non-negative integer"` | `set_path_dscp_mask` |
| `"iface or path_id required"` | `set_path_weight`, `set_path_dscp_mask` (server mode) |

---

## 7. Compatibility

mqvpn follows semantic versioning for the control API:

- **Additive changes** (new commands, new optional response fields) are
  backward-compatible and do not require a version bump beyond a minor version
  increment.
- **Existing field names and JSON key order** within a response are stable
  across patch and minor releases. Consumers must still tolerate unknown fields
  (future-proofing).
- **Removing or renaming** a command or a response field is a
  **breaking change** and requires a major version bump.
- **Request hardening (after v0.17.0):** no command or response field
  changed, but input that used to be accepted loosely is now refused. A
  request must start with `{` (an HTTP request, or any text before the
  object, gets `"invalid request"`; previously such input was dispatched
  once a newline arrived, which let a browser POST run commands). Keys are
  matched at the top level only. `weight` / `dscp_mask` must be JSON
  numbers (`dscp_mask` may also be bare `0x` hex); strings, negatives,
  fractions and trailing junk are refused instead of parsed leniently.
  Over-long strings are refused instead of truncated, and an over-long
  `cmd` is `"unknown cmd"`. A request that fills the 4 KB buffer gets
  `"request too large"` instead of being dispatched truncated. The 5 s
  limit is now an absolute deadline rather than an idle timer. `add_user`
  with `fixed_ip` is atomic. New error strings are listed in §6.
  `echo '{"cmd":...}' | nc` clients are unaffected.
- `get_stats` was extended in v0.5.0 with `dgram_sent`, `dgram_recv`,
  `dgram_lost`, `dgram_acked`, and `uptime_sec`. Consumers that only read
  `n_clients`, `bytes_tx`, and `bytes_rx` remain unaffected.
- `get_stats` was extended again in v0.9.0 with the hybrid-mode
  lane/flow counters (`pkts_lane_tcp`, `pkts_lane_dgram`, `pkts_lane_raw`,
  `pkts_lane_tcp_dropped`, `tcp_flows_active`, `tcp_flows_total`,
  `tcp_flows_rejected`, `raw_markers_active`). All eight now report real
  values on the client with `Tcp = stream` or `Tcp = auto`
  (`tcp_flows_active`, `tcp_flows_total`, `tcp_flows_rejected`, and
  `raw_markers_active` were previously stubbed at 0); `tcp_flows_active`,
  `tcp_flows_total`, and `tcp_flows_rejected` are also wired server-side.
  In the same change, `pkts_lane_tcp` changed meaning — from "packets
  classified into the TCP lane" (classify-time) to "packets actually handed
  to the TCP lane / lwIP" (post-sticky-verdict), so under `Tcp = auto` a
  sticky-RAW flow's packets now count in `pkts_lane_raw` instead. See
  §5.4's field table for which fields stay 0 server-side by design.
  Existing JSON consumers remain unaffected. Note for C API consumers: this
  is the first time `mqvpn_stats_t` has grown since its introduction — the
  struct producers write `sizeof(mqvpn_stats_t)` bytes, so binaries linked
  against the shared library must be recompiled against the new header. The
  shared-library SOVERSION was bumped 1 → 2 for exactly this reason.
- `get_stats` was extended in v0.16.0 with the outer-UDP offload counters
  `udp_tx_sends`, `udp_tx_datagrams`, `udp_rx_receives`, and
  `udp_rx_datagrams`. Existing JSON consumers remain unaffected. The two
  transmit-side fields also grow `mqvpn_stats_t`, so the same C-API caveat as
  the v0.9.0 entry above applies: `mqvpn_client_get_stats` /
  `mqvpn_server_get_stats` write `sizeof(mqvpn_stats_t)` bytes without
  consulting the caller's `struct_size`, so binaries linked against the shared
  library must be recompiled against the new header — the shared-library
  SOVERSION was bumped 2 → 3 for exactly this reason.
  The receive-side pair is deliberately NOT in `mqvpn_stats_t`:
  UDP GRO is configured and un-coalesced entirely in the platform layer, which
  the library never observes, so those two are read straight from the platform
  by the control socket (`ctrl_socket_create`) instead.
- `add_user` gained the optional request field `ip` in v0.21.0. Additive;
  requests without it behave as before.
- `get_status` and `get_all_fec_stats` list every connected client from
  v0.21.0. Earlier versions listed at most 64 and left the others out, so
  `n_clients` there could be lower than `get_stats`' `n_clients`. The
  response limit grew from 256 KiB to 1 MiB with it: a `get_status` reply
  can now reach about 835 KiB, so a client that reads into a fixed buffer
  needs one that large.
- `get_status` client objects gained `vpn_ip` and `vpn_ip6` in v0.21.0 (JSON
  only; the C struct `mqvpn_client_info_t` is unchanged). Additive; existing
  JSON consumers remain unaffected.
- `get_status` client objects gained `dedup_dropped` and `dedup_too_old` in
  v0.22.0 (JSON only; the C struct `mqvpn_client_info_t` is unchanged).
  Additive; existing JSON consumers remain unaffected, except that the
  worst-case `get_status` reply grows from about 835 KiB to about 853 KiB.
  With dedup negotiated, `get_stats`' `bytes_rx` and `dgram_recv` no longer
  count the dropped copies.
- `get_stats` gained `udp_rx_drops` in v0.19.1. Additive; existing JSON
  consumers remain unaffected. Like the other `udp_rx_*` fields it comes from
  the POSIX bind, not from `mqvpn_stats_t`: `mqvpn_bind_posix_stats_t` gained
  `rx_queue_drops`, appended under `struct_size`, so callers built against
  the older header keep working without a recompile.
- `get_status` client objects gained `scheduler` in v0.18.0 (JSON only; the C
  struct `mqvpn_client_info_t` is unchanged). Additive; existing JSON
  consumers remain unaffected.
- `get_status` path objects gained `reinject_tx_bytes` in v0.15.0 — the
  per-path bytes speculatively duplicated by reinjection. Additive; existing
  JSON consumers remain unaffected. The value is read from the server's
  internal reinjection snapshot, not `mqvpn_path_stats_t`, so there is no
  C-API struct growth and no recompile caveat.
- `get_status` paths gained a `state_label` string in v0.5.0 alongside the
  existing numeric `state`; `get_fec_stats` gained `mp_state_label` similarly.
  Consumers that only read the numeric fields remain unaffected, but new code
  should prefer the labels — the numeric values are raw xquic enums and may
  shift if upstream re-orders them.
- `get_all_fec_stats` was added in v0.5.0 as a bulk variant of `get_fec_stats`.
- **Bugfix, all client-mode consumers:** `get_stats`, `get_status`,
  `get_build_info`, `get_fec_stats`, `get_all_fec_stats`, and
  `get_reorder_stats` unconditionally read the server handle (`NULL` by
  design in client mode — only `add_path`/`remove_path`/`list_paths`/
  `set_path_weight`/`set_path_dscp_mask` correctly gated on client mode
  before this fix). Every field documented above as "client-side" or
  "both modes" was therefore silently wrong on a client-mode process:
  `get_stats` read all-zero except the two platform-sourced UDP-receive
  counters, `get_status` always reported `n_clients:0`, `get_build_info`'s
  `scheduler` always read `"unknown"`, and `get_fec_stats`/
  `get_all_fec_stats`/`get_reorder_stats` always failed outright
  (`"fec not built"` / `"internal error"`) regardless of real
  configuration or connection state. Confirmed live on an OpenMPTCProuter
  client-mode router with a real, traffic-carrying tunnel (`get_stats`
  showed real `udp_rx_receives` alongside all-zero `bytes_tx`/`dgram_*`/
  `uptime_sec`; `get_reorder_stats` returned `{"ok":false,"error":
  "internal error"}` unconditionally). `mqvpn_client_get_reorder_stats()`
  already existed and was wired into the Android/iOS bridges but was never
  connected to the Linux control socket — a merge-artifact gap (that
  handler's origin branch predates `cli_ctx`; the merge that introduced
  `cli_ctx` elsewhere never added a branch here). This is purely additive
  on the wire (no field renamed or removed; `n_clients`/`clients`/`user`
  keep their existing meaning, just now correctly populated in client mode
  too) — no version bump required for JSON consumers. New internal C
  helpers (`mqvpn_client_get_info`, `mqvpn_client_get_reinject`,
  `mqvpn_client_get_fec_stats`, `mqvpn_client_scheduler_label`,
  `mqvpn_client_uptime_seconds`) are `MQVPN_INTERNAL`, not part of the
  public `libmqvpn.h` ABI.
- `get_reorder_stats` gained `window_slide_count` in v0.22.0: datagrams that
  arrived at or beyond the end of a flow's reorder window and moved the
  window. From the same release `too_far_ahead_drop_count` is always 0 (such
  datagrams are no longer dropped; the field is kept for existing readers),
  and `gap_overflow_count` also counts a wait that such an arrival ended.

---

## 8. Examples (CLI)

These commands can be pasted directly into a terminal on the server host. The
`-q1` flag tells `nc` to close the write side 1 second after EOF, allowing the
server's response to be read before the connection drops.

```bash
# Query overall health
echo '{"cmd":"get_status"}' | nc -q1 127.0.0.1 9090

# Query build metadata (scheduler, FEC support)
echo '{"cmd":"get_build_info"}' | nc -q1 127.0.0.1 9090

# Query aggregate server stats (bytes, datagrams, uptime)
echo '{"cmd":"get_stats"}' | nc -q1 127.0.0.1 9090

# Query per-user FEC counters
echo '{"cmd":"get_fec_stats","user":"alice"}' | nc -q1 127.0.0.1 9090

# Query FEC counters for ALL active sessions (bulk; preferred for scrapers)
echo '{"cmd":"get_all_fec_stats"}' | nc -q1 127.0.0.1 9090

# List registered users
echo '{"cmd":"list_users"}' | nc -q1 127.0.0.1 9090

# Add a user at runtime
echo '{"cmd":"add_user","name":"carol","key":"carol-secret"}' | nc -q1 127.0.0.1 9090

# Remove a user at runtime
echo '{"cmd":"remove_user","name":"carol"}' | nc -q1 127.0.0.1 9090
```

On macOS, replace `-q1` with `-G 1` (BSD netcat).

---

## 9. Hybrid mode configuration keys

Hybrid mode relays inner TCP connections over HTTP/3 streams. Its runtime
counters are available through `get_stats` (§5.4), but **the control API
cannot enable, disable, or reconfigure hybrid mode**.

Configure it through the `[Hybrid]` section in INI files
(`server.conf` / `client.conf`) or the `"hybrid"` object in JSON configuration
files. These JSON keys are configuration-file keys, not control API request
fields.

See [Configuration → `[Hybrid]`](../website/guide/configuration.md#hybrid)
for the keys and defaults, and [Hybrid Mode](../website/guide/hybrid-mode.md)
for behavior, examples, and known limitations.

// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2026 mp0rta and mqvpn contributors

import Foundation
import os.log

let log = Logger(subsystem: "org.mqvpn.app", category: "engine")

/// Global library log sink (mqvpn_log_set_sink, declared in the bridging
/// header): every global libmqvpn line — the bind's socket-buffer and
/// send-error lines, the hybrid lwIP glue — reaches os_log instead of the
/// extension's stderr, which nobody sees (per-client lines, the path state
/// machine's included, arrive through cbs.log, which is this same function).
/// Installed once per process (the first MqvpnEngine.installLogSink()); runs
/// on whichever thread logged (os_log is thread-safe).
private let mqvpnLogSink: mqvpn_log_fn = { level, msg, _ in
    // msg is not documented NULL-safe by the header; the JNI driver
    // substitutes "" too.
    let text = msg.map { String(cString: $0) } ?? ""
    switch level {
    case MQVPN_LOG_ERROR: log.error("[lib] \(text, privacy: .public)")
    case MQVPN_LOG_WARN: log.warning("[lib] \(text, privacy: .public)")
    default: log.notice("[lib] \(text, privacy: .public)")
    }
}

/// C trampoline for mqvpn_config_set_cert_verifier (spec D9). Rebuilds the
/// DER chain and asks SystemTrust; ctx is unused (SystemTrust is stateless).
/// Runs on the tick thread inside the handshake — SystemTrust never touches
/// the network, and nothing here re-enters libmqvpn.
private let mqvpnCertVerify: mqvpn_cert_verify_fn = { certs, certLen, nCerts, hostname, _ in
    guard let certs, let certLen, let hostname, nCerts > 0 else { return -1 }
    var chain: [Data] = []
    for i in 0..<nCerts {
        guard let p = certs[i] else { return -1 }
        chain.append(Data(bytes: p, count: certLen[i]))
    }
    return SystemTrust.evaluate(chain: chain, hostname: String(cString: hostname)) ? 0 : -1
}

/// Owns the libmqvpn client, the mobile reactor and the tick thread (a
/// `TickLoop` that blocks in the reactor's wait, which reads the path sockets
/// and the utun descriptor).
///
/// THREADING CONTRACT: every call into the engine, the reactor and libmqvpn
/// happens on the loop thread, except `perform` and `stop`, which any thread
/// may call. The core asserts pthread identity on entry (first call latches
/// pthread_self, later calls pthread_equal-check it), so a GCD serial queue
/// is NOT sufficient — it guarantees mutual exclusion, not thread affinity.
/// All external events hop in via `perform{}`.
final class MqvpnEngine {
    /// mqvpn_mobile_reactor_t*. A `let`, so tun_output reads it with no
    /// exclusivity check; the loop's close frees it, after the last task.
    private let reactor: OpaquePointer
    private let loop = TickLoop(name: "mqvpn.tick")
    private var client: OpaquePointer?          // mqvpn_client_t*
    private var serverAddr: ResolvedServerAddress!
    /// The Network Extension's utun descriptor: borrowed, never closed here.
    private var tunFd: Int32 = -1
    private var startFailed = false
    private var connected = false
    private var waitErrorLogged = false
    private(set) var reorderConfigured = false
    private(set) var hybridConfigured = false
    private var reorderStatsUnavailable = false
    /// Latched by tunnel_config_ready (tick thread); read by SnapshotCache
    /// on the same thread. Overwritten on every (re)connect.
    private(set) var tunnelInfo: TunnelInfoSnapshot?
    private var requestedScheduler: Int32?
    /// Once-token for the global log sink (src/log.h: set once per process,
    /// before any client exists). A static let is initialised lazily and
    /// thread-safely, exactly once: later sessions in the same extension
    /// process reuse the installed sink.
    private static let logSinkInstalled: Void = { mqvpn_log_set_sink(mqvpnLogSink, nil) }()

    // Injected by PacketTunnelProvider:
    var onTunnelConfig: ((mqvpn_tunnel_info_t) -> Void)?
    var onTunnelClosed: ((Int32) -> Void)?
    var onStartFailed: ((Int32) -> Void)?   // engine-local failures (client_new/connect/set_tun)

    /// nil when the reactor cannot be allocated (C logs a failed kqueue, not
    /// a failed allocation).
    init?() {
        guard let r = mqvpn_mobile_reactor_new() else {
            log.error("[engine] mqvpn_mobile_reactor_new failed")
            return nil
        }
        reactor = r
    }

    /// Routes the library's global log lines to os_log; idempotent.
    static func installLogSink() {
        _ = logSinkInstalled
    }

    /// Blocks until the client exists on the tick thread. `tunFd` is the
    /// utun descriptor tunActive() attaches.
    func start(server: ServerSettings, reorder: ReorderSettings = .disabled,
               hybrid: HybridSettings = .disabled,
               split: SplitSettings = SplitSettings(providerConfiguration: nil),
               protection: ProtectionSettings = ProtectionSettings(),
               packetSize: PacketSizeSettings = PacketSizeSettings(),
               serverAddr: ResolvedServerAddress, tunFd: Int32) {
        self.serverAddr = serverAddr
        self.tunFd = tunFd
        // Provenance-independent ABI guard: the linked libmqvpn.a and this
        // extension must share the mqvpn_reorder_stats_t layout. On mismatch,
        // disable the monitor (never read the struct); a debug build asserts.
        if mqvpn_ext_reorder_layout_id() != mqvpn_reorder_stats_layout_id() {
            reorderStatsUnavailable = true
            log.error("[reorder] stats layout mismatch — monitor disabled")
            assert(false, "reorder stats ABI layout mismatch (stale libmqvpn.a?)")
        }
        Self.installLogSink()
        // Strong captures: the loop drops its closures after close, which
        // breaks the engine -> loop -> closure cycle, and the engine must
        // outlive close, which frees the reactor.
        loop.start(wait: { timeoutMs in
            if mqvpn_mobile_reactor_wait(self.reactor, self.client, timeoutMs) < 0 && !self.waitErrorLogged {
                self.waitErrorLogged = true
                log.error("[engine] reactor wait failed; continuing")
            }
        }, wake: {
            _ = mqvpn_mobile_reactor_wake(self.reactor)
        }, step: {
            self.step()
        }, close: {
            mqvpn_mobile_reactor_free(self.reactor)
        })
        let ready = DispatchSemaphore(value: 0)
        perform {
            self.setupClient(server, reorder: reorder, hybrid: hybrid,
                             split: split, protection: protection, packetSize: packetSize)
            ready.signal()
        }
        ready.wait()
    }

    /// Queues `body` for the tick thread (any thread). False, and `body`
    /// never runs, before start() and once stop() was accepted: late hops
    /// (monitor updates, the settings completion) are dropped.
    @discardableResult
    func perform(_ body: @escaping () -> Void) -> Bool {
        loop.perform(body)
    }

    /// Queues `finalizer` as the tick thread's last task (any thread); the
    /// loop then frees the reactor. False, and `finalizer` never runs, before
    /// start() and after an earlier stop().
    @discardableResult
    func stop(_ finalizer: @escaping () -> Void) -> Bool {
        loop.stop(finalizer)
    }

    /// Runs `body` on the tick thread every `seconds` until the loop exits.
    /// Tick thread only.
    func every(_ seconds: Double, _ body: @escaping () -> Void) {
        loop.every(seconds, body)
    }

    /// The loop's step: -1 (no timeout) with no client and until the first
    /// successful connect, as xquic arms no timer before a connection exists
    /// and get_interest's 1 ms floor would spin the loop.
    private func step() -> Int32 {
        guard connected, let c = client else { return -1 }
        mqvpn_client_tick(c)
        var interest = mqvpn_interest_t()
        interest.struct_size = UInt32(MemoryLayout<mqvpn_interest_t>.size)
        mqvpn_client_get_interest(c, &interest)
        return interest.next_timer_ms
    }

    /// Stops the session (tick thread) but keeps `client` alive:
    /// binder.stop() runs after this, and its path releases must still reach
    /// the library (on_platform_path_released); disconnect's synchronous
    /// CONNECTION_CLOSE goes out through the paths' transports, still
    /// attached (sockets open) at this point. Reconnects are suppressed from
    /// here on.
    func disconnect() {
        if let c = client { mqvpn_client_disconnect(c) }
    }

    /// Final teardown (tick thread). client goes nil first so a callback the
    /// destroy fires sees the guard, not a freed pointer. The reactor
    /// destroys the client (harvesting the paths' counters), then forgets
    /// its paths and the utun descriptor, which stays open (borrowed).
    func destroy() {
        let c = client
        client = nil
        mqvpn_mobile_reactor_client_destroy(reactor, c)
    }

    private func setupClient(_ server: ServerSettings, reorder: ReorderSettings, hybrid: HybridSettings,
                             split: SplitSettings, protection: ProtectionSettings,
                             packetSize: PacketSizeSettings) {
        let cfg = mqvpn_config_new()
        mqvpn_config_set_server(cfg, server.host, Int32(server.port))
        // "" = unset: the core then uses server.host for SNI / cert verify,
        // matching the desktop client.conf ServerName default.
        if !server.serverName.isEmpty {
            mqvpn_config_set_tls_server_name(cfg, server.serverName)
        }
        mqvpn_config_set_clock(cfg, mqvpn_ios_clock_us, nil)
        // Always installed; insecure precedence is the core's (D3): with
        // insecure=1 the core never consults the verifier and logs one WARN
        // at client creation — expected on self-signed test-server runs.
        mqvpn_config_set_cert_verifier(cfg, mqvpnCertVerify, nil)
        if !server.authKey.isEmpty { mqvpn_config_set_auth_key(cfg, server.authKey) }
        if server.insecure { mqvpn_config_set_insecure(cfg, 1) }
        // A pin the core rejects (or one that cannot be combined with insecure) must not
        // silently become "no pin": fail the start. Never call the setter with "" (it clears).
        var pinOK = true
        switch server.pinUse {
        case .none: break
        case .refuse: pinOK = false
        case .use(let pin): pinOK = mqvpn_config_set_server_pin(cfg, pin) == Int32(MQVPN_OK.rawValue)
        }
        if !pinOK {
            log.error("[engine] server pin refused")
            mqvpn_config_free(cfg)
            startFailed = true
            onStartFailed?(Int32(MQVPN_ERR_INVALID_ARG.rawValue))
            return
        }
        // Add rules FIRST, enable ONLY if >=1 landed. Never hand the core
        // mode-ON-with-zero-rules (it reorders ALL UDP under a global default,
        // ignoring the profile).
        let plan = reorder.planReorder()
        var results: [Bool] = []
        for r in plan.rules {
            let prof: mqvpn_reorder_profile_t =
                (r.profile == ReorderSettings.profileFiberLTE) ? MQVPN_RPROF_FIBER_LTE
                                                               : MQVPN_RPROF_CELLULAR_BOND
            let rc = mqvpn_config_add_reorder_rule(cfg, UInt8(r.proto), UInt16(r.port), prof)
            results.append(rc == 0)
            if rc != 0 { log.error("[reorder] add rule port=\(r.port) rc=\(rc)") }
        }
        let decision = ReorderSettings.reorderEnableDecision(ruleResults: results)
        if decision.enable {
            _ = mqvpn_config_set_reorder_enabled(cfg, MQVPN_REORDER_ON)
            reorderConfigured = true
        }
        log.notice("[reorder] applied rules=\(decision.added)/\(plan.rules.count) configured=\(self.reorderConfigured)")
        // Hybrid: mode/limits/rate first, enable LAST only if all landed
        // (fail-closed — set_hybrid_enabled has no rollback for later
        // failures; mirrors the reorder rules-first pattern above).
        var hybridOK = false
        if hybrid.enabled {
            let iosTcpMaxFlows: UInt32 = 64      // couples with iOS-profile MEMP_NUM_TCP_PCB=128
            let iosIdleTimeoutSec: UInt32 = 300  // library default, stated explicitly
            let iosRecvRateLimit: UInt64 = 125_000_000  // 1 Gbps for the connection, about 250 Mbit/s per hybrid TCP flow
            let rcs = [
                mqvpn_config_set_hybrid_tcp_mode(cfg, Int32(hybrid.tcpMode)),
                mqvpn_config_set_hybrid_limits(cfg, iosTcpMaxFlows, iosIdleTimeoutSec),
                mqvpn_config_set_recv_rate_limit(cfg, iosRecvRateLimit),
            ]
            if rcs.allSatisfy({ $0 == 0 }) {
                hybridOK = (mqvpn_config_set_hybrid_enabled(cfg, 1) == 0)
            }
            if !hybridOK {
                // Array interpolation is os.Logger-private by default — force
                // public or the one log needed on failure reads "<private>".
                log.error("[hybrid] setter failed rcs=\(rcs.map(String.init).joined(separator: ","), privacy: .public) — starting with hybrid OFF")
            }
        }
        hybridConfigured = hybridOK
        log.notice("[hybrid] applied enabled=\(hybrid.enabled) mode=\(hybrid.tcpMode) configured=\(hybridOK)")
        // Split: a nil scheduler is the legacy config (no scheduler / cc call,
        // library defaults). Redundant fails closed on a malformed port list.
        requestedScheduler = split.scheduler?.rawValue
        var redundantActive = false
        if split.redundantEnabled {
            if split.redundantPortsMalformed {
                log.warning("[split] redundant ports invalid — redundant disabled")
            } else {
                let rc = split.redundantPorts.withUnsafeBufferPointer {
                    mqvpn_config_set_redundant(cfg, 1, $0.baseAddress, $0.count)
                }
                redundantActive = (rc == 0)
                if rc != 0 { log.error("[split] set_redundant rc=\(rc)") }
            }
        }
        if let sched = split.scheduler {
            mqvpn_config_set_scheduler(cfg, mqvpn_scheduler_t(rawValue: UInt32(sched.rawValue)))
            mqvpn_config_set_request_server_scheduler(cfg, 1)
        }
        if split.scheduler != nil || redundantActive {
            mqvpn_config_set_cc(cfg, redundantActive ? MQVPN_CC_BBR : MQVPN_CC_BBR2)
        }
        // Paired with the coordinator's reconnectEnabled: the core must never
        // arm a reconnect the coordinator would cancel.
        mqvpn_config_set_reconnect(cfg, protection.reconnects ? 1 : 0, 5)
        mqvpn_config_set_pmtud(cfg, packetSize.pmtud ? 1 : 0)
        log.notice("[split] applied scheduler=\(split.scheduler.map { String($0.rawValue) } ?? "legacy", privacy: .public) redundant=\(redundantActive) reconnect=\(protection.reconnects)")
        var cbs = mqvpn_client_callbacks_t()
        cbs.abi_version = UInt32(MQVPN_CALLBACKS_ABI_VERSION)
        cbs.struct_size = UInt32(MemoryLayout<mqvpn_client_callbacks_t>.size)
        // Per packet, on the tick thread: straight to the utun, no copy.
        cbs.tun_output = { pkt, len, ctx in
            let engine = Unmanaged<MqvpnEngine>.fromOpaque(ctx!).takeUnretainedValue()
            mqvpn_mobile_reactor_tun_write(engine.reactor, pkt, len)
        }
        cbs.tunnel_config_ready = { info, ctx in
            let engine = Unmanaged<MqvpnEngine>.fromOpaque(ctx!).takeUnretainedValue()
            engine.latchTunnelInfo(info!.pointee)
            engine.onTunnelConfig?(info!.pointee)
        }
        cbs.tunnel_closed = { reason, ctx in
            let engine = Unmanaged<MqvpnEngine>.fromOpaque(ctx!).takeUnretainedValue()
            engine.onTunnelClosed?(reason.rawValue)
        }
        // Per-client lines take the global sink's level mapping (error /
        // warning / notice) and its NULL-safe msg handling.
        cbs.log = mqvpnLogSink
        let ctx = Unmanaged.passUnretained(self).toOpaque()
        client = mqvpn_client_new(cfg, &cbs, ctx)
        mqvpn_config_free(cfg)
        guard client != nil else {
            log.error("[engine] mqvpn_client_new failed")
            startFailed = true
            onStartFailed?(Int32(MQVPN_ERR_ENGINE.rawValue))
            return
        }
        // NOTE: no connect here. The core sends handshake packets through
        // the first path's transport, and xquic needs the resolved peer
        // address set before connect — so connection start is deferred until
        // the first path is registered (connectIfNeeded, same ordering as
        // the Android runtime: addPath -> setServerAddr -> connect).
    }

    /// v6 and server-scheduler fields were appended later: read them only when
    /// the library's struct_size covers them.
    private static func covers<T>(_ info: mqvpn_tunnel_info_t,
                                  _ kp: KeyPath<mqvpn_tunnel_info_t, T>) -> Bool {
        guard let off = MemoryLayout<mqvpn_tunnel_info_t>.offset(of: kp) else { return false }
        return Int(info.struct_size) >= off + MemoryLayout<T>.size
    }

    /// The assigned IPv6 address and TUN prefix; nil when none was assigned or
    /// the library's struct predates the fields. The one reader of the v6 fields.
    static func assignedV6(_ info: mqvpn_tunnel_info_t) -> (ip: String, prefix: UInt8)? {
        guard covers(info, \.has_v6), info.has_v6 != 0 else { return nil }
        let ip = ip6String(info.assigned_ip6)
        return ip.isEmpty ? nil : (ip, info.assigned_prefix6)
    }

    /// Tick thread (tunnel_config_ready).
    private func latchTunnelInfo(_ info: mqvpn_tunnel_info_t) {
        let v6 = Self.assignedV6(info)
        let hasSched = Self.covers(info, \.server_scheduler) && info.has_server_scheduler != 0
        tunnelInfo = TunnelInfoSnapshot(
            assignedIp: Self.ip4String(info.assigned_ip), assignedIp6: v6?.ip,
            mtu: Int32(info.mtu),
            serverScheduler: hasSched ? Int32(info.server_scheduler) : nil,
            requestedScheduler: requestedScheduler)
    }

    static func ip4String(_ b: (UInt8, UInt8, UInt8, UInt8)) -> String {
        "\(b.0).\(b.1).\(b.2).\(b.3)"
    }

    static func ip6String<T>(_ addr: T) -> String {
        var buf = [CChar](repeating: 0, count: Int(INET6_ADDRSTRLEN))
        return withUnsafeBytes(of: addr) { raw in
            inet_ntop(AF_INET6, raw.baseAddress, &buf, socklen_t(buf.count)) == nil
                ? "" : String(cString: buf)
        }
    }

    /// Called by PathBinder after the FIRST successful addPath
    /// (tick thread). Sets the resolved server address and connects, once.
    func connectIfNeeded() {
        guard !connected, !startFailed, let c = client else { return }
        var sa = serverAddr.storage
        let rc = withUnsafePointer(to: &sa) {
            $0.withMemoryRebound(to: sockaddr.self, capacity: 1) {
                mqvpn_client_set_server_addr(c, $0, serverAddr.len)
            }
        }
        func fail(_ what: String) {
            log.error("\(what)"); startFailed = true
            onStartFailed?(Int32(MQVPN_ERR_ENGINE.rawValue))
        }
        if rc != 0 { fail("set_server_addr rc=\(rc)"); return }
        if mqvpn_client_connect(c) != 0 { fail("connect failed"); return }
        connected = true
    }

    /// Called by the provider after NE tunnel settings are applied (tick
    /// thread). Makes the utun descriptor the client's TUN, which also drives
    /// TUNNEL_READY -> ESTABLISHED. A refusal is reported from a new task, so
    /// the action batch that called this finishes first.
    func tunActive() {
        guard let c = client else { return }
        let rc = mqvpn_mobile_reactor_set_tun(reactor, c, tunFd)
        guard rc != Int32(MQVPN_OK.rawValue) else { return }
        log.error("[engine] set_tun rc=\(rc)")
        perform { [weak self] in self?.onStartFailed?(rc) }
    }

    // All methods below assume the caller already hopped to the tick thread.
    /// Registers a path on its (borrowed) fd: the reactor wraps it in the
    /// bundled POSIX bind, watches it and hands it to the library. Returns
    /// the handle and the synchronous activation outcome — a valid handle
    /// with a failed outcome is what the failover-flap gate observes; the
    /// path is kept either way. On a refused registration (handle < 0) the
    /// caller still owns the fd.
    func addPath(fd: Int32, iface: String, flags: UInt32)
        -> (handle: mqvpn_path_handle_t, outcome: mqvpn_add_path_outcome_t) {
        var outcome = MQVPN_ADD_PATH_OK
        guard let c = client else { return (-1, outcome) }  // post-shutdown hop
        let h = iface.withCString {
            mqvpn_mobile_reactor_add_path(reactor, c, fd, $0, 0, 0, flags, &outcome)
        }
        return (h, outcome)
    }
    func removePath(_ handle: mqvpn_path_handle_t) {
        guard let c = client else { return }
        mqvpn_mobile_reactor_remove_path(reactor, c, handle)
    }
    /// The platform closed the path's socket: report it (the reactor logs
    /// its counters and any refusal). POISONED: the library does not know a
    /// handle we hold, ledger corruption; the provider is asked to stop the
    /// tunnel.
    func pathReleased(_ handle: mqvpn_path_handle_t) {
        guard let c = client else { return }
        if mqvpn_mobile_reactor_path_released(reactor, c, handle) == MQVPN_REACTOR_POISONED {
            assertionFailure("path ledger corruption")
            onLedgerCorruption?()
        }
    }
    /// Injected by PacketTunnelProvider: ends the session on ledger corruption.
    var onLedgerCorruption: (() -> Void)?

    // Snapshot accessors for GateMetrics (tick thread only).
    func state() -> mqvpn_client_state_t {
        guard let c = client else { return MQVPN_STATE_CLOSED }
        return mqvpn_client_get_state(c)
    }
    func paths() -> [mqvpn_path_info_t] {
        guard let c = client else { return [] }
        var out = [mqvpn_path_info_t](repeating: mqvpn_path_info_t(),
                                      count: Int(MQVPN_MAX_PATHS))
        // The library takes the array stride from out[0].struct_size.
        out[0].struct_size = UInt32(MemoryLayout<mqvpn_path_info_t>.stride)
        var n: Int32 = 0
        // &out is Swift's inout-array-to-pointer bridging (valid for the
        // duration of the call) — matches the C signature exactly.
        mqvpn_client_get_paths(c, &out, Int32(out.count), &n)
        return Array(out.prefix(Int(n)))
    }

    /// Tick-thread only. nil when the client is gone or the call fails.
    func stats() -> StatsSnapshot? {
        guard let c = client else { return nil }
        var st = mqvpn_stats_t()
        st.struct_size = UInt32(MemoryLayout<mqvpn_stats_t>.size)
        guard mqvpn_client_get_stats(c, &st) == 0 else { return nil }
        return StatsSnapshot(bytesTx: st.bytes_tx, bytesRx: st.bytes_rx,
                             dgramSent: st.dgram_sent, dgramLost: st.dgram_lost,
                             srttMs: Double(st.srtt_ms))
    }

    /// Tick-thread only. nil when the ABI layout check failed (never misread)
    /// or the client is gone; else the current counters (get_reorder_stats
    /// always succeeds, zero-filled if RX absent).
    func reorderStats() -> ReorderStatsSnapshot? {
        guard !reorderStatsUnavailable, let c = client else { return nil }
        var st = mqvpn_reorder_stats_t()
        guard mqvpn_client_get_reorder_stats(c, &st) == 0 else { return nil }
        return ReorderStatsSnapshot(
            delivered: st.delivered_count, gapCount: st.gap_count,
            gapFilled: st.gap_filled_count, gapTimeout: st.gap_timeout_count,
            ackDemote: st.ack_demote_count,
            residenceBuckets: (0..<Int32(MQVPN_REORDER_LAT_BUCKETS)).map {
                mqvpn_shim_reorder_bucket(&st, $0)
            })
    }

    /// Tick-thread only. Both nil while not known (no tunnel, or the client
    /// is gone).
    func negotiated() -> (reorder: Negotiation?, hybrid: Negotiation?) {
        guard let c = client else { return (nil, nil) }
        var n = mqvpn_negotiated_t()
        guard mqvpn_client_get_negotiated(c, &n) == 0, n.valid != 0 else { return (nil, nil) }
        return (Negotiation(rawValue: Int32(n.reorder.rawValue)),
                Negotiation(rawValue: Int32(n.hybrid.rawValue)))
    }
}

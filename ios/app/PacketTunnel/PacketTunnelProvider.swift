// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2026 mp0rta and mqvpn contributors

import NetworkExtension

class PacketTunnelProvider: NEPacketTunnelProvider {
    private typealias Coordinator = TunnelSessionCoordinator<mqvpn_tunnel_info_t>

    // Inputs enter the coordinator under `lock`; returned actions run outside
    // it. The same lock covers `published` and the continuation, so the
    // terminal check and the registration are one critical section.
    private let lock = NSLock()
    // Rebuilt in startTunnel once ProtectionSettings are parsed (before the
    // continuation is registered, so nothing can have used the default).
    private var coordinator = Coordinator()
    private var published = false
    private var startContinuation: CheckedContinuation<Void, Error>?

    // Session objects. Created as locals in startTunnel (D6 rule 4) and
    // published under `lock` only after engine.start() returned with the
    // coordinator still non-terminal (binder.start() follows the publish,
    // on the tick thread). Published once and never nil-ed again:
    // handleAppMessage reads `snapshot` (under the lock) from an arbitrary NE
    // thread, and a reader before the publish just sees nil ("no data").
    private var engine: MqvpnEngine?
    private var binder: PathBinder?
    private var metrics: GateMetrics?
    private var snapshot: SnapshotCache?
    private var defaultPathObservation: NSKeyValueObservation?

    // Both written once before the continuation closure runs; read by every
    // applySettings (reconnects included). Independent of the publish gate.
    private var resolvedIP = ""
    private var dns = TunnelDNSSettings()

    override func startTunnel(options: [String: NSObject]?) async throws {
        let proto = self.protocolConfiguration as? NETunnelProviderProtocol
        let providerConfig = proto?.providerConfiguration
        let authKey: String
        do {
            authKey = try PSKStore.load(proto?.passwordReference)
        } catch {
            throw NSError(domain: "org.mqvpn.app", code: 12,
                          userInfo: [NSLocalizedDescriptionKey: "access key unavailable — unlock the device and retry"])
        }
        guard let server = ServerSettings(providerConfiguration: providerConfig,
                                          authKey: authKey) else {
            throw NSError(domain: "org.mqvpn.app", code: 10,
                          userInfo: [NSLocalizedDescriptionKey: "server not configured"])
        }
        let reorder = ReorderSettings(providerConfiguration: providerConfig) ?? .disabled
        let hybrid = HybridSettings(providerConfiguration: providerConfig) ?? .disabled
        let split = SplitSettings(providerConfiguration: providerConfig)
        let protection = ProtectionSettings(providerConfiguration: providerConfig)
        let packetSize = PacketSizeSettings(providerConfiguration: providerConfig)
        let policy = PathPolicy(providerConfiguration: providerConfig)
        guard policy.anyEnabled else {
            throw NSError(domain: "org.mqvpn.app", code: 13,
                          userInfo: [NSLocalizedDescriptionKey: "no connection types enabled"])
        }
        guard let resolved = await Task.detached(priority: .userInitiated, operation: {
            resolveServer(server.host, server.port)
        }).value, let resolvedIP = resolved.ipString else {
            throw NSError(domain: "org.mqvpn.app", code: 11,
                          userInfo: [NSLocalizedDescriptionKey: "server unresolved: \(server.host)"])
        }
        self.resolvedIP = resolvedIP
        self.dns = TunnelDNSSettings(providerConfiguration: providerConfig)
        // Before the first lookup, so the C lines reach os_log.
        MqvpnEngine.installLogSink()
        // The utun descriptor, borrowed: the Network Extension owns it and
        // keeps it open for the session; nothing here closes it.
        var foundFd: Int32 = -1
        for attempt in 0..<5 {
            if attempt > 0 { try? await Task.sleep(nanoseconds: 100_000_000) }
            foundFd = mqvpn_mobile_utun_fd()
            if foundFd >= 0 { break }
        }
        guard foundFd >= 0 else {
            throw NSError(domain: "org.mqvpn.app", code: 14,
                          userInfo: [NSLocalizedDescriptionKey: "TUN device not found"])
        }
        let tunFd = foundFd
        return try await withCheckedThrowingContinuation { cont in
            // (1) Terminal check + continuation registration in one critical
            // section: an earlier stopRequested is seen here; a later one
            // resumes the continuation through failStart(.cancelled).
            lock.lock()
            if coordinator.phase == .terminal {
                lock.unlock()
                cont.resume(throwing: CancellationError())
                return
            }
            coordinator = Coordinator(reconnectEnabled: protection.reconnects,
                                      holdOnFailure: protection.killSwitch)
            startContinuation = cont
            lock.unlock()

            // (2) Locals, not properties, until the publish in (3). The engine
            // comes first: when it cannot be made, nothing else exists to fold.
            guard let engine = MqvpnEngine() else {
                feed(.startFailed(code: Int32(MQVPN_ERR_ENGINE.rawValue)), engine: nil,
                     metrics: nil, snapshot: nil)
                return
            }
            let binder = PathBinder(engine: engine, policy: policy, usesBackupPaths: split.usesBackupPaths)
            let metrics = GateMetrics(engine: engine, binder: binder)
            let snapshot = SnapshotCache(engine: engine, binder: binder)

            engine.onTunnelConfig = { [weak self] info in
                self?.feed(.configReady(info), engine: engine,
                           metrics: metrics, snapshot: snapshot)
            }
            engine.onTunnelClosed = { [weak self] reason in
                self?.feed(.closed(reason: reason), engine: engine,
                           metrics: metrics, snapshot: snapshot)
            }
            engine.onStartFailed = { [weak self] code in
                self?.feed(.startFailed(code: code), engine: engine,
                           metrics: metrics, snapshot: snapshot)
            }
            // Path ledger corruption (the library does not know a handle we
            // hold): the session ends like an engine-side close.
            engine.onLedgerCorruption = { [weak self] in
                self?.feed(.closed(reason: Int32(MQVPN_ERR_ENGINE.rawValue)), engine: engine,
                           metrics: metrics, snapshot: snapshot)
            }
            // A second path trigger: NWPathMonitor updates can arrive minutes
            // late inside the provider. The binder probes fresh state itself.
            let observation = observe(\.defaultPath) { [weak self] _, _ in
                guard self != nil else { return }
                engine.perform { binder.reconcile() }
            }
            engine.start(server: server, reorder: reorder, hybrid: hybrid,
                         split: split, protection: protection, packetSize: packetSize,
                         serverAddr: resolved, tunFd: tunFd)

            // (3) Publish, or fold the locals if a stop or failure already
            // turned the coordinator terminal (every exit from .starting
            // emits failStart, so the continuation is resolved either way).
            // The fold is the tick thread's last task and best-effort: no STOP
            // markers, no waiting. The binder never started, so nothing
            // connected.
            lock.lock()
            if coordinator.phase == .terminal {
                lock.unlock()
                engine.stop {
                    TeardownSequence.run(
                        detach: {
                            engine.onTunnelClosed = nil
                            engine.onTunnelConfig = nil
                            engine.onStartFailed = nil
                            engine.onLedgerCorruption = nil
                            observation.invalidate()
                        },
                        disconnect: { engine.disconnect() },
                        resolveStart: {},
                        stopPaths: { binder.stop() },
                        destroy: { engine.destroy() },
                        complete: {})
                }
                return
            }
            self.engine = engine
            self.binder = binder
            self.metrics = metrics
            self.snapshot = snapshot
            self.defaultPathObservation = observation
            published = true
            // Only binder.start() arms the path triggers, so nothing connects
            // before publication. Tick thread: it alone touches the monitors.
            engine.perform { binder.start() }
            lock.unlock()
        }
    }

    /// Input under the lock, actions outside it. The session objects are
    /// parameters so pre-publish closures never read the nil properties.
    private func feed(_ input: Coordinator.Input, engine: MqvpnEngine?,
                      metrics: GateMetrics?, snapshot: SnapshotCache?) {
        lock.lock()
        let actions = coordinator.handle(input)
        lock.unlock()
        for action in actions {
            run(action, engine: engine, metrics: metrics, snapshot: snapshot)
        }
    }

    /// Actions run on the thread that fed the input; the ones that touch the
    /// engine come only from settingsApplied, which hops to the tick thread
    /// first.
    private func run(_ action: Coordinator.Action, engine: MqvpnEngine?,
                     metrics: GateMetrics?, snapshot: SnapshotCache?) {
        switch action {
        case .applySettings(let info):
            // tunnelRemoteAddress must be an IP literal (NE rejects
            // hostnames); the engine/TLS side still gets server.host/SNI.
            guard let settings = Self.makeSettings(from: info, server: resolvedIP,
                                                   dns: dns) else {
                // Server-supplied prefix out of range: fail like a rejected
                // apply (start fails / tunnel cancels), on the same hop.
                let err = NSError(domain: "org.mqvpn.app", code: 14,
                                  userInfo: [NSLocalizedDescriptionKey:
                                             "invalid tunnel address prefix"])
                engine?.perform { [weak self] in
                    self?.feed(.settingsApplied(err), engine: engine,
                               metrics: metrics, snapshot: snapshot)
                }
                return
            }
            setTunnelNetworkSettings(settings) { [weak self] err in
                engine?.perform {
                    self?.feed(.settingsApplied(err), engine: engine,
                               metrics: metrics, snapshot: snapshot)
                }
            }
        case .tunActive:
            engine?.tunActive()   // attaches the utun + drives state 3->4
        case .resumeStart:
            // Tick thread. Only this action arms the collectors, so
            // exitReasserting cannot arm them twice.
            takeContinuation()?.resume()
            #if DEBUG
            metrics?.start()      // 10s cadence os_log dumps for the device gates
            #endif
            snapshot?.start()     // 1s cadence app-facing cache
        case .failStart(let failure):
            takeContinuation()?.resume(throwing: Self.error(from: failure))
        case .enterReasserting:
            reasserting = true
        case .exitReasserting:
            reasserting = false
        case .cancelTunnel(let failure):
            cancelTunnelWithError(Self.error(from: failure))
        }
    }

    /// Resume-once: the continuation leaves under the same lock the
    /// coordinator runs under, so failStart/resumeStart can never both get
    /// it. nil (already taken, or stop resolved it via (1)) is a no-op.
    private func takeContinuation() -> CheckedContinuation<Void, Error>? {
        lock.lock()
        defer { lock.unlock() }
        let c = startContinuation
        startContinuation = nil
        return c
    }

    private static func error(from failure: StartFailure) -> Error {
        switch failure {
        case .core(let code):
            // -4 == MQVPN_ERR_TLS: name it on the dashboard's failure line.
            let msg = code == -4 ? "TLS certificate rejected" : "tunnel closed"
            return NSError(domain: "org.mqvpn.app", code: Int(code),
                           userInfo: [NSLocalizedDescriptionKey: msg])
        case .local(let code):
            return NSError(domain: "org.mqvpn.app", code: Int(code),
                           userInfo: [NSLocalizedDescriptionKey: "engine start failed"])
        case .settings(let err):
            return err
        case .cancelled:
            return CancellationError()
        }
    }

    static func makeSettings(from info: mqvpn_tunnel_info_t,
                             server: String,
                             dns: TunnelDNSSettings) -> NEPacketTunnelNetworkSettings? {
        guard let mask = Self.prefixToMask(info.assigned_prefix) else { return nil }
        let s = NEPacketTunnelNetworkSettings(tunnelRemoteAddress: server)
        let v4 = NEIPv4Settings(
            addresses: [MqvpnEngine.ip4String(info.assigned_ip)],
            subnetMasks: [mask])
        v4.includedRoutes = [NEIPv4Route.default()]
        s.ipv4Settings = v4
        s.mtu = NSNumber(value: info.mtu)
        // The tunnel carries no DNS servers, so the app supplies them. Without
        // dnsSettings queries go to the Wi-Fi LAN resolver through the tunnel,
        // where that private address is unreachable, and every app looks offline.
        s.dnsSettings = NEDNSSettings(servers: dns.effective)
        // Always claim the v6 default route so no v6 traffic bypasses the
        // tunnel. Unassigned: placeholder ULA — a blackhole (the core drops
        // v6 TUN ingress when no v6 address was assigned).
        let v6 = MqvpnEngine.assignedV6(info)
        let v6s = NEIPv6Settings(addresses: [v6?.ip ?? "fd76:7670:6e00::2"],
                                 networkPrefixLengths: [NSNumber(value: v6?.prefix ?? 64)])
        v6s.includedRoutes = [NEIPv6Route.default()]
        s.ipv6Settings = v6s
        return s
    }

    /// nil for prefix > 32: the value comes from the server, and
    /// `32 - prefix` would trap on UInt32 underflow.
    static func prefixToMask(_ prefix: UInt8) -> String? {
        guard prefix <= 32 else { return nil }
        let m: UInt32 = prefix == 0 ? 0 : ~UInt32(0) << (32 - UInt32(prefix))
        return "\((m >> 24) & 255).\((m >> 16) & 255).\((m >> 8) & 255).\(m & 255)"
    }

    /// Any message returns the latest cached snapshot. Runs on any NE thread,
    /// so it must not touch the engine (tick-thread confined); it reads only
    /// the lock-guarded cache. nil (no cache, encode failure) shows as "no data".
    override func handleAppMessage(_ messageData: Data,
                                   completionHandler: ((Data?) -> Void)?) {
        // `snapshot` is published under `lock` (startTunnel step 3): read the
        // reference under the same lock — an unsynchronized read racing that
        // write is a Swift data race. The cache's own read() locks itself.
        lock.lock()
        let cache = snapshot
        lock.unlock()
        completionHandler?(cache?.read(request: SnapshotRequest.decode(messageData)))
    }

    override func stopTunnel(with reason: NEProviderStopReason) async {
        log.notice("GATE| STOP_BEGIN")
        lock.lock()
        guard published else {
            // Pre-publish stop: startTunnel's (3) folds its locals on seeing
            // the terminal phase; a registered continuation is resolved via
            // failStart(.cancelled), an unregistered one by (1).
            let actions = coordinator.handle(.stopRequested)
            lock.unlock()
            for action in actions {
                run(action, engine: nil, metrics: nil, snapshot: nil)
            }
            log.notice("GATE| STOP_FINISHED")
            return
        }
        lock.unlock()
        guard let engine, let binder else { return }   // published ⇒ non-nil
        await withCheckedContinuation { cont in
            // A published session's loop has started, and this is its only
            // stop: the system calls stopTunnel once per session.
            engine.stop { [weak self] in
                TeardownSequence.run(
                    detach: {
                        // Callbacks off first: disconnect fires tunnel_closed
                        // synchronously and must not re-enter the adapter.
                        // Downlink packets still go to the utun until destroy.
                        engine.onTunnelClosed = nil
                        engine.onTunnelConfig = nil
                        engine.onStartFailed = nil
                        engine.onLedgerCorruption = nil
                        self?.defaultPathObservation?.invalidate()
                    },
                    disconnect: { engine.disconnect() },
                    resolveStart: {
                        // After CONNECTION_CLOSE went out: resolves a pending
                        // start; after start it is a silent terminal transition.
                        self?.feed(.stopRequested, engine: engine,
                                   metrics: nil, snapshot: nil)
                    },
                    stopPaths: {
                        binder.stop()
                        log.notice("GATE| STOP_DISPATCHED")
                    },
                    destroy: { engine.destroy() },
                    complete: {
                        log.notice("GATE| STOP_FINISHED")
                        cont.resume()
                    })
            }
        }
    }
}

// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2026 mp0rta and mqvpn contributors

import Foundation
import Network

/// Owns the path sockets of one tunnel session. Mobile lifecycle: add +
/// remove only (no drop/reactivate). `slots` and `monitors` are tick-thread
/// confined (`engine.perform{}` or a loop periodic). The reactor reads every
/// datagram; Swift never touches one.
final class PathBinder {
    private struct PathSlot {
        var handle: mqvpn_path_handle_t
        var fd: Int32
        var ifname: String
    }
    private let engine: MqvpnEngine
    private var slots: [NWInterface.InterfaceType: PathSlot] = [:]  // tick-thread confined
    private var monitors: [NWInterface.InterfaceType: NWPathMonitor] = [:]  // tick-thread confined
    private let monitorQueue = DispatchQueue(label: "org.mqvpn.app.pathmon")

    /// Interface types this session may use; an Off type is never probed or
    /// registered. WiFi stays first (primary path ordering, see reconcile).
    private let monitoredTypes: [NWInterface.InterfaceType]
    /// Interface types that join with MQVPN_PATH_FLAG_BACKUP; empty unless
    /// the session uses backup paths (SplitSettings.usesBackupPaths).
    private let backupTypes: Set<NWInterface.InterfaceType>

    init(engine: MqvpnEngine, policy: PathPolicy = PathPolicy(), usesBackupPaths: Bool) {
        self.engine = engine
        monitoredTypes = policy.enabledKinds.map(\.interfaceType)
        backupTypes = usesBackupPaths ? Set(policy.backup.map(\.interfaceType)) : []
    }
    /// True before start() and after stop() (no monitors), so a reconcile()
    /// queued before start() does nothing. The one predicate behind both
    /// guards (reconcile, addPath).
    var isStopped: Bool { monitors.isEmpty }

    /// Tick thread (the provider performs it after publication).
    func start() {
        // One monitor per interface type: a default NWPathMonitor reports only
        // the preferred path. The monitors are triggers, not state: inside an
        // NE provider their deliveries (and currentPath) can stall for minutes
        // (a Wi-Fi-off arrived ~110 s late on device), so reconcile() probes
        // fresh state instead.
        for type in monitoredTypes {
            let m = NWPathMonitor(requiredInterfaceType: type)
            m.pathUpdateHandler = { [weak self] _ in
                guard let self else { return }
                self.engine.perform { self.reconcile() }
            }
            monitors[type] = m
            m.start(queue: monitorQueue)
        }
        // A 1 s poll as well: on device both event channels stayed silent on a
        // Wi-Fi-off (defaultPath unchanged while cellular carried the tunnel).
        // Probes read fresh state, so a lost path is seen within ~1-2 s.
        engine.every(1.0) { [weak self] in self?.reconcile() }
    }

    /// Re-derive add/remove for the monitored types, one probe after another
    /// in order, so the first registration (the QUIC primary path) is Wi-Fi.
    /// Tick thread; triggered by the monitors, the provider's defaultPath KVO
    /// and the 1 s poll. Overlapping triggers are safe: addPath/removePath
    /// ignore repeats.
    func reconcile() {
        guard !isStopped else { return }   // after stop(): no-op
        probeChain(monitoredTypes[...])
    }

    private func probeChain(_ types: ArraySlice<NWInterface.InterfaceType>) {
        guard let first = types.first else { return }
        probe(first) { [weak self] in self?.probeChain(types.dropFirst()) }
    }

    /// One-shot fresh lookup: a new NWPathMonitor gets an initial update with
    /// the current state, even while long-lived monitors stall. That first
    /// delivery is the truth; then the probe is cancelled. `then` runs on the
    /// tick thread after the result was applied, or after the timeout.
    private func probe(_ type: NWInterface.InterfaceType,
                       then: (() -> Void)?) {
        let p = NWPathMonitor(requiredInterfaceType: type)
        var fired = false   // monitorQueue-confined (handler queue)
        p.pathUpdateHandler = { [weak self] path in
            guard !fired else { return }
            fired = true
            p.cancel()
            // Break the wrapper<->handler retain cycle: cancel() alone does
            // not release the stored Swift closure that keeps `p` alive.
            p.pathUpdateHandler = nil
            guard let self else { return }
            let iface = path.availableInterfaces.first { $0.type == type }
            self.engine.perform {   // hop to tick thread
                if path.status == .satisfied, let iface {
                    self.addPath(type: type, iface: iface)
                } else {
                    self.removePath(type: type)
                }
                then?()
            }
        }
        p.start(queue: monitorQueue)
        // Deliveries can stall even for a new monitor: bound the probe; the
        // next trigger re-probes.
        monitorQueue.asyncAfter(deadline: .now() + 3.0) { [weak self] in
            guard !fired else { return }
            fired = true
            p.cancel()
            p.pathUpdateHandler = nil
            if let self, let then { self.engine.perform { then() } }
        }
    }

    /// Socket preparation + registration. Runs on the tick thread.
    private func addPath(type: NWInterface.InterfaceType, iface: NWInterface) {
        // isStopped: the same predicate as reconcile()'s guard.
        guard !isStopped, slots[type] == nil else { return }   // stopped / already bound
        let fd = socket(AF_INET, SOCK_DGRAM, 0)
        guard fd >= 0 else { log.error("socket() errno=\(errno)"); return }
        // 1. non-blocking (Darwin Swift imports fcntl with 3 args)
        let fl = fcntl(fd, F_GETFL, 0)
        _ = fcntl(fd, F_SETFL, fl | O_NONBLOCK)
        // 2. Pre-set socket buffers: Darwin rejects an oversize request with
        //    ENOBUFS instead of clamping, so if the bind's 7 MiB request fails
        //    (it only warns) this value is what stays.
        var buf: Int32 = 1 << 20
        setsockopt(fd, SOL_SOCKET, SO_SNDBUF, &buf, socklen_t(MemoryLayout<Int32>.size))
        setsockopt(fd, SOL_SOCKET, SO_RCVBUF, &buf, socklen_t(MemoryLayout<Int32>.size))
        // 3. Mandatory interface bind: once the tunnel owns the default route
        //    an unbound socket would route into the tunnel itself.
        var idx = UInt32(iface.index)
        guard setsockopt(fd, IPPROTO_IP, IP_BOUND_IF, &idx,
                         socklen_t(MemoryLayout<UInt32>.size)) == 0 else {
            log.error("IP_BOUND_IF(\(iface.name, privacy: .public)) errno=\(errno)")
            close(fd); return
        }
        // 4. bind(port 0); the reactor reads the local address for the
        //    descriptor
        var any = sockaddr_in()
        any.sin_family = sa_family_t(AF_INET)
        let rc = withUnsafePointer(to: &any) {
            $0.withMemoryRebound(to: sockaddr.self, capacity: 1) {
                bind(fd, $0, socklen_t(MemoryLayout<sockaddr_in>.size))
            }
        }
        guard rc == 0 else { log.error("bind errno=\(errno)"); close(fd); return }
        // Failover: a backup carries traffic only while no other path does.
        let flags: UInt32 = backupTypes.contains(type) ? 1 : 0   // MQVPN_PATH_FLAG_BACKUP
        // 5. register through the reactor, which wraps the fd in the bundled bind
        let (handle, outcome) = engine.addPath(fd: fd, iface: iface.name, flags: flags)
        guard handle >= 0 else {
            // Refused (bind construction failed or no handle; outcome not
            // written). The fd is still ours.
            log.error("add_path failed iface=\(iface.name, privacy: .public) handle=\(handle)")
            close(fd)
            return
        }
        log.notice("add_path outcome=\(outcome.rawValue) iface=\(iface.name, privacy: .public)")
        // First successful path unlocks the connection (server addr + connect).
        engine.connectIfNeeded()
        slots[type] = PathSlot(handle: handle, fd: fd, ifname: iface.name)
        log.notice("path added type=\(String(describing: type), privacy: .public) fd=\(fd) handle=\(handle)")
    }

    /// Orderly removal on the tick thread: remove, close the fd, then report
    /// the release.
    private func removePath(type: NWInterface.InterfaceType) {
        guard let slot = slots.removeValue(forKey: type) else { return }
        engine.removePath(slot.handle)
        close(slot.fd)
        engine.pathReleased(slot.handle)
        log.notice("path removed type=\(String(describing: type), privacy: .public) handle=\(slot.handle)")
    }

    /// Full teardown for stopTunnel (tick thread). Mirrors removePath(type:)
    /// for every live slot, then cancels the monitors.
    func stop() {
        for type in Array(slots.keys) {
            removePath(type: type)
        }
        for (_, m) in monitors { m.cancel() }
        monitors.removeAll()
    }

    /// ifname -> transport of every bound path, for the app snapshot (tick thread).
    func pathKinds() -> [String: TransportKind] {
        var out: [String: TransportKind] = [:]
        for (type, slot) in slots { out[slot.ifname] = TransportKind(interfaceType: type) }
        return out
    }

    /// Current (ifname, fd) per live slot, for GateMetrics' getsockopt
    /// snapshot. Tick-thread only, like all other `slots` access.
    func currentFds() -> [(String, Int32)] {
        slots.values.map { ($0.ifname, $0.fd) }
    }
}

// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2026 mp0rta and mqvpn contributors

import Foundation
import Network

/// Owns path sockets and their lifecycle. One instance per tunnel session.
/// Mobile path model: add + remove only (no drop/reactivate — those are the
/// desktop lifecycle). `slots` and `monitors` are confined to the tick
/// thread: every mutation AND read happens on it (inside `engine.perform{}`
/// or a loop periodic). Every datagram is read by the reactor on the tick
/// thread, inside its wait; Swift never touches one.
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
    /// True before start() and after stop(), when there are no monitors: a
    /// reconcile() the provider's defaultPath KVO queued before start() does
    /// nothing. After the teardown nothing runs (it is the loop's last task
    /// and later hops are refused). One predicate for both guards so adding
    /// an interface type cannot desynchronize them (D8).
    var isStopped: Bool { monitors.isEmpty }

    /// Tick thread (the provider performs it after publication).
    func start() {
        // One monitor per interface type: a single default NWPathMonitor only
        // reports the preferred path, so WiFi+cellular can never be held
        // simultaneously with it.
        //
        // The persistent monitors are TRIGGERS, not state sources. Their
        // update deliveries have been observed to stall for minutes inside
        // an NE provider (a WiFi-off unsatisfied arrived ~110 s late on
        // device), and a stalled monitor's currentPath is equally stale —
        // it only advances when a delivery lands. So every trigger funnels
        // into reconcile(), which probes FRESH state instead of trusting
        // the delivered snapshot.
        for type in monitoredTypes {
            let m = NWPathMonitor(requiredInterfaceType: type)
            m.pathUpdateHandler = { [weak self] _ in
                guard let self else { return }
                self.engine.perform { self.reconcile() }
            }
            monitors[type] = m
            m.start(queue: monitorQueue)
        }
        // Poll as the third trigger channel. Device measurement showed BOTH
        // event channels silent on a WiFi-off (monitor delivery stalled;
        // defaultPath unchanged because the tunnel stayed up via cellular),
        // leaving the dead path to server-side timeout. Probes read fresh
        // daemon state, so a 1 s cadence bounds off-detection at ~1-2 s
        // regardless of delivery stalls. A loop periodic, like the metrics
        // collector.
        engine.every(1.0) { [weak self] in self?.reconcile() }
    }

    /// Re-derive add/remove state for the monitored interface types, WiFi
    /// strictly before cellular: probes resolve asynchronously, so the
    /// cellular probe only starts after the WiFi result was applied. This
    /// keeps the first registration (and therefore the QUIC primary path)
    /// deterministically on WiFi at session start. Called on the tick
    /// thread from three trigger channels: persistent monitor deliveries,
    /// the provider's NEProvider.defaultPath KVO, and the 1 s poll.
    /// Overlapping triggers are safe: results funnel into
    /// addPath/removePath, whose guards make repeats no-ops.
    func reconcile() {
        guard !isStopped else { return }   // after stop(): no-op
        probeChain(monitoredTypes[...])
    }

    private func probeChain(_ types: ArraySlice<NWInterface.InterfaceType>) {
        guard let first = types.first else { return }
        probe(first) { [weak self] in self?.probeChain(types.dropFirst()) }
    }

    /// One-shot fresh path lookup. A NEW NWPathMonitor registration always
    /// receives an initial update reflecting current daemon state on start,
    /// independent of any stalled long-lived monitor — that first delivery
    /// is taken as the truth, then the probe is cancelled. The probe object
    /// is kept alive by its own handler's capture until it fires.
    /// `then` runs on the tick thread after the result (or timeout) was
    /// applied.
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
        // The initial delivery is documented behavior but this file exists
        // because path-daemon deliveries can stall inside an NE provider —
        // bound the probe's lifetime; the next trigger simply re-probes.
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
        // 2. Pre-set socket buffers. Darwin REJECTS oversize SO_SNDBUF/RCVBUF
        //    with ENOBUFS and keeps the previous value (no clamping like
        //    Linux); the bind later requests 7 MiB (socket_buf_bytes = 0) and
        //    only logs a WARN on refusal, so this pre-set is what actually
        //    survives if that request fails.
        var buf: Int32 = 1 << 20
        setsockopt(fd, SOL_SOCKET, SO_SNDBUF, &buf, socklen_t(MemoryLayout<Int32>.size))
        setsockopt(fd, SOL_SOCKET, SO_RCVBUF, &buf, socklen_t(MemoryLayout<Int32>.size))
        // 3. MANDATORY interface bind. Once the tunnel installs the default
        //    route, an unbound provider socket would route into the tunnel
        //    itself (self-capture) — binding is an invariant, not an option.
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
        // 5. register with the engine (we are on the tick thread already):
        //    the reactor wraps the fd in the bundled bind, watches it and
        //    hands it to the library
        let (handle, outcome) = engine.addPath(fd: fd, iface: iface.name, flags: flags)
        guard handle >= 0 else {
            // Registration refused (bind construction failed or no handle
            // slot; outcome is NOT written). Surface it — this is exactly
            // what the failover-flap gate measures — and release the fd,
            // which is still ours (no ctx holds it any more).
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

    /// Failover teardown. Runs on the tick thread.
    /// Order: orderly engine removal first, then close the fd, then report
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

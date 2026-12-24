// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2026 mp0rta and mqvpn contributors

import Foundation

/// One sparse, info-level event derived from a snapshot diff. The event is
/// STRUCTURED (raw enum values, not display strings): naming/coloring is the
/// view's job, which keeps this model free of any View dependency and lets the
/// diff logic be exercised in isolation.
struct LogEvent: Identifiable {
    let id = UUID()
    let time: Date
    let kind: Kind

    enum Kind {
        case coreState(Int32)                              // (c) tunnel/core state
        case pathAdded(name: String, status: Int32)        // (a) path appeared
        case pathRemoved(name: String)                     // (a) path disappeared
        case pathStatus(name: String, from: Int32, to: Int32)  // (b) status change
        case error(String)                                 // surfaced connect/disconnect error
    }
}

/// Diffs consecutive `TunnelSnapshot`s into the events the dashboard shows
/// (path add/remove, path status, core state) and keeps a newest-first ring
/// buffer. Byte counters are not events. `ingest` takes the clock for tests.
final class EventLog: ObservableObject {
    @Published private(set) var events: [LogEvent] = []
    private let capacity = 20
    private var prevPaths: [String: Int32] = [:]   // name -> status raw
    private var prevState: String?

    func ingest(_ snap: TunnelSnapshot, now: Date = Date()) {
        // (c) core state change
        let label = clientStateName(snap.clientState)   // Android class names: 1->2->3 is one line
        if prevState != label {
            append(LogEvent(time: now, kind: .coreState(snap.clientState)))
            prevState = label
        }
        // Diff live paths only: after a reconnect the core can briefly list a
        // stale CLOSED slot next to the live path of the same interface, which,
        // keyed by name, would log active<->closed churn every tick. A path
        // leaving the live set is logged as a removal.
        let live = snap.paths.filter { $0.status != CorePathStatus.closed.rawValue }
        var cur: [String: Int32] = [:]
        for p in live { cur[p.name] = p.status }
        // (a) additions + (b) status transitions
        for p in live {
            if let old = prevPaths[p.name] {
                if old != p.status {
                    append(LogEvent(time: now,
                                    kind: .pathStatus(name: p.name, from: old, to: p.status)))
                }
            } else {
                append(LogEvent(time: now, kind: .pathAdded(name: p.name, status: p.status)))
            }
        }
        // (a) removals
        for name in prevPaths.keys where cur[name] == nil {
            append(LogEvent(time: now, kind: .pathRemoved(name: name)))
        }
        prevPaths = cur
    }

    func logError(_ message: String, now: Date = Date()) {
        append(LogEvent(time: now, kind: .error(message)))
    }

    /// Forget the diff baseline (e.g. on disconnect) so a later reconnect logs
    /// its paths as fresh additions. The event history is intentionally kept.
    func resetBaseline() {
        prevPaths = [:]
        prevState = nil
    }

    private func append(_ event: LogEvent) {
        events.insert(event, at: 0)   // newest-first
        if events.count > capacity {
            events.removeLast(events.count - capacity)
        }
    }
}

// Display text/levels (Foundation only; the Settings view maps level -> color).

func clientStateName(_ s: Int32) -> String {
    switch CoreClientState(rawValue: s) {
    case .idle, .closed: return "Disconnected"
    case .connecting, .authenticating, .tunnelReady: return "Connecting"
    case .established: return "Connected"
    case .reconnecting: return "Reconnecting"
    case nil: return "?(\(s))"
    }
}

func pathStatusName(_ s: Int32) -> String {
    switch CorePathStatus(rawValue: s) {
    case .pending: return "Pending"
    case .active: return "Active"
    case .degraded: return "Degraded"
    case .standby: return "Standby"
    case .closed: return "Closed"
    case nil: return "Unknown"
    }
}

func eventText(_ k: LogEvent.Kind) -> String {
    switch k {
    case .coreState(let s): return "core → \(clientStateName(s))"
    case .pathAdded(let n, let s): return "\(n) added (\(pathStatusName(s)))"
    case .pathRemoved(let n): return "\(n) removed"
    case .pathStatus(let n, let from, let to): return "\(n): \(pathStatusName(from)) → \(pathStatusName(to))"
    case .error(let m): return "error: \(m)"
    }
}

enum EventLevel { case error, warn, info }

/// Android levelDot: red error; orange RECONNECTING and path removed; else muted.
func eventLevel(_ k: LogEvent.Kind) -> EventLevel {
    switch k {
    case .error: return .error
    case .pathRemoved: return .warn
    case .coreState(let s): return s == CoreClientState.reconnecting.rawValue ? .warn : .info
    default: return .info
    }
}

// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2026 mp0rta and mqvpn contributors

import Foundation

/// The tick thread: one dedicated `Thread` with no RunLoop that runs queued
/// tasks, periodics and `step`, then blocks in the platform's `wait`. Pure
/// Foundation, so the pure tests drive it with a fake platform; the engine
/// passes the mobile reactor's wait, wake and free.
///
/// `stop` is the only way to end the loop: a started loop dropped without it
/// stays blocked in `wait` and keeps its closures alive.
///
/// `lock` guards `started`, `accepting`, `queue` and `platform`. `perform` and
/// `stop` call `wake` under it, and `close` runs under it after the loop
/// exits, so `wake` never overlaps or follows `close`. No task, periodic,
/// `step` or `wait` runs under it: a task may call `perform`, `stop` or
/// `every`.
final class TickLoop {
    private struct Platform {
        let wait: (Int32) -> Void
        let wake: () -> Void
        let step: () -> Int32
        let close: () -> Void
    }

    private struct Periodic {
        let interval: UInt64 // ns
        var due: UInt64
        let body: () -> Void
    }

    private let name: String
    private let lock = NSLock()
    private var started = false
    private var accepting = false
    private var queue: [() -> Void] = []
    private var platform: Platform?
    private var periodics: [Periodic] = [] // loop thread only

    init(name: String) {
        self.name = name
    }

    /// Starts the loop thread (once). wait blocks until I/O, wake() or the
    /// timeout (-1 = none) and drains inside; wake may be called from any
    /// thread and a wake before wait is not lost; step returns ms until the
    /// next step (-1 = none); close runs once, on the loop thread, after the
    /// loop exits.
    func start(wait: @escaping (_ timeoutMs: Int32) -> Void, wake: @escaping () -> Void,
               step: @escaping () -> Int32, close: @escaping () -> Void) {
        lock.lock()
        precondition(!started, "TickLoop started twice")
        started = true
        accepting = true
        platform = Platform(wait: wait, wake: wake, step: step, close: close)
        lock.unlock()
        let t = Thread { self.run() }
        // Darwin applies a name set before start; corelibs Foundation ignores it.
        t.name = name
        t.start()
    }

    /// Queues `body` for the loop thread. False, and `body` never runs, before
    /// `start` and after `stop`.
    @discardableResult func perform(_ body: @escaping () -> Void) -> Bool {
        lock.lock(); defer { lock.unlock() }
        guard accepting else { return false }
        queue.append(body)
        platform!.wake()
        return true
    }

    /// Queues `finalizer` as the last task and refuses every later `perform`;
    /// the loop exits right after it and then runs `close`. False, and
    /// `finalizer` never runs, before `start` and after an earlier `stop`.
    @discardableResult func stop(_ finalizer: @escaping () -> Void) -> Bool {
        lock.lock(); defer { lock.unlock() }
        guard accepting else { return false }
        accepting = false
        queue.append(finalizer)
        platform!.wake()
        return true
    }

    /// Runs `body` every `seconds`, first one interval from now, until the
    /// loop exits. Loop thread only.
    func every(_ seconds: Double, _ body: @escaping () -> Void) {
        precondition(seconds > 0, "TickLoop.every needs a positive period")
        let interval = UInt64(seconds * 1e9)
        periodics.append(Periodic(interval: interval, due: Self.now() + interval, body: body))
    }

    private static func now() -> UInt64 { DispatchTime.now().uptimeNanoseconds }

    private func run() {
        lock.lock()
        let p = platform!
        lock.unlock()
        var finished = false
        while !finished {
            #if canImport(ObjectiveC)
            autoreleasepool { finished = iterate(p) }
            #else
            finished = iterate(p)
            #endif
        }
        // p keeps the closures alive past unlock: a capture's deinit may call
        // perform or stop, which take the lock.
        withExtendedLifetime(p) {
            lock.lock()
            p.close()
            platform = nil
            queue = []
            lock.unlock()
        }
        periodics = []
    }

    /// One pass; true once the finalizer ran.
    private func iterate(_ p: Platform) -> Bool {
        while true {
            lock.lock()
            let batch = queue
            queue = []
            // stop queues the finalizer and stops accepting in one step, so a
            // batch taken after stop ends with the finalizer.
            let endsWithFinalizer = !accepting
            lock.unlock()
            if batch.isEmpty { break }
            batch.forEach { $0() }
            if endsWithFinalizer { return true }
        }
        var i = 0
        while i < periodics.count { // a body may append through every
            let now = Self.now()
            if periodics[i].due <= now {
                let body = periodics[i].body
                periodics[i].due = now + periodics[i].interval
                body()
            }
            i += 1
        }
        var t = p.step()
        if let due = periodics.lazy.map(\.due).min() {
            let now = Self.now()
            // Rounded up, so a periodic due in under 1 ms is not polled with wait(0).
            let ms = due > now ? Int32(clamping: (due - now + 999_999) / 1_000_000) : 0
            if t < 0 || ms < t { t = ms }
        }
        p.wait(t)
        return false
    }
}

// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2026 mp0rta and mqvpn contributors

import Foundation

/// The fixed stop order (spec D8), as a pure function so the tests can pin
/// it. Every step is synchronous and runs in the order of the parameters.
/// The caller supplies real closures and runs the whole thing on the tick
/// thread, as one task.
enum TeardownSequence {
    static func run(detach: () -> Void,
                    disconnect: () -> Void,
                    resolveStart: () -> Void,
                    stopPaths: () -> Void,
                    destroy: () -> Void,
                    complete: () -> Void) {
        detach()
        disconnect()
        resolveStart()
        stopPaths()
        destroy()
        complete()
    }
}

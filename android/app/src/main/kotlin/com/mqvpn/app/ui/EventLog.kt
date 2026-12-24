// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2026 mp0rta and mqvpn contributors

package com.mqvpn.app.ui

import com.mqvpn.sdk.core.model.MqvpnState
import com.mqvpn.sdk.core.model.PathInfo
import kotlin.reflect.KClass

/**
 * One event derived from a state/path snapshot diff. Status fields stay raw
 * ints so coloring is the view's job; [Kind.CoreState.label] is the state
 * subclass's simple name. No Android/Compose dependency, so the diff logic
 * is testable on the JVM.
 */
data class LogEvent(val time: Long, val kind: Kind) {
    sealed interface Kind {
        data class CoreState(val label: String) : Kind
        data class PathAdded(val iface: String, val status: Int) : Kind
        data class PathRemoved(val iface: String) : Kind
        data class PathStatus(val iface: String, val from: Int, val to: Int) : Kind
        data class Error(val message: String) : Kind
        data class Reconnecting(val delaySec: Int) : Kind
    }
}

private val PATH_STATUS_NAMES = mapOf(0 to "Pending", 1 to "Active", 2 to "Degraded", 3 to "Standby", 4 to "Closed")

internal fun pathStatusName(status: Int): String = PATH_STATUS_NAMES[status] ?: "Unknown"

/** Plain-text rendering of one [LogEvent.Kind], shared by the Settings event log rows. */
internal fun eventText(kind: LogEvent.Kind): String = when (kind) {
    is LogEvent.Kind.CoreState -> "core → ${kind.label}"
    is LogEvent.Kind.PathAdded -> "${kind.iface} added (${pathStatusName(kind.status)})"
    is LogEvent.Kind.PathRemoved -> "${kind.iface} removed"
    is LogEvent.Kind.PathStatus -> "${kind.iface}: ${pathStatusName(kind.from)} → ${pathStatusName(kind.to)}"
    is LogEvent.Kind.Error -> "error: ${kind.message}"
    is LogEvent.Kind.Reconnecting -> "reconnecting in ${kind.delaySec}s"
}

/**
 * Diffs consecutive [MqvpnState]/[PathInfo] snapshots into the events the
 * dashboard shows and keeps a newest-first ring buffer of [capacity].
 *
 * Core-state rows are deduplicated by kind (`state::class`), so two
 * [MqvpnState.Connected] with different payloads log once. [MqvpnState.Error]
 * and [MqvpnState.Reconnecting] also log their payload on every ingestion.
 *
 * While the last state kind is [MqvpnState.Disconnected] or
 * [MqvpnState.Error], [ingestPaths] is a no-op: a stale path snapshot after
 * teardown must not re-add paths.
 */
class EventLog(private val capacity: Int = 20) {

    /** Baseline value for one path handle: the last-seen (iface, status) pair. */
    private data class PathSnapshot(val iface: String, val status: Int)

    private val _events = mutableListOf<LogEvent>()

    /** Newest-first snapshot of the logged events. */
    val events: List<LogEvent>
        get() = _events.toList()

    // Seeded with Disconnected, so a first ingestState(Disconnected) is a no-op.
    private var lastStateKind: KClass<out MqvpnState> = MqvpnState.Disconnected::class

    private val pathBaseline = mutableMapOf<Long, PathSnapshot>()

    fun ingestState(state: MqvpnState, now: Long) {
        val kind = state::class
        if (kind != lastStateKind) {
            append(LogEvent(now, LogEvent.Kind.CoreState(kind.simpleName ?: "Unknown")))
            lastStateKind = kind
        }
        when (state) {
            is MqvpnState.Error ->
                append(LogEvent(now, LogEvent.Kind.Error(state.error.message)))
            is MqvpnState.Reconnecting ->
                append(LogEvent(now, LogEvent.Kind.Reconnecting(state.info.delaySec)))
            else -> Unit
        }
        if (state is MqvpnState.Disconnected || state is MqvpnState.Error) {
            resetBaseline()
        }
    }

    fun ingestPaths(paths: List<PathInfo>, now: Long) {
        if (lastStateKind == MqvpnState.Disconnected::class || lastStateKind == MqvpnState.Error::class) {
            return
        }

        val current = paths.associate { it.handle to PathSnapshot(it.iface, it.status) }

        // Removals are logged first so that, within a single ingestPaths
        // call, an add on the same iface (handle replacement) ends up as
        // the newer of the two rows in the newest-first buffer.
        for ((handle, old) in pathBaseline) {
            if (handle !in current) {
                append(LogEvent(now, LogEvent.Kind.PathRemoved(old.iface)))
            }
        }
        for (p in paths) {
            val old = pathBaseline[p.handle]
            if (old == null) {
                append(LogEvent(now, LogEvent.Kind.PathAdded(p.iface, p.status)))
            } else if (old.status != p.status) {
                // Note: a same-handle iface change with an unchanged status is
                // deliberately not an event — only (handle, status) is diffed.
                append(LogEvent(now, LogEvent.Kind.PathStatus(p.iface, old.status, p.status)))
            }
        }

        pathBaseline.clear()
        pathBaseline.putAll(current)
    }

    /**
     * Forget the path diff baseline (e.g. on disconnect) so a later
     * reconnect logs its paths as fresh additions. Core-state kind memory
     * and event history are intentionally kept.
     */
    fun resetBaseline() {
        pathBaseline.clear()
    }

    private fun append(event: LogEvent) {
        _events.add(0, event) // newest-first
        while (_events.size > capacity) {
            _events.removeAt(_events.lastIndex)
        }
    }
}

// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2026 mp0rta and mqvpn contributors

package com.mqvpn.sdk.core.internal

import android.net.Network
import android.system.OsConstants
import android.util.Log
import com.mqvpn.sdk.core.MqvpnTunnel
import com.mqvpn.sdk.core.model.MqvpnConfig
import com.mqvpn.sdk.native_.NativeBridge
import com.mqvpn.sdk.network.NetworkEvent
import com.mqvpn.sdk.network.NetworkMonitor
import com.mqvpn.sdk.network.NetworkPath
import com.mqvpn.sdk.network.PathType
import com.mqvpn.sdk.network.PathBinder
import com.mqvpn.sdk.runtime.ExecutorStoppedException
import com.mqvpn.sdk.runtime.MqvpnExecutor
import kotlinx.coroutines.NonCancellable
import kotlinx.coroutines.withContext

/** Failover: networks of a type the config marks as backup are the backups of the others. */
internal fun isBackupPath(config: MqvpnConfig, path: NetworkPath): Boolean =
    config.scheduler == MqvpnConfig.Scheduler.FAILOVER && when (path.type) {
        PathType.WIFI -> config.wifiPathBackup
        PathType.CELLULAR -> config.cellularPathBackup
        PathType.ETHERNET -> config.ethernetPathBackup
        PathType.BLUETOOTH -> config.bluetoothPathBackup
        PathType.OTHER -> false
    }

/**
 * Bridges [NetworkEvent]s from NetworkMonitor to libmqvpn path management.
 *
 * Kotlin owns the sockets (creates, pins, closes); the native reactor owns
 * their I/O. Mobile lifecycle: remove + add, never drop/reactivate.
 *
 * Threads: [handleEvent] runs on the IO dispatcher and binds sockets there;
 * every tunnel call goes through executor.call; [handleBadFd] runs on the
 * engine thread.
 */
internal class PathManager(
    private val executor: MqvpnExecutor,
    private val tunnel: MqvpnTunnel,
    private val networkMonitor: NetworkMonitor,
    private val protector: (Int) -> Boolean,
    private val serverHost: String,
    private val serverPort: Int,
    /** Ledger corruption (REACTOR_POISONED): the session must end. */
    private val onFatal: (String) -> Unit,
    private val bindUdp: (Network, String, Int, (Int) -> Boolean) -> Int =
        { network, host, port, prot ->
            PathBinder.bindAndDetachUdp(network, host, port, prot)
        },
    private val closeFd: (Int) -> Unit = ::closeFdSafe,
    /** Whether a network joins as a backup path (MQVPN_PATH_FLAG_BACKUP). */
    private val isBackup: (NetworkPath) -> Boolean = { false },
) {
    private var connected = false
    private val pathHandles = mutableMapOf<Network, Long>()  // network → pathHandle
    private val pathFds = mutableMapOf<Long, Int>()           // pathHandle → fd

    /**
     * Handle a network event. Must be called from IO dispatcher.
     *
     * Available: [IO] bindSocket → [engine] addPath (+ connect once)
     * Lost: [engine] removePath → close(fd) → pathReleased
     */
    suspend fun handleEvent(event: NetworkEvent) {
        when (event) {
            is NetworkEvent.Available -> handleAvailable(event)
            is NetworkEvent.Lost -> handleLost(event)
        }
    }

    private suspend fun handleAvailable(event: NetworkEvent.Available) {
        val network = event.path.network
        val name = event.path.name

        val fd = bindUdp(network, serverHost, serverPort, protector)
        if (fd < 0) {
            Log.e(TAG, "Failed to bind socket for $name, will retry on next event")
            networkMonitor.removeNetwork(network)
            return
        }

        // The fd is ours until the block registers it (null = refused).
        val handle = handOver {
            // The network may have been lost during the bind; its Lost has
            // already fired, so a path added now would never be removed.
            if (!networkMonitor.activeNetworks.containsKey(network)) {
                Log.i(TAG, "Network $name lost during bind, discarding fd")
                return@handOver ABORT_LOST_DURING_BIND
            }
            val h = tunnel.addPath(fd, name, isBackup(event.path))
            if (h < 0) {
                Log.e(TAG, "addPath failed for $name: $h")
                return@handOver h
            }
            pathHandles[network] = h
            pathFds[h] = fd

            if (!connected) {
                tunnel.setServerAddr(serverHost, serverPort)
                tunnel.connect()
                connected = true
            }
            h
        }

        if (handle == null || handle < 0) {
            if (handle == null) Log.w(TAG, "executor stopped during the bind of $name; closing fd=$fd")
            closeFd(fd) // never registered: still ours
            return
        }
        Log.i(TAG, "Path added: $name (handle=$handle, fd=$fd)")
    }

    private suspend fun handleLost(event: NetworkEvent.Lost) {
        val network = event.path.network
        val name = event.path.name

        // remove → close → released in one engine-thread block, so the
        // reactor never polls the fd between the close and the release. If
        // refused, the session's cleanup closes every fd.
        val handle = handOver {
            val h = pathHandles.remove(network) ?: return@handOver -1L
            val fd = pathFds.remove(h)
            val rc = tunnel.removePath(h)
            if (rc != 0) Log.w(TAG, "removePath for $name returned $rc")
            if (fd != null) closeFd(fd)
            checkReleased(tunnel.pathReleased(h), name)
            h
        } ?: run {
            Log.w(TAG, "executor stopped; the cleanup closes $name's fd")
            return
        }

        if (handle < 0) return
        Log.i(TAG, "Path removed: $name (handle=$handle)")
    }

    /**
     * Runs [block] on the engine thread to completion, never cancelled
     * mid-flight: shutdown cancels the IO scope during binds, and a skipped
     * block would leak an fd (or close one already registered). Null = the
     * executor stopped before the block ran.
     */
    private suspend fun <T> handOver(block: () -> T): T? =
        try {
            withContext(NonCancellable) { executor.call(block) }
        } catch (e: ExecutorStoppedException) {
            null // only the refusal; an exception from inside the block propagates
        }

    /**
     * The reactor found the path's fd closed behind us (POLLNVAL). Engine
     * thread. The number may already belong to another socket, so it is
     * dropped without a close. The network also leaves the monitor's set, so
     * the next capability update re-adds the path with a fresh fd.
     */
    fun handleBadFd(handle: Long) {
        val network = pathHandles.entries.firstOrNull { it.value == handle }?.key
        if (network != null) pathHandles.remove(network)
        val fd = pathFds.remove(handle)
        Log.e(TAG, "Path fd closed behind the platform (handle=$handle, fd=$fd); removing without close")
        val rc = tunnel.removePath(handle)
        if (rc != 0) Log.w(TAG, "removePath for handle=$handle returned $rc")
        checkReleased(tunnel.pathReleased(handle), "handle=$handle")
        if (network != null) networkMonitor.removeNetwork(network)
    }

    internal fun checkReleased(rc: Int, what: String) {
        when (rc) {
            0 -> {}
            NativeBridge.REACTOR_POISONED ->
                onFatal("path release for $what: ledger corruption (poisoned)")
            else -> Log.w(TAG, "pathReleased for $what returned $rc; transport stays library-owned")
        }
    }

    /** Close all remaining fds. Called from the engine thread during cleanup, AFTER tunnel.destroy(). */
    fun closeAllFds() {
        for ((_, fd) in pathFds) {
            closeFd(fd)
        }
        pathFds.clear()
        pathHandles.clear()
        connected = false
    }

    companion object {
        private const val TAG = "PathManager"

        // An untagged close(2) through the JNI; NativeBridge.closeFd says why.
        private fun closeFdSafe(fd: Int) {
            val err = NativeBridge.closeFd(fd)
            if (err != 0) Log.w(TAG, "close fd=$fd failed: ${OsConstants.errnoName(err) ?: err}")
        }

        /** [handleAvailable]: network lost during the bind. Below every [MqvpnTunnel.addPath] error. */
        private const val ABORT_LOST_DURING_BIND = -1000L
    }
}

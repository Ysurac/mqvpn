// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2026 mp0rta and mqvpn contributors

package com.mqvpn.sdk.runtime

/** Thrown by [MqvpnExecutor.call] once [MqvpnExecutor.stop] closed the queue: the block never ran. */
class ExecutorStoppedException : IllegalStateException("Poller stopped")

/**
 * Serializes all libmqvpn API calls onto a single thread.
 *
 * libmqvpn is not thread-safe per handle: every call, including the waiter's
 * receive drains, must run on the same thread.
 */
interface MqvpnExecutor {
    /**
     * Execute [block] on the engine thread and suspend until it returns.
     *
     * @throws ExecutorStoppedException once [stop] closed the queue: the block never ran.
     */
    suspend fun <T> call(block: () -> T): T

    /** Fire-and-forget: enqueue [block] for execution on the engine thread. Dropped after [stop]. */
    fun enqueue(block: () -> Unit)

    /** Start the engine thread. One-shot: a second call throws [IllegalStateException]. */
    fun start()

    /**
     * Atomic shutdown: under the enqueue lock, stop accepting and append
     * [finalizer] as the last task, so nothing runs after it; then wake the
     * engine thread and wait (bounded) for it to exit.
     *
     * Before [start] this is a no-op: no finalizer runs and no waiter is closed.
     */
    fun stop(finalizer: () -> Unit = {})
}

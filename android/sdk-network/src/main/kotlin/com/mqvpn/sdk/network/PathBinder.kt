// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2026 mp0rta and mqvpn contributors

package com.mqvpn.sdk.network

import android.net.Network
import android.os.ParcelFileDescriptor
import android.system.Os
import android.system.OsConstants
import android.util.Log
import java.net.DatagramSocket
import java.net.Inet6Address
import java.net.InetAddress
import java.net.InetSocketAddress
import java.net.NetworkInterface
import java.net.SocketAddress

/**
 * Creates UDP sockets bound to a [Network] and hands the raw fd to the caller.
 *
 * - [Network.bindSocket] gives VPN bypass and network pinning. Never also call
 *   protect() (they conflict on some devices); protect() is the fallback when
 *   there is no network.
 * - Sockets stay unconnected: libmqvpn sends with sendto() and a peer
 *   address, which a connected socket rejects with EISCONN.
 */
object PathBinder {

    private const val TAG = "PathBinder"

    /**
     * Create a UDP socket bound to [network], returning a detached raw fd (a
     * dup; the socket and its wrapper are closed before returning).
     *
     * @param network Network to bind to, or null for default network.
     * @param protector VpnService.protect() callback, used only when network is null.
     * @return Raw fd (the caller owns it and must close it), or -1 on error.
     */
    fun bindAndDetachUdp(
        network: Network?,
        remoteHost: String,
        remotePort: Int,
        protector: ((Int) -> Boolean)? = null,
    ): Int {
        return try {
            doBindAndDetach(network, remoteHost, protector)
        } catch (e: Exception) {
            Log.e(TAG, "bindAndDetachUdp failed: ${e.message}", e)
            -1
        }
    }

    /**
     * Create a UDP socket with a specific local address.
     * AF is determined from [localAddr].
     *
     * @return Raw fd (the caller owns it and must close it), or -1 on error.
     */
    fun bindAndDetachUdpByLocalAddr(
        localAddr: InetAddress,
        remoteHost: String,
        remotePort: Int,
        protector: ((Int) -> Boolean)? = null,
        interfaceName: String? = null,
    ): Int {
        return try {
            doBindAndDetachLocal(localAddr, interfaceName, protector)
        } catch (e: Exception) {
            Log.e(TAG, "bindAndDetachUdpByLocalAddr failed: ${e.message}", e)
            -1
        }
    }

    private fun doBindAndDetach(
        network: Network?,
        remoteHost: String,
        protector: ((Int) -> Boolean)?,
    ): Int {
        // Resolve on the target network: on NAT64 networks this yields the
        // DNS64 IPv6 address, which picks the socket's address family.
        val serverAddr = if (network != null) {
            network.getByName(remoteHost)
        } else {
            InetAddress.getByName(remoteHost)
        }
        val useIpv6 = serverAddr is Inet6Address

        val sock = DatagramSocket(null as SocketAddress?)

        if (network != null) {
            network.bindSocket(sock)
        }

        val localBind = if (useIpv6) {
            InetSocketAddress(Inet6Address.getByName("::"), 0)
        } else {
            InetSocketAddress(0)
        }
        sock.bind(localBind)

        val pfd = ParcelFileDescriptor.fromDatagramSocket(sock)

        if (network == null && protector != null) {
            protector(pfd.fd)
        }

        val dupPfd = pfd.dup()
        val rawFd = dupPfd.detachFd()

        pfd.close()
        // From API 29 the pfd holds a dup, so the socket's own fd still needs
        // closing; below 29 (minSdk 26) this close finds it already closed.
        sock.close()

        return rawFd
    }

    private fun doBindAndDetachLocal(
        localAddr: InetAddress,
        interfaceName: String?,
        protector: ((Int) -> Boolean)?,
    ): Int {
        val sock = DatagramSocket(null as SocketAddress?)
        sock.bind(InetSocketAddress(localAddr, 0))

        val pfd = ParcelFileDescriptor.fromDatagramSocket(sock)

        // Pin the egress interface: without it cellular IPv6 paths follow the
        // default route.
        if (localAddr is Inet6Address && interfaceName != null) {
            try {
                val iface = NetworkInterface.getByName(interfaceName)
                if (iface != null) {
                    Os.setsockoptInt(
                        pfd.fileDescriptor,
                        OsConstants.IPPROTO_IPV6,
                        IPV6_UNICAST_IF,
                        iface.index,
                    )
                }
            } catch (e: Exception) {
                Log.w(TAG, "IPV6_UNICAST_IF failed for $interfaceName: ${e.message}")
            }
        }

        if (protector != null) {
            protector(pfd.fd)
        }

        val dupPfd = pfd.dup()
        val rawFd = dupPfd.detachFd()

        pfd.close()
        sock.close()

        return rawFd
    }

    // IPV6_UNICAST_IF is not exposed in OsConstants; Linux value = 76
    private const val IPV6_UNICAST_IF = 76
}

// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2026 mp0rta and mqvpn contributors

package com.mqvpn.app.data

import java.net.InetAddress

/** Comma-separated DNS servers in one text field. Pure so it is unit-testable. */
object DnsServersField {
    /** Mirrors `MQVPN_CONFIG_MAX_DNS` in `src/config.h`. */
    const val MAX_SERVERS = 4

    /** The addresses in order, empty items skipped as in the config file's `DNS =`; null when any item is not usable. */
    fun parse(text: String): List<String>? {
        val servers = text.split(",").map { it.trim() }.filter { it.isNotEmpty() }
        return servers.takeIf { it.size <= MAX_SERVERS && it.all(::isUsable) }
    }

    /** An IPv4 or IPv6 literal that VpnService.Builder.addDnsServer takes: it throws on loopback and unspecified ones. */
    private fun isUsable(s: String): Boolean {
        // getByName would look a name up, so only a literal may reach it.
        if (!isV4(s) && !isV6(s)) return false
        val a = InetAddress.getByName(s)
        return !a.isLoopbackAddress && !a.isAnyLocalAddress
    }

    private fun isV4(s: String): Boolean {
        val parts = s.split('.')
        return parts.size == 4 && parts.all { p ->
            p.length in 1..3 && p.all { it in '0'..'9' } && (p.length == 1 || p[0] != '0') && p.toInt() <= 255
        }
    }

    private fun isV6(s: String): Boolean {
        val gap = s.indexOf("::")
        if (gap < 0) return groups(s, last = true) == 8
        if (s.indexOf("::", gap + 1) >= 0) return false
        val head = groups(s.substring(0, gap), last = false) ?: return false
        val tail = groups(s.substring(gap + 2), last = true) ?: return false
        return head + tail <= 7
    }

    /** 16-bit groups in [part], or null when malformed; a dotted IPv4 tail (only in the [last] part) counts as two. */
    private fun groups(part: String, last: Boolean): Int? {
        if (part.isEmpty()) return 0
        val items = part.split(':')
        var n = 0
        items.forEachIndexed { i, g ->
            n += when {
                g.length in 1..4 && g.all { it in '0'..'9' || it in 'a'..'f' || it in 'A'..'F' } -> 1
                last && i == items.lastIndex && isV4(g) -> 2
                else -> return null
            }
        }
        return n
    }
}

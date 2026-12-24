// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2026 mp0rta and mqvpn contributors

package com.mqvpn.app

import com.mqvpn.app.data.DnsServersField
import org.junit.Assert.assertEquals
import org.junit.Assert.assertNull
import org.junit.Test

class DnsServersFieldTest {
    @Test
    fun `blank text is an empty list`() {
        for (t in listOf("", "  ", ",", " , ")) assertEquals("'$t'", emptyList<String>(), DnsServersField.parse(t))
    }

    @Test
    fun `addresses are trimmed and kept in order`() {
        assertEquals(listOf("9.9.9.9", "2620:fe::fe"), DnsServersField.parse(" 9.9.9.9 ,,2620:fe::fe, "))
    }

    @Test
    fun `IPv4 and IPv6 literals are accepted`() {
        for (t in listOf(
            "10.0.0.1", "255.255.255.255", "2001:DB8::1", "fd00::", "1:2:3:4:5:6:7:8", "1::3:4:5:6:7:8",
            "64:ff9b::192.0.2.1", "1:2:3:4:5:6:192.0.2.1", "::ffff:192.0.2.1",
        )) assertEquals(t, listOf(t), DnsServersField.parse(t))
    }

    @Test
    fun `anything else rejects the whole list`() {
        for (t in listOf(
            "dns.example", "localhost", "9.9.9", "9.9.9.256", "09.9.9.9", "9.9.9.9.", "0x7f000001", "9.9.9.9:53", "9.9.9.9 1.1.1.1",
            "[2620:fe::fe]", "fe80::1%wlan0", "1:2:3:4:5:6:7", "1:2:3:4:5:6:7:8:9", "1::2::3", ":::", ":1::", "1:", "12345::",
            "1:2:3:4:5:6:7::8", "192.0.2.1::", "1:192.0.2.1:2::", "g::1",
        )) assertNull(t, DnsServersField.parse("1.1.1.1, $t"))
    }

    @Test
    fun `loopback and unspecified addresses are rejected`() {
        for (t in listOf("127.0.0.1", "127.9.9.9", "0.0.0.0", "::1", "::", "0:0:0:0:0:0:0:1", "::ffff:127.0.0.1", "::ffff:0.0.0.0"))
            assertNull(t, DnsServersField.parse(t))
    }

    @Test
    fun `at most MAX_SERVERS`() {
        val four = List(DnsServersField.MAX_SERVERS) { "10.0.0.${it + 1}" }
        assertEquals(four, DnsServersField.parse(four.joinToString(",")))
        assertNull(DnsServersField.parse((four + "10.0.0.9").joinToString(",")))
    }
}

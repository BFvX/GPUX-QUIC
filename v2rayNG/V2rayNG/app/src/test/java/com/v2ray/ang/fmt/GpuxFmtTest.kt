package com.v2ray.ang.fmt

import com.v2ray.ang.AppConfig
import com.v2ray.ang.core.CoreOutboundBuilder
import com.v2ray.ang.enums.EConfigType
import com.v2ray.ang.ui.mobile.server.ServerUiState
import org.junit.jupiter.api.Assertions.*
import org.junit.jupiter.api.Test

class GpuxFmtTest {
    private val tcp = "ab".repeat(32)
    private val udp = "34".repeat(32)
    private val link = "gpux://" + tcp + ":" + udp + "@192.0.2.30:24807?udp=24806&sni=relay.example#Tokyo%20%2B%20%E6%9D%B1%E4%BA%AC"

    @Test
    fun roundTripAndOutbound() {
        val p = requireNotNull(GpuxFmt.parse(link))
        assertEquals("Tokyo + 東京", p.remarks)
        assertEquals(EConfigType.GPUX, EConfigType.fromInt(15))
        assertEquals(link, AppConfig.GPUX + GpuxFmt.toUri(p))
        val ob = requireNotNull(CoreOutboundBuilder.convert(p))
        assertEquals("gpux", ob.protocol)
        val s = requireNotNull(ob.settings)
        assertEquals(tcp, s.password)
        assertEquals(udp, s.udpKey)
        assertEquals(24807, s.port)
        assertEquals(24806, s.udpPort)
        assertEquals("relay.example", s.serverName)
        assertEquals(1400, s.mtu)
        assertNull(s.multiplex)
        assertNull(ob.streamSettings?.tlsSettings)
    }

    @Test
    fun editorAndIpv6() {
        val p = requireNotNull(GpuxFmt.parse(link.replace("192.0.2.30", "[2001:db8::8]")))
        val edited = ServerUiState.fromProfileItem(p).toProfileItem(p)
        assertEquals(p.gpuxUdpKey, edited.gpuxUdpKey)
        assertEquals(p.gpuxUdpPort, edited.gpuxUdpPort)
        assertEquals(p.sni, edited.sni)
        assertEquals(p.server, edited.server)
        assertTrue(GpuxFmt.valid(edited))
        assertEquals(GpuxFmt.toUri(p), GpuxFmt.toUri(edited))
    }

    @Test
    fun malformedLinksAreRejected() {
        listOf(link.replace(udp, tcp), link.replace(udp, ""), link.replace(tcp, "x".repeat(64)),
            link.replace("24806", "24807"), link.replace("24807", "0"),
            link.replace("24806", "66000"), link.replace("sni=", "insecure=1&sni="),
            link.replace("sni=", "udp=2222&sni="), link.replace("relay.example", "-bad"),
            link.replace("192.0.2.30", "other.example")).forEach { assertNull(GpuxFmt.parse(it)) }
    }
}

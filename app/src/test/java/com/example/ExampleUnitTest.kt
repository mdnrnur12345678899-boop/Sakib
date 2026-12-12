package com.example

import com.example.service.TunPacketCodec
import org.junit.Assert.assertEquals
import org.junit.Assert.assertNotNull
import org.junit.Assert.assertTrue
import org.junit.Test

class ExampleUnitTest {
    @Test
    fun addition_isCorrect() {
        assertEquals(4, 2 + 2)
    }

    @Test
    fun rcBaseUrlAndApiKey_resolveAndPassIntegrity() {
        val expectedUrl = "https://sidbuyermukter-rc-iasin.4h4.zero-bot.org/api/v1"
        assertEquals(expectedUrl, com.example.data.Z.RC_BASE_URL)

        val expectedKey = "RCHUBKEY3766090"
        assertEquals(expectedKey, com.example.data.Z.DEFAULT_RC_API_KEY)
    }


    @Test
    fun ipv4TcpPacket_hasValidIpAndTcpChecksums() {
        val src = TunPacketCodec.ipStringToInt("157.240.1.35")
        val dst = TunPacketCodec.ipStringToInt("10.8.0.2")
        val payload = "hello-fb".toByteArray()
        val pkt = TunPacketCodec.buildIpv4TcpPacket(
            srcIp = src,
            dstIp = dst,
            srcPort = 443,
            dstPort = 51234,
            seq = 123456L,
            ack = 987654L,
            flags = TunPacketCodec.TCP_PSH or TunPacketCodec.TCP_ACK,
            window = 65535,
            payload = payload,
            packetId = 77
        )

        assertEquals(20 + 20 + payload.size, pkt.size)
        // IPv4 header checksum over 20 bytes including checksum must fold to 0
        assertEquals(0, TunPacketCodec.onesComplementChecksum(pkt, 0, 20))
        // Protocol == TCP (6)
        assertEquals(6, pkt[9].toInt() and 0xFF)
        assertEquals("157.240.1.35", TunPacketCodec.intToIpString(TunPacketCodec.readInt32(pkt, 12)))
        assertEquals("10.8.0.2", TunPacketCodec.intToIpString(TunPacketCodec.readInt32(pkt, 16)))
    }

    @Test
    fun ipv4UdpPacket_hasValidHeaderChecksum() {
        val pkt = TunPacketCodec.buildIpv4UdpPacket(
            srcIp = TunPacketCodec.ipStringToInt("8.8.8.8"),
            dstIp = TunPacketCodec.ipStringToInt("10.8.0.2"),
            srcPort = 53,
            dstPort = 42000,
            payload = byteArrayOf(1, 2, 3, 4),
            packetId = 12
        )
        assertEquals(20 + 8 + 4, pkt.size)
        assertEquals(0, TunPacketCodec.onesComplementChecksum(pkt, 0, 20))
        assertEquals(17, pkt[9].toInt() and 0xFF)
    }

    @Test
    fun dnsAaaaQuery_generatesValidNoErrorEmptyResponse() {
        // Minimal DNS query for "m.facebook.com" type AAAA (28) class IN (1)
        val query = byteArrayOf(
            0x12, 0x34, // ID
            0x01, 0x00, // RD=1
            0x00, 0x01, // QDCOUNT=1
            0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
            1, 'm'.code.toByte(),
            8, 'f'.code.toByte(), 'a'.code.toByte(), 'c'.code.toByte(), 'e'.code.toByte(),
            'b'.code.toByte(), 'o'.code.toByte(), 'o'.code.toByte(), 'k'.code.toByte(),
            3, 'c'.code.toByte(), 'o'.code.toByte(), 'm'.code.toByte(),
            0,
            0x00, 28, // QTYPE = AAAA
            0x00, 0x01  // QCLASS = IN
        )
        val q = TunPacketCodec.parseDnsQuestion(query)
        assertNotNull(q)
        assertEquals("m.facebook.com", q!!.qname)
        assertEquals(28, q.qtype)

        val resp = TunPacketCodec.buildEmptyDnsNoErrorResponse(query)
        assertNotNull(resp)
        assertTrue((resp!![2].toInt() and 0x80) != 0) // QR=1
        assertEquals(0, resp[3].toInt() and 0x0F) // RCODE=NOERROR
        assertEquals(0, resp[7].toInt() and 0xFF) // ANCOUNT=0
    }

    @Test
    fun passwordHelper_randomAndOptionalDateSuffix_behavesCorrectly() {
        val p1 = com.example.data.PasswordHelper.generateRandomPassword(useDate = false, dateSuffix = "1212")
        val p2 = com.example.data.PasswordHelper.generateRandomPassword(useDate = false, dateSuffix = "")
        assertEquals(8, p1.length)
        assertEquals(8, p2.length)
        assertTrue(p1.any { it.isUpperCase() })
        assertTrue(p1.any { it.isLowerCase() })
        assertTrue(p1.any { it.isDigit() })

        val withDate1 = com.example.data.PasswordHelper.generateRandomPassword(useDate = true, dateSuffix = " 1212 ")
        val withDate2 = com.example.data.PasswordHelper.generateRandomPassword(useDate = true, dateSuffix = "1212")
        assertEquals(12, withDate1.length)
        assertTrue(withDate1.endsWith("1212"))
        assertTrue(withDate2.endsWith("1212"))
        assertTrue(withDate1 != withDate2)

        val emptyDate = com.example.data.PasswordHelper.generateRandomPassword(useDate = true, dateSuffix = "   ")
        assertEquals(8, emptyDate.length)
    }
}


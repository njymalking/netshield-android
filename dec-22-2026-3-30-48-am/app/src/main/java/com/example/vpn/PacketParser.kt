package com.example.vpn

data class ParsedPacket(
    val id: Long,
    val timestamp: Long,
    val protocol: String, // UDP, TCP, ICMP, OTHER
    val srcIp: String,
    val dstIp: String,
    val srcPort: Int,
    val dstPort: Int,
    val ttl: Int,
    val ihlBytes: Int,
    val totalLength: Int,
    val dnsQuery: String?,
    val blocked: Boolean,
    val reason: String
)

data class RawIpv4Packet(
    val version: Int,
    val ihlBytes: Int,
    val ttl: Int,
    val protocolNum: Int,
    val totalLength: Int,
    val srcIpBytes: ByteArray,
    val dstIpBytes: ByteArray,
    val srcIp: String,
    val dstIp: String,
    val srcPort: Int,
    val dstPort: Int,
    val payloadOffset: Int,
    val payloadLength: Int,
    val dnsQuery: String?
)

object PacketParser {

    fun parseIpv4(buffer: ByteArray, length: Int): RawIpv4Packet? {
        if (length < 20) return null
        val version = (buffer[0].toInt() and 0xF0) ushr 4
        if (version != 4) return null

        val ihlBytes = (buffer[0].toInt() and 0x0F) * 4
        if (ihlBytes < 20 || length < ihlBytes) return null

        val totalLength = readU16(buffer, 2).coerceAtMost(length)
        val ttl = buffer[8].toInt() and 0xFF
        val proto = buffer[9].toInt() and 0xFF

        val srcBytes = buffer.copyOfRange(12, 16)
        val dstBytes = buffer.copyOfRange(16, 20)
        val srcIp = formatIp(srcBytes)
        val dstIp = formatIp(dstBytes)

        var srcPort = 0
        var dstPort = 0
        var payloadOffset = ihlBytes
        var payloadLength = (totalLength - ihlBytes).coerceAtLeast(0)
        var dnsQuery: String? = null

        when (proto) {
            17 -> { // UDP
                if (totalLength >= ihlBytes + 8) {
                    srcPort = readU16(buffer, ihlBytes)
                    dstPort = readU16(buffer, ihlBytes + 2)
                    val udpLen = readU16(buffer, ihlBytes + 4)
                    payloadOffset = ihlBytes + 8
                    payloadLength = (udpLen - 8).coerceIn(0, (length - payloadOffset).coerceAtLeast(0))
                    if (dstPort == 53 && payloadLength >= 12) {
                        dnsQuery = parseDnsQueryName(buffer, payloadOffset, payloadOffset + payloadLength)
                    }
                }
            }
            6 -> { // TCP
                if (totalLength >= ihlBytes + 20) {
                    srcPort = readU16(buffer, ihlBytes)
                    dstPort = readU16(buffer, ihlBytes + 2)
                    val tcpDataOff = ((buffer[ihlBytes + 12].toInt() and 0xF0) ushr 4) * 4
                    payloadOffset = ihlBytes + tcpDataOff.coerceAtLeast(20)
                    payloadLength = (totalLength - payloadOffset).coerceAtLeast(0)
                }
            }
        }

        return RawIpv4Packet(
            version = version,
            ihlBytes = ihlBytes,
            ttl = ttl,
            protocolNum = proto,
            totalLength = totalLength,
            srcIpBytes = srcBytes,
            dstIpBytes = dstBytes,
            srcIp = srcIp,
            dstIp = dstIp,
            srcPort = srcPort,
            dstPort = dstPort,
            payloadOffset = payloadOffset,
            payloadLength = payloadLength,
            dnsQuery = dnsQuery
        )
    }

    fun protocolName(protoNum: Int): String = when (protoNum) {
        6 -> "TCP"
        17 -> "UDP"
        1 -> "ICMP"
        else -> "IP($protoNum)"
    }

    fun parseDnsQueryName(data: ByteArray, offset: Int, limit: Int): String? {
        if (offset + 12 >= limit) return null
        val qdCount = readU16(data, offset + 4)
        if (qdCount < 1) return null

        var pos = offset + 12
        val labels = mutableListOf<String>()
        var guard = 0
        while (pos < limit && guard++ < 64) {
            val len = data[pos].toInt() and 0xFF
            if (len == 0) break
            // Reject compression pointers in question section
            if ((len and 0xC0) == 0xC0) break
            pos++
            if (pos + len > limit) return null
            labels.add(String(data, pos, len, Charsets.US_ASCII))
            pos += len
        }
        return if (labels.isEmpty()) null else labels.joinToString(".").lowercase()
    }

    /**
     * Builds a valid DNS NXDOMAIN response payload from a DNS query payload.
     */
    fun buildDnsNxDomainPayload(query: ByteArray, queryLen: Int): ByteArray? {
        if (queryLen < 12) return null
        val resp = query.copyOf(queryLen)
        // Set QR=1 (response), RD preserved, RA=1, RCODE=3 (NXDOMAIN)
        resp[2] = ((resp[2].toInt() and 0x01) or 0x80).toByte()
        resp[3] = 0x83.toByte()
        // ANCOUNT = 0, NSCOUNT = 0, ARCOUNT = 0
        for (i in 6..11) resp[i] = 0
        return resp
    }

    /**
     * Wraps a UDP payload inside a valid IPv4 + UDP packet swapping source and destination.
     */
    fun buildIpv4UdpResponse(request: RawIpv4Packet, udpPayload: ByteArray): ByteArray {
        val ipHeaderLen = 20
        val udpLen = 8 + udpPayload.size
        val totalLen = ipHeaderLen + udpLen
        val out = ByteArray(totalLen)

        // IPv4 header
        out[0] = 0x45.toByte() // Version 4, IHL 5 (20 bytes)
        out[1] = 0x00
        writeU16(out, 2, totalLen)
        writeU16(out, 4, (System.nanoTime() and 0xFFFF).toInt())
        writeU16(out, 6, 0x4000) // Don't Fragment
        out[8] = 64 // TTL
        out[9] = 17 // UDP
        // Checksum initially 0 at 10..11
        System.arraycopy(request.dstIpBytes, 0, out, 12, 4) // Src = original Dst
        System.arraycopy(request.srcIpBytes, 0, out, 16, 4) // Dst = original Src
        writeU16(out, 10, computeIpv4Checksum(out, ipHeaderLen))

        // UDP header (checksum 0 is valid for IPv4 per RFC 768)
        writeU16(out, 20, request.dstPort)
        writeU16(out, 22, request.srcPort)
        writeU16(out, 24, udpLen)
        writeU16(out, 26, 0)

        System.arraycopy(udpPayload, 0, out, 28, udpPayload.size)
        return out
    }

    private fun computeIpv4Checksum(header: ByteArray, length: Int): Int {
        var sum = 0
        var i = 0
        while (i < length) {
            sum += readU16(header, i)
            i += 2
        }
        while ((sum ushr 16) != 0) {
            sum = (sum and 0xFFFF) + (sum ushr 16)
        }
        return sum.inv() and 0xFFFF
    }

    private fun readU16(b: ByteArray, offset: Int): Int =
        ((b[offset].toInt() and 0xFF) shl 8) or (b[offset + 1].toInt() and 0xFF)

    private fun writeU16(b: ByteArray, offset: Int, value: Int) {
        b[offset] = ((value ushr 8) and 0xFF).toByte()
        b[offset + 1] = (value and 0xFF).toByte()
    }

    private fun formatIp(bytes: ByteArray): String =
        "${bytes[0].toInt() and 0xFF}.${bytes[1].toInt() and 0xFF}.${bytes[2].toInt() and 0xFF}.${bytes[3].toInt() and 0xFF}"
}

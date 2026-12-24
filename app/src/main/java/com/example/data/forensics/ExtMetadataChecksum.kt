package com.example.data.forensics

/** ext4 uses the uncomplemented CRC32C accumulator, seeded with all ones. */
internal object ExtMetadataChecksum {
    fun crc32c(raw: ByteArray, length: Int = raw.size): Long {
        require(length in 0..raw.size)
        var crc = -1
        repeat(length) { i ->
            crc = crc xor (raw[i].toInt() and 255)
            repeat(8) { crc = (crc ushr 1) xor (if (crc and 1 != 0) 0x82f63b78.toInt() else 0) }
        }
        return crc.toLong() and 0xffffffffL
    }
}

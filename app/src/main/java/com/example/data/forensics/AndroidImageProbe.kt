package com.example.data.forensics

import java.io.File

/** Non-mutating inspection of an already acquired image. Magic values are candidates, not validation. */
object AndroidImageProbe {
    data class Finding(val filesystem: String, val offset: Long, val confidence: String)
    fun inspect(image: File, partitionOffset: Long = 0, partitionBytes: Long = Long.MAX_VALUE): List<Finding> = withImageFile(image) { inspect(it, partitionOffset, partitionBytes) }
    fun inspect(image: ImageReadSource, partitionOffset: Long = 0, partitionBytes: Long = Long.MAX_VALUE): List<Finding> {
        require(partitionBytes >= 0 && partitionOffset >= 0 && partitionOffset <= image.length())
        return image.let { input ->
            val remaining = minOf(input.length() - partitionOffset, partitionBytes)
            fun matches(relative: Long, magic: ByteArray): Boolean {
                if (relative > remaining || magic.size.toLong() > remaining - relative) return false
                input.seek(partitionOffset + relative)
                val actual = ByteArray(magic.size)
                input.readFully(actual)
                return actual.contentEquals(magic)
            }
            buildList {
                if (matches(1080, byteArrayOf(0x53, 0xef.toByte())))
                    add(Finding("ext-family", partitionOffset, "superblock magic only; ext4 not confirmed"))
                if (matches(1024, byteArrayOf(0x10, 0x20, 0xf5.toByte(), 0xf2.toByte())))
                    add(Finding("F2FS", partitionOffset, "primary superblock magic only"))
                if (matches(5120, byteArrayOf(0x10, 0x20, 0xf5.toByte(), 0xf2.toByte())))
                    add(Finding("F2FS", partitionOffset, "secondary superblock magic only"))
            }
        }
    }
}

package com.example.data.forensics

import java.io.File
import java.nio.ByteBuffer
import java.nio.ByteOrder

/** Preliminary F2FS geometry inspection, without mounting or modifying the image. */
object F2fsSuperblockInspector {
    data class Geometry(val blockSize: Long, val blocksPerSegment: Long,
        val blockCount: Long, val segmentCount: Long, val exceedsImage: Boolean)
    data class Result(val primary: Geometry?, val secondary: Geometry?) {
        val copiesAgree: Boolean? get() = if (primary != null && secondary != null) primary == secondary else null
    }
    fun inspect(image: File, offset: Long = 0, partitionBytes: Long = Long.MAX_VALUE): Result = withImageFile(image) { inspect(it, offset, partitionBytes) }
    fun inspect(image: ImageReadSource, offset: Long = 0, partitionBytes: Long = Long.MAX_VALUE): Result {
        require(offset >= 0 && partitionBytes >= 0)
        return image.let { input ->
            require(offset <= input.length())
            val remaining = minOf(input.length() - offset, partitionBytes)
            fun read(relative: Long): Geometry? {
                if (relative > remaining || remaining - relative < 64) return null
                input.seek(offset + relative)
                val raw = ByteArray(64)
                input.readFully(raw)
                val b = ByteBuffer.wrap(raw).order(ByteOrder.LITTLE_ENDIAN)
                fun u32(i: Int) = b.getInt(i).toLong() and 0xffffffffL
                if (u32(0) != 0xf2f52010L) return null
                val sectorLog = u32(8)
                val sectorsPerBlockLog = u32(12)
                val blockLog = u32(16)
                val segmentLog = u32(20)
                if (sectorLog !in 9L..12L || blockLog != 12L ||
                    sectorLog + sectorsPerBlockLog != blockLog || segmentLog != 9L) return null
                val blocks = b.getLong(36)
                val segments = u32(48)
                if (blocks <= 0 || segments == 0L || segments > blocks / 512L) return null
                return Geometry(4096, 512, blocks, segments, blocks > remaining / 4096L)
            }
            Result(read(1024), read(5120))
        }
    }
}

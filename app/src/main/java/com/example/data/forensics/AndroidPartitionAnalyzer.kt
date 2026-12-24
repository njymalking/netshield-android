package com.example.data.forensics

import java.io.File

/** Preliminary partition-to-filesystem mapping, without mounting the source. */
object AndroidPartitionAnalyzer {
    data class Finding(val partition: GptImageInspector.Partition,
        val byteOffset: Long, val signatures: List<AndroidImageProbe.Finding>)
    fun inspect(image: File, sectorSize: Int = 512): List<Finding> {
        val gpt = GptImageInspector.inspect(image, sectorSize)
        return gpt.partitions.map { partition ->
            require(partition.firstLba <= Long.MAX_VALUE / sectorSize)
            val offset = partition.firstLba * sectorSize
            val sectors = partition.lastLba - partition.firstLba + 1
            require(sectors <= Long.MAX_VALUE / sectorSize)
            val signatures = if (offset <= image.length())
                AndroidImageProbe.inspect(image, offset, sectors * sectorSize) else emptyList()
            Finding(partition, offset, signatures)
        }
    }
}

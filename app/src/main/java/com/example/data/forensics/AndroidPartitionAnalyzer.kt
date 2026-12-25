package com.example.data.forensics

import java.io.File

/** Preliminary partition-to-filesystem mapping, without mounting the source. */
object AndroidPartitionAnalyzer {
    data class Finding(val partition: GptImageInspector.Partition,
        val byteOffset: Long, val signatures: List<AndroidImageProbe.Finding>,
        val ext: ExtSuperblockInspector.Result? = null,
        val f2fs: F2fsSuperblockInspector.Result? = null,
        val warnings: List<String> = emptyList(), val f2fsCheckpoint: F2fsCheckpointInspector.Result? = null)
    fun inspect(image: File, sectorSize: Int = 512): List<Finding> = withImageFile(image) { inspect(it, sectorSize) }
    fun inspect(image: ImageReadSource, sectorSize: Int = 512): List<Finding> {
        val gpt = GptImageInspector.inspect(image, sectorSize)
        return gpt.partitions.map { partition ->
            if (partition.firstLba > Long.MAX_VALUE / sectorSize || partition.lastLba - partition.firstLba + 1 > Long.MAX_VALUE / sectorSize) {
                return@map Finding(partition, -1, emptyList(), warnings = listOf("Partition byte geometry exceeds supported range"))
            }
            val offset = partition.firstLba * sectorSize
            val sectors = partition.lastLba - partition.firstLba + 1
            val signatures = if (offset <= image.length())
                AndroidImageProbe.inspect(image, offset, sectors * sectorSize) else emptyList()
            val warnings = mutableListOf<String>()
            if (!partition.withinImage) warnings.add("Partition extends beyond captured image")
            val bytes = sectors * sectorSize
            val ext = if (signatures.any { it.filesystem == "ext-family" }) {
                try { ExtSuperblockInspector.inspect(image, offset, bytes) }
                catch (e: IllegalArgumentException) { warnings.add("Invalid or incomplete ext geometry"); null }
            } else null
            val f2fs = if (signatures.any { it.filesystem == "F2FS" }) {
                F2fsSuperblockInspector.inspect(image, offset, bytes).also {
                    if (it.primary == null && it.secondary == null) warnings.add("No plausible F2FS geometry")
                    if (it.copiesAgree == false) warnings.add("F2FS geometry copies disagree")
                }
            } else null
            if (ext?.exceedsImage == true) warnings.add("ext geometry exceeds captured partition bytes")
            if (f2fs?.primary?.exceedsImage == true || f2fs?.secondary?.exceedsImage == true) warnings.add("F2FS geometry exceeds captured partition bytes")
            val checkpoint = if (f2fs != null) F2fsCheckpointInspector.inspect(image,offset,bytes) else null
            Finding(partition, offset, signatures, ext, f2fs, warnings, checkpoint)
        }
    }
}

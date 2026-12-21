package com.example.forensics.core.image

/**
 * Finds selected file/container signatures in a bounded prefix of an image.
 * A hit indicates a candidate byte pattern only; it does not prove a valid file or recover it.
 */
object SignatureScanner {
    private data class Pattern(val format: String, val description: String, val bytes: ByteArray)
    private val patterns = listOf(
        Pattern("PNG", "PNG image candidate", byteArrayOf(0x89.toByte(), 0x50, 0x4e, 0x47, 0x0d, 0x0a, 0x1a, 0x0a)),
        Pattern("JPEG", "JPEG image candidate", byteArrayOf(0xff.toByte(), 0xd8.toByte(), 0xff.toByte())),
        Pattern("PDF", "PDF document candidate", "%PDF-".toByteArray(Charsets.US_ASCII)),
        Pattern("SQLite", "SQLite database candidate", "SQLite format 3\u0000".toByteArray(Charsets.US_ASCII)),
        Pattern("ZIP", "ZIP local file header candidate", byteArrayOf(0x50, 0x4b, 0x03, 0x04)),
        Pattern("GZIP", "GZIP stream candidate", byteArrayOf(0x1f, 0x8b.toByte())),
        Pattern("ELF", "ELF executable candidate", byteArrayOf(0x7f, 0x45, 0x4c, 0x46)),
        Pattern("E01/EVF", "Expert Witness Format candidate", byteArrayOf(0x45, 0x56, 0x46))
    )

    const val DEFAULT_CHUNK_SIZE = 1024 * 1024
    const val MAX_TOTAL_HITS = 128
    const val MAX_HITS_PER_FORMAT = 24

    fun scan(
        source: RandomAccessEvidence,
        limitBytes: Long,
        chunkSize: Int = DEFAULT_CHUNK_SIZE
    ): List<ImageSignatureHit> {
        require(limitBytes >= 0L) { "Scan limit cannot be negative" }
        require(chunkSize in 4096..(8 * 1024 * 1024)) { "Chunk size must be between 4 KiB and 8 MiB" }
        val scanBytes = minOf(source.sizeBytes, limitBytes)
        if (scanBytes == 0L) return emptyList()

        val hits = mutableListOf<ImageSignatureHit>()
        val counts = mutableMapOf<String, Int>()
        val overlapSize = patterns.maxOf { it.bytes.size } - 1
        var position = 0L
        var overlap = ByteArray(0)

        while (position < scanBytes && hits.size < MAX_TOTAL_HITS) {
            val requested = minOf(chunkSize.toLong(), scanBytes - position).toInt()
            val chunk = source.readAt(position, requested)
            if (chunk.isEmpty()) break
            val joined = ByteArray(overlap.size + chunk.size)
            System.arraycopy(overlap, 0, joined, 0, overlap.size)
            System.arraycopy(chunk, 0, joined, overlap.size, chunk.size)
            val joinedStartOffset = position - overlap.size

            for (pattern in patterns) {
                if ((counts[pattern.format] ?: 0) >= MAX_HITS_PER_FORMAT) continue
                var index = 0
                while (index <= joined.size - pattern.bytes.size && hits.size < MAX_TOTAL_HITS) {
                    if (matches(joined, index, pattern.bytes)) {
                        val absoluteOffset = joinedStartOffset + index
                        // Keep a match only when its final byte extends beyond the previous chunk boundary.
                        // This includes signatures split across two chunks without duplicating old matches.
                        if (absoluteOffset >= 0L && absoluteOffset + pattern.bytes.size > position) {
                            hits += ImageSignatureHit(absoluteOffset, pattern.format, pattern.description)
                            counts[pattern.format] = (counts[pattern.format] ?: 0) + 1
                        }
                        index += pattern.bytes.size
                    } else {
                        index++
                    }
                    if ((counts[pattern.format] ?: 0) >= MAX_HITS_PER_FORMAT) break
                }
            }

            overlap = joined.copyOfRange(maxOf(0, joined.size - overlapSize), joined.size)
            position += chunk.size
            if (chunk.size < requested) break
        }
        return hits.sortedBy { it.offsetBytes }
    }

    private fun matches(data: ByteArray, offset: Int, signature: ByteArray): Boolean {
        for (index in signature.indices) if (data[offset + index] != signature[index]) return false
        return true
    }
}

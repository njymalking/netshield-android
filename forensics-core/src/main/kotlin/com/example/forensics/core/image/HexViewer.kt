package com.example.forensics.core.image

/** A single row in a conventional 16-byte hexadecimal view. */
data class HexLine(
    val offset: Long,
    val hex: String,
    val ascii: String
)

object HexViewer {
    const val DEFAULT_BYTES_PER_LINE = 16
    const val MAX_VIEW_BYTES = 64 * 1024

    fun render(
        source: RandomAccessEvidence,
        offset: Long,
        length: Int,
        bytesPerLine: Int = DEFAULT_BYTES_PER_LINE
    ): List<HexLine> {
        require(offset >= 0L) { "Offset cannot be negative" }
        require(length in 0..MAX_VIEW_BYTES) { "Hex view is limited to $MAX_VIEW_BYTES bytes" }
        require(bytesPerLine in 8..32) { "Bytes per line must be between 8 and 32" }
        require(offset <= source.sizeBytes) { "Offset is outside the evidence image" }

        val bytes = source.readAt(offset, length)
        return buildList {
            var index = 0
            while (index < bytes.size) {
                val end = minOf(index + bytesPerLine, bytes.size)
                val chunk = bytes.copyOfRange(index, end)
                val hex = chunk.joinToString(" ") { "%02X".format(it.toInt() and 0xff) }
                val ascii = chunk.map { byte ->
                    val value = byte.toInt() and 0xff
                    if (value in 0x20..0x7e) value.toChar() else '.'
                }.joinToString("")
                add(HexLine(offset + index, hex, ascii))
                index = end
            }
        }
    }
}

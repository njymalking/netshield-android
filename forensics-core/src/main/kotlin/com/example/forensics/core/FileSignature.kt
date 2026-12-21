package com.example.forensics.core

/** Identifies a few common evidence/container formats from their byte signatures. */
object FileSignature {
    data class Result(val format: String, val description: String, val confidence: String)

    fun detect(bytes: ByteArray): Result {
        fun starts(vararg values: Int): Boolean = bytes.size >= values.size && values.indices.all { (bytes[it].toInt() and 0xff) == values[it] }
        return when {
            starts(0x45, 0x56, 0x46) -> Result("E01/EVF", "Expert Witness Format evidence container", "signature")
            starts(0x50, 0x4b, 0x03, 0x04) -> Result("ZIP", "ZIP archive", "signature")
            starts(0x53, 0x51, 0x4c, 0x69, 0x74, 0x65) -> Result("SQLite", "SQLite database", "signature")
            starts(0x25, 0x50, 0x44, 0x46) -> Result("PDF", "PDF document", "signature")
            starts(0x89, 0x50, 0x4e, 0x47, 0x0d, 0x0a, 0x1a, 0x0a) -> Result("PNG", "PNG image", "signature")
            starts(0xff, 0xd8, 0xff) -> Result("JPEG", "JPEG image", "signature")
            starts(0x1f, 0x8b) -> Result("GZIP", "GZIP compressed data", "signature")
            starts(0x7f, 0x45, 0x4c, 0x46) -> Result("ELF", "Executable and Linkable Format", "signature")
            else -> Result("RAW/Unknown", "No recognized leading signature; may be a raw disk image", "heuristic")
        }
    }
}

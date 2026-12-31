package com.example.data.forensics.acquisition

import java.io.ByteArrayInputStream
import java.io.ByteArrayOutputStream
import java.io.IOException
import java.io.InputStream
import java.io.OutputStream
import java.security.MessageDigest
import java.util.concurrent.CancellationException
import org.junit.Assert.*
import org.junit.Test

class SegmentedImageExporterTest {
    private fun hash(bytes: ByteArray) = MessageDigest.getInstance("SHA-256").digest(bytes).joinToString("") { "%02x".format(it) }
    private class Sink(private val corrupt: Boolean = false) : ImageSegmentSink {
        val files = linkedMapOf<String, ByteArrayOutputStream>()
        override fun create(name: String): OutputStream {
            check(name !in files)
            return ByteArrayOutputStream().also { files[name] = it }
        }
        override fun reopen(name: String): InputStream = ByteArrayInputStream(
            files.getValue(name).toByteArray().also { if (corrupt && it.isNotEmpty()) it[0] = (it[0].toInt() xor 1).toByte() })
    }
    private val bytes = ByteArray(11) { it.toByte() }
    @Test fun partsAreOrderedWithExactOffsetsAndHashes() {
        val sink = Sink()
        val result = SegmentedImageExporter.export(ByteArrayInputStream(bytes), 11, hash(bytes), sink, 4)
        assertEquals(listOf(0L, 4L, 8L), result.segments.map { it.offset })
        assertEquals(listOf(4L, 4L, 3L), result.segments.map { it.size })
        assertEquals(listOf("image.img.0001", "image.img.0002", "image.img.0003"), result.segments.map { it.name })
        assertArrayEquals(bytes, sink.files.values.flatMap { it.toByteArray().toList() }.toByteArray())
        result.segments.forEach { assertEquals(hash(sink.files.getValue(it.name).toByteArray()), it.sha256) }
        assertEquals(hash(bytes), result.sha256)
    }
    @Test fun singlePartPreservesRawImageName() {
        val result = SegmentedImageExporter.export(ByteArrayInputStream(bytes), 11, hash(bytes), Sink(), 11)
        assertEquals("image.img", result.segments.single().name)
    }
    @Test fun shortOrLongSourceFails() {
        assertThrows(IOException::class.java) { SegmentedImageExporter.export(ByteArrayInputStream(bytes), 12, hash(bytes), Sink(), 4) }
        assertThrows(IOException::class.java) { SegmentedImageExporter.export(ByteArrayInputStream(bytes), 10, hash(bytes), Sink(), 4) }
    }
    @Test fun changedSegmentFailsReadback() {
        assertThrows(IOException::class.java) { SegmentedImageExporter.export(ByteArrayInputStream(bytes), 11, hash(bytes), Sink(true), 4) }
    }
    @Test fun wrongOriginalHashFails() {
        assertThrows(IOException::class.java) { SegmentedImageExporter.export(ByteArrayInputStream(bytes), 11, "0".repeat(64), Sink(), 4) }
    }
    @Test fun cancellationStopsExport() {
        var cancelled = false
        assertThrows(CancellationException::class.java) {
            SegmentedImageExporter.export(ByteArrayInputStream(bytes), 11, hash(bytes), Sink(), 4,
                checkActive = { if (cancelled) throw CancellationException() }, progress = { cancelled = true })
        }
    }
    @Test fun rejectsTooManyPartsBeforeOpeningSink() {
        val sink = Sink()
        assertThrows(IllegalArgumentException::class.java) { SegmentedImageExporter.export(ByteArrayInputStream(bytes), 1025, hash(bytes), sink, 1) }
        assertTrue(sink.files.isEmpty())
    }
    @Test fun prefixExportNamesStayDistinct() {
        val sink = Sink()
        val result = SegmentedImageExporter.export(ByteArrayInputStream(bytes), 11, hash(bytes),
            sink, 4, baseName = "range.img")
        assertEquals(listOf("range.img.0001", "range.img.0002", "range.img.0003"), result.segments.map { it.name })
        assertEquals(hash(bytes), result.sha256)
    }
}

package com.example

import com.example.data.forensics.*
import org.junit.Assert.*
import org.junit.Test
import org.junit.Rule
import org.junit.rules.TemporaryFolder
import java.io.File
import java.io.InputStream

class ExternalCopyFailureRegressionTest {
    @get:Rule val folder = TemporaryFolder()
    private val context = ExternalAcquisitionPolicy.Context("LAB", "device", true, true, 1000, 3, true, true)
    @Test fun rejectsShortLongAndStalledStreams() {
        val stalled = object : InputStream() {
            override fun read(): Int = 0
            override fun read(b: ByteArray, off: Int, len: Int): Int = 0
        }
        for (input in listOf("ab".byteInputStream(), "abcd".byteInputStream(), stalled)) {
            val dest = File(folder.root, "copy")
            assertTrue(runCatching { ExternalLogicalCopy.copy(context, input, dest) }.isFailure)
            assertFalse(dest.exists())
        }
    }
    @Test fun preservesExistingDestinationAndCancelsNewCopy() {
        val existing = folder.newFile().apply { writeText("keep") }
        assertTrue(runCatching { ExternalLogicalCopy.copy(context, "abc".byteInputStream(), existing) }.isFailure)
        assertEquals("keep", existing.readText())
        val dest = File(folder.root, "cancelled")
        assertTrue(runCatching { ExternalLogicalCopy.copy(context, "abc".byteInputStream(), dest, { true }) }.isFailure)
        assertFalse(dest.exists())
    }
}

package com.example

import com.example.data.forensics.ExternalAcquisitionPolicy
import com.example.data.forensics.ExternalLogicalCopy
import org.junit.Assert.*
import org.junit.Test
import org.junit.Rule
import org.junit.rules.TemporaryFolder

class ExternalLogicalCopyTest {
    @get:Rule val folder = TemporaryFolder()
    private val context = ExternalAcquisitionPolicy.Context("LAB", "fixture", true, true, 1024, 3, true, true)
    @Test fun verifiedCopy() {
        val target = folder.root.resolve("copy.bin")
        val result = ExternalLogicalCopy.copy(context, "abc".byteInputStream(), target)
        assertEquals(3L, result.bytes)
        assertEquals("ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad", result.sha256)
        assertEquals("abc", target.readText())
    }
    @Test fun rejectsShortLongCancelledAndExisting() {
        for (data in listOf("ab", "abcd", "abc")) {
            val target = folder.root.resolve("failed.bin")
            assertTrue(runCatching { ExternalLogicalCopy.copy(context, data.byteInputStream(), target, { data == "abc" }) }.isFailure)
            assertFalse(target.exists())
        }
        val target = folder.newFile("existing.bin")
        target.writeText("preserve")
        assertTrue(runCatching { ExternalLogicalCopy.copy(context, "abc".byteInputStream(), target) }.isFailure)
        assertEquals("preserve", target.readText())
    }
}

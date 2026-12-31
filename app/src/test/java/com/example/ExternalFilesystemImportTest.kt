package com.example

import com.example.data.forensics.*
import org.junit.Assert.*
import org.junit.Test
import org.junit.Rule
import org.junit.rules.TemporaryFolder

class ExternalFilesystemImportTest {
    @get:Rule val folder = TemporaryFolder()
    @Test fun copiesWithoutChangingSourceAndRejectsOverwrite() {
        val source = folder.newFile("source.bin").apply { writeText("abc") }
        val target = folder.root.resolve("target.bin")
        val context = ExternalAcquisitionPolicy.Context("LAB", "fixture", true, true, 1024, 3, true, true)
        val result = ExternalFilesystemImport.acquire(source, target, context)
        assertEquals("abc", source.readText())
        assertEquals("abc", target.readText())
        assertEquals("ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad", result.sha256)
        assertTrue(runCatching { ExternalFilesystemImport.acquire(source, source, context) }.isFailure)
        assertTrue(runCatching { ExternalFilesystemImport.acquire(source, target, context) }.isFailure)
        assertEquals("abc", source.readText())
    }
}

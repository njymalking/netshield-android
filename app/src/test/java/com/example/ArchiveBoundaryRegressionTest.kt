package com.example

import com.example.data.forensics.ExternalAcquisitionArchive
import org.junit.Assert.*
import org.junit.Test
import org.junit.Rule
import org.junit.rules.TemporaryFolder
import java.io.File
import java.util.UUID

class ArchiveBoundaryRegressionTest {
    @get:Rule val folder = TemporaryFolder()
    @Test fun rejectsOversizedMetadataBeforeParsing() {
        val id = UUID.randomUUID().toString()
        val dir = File(folder.root, id).apply { mkdir() }
        File(dir, "acquisition.json").writeBytes(ByteArray(1024 * 1024 + 1))
        val error = runCatching { ExternalAcquisitionArchive.record(folder.root, id) }.exceptionOrNull()
        assertEquals("Metadata exceeds limit", error?.message)
    }
    @Test fun rejectsDirectoryAlias() {
        val id = UUID.randomUUID().toString()
        val other = folder.newFolder()
        java.nio.file.Files.createSymbolicLink(File(folder.root, id).toPath(), other.toPath())
        assertTrue(runCatching { ExternalAcquisitionArchive.record(folder.root, id) }.isFailure)
    }
}

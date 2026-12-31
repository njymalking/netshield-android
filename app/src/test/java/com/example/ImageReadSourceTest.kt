package com.example
import com.example.data.forensics.*
import org.junit.Test
import org.junit.Assert.*
import org.junit.Rule
import org.junit.rules.TemporaryFolder

class ImageReadSourceTest {
    @get:Rule val folder = TemporaryFolder()
    @Test fun fingerprintAndProbeThroughSameSource() {
        val raw = ByteArray(8192)
        raw[1080] = 0x53
        raw[1081] = 0xef.toByte()
        val file = folder.newFile().apply { writeBytes(raw) }
        withImageFile(file) { source ->
            val before = ImageFingerprint.sha256(source)
            assertEquals(8192L, before.first)
            assertEquals(AndroidImageProbe.inspect(file), AndroidImageProbe.inspect(source))
            assertEquals(GptImageInspector.inspect(file), GptImageInspector.inspect(source))
            assertEquals(before, ImageFingerprint.sha256(source))
            assertTrue(runCatching { ImageFingerprint.sha256(source) { true } }.isFailure)
        }
        assertArrayEquals(raw, file.readBytes())
    }
}

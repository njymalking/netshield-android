package com.example.data.forensics.acquisition.logical

import java.io.ByteArrayInputStream
import java.io.ByteArrayOutputStream
import java.io.IOException
import java.security.MessageDigest
import java.util.concurrent.CancellationException
import org.junit.Assert.*
import org.junit.Test

class LogicalStreamVerifierTest {
    private val bytes = ByteArray(100) { it.toByte() }
    private fun sha(data: ByteArray) = MessageDigest.getInstance("SHA-256").digest(data).joinToString("") { "%02x".format(it) }

    @Test fun unknownLengthCanBeCopiedWithinLimit() {
        val out = ByteArrayOutputStream()
        val result = LogicalStreamVerifier.copy(ByteArrayInputStream(bytes), out, 100, null)
        assertEquals(100L, result.size)
        assertEquals(sha(bytes), result.sha256)
        assertArrayEquals(bytes, out.toByteArray())
    }

    @Test fun knownLengthIsChecked() {
        assertThrows(IOException::class.java) { LogicalStreamVerifier.copy(ByteArrayInputStream(bytes), ByteArrayOutputStream(), 101, 101) }
        assertThrows(IOException::class.java) { LogicalStreamVerifier.copy(ByteArrayInputStream(bytes), ByteArrayOutputStream(), 101, 99) }
    }

    @Test fun unknownLengthCannotExceedLimit() {
        assertThrows(IOException::class.java) { LogicalStreamVerifier.copy(ByteArrayInputStream(bytes), ByteArrayOutputStream(), 99, null) }
    }

    @Test fun emptyFileIsAllowed() {
        val result = LogicalStreamVerifier.copy(ByteArrayInputStream(byteArrayOf()), ByteArrayOutputStream(), 0, 0)
        assertEquals(sha(byteArrayOf()), result.sha256)
    }

    @Test fun readBackDetectsCorruption() {
        val expected = LogicalCopy(100, sha(bytes))
        LogicalStreamVerifier.verify(ByteArrayInputStream(bytes), expected)
        assertThrows(IOException::class.java) { LogicalStreamVerifier.verify(ByteArrayInputStream(ByteArray(100)), expected) }
    }

    @Test fun cancellationIsNotSwallowed() {
        assertThrows(CancellationException::class.java) {
            LogicalStreamVerifier.copy(ByteArrayInputStream(bytes), ByteArrayOutputStream(), 100, null, { throw CancellationException() })
        }
    }

    @Test fun categoryHintsAreCaseInsensitiveAndNotContentClaims() {
        assertEquals("IMAGE", LogicalStreamVerifier.category("a.JPG", null))
        assertEquals("DATABASE", LogicalStreamVerifier.category("a.db", null))
        assertEquals("DOCUMENT", LogicalStreamVerifier.category("a", "application/pdf"))
        assertEquals("OTHER", LogicalStreamVerifier.category("a.unknown", null))
    }
}

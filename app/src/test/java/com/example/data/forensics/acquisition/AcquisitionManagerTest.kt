package com.example.data.forensics.acquisition

import java.io.ByteArrayInputStream
import java.io.ByteArrayOutputStream
import java.io.IOException
import java.io.InputStream
import java.io.OutputStream
import java.util.concurrent.CancellationException
import org.junit.Assert.*
import org.junit.Test

class AcquisitionManagerTest {
    private val session = AcquisitionSession("synthetic-session")
    private val manager = AcquisitionManager { 123L }

    private class Source(
        private val bytes: ByteArray,
        override val sizeBytes: Long = bytes.size.toLong(),
        override val identity: String = "fixture"
    ) : AcquisitionSource {
        var opened = false
        override fun openRead(): InputStream {
            opened = true
            return ByteArrayInputStream(bytes)
        }
    }
    private class Destination(
        override val identity: String = "new-output",
        private val mutate: (ByteArray) -> ByteArray = { it },
        private val failWrite: Boolean = false,
        private val failClose: Boolean = false
    ) : AcquisitionDestination {
        private val bytes = ByteArrayOutputStream()
        var opened = false
        override fun openNewOutput(): OutputStream {
            check(!opened)
            opened = true
            return object : OutputStream() {
                override fun write(b: Int) {
                    if (failWrite) throw IOException("synthetic failure")
                    bytes.write(b)
                }
                override fun close() {
                    if (failClose) throw IOException("synthetic close failure")
                }
            }
        }
        override fun openVerificationInput(): InputStream =
            ByteArrayInputStream(mutate(bytes.toByteArray()))
    }

    @Test fun verifiedOutputHasExpectedHashAndProgress() {
        val progress = mutableListOf<AcquisitionProgress>()
        val result = manager.acquire(session, Source("abc".toByteArray()), Destination(), true, 3, onProgress = { progress.add(it) })
        assertTrue(result.completeAndVerified)
        assertEquals(3L, result.bytesWritten)
        assertEquals(3L, result.bytesVerified)
        assertEquals("ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad", result.verifiedSha256)
        assertEquals(listOf(AcquisitionStage.COPY, AcquisitionStage.VERIFY), progress.map { it.stage }.distinct())
        assertEquals(1.0, progress.last().fraction, 0.0)
    }

    @Test fun noAuthorizationDoesNotOpenAnything() {
        val source = Source(byteArrayOf(1))
        val dest = Destination()
        val result = manager.acquire(session, source, dest, false, 1)
        assertFalse(source.opened)
        assertFalse(dest.opened)
        assertEquals(AcquisitionStage.PREFLIGHT, result.error?.stage)
    }

    @Test fun sameIdentityAndExcessiveSizeRefusedBeforeWrites() {
        val source = Source(byteArrayOf(1))
        val same = Destination(identity = source.identity)
        assertFalse(manager.acquire(session, source, same, true, 1).completeAndVerified)
        val other = Destination()
        assertFalse(manager.acquire(session, source, other, true, 0).completeAndVerified)
        assertFalse(source.opened)
        assertFalse(same.opened)
        assertFalse(other.opened)
    }

    @Test fun shortAndLongSourcesFail() {
        val short = manager.acquire(session, Source(byteArrayOf(1), 2), Destination(), true, 2)
        val long = manager.acquire(session, Source(byteArrayOf(1, 2), 1), Destination(), true, 1)
        assertEquals(AcquisitionState.FAILED, short.state)
        assertEquals(1L, short.bytesWritten)
        assertEquals(AcquisitionState.FAILED, long.state)
        assertNull(short.writtenSha256)
        assertNull(long.writtenSha256)
    }

    @Test fun writeAndCloseFailureAreNotVerified() {
        for (dest in listOf(Destination(failWrite = true), Destination(failClose = true))) {
            val result = manager.acquire(session, Source(byteArrayOf(1)), dest, true, 1)
            assertEquals(AcquisitionState.FAILED, result.state)
            assertEquals(AcquisitionStage.COPY, result.error?.stage)
            assertNull(result.writtenSha256)
            assertFalse(result.completeAndVerified)
        }
    }

    @Test fun modifiedOrTruncatedOutputFailsVerification() {
        for (mutate in listOf<(ByteArray) -> ByteArray>({ byteArrayOf(9) }, { byteArrayOf() }, { byteArrayOf(1, 2) })) {
            val result = manager.acquire(session, Source(byteArrayOf(1)), Destination(mutate = mutate), true, 1)
            assertEquals(AcquisitionState.FAILED, result.state)
            assertEquals(AcquisitionStage.VERIFY, result.error?.stage)
            assertNotNull(result.writtenSha256)
            assertFalse(result.completeAndVerified)
        }
    }

    @Test fun cancellationNeverReturnsVerified() {
        var cancel = false
        val result = manager.acquire(session, Source(ByteArray(100000)), Destination(), true, 100000,
            checkActive = { if (cancel) throw CancellationException() },
            onProgress = { if (it.processedBytes > 0) cancel = true })
        assertEquals(AcquisitionState.CANCELLED, result.state)
        assertEquals(65536L, result.bytesWritten)
        assertFalse(result.completeAndVerified)
    }

    @Test fun zeroLengthFileIsValid() {
        val result = manager.acquire(session, Source(byteArrayOf()), Destination(), true, 0)
        assertTrue(result.completeAndVerified)
        assertEquals(0L, result.bytesWritten)
    }
}

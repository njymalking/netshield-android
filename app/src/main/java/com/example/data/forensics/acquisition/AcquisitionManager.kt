package com.example.data.forensics.acquisition

import java.io.IOException
import java.security.MessageDigest
import java.util.concurrent.CancellationException

/**
 * Synchronous, bounded, read-only source contract for authorized files/lab fixtures.
 * Call on a worker thread. No raw block access, permissions, background service,
 * checkpoint/resume or Android provider integration is implemented here.
 */
class AcquisitionManager(
    private val clock: () -> Long = System::currentTimeMillis
) {
    fun acquire(
        session: AcquisitionSession,
        source: AcquisitionSource,
        destination: AcquisitionDestination,
        authorized: Boolean,
        maxBytes: Long,
        checkActive: () -> Unit = {},
        onProgress: (AcquisitionProgress) -> Unit = {}
    ): AcquisitionManifest {
        val started = clock()
        val sourceId = source.identity
        val destinationId = destination.identity
        val expected = source.sizeBytes
        var stage = AcquisitionStage.PREFLIGHT
        var written = 0L
        var verified = 0L
        var writtenHash: String? = null
        var verifiedHash: String? = null

        fun finish(state: AcquisitionState, error: AcquisitionError? = null) = AcquisitionManifest(
            session, sourceId, destinationId, expected, started, clock(),
            state, written, verified, writtenHash, verifiedHash, error
        )
        fun progress(bytes: Long) {
            onProgress(AcquisitionProgress(stage, bytes, expected))
        }
        try {
            checkActive()
            require(authorized) { "Authorization required" }
            require(session.id.isNotBlank())
            require(sourceId.isNotBlank() && destinationId.isNotBlank())
            require(sourceId != destinationId) { "Source and destination overlap" }
            require(maxBytes >= 0L && expected in 0L..maxBytes) { "Invalid or excessive size" }

            val buffer = ByteArray(64 * 1024)
            val writeDigest = MessageDigest.getInstance("SHA-256")
            stage = AcquisitionStage.COPY
            progress(0L)
            source.openRead().use { input ->
                checkActive()
                destination.openNewOutput().use { output ->
                    while (true) {
                        checkActive()
                        val n = input.read(buffer)
                        if (n == -1) break
                        if (n <= 0 || n.toLong() > expected - written) throw IOException("Unexpected source length")
                        output.write(buffer, 0, n)
                        writeDigest.update(buffer, 0, n)
                        written += n
                        progress(written)
                    }
                    if (written != expected) throw IOException("Incomplete source")
                    checkActive()
                    output.flush()
                }
            }
            writtenHash = writeDigest.digest().hex()

            stage = AcquisitionStage.VERIFY
            progress(0L)
            val verifyDigest = MessageDigest.getInstance("SHA-256")
            destination.openVerificationInput().use { input ->
                while (true) {
                    checkActive()
                    val n = input.read(buffer)
                    if (n == -1) break
                    if (n <= 0 || n.toLong() > expected - verified) throw IOException("Unexpected output length")
                    verifyDigest.update(buffer, 0, n)
                    verified += n
                    progress(verified)
                }
            }
            if (verified != expected) throw IOException("Incomplete output")
            verifiedHash = verifyDigest.digest().hex()
            if (verifiedHash != writtenHash) throw IOException("Output digest mismatch")
            checkActive()
            return finish(AcquisitionState.COMPLETED_VERIFIED)
        } catch (e: CancellationException) {
            return finish(AcquisitionState.CANCELLED, AcquisitionError(stage, if (stage == AcquisitionStage.VERIFY) verified else written, "cancelled"))
        } catch (e: Exception) {
            return finish(AcquisitionState.FAILED, AcquisitionError(stage, if (stage == AcquisitionStage.VERIFY) verified else written, e.javaClass.simpleName))
        }
    }

    private fun ByteArray.hex(): String = joinToString("") { "%02x".format(it) }
}

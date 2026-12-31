package com.example.data.forensics.acquisition

import java.io.InputStream
import java.io.OutputStream

/** A caller-authorized file or synthetic fixture, not a raw device adapter. */
interface AcquisitionSource {
    val identity: String
    val sizeBytes: Long
    fun openRead(): InputStream
}

/** Implementations must exclusively create a NEW output and never overwrite evidence.
 * Identity must describe the underlying resource, not just a display name.
 * No Android or raw-device implementation is provided by this core.
 */
interface AcquisitionDestination {
    val identity: String
    fun openNewOutput(): OutputStream
    fun openVerificationInput(): InputStream
}

enum class AcquisitionState { COMPLETED_VERIFIED, FAILED, CANCELLED }
enum class AcquisitionStage { PREFLIGHT, COPY, VERIFY }
data class AcquisitionSession(val id: String, val caseCode: String = "")
data class AcquisitionProgress(
    val stage: AcquisitionStage,
    val processedBytes: Long,
    val expectedBytes: Long
) {
    val fraction: Double get() = if (expectedBytes <= 0L) 0.0
        else (processedBytes.toDouble() / expectedBytes.toDouble()).coerceIn(0.0, 1.0)
}

/** Offset is a confirmed byte count, not an inferred damaged physical sector. */
data class AcquisitionError(
    val stage: AcquisitionStage,
    val confirmedBytes: Long,
    val kind: String
)

data class AcquisitionManifest(
    val session: AcquisitionSession,
    val sourceIdentity: String,
    val destinationIdentity: String,
    val expectedBytes: Long,
    val startedAtEpochMs: Long,
    val finishedAtEpochMs: Long,
    val state: AcquisitionState,
    val bytesWritten: Long,
    val bytesVerified: Long,
    val writtenSha256: String?,
    val verifiedSha256: String?,
    val error: AcquisitionError?
) {
    val completeAndVerified: Boolean get() =
        state == AcquisitionState.COMPLETED_VERIFIED &&
            bytesWritten == expectedBytes && bytesVerified == expectedBytes &&
            writtenSha256 != null && writtenSha256 == verifiedSha256 && error == null
}

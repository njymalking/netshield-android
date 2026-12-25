package com.example.data.forensics.acquisition

import java.util.UUID

internal enum class SessionKind(val segment: String) { LOGICAL("logical"), USB("usb") }

internal data class SessionEvidenceRef(val kind: SessionKind, val id: String) {
    init { require(UUID.fromString(id).toString() == id) }
    override fun toString(): String = "netshield-session://${kind.segment}/$id"

    companion object {
        fun isReserved(raw: String): Boolean = raw.startsWith("netshield-session:", ignoreCase = true)
        fun parse(raw: String): SessionEvidenceRef {
            val match = Regex("^netshield-session://(logical|usb)/([0-9a-f-]{36})$").matchEntire(raw)
                ?: throw IllegalArgumentException("Invalid acquisition session reference")
            return SessionEvidenceRef(SessionKind.entries.single { it.segment == match.groupValues[1] }, match.groupValues[2])
        }
    }
}

/** Evidence hash anchors the exact manifest bytes; all referenced payloads are also reverified. */
internal data class VerifiedSessionManifest(
    val manifestBytes: Long,
    val manifestSha256: String,
    val payloadBytes: Long,
    val payloadCount: Int,
    val complete: Boolean,
    val skipped: Int,
    val imageSha256: String? = null,
    val captureDescription: String? = null
) {
    fun description(): String =
        "manifest SHA-256=$manifestSha256; payloadBytes=$payloadBytes; payloadCount=$payloadCount; completeWithinScope=$complete; recordedOmissions=$skipped" +
            (imageSha256?.let { "; RAW SHA-256=$it; experimental USB lab; hardware write protection not verified" } ?: "; logical selection only; no source snapshot guaranteed") +
            (captureDescription?.let { "; $it" } ?: "")
}

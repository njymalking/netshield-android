package com.example.data.forensics

/** Explicit scope for an already authorized ADB session. No transport or shell execution. */
object AdbAcquisitionScope {
    data class Request(val authorizationReference: String, val deviceSerial: String,
        val approvedRoot: String, val requestedPath: String, val existingAuthorization: Boolean,
        val initialStateRecorded: Boolean, val sourceChangeRiskAcknowledged: Boolean)
    data class Decision(val allowed: Boolean, val reason: String)
    private fun validPath(path: String): Boolean =
        path.startsWith("/") && path.length <= 4096 &&
        path.drop(1).split('/').all { it.isNotBlank() && it != "." && it != ".." &&
            it.none { c -> c.isISOControl() || c == '\\' } }
    fun evaluate(r: Request): Decision {
        if (r.authorizationReference.isBlank() || r.deviceSerial.isBlank())
            return Decision(false, "Missing authorization or device identity")
        if (!r.existingAuthorization || !r.initialStateRecorded || !r.sourceChangeRiskAcknowledged)
            return Decision(false, "Existing authorization and recorded source state required")
        if (!validPath(r.approvedRoot) || !validPath(r.requestedPath))
            return Decision(false, "Invalid absolute path")
        if (!r.approvedRoot.startsWith("/storage/emulated/0/"))
            return Decision(false, "Only explicitly approved shared-storage subdirectories supported")
        if (!r.requestedPath.startsWith(r.approvedRoot + "/"))
            return Decision(false, "Outside approved directory")
        return Decision(true, "Lexical scope accepted; remote canonical path and session identity still require verification")
    }
}

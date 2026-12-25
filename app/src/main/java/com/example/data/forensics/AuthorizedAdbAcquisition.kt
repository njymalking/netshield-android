package com.example.data.forensics

import java.io.File
import java.io.InputStream

/** Adapter contract only. A transport must independently establish authorization and canonical paths. */
object AuthorizedAdbAcquisition {
    data class Source(val serial: String, val canonicalPath: String, val bytes: Long, val modified: Long)
    interface ReadSession {
        fun isAuthorized(): Boolean
        fun stat(path: String): Source
        fun openRead(source: Source): InputStream
    }
    fun acquire(session: ReadSession, request: AdbAcquisitionScope.Request,
                context: ExternalAcquisitionPolicy.Context, destination: File,
                cancelled: () -> Boolean = { false }): ExternalLogicalCopy.Result {
        require(AdbAcquisitionScope.evaluate(request).allowed)
        require(context.sourceIdentifier == request.deviceSerial &&
            context.authorizationReference == request.authorizationReference)
        require(ExternalAcquisitionPolicy.evaluate(ExternalAcquisitionPolicy.Operation.ADB_READ, context).allowed)
        check(session.isAuthorized() && !cancelled())
        val before = session.stat(request.requestedPath)
        require(before.serial == request.deviceSerial && before.canonicalPath == request.requestedPath &&
            before.bytes == context.expectedBytes)
        var copied = false
        try {
        val result = session.openRead(before).use {
            ExternalLogicalCopy.copy(context, it, destination,
                { cancelled() || !session.isAuthorized() }, operation = ExternalAcquisitionPolicy.Operation.ADB_READ).also { copied = true }
        }
            check(!cancelled() && session.isAuthorized() && session.stat(request.requestedPath) == before)
            return result
        } catch (e: Throwable) {
            if (copied && !destination.delete()) e.addSuppressed(IllegalStateException("Unstable destination cleanup failed"))
            throw e
        }
    }
}

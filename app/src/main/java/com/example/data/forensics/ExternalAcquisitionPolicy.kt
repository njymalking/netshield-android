package com.example.data.forensics

/** Fail-closed policy for future external acquisition adapters. Not a hardware write blocker. */
object ExternalAcquisitionPolicy {
    enum class Operation { INVENTORY, MTP_READ, ADB_READ, FILESYSTEM_READ, RAW_READ, INSTALL_APP, UNLOCK_BOOTLOADER, ROOT, FLASH, WRITE_SOURCE, DELETE_SOURCE }
    data class Context(
        val authorizationReference: String,
        val sourceIdentifier: String,
        val initialStateRecorded: Boolean,
        val destinationSeparate: Boolean,
        val availableBytes: Long,
        val expectedBytes: Long?,
        val existingReadAccess: Boolean,
        val sourceChangeRiskAcknowledged: Boolean
    )
    data class Decision(val allowed: Boolean, val reason: String)
    fun evaluate(operation: Operation, context: Context): Decision {
        if (operation !in setOf(Operation.INVENTORY, Operation.MTP_READ, Operation.ADB_READ, Operation.FILESYSTEM_READ, Operation.RAW_READ))
            return Decision(false, "Source modification is prohibited")
        if (context.authorizationReference.isBlank() || context.sourceIdentifier.isBlank())
            return Decision(false, "Authorization and source identity required")
        if (!context.initialStateRecorded || !context.sourceChangeRiskAcknowledged)
            return Decision(false, "Record source state and acknowledge live-device risks")
        if (operation == Operation.INVENTORY) return Decision(true, "Inventory only; no acquisition authorization implied")
        if (!context.existingReadAccess || !context.destinationSeparate)
            return Decision(false, "Existing authorized read access and separate destination required")
        val size = context.expectedBytes ?: return Decision(false, "Acquisition size must be established")
        if (size <= 0 || context.availableBytes < size)
            return Decision(false, "Insufficient or invalid destination capacity")
        return Decision(true, "Policy preflight passed; source immutability is not guaranteed")
    }
}

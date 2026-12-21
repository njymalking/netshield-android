package com.example.forensics.core.custody

import java.io.File
import java.nio.charset.StandardCharsets
import java.security.MessageDigest
import java.time.Instant
import java.util.Base64

/** Append-only, hash-chained custody log. It records operator-supplied facts; it cannot prove them. */
data class CustodyEvent(
    val sequence: Long,
    val timestampUtc: String,
    val caseId: String,
    val evidenceId: String,
    val action: String,
    val actor: String,
    val fromHolder: String,
    val toHolder: String,
    val purpose: String,
    val notes: String,
    val previousHash: String,
    val eventHash: String
)

data class LedgerVerification(val valid: Boolean, val eventCount: Int, val message: String)

object ChainOfCustodyLedger {
    private const val GENESIS = "GENESIS"
    private val encoder = Base64.getUrlEncoder().withoutPadding()
    private val decoder = Base64.getUrlDecoder()

    @Synchronized
    fun append(
        file: File, caseId: String, evidenceId: String, action: String, actor: String,
        fromHolder: String = "", toHolder: String = "", purpose: String, notes: String = "",
        timestampUtc: String = Instant.now().toString()
    ): CustodyEvent {
        require(file.parentFile?.exists() != false) { "Ledger parent directory does not exist" }
        require(caseId.isNotBlank() && evidenceId.isNotBlank() && action.isNotBlank() && actor.isNotBlank() && purpose.isNotBlank()) {
            "Case, evidence, action, actor and purpose are required"
        }
        listOf(caseId to 128, evidenceId to 256, action to 64, actor to 256,
            fromHolder to 256, toHolder to 256, purpose to 512, notes to 4096).forEach { (v, max) ->
            require(v.length <= max && !v.contains('\n') && !v.contains('\r') && !v.contains('\t')) { "Custody field is too long or contains a line break" }
        }
        val existing = if (file.exists()) read(file) else emptyList()
        val check = verify(existing)
        check(check.valid) { "Existing custody ledger is invalid: ${check.message}" }
        val previous = existing.lastOrNull()?.eventHash ?: GENESIS
        val seq = existing.size.toLong() + 1
        val values = listOf(seq.toString(), timestampUtc, caseId, evidenceId, action, actor,
            fromHolder, toHolder, purpose, notes, previous)
        val hash = digest(values.joinToString("\t"))
        val event = CustodyEvent(seq, timestampUtc, caseId, evidenceId, action, actor,
            fromHolder, toHolder, purpose, notes, previous, hash)
        file.parentFile?.mkdirs()
        file.appendText(encode(event) + "\n", StandardCharsets.UTF_8)
        return event
    }

    fun load(file: File): List<CustodyEvent> = if (file.exists()) read(file) else emptyList()

    fun verify(file: File): LedgerVerification = verify(load(file))

    fun toJson(events: List<CustodyEvent>): String = buildString {
        append("{\"format\":\"NetShield-Custody-Ledger\",\"version\":1,\"events\":[")
        append(events.joinToString(",") { e ->
            "{\"sequence\":${e.sequence},\"timestampUtc\":${q(e.timestampUtc)}," +
                "\"caseId\":${q(e.caseId)},\"evidenceId\":${q(e.evidenceId)}," +
                "\"action\":${q(e.action)},\"actor\":${q(e.actor)}," +
                "\"fromHolder\":${q(e.fromHolder)},\"toHolder\":${q(e.toHolder)}," +
                "\"purpose\":${q(e.purpose)},\"notes\":${q(e.notes)}," +
                "\"previousHash\":${q(e.previousHash)},\"eventHash\":${q(e.eventHash)}}"
        })
        append("]}")
    }

    private fun read(file: File): List<CustodyEvent> = file.readLines(StandardCharsets.UTF_8)
        .filter { it.isNotBlank() }.mapIndexed { index, line ->
            val p = line.split('\t')
            require(p.size == 12) { "Malformed ledger line ${index + 1}" }
            val v = p.map { String(decoder.decode(it), StandardCharsets.UTF_8) }
            CustodyEvent(v[0].toLong(), v[1], v[2], v[3], v[4], v[5], v[6], v[7], v[8], v[9], v[10], v[11])
        }

    private fun verify(events: List<CustodyEvent>): LedgerVerification {
        var previous = GENESIS
        events.forEachIndexed { index, e ->
            if (e.sequence != index + 1L) return LedgerVerification(false, events.size, "Sequence mismatch at event ${index + 1}")
            if (e.previousHash != previous) return LedgerVerification(false, events.size, "Previous hash mismatch at event ${index + 1}")
            val expected = digest(listOf(e.sequence.toString(), e.timestampUtc, e.caseId, e.evidenceId,
                e.action, e.actor, e.fromHolder, e.toHolder, e.purpose, e.notes, e.previousHash).joinToString("\t"))
            if (!constantTimeEquals(expected, e.eventHash)) return LedgerVerification(false, events.size, "Event hash mismatch at event ${index + 1}")
            previous = e.eventHash
        }
        return LedgerVerification(true, events.size, "Ledger hash chain is internally consistent")
    }

    private fun encode(e: CustodyEvent): String = listOf(e.sequence.toString(), e.timestampUtc, e.caseId,
        e.evidenceId, e.action, e.actor, e.fromHolder, e.toHolder, e.purpose, e.notes,
        e.previousHash, e.eventHash).joinToString("\t") { encoder.encodeToString(it.toByteArray(StandardCharsets.UTF_8)) }

    private fun digest(value: String): String = MessageDigest.getInstance("SHA-256")
        .digest(value.toByteArray(StandardCharsets.UTF_8)).joinToString("") { "%02x".format(it) }

    private fun constantTimeEquals(a: String, b: String): Boolean = MessageDigest.isEqual(
        a.toByteArray(StandardCharsets.US_ASCII), b.toByteArray(StandardCharsets.US_ASCII))

    private fun q(value: String): String = buildString {
        append('"')
        value.forEach { c -> when (c) {
            '"' -> append("\\\""); '\\' -> append("\\\\"); '\n' -> append("\\n")
            '\r' -> append("\\r"); '\t' -> append("\\t"); else -> if (c.code < 0x20) append("\\u%04x".format(c.code)) else append(c)
        } }
        append('"')
    }
}

package com.example.forensics.core.report

import com.example.forensics.core.image.NtfsMetadataTimelineReport
import java.time.Instant

data class ForensicReportMetadata(
    val caseId: String, val evidenceName: String, val evidenceSizeBytes: Long,
    val sha256: String, val hashBytesRead: Long, val analysisStartedAt: Instant,
    val analysisCompletedAt: Instant, val volumeOffsetBytes: Long,
    val partitionLengthBytes: Long, val sourceHashStable: Boolean
)

/** Deterministic, dependency-free HTML/JSON exports. Caller supplies measured provenance. */
object ForensicReportExporter {
    fun toJson(m: ForensicReportMetadata, r: NtfsMetadataTimelineReport): String = buildString {
        append("{\n\"schemaVersion\":\"1.0\",\"reportType\":\"NTFS_METADATA_TIMELINE\",")
        append("\n\"case\":{\"caseId\":${q(m.caseId)}},")
        append("\n\"evidence\":{\"name\":${q(m.evidenceName)},\"sizeBytes\":${m.evidenceSizeBytes},\"hashAlgorithm\":\"SHA-256\",\"sha256\":${q(m.sha256)},\"hashBytesRead\":${m.hashBytesRead}},")
        append("\n\"analysis\":{\"startedAt\":${q(m.analysisStartedAt.toString())},\"completedAt\":${q(m.analysisCompletedAt.toString())},\"volumeOffsetBytes\":${m.volumeOffsetBytes},\"partitionLengthBytes\":${m.partitionLengthBytes},\"sourceHashStable\":${m.sourceHashStable}},")
        append("\n\"summary\":{\"recordsExamined\":${r.recordsExamined},\"recordsWithStandardInformation\":${r.recordsWithStandardInformation},\"recordsWithFileNameTimestamps\":${r.recordsWithFileNameTimestamps},\"events\":${r.events.size},\"sourceDisagreements\":${r.sourceDisagreements},\"mftStreamComplete\":${r.mftStreamComplete},\"truncatedByLimit\":${r.truncatedByLimit}},\n\"events\":[")
        r.events.forEachIndexed { i, e ->
            if (i > 0) append(',')
            append("\n{\"timestamp\":${q(e.timestamp.toString())},\"eventType\":${q(e.eventType)},\"recordNumber\":${e.recordNumber},\"sequenceNumber\":${e.sequenceNumber},\"fileName\":${nullable(e.fileName)},\"parentRecordNumber\":${e.parentRecordNumber ?: "null"},\"sourceAttribute\":${q(e.sourceAttribute)},\"confidence\":${q(e.confidence)},\"inUse\":${e.inUse},\"detail\":${q(e.detail)}}")
        }
        append("\n],\"warnings\":[")
        r.warnings.forEachIndexed { i, w -> if (i > 0) append(','); append(q(w)) }
        append("]\n}\n")
    }

    fun toHtml(m: ForensicReportMetadata, r: NtfsMetadataTimelineReport): String = buildString {
        append("<!doctype html><html lang=\"en\"><head><meta charset=\"utf-8\"><meta name=\"viewport\" content=\"width=device-width,initial-scale=1\"><title>NetShield Forensic Report</title><style>body{font:14px system-ui,sans-serif;max-width:1100px;margin:2rem auto;padding:0 1rem;color:#20242a}table{border-collapse:collapse;width:100%;margin:1rem 0}th,td{border:1px solid #ccd2da;padding:.5rem;text-align:left;vertical-align:top}th{background:#eef2f6}.warning{border-left:4px solid #bd7b00;padding:.5rem 1rem;background:#fff8e8}.muted{color:#596579;overflow-wrap:anywhere}</style></head><body><h1>NetShield Digital Forensics Lab</h1><h2>NTFS Metadata Timeline</h2><h2>Case and evidence</h2><table><tbody>")
        fun row(k: String, v: String) { append("<tr><th>${h(k)}</th><td>${h(v)}</td></tr>") }
        row("Case ID", m.caseId); row("Evidence", m.evidenceName); row("Size (bytes)", m.evidenceSizeBytes.toString()); row("SHA-256", m.sha256); row("Bytes hashed", m.hashBytesRead.toString()); row("Source hash stable", m.sourceHashStable.toString()); row("Started", m.analysisStartedAt.toString()); row("Completed", m.analysisCompletedAt.toString()); row("Volume offset", m.volumeOffsetBytes.toString()); row("Partition length", m.partitionLengthBytes.toString())
        append("</tbody></table><h2>Summary</h2><ul>")
        listOf("MFT records examined: ${r.recordsExamined}", "STANDARD_INFORMATION records: ${r.recordsWithStandardInformation}", "FILE_NAME timestamp records: ${r.recordsWithFileNameTimestamps}", "Timeline events: ${r.events.size}", "Source disagreements: ${r.sourceDisagreements}", "MFT complete: ${r.mftStreamComplete}", "Truncated: ${r.truncatedByLimit}").forEach { append("<li>${h(it)}</li>") }
        append("</ul><h2>Timeline events</h2><table><thead><tr><th>Timestamp</th><th>Type</th><th>File</th><th>MFT</th><th>Parent</th><th>Source</th><th>Confidence</th><th>In use</th></tr></thead><tbody>")
        r.events.forEach { e -> append("<tr><td>${h(e.timestamp.toString())}</td><td>${h(e.eventType)}</td><td>${h(e.fileName ?: "(unnamed)")}</td><td>${e.recordNumber}/${e.sequenceNumber}</td><td>${e.parentRecordNumber ?: "—"}</td><td>${h(e.sourceAttribute)}</td><td>${h(e.confidence)}</td><td>${e.inUse}</td></tr>") }
        append("</tbody></table><h2>Warnings</h2>")
        r.warnings.forEach { append("<p class=\"warning\">${h(it)}</p>") }
        append("<p class=\"muted\">Timestamps are metadata observations, not proof of user activity, intent, or causation. This report does not independently establish chain of custody. Record each transfer, handler, and seal in the authorized custody log.</p></body></html>")
    }

    private fun q(s: String): String = buildString {
        append('"'); s.forEach { c -> when (c) { '\\' -> append("\\\\"); '"' -> append("\\\""); '\n' -> append("\\n"); '\r' -> append("\\r"); '\t' -> append("\\t"); else -> if (c.code < 0x20) append("\\u%04x".format(c.code)) else append(c) } }; append('"')
    }
    private fun nullable(s: String?): String = s?.let(::q) ?: "null"
    private fun h(s: String): String = s.replace("&", "&amp;").replace("<", "&lt;").replace(">", "&gt;").replace("\"", "&quot;").replace("'", "&#39;")
}

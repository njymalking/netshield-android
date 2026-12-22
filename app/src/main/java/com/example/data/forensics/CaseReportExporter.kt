package com.example.data.forensics

import com.example.data.local.CaseEntity
import com.example.data.local.CasePriority
import com.example.data.local.CaseStatus
import com.example.data.local.CustodyAction
import com.example.data.local.CustodyEventEntity
import com.example.data.local.CustodyVerificationResult
import com.example.data.local.EvidenceEntity
import com.example.data.local.EvidenceIntegrity
import com.example.data.local.EvidenceType
import java.text.SimpleDateFormat
import java.util.Date
import java.util.Locale
import java.util.TimeZone

/**
 * Generates self-contained RTL HTML and versioned JSON forensic case dossiers.
 * All dynamic values are escaped to prevent markup/JSON injection.
 */
object CaseReportExporter {

    private fun utcNow(): String = SimpleDateFormat("yyyy-MM-dd'T'HH:mm:ss'Z'", Locale.US).apply {
        timeZone = TimeZone.getTimeZone("UTC")
    }.format(Date())

    fun buildHtmlDossier(
        forensicCase: CaseEntity,
        evidence: List<EvidenceEntity>,
        custodyEvents: List<CustodyEventEntity>,
        verification: CustodyVerificationResult,
        signature: CustodyHeadSignature? = null
    ): String {
        val generatedAt = utcNow()
        val evRows = if (evidence.isEmpty()) {
            """<tr><td colspan="6" style="text-align:center;color:#94a3b8;">لا توجد أدلة مرتبطة بهذه القضية.</td></tr>"""
        } else {
            evidence.joinToString("\n") { ev ->
                val status = EvidenceIntegrity.fromStored(ev.integrityStatus).labelAr
                """
                <tr>
                  <td class="mono">${escHtml(ev.evidenceCode)}</td>
                  <td>${escHtml(ev.label)}</td>
                  <td>${escHtml(EvidenceType.fromStored(ev.type).labelAr)}</td>
                  <td class="mono">${ev.fileSizeBytes} B</td>
                  <td class="mono">${escHtml(ev.sha256.ifBlank { "—" })}</td>
                  <td>${escHtml(status)}</td>
                </tr>
                """.trimIndent()
            }
        }

        val custodyRows = if (custodyEvents.isEmpty()) {
            """<tr><td colspan="6" style="text-align:center;color:#94a3b8;">لا توجد أحداث حيازة مسجلة.</td></tr>"""
        } else {
            custodyEvents.sortedBy { it.sequence }.joinToString("\n") { ce ->
                """
                <tr>
                  <td class="mono">#${ce.sequence}</td>
                  <td class="mono">${escHtml(ce.timestampUtc)}</td>
                  <td>${escHtml(CustodyAction.fromStored(ce.action).labelAr)}</td>
                  <td>${escHtml(ce.actor)}</td>
                  <td>${escHtml(ce.fromHolder.ifBlank { "—" })} ← ${escHtml(ce.toHolder.ifBlank { "—" })}</td>
                  <td class="mono">${escHtml(ce.eventHash.take(20))}…</td>
                </tr>
                """.trimIndent()
            }
        }

        val sigBlock = signature?.let { s ->
            """
            <div class="card">
              <h3>توقيع رأس السلسلة (Android Keystore)</h3>
              <p><strong>الخوارزمية:</strong> <span class="mono">${escHtml(s.algorithm)}</span> | <strong>التحقق المحلي:</strong> ${if (s.verifiedLocally) "سليم" else "فشل"}</p>
              <p><strong>بصمة المفتاح العام:</strong> <span class="mono">${escHtml(s.publicKeyFingerprintSha256)}</span></p>
              <p class="mono" style="word-break:break-all;">${escHtml(s.signatureBase64)}</p>
            </div>
            """.trimIndent()
        } ?: ""

        return """
            <!doctype html>
            <html lang="ar" dir="rtl">
            <head>
              <meta charset="utf-8" />
              <title>تقرير قضية ${escHtml(forensicCase.caseCode)} — درع الشبكة</title>
              <style>
                body { font-family: sans-serif; background:#0a0e14; color:#f1f5f9; margin:0; padding:24px; line-height:1.6; }
                .card { background:#111824; border:1px solid #283850; border-radius:12px; padding:16px; margin-bottom:16px; }
                h1, h2, h3 { color:#22d3ee; margin-top:0; }
                table { width:100%; border-collapse:collapse; font-size:13px; }
                th, td { border-bottom:1px solid #1c2738; padding:8px; text-align:right; vertical-align:top; }
                th { color:#34d399; }
                .mono { font-family: monospace; direction:ltr; unicode-bidi:embed; font-size:12px; }
                .badge { display:inline-block; padding:3px 10px; border-radius:99px; font-weight:bold; font-size:12px; background:${if (verification.isValid) "#0d4031;color:#34d399" else "#471619;color:#ef4444"}; }
                .warn { background:#452e08; border:1px solid #f59e0b; color:#fbbf24; padding:10px 12px; border-radius:8px; font-size:12px; }
              </style>
            </head>
            <body>
              <h1>درع الشبكة — تقرير قضية جنائية رقمية</h1>
              <div class="card">
                <h2>${escHtml(forensicCase.caseCode)} — ${escHtml(forensicCase.title)}</h2>
                <p><strong>المحقق:</strong> ${escHtml(forensicCase.investigatorName)} | <strong>التصريح:</strong> ${escHtml(forensicCase.authorizationRef.ifBlank { "غير مدخل" })}</p>
                <p><strong>الحالة:</strong> ${escHtml(CaseStatus.fromStored(forensicCase.status).labelAr)} | <strong>الأولوية:</strong> ${escHtml(CasePriority.fromStored(forensicCase.priority).labelAr)} | <strong>مؤرشفة:</strong> ${if (forensicCase.isArchived) "نعم" else "لا"}</p>
                <p><strong>الوصف:</strong> ${escHtml(forensicCase.description.ifBlank { "—" })}</p>
                <p><strong>تاريخ التصدير (UTC):</strong> <span class="mono">$generatedAt</span></p>
              </div>
              <div class="card">
                <h3>سلامة سلسلة الحيازة <span class="badge">${if (verification.isValid) "سليمة" else "تحذير: كسر في السلسلة"}</span></h3>
                <p>${escHtml(verification.reason)}</p>
              </div>
              $sigBlock
              <div class="card">
                <h3>الأدلة الرقمية المرتبطة (${evidence.size})</h3>
                <table>
                  <thead><tr><th>الرمز</th><th>التسمية</th><th>النوع</th><th>الحجم</th><th>SHA-256</th><th>الحالة</th></tr></thead>
                  <tbody>$evRows</tbody>
                </table>
              </div>
              <div class="card">
                <h3>سجل سلسلة الحيازة (${custodyEvents.size})</h3>
                <table>
                  <thead><tr><th>#</th><th>الوقت (UTC)</th><th>الإجراء</th><th>المنفّذ</th><th>الانتقال</th><th>البصمة</th></tr></thead>
                  <tbody>$custodyRows</tbody>
                </table>
              </div>
              <div class="warn">
                <strong>قيود التفسير:</strong> سلسلة SHA-256 كاشفة للتلاعب وليست مانعة له أو بديلاً عن شهادة توثيق زمني خارجية (TSA) أو إجراءات الحفظ القانونية. بيانات القضية والأحداث مدخلة من قِبل الفاحص.
              </div>
            </body>
            </html>
        """.trimIndent()
    }

    fun buildJsonDossier(
        forensicCase: CaseEntity,
        evidence: List<EvidenceEntity>,
        custodyEvents: List<CustodyEventEntity>,
        verification: CustodyVerificationResult,
        signature: CustodyHeadSignature? = null
    ): String {
        val generatedAt = utcNow()
        return buildString {
            appendLine("{")
            appendLine("""  "schema": "netshield-case-dossier/1.0",""")
            appendLine("""  "exportedAtUtc": "${escJson(generatedAt)}",""")
            appendLine("""  "case": {""")
            appendLine("""    "code": "${escJson(forensicCase.caseCode)}",""")
            appendLine("""    "title": "${escJson(forensicCase.title)}",""")
            appendLine("""    "investigator": "${escJson(forensicCase.investigatorName)}",""")
            appendLine("""    "authorizationRef": "${escJson(forensicCase.authorizationRef)}",""")
            appendLine("""    "status": "${escJson(forensicCase.status)}",""")
            appendLine("""    "priority": "${escJson(forensicCase.priority)}",""")
            appendLine("""    "archived": ${forensicCase.isArchived}""")
            appendLine("""  },""")
            appendLine("""  "chainVerification": {""")
            appendLine("""    "valid": ${verification.isValid},""")
            appendLine("""    "totalEvents": ${verification.totalEvents},""")
            appendLine("""    "reason": "${escJson(verification.reason)}"""")
            appendLine("""  },""")
            if (signature != null) {
                appendLine("""  "keystoreSignature": {""")
                appendLine("""    "algorithm": "${escJson(signature.algorithm)}",""")
                appendLine("""    "publicKeyFingerprint": "${escJson(signature.publicKeyFingerprintSha256)}",""")
                appendLine("""    "verifiedLocally": ${signature.verifiedLocally},""")
                appendLine("""    "signatureBase64": "${escJson(signature.signatureBase64)}"""")
                appendLine("""  },""")
            }
            appendLine("""  "evidence": [""")
            evidence.forEachIndexed { idx, ev ->
                val comma = if (idx < evidence.lastIndex) "," else ""
                appendLine("""    {"code":"${escJson(ev.evidenceCode)}","label":"${escJson(ev.label)}","type":"${escJson(ev.type)}","sizeBytes":${ev.fileSizeBytes},"sha256":"${escJson(ev.sha256)}","integrity":"${escJson(ev.integrityStatus)}"}$comma""")
            }
            appendLine("""  ],""")
            appendLine("""  "custodyEvents": [""")
            custodyEvents.sortedBy { it.sequence }.forEachIndexed { idx, ce ->
                val comma = if (idx < custodyEvents.lastIndex) "," else ""
                appendLine("""    {"seq":${ce.sequence},"utc":"${escJson(ce.timestampUtc)}","action":"${escJson(ce.action)}","actor":"${escJson(ce.actor)}","from":"${escJson(ce.fromHolder)}","to":"${escJson(ce.toHolder)}","eventHash":"${escJson(ce.eventHash)}"}$comma""")
            }
            appendLine("""  ],""")
            appendLine("""  "limitation": "Hash chaining is tamper-evident, not tamper-proof or legal certification."""")
            append("}")
        }
    }

    private fun escHtml(s: String): String = s
        .replace("&", "&amp;")
        .replace("<", "&lt;")
        .replace(">", "&gt;")
        .replace("\"", "&quot;")
        .replace("'", "&#39;")

    private fun escJson(s: String): String = buildString {
        for (ch in s) {
            when (ch) {
                '\\' -> append("\\\\")
                '"' -> append("\\\"")
                '\n' -> append("\\n")
                '\r' -> append("\\r")
                '\t' -> append("\\t")
                else -> if (ch.code < 0x20) append("\\u%04x".format(ch.code)) else append(ch)
            }
        }
    }
}

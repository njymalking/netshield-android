package com.example.data.recon

import com.example.data.local.FindingEntity
import org.json.JSONArray
import org.json.JSONObject
import java.text.SimpleDateFormat
import java.util.Date
import java.util.Locale

object ReportExporter {

    fun generateHtmlReport(
        findings: List<FindingEntity>,
        scopeTargets: List<String>
    ): String {
        val date = SimpleDateFormat("yyyy-MM-dd HH:mm", Locale.US).format(Date())
        val p1 = findings.count { it.priorityTier == "P1" }
        val p2 = findings.count { it.priorityTier == "P2" }
        val p3 = findings.count { it.priorityTier == "P3" }
        val p4 = findings.count { it.priorityTier == "P4" }

        val rows = findings.joinToString("\n") { f ->
            val badgeClass = f.priorityTier.lowercase()
            val cveTag = f.cve?.let { "<span class=\"mono\">$it</span>" } ?: "—"
            val cvssTag = f.cvss?.let { String.format(Locale.US, "%.1f", it) } ?: "—"
            """
            <div class="card">
              <div class="card-head">
                <div>
                  <span class="tier $badgeClass">${f.priorityTier}</span>
                  <strong>${escapeHtml(f.title)}</strong>
                </div>
                <span class="sev">${escapeHtml(PriorityScoring.severityLabelAr(f.severity))} • ${escapeHtml(PriorityScoring.statusLabelAr(f.status))}</span>
              </div>
              <p class="meta mono">${escapeHtml(f.host)}${f.port?.let { ":$it" } ?: ""} | ${escapeHtml(f.source)} | CVE: $cveTag | CVSS: $cvssTag | KEV: ${if (f.kev) "YES" else "NO"}</p>
              <p>${escapeHtml(f.description)}</p>
              <p class="rem"><strong>المعالجة:</strong> ${escapeHtml(f.remediation)}</p>
              <p class="mono hash">SHA-256 Evidence: ${escapeHtml(f.evidenceSha256)}</p>
            </div>
            """.trimIndent()
        }

        return """
        <!doctype html>
        <html lang="ar" dir="rtl">
        <head>
          <meta charset="utf-8" />
          <meta name="viewport" content="width=device-width,initial-scale=1" />
          <title>تقرير درع الشبكة - ReconLab</title>
          <style>
            body { font-family: system-ui, sans-serif; background:#0A0E14; color:#F1F5F9; margin:0; padding:24px; line-height:1.6; }
            h1 { margin:0 0 6px; color:#10B981; }
            .mono { font-family: ui-monospace, monospace; direction:ltr; unicode-bidi:embed; }
            .summary { display:flex; gap:12px; flex-wrap:wrap; margin:16px 0 24px; }
            .stat { background:#182232; border:1px solid #283850; border-radius:12px; padding:12px 18px; min-width:90px; }
            .card { background:#111824; border:1px solid #283850; border-radius:14px; padding:16px; margin-bottom:14px; }
            .card-head { display:flex; justify-content:space-between; gap:12px; flex-wrap:wrap; align-items:center; }
            .tier { padding:2px 10px; border-radius:99px; font-weight:bold; margin-left:8px; font-size:12px; }
            .p1 { background:#471619; color:#EF4444; }
            .p2 { background:#452E08; color:#F59E0B; }
            .p3 { background:#0C3A47; color:#06B6D4; }
            .p4 { background:#0D4031; color:#10B981; }
            .meta { color:#94A3B8; font-size:13px; }
            .sev { color:#94A3B8; font-size:12px; }
            .rem { background:#182232; padding:10px; border-radius:8px; }
            .hash { font-size:11px; color:#64748B; word-break:break-all; }
          </style>
        </head>
        <body>
          <h1>تقرير التقييم الأمني — درع الشبكة (ReconLab)</h1>
          <p class="meta">التاريخ: <span class="mono">$date</span> | النطاق المصرح: <span class="mono">${escapeHtml(scopeTargets.joinToString(", "))}</span></p>
          <div class="summary">
            <div class="stat"><div>P1</div><strong>$p1</strong></div>
            <div class="stat"><div>P2</div><strong>$p2</strong></div>
            <div class="stat"><div>P3</div><strong>$p3</strong></div>
            <div class="stat"><div>P4</div><strong>$p4</strong></div>
            <div class="stat"><div>الإجمالي</div><strong>${findings.size}</strong></div>
          </div>
          ${if (findings.isEmpty()) "<p>لا توجد ثغرات مسجّلة.</p>" else rows}
        </body>
        </html>
        """.trimIndent()
    }

    fun generateSarifReport(findings: List<FindingEntity>): String {
        val rulesArr = JSONArray()
        val resultsArr = JSONArray()
        val seenRuleIds = mutableSetOf<String>()

        findings.forEach { f ->
            val ruleId = f.cve ?: f.id
            if (seenRuleIds.add(ruleId)) {
                rulesArr.put(
                    JSONObject().apply {
                        put("id", ruleId)
                        put("name", f.title)
                        put("shortDescription", JSONObject().put("text", f.title))
                        put("fullDescription", JSONObject().put("text", f.description))
                        put("help", JSONObject().put("text", f.remediation))
                    }
                )
            }

            val sarifLevel = when (f.severity.lowercase()) {
                "critical", "high" -> "error"
                "medium" -> "warning"
                else -> "note"
            }

            val props = JSONObject().apply {
                put("priorityTier", f.priorityTier)
                put("priorityScore", f.priorityScore)
                put("severity", f.severity)
                put("confidence", f.confidence)
                put("kev", f.kev)
                put("status", f.status)
                f.cvss?.let { put("cvss", it) }
                f.epss?.let { put("epss", it) }
                if (f.evidenceSha256.isNotBlank()) put("evidenceSha256", f.evidenceSha256)
            }

            resultsArr.put(
                JSONObject().apply {
                    put("ruleId", ruleId)
                    put("level", sarifLevel)
                    put("message", JSONObject().put("text", "${f.title} (${f.host}${f.port?.let { ":$it" } ?: ""})"))
                    put(
                        "partialFingerprints",
                        JSONObject().put("primaryLocationLineHash", PriorityScoring.sha256("${f.host}:${f.port}:$ruleId"))
                    )
                    put(
                        "locations",
                        JSONArray().put(
                            JSONObject().put(
                                "physicalLocation",
                                JSONObject().put(
                                    "artifactLocation",
                                    JSONObject().put("uri", f.host)
                                )
                            )
                        )
                    )
                    put("properties", props)
                }
            )
        }

        val sarif = JSONObject().apply {
            put("\$schema", "https://json.schemastore.org/sarif-2.1.0.json")
            put("version", "2.1.0")
            put(
                "runs",
                JSONArray().put(
                    JSONObject().apply {
                        put(
                            "tool",
                            JSONObject().put(
                                "driver",
                                JSONObject().apply {
                                    put("name", "ReconLab-NetShield")
                                    put("version", "2.0.0")
                                    put("rules", rulesArr)
                                }
                            )
                        )
                        put("results", resultsArr)
                    }
                )
            )
        }
        return sarif.toString(2)
    }

    private fun escapeHtml(input: String): String = input
        .replace("&", "&amp;")
        .replace("<", "&lt;")
        .replace(">", "&gt;")
        .replace("\"", "&quot;")
}

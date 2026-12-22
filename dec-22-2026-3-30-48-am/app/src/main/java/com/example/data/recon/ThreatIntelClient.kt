package com.example.data.recon

import com.example.data.local.FindingEntity
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.withContext
import org.json.JSONObject
import java.net.HttpURLConnection
import java.net.URL

data class ThreatIntelResult(
    val cveId: String,
    val description: String,
    val cvssScore: Double?,
    val cvssVector: String?,
    val cvssSource: String?,
    val epssScore: Double?,
    val epssPercentile: Double?,
    val isKev: Boolean,
    val kevDueDate: String?,
    val kevAction: String?,
    val severity: String,
    val priorityScore: Double,
    val priorityTier: String,
    val references: List<String>
) {
    fun toFindingEntity(targetHost: String = "global-intel"): FindingEntity {
        val evidence = "NVD+EPSS+KEV $cveId cvss=$cvssScore epss=$epssScore kev=$isKev"
        return FindingEntity(
            id = "cve:$cveId",
            host = targetHost,
            port = null,
            source = "nvd-cve",
            title = cveId,
            cve = cveId,
            description = description,
            remediation = kevAction ?: "تحقق من إصدارات الأنظمة المتأثرة وطبّق التحديث الأمني الرسمي من المورّد.",
            cvss = cvssScore,
            cvssVector = cvssVector,
            epss = epssScore,
            kev = isKev,
            kevDueDate = kevDueDate,
            confidence = "theoretical",
            severity = severity,
            status = "open",
            priorityScore = priorityScore,
            priorityTier = priorityTier,
            evidenceCommand = "READ-ONLY ThreatIntel $cveId",
            evidenceSha256 = PriorityScoring.sha256(evidence)
        )
    }
}

object ThreatIntelClient {
    private val cveRegex = Regex("^CVE-\\d{4}-\\d{4,}$", RegexOption.IGNORE_CASE)

    @Volatile
    private var kevCache: Map<String, Pair<String?, String?>>? = null

    suspend fun lookupCve(rawCve: String): Result<ThreatIntelResult> = withContext(Dispatchers.IO) {
        val cveId = rawCve.trim().uppercase()
        if (!cveRegex.matches(cveId)) {
            return@withContext Result.failure(
                IllegalArgumentException("صيغة CVE غير صحيحة. مثال: CVE-2024-3094")
            )
        }

        runCatching {
            val nvdJson = fetchJson("https://services.nvd.nist.gov/rest/json/cves/2.0?cveId=$cveId")
            val epssJson = runCatching {
                fetchJson("https://api.first.org/data/v1/epss?cve=$cveId")
            }.getOrNull()
            val kevEntry = runCatching { loadKevIfNeeded()[cveId] }.getOrNull()

            val vulns = nvdJson.optJSONArray("vulnerabilities")
            if (vulns == null || vulns.length() == 0) {
                throw IllegalStateException("لم يتم العثور على $cveId في قاعدة NVD.")
            }
            val cveObj = vulns.getJSONObject(0).getJSONObject("cve")

            // Description (English preferred from NVD)
            var description = "لا يوجد وصف متاح."
            val descArr = cveObj.optJSONArray("descriptions")
            if (descArr != null) {
                for (i in 0 until descArr.length()) {
                    val item = descArr.getJSONObject(i)
                    if (item.optString("lang") == "en") {
                        description = item.optString("value", description)
                        break
                    }
                }
            }

            // CVSS v3.1 -> v3.0 -> v2
            val metrics = cveObj.optJSONObject("metrics")
            var cvssScore: Double? = null
            var cvssVector: String? = null
            var cvssSource: String? = null

            val v31 = metrics?.optJSONArray("cvssMetricV31")
            val v30 = metrics?.optJSONArray("cvssMetricV30")
            val v2 = metrics?.optJSONArray("cvssMetricV2")

            when {
                v31 != null && v31.length() > 0 -> {
                    val m = v31.getJSONObject(0)
                    val d = m.getJSONObject("cvssData")
                    cvssScore = d.optDouble("baseScore")
                    cvssVector = d.optString("vectorString")
                    cvssSource = "CVSS v3.1"
                }
                v30 != null && v30.length() > 0 -> {
                    val m = v30.getJSONObject(0)
                    val d = m.getJSONObject("cvssData")
                    cvssScore = d.optDouble("baseScore")
                    cvssVector = d.optString("vectorString")
                    cvssSource = "CVSS v3.0"
                }
                v2 != null && v2.length() > 0 -> {
                    val m = v2.getJSONObject(0)
                    val d = m.getJSONObject("cvssData")
                    cvssScore = d.optDouble("baseScore")
                    cvssVector = d.optString("vectorString")
                    cvssSource = "CVSS v2.0"
                }
            }

            // EPSS
            var epssScore: Double? = null
            var epssPercentile: Double? = null
            val epssArr = epssJson?.optJSONArray("data")
            if (epssArr != null && epssArr.length() > 0) {
                val e = epssArr.getJSONObject(0)
                epssScore = e.optString("epss").toDoubleOrNull()
                epssPercentile = e.optString("percentile").toDoubleOrNull()
            }

            // References
            val refs = mutableListOf<String>()
            val refArr = cveObj.optJSONArray("references")
            if (refArr != null) {
                val limit = minOf(refArr.length(), 5)
                for (i in 0 until limit) {
                    val url = refArr.getJSONObject(i).optString("url")
                    if (url.isNotBlank()) refs.add(url)
                }
            }

            val isKev = kevEntry != null
            val severity = PriorityScoring.severityFromCvss(cvssScore, isKev)
            val priorityScore = PriorityScoring.priorityScore(
                cvss = cvssScore,
                kev = isKev,
                epss = epssScore,
                confidence = "theoretical"
            )
            val priorityTier = PriorityScoring.priorityTier(priorityScore)

            ThreatIntelResult(
                cveId = cveId,
                description = description,
                cvssScore = cvssScore,
                cvssVector = cvssVector,
                cvssSource = cvssSource,
                epssScore = epssScore,
                epssPercentile = epssPercentile,
                isKev = isKev,
                kevDueDate = kevEntry?.first,
                kevAction = kevEntry?.second,
                severity = severity,
                priorityScore = priorityScore,
                priorityTier = priorityTier,
                references = refs
            )
        }
    }

    private fun loadKevIfNeeded(): Map<String, Pair<String?, String?>> {
        kevCache?.let { return it }
        val json = fetchJson(
            "https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json",
            timeoutMs = 10000
        )
        val arr = json.optJSONArray("vulnerabilities") ?: return emptyMap()
        val map = HashMap<String, Pair<String?, String?>>(arr.length())
        for (i in 0 until arr.length()) {
            val obj = arr.getJSONObject(i)
            val id = obj.optString("cveID").uppercase()
            if (id.isNotBlank()) {
                map[id] = obj.optString("dueDate").ifBlank { null } to
                    obj.optString("requiredAction").ifBlank { null }
            }
        }
        kevCache = map
        return map
    }

    private fun fetchJson(urlStr: String, timeoutMs: Int = 8000): JSONObject {
        val conn = (URL(urlStr).openConnection() as HttpURLConnection).apply {
            requestMethod = "GET"
            connectTimeout = timeoutMs
            readTimeout = timeoutMs
            setRequestProperty("Accept", "application/json")
            setRequestProperty("User-Agent", "ReconLab-NetShield/1.0")
        }
        try {
            val code = conn.responseCode
            val stream = if (code in 200..299) conn.inputStream else conn.errorStream
            val body = stream?.bufferedReader()?.use { it.readText() } ?: ""
            if (code !in 200..299) {
                throw IllegalStateException("خطأ من الخادم ($code) عند الاستعلام عن $urlStr")
            }
            return JSONObject(body)
        } finally {
            conn.disconnect()
        }
    }
}

package com.example.data.local

import android.content.Context
import com.example.data.forensics.acquisition.SessionEvidenceRef
import com.example.data.forensics.acquisition.SessionEvidenceVerifier
import kotlinx.coroutines.CancellationException
import kotlinx.coroutines.currentCoroutineContext
import kotlinx.coroutines.ensureActive
import android.net.Uri
import android.provider.OpenableColumns
import androidx.room.withTransaction
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.flow.Flow
import kotlinx.coroutines.withContext
import java.security.MessageDigest
import java.text.SimpleDateFormat
import java.util.Base64
import java.util.Date
import java.util.Locale
import java.util.TimeZone

data class SafEvidenceInspection(
    val uriString: String,
    val fileName: String,
    val fileSizeBytes: Long,
    val sha256: String,
    val headerSignature: String
)

data class CustodyVerificationResult(
    val isValid: Boolean,
    val totalEvents: Int,
    val brokenAtSequence: Long? = null,
    val reason: String,
    val verifiedAtUtc: String
)

class CaseRepository(
    private val db: NetShieldDatabase
) {
    private val caseDao = db.caseDao()
    private val evidenceDao = db.evidenceDao()
    private val custodyDao = db.custodyDao()

    val allCasesWithCounts: Flow<List<CaseWithCounts>> = caseDao.observeCasesWithCounts()
    val allCases: Flow<List<CaseEntity>> = caseDao.observeAllCases()
    val allEvidence: Flow<List<EvidenceEntity>> = evidenceDao.observeAll()
    val allCustodyEvents: Flow<List<CustodyEventEntity>> = custodyDao.observeAllDesc()

    fun searchCases(query: String, status: String = "", archived: Boolean = false): Flow<List<CaseWithCounts>> =
        caseDao.searchCases(query.trim(), status, archived)

    fun searchEvidence(query: String, caseId: Long? = null): Flow<List<EvidenceEntity>> =
        evidenceDao.searchEvidence(query.trim(), caseId)

    fun observeEvidenceForCase(caseId: Long): Flow<List<EvidenceEntity>> =
        evidenceDao.observeByCase(caseId)

    fun observeCustodyForCase(caseId: Long): Flow<List<CustodyEventEntity>> =
        custodyDao.observeByCaseDesc(caseId)

    // ── Case Management ──

    suspend fun createCase(
        caseCode: String,
        title: String,
        description: String,
        investigatorName: String,
        authorizationRef: String,
        status: CaseStatus,
        priority: CasePriority
    ): Result<CaseEntity> = runCatching {
        val code = caseCode.trim().uppercase(Locale.US)
        val cleanTitle = title.trim()
        val cleanInvestigator = investigatorName.trim()
        validateCode(code, "رمز القضية")
        require(cleanTitle.length >= 3) { "يجب أن لا يقل عنوان القضية عن 3 أحرف." }
        require(cleanInvestigator.isNotEmpty()) { "يرجى إدخال اسم المحقق أو المسؤول." }
        require(caseDao.getCaseByCode(code) == null) { "رمز القضية ($code) مسجل مسبقاً." }

        val now = System.currentTimeMillis()
        val entity = CaseEntity(
            caseCode = code,
            title = cleanTitle,
            description = description.trim(),
            investigatorName = cleanInvestigator,
            authorizationRef = authorizationRef.trim(),
            status = status.name,
            priority = priority.name,
            isArchived = false,
            createdAt = now,
            updatedAt = now
        )
        val newId = caseDao.insert(entity)
        entity.copy(id = newId)
    }

    suspend fun updateCase(
        existing: CaseEntity,
        title: String,
        description: String,
        investigatorName: String,
        authorizationRef: String,
        status: CaseStatus,
        priority: CasePriority
    ): Result<CaseEntity> = runCatching {
        val cleanTitle = title.trim()
        val cleanInvestigator = investigatorName.trim()
        require(cleanTitle.length >= 3) { "يجب أن لا يقل عنوان القضية عن 3 أحرف." }
        require(cleanInvestigator.isNotEmpty()) { "يرجى إدخال اسم المحقق أو المسؤول." }

        val updated = existing.copy(
            title = cleanTitle,
            description = description.trim(),
            investigatorName = cleanInvestigator,
            authorizationRef = authorizationRef.trim(),
            status = status.name,
            priority = priority.name,
            updatedAt = System.currentTimeMillis()
        )
        caseDao.update(updated)
        updated
    }

    suspend fun setCaseArchived(caseId: Long, archived: Boolean): Result<Unit> = runCatching {
        val existing = caseDao.getCaseById(caseId)
            ?: throw IllegalArgumentException("القضية غير موجودة.")
        caseDao.setArchived(existing.id, archived, System.currentTimeMillis())
        Unit
    }

    /**
     * Controlled deletion: refuses to delete any case linked to evidence or custody events.
     */
    suspend fun deleteCaseControlled(caseId: Long): Result<Unit> = runCatching {
        val existing = caseDao.getCaseById(caseId)
            ?: throw IllegalArgumentException("القضية غير موجودة.")
        val evCount = caseDao.countEvidenceForCase(caseId)
        val cuCount = caseDao.countCustodyForCase(caseId)
        if (evCount > 0 || cuCount > 0) {
            throw IllegalStateException(
                "الحذف محظور لضمان السلامة الجنائية: القضية (${existing.caseCode}) مرتبطة بـ $evCount دليل و$cuCount حدث حيازة. يمكنك أرشفتها بدلاً من الحذف."
            )
        }
        caseDao.deleteById(caseId)
        Unit
    }

    // ── Evidence Management ──

    suspend fun inspectSafDocument(context: Context, uri: Uri): Result<SafEvidenceInspection> =
        withContext(Dispatchers.IO) {
            runCatching {
                val resolver = context.contentResolver
                var displayName = uri.lastPathSegment?.substringAfterLast('/') ?: "evidence.bin"
                resolver.query(uri, arrayOf(OpenableColumns.DISPLAY_NAME), null, null, null)?.use { c ->
                    val idx = c.getColumnIndex(OpenableColumns.DISPLAY_NAME)
                    if (idx >= 0 && c.moveToFirst()) {
                        val queried = c.getString(idx)
                        if (!queried.isNullOrBlank()) displayName = queried
                    }
                }

                val digest = MessageDigest.getInstance("SHA-256")
                val buffer = ByteArray(64 * 1024)
                val header = ByteArray(16)
                var headerRead = 0
                var totalBytes = 0L

                val stream = resolver.openInputStream(uri)
                    ?: throw IllegalStateException("تعذّر فتح الملف المختار للقراءة.")
                stream.use { input ->
                    while (true) {
                        val read = input.read(buffer)
                        if (read <= 0) break
                        if (headerRead < header.size) {
                            val toCopy = minOf(read, header.size - headerRead)
                            System.arraycopy(buffer, 0, header, headerRead, toCopy)
                            headerRead += toCopy
                        }
                        digest.update(buffer, 0, read)
                        totalBytes += read
                    }
                }

                val shaHex = digest.digest().joinToString("") { "%02x".format(it) }
                SafEvidenceInspection(
                    uriString = uri.toString(),
                    fileName = displayName,
                    fileSizeBytes = totalBytes,
                    sha256 = shaHex,
                    headerSignature = detectHeaderSignature(header, headerRead)
                )
            }
        }

    suspend fun registerEvidence(
        caseId: Long,
        evidenceCode: String,
        label: String,
        type: EvidenceType,
        sourceUri: String,
        fileName: String,
        fileSizeBytes: Long,
        sha256: String,
        headerSignature: String,
        collectedBy: String,
        notes: String,
        logCollectionCustody: Boolean = true
    ): Result<EvidenceEntity> = runCatching {
        require(!SessionEvidenceRef.isReserved(sourceUri.trim())) { "استخدم تسجيل جلسة الاستحواذ المخصصة." }
        val cleanCode = evidenceCode.trim().uppercase(Locale.US)
        val cleanLabel = label.trim()
        val cleanHash = sha256.trim().lowercase(Locale.US)
        val cleanCollector = collectedBy.trim()

        val parentCase = caseDao.getCaseById(caseId)
            ?: throw IllegalArgumentException("يجب اختيار قضية صالحة لربط الدليل بها.")
        require(!parentCase.isArchived) { "لا يمكن تسجيل دليل جديد داخل قضية مؤرشفة." }
        validateCode(cleanCode, "رمز الدليل")
        require(cleanLabel.length >= 2) { "يرجى إدخال تسمية واضحة للدليل." }
        require(evidenceDao.getByCode(cleanCode) == null) { "رمز الدليل ($cleanCode) مسجل مسبقاً." }
        if (cleanHash.isNotEmpty()) {
            require(SHA256_REGEX.matches(cleanHash)) { "صيغة SHA-256 غير صالحة (يجب أن تكون 64 حرفاً ست عشرياً)." }
        }

        val now = System.currentTimeMillis()
        val integrity = if (cleanHash.isNotEmpty() && sourceUri.isNotBlank()) {
            EvidenceIntegrity.VERIFIED.name
        } else {
            EvidenceIntegrity.UNVERIFIED.name
        }

        val saved = db.withTransaction {
            val entity = EvidenceEntity(
                caseId = parentCase.id,
                evidenceCode = cleanCode,
                label = cleanLabel,
                type = type.name,
                sourceUri = sourceUri.trim(),
                fileName = fileName.trim(),
                fileSizeBytes = fileSizeBytes.coerceAtLeast(0L),
                sha256 = cleanHash,
                headerSignature = headerSignature.trim(),
                collectedBy = cleanCollector,
                notes = notes.trim(),
                integrityStatus = integrity,
                lastVerifiedAt = if (integrity == EvidenceIntegrity.VERIFIED.name) now else null,
                createdAt = now,
                updatedAt = now
            )
            val newId = evidenceDao.insert(entity)
            caseDao.update(parentCase.copy(updatedAt = now))
            val inserted = entity.copy(id = newId)

            if (logCollectionCustody) {
                val actorName = cleanCollector.ifBlank { parentCase.investigatorName }
                insertChainedCustodyInternal(
                    caseEntity = parentCase,
                    evidenceEntity = inserted,
                    action = CustodyAction.COLLECTED,
                    actor = actorName,
                    fromHolder = "",
                    toHolder = actorName,
                    purpose = "تسجيل أولي للدليل في المختبر",
                    notes = if (cleanHash.isNotEmpty()) "SHA-256: $cleanHash" else "تسجيل بدون بصمة أولية"
                )
            }
            inserted
        }
        saved
    }

    /** Explicit registration after a full payload recheck; no schema migration needed. */
    internal suspend fun registerAcquisitionSession(
        context: Context, caseId: Long, session: SessionEvidenceRef, evidenceCode: String,
        actor: String, acceptPartial: Boolean
    ): Result<EvidenceEntity> = runCatching {
        val code = evidenceCode.trim().uppercase(Locale.US)
        val cleanActor = actor.trim()
        validateCode(code, "رمز الدليل")
        require(cleanActor.isNotEmpty())
        val parent = caseDao.getCaseById(caseId) ?: error("القضية غير موجودة")
        require(!parent.isArchived)
        require(evidenceDao.getBySource(session.toString()) == null) { "الجلسة مسجلة مسبقاً." }
        val checked = withContext(Dispatchers.IO) {
            val job = currentCoroutineContext()
            SessionEvidenceVerifier.inspect(context, session) { job.ensureActive() }
        }
        require(checked.complete || acceptPartial) { "يجب تأكيد تسجيل الجلسة الجزئية." }
        db.withTransaction {
            val live = caseDao.getCaseById(caseId) ?: error("القضية غير موجودة")
            require(!live.isArchived)
            require(evidenceDao.getBySource(session.toString()) == null) { "الجلسة مسجلة مسبقاً." }
            require(evidenceDao.getByCode(code) == null) { "رمز الدليل مسجل مسبقاً." }
            val now = System.currentTimeMillis()
            val entity = EvidenceEntity(caseId = live.id, evidenceCode = code,
                label = "سجل جلسة ${session.kind.segment} — ${if (checked.complete) "مكتملة ضمن النطاق" else "جزئية"}",
                type = EvidenceType.DOCUMENT.name, sourceUri = session.toString(),
                fileName = "manifest.json", fileSizeBytes = checked.manifestBytes,
                sha256 = checked.manifestSha256, headerSignature = "NetShield session manifest",
                collectedBy = cleanActor, notes = checked.description(),
                integrityStatus = EvidenceIntegrity.VERIFIED.name, lastVerifiedAt = now,
                createdAt = now, updatedAt = now)
            val saved = entity.copy(id = evidenceDao.insert(entity))
            caseDao.update(live.copy(updatedAt = now))
            insertChainedCustodyInternal(live, saved, CustodyAction.COLLECTED, cleanActor,
                "", cleanActor, "تسجيل جلسة محفوظة في القضية (وقت التسجيل لا وقت الاستحواذ)",
                "Session: $session; ${checked.description()}")
            insertChainedCustodyInternal(live, saved, CustodyAction.VERIFIED, cleanActor,
                "", "", "التحقق من سجل الجلسة وجميع الملفات المرتبطة",
                "SHA-256: ${checked.manifestSha256}; ${checked.description()}")
            saved
        }
    }.onFailure { if (it is CancellationException) throw it }

    suspend fun updateEvidence(
        existing: EvidenceEntity,
        label: String,
        type: EvidenceType,
        collectedBy: String,
        notes: String
    ): Result<EvidenceEntity> = runCatching {
        val cleanLabel = label.trim()
        require(cleanLabel.length >= 2) { "يرجى إدخال تسمية واضحة للدليل." }
        val updated = existing.copy(
            label = cleanLabel,
            type = type.name,
            collectedBy = collectedBy.trim(),
            notes = notes.trim(),
            updatedAt = System.currentTimeMillis()
        )
        evidenceDao.update(updated)
        updated
    }

    suspend fun verifyEvidenceIntegrity(context: Context, evidenceId: Long): Result<EvidenceIntegrity> =
        runCatching {
            val ev = evidenceDao.getById(evidenceId)
                ?: throw IllegalArgumentException("الدليل غير موجود.")
            val parentCase = caseDao.getCaseById(ev.caseId)
                ?: throw IllegalArgumentException("القضية المرتبطة غير موجودة.")
            val now = System.currentTimeMillis()

            if (ev.sourceUri.isBlank() || ev.sha256.isBlank()) {
                evidenceDao.updateIntegrity(ev.id, EvidenceIntegrity.UNVERIFIED.name, now, now)
                throw IllegalStateException("لا توجد بصمة مرجعية أو رابط ملف محفوظ للتحقق.")
            }

            val resultStatus = if (SessionEvidenceRef.isReserved(ev.sourceUri)) {
                withContext(Dispatchers.IO) {
                    val job = currentCoroutineContext()
                    try {
                        val ref = SessionEvidenceRef.parse(ev.sourceUri)
                        if (!SessionEvidenceVerifier.exists(context, ref)) EvidenceIntegrity.MISSING_SOURCE
                        else {
                            val checked = SessionEvidenceVerifier.inspect(context, ref) { job.ensureActive() }
                            if (checked.manifestSha256.equals(ev.sha256, true) &&
                                checked.manifestBytes == ev.fileSizeBytes) EvidenceIntegrity.VERIFIED
                            else EvidenceIntegrity.MISMATCH
                        }
                    } catch (e: CancellationException) { throw e }
                    catch (_: Exception) { EvidenceIntegrity.MISMATCH }
                }
            } else inspectSafDocument(context, Uri.parse(ev.sourceUri)).fold(
                onSuccess = { info ->
                    if (info.sha256.equals(ev.sha256, ignoreCase = true) && info.fileSizeBytes == ev.fileSizeBytes) {
                        EvidenceIntegrity.VERIFIED
                    } else {
                        EvidenceIntegrity.MISMATCH
                    }
                },
                onFailure = { EvidenceIntegrity.MISSING_SOURCE }
            )

            db.withTransaction {
                evidenceDao.updateIntegrity(ev.id, resultStatus.name, now, now)
                insertChainedCustodyInternal(
                    caseEntity = parentCase,
                    evidenceEntity = ev,
                    action = CustodyAction.VERIFIED,
                    actor = ev.collectedBy.ifBlank { parentCase.investigatorName },
                    fromHolder = "",
                    toHolder = "",
                    purpose = if (SessionEvidenceRef.isReserved(ev.sourceUri)) "إعادة تحقق من سجل الجلسة وجميع الملفات" else "إعادة التحقق من سلامة البصمة SHA-256",
                    notes = "النتيجة: ${resultStatus.labelAr}; SHA-256 المرجعية: ${ev.sha256}"
                )
            }
            resultStatus
        }

    /**
     * Controlled deletion: refuses deletion when custody events reference the evidence.
     */
    suspend fun deleteEvidenceControlled(evidenceId: Long): Result<Unit> = runCatching {
        val existing = evidenceDao.getById(evidenceId)
            ?: throw IllegalArgumentException("الدليل غير موجود.")
        val linkedCustody = evidenceDao.countCustodyForEvidence(evidenceId)
        if (linkedCustody > 0) {
            throw IllegalStateException(
                "لا يمكن حذف الدليل (${existing.evidenceCode}) لأنه مرتبط بـ $linkedCustody حدث في سلسلة الحيازة."
            )
        }
        evidenceDao.deleteById(evidenceId)
        Unit
    }

    // ── Chain of Custody (Append-Only Hash Chain) ──

    suspend fun appendCustodyEvent(
        caseId: Long,
        evidenceId: Long?,
        action: CustodyAction,
        actor: String,
        fromHolder: String,
        toHolder: String,
        purpose: String,
        notes: String
    ): Result<CustodyEventEntity> = runCatching {
        val cleanActor = actor.trim()
        require(cleanActor.isNotEmpty()) { "يرجى إدخال اسم المنفّذ/المسؤول." }
        if (action == CustodyAction.TRANSFERRED) {
            require(fromHolder.isNotBlank() && toHolder.isNotBlank()) {
                "عند نقل الحيازة يجب تحديد المُسلِّم والمُستلِم."
            }
        }

        db.withTransaction {
            val parentCase = caseDao.getCaseById(caseId)
                ?: throw IllegalArgumentException("القضية غير موجودة.")
            val evidence = evidenceId?.let { id ->
                evidenceDao.getById(id)?.also { ev ->
                    require(ev.caseId == parentCase.id) { "الدليل المختار لا يتبع لهذه القضية." }
                } ?: throw IllegalArgumentException("الدليل المختار غير موجود.")
            }
            insertChainedCustodyInternal(
                caseEntity = parentCase,
                evidenceEntity = evidence,
                action = action,
                actor = cleanActor,
                fromHolder = fromHolder.trim(),
                toHolder = toHolder.trim(),
                purpose = purpose.trim(),
                notes = notes.trim()
            )
        }
    }

    private suspend fun insertChainedCustodyInternal(
        caseEntity: CaseEntity,
        evidenceEntity: EvidenceEntity?,
        action: CustodyAction,
        actor: String,
        fromHolder: String,
        toHolder: String,
        purpose: String,
        notes: String
    ): CustodyEventEntity {
        val latest = custodyDao.getLatestEvent()
        val nextSeq = (latest?.sequence ?: 0L) + 1L
        val prevHash = latest?.eventHash ?: GENESIS_HASH
        val timestampUtc = nowUtcIso()
        val evCode = evidenceEntity?.evidenceCode ?: ""
        val digest = computeEventHash(
            sequence = nextSeq,
            caseCode = caseEntity.caseCode,
            evidenceCode = evCode,
            timestampUtc = timestampUtc,
            action = action.name,
            actor = actor,
            fromHolder = fromHolder,
            toHolder = toHolder,
            purpose = purpose,
            notes = notes,
            previousHash = prevHash
        )
        val entity = CustodyEventEntity(
            sequence = nextSeq,
            caseId = caseEntity.id,
            evidenceId = evidenceEntity?.id,
            caseCode = caseEntity.caseCode,
            evidenceCode = evCode,
            timestampUtc = timestampUtc,
            action = action.name,
            actor = actor,
            fromHolder = fromHolder,
            toHolder = toHolder,
            purpose = purpose,
            notes = notes,
            previousHash = prevHash,
            eventHash = digest
        )
        val id = custodyDao.insert(entity)
        return entity.copy(id = id)
    }

    suspend fun verifyCustodyChain(): CustodyVerificationResult {
        val events = custodyDao.getAllOrderedAsc()
        val checkedAt = nowUtcIso()
        if (events.isEmpty()) {
            return CustodyVerificationResult(
                isValid = true,
                totalEvents = 0,
                reason = "السجل فارغ حالياً — لا توجد أحداث مسجلة بعد.",
                verifiedAtUtc = checkedAt
            )
        }

        var expectedSeq = 1L
        var expectedPrev = GENESIS_HASH
        for (ev in events) {
            if (ev.sequence != expectedSeq) {
                return CustodyVerificationResult(
                    isValid = false,
                    totalEvents = events.size,
                    brokenAtSequence = ev.sequence,
                    reason = "خلل في تسلسل الأحداث: المتوقع #$expectedSeq ووُجد #${ev.sequence}.",
                    verifiedAtUtc = checkedAt
                )
            }
            if (!ev.previousHash.equals(expectedPrev, ignoreCase = false)) {
                return CustodyVerificationResult(
                    isValid = false,
                    totalEvents = events.size,
                    brokenAtSequence = ev.sequence,
                    reason = "انقطاع في رابط previousHash عند الحدث #${ev.sequence}.",
                    verifiedAtUtc = checkedAt
                )
            }
            val recomputed = computeEventHash(
                sequence = ev.sequence,
                caseCode = ev.caseCode,
                evidenceCode = ev.evidenceCode,
                timestampUtc = ev.timestampUtc,
                action = ev.action,
                actor = ev.actor,
                fromHolder = ev.fromHolder,
                toHolder = ev.toHolder,
                purpose = ev.purpose,
                notes = ev.notes,
                previousHash = ev.previousHash
            )
            if (!ev.eventHash.equals(recomputed, ignoreCase = false)) {
                return CustodyVerificationResult(
                    isValid = false,
                    totalEvents = events.size,
                    brokenAtSequence = ev.sequence,
                    reason = "عدم تطابق البصمة SHA-256 عند الحدث #${ev.sequence} (احتمال تعديل غير مصرح به).",
                    verifiedAtUtc = checkedAt
                )
            }
            expectedSeq += 1L
            expectedPrev = ev.eventHash
        }

        return CustodyVerificationResult(
            isValid = true,
            totalEvents = events.size,
            reason = "جميع الأحداث (${events.size}) متسلسلة وسليمة ومرتبطة ببصمة SHA-256.",
            verifiedAtUtc = checkedAt
        )
    }

    suspend fun exportCustodyJson(caseIdFilter: Long? = null): Result<String> = runCatching {
        val verification = verifyCustodyChain()
        if (!verification.isValid) {
            throw IllegalStateException("رُفض التصدير لأن التحقق من سلسلة الحيازة فشل: ${verification.reason}")
        }
        val events = if (caseIdFilter == null) {
            custodyDao.getAllOrderedAsc()
        } else {
            custodyDao.getByCaseOrderedAsc(caseIdFilter)
        }
        buildString {
            appendLine("{")
            appendLine("""  "schema": "netshield-custody-ledger/1.0",""")
            appendLine("""  "exportedAtUtc": "${jsonEscape(verification.verifiedAtUtc)}",""")
            appendLine("""  "chainVerified": ${verification.isValid},""")
            appendLine("""  "totalChainEvents": ${verification.totalEvents},""")
            appendLine("""  "exportedEventsCount": ${events.size},""")
            appendLine("""  "limitation": "Hash chaining is tamper-evident, not tamper-proof or a digital signature.",""")
            appendLine("""  "events": [""")
            events.forEachIndexed { idx, ev ->
                val comma = if (idx < events.lastIndex) "," else ""
                appendLine("    {")
                appendLine("""      "sequence": ${ev.sequence},""")
                appendLine("""      "caseCode": "${jsonEscape(ev.caseCode)}",""")
                appendLine("""      "evidenceCode": "${jsonEscape(ev.evidenceCode)}",""")
                appendLine("""      "timestampUtc": "${jsonEscape(ev.timestampUtc)}",""")
                appendLine("""      "action": "${jsonEscape(ev.action)}",""")
                appendLine("""      "actor": "${jsonEscape(ev.actor)}",""")
                appendLine("""      "fromHolder": "${jsonEscape(ev.fromHolder)}",""")
                appendLine("""      "toHolder": "${jsonEscape(ev.toHolder)}",""")
                appendLine("""      "purpose": "${jsonEscape(ev.purpose)}",""")
                appendLine("""      "notes": "${jsonEscape(ev.notes)}",""")
                appendLine("""      "previousHash": "${jsonEscape(ev.previousHash)}",""")
                appendLine("""      "eventHash": "${jsonEscape(ev.eventHash)}"""")
                appendLine("    }$comma")
            }
            appendLine("  ]")
            append("}")
        }
    }

    private fun validateCode(code: String, label: String) {
        require(CODE_REGEX.matches(code)) {
            "$label غير صالح. استخدم حروفاً إنجليزية وأرقاماً وشرطة فقط (مثال: CASE-2026-001)."
        }
    }

    companion object {
        private val CODE_REGEX = Regex("^[A-Z0-9][A-Z0-9_-]{2,31}$")
        private val SHA256_REGEX = Regex("^[a-f0-9]{64}$")
        const val GENESIS_HASH = "0000000000000000000000000000000000000000000000000000000000000000"

        fun nowUtcIso(): String = SimpleDateFormat("yyyy-MM-dd'T'HH:mm:ss'Z'", Locale.US).apply {
            timeZone = TimeZone.getTimeZone("UTC")
        }.format(Date())

        fun computeEventHash(
            sequence: Long,
            caseCode: String,
            evidenceCode: String,
            timestampUtc: String,
            action: String,
            actor: String,
            fromHolder: String,
            toHolder: String,
            purpose: String,
            notes: String,
            previousHash: String
        ): String {
            val encoder = Base64.getUrlEncoder().withoutPadding()
            val fields = listOf(
                sequence.toString(),
                caseCode,
                evidenceCode,
                timestampUtc,
                action,
                actor,
                fromHolder,
                toHolder,
                purpose,
                notes,
                previousHash
            )
            val canonical = fields.joinToString(".") { f ->
                encoder.encodeToString(f.toByteArray(Charsets.UTF_8))
            }
            val digest = MessageDigest.getInstance("SHA-256")
                .digest(canonical.toByteArray(Charsets.UTF_8))
            return digest.joinToString("") { "%02x".format(it) }
        }

        private fun detectHeaderSignature(bytes: ByteArray, length: Int): String {
            if (length < 4) return "غير محدد"
            fun u(i: Int) = bytes[i].toInt() and 0xFF
            return when {
                u(0) == 0x7F && u(1) == 0x45 && u(2) == 0x4C && u(3) == 0x46 -> "ELF"
                u(0) == 0x50 && u(1) == 0x4B && u(2) == 0x03 && u(3) == 0x04 -> "ZIP/DOCX/APK"
                u(0) == 0x25 && u(1) == 0x50 && u(2) == 0x44 && u(3) == 0x46 -> "PDF"
                u(0) == 0x89 && u(1) == 0x50 && u(2) == 0x4E && u(3) == 0x47 -> "PNG"
                u(0) == 0xFF && u(1) == 0xD8 && u(2) == 0xFF -> "JPEG"
                (u(0) == 0xD4 && u(1) == 0xC3 && u(2) == 0xB2 && u(3) == 0xA1) ||
                    (u(0) == 0xA1 && u(1) == 0xB2 && u(2) == 0xC3 && u(3) == 0xD4) -> "PCAP"
                u(0) == 0x0A && u(1) == 0x0D && u(2) == 0x0D && u(3) == 0x0A -> "PCAPNG"
                length >= 6 && String(bytes, 0, 6, Charsets.US_ASCII) == "SQLite" -> "SQLite DB"
                u(0) == 0x45 && u(1) == 0x56 && u(2) == 0x46 -> "E01/EVF"
                u(0) == 0x4D && u(1) == 0x5A -> "PE/EXE"
                else -> (0 until minOf(4, length)).joinToString(" ") { "%02X".format(u(it)) }
            }
        }

        private fun jsonEscape(value: String): String = buildString {
            for (ch in value) {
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
}

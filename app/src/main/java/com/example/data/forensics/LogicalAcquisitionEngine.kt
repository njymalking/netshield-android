package com.example.data.forensics

import android.content.Context
import android.content.Intent
import android.net.Uri
import android.provider.DocumentsContract
import java.io.BufferedOutputStream
import java.security.DigestInputStream
import java.security.MessageDigest
import java.text.SimpleDateFormat
import java.util.Date
import java.util.Locale
import java.util.TimeZone
import java.util.zip.ZipEntry
import java.util.zip.ZipOutputStream

enum class AcquisitionTargetType(val labelAr: String) {
    LOGICAL_FILES("ملفات ومجلدات"),
    PHYSICAL_DEVICE("فيزيائي (SD / USB / قسم)"),
    FAT32_LAB("صورة اختبار FAT32")
}

data class AcquiredFileMeta(
    val archivePath: String,
    val sizeBytes: Long,
    val lastModifiedUtc: String,
    val sha256: String
)

data class LogicalArchiveResult(
    val fileName: String,
    val destUri: String,
    val entryCount: Int,
    val totalUncompressedBytes: Long,
    val archiveSizeBytes: Long,
    val outerSha256: String,
    val manifestJson: String,
    val sha256SidecarText: String,
    val warnings: List<String>
)

/**
 * Provides two strictly defensive, read-only acquisition workflows:
 * 1) Native SAF Logical Acquisition -> sealed .zip archive + per-file SHA-256 manifest.json + outer SHA-256.
 * 2) Safe, POSIX shell-quoted Termux script generator for logical, physical (SD/USB/partition), and FAT32 lab images.
 */
object LogicalAcquisitionEngine {
    const val TERMUX_PACKAGE = "com.termux"
    private const val MAX_FILES = 500
    private const val MAX_SINGLE_FILE_BYTES = 64L * 1024L * 1024L // 64 MiB
    private const val MAX_TOTAL_BYTES = 256L * 1024L * 1024L      // 256 MiB
    private const val BUFFER_SIZE = 32 * 1024

    fun isTermuxInstalled(context: Context): Boolean = runCatching {
        context.packageManager.getLaunchIntentForPackage(TERMUX_PACKAGE) != null
    }.getOrDefault(false)

    fun openTermux(context: Context): Boolean = runCatching {
        val intent = context.packageManager.getLaunchIntentForPackage(TERMUX_PACKAGE) ?: return false
        intent.addFlags(Intent.FLAG_ACTIVITY_NEW_TASK)
        context.startActivity(intent)
        true
    }.getOrDefault(false)

    fun shareScriptToTermuxOrChooser(context: Context, script: String, title: String) {
        val sendIntent = Intent(Intent.ACTION_SEND).apply {
            type = "text/plain"
            putExtra(Intent.EXTRA_SUBJECT, title)
            putExtra(Intent.EXTRA_TEXT, script)
        }
        val target = Intent.createChooser(sendIntent, title)
        runCatching { context.startActivity(target) }
    }

    /**
     * Escapes an arbitrary string safely for POSIX sh / bash using single quotes.
     */
    fun shellQuote(raw: String): String =
        "'" + raw.replace("\u0000", "").replace("'", "'\"'\"'") + "'"

    /**
     * Strips path separators and unsafe characters from user-supplied output filenames.
     */
    fun sanitizeOutputName(raw: String, expectedExt: String): String {
        val cleaned = raw.trim()
            .substringAfterLast('/')
            .substringAfterLast('\\')
            .replace(Regex("""[^A-Za-z0-9._-]"""), "_")
            .trim('.', '_', '-')
            .ifEmpty { "netshield_acquisition" }
        return if (cleaned.lowercase(Locale.US).endsWith(expectedExt.lowercase(Locale.US))) {
            cleaned
        } else {
            val base = cleaned.substringBeforeLast('.', cleaned)
            "${base.ifEmpty { "netshield_acquisition" }}$expectedExt"
        }
    }

    fun buildTermuxScript(
        targetType: AcquisitionTargetType,
        sourcePath: String,
        outputNameInput: String,
        fat32SizeMb: Int = 64,
        volumeLabel: String = "EVIDENCE"
    ): Result<String> {
        val safeDir = "~/evidence"
        val nowUtc = utcNow()

        return when (targetType) {
            AcquisitionTargetType.LOGICAL_FILES -> {
                val src = sourcePath.trim().ifEmpty { "/storage/emulated/0/Download" }
                if (src.contains('\n') || src.contains('\r')) {
                    return Result.failure(IllegalArgumentException("مسار المصدر يحتوي على أسطر غير صالحة."))
                }
                val outName = sanitizeOutputName(outputNameInput.ifBlank { "android_logical.tar.gz" }, ".tar.gz")
                val qSrc = shellQuote(src)
                val qOut = shellQuote(outName)
                Result.success(
                    buildString {
                        appendLine("#!/usr/bin/env bash")
                        appendLine("# NetShield Logical Acquisition Script ($nowUtc)")
                        appendLine("# Works in Termux & NetHunter — safe when pasted or run via: bash script.sh")
                        appendLine("(")
                        appendLine("  set -eo pipefail")
                        appendLine("  SRC=$qSrc")
                        appendLine("  OUT_NAME=$qOut")
                        appendLine("  mkdir -p $safeDir")
                        appendLine("  cd $safeDir")
                        appendLine("  if [ ! -e \"\$SRC\" ]; then echo \"Source not found: \$SRC\"; exit 1; fi")
                        appendLine("  tar -czf \"\$OUT_NAME\" -C \"\$(dirname \"\$SRC\")\" \"\$(basename \"\$SRC\")\"")
                        appendLine("  sha256sum \"\$OUT_NAME\" > \"\${OUT_NAME}.sha256\"")
                        appendLine("  cat \"\${OUT_NAME}.sha256\"")
                        appendLine("  if [ -d ~/storage/downloads ]; then")
                        appendLine("    cp -f \"\$OUT_NAME\" \"\${OUT_NAME}.sha256\" ~/storage/downloads/")
                        appendLine("    echo \"Saved to Downloads: \$OUT_NAME\"")
                        appendLine("  elif [ -d /sdcard/Download ]; then")
                        appendLine("    cp -f \"\$OUT_NAME\" \"\${OUT_NAME}.sha256\" /sdcard/Download/")
                        appendLine("    echo \"Saved to /sdcard/Download: \$OUT_NAME\"")
                        appendLine("  fi")
                        appendLine(")")
                    }.trimEnd()
                )
            }

            AcquisitionTargetType.PHYSICAL_DEVICE -> {
                val src = sourcePath.trim()
                if (src.isEmpty() || (!src.startsWith("/dev/block/") && !src.startsWith("/dev/sd") && !src.startsWith("/dev/mmcblk"))) {
                    return Result.failure(
                        IllegalArgumentException("أدخل مسار وسيط كتلي صالح يبدأ بـ /dev/block/ أو /dev/sd أو /dev/mmcblk.")
                    )
                }
                if (src.contains('\n') || src.contains('\r')) {
                    return Result.failure(IllegalArgumentException("مسار الوسيط غير صالح."))
                }
                val outName = sanitizeOutputName(outputNameInput.ifBlank { "physical_evidence.img" }, ".img")
                val qSrc = shellQuote(src)
                val qOut = shellQuote(outName)
                Result.success(
                    buildString {
                        appendLine("#!/usr/bin/env bash")
                        appendLine("# NetShield Physical Acquisition Script ($nowUtc)")
                        appendLine("# WARNING: Real Android Root required for /dev/block/*. Rootless proot NetHunter cannot access block devices.")
                        appendLine("# Android 10+ userdata uses FBE. NEVER write output to the same partition being imaged.")
                        appendLine("(")
                        appendLine("  set -eo pipefail")
                        appendLine("  SRC=$qSrc")
                        appendLine("  OUT_NAME=$qOut")
                        appendLine("  OUT_DIR=$safeDir")
                        appendLine("  if [ \"\$(id -u)\" -ne 0 ]; then")
                        appendLine("    echo \"ERROR: Root required (uid=\$(id -u)). Run inside rooted shell (su) or use Logical .zip / FAT32 Lab.\"")
                        appendLine("    exit 1")
                        appendLine("  fi")
                        appendLine("  if [ ! -e \"\$SRC\" ]; then")
                        appendLine("    echo \"ERROR: Device not found: \$SRC\"")
                        appendLine("    echo \"Available block devices:\"")
                        appendLine("    ls -l /dev/block/ 2>/dev/null || echo \"(No /dev/block/ available — likely Rootless proot NetHunter, not real kernel root.)\"")
                        appendLine("    exit 1")
                        appendLine("  fi")
                        appendLine("  if [ ! -r \"\$SRC\" ]; then")
                        appendLine("    echo \"ERROR: Cannot read \$SRC (Permission denied / SELinux).\"")
                        appendLine("    exit 1")
                        appendLine("  fi")
                        appendLine("  mkdir -p \"\$OUT_DIR\"")
                        appendLine("  OUT_PATH=\"\$OUT_DIR/\$OUT_NAME\"")
                        appendLine("  if [ \"\$SRC\" = \"\$OUT_PATH\" ]; then echo \"Source and output match!\"; exit 1; fi")
                        appendLine("  ls -lh \"\$SRC\"")
                        appendLine("  read -r -p \"Confirm READ-ONLY dd from \$SRC to \$OUT_PATH? [yes/NO]: \" ANS")
                        appendLine("  [ \"\$ANS\" = \"yes\" ] || { echo \"Aborted.\"; exit 0; }")
                        appendLine("  dd if=\"\$SRC\" of=\"\$OUT_PATH\" bs=4M conv=sync,noerror status=progress")
                        appendLine("  sha256sum \"\$OUT_PATH\" > \"\${OUT_PATH}.sha256\"")
                        appendLine("  cat \"\${OUT_PATH}.sha256\"")
                        appendLine("  echo \"Acquisition complete. Verify SHA-256 inside NetShield Evidence tab.\"")
                        appendLine(")")
                    }.trimEnd()
                )
            }

            AcquisitionTargetType.FAT32_LAB -> {
                val safeMb = fat32SizeMb.coerceIn(36, 512)
                val safeLabel = volumeLabel.uppercase(Locale.US)
                    .replace(Regex("""[^A-Z0-9_-]"""), "")
                    .take(11)
                    .ifEmpty { "EVIDENCE" }
                val outName = sanitizeOutputName(outputNameInput.ifBlank { "test_fat32.img" }, ".img")
                val qOut = shellQuote(outName)
                val qLabel = shellQuote(safeLabel)
                Result.success(
                    buildString {
                        appendLine("#!/usr/bin/env bash")
                        appendLine("# NetShield Clean FAT32 Lab Image ($nowUtc)")
                        appendLine("(")
                        appendLine("  set -eo pipefail")
                        appendLine("  if command -v pkg >/dev/null 2>&1; then")
                        appendLine("    pkg install -y dosfstools mtools")
                        appendLine("  elif command -v apt-get >/dev/null 2>&1; then")
                        appendLine("    apt-get update && apt-get install -y dosfstools mtools")
                        appendLine("  fi")
                        appendLine("  mkdir -p $safeDir && cd $safeDir")
                        appendLine("  OUT_NAME=$qOut")
                        appendLine("  dd if=/dev/zero of=\"\$OUT_NAME\" bs=1M count=$safeMb status=progress")
                        appendLine("  mkfs.vfat -F 32 -n $qLabel \"\$OUT_NAME\"")
                        appendLine("  echo \"NetShield test evidence ($nowUtc)\" > sample.txt")
                        appendLine("  mcopy -i \"\$OUT_NAME\" sample.txt ::SAMPLE.TXT")
                        appendLine("  sha256sum \"\$OUT_NAME\" > \"\${OUT_NAME}.sha256\"")
                        appendLine("  cat \"\${OUT_NAME}.sha256\"")
                        appendLine("  if [ -d ~/storage/downloads ]; then")
                        appendLine("    cp -f \"\$OUT_NAME\" \"\${OUT_NAME}.sha256\" ~/storage/downloads/")
                        appendLine("    echo \"Saved to Downloads: \$OUT_NAME\"")
                        appendLine("  elif [ -d /sdcard/Download ]; then")
                        appendLine("    cp -f \"\$OUT_NAME\" \"\${OUT_NAME}.sha256\" /sdcard/Download/")
                        appendLine("    echo \"Saved to /sdcard/Download: \$OUT_NAME\"")
                        appendLine("  fi")
                        appendLine(")")
                    }.trimEnd()
                )
            }
        }
    }

    /**
     * Streams user-selected SAF files or a folder tree into a sealed .zip evidence container
     * containing a forensic manifest.json with per-file SHA-256 hashes and metadata.
     */
    fun createLogicalContainerZip(
        context: Context,
        sourceFileUris: List<Uri>,
        sourceTreeUri: Uri?,
        destZipUri: Uri,
        archiveFileName: String,
        caseCode: String = "",
        examiner: String = ""
    ): Result<LogicalArchiveResult> = runCatching {
        val resolver = context.contentResolver
        val collectedTargets = mutableListOf<Pair<String, Uri>>()
        val warnings = mutableListOf<String>()

        // 1. Add directly picked files
        for (uri in sourceFileUris) {
            if (collectedTargets.size >= MAX_FILES) {
                warnings.add("توقف الجمع عند الحد الأقصى ($MAX_FILES ملف).")
                break
            }
            val display = queryDisplayName(context, uri) ?: "file_${collectedTargets.size + 1}"
            collectedTargets.add(sanitizeZipEntryName(display) to uri)
        }

        // 2. Recursively collect files from a picked SAF folder tree
        if (sourceTreeUri != null && collectedTargets.size < MAX_FILES) {
            val rootDocId = DocumentsContract.getTreeDocumentId(sourceTreeUri)
            walkTree(
                context = context,
                treeUri = sourceTreeUri,
                parentDocId = rootDocId,
                prefix = "",
                depth = 0,
                maxDepth = 5,
                out = collectedTargets,
                warnings = warnings
            )
        }

        require(collectedTargets.isNotEmpty()) { "لم يتم اختيار أي ملفات أو مجلدات تحتوي على بيانات." }

        val usedNames = mutableSetOf<String>()
        val manifestFiles = mutableListOf<AcquiredFileMeta>()
        var totalUncompressed = 0L
        val buffer = ByteArray(BUFFER_SIZE)

        resolver.openOutputStream(destZipUri)?.use { rawOut ->
            ZipOutputStream(BufferedOutputStream(rawOut)).use { zos ->
                for ((rawPath, uri) in collectedTargets) {
                    val fileSize = queryFileSize(context, uri)
                    if (fileSize > MAX_SINGLE_FILE_BYTES) {
                        warnings.add("تم تخطي ($rawPath): حجمه يتجاوز 64 MiB.")
                        continue
                    }
                    if (totalUncompressed + fileSize > MAX_TOTAL_BYTES) {
                        warnings.add("تم الوصول إلى الحد الإجمالي (256 MiB) لحماية مساحة الهاتف.")
                        break
                    }
                    val uniquePath = makeUniqueZipPath(rawPath, usedNames)
                    val lastModMs = queryLastModified(context, uri)
                    val md = MessageDigest.getInstance("SHA-256")
                    var written = 0L

                    val opened = runCatching {
                        resolver.openInputStream(uri)?.use { stream ->
                            DigestInputStream(stream, md).use { dis ->
                                zos.putNextEntry(ZipEntry(uniquePath).apply {
                                    if (lastModMs > 0L) time = lastModMs
                                })
                                while (true) {
                                    val n = dis.read(buffer)
                                    if (n <= 0) break
                                    if (totalUncompressed + written + n > MAX_TOTAL_BYTES) {
                                        warnings.add("تم اقتطاع الأرشيف عند حد 256 MiB.")
                                        break
                                    }
                                    zos.write(buffer, 0, n)
                                    written += n
                                }
                                zos.closeEntry()
                            }
                        } ?: error("تعذّر فتح الملف.")
                    }

                    if (opened.isSuccess) {
                        totalUncompressed += written
                        manifestFiles.add(
                            AcquiredFileMeta(
                                archivePath = uniquePath,
                                sizeBytes = written,
                                lastModifiedUtc = if (lastModMs > 0L) formatUtc(lastModMs) else "unknown",
                                sha256 = md.digest().joinToString("") { "%02x".format(it) }
                            )
                        )
                    } else {
                        warnings.add("تعذّرت قراءة: $rawPath")
                    }
                }

                require(manifestFiles.isNotEmpty()) { "تعذّر تضمين أي ملف داخل حاوية الأدلة." }

                val manifestJson = buildManifestJson(caseCode, examiner, manifestFiles, warnings)
                val manifestBytes = manifestJson.toByteArray(Charsets.UTF_8)
                zos.putNextEntry(ZipEntry("manifest.json"))
                zos.write(manifestBytes)
                zos.closeEntry()

                // Compute outer SHA-256 after closing stream below
                zos.finish()
            }
        } ?: error("تعذّر فتح ملف الوجهة لحفظ الحاوية.")

        // Re-read saved archive to calculate verifiable outer SHA-256 & final byte size
        val outerMd = MessageDigest.getInstance("SHA-256")
        var archiveSize = 0L
        resolver.openInputStream(destZipUri)?.use { stream ->
            while (true) {
                val n = stream.read(buffer)
                if (n <= 0) break
                outerMd.update(buffer, 0, n)
                archiveSize += n
            }
        } ?: error("تعذّر إعادة قراءة الحاوية لحساب بصمتها.")

        val outerSha = outerMd.digest().joinToString("") { "%02x".format(it) }
        val manifestJson = buildManifestJson(caseCode, examiner, manifestFiles, warnings)
        val sidecar = "$outerSha  $archiveFileName\n"

        LogicalArchiveResult(
            fileName = archiveFileName,
            destUri = destZipUri.toString(),
            entryCount = manifestFiles.size,
            totalUncompressedBytes = totalUncompressed,
            archiveSizeBytes = archiveSize,
            outerSha256 = outerSha,
            manifestJson = manifestJson,
            sha256SidecarText = sidecar,
            warnings = warnings
        )
    }

    private fun walkTree(
        context: Context,
        treeUri: Uri,
        parentDocId: String,
        prefix: String,
        depth: Int,
        maxDepth: Int,
        out: MutableList<Pair<String, Uri>>,
        warnings: MutableList<String>
    ) {
        if (depth > maxDepth || out.size >= MAX_FILES) return
        val childrenUri = DocumentsContract.buildChildDocumentsUriUsingTree(treeUri, parentDocId)
        val projection = arrayOf(
            DocumentsContract.Document.COLUMN_DOCUMENT_ID,
            DocumentsContract.Document.COLUMN_DISPLAY_NAME,
            DocumentsContract.Document.COLUMN_MIME_TYPE
        )
        runCatching {
            context.contentResolver.query(childrenUri, projection, null, null, null)?.use { cursor ->
                while (cursor.moveToNext() && out.size < MAX_FILES) {
                    val docId = cursor.getString(0) ?: continue
                    val name = sanitizeZipEntryName(cursor.getString(1) ?: "item")
                    val mime = cursor.getString(2) ?: ""
                    val path = if (prefix.isEmpty()) name else "$prefix/$name"
                    if (mime == DocumentsContract.Document.MIME_TYPE_DIR) {
                        walkTree(context, treeUri, docId, path, depth + 1, maxDepth, out, warnings)
                    } else {
                        val docUri = DocumentsContract.buildDocumentUriUsingTree(treeUri, docId)
                        out.add(path to docUri)
                    }
                }
            }
        }.onFailure {
            warnings.add("تعذّر استعراض أحد المجلدات الفرعية ($prefix).")
        }
    }

    private fun queryDisplayName(context: Context, uri: Uri): String? = runCatching {
        context.contentResolver.query(uri, arrayOf(DocumentsContract.Document.COLUMN_DISPLAY_NAME), null, null, null)?.use {
            if (it.moveToFirst()) it.getString(0) else null
        }
    }.getOrNull()

    private fun queryFileSize(context: Context, uri: Uri): Long = runCatching {
        context.contentResolver.query(uri, arrayOf(DocumentsContract.Document.COLUMN_SIZE), null, null, null)?.use {
            if (it.moveToFirst() && !it.isNull(0)) it.getLong(0) else 0L
        } ?: 0L
    }.getOrDefault(0L)

    private fun queryLastModified(context: Context, uri: Uri): Long = runCatching {
        context.contentResolver.query(uri, arrayOf(DocumentsContract.Document.COLUMN_LAST_MODIFIED), null, null, null)?.use {
            if (it.moveToFirst() && !it.isNull(0)) it.getLong(0) else 0L
        } ?: 0L
    }.getOrDefault(0L)

    private fun sanitizeZipEntryName(raw: String): String =
        raw.replace("\\", "/")
            .split("/")
            .filter { it.isNotBlank() && it != "." && it != ".." }
            .joinToString("/")
            .ifEmpty { "entry" }

    private fun makeUniqueZipPath(path: String, used: MutableSet<String>): String {
        if (used.add(path)) return path
        val base = path.substringBeforeLast('.', path)
        val ext = path.substringAfterLast('.', "").let { if (it.isNotEmpty() && path.contains('.')) ".$it" else "" }
        var i = 2
        while (!used.add("${base}_$i$ext")) i++
        return "${base}_$i$ext"
    }

    private fun buildManifestJson(
        caseCode: String,
        examiner: String,
        files: List<AcquiredFileMeta>,
        warnings: List<String>
    ): String = buildString {
        appendLine("{")
        appendLine("""  "schema": "netshield-logical-acquisition/1.0",""")
        appendLine("""  "createdAtUtc": "${utcNow()}",""")
        appendLine("""  "caseCode": "${escJson(caseCode)}",""")
        appendLine("""  "examiner": "${escJson(examiner)}",""")
        appendLine("""  "fileCount": ${files.size},""")
        appendLine("""  "files": [""")
        files.forEachIndexed { idx, f ->
            val comma = if (idx < files.lastIndex) "," else ""
            appendLine("""    {"path":"${escJson(f.archivePath)}","sizeBytes":${f.sizeBytes},"lastModifiedUtc":"${escJson(f.lastModifiedUtc)}","sha256":"${f.sha256}"}$comma""")
        }
        appendLine("  ],")
        val warnArr = warnings.joinToString(",") { "\"${escJson(it)}\"" }
        appendLine("""  "warnings": [$warnArr]""")
        append("}")
    }

    private fun escJson(s: String): String = s
        .replace("\\", "\\\\")
        .replace("\"", "\\\"")
        .replace("\n", "\\n")
        .replace("\r", "\\r")

    private fun utcNow(): String = formatUtc(System.currentTimeMillis())

    private fun formatUtc(ms: Long): String = SimpleDateFormat("yyyy-MM-dd'T'HH:mm:ss'Z'", Locale.US).apply {
        timeZone = TimeZone.getTimeZone("UTC")
    }.format(Date(ms))
}

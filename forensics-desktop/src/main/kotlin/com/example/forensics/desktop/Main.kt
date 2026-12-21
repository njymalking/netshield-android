package com.example.forensics.desktop

import com.example.forensics.core.EvidenceHasher
import com.example.forensics.core.FileSignature
import com.example.forensics.core.image.DiskImageAnalyzer
import com.example.forensics.core.image.FileRandomAccessEvidence
import com.example.forensics.core.image.FileSystemBootSectorAnalyzer
import com.example.forensics.core.image.Fat32DirectoryAnalyzer
import com.example.forensics.core.image.HexViewer
import com.example.forensics.core.image.NtfsMftAnalyzer
import com.example.forensics.core.image.NtfsMftStreamAnalyzer
import com.example.forensics.core.image.NtfsDirectoryIndexAnalyzer
import com.example.forensics.core.image.NtfsMetadataTimelineAnalyzer
import com.example.forensics.core.report.ForensicReportExporter
import com.example.forensics.core.report.ForensicReportMetadata
import com.example.forensics.core.custody.ChainOfCustodyLedger
import java.time.Instant
import java.io.File
import kotlin.system.exitProcess

fun main(args: Array<String>) {
    if (args.isEmpty()) usage()

    when (args[0].lowercase()) {
        "analyze" -> {
            if (args.size !in 2..3) usage()
            val file = readableFile(args[1])
            val sectorSize = args.getOrNull(2)?.toIntOrNull() ?: DiskImageAnalyzer.DEFAULT_SECTOR_SIZE
            FileRandomAccessEvidence(file).use { source ->
                val beforeHash = EvidenceHasher.calculate(source)
                val report = DiskImageAnalyzer.analyze(source, sectorSizeBytes = sectorSize)
                val afterHash = EvidenceHasher.calculate(source)
                val integrityMatch = beforeHash.bytesRead == afterHash.bytesRead && beforeHash.hex == afterHash.hex
                println("NetShield Digital Forensics Lab — Read-only image analysis")
                println("Image: ${file.name}")
                println("Size: ${report.imageSizeBytes} bytes")
                println("Sector size: ${report.sectorSizeBytes} bytes")
                println("Partition scheme: ${report.partitionScheme}")
                println("Partitions: ${report.partitions.size}")
                report.partitions.forEach { partition ->
                    println("  #${partition.index} ${partition.source} ${partition.typeName} [${partition.type}]")
                    println("     LBA: ${partition.startLba}..${partition.endLba}")
                    println("     Offset: ${partition.startOffsetBytes} bytes | Length: ${partition.lengthBytes} bytes")
                    if (partition.label.isNotBlank()) println("     Label: ${partition.label}")
                    partition.warnings.forEach { println("     WARNING: $it") }
                }
                println("SHA-256 before analysis: ${beforeHash.hex}")
                println("SHA-256 after analysis:  ${afterHash.hex}")
                println("Source integrity during analysis: ${if (integrityMatch) "MATCH" else "MISMATCH"}")
                println("Signature candidates: ${report.signatureHits.size}")
                report.signatureHits.forEach { println("  ${it.format} @ ${it.offsetBytes} bytes — ${it.description}") }
                report.warnings.forEach { println("WARNING: $it") }
                println("Note: signature hits are candidates only; no files were extracted and no evidence bytes were modified.")
                check(integrityMatch) { "Evidence changed during analysis; do not rely on the analysis output." }
            }
        }
        "filesystem" -> {
            if (args.size !in 4..4) usage()
            val file = readableFile(args[1])
            val offset = args[2].toLongOrNull() ?: error("Volume offset must be a non-negative integer")
            val length = args[3].toLongOrNull() ?: error("Partition length must be a positive integer")
            FileRandomAccessEvidence(file).use { source ->
                val before = EvidenceHasher.calculate(source)
                val report = FileSystemBootSectorAnalyzer.analyze(source, offset, length)
                val after = EvidenceHasher.calculate(source)
                val stable = before.bytesRead == after.bytesRead && before.hex == after.hex
                println("NetShield Digital Forensics Lab — Read-only filesystem boot-sector analysis")
                println("Image: ${file.name}")
                println("Filesystem: ${report.filesystem}")
                println("Volume offset: ${report.volumeOffsetBytes} bytes")
                println("Bytes/sector: ${report.bytesPerSector}")
                println("Sectors/cluster: ${report.sectorsPerCluster}")
                println("Declared volume size: ${report.volumeSizeBytes} bytes")
                report.fat32?.let { fat ->
                    println("FAT32 reserved sectors: ${fat.reservedSectors}")
                    println("FAT count: ${fat.fatCount}; sectors/FAT: ${fat.sectorsPerFat}")
                    println("Root directory cluster: ${fat.rootDirectoryCluster}")
                    println("Volume label: ${fat.volumeLabel}")
                }
                report.ntfs?.let { ntfs ->
                    println("NTFS serial: ${ntfs.volumeSerialNumber}")
                    println("MFT cluster: ${ntfs.mftCluster}; mirror cluster: ${ntfs.mftMirrorCluster}")
                    println("File record size: ${ntfs.fileRecordSizeBytes} bytes")
                    println("Index buffer size: ${ntfs.indexBufferSizeBytes} bytes")
                    println("Calculated first MFT record offset: ${ntfs.mftRecordOffsetBytes}")
                }
                report.warnings.forEach { println("WARNING: $it") }
                println("Source SHA-256 stable: ${if (stable) "YES" else "NO"}")
                check(stable) { "Evidence changed during analysis; do not rely on the analysis output." }
            }
        }
        "ntfs-mft" -> {
            if (args.size != 4) usage()
            val file = readableFile(args[1])
            val offset = args[2].toLongOrNull() ?: error("Volume offset must be a non-negative integer")
            val length = args[3].toLongOrNull() ?: error("Partition length must be a positive integer")
            FileRandomAccessEvidence(file).use { source ->
                val before = EvidenceHasher.calculate(source)
                val report = NtfsMftAnalyzer.analyze(source, offset, length)
                val after = EvidenceHasher.calculate(source)
                val stable = before.bytesRead == after.bytesRead && before.hex == after.hex
                println("NetShield Digital Forensics Lab — Read-only NTFS first MFT record")
                println("Image: ${file.name}")
                println("Record offset: ${report.recordOffsetBytes} bytes; record size: ${report.recordSizeBytes} bytes")
                println("Record number: ${report.recordNumber}; sequence: ${report.sequenceNumber}; links: ${report.hardLinkCount}")
                println("In use: ${report.inUse}; directory: ${report.directory}; flags: 0x%04X".format(report.flags))
                println("Bytes in use: ${report.bytesInUse}; allocated: ${report.bytesAllocated}")
                println("Attributes: ${report.attributes.size}")
                report.attributes.forEach { attribute ->
                    val residentState = if (attribute.nonResident) "non-resident" else "resident"
                    println("  ${attribute.typeName} (id=${attribute.attributeId}, $residentState${attribute.name?.let { ", name=$it" } ?: ""})")
                    attribute.fileName?.let { println("    File name: $it") }
                    if (attribute.dataSizeBytes != null) {
                        println("    Data size: ${attribute.dataSizeBytes}; allocated: ${attribute.allocatedSizeBytes}; initialized: ${attribute.initializedSizeBytes}")
                    }
                    attribute.dataRuns.forEach { run ->
                        println("    VCN ${run.startingVcn}..${run.startingVcn + run.clusterCount - 1}: ${if (run.sparse) "sparse" else "LCN ${run.startingLcn}"} (${run.clusterCount} clusters)")
                    }
                    attribute.warnings.forEach { println("    WARNING: $it") }
                }
                report.warnings.forEach { println("WARNING: $it") }
                println("Source SHA-256 stable: ${if (stable) "YES" else "NO"}")
                check(stable) { "Evidence changed during analysis; do not rely on the analysis output." }
                println("Note: only the first MFT record and its attribute metadata were parsed; no MFT enumeration or file-content extraction was performed.")
            }
        }
        "ntfs-mft-stream" -> {
            if (args.size !in 4..5) usage()
            val file = readableFile(args[1])
            val offset = args[2].toLongOrNull() ?: error("Volume offset must be a non-negative integer")
            val length = args[3].toLongOrNull() ?: error("Partition length must be a positive integer")
            val maxRecords = args.getOrNull(4)?.toIntOrNull() ?: NtfsMftStreamAnalyzer.DEFAULT_MAX_RECORDS
            FileRandomAccessEvidence(file).use { source ->
                val before = EvidenceHasher.calculate(source)
                val report = NtfsMftStreamAnalyzer.analyze(source, offset, length, maxRecords)
                val after = EvidenceHasher.calculate(source)
                val stable = before.bytesRead == after.bytesRead && before.hex == after.hex
                println("NetShield Digital Forensics Lab — Read-only NTFS MFT stream enumeration")
                println("Image: ${file.name}")
                println("MFT data size: ${report.mftDataSizeBytes} bytes; record size: ${report.recordSizeBytes} bytes")
                println("Mapped stream: ${report.mappedStreamBytes} bytes; records available in mapped range: ${report.recordsAvailableInMappedRange}")
                println("MFT stream complete: ${report.mftStreamComplete}")
                println("DATA extension references: seen=${report.extensionReferencesSeen}, resolved=${report.extensionReferencesResolved}, unresolved=${report.unresolvedExtensionReferences}")
                report.extensionResolutions.forEach { resolution ->
                    println("  extension record=${resolution.recordNumber} seq=${resolution.sequenceNumber} lowestVCN=${resolution.lowestVcn} status=${resolution.status} runsMerged=${resolution.runsMerged}: ${resolution.detail}")
                }
                println("Records examined: ${report.recordsExamined}; parsed: ${report.recordsParsed}; skipped: ${report.recordsSkipped}; truncated: ${report.truncatedByLimit}")
                println("MFT DATA mapping pairs: ${report.dataRuns.size}")
                report.dataRuns.forEach { run ->
                    println("  VCN ${run.startingVcn}..${run.startingVcn + run.clusterCount - 1}: ${if (run.sparse) "sparse" else "LCN ${run.startingLcn}"} (${run.clusterCount} clusters)")
                }
                report.records.forEach { entry ->
                    println("  #${entry.slotNumber} ${if (entry.inUse) "IN_USE" else "NOT_IN_USE"}${if (entry.directory) " DIR" else " FILE"} name=${entry.fileName ?: "<unnamed>"} parent=${entry.parentRecordNumber ?: "?"} size=${entry.realSizeBytes ?: "?"} seq=${entry.sequenceNumber}")
                    entry.warnings.forEach { println("    WARNING: $it") }
                }
                println("ATTRIBUTE_LIST references: ${report.attributeListReferences.size}")
                report.attributeListReferences.take(64).forEach { ref ->
                    println("  type=0x${ref.attributeType.toString(16)} lowestVCN=${ref.lowestVcn} record=${ref.referencedRecordNumber} sequence=${ref.referencedSequenceNumber} attrId=${ref.attributeId}${ref.name?.let { " name=$it" } ?: ""}")
                }
                report.warnings.forEach { println("WARNING: $it") }
                println("Source SHA-256 stable: ${if (stable) "YES" else "NO"}")
                check(stable) { "Evidence changed during analysis; do not rely on the analysis output." }
                println("Note: only extension records validated through currently available MFT mappings are merged. Non-resident ATTRIBUTE_LIST values and extension records located outside the already mapped MFT stream remain unresolved; no file contents were extracted.")
            }
        }
        "ntfs-directory-index" -> {
            if (args.size !in 4..5) usage()
            val file = readableFile(args[1])
            val offset = args[2].toLongOrNull() ?: error("Volume offset must be a non-negative integer")
            val length = args[3].toLongOrNull() ?: error("Partition length must be a positive integer")
            val maxRecords = args.getOrNull(4)?.toIntOrNull() ?: NtfsDirectoryIndexAnalyzer.DEFAULT_MAX_MFT_RECORDS
            FileRandomAccessEvidence(file).use { source ->
                val before = EvidenceHasher.calculate(source)
                val report = NtfsDirectoryIndexAnalyzer.analyze(source, offset, length, maxRecords)
                val after = EvidenceHasher.calculate(source)
                val stable = before.bytesRead == after.bytesRead && before.hex == after.hex
                println("NetShield Digital Forensics Lab — Read-only NTFS directory-index analysis")
                println("Image: ${file.name}")
                println("MFT records examined: ${report.mftRecordsExamined}; directory records examined: ${report.directoryRecordsExamined}")
                println("MFT stream complete: ${report.mftStreamComplete}")
                println("Directories with \$I30 root: ${report.directoriesWithIndex}")
                println("Index entries: root=${report.rootIndexEntries}, allocation=${report.allocationIndexEntries}, buffers=${report.allocationBuffersVisited}")
                println("MFT links: verified=${report.verifiedLinks}, unresolved=${report.unresolvedLinks}")
                report.directorySummaries.forEach { directory ->
                    println("  directory #${directory.directoryRecordNumber} seq=${directory.directorySequenceNumber} name=${directory.directoryName ?: "<unnamed>"} rootEntries=${directory.rootIndexEntries} allocationBuffers=${directory.allocationBuffersVisited} allocationEntries=${directory.allocationIndexEntries} indexBufferBytes=${directory.indexBufferSizeBytes ?: "?"}")
                    directory.warnings.forEach { println("    WARNING: $it") }
                }
                println("Verified/unverified directory index entries:")
                report.entries.take(256).forEach { entry ->
                    println("  ${entry.status} parent=${entry.directoryRecordNumber} child=${entry.fileRecordNumber}/${entry.fileSequenceNumber} name=${entry.name} source=${entry.source}${entry.indexBufferVcn?.let { " vcn=$it" } ?: ""}: ${entry.detail}")
                }
                if (report.entries.size > 256) println("  Output limited to the first 256 index entries.")
                println("Verified directory tree:")
                report.tree.take(512).forEach { item ->
                    println("  ${if (item.directory) "DIR " else "FILE"} ${item.path} [MFT ${item.recordNumber}/${item.sequenceNumber}] size=${item.sizeBytes ?: "?"}")
                }
                report.warnings.forEach { println("WARNING: $it") }
                println("Source SHA-256 stable: ${if (stable) "YES" else "NO"}")
                check(stable) { "Evidence changed during analysis; do not rely on the analysis output." }
                println("Note: paths include only index entries whose MFT record number, sequence, in-use state, and matching FILE_NAME parent reference were validated. No file content was read or recovered.")
            }
        }
        "ntfs-timeline" -> {
            if (args.size !in 4..5) usage()
            val file = readableFile(args[1])
            val offset = args[2].toLongOrNull() ?: error("Volume offset must be a non-negative integer")
            val length = args[3].toLongOrNull() ?: error("Partition length must be a positive integer")
            val maxRecords = args.getOrNull(4)?.toIntOrNull() ?: NtfsMftStreamAnalyzer.DEFAULT_MAX_RECORDS
            FileRandomAccessEvidence(file).use { source ->
                val before = EvidenceHasher.calculate(source)
                val report = NtfsMetadataTimelineAnalyzer.analyze(source, offset, length, maxRecords)
                val after = EvidenceHasher.calculate(source)
                val stable = before.bytesRead == after.bytesRead && before.hex == after.hex
                println("NetShield Digital Forensics Lab — Read-only NTFS metadata timeline")
                println("Image: ${file.name}")
                println("MFT records examined: ${report.recordsExamined}; STANDARD_INFORMATION: ${report.recordsWithStandardInformation}; FILE_NAME: ${report.recordsWithFileNameTimestamps}")
                println("Events: ${report.events.size}; source disagreements: ${report.sourceDisagreements}; MFT complete: ${report.mftStreamComplete}; truncated: ${report.truncatedByLimit}")
                report.events.take(512).forEach { event ->
                    println("${event.timestamp} | ${event.eventType} | ${event.fileName ?: "<unnamed>"} | MFT ${event.recordNumber}/${event.sequenceNumber} | parent=${event.parentRecordNumber ?: "?"} | ${event.sourceAttribute} | ${event.confidence} | ${if (event.inUse) "IN_USE" else "NOT_IN_USE"}")
                }
                if (report.events.size > 512) println("Output limited to first 512 events.")
                report.warnings.forEach { println("WARNING: $it") }
                println("Source SHA-256 stable: ${if (stable) "YES" else "NO"}")
                check(stable) { "Evidence changed during analysis; do not rely on the analysis output." }
                println("Note: timestamps are metadata observations, not proof of user activity. STANDARD_INFORMATION and FILE_NAME are reported separately; no files were extracted.")
            }
        }
        "ntfs-timeline-report" -> {
            if (args.size !in 6..7) usage()
            val file = readableFile(args[1])
            val offset = args[2].toLongOrNull() ?: error("Volume offset must be a non-negative integer")
            val length = args[3].toLongOrNull() ?: error("Partition length must be a positive integer")
            val caseId = args[4].also { require(it.isNotBlank() && it.length <= 128) { "Case ID must contain 1..128 characters" } }
            val prefix = File(args[5]).absoluteFile
            val maxRecords = args.getOrNull(6)?.toIntOrNull() ?: NtfsMftStreamAnalyzer.DEFAULT_MAX_RECORDS
            require(prefix.parentFile?.isDirectory == true) { "Report output directory must already exist" }
            val started = Instant.now()
            FileRandomAccessEvidence(file).use { source ->
                val before = EvidenceHasher.calculate(source)
                val report = NtfsMetadataTimelineAnalyzer.analyze(source, offset, length, maxRecords)
                val after = EvidenceHasher.calculate(source)
                val stable = before.bytesRead == after.bytesRead && before.hex == after.hex
                check(stable) { "Evidence changed during analysis; reports were not written." }
                val metadata = ForensicReportMetadata(caseId, file.name, file.length(), before.hex,
                    before.bytesRead, started, Instant.now(), offset, length, stable)
                val jsonFile = File(prefix.path + ".json")
                val htmlFile = File(prefix.path + ".html")
                val jsonTemp = File(jsonFile.path + ".tmp")
                val htmlTemp = File(htmlFile.path + ".tmp")
                try {
                    jsonTemp.writeText(ForensicReportExporter.toJson(metadata, report), Charsets.UTF_8)
                    htmlTemp.writeText(ForensicReportExporter.toHtml(metadata, report), Charsets.UTF_8)
                    check(jsonTemp.renameTo(jsonFile)) { "Could not finalize JSON report" }
                    check(htmlTemp.renameTo(htmlFile)) { "Could not finalize HTML report" }
                } finally { jsonTemp.delete(); htmlTemp.delete() }
                println("NetShield forensic reports created")
                println("JSON: ${jsonFile.absolutePath}")
                println("HTML: ${htmlFile.absolutePath}")
                println("Case: $caseId | SHA-256: ${before.hex} | events: ${report.events.size} | source stable: YES")
                println("Chain-of-custody handling records must be maintained separately; this report does not invent handlers or transfer events.")
            }
        }
        "fat32-root" -> {
            if (args.size !in 4..6) usage()
            val file = readableFile(args[1])
            val offset = args[2].toLongOrNull() ?: error("Volume offset must be a non-negative integer")
            val length = args[3].toLongOrNull() ?: error("Partition length must be a positive integer")
            val maxClusters = args.getOrNull(4)?.toIntOrNull() ?: Fat32DirectoryAnalyzer.DEFAULT_MAX_CLUSTERS
            val maxEntries = args.getOrNull(5)?.toIntOrNull() ?: Fat32DirectoryAnalyzer.DEFAULT_MAX_ENTRIES
            FileRandomAccessEvidence(file).use { source ->
                val before = EvidenceHasher.calculate(source)
                val report = Fat32DirectoryAnalyzer.analyze(source, offset, length, maxClusters, maxEntries)
                val after = EvidenceHasher.calculate(source)
                val stable = before.bytesRead == after.bytesRead && before.hex == after.hex
                println("NetShield Digital Forensics Lab — Read-only FAT32 root directory")
                println("Image: ${file.name}")
                println("Volume offset: ${report.volumeOffsetBytes} bytes")
                println("Root cluster: ${report.rootCluster}; clusters visited: ${report.clustersVisited}")
                println("Entries listed: ${report.entries.size}; truncated: ${report.truncatedByLimit}")
                report.entries.forEach { entry ->
                    val kind = if (entry.isDirectory) "DIR " else "FILE"
                    println("$kind  ${entry.name}  size=${entry.sizeBytes}  firstCluster=${entry.firstCluster}  entryOffset=${entry.entryOffsetBytes}")
                }
                report.warnings.forEach { println("WARNING: $it") }
                println("Source SHA-256 stable: ${if (stable) "YES" else "NO"}")
                check(stable) { "Evidence changed during analysis; do not rely on the analysis output." }
                println("Note: root-directory metadata only; no recursive traversal or file extraction was performed.")
            }
        }
        "hex" -> {
            if (args.size !in 3..4) usage()
            val file = readableFile(args[1])
            val offset = args[2].toLongOrNull() ?: error("Offset must be a non-negative integer")
            val length = args.getOrNull(3)?.toIntOrNull() ?: 256
            FileRandomAccessEvidence(file).use { source ->
                HexViewer.render(source, offset, length).forEach { line ->
                    println("%08X  %-47s  |%s|".format(line.offset, line.hex, line.ascii))
                }
            }
        }
        "custody-add" -> {
            if (args.size !in 9..10) usage()
            val ledger = File(args[1]).absoluteFile
            val event = ChainOfCustodyLedger.append(
                file = ledger, caseId = args[2], evidenceId = args[3], action = args[4], actor = args[5],
                fromHolder = args[6], toHolder = args[7], purpose = args[8], notes = args.getOrElse(9) { "" }
            )
            println("Custody event appended: #${event.sequence}")
            println("Event SHA-256: ${event.eventHash}")
            println("Ledger: ${ledger.absolutePath}")
            println("Record only facts personally verified by the operator.")
        }
        "custody-verify" -> {
            if (args.size != 2) usage()
            val ledger = File(args[1]).absoluteFile
            val result = ChainOfCustodyLedger.verify(ledger)
            println("Custody events: ${result.eventCount}")
            println("Integrity: ${if (result.valid) "VALID" else "INVALID"}")
            println(result.message)
            check(result.valid) { "Custody ledger integrity verification failed" }
        }
        "custody-export" -> {
            if (args.size != 3) usage()
            val ledger = File(args[1]).absoluteFile
            val output = File(args[2]).absoluteFile
            val result = ChainOfCustodyLedger.verify(ledger)
            check(result.valid) { "Refusing to export an invalid custody ledger: ${result.message}" }
            require(output.parentFile?.isDirectory == true) { "Output directory must already exist" }
            val temp = File(output.path + ".tmp")
            try {
                temp.writeText(ChainOfCustodyLedger.toJson(ChainOfCustodyLedger.load(ledger)), Charsets.UTF_8)
                check(temp.renameTo(output)) { "Could not finalize custody export" }
            } finally { temp.delete() }
            println("Verified custody ledger exported: ${output.absolutePath}")
            println("Events: ${result.eventCount}")
        }
        "verify" -> {
            if (args.size != 2) usage()
            verify(readableFile(args[1]))
        }
        else -> {
            // Backward compatibility with stage 02: a single path still performs hash verification.
            if (args.size == 1) verify(readableFile(args[0])) else usage()
        }
    }
}

private fun verify(file: File) {
    val signature = file.inputStream().use { input ->
        FileSignature.detect(ByteArray(16).also { buffer ->
            var offset = 0
            while (offset < buffer.size) {
                val read = input.read(buffer, offset, buffer.size - offset)
                if (read < 0) break
                offset += read
            }
        })
    }
    val hash = file.inputStream().use { EvidenceHasher.calculate(it) }
    println("NetShield Digital Forensics Lab — Evidence verification")
    println("File: ${file.name}")
    println("Size: ${file.length()} bytes")
    println("Detected format: ${signature.format} (${signature.description})")
    println("${hash.algorithm}: ${hash.hex}")
    println("Bytes hashed: ${hash.bytesRead}")
}

private fun readableFile(path: String): File = File(path).canonicalFile.also {
    require(it.isFile && it.canRead()) { "Evidence file is not readable: ${it.path}" }
}

private fun usage(): Nothing {
    System.err.println(
        """Usage:
  netshield-forensics analyze <image-file> [sector-size: 512|4096]
  netshield-forensics hex <image-file> <offset-bytes> [length-bytes]
  netshield-forensics filesystem <image-file> <volume-offset-bytes> <partition-length-bytes>
  netshield-forensics fat32-root <image-file> <volume-offset-bytes> <partition-length-bytes> [max-clusters] [max-entries]
  netshield-forensics ntfs-mft <image-file> <volume-offset-bytes> <partition-length-bytes>
  netshield-forensics ntfs-mft-stream <image-file> <volume-offset-bytes> <partition-length-bytes> [max-records]
  netshield-forensics ntfs-directory-index <image-file> <volume-offset-bytes> <partition-length-bytes> [max-mft-records]
  netshield-forensics ntfs-timeline <image-file> <volume-offset-bytes> <partition-length-bytes> [max-mft-records]
  netshield-forensics ntfs-timeline-report <image-file> <volume-offset-bytes> <partition-length-bytes> <case-id> <output-prefix> [max-mft-records]
  netshield-forensics custody-add <ledger-file> <case-id> <evidence-id> <action> <actor> <from-holder> <to-holder> <purpose> [notes]
  netshield-forensics custody-verify <ledger-file>
  netshield-forensics custody-export <ledger-file> <output.json>
  netshield-forensics verify <evidence-file>
  netshield-forensics <evidence-file>  (legacy verify mode)""".trimIndent()
    )
    exitProcess(2)
}

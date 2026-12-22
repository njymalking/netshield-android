# NetShield Digital Forensics Lab — Stage 05

## FAT32 root-directory metadata analysis

Implemented `Fat32DirectoryAnalyzer` in the shared `forensics-core` module. The analyzer:

- Reads FAT32 directory data through `RandomAccessEvidence` only; it does not mount or write to the source image.
- Follows the root-directory cluster chain using the first FAT table.
- Lists short 8.3 directory-entry names, attributes, first cluster, logical file size, and the exact source-image offset of each directory entry.
- Skips deleted entries, long-file-name (LFN) slots, and volume-label entries.
- Detects cluster-chain cycles, free/bad/reserved/out-of-range FAT values, and enforces configurable cluster and entry limits.
- Checks volume and FAT bounds before reading. Cluster sizes above 1 MiB are rejected by this bounded implementation.

## Integration

- Android Forensics Lab attempts a bounded root-directory listing for MBR partition types 0x0B and 0x0C and displays up to 100 entries per partition. The underlying analyzer defaults to at most 256 clusters and 4096 entries.
- Desktop CLI adds:

```bash
netshield-forensics fat32-root <image-file> <volume-offset-bytes> <partition-length-bytes> [max-clusters] [max-entries]
```

- Desktop command hashes the image before and after the analysis and reports whether the SHA-256 remained stable.

## Validation

- All `forensics-core` production Kotlin sources compiled with the locally available Kotlin compiler 1.9.0.
- All `forensics-desktop` production Kotlin sources compiled against the core module.
- All 22 core test methods passed using a lightweight local JUnit-compatible API and reflection runner (not the official Gradle/JUnit task).
- Desktop `fat32-root` smoke test on a synthetic FAT32 image listed the expected `REPORT.TXT` entry and reported `Source SHA-256 stable: YES`.
- A repository-level `git diff --check` could not be run because the supplied project directory is not a Git working tree.

## Explicit limitations

- FAT32 support is limited to the root directory. No recursive traversal of subdirectories, long-file-name reconstruction, file-content reading, extraction, deleted-entry recovery, or FAT mirroring/reconciliation is implemented.
- FAT32 chains are followed using the first FAT only. Divergent FAT copies are not compared.
- NTFS MFT record/attribute parsing and file carving are not part of this stage.
- The Android UI has been updated in source, but a full Android/Compose compilation and APK build were not verified. Official Gradle tasks were not run successfully in this environment.
- This is a bounded metadata parser, not a complete filesystem consistency checker or a substitute for validated forensic tooling.

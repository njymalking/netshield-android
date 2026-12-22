# NetShield Digital Forensics Lab — Stage 08

## NTFS `$MFT::$DATA` extension resolution and runlist reconstruction

Stage 08 extends the bounded MFT enumerator so it can resolve verified extension records referenced by the **resident** `$ATTRIBUTE_LIST` in base MFT record 0, merge their `$MFT::$DATA` mapping pairs, and enumerate additional MFT slots.

### Implemented

- Reads resident `$ATTRIBUTE_LIST` entries and selects only references matching the unnamed `$MFT::$DATA` attribute type and attribute ID.
- Requires each extension reference's `LowestVCN` to equal the next expected VCN. Gaps, overlaps, out-of-order extents, duplicates, and unresolved references are not merged.
- Reads an extension record only when its MFT slot is addressable through the currently verified mapping pairs. A successfully verified extent expands the known runlist and can make a later extension record addressable, enabling chained resolution.
- Applies USA fixups to an in-memory copy and validates the referenced record's `FILE` signature, record number, sequence number, in-use flag, and base-file reference (base record 0 with the expected sequence).
- Finds the referenced non-resident `$DATA` attribute by type, name, and attribute ID, then checks its `LowestVCN` against the `$ATTRIBUTE_LIST` entry.
- Decodes each extension's mapping pairs, validates exact VCN coverage and volume boundaries, rejects sparse `$MFT::$DATA` runs, and detects physical LCN overlaps before merging.
- Enforces the declared `$MFT::$DATA` logical size when locating extension records; a reference beyond the declared stream is not read, even if its slot happens to lie within allocated image bytes.
- Reports per-reference resolution status (`RESOLVED`, `UNRESOLVED`, or `DUPLICATE`), number of merged runs, and a completion indicator distinct from the enumeration record limit.
- Bounds extension processing to 256 relevant references and 4096 combined mapping pairs. The existing record enumeration limits remain: 512 by default, 4096 maximum, and 64 MiB of record bytes.

### Integration

- Android Forensics Lab now displays MFT stream completeness, seen/resolved/unresolved DATA extension-reference counts, and bounded per-reference resolution details.
- Desktop CLI `ntfs-mft-stream` prints the reconstructed runlist, completion state, extension-reference resolution details, record inventory, warnings, and before/after SHA-256 stability.

```bash
./gradlew :forensics-desktop:run --args="ntfs-mft-stream /path/to/evidence.img <volume-offset-bytes> <partition-length-bytes> [max-records]"
```

### Validation

- All `forensics-core` production Kotlin sources compiled with the locally available Kotlin/JVM 1.9.0 compiler.
- All `forensics-desktop` production Kotlin sources compiled against the core module.
- All **44 core test methods passed** using local Kotlin compilation and a lightweight JUnit-compatible runner. This is not the official Gradle/JUnit task.
- New tests cover successful extension resolution, sequential/chained extents becoming addressable, extension-record sequence/base-reference mismatches, extension references beyond the declared MFT data size, physical LCN overlap, and unresolved references.
- Desktop smoke test against a synthetic NTFS image resolved record 1's DATA extension, expanded the mapped MFT stream from 16 KiB to 32 KiB, enumerated 32 slots, found `alpha.txt` in slot 16, and reported `Source SHA-256 stable: YES`.
- Official Gradle tasks, Android/Compose compilation, and APK build were not verified in this environment. Android UI integration is present in source but remains subject to GitHub Actions/Android build verification.

### Explicit limitations

- Only **resident** `$ATTRIBUTE_LIST` values are parsed. A non-resident `$ATTRIBUTE_LIST` is reported as unsupported; any MFT DATA extents listed only inside that external value remain unavailable.
- An extension record can only be resolved if its own record slot is reachable through mapping pairs already verified. An extension record that is itself located only in an extent it would reveal cannot bootstrap its own discovery and remains unresolved.
- The resolver follows only the unnamed `$MFT::$DATA` attribute with the base record's attribute ID. It does not resolve other MFT attribute types or generic ATTRIBUTE_LIST chains.
- The enumerator remains bounded and does not interpret every MFT attribute, traverse directory indexes, read file contents, extract files, recover deleted files, or prove that a metadata entry corresponds to recoverable content.
- E01/EVF decompression, filesystem repair, ext/APFS parsing, and physical Android acquisition remain unsupported.

### Evidence handling

All image access continues through `RandomAccessEvidence.readAt`. Extension fixups operate only on temporary byte-array copies. The Desktop integration hashes the source before and after the analysis and refuses to claim a stable result if the hashes differ. No source evidence bytes are written or modified.

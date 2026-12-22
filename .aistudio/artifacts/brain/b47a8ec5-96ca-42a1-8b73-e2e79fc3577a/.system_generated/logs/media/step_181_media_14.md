# NetShield Digital Forensics Lab — Stage 07

## Bounded NTFS MFT stream enumeration

Implemented `NtfsMftStreamAnalyzer` in the shared `forensics-core` module.

### Implemented

- Starts from the validated NTFS boot sector and record 0 parsed by `NtfsMftAnalyzer`.
- Requires the unnamed, non-resident `$MFT::$DATA` attribute and checks that its first physical run agrees with the boot-sector MFT LCN.
- Reconstructs virtual-stream byte reads using the mapping pairs available in base record 0. VCN runs must be contiguous from VCN 0; sparse runs are rejected for the MFT stream. Physical LCN runs may be non-contiguous, and virtual record reads can cross run boundaries.
- Computes the mapped stream coverage and refuses to read beyond it. If the mapping pairs cover less than the declared stream size, enumeration is restricted to the mapped range and a warning is returned.
- Enumerates bounded MFT record slots (default 512, maximum 4096, with a 64 MiB scan-byte safety cap).
- Applies Update Sequence Array fixups to an in-memory copy of every candidate record; source bytes are never modified.
- Validates each record's `FILE` signature, record geometry, attribute alignment and bounds, residency flags, value/mapping-pairs offsets, and attribute terminator.
- Reports record slot/header number, sequence number, in-use/directory flags, best available resident `FILE_NAME`, namespace, parent record number, real file size, and MFT-stream offset.
- Skips empty slots and records that fail bounded validation, recording warnings for malformed non-empty slots.
- Parses resident `ATTRIBUTE_LIST` entries from base record 0 and inventories their referenced record numbers, sequence numbers, attribute IDs and lowest VCN values.

### Explicit scope boundary

This stage does **not** claim a complete MFT reconstruction:

- `ATTRIBUTE_LIST` references to extension records are inventoried but not followed to merge additional `$MFT::$DATA` extents.
- Non-resident `ATTRIBUTE_LIST` values are not read; a warning is returned.
- Enumeration is limited to the mapping pairs already present in the unnamed `$MFT::$DATA` attribute in base record 0. A fragmented MFT whose later extents are only described in extension records will therefore be partial.
- This is metadata enumeration only. It does not read file data streams, traverse directory indexes, extract files, recover deleted content, or prove that a listed entry represents a valid/recoverable file.
- E01/EVF parsing and compressed image support remain unavailable.

### Integration

- Android Forensics Lab runs the bounded enumeration for partitions identified as NTFS and displays up to 100 parsed entries, plus a bounded list of `ATTRIBUTE_LIST` references and warnings.
- Desktop CLI:

```bash
netshield-forensics ntfs-mft-stream <image-file> <volume-offset-bytes> <partition-length-bytes> [max-records]
```

The default limit is 512 records; the accepted explicit range is 1–4096.

### Validation

- All `forensics-core` production sources compiled with the locally available Kotlin/JVM 1.9.0 compiler (JRE 21).
- All `forensics-desktop` production sources compiled against the compiled core module.
- All 37 core test methods passed using a locally authored lightweight JUnit-compatible API and reflection runner. This is not the official Gradle/JUnit task.
- New tests cover bounded enumeration, resident file-name metadata, resident `ATTRIBUTE_LIST` reference inventory, non-contiguous physical mapping-pair reads, caller record limits, empty/non-FILE slots, invalid USA fixups, and rejection of sparse `$MFT` data.
- Desktop smoke test on a synthetic NTFS image examined 16 record slots, parsed record 0 (`$MFT`) and record 1 (`alpha.txt`), inventoried one extension reference, and reported `Source SHA-256 stable: YES`.
- Official Gradle tasks, Android/Compose compilation, and APK build were not run successfully in this environment. Android UI integration is present in source but remains unverified by a full Android build.

### Evidence handling

All reads use `RandomAccessEvidence.readAt`. USA fixups are applied only to temporary in-memory record copies. The Desktop smoke test confirmed the source image's SHA-256 was identical before and after analysis. The parser does not mount, write to, repair, or alter the evidence image.

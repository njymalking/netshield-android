# NetShield Digital Forensics Lab — Stage 06

## NTFS first MFT record and attribute metadata

Implemented `NtfsMftAnalyzer` in the platform-neutral `forensics-core` module.

### Implemented

- Locates the first MFT record using the MFT LCN, cluster geometry, and record size reported by the validated NTFS boot sector.
- Performs positional read-only access and applies Update Sequence Array (USA) fixups to an in-memory copy only. Every sector trailer must match the Update Sequence Number before replacement.
- Validates the `FILE` signature, USA count and bounds, record header fields, first-attribute alignment, record bytes-in-use/allocated values, 8-byte attribute alignment and lengths, resident/non-resident flags, and the `0xFFFFFFFF` attribute terminator.
- Parses bounded resident and non-resident attribute headers.
- Decodes resident UTF-16LE `FILE_NAME` values.
- Decodes non-resident data mapping pairs, including sparse runs, signed LCN deltas, VCN coverage, and physical-run bounds against the declared NTFS volume.
- Enforces bounds for the MFT record size (up to 16 MiB), attribute count (256), attribute name length (255 UTF-16 code units), and mapping-pair count (4096).
- Preserves the original evidence bytes; USA replacement takes place only in an in-memory copy.

### Integration

- Android Forensics Lab analyzes MFT metadata only after the partition boot sector is recognized as NTFS. It displays the first record's metadata, attributes, optional file name, data sizes, and up to 12 runs per attribute.
- Desktop CLI command:

```bash
netshield-forensics ntfs-mft <image-file> <volume-offset-bytes> <partition-length-bytes>
```

- The Desktop command computes SHA-256 before and after parsing and requires a match before reporting successful integrity status.

### Validation

- All production sources in `forensics-core` compiled with the locally available Kotlin/JVM 1.9.0 compiler.
- All production sources in `forensics-desktop` compiled against the compiled core module.
- All 31 core test methods passed using a lightweight local JUnit-compatible API and reflection runner. This is not the official Gradle/JUnit task.
- Tests include valid record/USA parsing, FILE_NAME decoding, physical and sparse data runs, invalid USA trailers, invalid attribute lengths, attribute-alignment failures, VCN range mismatch, missing mapping-pair terminator, non-NTFS input, and a physical run beyond the declared volume.
- Desktop `ntfs-mft` smoke test on a synthetic NTFS image parsed record 0 and `$MFT` DATA mapping metadata. Source SHA-256 was stable before and after analysis.
- Official Gradle tasks, Android/Compose compilation, and APK build were not run successfully in this environment. Android UI changes are present in source but remain unverified by a full Android build.

### Explicit limitations

- Only the first MFT record at the boot-sector MFT LCN is parsed.
- The analyzer does not enumerate later MFT records or resolve every fragmented `$MFT` extent. Parsing the first record's DATA mapping pairs is metadata output only; it does not mean the full MFT stream has been reconstructed.
- It does not semantically decode every NTFS attribute payload, traverse directory indexes, read file contents, extract files, reconstruct deleted records, or perform file carving.
- NTFS records whose size is not an integral multiple of the reported sector size are rejected by the bounded USA validation.
- E01/EVF parsing, compressed images, APFS/ext parsing, and physical Android acquisition remain unsupported.
- This is a limited metadata parser, not a complete NTFS implementation or a replacement for validated forensic tooling.

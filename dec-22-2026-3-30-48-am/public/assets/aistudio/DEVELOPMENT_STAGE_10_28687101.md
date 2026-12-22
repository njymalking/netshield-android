# NetShield Digital Forensics Lab — Stage 10

## NTFS metadata correlation and timeline analysis

Implemented `NtfsMetadataTimelineAnalyzer` in the shared `forensics-core` module.

### Implemented

- Reuses the bounded, extension-aware MFT stream mapping from Stage 08/09 and never reads file data streams.
- Re-reads each enumerated MFT record through verified MFT mapping pairs, applies USA fixups to an in-memory copy, and validates attribute bounds.
- Extracts the four NTFS timestamp fields (Created, Modified, MFT Changed, Accessed) from resident `$STANDARD_INFORMATION` and `$FILE_NAME` attributes.
- Emits separate timeline observations for each attribute source rather than silently preferring one source.
- Associates observations with MFT record/sequence, available filename, parent record, in-use state, event type, source attribute, and a source-confidence label.
- Counts timestamp disagreements between `$STANDARD_INFORMATION` and each `$FILE_NAME` value for the same record.
- Sorts observations chronologically and enforces a 32,768-event cap.
- Reports MFT incompleteness, enumeration truncation, malformed records, invalid USA fixups, and the inherent interpretive limits of filesystem timestamps.

### Integration

- Android Compose displays per-partition timeline counts, source disagreements, and a bounded sample of events.
- Desktop CLI:

```bash
netshield-forensics ntfs-timeline <image-file> <volume-offset-bytes> <partition-length-bytes> [max-mft-records]
```

The record limit defaults to 512 and accepts 1–4096.

### Interpretation and limitations

- `$STANDARD_INFORMATION` and `$FILE_NAME` values are kept distinct. `$FILE_NAME` timestamps can be stale and are treated as corroborative, not as a replacement for `$STANDARD_INFORMATION`.
- Timestamp disagreement is a lead for examination, not proof of tampering. Legitimate filesystem and application operations can produce differences.
- NTFS timestamps do not establish a human actor or prove that a file was opened, read, or executed.
- This stage parses resident timestamp attributes only. Non-resident metadata attributes and unresolved attribute-list extensions beyond the verified MFT mapping remain outside scope.
- No file extraction, recovery, mounting, repair, or evidence writes are performed.

### Validation status

- Source-level integration completed.
- Compilation and automated test execution must be confirmed in a full Gradle-capable environment before treating this stage as build-verified. Android/Compose and APK builds are not claimed as verified here.

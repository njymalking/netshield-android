# NetShield Digital Forensics Lab — Stage 13

## Professional forensic report export (HTML + JSON)

### Implemented
- Added a dependency-free report exporter in `forensics-core` for the NTFS metadata timeline.
- JSON export includes a versioned schema, case identifier, evidence name/size, SHA-256, bytes hashed, analysis timestamps, volume offset/partition length, source-hash stability, parser summary, timestamp observations with MFT identity and attribute provenance, and warnings.
- HTML export provides a readable evidence summary, timeline table, warnings, and explicit interpretation limits. All evidence-derived text is escaped before insertion into HTML; JSON strings are escaped by the serializer.
- Added the Desktop command:

```bash
./gradlew :forensics-desktop:run --args='ntfs-timeline-report evidence.img 1048576 10737418240 CASE-001 ./reports/case-001 512'
```

This writes `./reports/case-001.json` and `./reports/case-001.html`. The output directory must already exist.
- The CLI hashes the source before and after analysis and refuses to write reports if the hashes or byte counts differ.
- Reports do not claim chain-of-custody events that were not captured. Handler, transfer, seal, and authorization records must be maintained in the case custody log.

### Limitations
- This stage exports the existing NTFS metadata-timeline report. It does not claim to export the Stage 11 correlation report because that implementation is not present in the Stage 10 source archive used for this change.
- No file contents are extracted. Timestamp observations are not proof of user activity, intent, or causation.
- The JSON schema is version 1.0 and should be treated as an export format, not a signed or tamper-proof evidence container.

### Validation
- Pending local Kotlin/JVM compilation and CLI smoke checks in the current editing session. Android UI export integration and APK assembly are not included in this stage.

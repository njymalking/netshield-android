# NetShield Digital Forensics Lab — Stage 03

## Scope delivered

Stage 03 adds read-only disk-image inspection to the shared `forensics-core` module and exposes it to both Android and Desktop:

- `RandomAccessEvidence` defines bounded, position-independent reads. Desktop uses a read-only `RandomAccessFile`/`FileChannel`; Android uses `ParcelFileDescriptor` plus `Os.pread` only when the selected Storage Access Framework provider exposes a seekable descriptor.
- `DiskImageAnalyzer` parses common MBR and primary GPT partition tables. It validates primary GPT header and partition-array CRC32 values, applies strict bounds to entry counts and entry sizes, calculates byte offsets, and reports overlapping or out-of-range partitions.
- MBR extended partitions are identified but EBR/logical-partition traversal is intentionally not implemented yet.
- `SignatureScanner` scans a bounded range in chunks, preserving overlap so signatures split across chunk boundaries are detected. The default scan range is the first 16 MiB, with a configurable hard maximum of 256 MiB and bounded result counts.
- `HexViewer` provides a bounded 16-byte-per-line hex/ASCII rendering. The Android screen previews the first 512 bytes; Desktop can render a requested range up to 64 KiB.
- Desktop CLI supports `analyze`, `hex`, and `verify`. The previous one-path invocation remains as a compatibility alias for `verify`.
- Android verifies the evidence SHA-256 before and after analysis. Desktop likewise compares pre-analysis and post-analysis SHA-256 values.
- GitHub Actions now runs `:forensics-core:test` and `:forensics-desktop:compileKotlin` before building the Android APK.

## Tests and verification actually performed

- Compiled all `forensics-core` production Kotlin sources with the locally available Kotlin/JVM compiler 1.9.0: PASS.
- Compiled all `forensics-desktop` production Kotlin sources against the compiled core: PASS.
- Executed 15 core test methods with a local lightweight JUnit-API-compatible test runner because the Gradle distribution could not be downloaded: PASS.
- Executed the Desktop CLI against a synthetic 100-sector MBR image. It reported one Linux partition at LBA 1, byte offset 512, length 5120 bytes: PASS.
- Executed the Desktop Hex command against the sample MBR partition-table bytes: PASS.
- Confirmed a read-only file read leaves the sample image byte-identical: PASS.
- Attempted `./gradlew :forensics-core:test :forensics-desktop:compileKotlin --no-daemon`; Gradle could not download `gradle-9.3.1-bin.zip` because `services.gradle.org` could not be resolved (`UnknownHostException`). Therefore the official Gradle test task, Android compilation, APK assembly, and GitHub Actions workflow remain **unverified** in this environment.

## Known limitations

- E01/EVF is recognized by its leading signature but is not parsed or decompressed.
- No filesystem parser (NTFS/FAT/ext/APFS), EBR traversal, deleted-file recovery, file carving/export, or timeline reconstruction is included.
- Android image analysis requires a seekable file descriptor. Cloud/virtual providers that expose a stream or pipe are rejected; the app does not silently buffer the whole image into RAM.
- This stage does not perform bit-for-bit acquisition or Android device imaging. It analyzes user-selected image/evidence files read-only.
- Signature hits are heuristic candidates, not proof of valid files or recoverable content.
- Hash comparison before and after analysis can detect many source changes during the operation, but it does not establish provenance, authorization, or a complete chain of custody.

## Commands

```bash
./gradlew :forensics-core:test
./gradlew :forensics-desktop:compileKotlin
./gradlew :forensics-desktop:run --args="analyze /path/to/evidence.img"
./gradlew :forensics-desktop:run --args="hex /path/to/evidence.img 0 512"
./gradlew :app:assembleDebug
```

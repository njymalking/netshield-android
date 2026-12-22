# NetShield Digital Forensics Lab — Stage 04

## Scope
Read-only filesystem boot-sector metadata analysis for FAT32 and NTFS, integrated into the shared core, Desktop CLI, and Android image-analysis screen.

## Implemented
- FAT32 BPB validation: bytes/sector, sectors/cluster, reserved sectors, FAT count/size, total sectors, root-directory cluster, and volume label.
- NTFS boot-sector validation: volume geometry, serial number, MFT and MFT mirror cluster, file-record and index-buffer size encodings, and calculated first MFT record location.
- NTFS `FILE` marker check at the calculated first MFT record location.
- Bounds and arithmetic checks to prevent reads outside the evidence image or declared partition.
- Desktop command: `filesystem <image-file> <volume-offset-bytes> <partition-length-bytes>`.
- Android attempts parsing for MBR/GPT partition types `07`, `0B`, and `0C`, showing a separate result/error per candidate partition.

## Validation performed
- Compiled all `forensics-core` main Kotlin sources with local `kotlinc-jvm 1.9.0`.
- Compiled all `forensics-desktop` main Kotlin sources against the compiled core.
- Compiled the complete `forensics-core` test source set against a lightweight local JUnit-compatible API and executed the test methods with a local reflection runner: 19/19 passed (10 existing disk-image tests, 5 evidence-hasher tests, and 4 new filesystem tests).
- Executed the Desktop CLI `filesystem` command on a synthetic FAT32 image; it reported the expected BPB metadata and stable SHA-256.
- This is local Kotlin compilation and test execution, not the official Gradle/JUnit task. Gradle and the Android APK build were not run in this environment; Android UI compilation therefore remains unverified.

## Known limitations
- FAT32 directory entries and FAT cluster chains are not traversed.
- NTFS MFT attributes, `$Bitmap`, `$LogFile`, indexes, and deleted-record states are not parsed.
- exFAT, ext-family, APFS, and other filesystems are not supported.
- Partition type `0x07` is not uniquely NTFS; exFAT and other layouts may be attempted and then reported unsupported.
- This is metadata triage, not a full filesystem forensic parser or deleted-file recovery tool.

## Evidence handling
All reads are performed through the existing read-only random-access evidence interface. No repair, mounting, extraction, or write operation is performed.

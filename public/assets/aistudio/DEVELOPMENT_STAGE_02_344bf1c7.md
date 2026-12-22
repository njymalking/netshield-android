# NetShield Digital Forensics Lab — Stage 02

## Implemented
- Added `:forensics-core`, a platform-neutral Kotlin/JVM module shared by Android and desktop.
- Added streaming SHA-256 hashing (bounded 1 MiB buffer by default; does not load an image into memory).
- Added signature-based identification for EVF/E01, ZIP, SQLite, PDF, PNG, JPEG, GZIP and ELF. Unknown signatures remain `RAW/Unknown`; extension alone is not treated as proof.
- Added Android evidence import through the system document picker, persisted read access where supported, metadata catalog, initial SHA-256 registration, and re-verification.
- Added `:forensics-desktop` command-line verifier using the same core implementation.
- Added unit tests for known SHA-256, chunk progress, ZIP signature, and unknown/raw data.

## Forensic limitations
- Android stage 02 references the selected source URI and records its hash; it does not create a bit-for-bit forensic image or guarantee preservation if the source provider later changes or removes the content.
- The current catalog stores evidence metadata locally in app preferences; it is not yet a full case-management database or cryptographically signed chain-of-custody log.
- Signature detection is a lightweight header check, not full format validation or filesystem parsing.
- Desktop CLI is a local read-only verifier, not a GUI application yet.
- Android device acquisition, physical imaging, filesystem reconstruction, deleted-file recovery, and artifact parsing are not included in this stage.

## Tests
Run:
- `./gradlew :forensics-core:test`
- `./gradlew :app:testDebugUnitTest`
- `./gradlew :app:assembleDebug`
- `./gradlew :forensics-desktop:run --args="/path/to/evidence.img"`

Build/test status must be reported from actual CI results; source-level changes alone are not a successful build.

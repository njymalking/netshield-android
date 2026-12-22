# DEVELOPMENT STAGE 14 — Case Management & Chain of Custody

## Delivered
- Added shared Kotlin `ChainOfCustodyLedger` in `forensics-core`.
- Records case ID, evidence ID, UTC timestamp, action, operator, from/to holders, purpose and notes.
- Stores a line-oriented local ledger with URL-safe Base64 fields to preserve arbitrary UTF-8 text safely.
- Links each event to the previous event using SHA-256 and verifies sequence, linkage and event digest.
- Exports a verified ledger to JSON; export is refused when verification fails.
- Added Desktop commands: `custody-add`, `custody-verify`, `custody-export`.
- Added tests for append/verify, tampering detection and JSON export.

## Scope and limitations
- This is the final planned feature stage before GitHub build setup.
- Case/custody details are entered by the operator; the software does not independently prove collection, possession, transfer or identity.
- Hash chaining is tamper-evident, not tamper-proof, and does not provide digital signatures, trusted timestamps, remote anchoring or legal certification.
- No dedicated Android Compose UI or encrypted-at-rest ledger storage was added; the core API is shared and the CLI is Desktop-facing.
- The existing forensic analysis remains read-only. No evidence-image bytes are modified.
- Stage 13 report export remains limited to the NTFS metadata timeline in the available source; no unprovided correlation engine is claimed.

## Build preparation updates in the final pre-GitHub archive
- Enabled R8 release minification and resource shrinking; kept only narrow crash-diagnostic rules.
- Disabled Android Auto Backup and device-transfer backup, and disabled cleartext traffic through the manifest and Network Security Config.
- Made the release key alias configurable using `KEY_ALIAS`; signing material remains excluded from Git.
- Updated GitHub Actions to run on branch pushes, pull requests, and manual dispatch; it explicitly installs Android API 37/build-tools 37, tests Core, compiles Desktop, runs Android unit tests, builds Debug APK and R8-minified test-signed Release APK, and uploads APKs plus the R8 mapping file.
- The CI release keystore is disposable and must never be used for store distribution.

## Validation status
- ZIP integrity and static Android XML/workflow checks are performed on the delivered archive.
- This environment has Kotlin/JDK but no Gradle executable, Android SDK, or `gradle-wrapper.jar`; external package downloads are unavailable. Therefore full Gradle tasks, Android/Compose compilation, APK assembly, and device tests are not claimed as locally successful.
- GitHub Actions is the authoritative next build/test environment after pushing this archive's contents.

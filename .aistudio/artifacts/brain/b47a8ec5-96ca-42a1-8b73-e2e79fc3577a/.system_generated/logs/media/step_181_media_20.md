# درع الشبكة (NetShield)

تطبيق Android للأمن السيبراني وحماية الشبكات مبني بلغة **Kotlin** و **Jetpack Compose** بواجهة عربية كاملة (RTL).

## الميزات الرئيسية
- **لوحة الحماية المباشرة:** قراءة حالة الشبكة الفعلية (Wi-Fi/خلوي/VPN، نظام DNS الخاص، IPv4، البوابة، MTU) وفحص إعدادات أمان الجهاز (قفل الشاشة، USB Debugging، خيارات المطوّر، التصحيح الأمني) مع مؤشر أمان ديناميكي.
- **فاحص الشبكة الحقيقي:**
  - فحص الاتصال وزمن الاستجابة (DNS + TCP Latency).
  - فحص المنافذ الشائعة (16 منفذاً) مع تقييم المخاطر والملاحظات الأمنية (للاستخدام المصرح به فقط).
  - فحص شهادات **SSL/TLS** (إصدار البروتوكول، الخوارزمية، الجهة المُصدرة، تاريخ الانتهاء).
  - تحليل سجلات **DNS** (IPv4/IPv6 وخوادم DNS النشطة).
- **مختبر التشفير والحماية:** محلل قوة كلمات المرور (Entropy + تقدير وقت الكسر)، مولّد كلمات مرور عشوائية آمنة (`SecureRandom`)، مولّد ومطابق تجزئة (`SHA-256`, `SHA-512`, `SHA-1`, `MD5`)، ودليل أمني تفاعلي.
- **سجل الفحوصات المحلي:** حفظ جميع التقارير على الجهاز باستخدام **Room Database** مع الفلترة والمشاركة.

## البناء التلقائي عبر GitHub Actions
يحتوي المشروع على ملف `.github/workflows/build-apk.yml` جاهز للبناء التلقائي:
1. بعد رفع جميع ملفات المشروع إلى مستودعك على GitHub (مع الحفاظ على مجلد `.github/workflows`).
2. افتح تبويب **Actions** في المستودع.
3. سيعمل البناء تلقائياً عند كل `push` على `main` أو `master`، ويمكنك أيضاً تشغيله يدوياً عبر **Run workflow**.
4. بعد اكتمال البناء بنجاح، حمّل ملف `NetShield-debug-apk` من قسم **Artifacts**.

> ملاحظة: يستخدم هذا المشروع أذونات شبكة أساسية فقط (`INTERNET` و `ACCESS_NETWORK_STATE` و `ACCESS_WIFI_STATE`) ولا يتطلب أذونات خطيرة.

## Digital Forensics Lab (Stages 02–09)

The project now contains a shared, platform-neutral Kotlin/JVM forensic core:
- **Evidence registration:** Android imports evidence through the system document picker, records its size, detected header signature and SHA-256, then supports re-verification.
- **Read-only disk-image analysis:** parses common MBR and GPT partition tables, checks GPT CRC32 values, calculates byte offsets and partition lengths, and flags out-of-range or overlapping partitions.
- **Hex viewer:** renders a bounded byte range with offsets, hexadecimal values and printable ASCII.
- **Signature scan:** searches a bounded prefix (16 MiB by default) for selected file signatures, including hits that cross read-chunk boundaries. Hits are candidates, not proof of valid or recoverable files.
- **FAT32 root directory:** follows the root cluster chain read-only and lists bounded 8.3 directory-entry metadata with source offsets, cluster-cycle detection, and strict traversal limits. No file contents are extracted.
- **NTFS MFT extent resolution and bounded enumeration:** validates update-sequence fixups, parses resident ATTRIBUTE_LIST entries, resolves matching `$MFT::$DATA` extension records when their record slots are reachable through already verified mappings, checks record sequence/base references and attribute identity, merges contiguous VCN runs, rejects physical overlap, and enumerates the expanded stream. Unresolved references are reported rather than assumed valid.
- **NTFS `$I30` directory indexes:** parses resident `$INDEX_ROOT`, follows B-tree child VCNs through `$INDEX_ALLOCATION` only when the corresponding `$BITMAP` bit marks a buffer allocated, validates `INDX` signatures and USA fixups, and cross-checks index parent references, MFT record numbers, sequence numbers, in-use state, and matching `$FILE_NAME` metadata. It builds bounded verified paths from NTFS root record #5; unverified references and damaged buffers remain warnings, not trusted tree links.
- **Android:** uses the Storage Access Framework and positional reads when the selected provider exposes a seekable file descriptor. The imported evidence SHA-256 is checked before and after image analysis. NTFS directory summaries, verified paths, unresolved links, and per-index warnings are displayed in the Forensics Lab.
- **Desktop:** provides MBR/GPT/Hex/signature, MFT-stream, and NTFS directory-index analysis through the `forensics-desktop` command-line application and checks the source hash before and after analysis.

Desktop commands after building:

```bash
# Analyze a disk image (default logical sector size: 512 bytes)
./gradlew :forensics-desktop:run --args="analyze /absolute/path/to/evidence.img"

# Analyze an image using 4096-byte sectors
./gradlew :forensics-desktop:run --args="analyze /absolute/path/to/evidence.img 4096"

# View 256 bytes starting at byte offset 1048576
./gradlew :forensics-desktop:run --args="hex /absolute/path/to/evidence.img 1048576 256"

# Analyze the first NTFS MFT record (volume offset and partition length are in bytes)
./gradlew :forensics-desktop:run --args="ntfs-mft /absolute/path/to/evidence.img 1048576 10737418240"

# Enumerate up to 512 MFT slots and resolve accessible resident ATTRIBUTE_LIST DATA extents
./gradlew :forensics-desktop:run --args="ntfs-mft-stream /absolute/path/to/evidence.img 1048576 10737418240 512"

# Analyze NTFS $I30 directory indexes and build verified paths
./gradlew :forensics-desktop:run --args="ntfs-directory-index /absolute/path/to/evidence.img 1048576 10737418240 512"

# Verify evidence SHA-256
./gradlew :forensics-desktop:run --args="verify /absolute/path/to/evidence.img"
```

### Current forensic scope and limitations

This release does **not** decompress or parse E01/EVF containers, traverse MBR extended-partition EBR chains, recursively traverse FAT32 subdirectories, reconstruct FAT32 long filenames, parse non-resident ATTRIBUTE_LIST values, resolve extension records that are themselves located outside the already verified MFT mapping, enumerate the complete MFT without configured limits, parse all NTFS attribute types semantically, parse ext/APFS structures, recover deleted files, extract file contents, create a bit-for-bit acquisition image, or acquire Android devices physically. MFT reconstruction remains partial whenever any required extension reference is unresolved.

NTFS directory-index analysis is also bounded: this stage supports resident base-record `$INDEX_ROOT` and the base-record `$INDEX_ALLOCATION` / `$BITMAP` values that can be read through their current mapping pairs. It does not resolve directory attributes stored in extension records or non-resident `$ATTRIBUTE_LIST` values. Index buffers are followed only through child VCNs referenced by parsed nodes and marked allocated in `$BITMAP`; the complete NTFS collation/order semantics are not revalidated. A full rooted tree requires MFT record #5 and the relevant records to be present in the bounded MFT enumeration. Entries that cannot be cross-validated remain unresolved and are excluded from verified paths. The parser does not replay `$LogFile` or infer deleted-file recoverability from index remnants.

Some cloud/document providers do not expose seekable file descriptors; Android analysis rejects those sources rather than silently copying a potentially multi-gigabyte image into memory. No original evidence bytes are written by the analysis engine.

See `DEVELOPMENT_STAGE_02.md` through `DEVELOPMENT_STAGE_09.md` for exact implementation and validation status.

## Stage 04 — Filesystem boot-sector metadata

- Added read-only FAT32 and NTFS boot-sector parsing in `forensics-core`.
- FAT32: validates BPB geometry and reports reserved sectors, FAT count/size, root cluster, and volume label.
- NTFS: validates volume geometry and reports serial, MFT/MFTMirr cluster locations, file-record/index-buffer sizes, and checks the calculated first MFT record for the `FILE` marker.
- Desktop CLI: `filesystem <image-file> <volume-offset-bytes> <partition-length-bytes>`.
- Validation: 19/19 core test methods passed using a local Kotlin/JUnit-compatible runner; Desktop CLI FAT32 smoke test passed. Official Gradle tasks and Android APK build remain unverified in this environment.
- Android image analysis now attempts FAT32/NTFS boot-sector parsing for MBR/GPT partition types 0x0B, 0x0C, and 0x07. Unsupported filesystems are reported as per-partition analysis errors; no filesystem is mounted or modified.
- This stage does not parse FAT directory chains, NTFS MFT attributes, recover deleted files, or carve files. A valid boot-sector parse is not proof that the filesystem is internally consistent.


## Stage 05 — FAT32 root-directory analysis

- Added bounded, read-only FAT32 root-directory listing using the first FAT table.
- Reports short 8.3 names, entry attributes, first cluster, logical size, and the source-image offset of each directory entry.
- Detects cycles and invalid/free/bad/reserved cluster-chain references; enforces cluster and entry limits.
- Android UI displays up to 100 root entries per candidate FAT32 partition.
- Desktop CLI: `fat32-root <image-file> <volume-offset-bytes> <partition-length-bytes> [max-clusters] [max-entries]`.
- Validation: 22/22 core test methods passed with a local Kotlin/JUnit-compatible runner; desktop synthetic-image smoke test passed and source SHA-256 remained stable. Official Gradle tasks and Android APK build remain unverified.
- Not implemented: recursive subdirectories, long filename reconstruction, file extraction, deleted-file recovery, NTFS MFT parsing, or file carving.

See `DEVELOPMENT_STAGE_05.md` for validation details and limitations.


## Stage 06 — NTFS first MFT record and attribute metadata

- Added `NtfsMftAnalyzer` to read the first MFT record from the boot-sector MFT LCN without mounting or modifying the image.
- Validates the `FILE` signature, record geometry, Update Sequence Array (USA) count and sector trailers, attribute boundaries, the `0xFFFFFFFF` attribute terminator, and record-size fields.
- Parses resident and non-resident attribute headers; decodes UTF-16 `FILE_NAME` values and non-resident `DATA` mapping pairs, including sparse runs.
- Verifies decoded physical runs remain within the declared NTFS volume and enforces limits on record size, attributes, names, and mapping-pair count.
- Android Forensics Lab displays first-record metadata, attributes, names, and a bounded list of data runs for NTFS volumes.
- Desktop CLI: `ntfs-mft <image-file> <volume-offset-bytes> <partition-length-bytes>`. It hashes the source before and after analysis.
- Validation: all 31 core test methods passed using local Kotlin compilation and a lightweight JUnit-compatible runner; the Desktop NTFS MFT smoke test parsed a synthetic `$MFT` record and reported `Source SHA-256 stable: YES`. Official Gradle/JUnit tasks and Android APK compilation were not verified.
- Explicit limits: only the first MFT record is parsed. The analyzer does not enumerate file records, resolve every fragmented `$MFT` extent, interpret all attribute payloads, read file content, reconstruct directories, or recover deleted entries.

See `DEVELOPMENT_STAGE_06.md` for validation details and limitations.


## Stage 07 — Bounded NTFS MFT stream enumeration

- Added `NtfsMftStreamAnalyzer` for read-only enumeration of MFT record slots addressable through the unnamed `$MFT::$DATA` mapping pairs present in base record 0.
- Reconstructs bounded virtual-stream reads across physical non-contiguous LCN runs, checks VCN continuity and volume/image bounds, and rejects sparse runs in the MFT stream.
- Applies USA fixups to temporary record copies and validates record/attribute boundaries before extracting resident `FILE_NAME` metadata (name, namespace, parent record number and real size).
- Inventories resident `ATTRIBUTE_LIST` entries, including extension record references, but does not resolve those records or merge their extents. Non-resident `ATTRIBUTE_LIST` values remain unsupported.
- Enumeration is capped at 512 records by default, 4096 by caller maximum, and 64 MiB of record bytes. Android displays up to 100 parsed records; Desktop command: `ntfs-mft-stream <image-file> <volume-offset-bytes> <partition-length-bytes> [max-records]`.
- Validation: 37/37 core test methods passed using local Kotlin compilation and a lightweight JUnit-compatible runner. Core and Desktop production sources compiled. A synthetic Desktop image test parsed record 0 and `alpha.txt`, inventoried an extension reference, and confirmed `Source SHA-256 stable: YES`.
- Official Gradle/JUnit tasks, Android/Compose compilation, and APK build remain unverified.

See `DEVELOPMENT_STAGE_07.md` for exact validation details and scope limits.


## Stage 08 — NTFS `$MFT::$DATA` extension resolution

- Resolves matching resident `$ATTRIBUTE_LIST` entries for the unnamed `$MFT::$DATA` attribute, verifying record number, sequence number, base-record reference, attribute ID/name, `LowestVCN`, USA fixups, and mapping-pairs boundaries.
- Supports chained resolution when a newly validated extent makes a later extension-record slot addressable. Extents are merged only when VCN ranges are contiguous and the physical LCN ranges do not overlap.
- Reports each extension reference as `RESOLVED`, `UNRESOLVED`, or `DUPLICATE`, together with a stream-completeness indicator. It does not treat an unresolved reference as a valid extent.
- Applies limits of 256 extension references and 4096 merged mapping pairs; existing MFT enumeration limits remain in force.
- Android UI and Desktop CLI show extension resolution state and the expanded MFT runlist. Desktop command remains `ntfs-mft-stream <image-file> <volume-offset-bytes> <partition-length-bytes> [max-records]`.
- Validation: 44/44 core test methods passed using local Kotlin compilation and a lightweight JUnit-compatible runner; core and Desktop production sources compiled. Desktop synthetic-image smoke test resolved a `$MFT` extension, expanded 16 KiB to 32 KiB, enumerated a file in the extension range, and confirmed stable SHA-256.
- Official Gradle/JUnit tasks, Android/Compose compilation, and APK build remain unverified. Non-resident ATTRIBUTE_LIST values and extension records outside already mapped stream ranges remain unsupported.

See `DEVELOPMENT_STAGE_08.md` for complete validation details and limitations.


## Stage 09 — NTFS `$I30` directory-index analysis

- Added a bounded, read-only `$I30` analyzer covering resident `$INDEX_ROOT`, base-record `$INDEX_ALLOCATION`, and resident/non-resident `$BITMAP` values.
- Parses index nodes and `INDX` buffers, checks B-tree child VCNs, verifies each allocation buffer is marked allocated, applies USA fixups to an in-memory copy, and contains a malformed-buffer failure as a per-directory warning instead of discarding all other directory results.
- Cross-validates each index entry's parent MFT reference and sequence against the current directory, then checks the target MFT slot's record number, sequence, in-use state, and matching `$FILE_NAME` parent/name/namespace before marking the link `VERIFIED`.
- Builds bounded paths from NTFS root MFT record #5 using only verified links; malformed directory records whose header record number does not match their MFT slot are not traversed. Unresolved links and warnings remain separately visible.
- Limits include the existing bounded MFT scan, up to 512 index buffers per directory, 4096 buffers globally, 64 MiB of total index-buffer reads, a 1 MiB bitmap-read cap, 8192 entries per index node, tree depth 64, and 10,000 tree items.
- Android Forensics Lab displays directory summaries, verified paths, unresolved references, and warnings. Desktop command: `ntfs-directory-index <image-file> <volume-offset-bytes> <partition-length-bytes> [max-mft-records]`.
- Validation: all **54 core test methods passed** using local Kotlin compilation and a lightweight JUnit-compatible runner. Core and Desktop production sources compiled. The Desktop synthetic-image smoke test read one allocated `INDX` buffer, verified one `hello.txt` link (MFT 6/6), built `/hello.txt` below `/`, and reported `Source SHA-256 stable: YES`.
- Android/Compose compilation, official Gradle/JUnit tasks, and APK build remain unverified in this environment. GitHub Actions has not been run from a pushed commit.
- Explicit limits: non-resident `$ATTRIBUTE_LIST` values and directory attribute extensions in MFT extension records are not resolved; the B-tree collation/order is not comprehensively validated; indexes outside enumerated MFT/mapped streams remain unresolved; no `$LogFile` replay, file-content extraction, deleted-file recovery, or physical acquisition is performed.

See `DEVELOPMENT_STAGE_09.md` for complete validation details and limitations.

## NTFS metadata timeline (Stage 10)

The read-only `ntfs-timeline` command correlates resident `$STANDARD_INFORMATION` and `$FILE_NAME` timestamps from bounded MFT records. It retains both timestamp sources, identifies disagreements, and reports partial MFT coverage and truncation. Timestamps are metadata observations, not proof of user activity.

```bash
netshield-forensics ntfs-timeline <image-file> <volume-offset-bytes> <partition-length-bytes> [max-mft-records]
```


### Stage 13 — forensic report export

Export an NTFS metadata timeline as both HTML and JSON (create the output directory first):

```bash
./gradlew :forensics-desktop:run --args='ntfs-timeline-report evidence.img 1048576 10737418240 CASE-001 ./reports/case-001 512'
```

The command writes `case-001.html` and `case-001.json`, includes the measured SHA-256 and analysis coverage, and refuses to export if the source hash changes during analysis. See `DEVELOPMENT_STAGE_13.md` for scope and limitations.

### Stage 14 — case custody ledger (final pre-build stage)

The shared `forensics-core` module now provides a local append-only custody ledger with UTC timestamps, operator-entered case/evidence identifiers, action, actor, holder transitions, purpose and notes. Each event is SHA-256 chained to the previous event. The Desktop CLI exposes:

```bash
./gradlew :forensics-desktop:run --args='custody-add ./cases/case-001.ledger CASE-001 EVIDENCE-001 COLLECTED "Examiner A" "" "Examiner A" "Initial acquisition" "Seal intact"'
./gradlew :forensics-desktop:run --args='custody-verify ./cases/case-001.ledger'
./gradlew :forensics-desktop:run --args='custody-export ./cases/case-001.ledger ./cases/case-001-custody.json'
```

Only enter custody facts actually observed and verified by the operator. The hash chain is tamper-evident, not tamper-proof: an attacker able to rewrite the ledger and all hashes can recreate it. It is not a digital signature, trusted timestamp, legal certification, or substitute for controlled evidence storage and documented procedures. The core API is shared; a dedicated Android Compose case-management screen is not included in this stage.


## Stage 14 GitHub CI

The GitHub Actions workflow builds and tests the shared forensic core, compiles the Desktop module, runs Android unit tests, and creates Debug plus R8-minified CI test-signed Release APKs. The Release APK uses a disposable CI key and is not a store release. Download `NetShield-Stage14-APKs` from the Actions run. Never commit a production keystore or upload password.

# NetShield Digital Forensics Lab — Stage 09

## NTFS `$I30` directory-index analysis and verified path tree

Stage 09 adds bounded, read-only analysis of NTFS directory indexes. It builds directory paths only from links that pass a series of independent checks against the corresponding MFT records. It does not open file data streams, extract file content, or attempt deleted-file recovery.

## Implemented

- Added `NtfsDirectoryIndexAnalyzer` to the shared `forensics-core` module. It reuses the existing bounded MFT stream analyzer and reads records through the verified `$MFT::$DATA` mappings.
- Parses the resident `$INDEX_ROOT` attribute named `$I30`, validates that it indexes `$FILE_NAME` keys with the filename collation rule, and checks the index-node header, entry boundaries, aligned entry sizes, end marker, and child-node flags.
- Follows child VCNs into the base record's `$INDEX_ALLOCATION` attribute only when `$INDEX_ROOT` declares subnodes and a corresponding `$BITMAP` bit marks the allocation buffer as allocated.
- Supports resident and non-resident `$BITMAP` values, and non-resident `$INDEX_ALLOCATION` mapping pairs present in the base MFT record.
- Reads each `INDX` buffer within the declared allocation-stream size and NTFS-volume/image bounds. It checks the `INDX` signature and VCN, applies Update Sequence Array fixups to an in-memory copy, and parses the index node.
- Contains individual malformed/unreadable index-buffer errors as directory warnings, so a damaged child node does not discard results already obtained from other directory nodes.
- Cross-checks each index key's parent MFT record/sequence against the directory being analyzed. It then checks the target record number in its FILE header, sequence number, in-use flag, and a matching `$FILE_NAME` value (name, namespace, parent record, and parent sequence) before setting the link status to `VERIFIED`.
- Refuses to traverse a directory record when the record number in its FILE header does not match its MFT slot. It builds bounded paths from conventional NTFS root MFT record #5 and includes only verified links.
- Reports unresolved references and per-directory/global warnings separately from verified tree items. A record outside the configured MFT enumeration is not treated as verified.

## Limits

- MFT enumeration remains bounded by the existing 512-record default, 4096-record maximum, and byte limits.
- Index traversal is limited to 512 buffers per directory and 4096 buffers globally, with a 64 MiB total index-buffer read cap. Bitmap reads are limited to 1 MiB; an index node may contain at most 8192 entries. Tree output is limited to depth 64 and 10,000 items.
- Only base-record directory attributes are handled in this stage. Directory `$INDEX_ROOT`, `$INDEX_ALLOCATION`, or `$BITMAP` attributes located in extension records are not resolved. Non-resident `$ATTRIBUTE_LIST` values are not parsed.
- The complete NTFS B-tree collation and ordering rules are not revalidated. The analyzer follows the child VCNs exposed by parsed nodes and does not replay `$LogFile`.
- A root-based tree requires MFT record #5 to be present, in use, marked as a directory, and consistent with its FILE-header record number. Incomplete MFT mappings or configured enumeration limits can leave links unresolved.
- The output describes metadata relationships only. It does not prove that file content is intact or recoverable, and it does not perform file-content extraction, deleted-file recovery, or physical acquisition.

## Integration

### Desktop

Added the command:

```bash
./gradlew :forensics-desktop:run --args="ntfs-directory-index /absolute/path/to/evidence.img <volume-offset-bytes> <partition-length-bytes> [max-mft-records]"
```

The command prints MFT/directory counts, root and allocation index counts, visited buffer counts, verified and unresolved links, per-directory warnings, verified paths, and a before/after SHA-256 stability check.

### Android

The Forensics Lab now displays the directory-index summaries, counts of verified/unresolved links, verified tree paths, and bounded warnings per NTFS partition. Evidence hashing is checked again after the additional analysis.

## Validation

- All shared `forensics-core` production Kotlin sources compiled with the locally available Kotlin/JVM compiler.
- All `forensics-desktop` production Kotlin sources compiled against the updated core.
- **54/54 core test methods passed** using local Kotlin compilation and a lightweight JUnit-compatible runner. This is not the official Gradle/JUnit task.
- Stage 09 tests cover resident `$INDEX_ROOT` path creation, target sequence mismatch, MFT enumeration limits, traversal of an allocated `INDX` buffer, bitmap rejection, wrong parent reference, target FILE-header record-number mismatch, directory FILE-header mismatch, corruption in an `INDX` USA trailer, and unsupported root-index type.
- A Desktop smoke test against a synthetic NTFS image read one allocated `INDX` buffer, verified one `hello.txt` directory link (MFT record 6/sequence 6), built `/hello.txt` below `/`, and reported `Source SHA-256 stable: YES`.
- The Android/Compose source integration is present, but Android compilation and APK assembly were not verified in this environment. Official Gradle tasks were not verified, and no GitHub Actions run or remote push was performed.

## Evidence handling

All reads use `RandomAccessEvidence.readAt`. USA fixups modify only temporary byte arrays. The Desktop CLI hashes the evidence before and after analysis and fails if the hash changes. The analyzer never writes to the evidence image and never reads file content streams.

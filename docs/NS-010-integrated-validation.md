# NS-010 — Integrated beta validation

This is a candidate for controlled device testing, not a certified forensic product. Keep the PR draft and main unchanged until manual results are reviewed.

## Automated gate
- All existing Gradle unit/Room/Robolectric tests and dependency recovery policy tests must pass.
- ZIP inspector now bounds each entry and aggregate decompression; counts directory headers; aborts without draining incomplete entries; allows the exact 500-file and byte limits plus a separate bounded manifest; compares size and digest; rejects duplicate/aliased paths and invalid manifest records. Extraction is bounded even when scanning preceding entries. The UI distinguishes per-file integrity and overall scan status. Streaming ZIP inspection is not central-directory/signature validation.
- CI publishes XML/HTML tests, the debug APK, its SHA-256 and synthetic fixtures. Real EXT4/F2FS images are generated only if formatters are already installed; fixture-status.txt documents omissions. No real image is claimed tested until opened in the app.

## Phone test plan (synthetic data only)
1. Record phone model, Android version, app build/commit, storage free, APK checksum; install the debug APK without clearing any existing data. Use a test phone if signing differs; never uninstall evidence-bearing installs.
2. Create LAB-TEST-001 case; verify Arabic UI and case creation. Use logical-source fixtures to test legacy ZIP and V2; compare source sizes/hashes with SHA256SUMS.txt, including empty file and manifest name collision.
3. Import valid.zip (one matching file) and tampered.zip (one mismatch); ensure the overall status is not successful for the latter.
4. V2 library: verify, export to a new internal folder, compare exported manifest and all file hashes; register session with a test case; verify evidence and custody chain; reject duplicate registration. Verify exported copies using an independent tool.
5. USB lab only: use an expendable owned/authorized medium <=8 GiB, not actual evidence; use physical write blocker for evidence-sensitive tests. Deny permission, reconnect, grant, inspect compatibility; test a supported BOT device. Compare image length and SHA-256 independently with a trusted reference image of the unchanged lab medium. Confirm cancellation/detach leaves no verified completed session. Test export, parts ordering and reassembly SHA-256. If device busy, UAS or GET_MAX_LUN unsupported, record limitation; no force-detach.
6. Analyze reference EXT4/F2FS images when provided, check labels and geometry against formatter/reference tools. Test existing FAT/exFAT/NTFS on known fixtures. No deleted-file recovery on EXT/F2FS is expected.
7. Export case reports and custody JSON; check Arabic rendering, page layout, case code, evidence manifest digest and event order. Test insufficient space, cancellation, app restart and permission denial. No automatic transfer or background acquisition expected.
8. Record PASS / FAIL / NOT TESTED for each, screenshots or non-sensitive error text, and actual vs expected hashes. Do not use real evidence or merge until critical failures are resolved.

## Known limitations and remaining work
USB capture is experimental, single LUN, conservative BOT, 8 GiB cap; no sector recovery, checkpoint/resume, background service, source re-read or verified hardware write protection. Segmentation is export-only. V2 has bounded selection and no source snapshot guarantee. EXT/F2FS are metadata probes only, no CRC/fsck, decryption or recovery. Hash chains are not digital signatures; export events are manual. Original Termux workflow is unchanged and not part of the validated native workflow. General-purpose disk analyzers and old report formats have not undergone a comprehensive independent audit. No hardware testing is performed by CI. Use a controlled lab, not case evidence.

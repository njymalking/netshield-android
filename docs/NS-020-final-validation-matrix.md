# Release candidate validation matrix
Controlled beta only; main remains unchanged.

| Capability | Automated gate | Remaining field validation |
| --- | --- | --- |
| Cases, evidence, custody | Unit and Android emulator tests | Existing case retention on signed update |
| PDF/DOCX | XML structure and PDF body ink | Arabic rendering and pagination in installed viewers |
| MTP and USB | Policy and bounded protocol tests | Authorized test medium, physical blocker, disconnect |
| USB ranges | Geometry, nonzero LBA, independent verification | Compare known source range and exported SHA-256 |
| ext4 | Real mke2fs fixture; synthetic deleted candidates | Bounded recovery on expendable images |
| F2FS | Required mkfs.f2fs checkpoint/NAT/SIT test; synthetic candidate-to-ZIP test | Real extracted regular files, modern features |
| ADB desktop | Mock command and source-digest tests | Already authorized USB test device |
| External ZIP import | Original-byte export and inner digest validation | Import desktop ADB ZIP and register exported ZIP |
| Signing | Pinned certificate, package, non-debuggable beta | Install update without clearing data |

Native phone-to-phone ADB and phone internal raw flash acquisition are NOT implemented. F2FS candidate extraction is restricted to legacy dense direct pointers in closed segments, supported checkpoint flags, allocated inode and data blocks, exact inode block accounting, and matching metadata. Source authenticity, original names and paths are not established. No recovery guarantee or certified forensic validation.

Before signing: all CI jobs green, verify branch commit, retain existing key and application ID. Use workflow_dispatch with sign_beta and parallel package mode to update the existing beta. Verify APK SHA-256 and certificate fingerprint. Never uninstall existing evidence-bearing app to solve signing mismatch. Record PASS / FAIL / NOT TESTED on physical phone. CI fixture generation fails if either filesystem formatter is unavailable or fails. No bypass of failed tests.

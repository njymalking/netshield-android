# Permanent beta signing and preserving installed data

Two observed builds (51218511323 and 51224117768) each generated a new debug keystore. The root debug keystore is not tracked, and the previous workflow did not archive it. APK signatures cannot be turned back into a private signing key. If the original key cannot be recovered from a secure backup, a different key cannot update the already-installed package. Do not uninstall or clear data.

## One-time setup by the repository owner

Keep the key outside the repository and back it up securely. If the exact previously used private key is available, reuse it and its alias/passwords. Otherwise generate a new dedicated beta key on a trusted device with a JDK:
```sh
umask 077
mkdir -p "$HOME/netshield-signing"
keytool -genkeypair -keystore "$HOME/netshield-signing/netshield-beta.p12" -storetype PKCS12 -alias netshield-beta -keyalg RSA -keysize 3072 -validity 10000 -dname "CN=NetShield Beta"
keytool -list -v -keystore "$HOME/netshield-signing/netshield-beta.p12" -alias netshield-beta
```
Use a strong password; for PKCS12 key and store password are the same. Never send passwords or keystore in chat, commit it, or upload it as an artifact. Save a secure independent backup. Base64 is NOT encryption.

In repository Settings -> Environments create `netshield-beta-signing`. Restrict deployment branches to `feature/forensic-validation` (and later main only after review). Add environment secrets:
- NETSHIELD_KEYSTORE_B64: base64 -w0 of the private keystore, stored directly as secret (do not paste in chat or public text).
- NETSHIELD_STORE_PASSWORD
- NETSHIELD_KEY_PASSWORD
- NETSHIELD_KEY_ALIAS (netshield-beta if generated above)
Add environment variable NETSHIELD_CERT_SHA256 with the certificate SHA256 fingerprint from keytool, with or without colons. Never automatically replace this fingerprint or key. If using authenticated GitHub CLI, `base64 -w0 "$HOME/netshield-signing/netshield-beta.p12" | gh secret set NETSHIELD_KEYSTORE_B64 --env netshield-beta-signing --repo njymalking/netshield-android` avoids displaying encoded key. Set the other secrets using GitHub's UI or prompted gh commands. Restrict access to this environment and review workflow changes before dispatch.

## Build and install

Actions -> Build Android APK -> Run workflow -> select feature/forensic-validation -> sign_beta true -> package_mode parallel (default when old key unavailable). This installs a separate package com.aistudio.netshield.kqzrmx.beta with label درع الشبكة - Beta and its own private database. Existing original app and data stay untouched; no automatic migration. If the original key is recovered and independently verified to match the installed APK, choose original instead. Original package remains unchanged for normal CI and AI Studio. Signed manual builds use a monotonic workflow run number + 1 as versionCode. Keep choosing the same package mode and same permanent certificate for future updates.

The build job runs existing tests and builds with a disposable debug key. Normal PR runs publish test reports and fixtures but no installable APK; manual signing runs upload a clearly marked temporary input. Separate signing job has no repository checkout or Gradle execution; receives secrets only there, signs the input via apksigner, verifies exactly one signer against the pinned digest, checks application ID/versionCode, and publishes only NetShield-signed-beta with APK-SHA256.txt, APK-CERTIFICATE.txt and BUILD-IDENTITY.txt. Missing secrets, invalid key or mismatched fingerprint fail closed. No automatic key regeneration for distribution.

Existing data is app-private; export test sessions and case reports from old app before any migration. Exported artifacts are not a complete database backup. Do not enable Android cloud backup casually for sensitive evidence. No DB schema change, backup/restore mechanism or automatic migration is included. Beta remains debug/test-only, not production. Actual signed build and on-device two-update test require owner-provisioned key and environment.

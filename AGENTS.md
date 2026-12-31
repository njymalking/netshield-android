# NetShield development instructions

- Native Android (Kotlin, Jetpack Compose, Room). Preserve Arabic/RTL UI, existing functionality, signing configuration and database compatibility.
- Work on scoped branches and open pull requests; do not merge automatically.
- Use only synthetic fixtures and authorized devices/media. Never bypass Android access controls or add privileged extraction to the logical acquisition flow.
- Treat source evidence as read-only. Detect destination overlap where possible; never claim provider aliases or OS writes are universally prevented.
- SHA-256 must describe successfully stored bytes. Distinguish complete acquisition from verified output integrity; make skips, read failures and incomplete outputs explicit.
- Preserve manifest compatibility and document schema changes. Do not present an incomplete archive as a complete image.
- Document any staging writes, known limitations, test results and unverified behavior.
- Run `./gradlew :app:testDebugUnitTest --no-daemon` and `./gradlew :app:assembleDebug --no-daemon` before declaring success. Do not skip tests or weaken validation to make CI pass.

- Logical acquisition currently retains the 64 MiB per-file / 256 MiB total caps, stages one bounded file in app cache and deletes it best-effort. Never describe this as zero-footprint. Failed SAF writes may leave a partial destination; do not register it as a successful result.

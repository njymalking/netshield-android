# NS-002 — Acquisition core (experimental)

This phase adds a platform-independent contract and synchronous verified copy manager for authorized files and synthetic fixtures. It deliberately does not implement physical acquisition or device access. NS-001 remains the active Android logical acquisition flow.

## Invariants

- Authorization must be provided by the calling layer, with a non-empty session and distinct resource identities. String identity is a preflight guard only, not proof of physical separation.
- The destination adapter must exclusively create a new output. It must not overwrite existing files or the source.
- Copy is bounded by the known source size and caller limit. A short or unexpectedly long input fails. The engine uses fixed memory and Long byte counters.
- SHA-256 is computed after successful writes; output is closed and independently read back. Only equal lengths and hashes can produce COMPLETED_VERIFIED.
- Failed and cancelled results retain only confirmed counts. A failed destination may contain partial data; never register it as complete. Counts are not physical sector error maps.
- Cancellation is cooperative; the caller must integrate lifecycle handling, and blocked I/O may not cancel promptly.
- Manifest is an in-memory data model, not a persistent signed record. No resume, Android service, SAF adapter, USB transport, database migration or UI wiring yet.

## Validation

Eight synthetic JVM tests cover known hash, progress, missing authorization, same identity, size limits, short/long streams, write/close failures, corrupted readback, cancellation, and empty files. Run the existing CI unit-test and APK build workflow. Hardware testing remains required after integration.

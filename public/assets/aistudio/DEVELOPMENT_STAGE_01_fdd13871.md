# NetShield – Development Stage 01

## Scope and authorization hardening

- Scope enforcement is now fail-closed and cannot be disabled from the UI.
- A new installation starts with an empty allowlist; no public host is pre-authorized.
- Authorization uses exact host matching (no wildcard or suffix matching).
- Target input validation rejects malformed IP literals, URL paths, credentials, query strings, fragments, and invalid ports.
- The Scope screen now explains that the guard is always active.
- Added Robolectric regression tests for default-deny behavior, exact-match authorization, malformed targets, and normalization.

## Compatibility note

The guard now uses the `netshield_scope` preferences namespace. This intentionally prevents the old ReconLab-named preferences and their pre-populated example targets from being treated as explicit authorization in NetShield. Users must add each lab target again.

## Validation

- Source-level references were checked after removing the UI toggle callback.
- Automated Gradle tests could not be executed in this environment: the Gradle 9.3.1 distribution is not cached and network access to `services.gradle.org` is unavailable.
- No APK build is claimed. Run `./gradlew testDebugUnitTest assembleDebug` in an Android/Gradle environment with the required SDK and dependencies available.

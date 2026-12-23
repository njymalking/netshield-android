#!/usr/bin/env bash
set -euo pipefail
if [[ $# -eq 0 ]]; then echo "Usage: run-gradle.sh TASK" >&2; exit 2; fi
log="$(mktemp)"
trap 'rm -f "$log"' EXIT
common=(--no-daemon --no-configuration-cache --console=plain --max-workers=2)
mirror=(-PnetshieldCentralMirror=true)
run_gradle() {
  local -a statuses
  if ./gradlew "${common[@]}" "$@" 2>&1 | tee "$log"; then
    return 0
  else
    statuses=("${PIPESTATUS[@]}")
    if (( statuses[1] != 0 )); then return "${statuses[1]}"; fi
    return "${statuses[0]}"
  fi
}
cache_miss() {
  grep -Eiq 'No cached (version|resource|artifact|module|metadata).*offline mode|not available for offline mode|not available in offline mode' "$log"
}
rate_limited() {
  grep -Eiq "$1" "$log" && grep -Eiq 'status code 429|429 Too Many Requests|HTTP[^[:alnum:]]*429' "$log"
}
# Do not retry a compiler or genuine test failure as a dependency failure.
real_failure() {
  grep -Eiq '^e: .*\.kt:|Compilation error|[1-9][0-9]* tests completed, [1-9][0-9]* failed|There were failing tests' "$log"
}
# First use the existing Central cache, then normal online resolution.
if run_gradle --offline "$@"; then exit 0; else rc=$?; fi
if real_failure || ! cache_miss; then exit "$rc"; fi
echo "::notice::Some dependencies are missing from the offline cache; resolving online."
if run_gradle "$@"; then exit 0; else rc=$?; fi
if real_failure || ! rate_limited 'repo\.maven\.apache\.org|repo1\.maven\.org'; then exit "$rc"; fi

# A confirmed Central 429 permits a separate attempt at Google's fixed HTTPS mirror.
# No dynamic repository URL, dependency refresh, version substitution or test skipping.
echo "::warning::Maven Central rate limited; switching to Google's hosted Maven Central mirror."
if run_gradle "${mirror[@]}" "$@"; then exit 0; else rc=$?; fi
if real_failure || ! rate_limited 'maven-central\.storage-download\.googleapis\.com'; then exit "$rc"; fi
echo "::warning::The mirror also rate limited; one delayed retry."
sleep 120
if run_gradle "${mirror[@]}" "$@"; then exit 0; else rc=$?; fi
exit "$rc"

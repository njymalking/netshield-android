#!/usr/bin/env bash
set -euo pipefail
if [[ $# -eq 0 ]]; then echo "Usage: run-gradle.sh TASK" >&2; exit 2; fi
log="$(mktemp)"
trap 'rm -f "$log"' EXIT
common=(--no-daemon --no-configuration-cache --console=plain --max-workers=2)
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
# Use restored dependencies first. A genuine test/compiler failure is never retried.
if run_gradle --offline "$@"; then exit 0; else rc=$?; fi
if ! grep -Eiq 'No cached (version|resource|artifact|module|metadata).*offline mode|not available for offline mode|not available in offline mode' "$log"; then
  exit "$rc"
fi
echo "::notice::Some dependencies are missing from the offline cache; resolving online."
if run_gradle "$@"; then exit 0; else rc=$?; fi
# One delayed retry only for a confirmed Central HTTP 429. Do not refresh caches or change repositories.
if grep -Eiq 'repo\.maven\.apache\.org|repo1\.maven\.org' "$log" && grep -Eiq 'status code 429|429 Too Many Requests|HTTP[^[:alnum:]]*429' "$log"; then
  echo "::warning::Maven Central rate-limited dependency resolution; one delayed retry."
  sleep 120
  if run_gradle "$@"; then exit 0; else rc=$?; fi
fi
exit "$rc"

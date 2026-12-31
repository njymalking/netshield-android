#!/usr/bin/env bash
set -euo pipefail
runner="$(cd "$(dirname "$0")" && pwd)/run-gradle.sh"
tmp="$(mktemp -d)"
trap 'rm -rf "$tmp"' EXIT
cd "$tmp"
mkdir bin
cat > bin/sleep <<'EOF'
#!/usr/bin/env bash
echo "$*" >> sleeps
EOF
chmod +x bin/sleep
export PATH="$tmp/bin:$PATH"
cat > gradlew <<'EOF'
#!/usr/bin/env bash
set -eu
printf "%s\n" "$*" >> calls
n=$(wc -l < calls)
[[ "$*" == *--no-configuration-cache* ]] || exit 91
case "$SCENARIO:$n" in
  offline_ok:1) exit 0 ;;
  real_failure:1) echo "Test failed"; exit 7 ;;
  cold:1|limited:1|persistent:1|online_failure:1|mirror_failure:1|mirror_limited:1|mixed_failure:1)
    echo "No cached version of junit available for offline mode."; exit 1 ;;
  plugin_cold:1|plugin_mirror:1|plugin_mirror:2|plugin_missing:1|plugin_missing:2|plugin_missing:3|plugin_mixed:1)
    echo "Plugin [id: 'test.plugin', version: '1.0'] was not found in any of the following sources:"
    echo "- Plugin Repositories (could not resolve plugin artifact 'test.plugin:test.plugin.gradle.plugin:1.0')"
    exit 1 ;;
  plugin_mixed:2)
    echo "Plugin [id: 'test.plugin', version: '1.0'] was not found in any of the following sources:"
    echo "- Plugin Repositories (could not resolve plugin artifact 'test.plugin:test.plugin.gradle.plugin:1.0')"
    echo "2 tests completed, 1 failed"; exit 9 ;;
  cold:2|limited:3|mirror_limited:4|plugin_cold:2|plugin_mirror:3) exit 0 ;;
  limited:2|persistent:2|mirror_failure:2|mirror_limited:2)
    echo "https://repo.maven.apache.org/maven2/a Received status code 429 from server: Too Many Requests"; exit 1 ;;
  persistent:3|persistent:4|mirror_limited:3)
    echo "https://maven-central.storage-download.googleapis.com/maven2/a Received status code 429"; exit 1 ;;
  online_failure:2|mirror_failure:3) echo "Kotlin compilation failed"; exit 8 ;;
  mixed_failure:2)
    echo "https://repo.maven.apache.org/maven2/a Received status code 429"
    echo "2 tests completed, 1 failed"; exit 9 ;;
  *) exit 92 ;;
esac
EOF
chmod +x gradlew
check() {
  local scenario="$1" expected="$2" attempts="$3" delays="$4" code=0
  : > calls; : > sleeps
  SCENARIO="$scenario" bash "$runner" :app:testDebugUnitTest > output 2>&1 || code=$?
  if [[ "$code" != "$expected" || "$(wc -l < calls)" != "$attempts" || "$(wc -l < sleeps)" != "$delays" ]]; then
    cat output calls sleeps; echo "Failed policy case: $scenario"; exit 1
  fi
  grep -q -- --offline <(head -n 1 calls)
  if (( attempts > 1 )); then ! tail -n +2 calls | grep -q -- --offline || exit 1; fi
  ! head -n 2 calls | grep -q -- -PnetshieldCentralMirror=true || exit 1
  if (( attempts > 2 )); then
    if tail -n +3 calls | grep -vq -- -PnetshieldCentralMirror=true; then exit 1; fi
  fi
  echo "PASS: $scenario"
}
check offline_ok 0 1 0
check real_failure 7 1 0
check cold 0 2 0
check limited 0 3 0
check persistent 1 4 1
check online_failure 8 2 0
check mirror_failure 8 3 0
check mirror_limited 0 4 1
check mixed_failure 9 2 0

check plugin_cold 0 2 0
check plugin_mirror 0 3 0
check plugin_missing 1 3 0
check plugin_mixed 9 2 0

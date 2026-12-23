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
  cold:1|limited:1|persistent:1|online_failure:1) echo "No cached version of junit available for offline mode."; exit 1 ;;
  cold:2|limited:3) exit 0 ;;
  limited:2|persistent:2|persistent:3) echo "https://repo.maven.apache.org/maven2/a Received status code 429 from server: Too Many Requests"; exit 1 ;;
  online_failure:2) echo "Kotlin compilation failed"; exit 8 ;;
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
  echo "PASS: $scenario"
}
check offline_ok 0 1 0
check real_failure 7 1 0
check cold 0 2 0
check limited 0 3 1
check persistent 1 3 1
check online_failure 8 2 0

#!/usr/bin/env bash
set -euo pipefail
script="$(cd "$(dirname "$0")" && pwd)/prepare-robolectric.sh"
tmp="$(mktemp -d)"
trap 'rm -rf "$tmp"' EXIT
export HOME="$tmp/home"
export CALLS="$tmp/calls"
mkdir -p "$HOME" "$tmp/bin"
export PATH="$tmp/bin:$PATH"
cat > "$tmp/bin/curl" <<'EOF'
#!/usr/bin/env bash
set -euo pipefail
out= url=
while (( $# )); do
  case "$1" in
    --output) out="$2"; shift 2 ;;
    https://*) url="$1"; shift ;;
    *) shift ;;
  esac
done
printf '%s\n' "$url" >> "$CALLS"
# Force the mirror path for both SDKs.
[[ "$url" == https://maven-central.storage-download.googleapis.com/* ]] || exit 22
name="${url##*/}"
if [[ "$name" == *.sha512 ]]; then
  printf '%s' "${name%.sha512}" | sha512sum | cut -d ' ' -f 1 > "$out"
else
  printf '%s' "$name" > "$out"
fi
EOF
chmod +x "$tmp/bin/curl"
bash "$script"
base="$HOME/.m2/repository/org/robolectric/android-all-instrumented"
for version in 13-robolectric-9030017-i7 16-robolectric-13921718-i7; do
  for extension in pom jar; do
    path="$base/$version/android-all-instrumented-$version.$extension"
    [[ -s "$path" && -s "$path.sha512" ]]
  done
done
: > "$CALLS"
bash "$script"
[[ ! -s "$CALLS" ]] || { echo "Unexpected download on valid cache hit"; exit 1; }
path="$base/16-robolectric-13921718-i7/android-all-instrumented-16-robolectric-13921718-i7.jar"
printf 'damaged' > "$path"
bash "$script"
[[ "$(cat "$path")" == "${path##*/}" ]]
grep -q '16-robolectric-13921718-i7' "$CALLS"
! grep -q '13-robolectric-9030017-i7' "$CALLS" || exit 1
echo "PASS: both SDKs, mirror fallback, cache reuse and corruption repair"

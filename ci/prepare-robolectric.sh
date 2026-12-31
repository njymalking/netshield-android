#!/usr/bin/env bash
set -euo pipefail
# Robolectric resolves SDK jars independently of Gradle's dependency cache.
verify() {
  local file="$1" checksum="$2" expected actual
  [[ -s "$file" && -s "$checksum" ]] || return 1
  expected="$(awk 'NR==1 {print $1}' "$checksum")"
  [[ "$expected" =~ ^[[:xdigit:]]{128}$ ]] || return 1
  actual="$(sha512sum "$file" | cut -d ' ' -f 1)"
  [[ "${actual,,}" == "${expected,,}" ]]
}

download() {
  local url="$1" output="$2"
  curl --fail --silent --show-error --location --proto '=https' --proto-redir '=https' \
    --connect-timeout 15 --max-time 300 --retry 1 --retry-delay 3 \
    --output "$output" "$url"
}


prepare() (
  local version="$1"
  relative="org/robolectric/android-all-instrumented/$version"
  name="android-all-instrumented-$version"
  target="$HOME/.m2/repository/$relative"
  mkdir -p "$target"
  tmp="$(mktemp -d "$target/.download.XXXXXX")"
  trap 'rm -rf "$tmp"' EXIT

  for extension in pom jar; do
    file="$name.$extension"
    if verify "$target/$file" "$target/$file.sha512"; then
      echo "Verified cached Robolectric $extension"
      continue
    fi
    ok=false
    for repository in https://repo.maven.apache.org/maven2 https://maven-central.storage-download.googleapis.com/maven2; do
      rm -f "$tmp/$file" "$tmp/$file.sha512"
      echo "Resolving Robolectric $extension from $repository"
      if download "$repository/$relative/$file.sha512" "$tmp/$file.sha512" &&
         download "$repository/$relative/$file" "$tmp/$file" &&
         verify "$tmp/$file" "$tmp/$file.sha512"; then
        mv -f "$tmp/$file.sha512" "$target/$file.sha512"
        mv -f "$tmp/$file" "$target/$file"
        ok=true
        break
      fi
      echo "::warning::Robolectric $extension download or checksum validation failed at $repository"
    done
    if [[ "$ok" != true ]]; then
      echo "::error::Unable to obtain verified Robolectric $extension from either Maven Central endpoint"
      exit 1
    fi
  done
  echo "Robolectric $version runtime ready"
)

# Keep all SDKs exercised by the current test suite, without changing test SDK levels.
prepare 13-robolectric-9030017-i7
prepare 16-robolectric-13921718-i7

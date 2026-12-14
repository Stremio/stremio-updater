#!/usr/bin/env bash
set -euo pipefail

ext="$1"
dir="$RUNNER_TEMP/installers"
mkdir -p "$dir"
listing="$(aws s3 ls --no-paginate "s3://stremio-artifacts/$PRODUCT/$TAG/" | tr -d '\r')"
for arch in x64 arm64; do
  names="$(printf '%s\n' "$listing" | sed -nE "s/^[0-9-]{10} [0-9:]{8} +[0-9]+ (.*_${arch}\.${ext})\$/\1/p")"
  if [ "$(printf '%s\n' "$names" | grep -c .)" != 1 ]; then
    echo "expected exactly one *_${arch}.${ext} in $PRODUCT/$TAG, found: ${names:-none}" >&2
    exit 1
  fi
  file="$dir/$names"
  aws s3 cp --only-show-errors "s3://stremio-artifacts/$PRODUCT/$TAG/$names" "$file"
  args=(verify-os --file "$file")
  if [ "$ext" = dmg ]; then
    args+=(--expected-version "${TAG#v}")
  fi
  output="$(./target/release/stremio-update-tool "${args[@]}")"
  echo "$output"
  sha="$(printf '%s\n' "$output" | tr -d '\r' | sed -n 's/^sha256=//p')"
  echo "${arch}_sha256=$sha" >> "$GITHUB_OUTPUT"
done

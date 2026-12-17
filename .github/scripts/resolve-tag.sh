#!/usr/bin/env bash
set -euo pipefail

product="${1:?product is required}"
action="${2:?action is required}"
tag="${3-}"

tag="${tag#"${tag%%[![:space:]]*}"}"
tag="${tag%"${tag##*[![:space:]]}"}"

semver_re='^v(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)$'

if [ -n "$tag" ]; then
  if [[ ! "$tag" =~ $semver_re ]]; then
    echo "invalid tag '$tag': must match vX.Y.Z" >&2
    exit 1
  fi
  printf '%s\n' "$tag"
  exit 0
fi

case "$action" in
  promote)
    uri="s3://stremio-artifacts/$product/[versions]/rc/"
    pattern='s/^[[:space:]]*[0-9-]{10} [0-9:]{8} +[0-9]+ v((0|[1-9][0-9]*)\.(0|[1-9][0-9]*)\.(0|[1-9][0-9]*))\.json$/\1/p'
    ;;
  rc)
    uri="s3://stremio-artifacts/$product/"
    pattern='s/^[[:space:]]*PRE v((0|[1-9][0-9]*)\.(0|[1-9][0-9]*)\.(0|[1-9][0-9]*))\/$/\1/p'
    ;;
  *)
    echo "unsupported action '$action': expected rc or promote" >&2
    exit 1
    ;;
esac

set +e
listing="$(aws s3 ls --no-paginate "$uri")"
status=$?
set -e
if [ "$status" -ne 0 ] && { [ "$status" -ne 1 ] || [ -n "$listing" ]; }; then
  echo "aws s3 ls $uri failed (exit $status)" >&2
  exit "$status"
fi

latest="$(
  printf '%s\n' "$listing" \
    | tr -d '\r' \
    | sed -nE "$pattern" \
    | LC_ALL=C sort -u -t. -k1,1n -k2,2n -k3,3n \
    | tail -n 1
)"

if [ -z "$latest" ]; then
  echo "no release tags found in $uri" >&2
  exit 1
fi

printf 'v%s\n' "$latest"

#!/usr/bin/env bash
# Mirror immutable version bytes, then advance and verify both latest aliases.
set -euo pipefail

source_ref=${GHCR_IMAGE:?}
target_ref=${ACR_IMAGE:?}
version=${VERSION_TAG:?}
digest=${IMAGE_DIGEST:?}
[[ "$version" =~ ^v(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)$ ]]
[[ "$digest" =~ ^sha256:[0-9a-f]{64}$ ]]

digest_of() {
  docker buildx imagetools inspect "$1" --format '{{.Manifest.Digest}}'
}

copy() {
  docker buildx imagetools create --prefer-index=false --tag "$1" "$source_ref@$digest"
  [[ "$(digest_of "$1")" == "$digest" ]]
}

ensure_version() {
  local ref=$1 observed error
  local error_file="$DOCKER_CONFIG/manifest-lookup.err"
  if observed=$(digest_of "$ref" 2>"$error_file"); then
    [[ "$observed" == "$digest" ]]
  else
    error=$(<"$error_file")
    case "$error" in
      "ERROR: $ref: not found"|"$ref: not found"|"no such manifest: $ref"|"manifest unknown")
        copy "$ref"
        ;;
      *)
        printf '%s\n' "$error" >&2
        return 1
        ;;
    esac
  fi
}

ensure_version "$source_ref:$version"
ensure_version "$target_ref:$version"
# An older workflow rerun must not make TEST move backwards.
if [[ "${GITHUB_RUN_ATTEMPT:-1}" != 1 ]]; then
  current=$(gh api "repos/$GITHUB_REPOSITORY/commits/main" --jq .sha)
  if [[ "$current" != "$GITHUB_SHA" ]]; then
    echo "Verified $version. A newer main revision owns latest." >> "$GITHUB_STEP_SUMMARY"
    exit 0
  fi
fi
copy "$target_ref:latest"
copy "$source_ref:latest"
[[ "$(digest_of "$target_ref:$version")" == "$digest" ]]
[[ "$(digest_of "$source_ref:$version")" == "$digest" ]]
printf 'advanced=true\n' >> "$GITHUB_OUTPUT"
printf 'Verified %s and latest in GHCR and ACR (%s)\n' "$version" "$digest" >> "$GITHUB_STEP_SUMMARY"

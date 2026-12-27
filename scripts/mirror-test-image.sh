#!/usr/bin/env bash
# Mirror by version and leave existing version tags intact.
set -euo pipefail

source_ref=${GHCR_IMAGE:?}
target_ref=${ACR_IMAGE:?}
version=${VERSION_TAG:?}
[[ "$version" =~ ^v(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)$ ]]

inspect_tag() {
  docker buildx imagetools inspect "$1" --raw >/dev/null
}

copy() {
  docker buildx imagetools create --prefer-index=false --tag "$1" "$source_ref:sha-$GITHUB_SHA"
  inspect_tag "$1"
}

ensure_version() {
  local ref=$1 error
  local error_file="$DOCKER_CONFIG/manifest-lookup.err"
  if inspect_tag "$ref" 2>"$error_file"; then
    return 0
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
inspect_tag "$target_ref:$version"
inspect_tag "$source_ref:$version"
printf 'Verified %s and latest in GHCR and ACR\n' "$version" >> "$GITHUB_STEP_SUMMARY"

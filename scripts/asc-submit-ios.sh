#!/usr/bin/env bash
set -euo pipefail

# Wait for an uploaded iOS build to finish processing in App Store Connect,
# create/update the App Store version with metadata copied from the latest live
# version, populate whatsNew for every locale, validate readiness, and submit
# for App Review. Safe to rerun: asc review submit is idempotent.

APP_ID="${ASC_APP_ID:-6844615233}"
WAIT_TIMEOUT="${IOS_WAIT_TIMEOUT:-30m}"
COPYRIGHT="${IOS_COPYRIGHT:-$(date +%Y) Esteban Cuevas}"
RELEASE_TYPE="${IOS_RELEASE_TYPE:-MANUAL}"
REPO_ROOT="$(git rev-parse --show-toplevel)"
VER="${1:-$(awk -F'"' '/^version = /{print $2; exit}' "$REPO_ROOT/Cargo.toml")}"

fail() {
  echo "asc-submit-ios: $*" >&2
  exit 1
}

[[ -n "$VER" ]] || fail "could not determine version"
command -v asc >/dev/null 2>&1 || fail "asc CLI not found on PATH"
command -v jq >/dev/null 2>&1 || fail "jq not found on PATH"

extract_changelog_section() {
  local changelog="$REPO_ROOT/CHANGELOG.md"
  [[ -f "$changelog" ]] || fail "CHANGELOG.md not found at $changelog"
  awk -v ver="$VER" '
    $0 ~ "^## " ver "([[:space:]]|$)" { found=1; next }
    found && /^## / { exit }
    found { print }
  ' "$changelog" | sed -E '/^[[:space:]]*$/d; s/^- //' | head -c 4000
}

whats_new_for_locale() {
  local locale="$1"
  if [[ -n "${IOS_WHATS_NEW_FILE:-}" ]]; then
    [[ -f "$IOS_WHATS_NEW_FILE" ]] || fail "IOS_WHATS_NEW_FILE not found: $IOS_WHATS_NEW_FILE"
    if jq -e 'type == "object"' "$IOS_WHATS_NEW_FILE" >/dev/null 2>&1; then
      jq -r --arg l "$locale" '.[$l] // .["en-US"] // empty' "$IOS_WHATS_NEW_FILE" | head -c 4000
    else
      head -c 4000 "$IOS_WHATS_NEW_FILE"
    fi
  else
    extract_changelog_section
  fi
}

echo "asc-submit-ios: waiting for iOS build $VER to finish processing (timeout $WAIT_TIMEOUT)..."
wait_json="$(asc builds wait --app "$APP_ID" --latest --version "$VER" --platform IOS --fail-on-invalid --timeout "$WAIT_TIMEOUT" --output json)"
build_id="$(printf '%s\n' "$wait_json" | jq -r '.buildId // .data.id // empty')"
[[ -n "$build_id" ]] || fail "could not parse buildId from asc builds wait"

enc="$(printf '%s\n' "$wait_json" | jq -r '.data.attributes.usesNonExemptEncryption')"
if [[ "$enc" != "false" ]]; then
  echo "asc-submit-ios: setting usesNonExemptEncryption=false on build $build_id..."
  asc builds update --build-id "$build_id" --uses-non-exempt-encryption=false >/dev/null
fi

prev_ver="$(asc versions list --app "$APP_ID" --platform IOS --output json \
  | jq -r --arg v "$VER" '[.data[] | select(.attributes.versionString != $v and .attributes.appVersionState == "READY_FOR_DISTRIBUTION")][0].attributes.versionString // empty')"

copy_args=()
if [[ -n "$prev_ver" ]]; then
  copy_args=(--copy-metadata-from "$prev_ver" --exclude-fields whatsNew)
fi

echo "asc-submit-ios: creating/updating App Store version $VER (build $build_id, copy from ${prev_ver:-none})..."
ver_json="$(asc versions create --app "$APP_ID" --version "$VER" --platform IOS \
  --copyright "$COPYRIGHT" --release-type "$RELEASE_TYPE" --build-id "$build_id" \
  "${copy_args[@]}" --if-exists update --output json)"
version_id="$(printf '%s\n' "$ver_json" | jq -r '.id // .data.id // empty')"
[[ -n "$version_id" ]] || fail "could not parse versionId from asc versions create"

locales="$(asc localizations list --version "$version_id" --output json | jq -r '.data[].attributes.locale')"
[[ -n "$locales" ]] || fail "no localizations found for version $version_id"

while IFS= read -r locale; do
  [[ -n "$locale" ]] || continue
  notes="$(whats_new_for_locale "$locale")"
  [[ -n "$notes" ]] || fail "empty whatsNew for locale $locale (version $VER)"
  echo "asc-submit-ios: updating whatsNew for $locale..."
  asc localizations update --app "$APP_ID" --version "$version_id" --locale "$locale" --whats-new "$notes" >/dev/null
done <<< "$locales"

echo "asc-submit-ios: validating $VER readiness..."
val_json="$(asc validate --app "$APP_ID" --version "$VER" --output json)"
blocking="$(printf '%s\n' "$val_json" | jq -r '.summary.blocking // 0')"
if [[ "$blocking" != "0" ]]; then
  echo "asc-submit-ios: asc validate reported $blocking blocking issue(s) for $VER:" >&2
  printf '%s\n' "$val_json" | jq '.checks[] | select(.severity=="error" or .blocking==true)' >&2
  exit 1
fi

echo "asc-submit-ios: submitting $VER (build $build_id) for App Review..."
asc review submit --app "$APP_ID" --version "$VER" --build-id "$build_id" --confirm --output json
echo "asc-submit-ios: submitted $VER for App Review."

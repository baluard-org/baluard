#!/usr/bin/env bash
set -euo pipefail

# Upload the Play-flavor AAB to a Google Play release track through the
# androidpublisher v3 edits API, mirroring ext-submit's conventions:
# credentials gated on the environment with loud guidance when absent, and
# secrets kept off argv in 0600 temp files.

ROOT="$(cd "$(dirname "$0")/.." && pwd)"
PKG="${BALUARD_PLAY_PACKAGE_NAME:-app.baluard.mobile}"
TRACK="${BALUARD_PLAY_TRACK:-production}"
STATUS="${BALUARD_PLAY_RELEASE_STATUS:-completed}"
MIN_TARGET_SDK="${BALUARD_PLAY_MIN_TARGET_SDK:-36}"
SA_JSON="${BALUARD_PLAY_SERVICE_ACCOUNT_JSON:-$HOME/.baluard/play-service-account.json}"
API_BASE="https://androidpublisher.googleapis.com/androidpublisher/v3/applications/$PKG"
# Media uploads live under the /upload/ host prefix; the plain URI accepts
# metadata only (edits.bundles.upload reference).
UPLOAD_BASE="https://androidpublisher.googleapis.com/upload/androidpublisher/v3/applications/$PKG"

die() { echo "play: $*" >&2; exit 1; }

for tool in curl jq python3 openssl; do
  command -v "$tool" >/dev/null || die "$tool is required but not installed"
done

case "$TRACK" in
  internal | alpha | beta | production) ;;
  *) die "BALUARD_PLAY_TRACK '$TRACK' is not supported; use production (default), internal, alpha (closed testing), or beta (open testing)" ;;
esac
case "$STATUS" in
  completed | draft) ;;
  *) die "invalid BALUARD_PLAY_RELEASE_STATUS '$STATUS' (completed or draft)" ;;
esac

if [[ ! -r "$SA_JSON" ]]; then
  {
    echo "play: skipped - no service account"
    echo "play: set BALUARD_PLAY_SERVICE_ACCOUNT_JSON or place the key at ~/.baluard/play-service-account.json"
    echo "play: console setup: Play Console > Setup > API access, link a Cloud project, enable the Android Developer API, create a service account with the Release Manager role"
  } >&2
  exit 1
fi

# --tracks: read-only mode. Lists the selected track's versionCodes and
# fails when it does not serve the workspace code. No AAB needed.
TRACKS_MODE=false
if [[ "${1:-}" == "--tracks" ]]; then
  TRACKS_MODE=true
  shift
fi

# AAB resolution: argument, then env, then the build script's playRelease output.
AAB="${1:-${BALUARD_PLAY_AAB:-$ROOT/mobile/androidApp/build/outputs/bundle/playRelease/androidApp-play-release.aab}}"
if ! $TRACKS_MODE; then
  [[ -f "$AAB" ]] || die "AAB not found: $AAB (build it with just android-apk-release)"
fi

# Version metadata defaults to the workspace formula. Independent apps can
# override both values; the upload response and existing-bundle pool are checked.
VER="${BALUARD_PLAY_VERSION_NAME:-$(awk '/\[workspace\.package\]/{f=1} f && /^version = /{gsub(/"/, "", $3); print $3; exit}' "$ROOT/Cargo.toml")}"
[[ "$VER" =~ ^(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)$ ]] \
  || die "version name '$VER' is not plain semver"
if [[ -n "${BALUARD_PLAY_VERSION_CODE:-}" ]]; then
  CODE="$BALUARD_PLAY_VERSION_CODE"
else
  MAJOR=${VER%%.*}; REST=${VER#*.}; MINOR=${REST%%.*}; PATCH=${REST#*.}
  CODE=$((10#$MAJOR * 1000000 + 10#$MINOR * 1000 + 10#$PATCH))
fi
[[ "$CODE" =~ ^[1-9][0-9]*$ ]] || die "version code '$CODE' must be a positive integer"

# Play gates rollout on targetSdkVersion. The fdroid APK shares defaultConfig
# with the play AAB, so its badging is a faithful pre-upload check when both
# aapt2 and the APK happen to be present; otherwise Play rejects later.
if command -v aapt2 >/dev/null; then
  AAPT2=(aapt2)
else
  AAPT2=()
  if [[ -n "${ANDROID_HOME:-}" ]]; then
    bt="$(find "$ANDROID_HOME/build-tools" -mindepth 2 -maxdepth 2 -name aapt2 2>/dev/null | sort -V | tail -1 || true)"
    [[ -n "$bt" ]] && AAPT2=("$bt")
  fi
fi
FDROID_APK="$ROOT/mobile/androidApp/build/outputs/apk/fdroid/release/androidApp-fdroid-release.apk"
if ((${#AAPT2[@]})) && [[ -f "$FDROID_APK" ]]; then
  TSDK="$("${AAPT2[@]}" dump badging "$FDROID_APK" | grep -oE "targetSdkVersion:'[0-9]+'" | grep -oE '[0-9]+' || true)"
  if [[ -z "$TSDK" ]]; then
    echo "play: warning - could not read targetSdkVersion; letting Play verify it" >&2
  elif ((10#$TSDK < 10#$MIN_TARGET_SDK)); then
    die "fdroid APK targetSdkVersion $TSDK is below the required floor $MIN_TARGET_SDK; raise targetSdkVersion, rebuild, and verify with aapt2 before uploading (version codes burn on processed uploads)"
  fi
fi

SEC="$(mktemp -d)"
trap 'rm -rf "$SEC"' EXIT
umask 077

CLIENT_EMAIL="$(jq -r '.client_email // empty' "$SA_JSON")"
[[ -n "$CLIENT_EMAIL" ]] || die "service account JSON has no client_email"
python3 -I -c 'import json, sys; sys.stdout.write(json.load(open(sys.argv[1]))["private_key"])' "$SA_JSON" > "$SEC/privkey.pem" \
  || die "service account JSON has no usable private_key"
chmod 600 "$SEC/privkey.pem"

b64url() { openssl base64 -A | tr '+/' '-_' | tr -d '='; }
NOW="$(date +%s)"
HEADER="$(printf '{"alg":"RS256","typ":"JWT"}' | b64url)"
PAYLOAD="$(printf '{"iss":"%s","scope":"https://www.googleapis.com/auth/androidpublisher","aud":"https://oauth2.googleapis.com/token","iat":%s,"exp":%s}' \
  "$CLIENT_EMAIL" "$NOW" "$((NOW + 1200))" | b64url)"
printf '%s.%s' "$HEADER" "$PAYLOAD" | openssl dgst -sha256 -binary -sign "$SEC/privkey.pem" | b64url > "$SEC/sig"
printf '%s.%s.%s' "$HEADER" "$PAYLOAD" "$(cat "$SEC/sig")" > "$SEC/assertion"
chmod 600 "$SEC/assertion"
TOKEN="$(curl -sS --fail-with-body -o "$SEC/token.json" \
  --data-urlencode "grant_type=urn:ietf:params:oauth:grant-type:jwt-bearer" \
  --data-urlencode "assertion@$SEC/assertion" \
  https://oauth2.googleapis.com/token \
  && jq -r '.access_token // empty' "$SEC/token.json")" \
  || die "token exchange failed: $(cat "$SEC/token.json" 2>/dev/null || echo 'no response')"
[[ -n "$TOKEN" ]] || die "token exchange returned no access_token"

# curl reads -H values from a file with the @path form, so the bearer token
# never rides argv. Content-Type headers are not secret and stay on argv.
printf 'Authorization: Bearer %s\n' "$TOKEN" > "$SEC/auth-header"
chmod 600 "$SEC/auth-header"

api() { curl -sS --fail-with-body -H @"$SEC/auth-header" "$@"; }

if $TRACKS_MODE; then
  api -X POST -d '' "$API_BASE/edits" > "$SEC/resp" \
    || die "creating the read edit failed: $(head -c 300 "$SEC/resp" 2>/dev/null || echo 'no response')"
  EDIT="$(jq -r '.id // empty' "$SEC/resp")"
  [[ -n "$EDIT" ]] || die "edit creation returned no id"
  # The read edit is a Play-side resource with a lifetime; release it on any
  # exit path, including a mid-read die.
  trap 'api -X DELETE "$API_BASE/edits/$EDIT" >/dev/null 2>&1 || true; rm -rf "$SEC"' EXIT
  read_track() {
    local t="$1"
    if ! api "$API_BASE/edits/$EDIT/tracks/$t" > "$SEC/track-$t.json" 2>"$SEC/track-$t.err"; then
      # A missing track is legitimate (never published); any other API
      # failure is a probe error, not a "none".
      if grep -q ' 404' "$SEC/track-$t.err" 2>/dev/null; then
        echo "none"
        return 0
      fi
      die "reading track $t failed: $(head -c 200 "$SEC/track-$t.err" 2>/dev/null || echo 'no response')"
    fi
    jq -r '[.releases[]?.versionCodes[]?] | if length == 0 then "none" else (map(tostring) | join(",")) end' "$SEC/track-$t.json"
  }
  CODES="$(read_track "$TRACK")"
  echo "play/$TRACK: $CODES"
  if [[ "$CODES" == "none" ]]; then
    die "track $TRACK carries no release; expected the workspace code $CODE"
  fi
  # Compare the highest code: a multi-release track is not a divergence,
  # and a stale release on the track is still wrong.
  max_code() { tr ',' '\n' <<<"$1" | sort -n | tail -1; }
  TRACK_MAX="$(max_code "$CODES")"
  if [[ "$TRACK_MAX" != "$CODE" ]]; then
    die "track $TRACK serves $TRACK_MAX but the workspace code is $CODE; upload the current bundle first"
  fi
  echo "play: $TRACK serves $TRACK_MAX"
  exit 0
fi

EDIT="$(api -X POST -d '' "$API_BASE/edits" > "$SEC/resp" && jq -r '.id // empty' "$SEC/resp")" \
  || die "creating the edit failed: $(head -c 300 "$SEC/resp" 2>/dev/null || echo 'no response')"
[[ -n "$EDIT" ]] || die "edit creation returned no id"

api "$API_BASE/edits/$EDIT/bundles" > "$SEC/resp" \
  || die "listing existing bundles failed: $(head -c 300 "$SEC/resp" 2>/dev/null || echo 'no response')"
# Fail closed: a code that exists without a usable sha is treated as a
# burn, never as a re-upload opportunity.
PRESENT="$(jq --argjson code "$CODE" '[.bundles[]?.versionCode] | index($code) != null' "$SEC/resp")"
EXISTING_SHA="$(jq -r --argjson code "$CODE" '.bundles[]? | select(.versionCode == $code) | .sha256 // empty' "$SEC/resp")"
LOCAL_SHA="$(sha256sum "$AAB" | awk '{print $1}')"
if [[ "$PRESENT" == "true" ]]; then
  if [[ -n "$EXISTING_SHA" && "${EXISTING_SHA,,}" == "$LOCAL_SHA" ]]; then
    # The same bytes are already committed (the other pre-release track);
    # assigning this track needs no second upload.
    echo "play/$TRACK: bundle $CODE is already on the app with identical bytes; assigning it to the track"
  else
    die "version code $CODE already exists on this app with different bytes; bump the workspace version and rebuild before uploading"
  fi
else
  api -X POST "$UPLOAD_BASE/edits/$EDIT/bundles" \
    -H 'Content-Type: application/octet-stream' --data-binary "@$AAB" > "$SEC/bundle.json" \
    || die "AAB upload failed: $(head -c 300 "$SEC/bundle.json" 2>/dev/null || echo 'no response')"
  UPLOADED="$(jq -r '.versionCode // empty' "$SEC/bundle.json")"
  [[ "$UPLOADED" == "$CODE" ]] \
    || die "uploaded bundle reports versionCode '$UPLOADED', expected $CODE; workspace and AAB have drifted"
fi

NOTES="${BALUARD_PLAY_RELEASE_NOTES:-}"
if [[ -z "$NOTES" && -r "$ROOT/CHANGELOG.md" ]]; then
  NOTES="$(python3 - "$ROOT/CHANGELOG.md" "$VER" <<'PY'
import re, sys
text = open(sys.argv[1]).read()
ver = sys.argv[2]
m = re.search(r'^## ' + re.escape(ver) + r'(?:\s.*)?$', text, re.M)
if m:
    rest = text[m.end():]
    nxt = re.search(r'^## ', rest, re.M)
    body = rest[:nxt.start()] if nxt else rest
    lines = []
    for line in body.splitlines():
        line = line.strip()
        if not line:
            continue
        lines.append(line[2:] if line.startswith('- ') else line)
    notes = '\n'.join(lines)
    if len(notes) > 500:
        notes = notes[:500].rsplit(' ', 1)[0].rstrip()
    sys.stdout.write(notes)
PY
  )"
fi
BODY="$(python3 - "$TRACK" "$VER" "$CODE" "$STATUS" "$NOTES" <<'PY'
import json, sys
track, ver, code, status, notes = sys.argv[1:6]
release = {"name": f"{ver} ({code})", "versionCodes": [int(code)], "status": status}
if notes.strip():
    release["releaseNotes"] = [{"language": "en-US", "text": notes}]
print(json.dumps({"track": track, "releases": [release]}, separators=(",", ":")))
PY
)"
api -X PUT "$API_BASE/edits/$EDIT/tracks/$TRACK" -H 'Content-Type: application/json' \
  -d "$BODY" > "$SEC/track.json" || die "track assignment failed: $(head -c 300 "$SEC/track.json")"

# Rejected apps refuse automatic review submission. Opt in to save the edit
# as a pending change and send it from Play Console instead.
COMMIT_QUERY=""
if [[ "${BALUARD_PLAY_CHANGES_NOT_SENT_FOR_REVIEW:-0}" == "1" ]]; then
  COMMIT_QUERY="?changesNotSentForReview=true"
fi
api -X POST -d '' "$API_BASE/edits/$EDIT:commit$COMMIT_QUERY" > "$SEC/resp" \
  || die "committing the edit failed; the discarded edit takes the uploaded bundle with it: $(head -c 300 "$SEC/resp" 2>/dev/null || echo 'no response')"

echo "play/$TRACK: released $VER ($CODE)"

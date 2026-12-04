#!/usr/bin/env bash
# Post-publish verification sweep: the release "not done until green" gate.
# Encodes the probe traps recorded in docs/dev/release-protocol.md (download
# probes need redirect-following, F-Droid versioncodes are child elements,
# apt pool paths are PascalCase under full segments, gh run list needs the
# full commit SHA, CDN propagation needs polling). --report prints the table
# and always exits 0; without it, any FAIL exits 1.
#
# usage: verify-release-live.sh <tag> [--report] [--latest <expected-latest>]
#        [--packages-sha <full-sha>] [--pre-publish]
#        [--deep [--all | --only] [--checksum <name>]]
# --pre-publish: run right after the release publish, BEFORE the packages
# repo republish; the packages/F-Droid/apt/updates-channel checks render
# WARN (postponed) instead of probing artifacts that cannot exist yet.
set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
# shellcheck source=release-common.sh disable=SC1091
source "$(dirname "${BASH_SOURCE[0]}")/release-common.sh"

TAG="" REPORT=false PRE_PUBLISH=false EXPECTED_LATEST="" PACKAGES_SHA="" DEEP=false DEEP_ALL=false DEEP_ONLY=false
DEEP_EXTRA=()
while [[ $# -gt 0 ]]; do
  case "$1" in
    --report) REPORT=true ;;
    --pre-publish) PRE_PUBLISH=true ;;
    --latest) EXPECTED_LATEST="$2"; shift ;;
    --packages-sha) PACKAGES_SHA="$2"; shift ;;
    --deep) DEEP=true ;;
    --all) DEEP_ALL=true ;;
    --only) DEEP_ONLY=true ;;
    --checksum)
      [[ -n "${2:-}" ]] || { echo "--checksum wants an asset name" >&2; exit 1; }
      [[ "$2" != */* && "$2" != *..* ]] || { echo "--checksum wants a bare asset name, got: $2" >&2; exit 1; }
      DEEP_EXTRA+=("$2"); shift ;;
    -*) echo "unknown flag $1" >&2; exit 1 ;;
    *) TAG="$1" ;;
  esac
  shift
done
[[ -n "$TAG" ]] || { echo "usage: $0 <tag> [--report] [--latest X] [--packages-sha <full-sha>]" >&2; exit 1; }
[[ -n "$EXPECTED_LATEST" ]] || EXPECTED_LATEST="$TAG"
[[ -z "$PACKAGES_SHA" || "$PACKAGES_SHA" =~ ^[0-9a-f]{40}$ ]] \
  || { echo "ERROR: --packages-sha wants a full 40-char commit SHA" >&2; exit 1; }
cd "$ROOT"
command -v gh >/dev/null 2>&1 || { echo "ERROR: gh is required" >&2; exit 1; }
command -v jq >/dev/null 2>&1 || { echo "ERROR: jq is required" >&2; exit 1; }
command -v curl >/dev/null 2>&1 || { echo "ERROR: curl is required" >&2; exit 1; }
REPO="$(gh repo view --json nameWithOwner -q .nameWithOwner 2>/dev/null || echo baluard-org/baluard)"
CHANNEL="updates-stable"
[[ "$TAG" == *-* ]] && CHANNEL="updates-beta"
# The tag is the source of truth: a checkout mid-bump must still verify the
# cut version's artifacts.
VERSION="${TAG%%-*}"
VCODE="$(version_code "$VERSION")"
VERIFY_TRIES="${BALUARD_VERIFY_TRIES:-3}"
VERIFY_SLEEP="${BALUARD_VERIFY_SLEEP:-5}"

PASS=0; FAIL=0; WARN=0; FAILED_NAMES=()
check() {  # check <name> <ok-result> <detail>
  if [[ "$2" == ok ]]; then
    echo "PASS $1"; PASS=$((PASS + 1))
  elif [[ "$2" == warn ]]; then
    echo "WARN $1 ($3)"; WARN=$((WARN + 1))
  else
    echo "FAIL $1 ($3)"; FAIL=$((FAIL + 1)); FAILED_NAMES+=("$1")
  fi
}
# A range probe keeps the sweep from downloading whole release assets;
# GitHub's asset redirects serve 206 for ranges (200 when they do not).
http_code() { curl -s -o /dev/null -w '%{http_code}' -L -r 0-0 --max-time 20 "$1" 2>/dev/null || true; }
# shellcheck disable=SC2329  # invoked via retry_ok
asset_ok() { local c; c="$(http_code "$1")"; [[ "$c" == 200 || "$c" == 206 ]]; }

# A bounded retry so a verdict is stable right after a publish: CDN and
# Pages propagation lag single-shot probes.
retry_ok() {  # retry_ok <probe-fn> <args...>
  local i
  for i in $(seq 1 "$VERIFY_TRIES"); do
    "$@" && return 0
    [[ "$i" -lt "$VERIFY_TRIES" ]] && sleep "$VERIFY_SLEEP"
  done
  return 1
}

# 1. releases/latest resolves to the expected tag (prerelease cuts keep the
#    previous latest; pass --latest to pin the expectation).
got="$(gh api "repos/$REPO/releases/latest" -q .tag_name 2>/dev/null || echo unreachable)"
if [[ "$got" == "$EXPECTED_LATEST" ]]; then check "releases/latest" ok; else check "releases/latest" fail "got $got, expected $EXPECTED_LATEST"; fi

# 2. Stable-name tag-scoped assets answer 200 (range probes). A release
# with no android leg (zero mobile/ changes, 0.13.3 rule) ships no APK,
# so that name leaves the probe set instead of failing the check.
assets=()
for n in "${STABLE_ASSETS[@]}"; do
  if [[ "$n" == "Baluard-android.apk" && ! -f "$HOME/.baluard/fdroid/repo/app.baluard.mobile_$(version_code "$VERSION").apk" ]]; then
    continue
  fi
  assets+=("$n")
done
for n in "${assets[@]}"; do
  if retry_ok asset_ok "https://github.com/$REPO/releases/download/$TAG/$n"; then
    check "asset/$n" ok
  else
    check "asset/$n" fail "HTTP $(http_code "https://github.com/$REPO/releases/download/$TAG/$n")"
  fi
done

# 3. The packages-site deploy for the republish SHA landed. GitHub evaluates
#    --commit against the full head SHA; a short prefix matches nothing.
#    A still-running deploy is retried, not failed outright.
# shellcheck disable=SC2329  # invoked via retry_ok
deploy_ok() {
  local run_json st cc
  run_json="$(gh run list --repo baluard-org/baluard-packages --workflow deploy-pages.yml \
      --commit "$PACKAGES_SHA" --limit 1 --json status,conclusion 2>/dev/null || echo '[]')"
  st="$(jq -r '.[0].status // "none"' <<<"$run_json" 2>/dev/null || echo none)"
  cc="$(jq -r '.[0].conclusion // "none"' <<<"$run_json" 2>/dev/null || echo none)"
  [[ "$st" == completed && "$cc" == success ]]
}
deploy_detail() {
  local run_json st cc
  run_json="$(gh run list --repo baluard-org/baluard-packages --workflow deploy-pages.yml \
      --commit "$PACKAGES_SHA" --limit 1 --json status,conclusion 2>/dev/null || echo '[]')"
  st="$(jq -r '.[0].status // "none"' <<<"$run_json" 2>/dev/null || echo none)"
  cc="$(jq -r '.[0].conclusion // "none"' <<<"$run_json" 2>/dev/null || echo none)"
  echo "status=$st conclusion=$cc"
}
if [[ -n "$PACKAGES_SHA" ]]; then
  if retry_ok deploy_ok; then check "packages-deploy" ok
  else check "packages-deploy" fail "$(deploy_detail)"; fi
elif $PRE_PUBLISH || $REPORT; then
  check "packages-deploy" warn "pass --packages-sha <republish-sha> to check the deploy run"
else
  check "packages-deploy" fail "the deploy run is not gated without --packages-sha <republish-sha>"
fi

# 4. F-Droid index carries the new versionCode as a CHILD ELEMENT (the
#    attribute form reads nothing).
# shellcheck disable=SC2329  # invoked via retry_ok
fdroid_ok() {
  fdroid="$(curl -sfL "https://packages.baluard.app/fdroid/repo/index.xml" 2>/dev/null || true)"
  grep -q "<versioncode>$VCODE</versioncode>" <<<"$fdroid"
}
if $PRE_PUBLISH; then
  check "fdroid-versioncode" warn "postponed: the packages repo has not been republished yet"
elif [[ ! -f "$HOME/.baluard/fdroid/repo/app.baluard.mobile_${VCODE}.apk" ]]; then
  # no android leg ran for this release (0.13.3 rule); the served index
  # intentionally stays at the prior release's versioncode
  check "fdroid-versioncode" warn "skipped: desktop-side release, fdroid stays at the prior versioncode"
elif retry_ok fdroid_ok; then
  check "fdroid-versioncode" ok
else
  check "fdroid-versioncode" fail "served index lacks versioncode $VCODE"
fi

# 5. apt InRelease and the PascalCase pool deb answer 200.
if $PRE_PUBLISH; then
  check "apt-InRelease" warn "postponed: the packages repo has not been republished yet"
  check "pool-deb" warn "postponed: the packages repo has not been republished yet"
else
if retry_ok asset_ok "https://packages.baluard.app/dists/stable/InRelease"; then
  check "apt-InRelease" ok
else
  check "apt-InRelease" fail "HTTP $(http_code "https://packages.baluard.app/dists/stable/InRelease")"
fi
if retry_ok asset_ok "https://packages.baluard.app/pool/main/b/baluard/Baluard_${VERSION}_amd64.deb"; then
  check "pool-deb" ok
else
  check "pool-deb" fail "HTTP $(http_code "https://packages.baluard.app/pool/main/b/baluard/Baluard_${VERSION}_amd64.deb")"
fi
fi

# 6. The updates channel serves this release's manifest version.
# shellcheck disable=SC2329  # invoked via retry_ok
channel_ok() { [[ "$(served_manifest_version "$REPO" "$CHANNEL")" == "$TAG" ]]; }
if $PRE_PUBLISH; then
  check "updates-channel" warn "postponed: run just updates-publish, then re-verify"
elif retry_ok channel_ok; then
  check "updates-channel" ok
else
  served="$(served_manifest_version "$REPO" "$CHANNEL")"
  check "updates-channel" fail "served ${served:-nothing}, expected $TAG"
fi

# 7. The author-owned package-site content survived (re-check without a sync).
owned_err="$(check_author_owned_files "${BALUARD_PACKAGES_SITE:-$ROOT/../baluard-packages}" 2>&1 || true)"
if [[ -z "$owned_err" ]]; then
  check "author-owned-files" ok
else
  check "author-owned-files" fail "$owned_err"
fi

# 8. The release body ends with the standing closer (own line, blank line
#    before it). The convention lives in release-protocol.md; this gate
#    keeps the published bytes honest.
body="$(gh release view "$TAG" --repo "$REPO" --json body -q .body 2>/dev/null || echo '')"
# The body is stored with the closer as its last non-empty line; strip CR so
# a web-UI edit (CRLF) does not fail the comparison.
last_line="$(awk 'NF {l=$0} END {print l}' <<<"$body" | tr -d '\r')"
if [[ "$last_line" == "$RELEASE_NOTES_CLOSER" ]]; then
  check "notes-closer" ok
else
  check "notes-closer" fail "the body must end with the standing closer; last non-empty line: ${last_line:-none}"
fi

# 9. --deep: prove bytes, not just presence. Downloads SHA256SUMS, verifies
#    its minisign signature against the committed updater.pub (tauri's .sig
#    is base64-wrapped, so decode first), and checksums the named assets —
#    everything except the 463 MB portable zip by default; --all includes
#    it, --checksum <name> adds single assets on top.
if $DEEP; then
  command -v rsign >/dev/null 2>&1 \
    || { echo "ERROR: --deep needs rsign (cargo install rsign --locked)" >&2; exit 1; }
  # --only with no --checksum verifies the signature alone, which is sane;
  # every other mode pulls the asset set it names.
  DEEP_DIR="$(mktemp -d)"
  # shellcheck disable=SC2064  # we want the trap expanded NOW: $DEEP_DIR is used by the deep checks below
  trap "rm -rf \"$DEEP_DIR\"" EXIT
  sums_url="https://github.com/$REPO/releases/download/$TAG/SHA256SUMS"
  # CDN lags right after a publish; a single-shot download mid-propagation
  # fails a good release.
  deep_dl() { curl -sfL --retry 3 --retry-delay 5 --max-time 600 -o "$DEEP_DIR/$1.part" "$2" && mv "$DEEP_DIR/$1.part" "$DEEP_DIR/$1"; }
  # Exact-name lookup: SHA256SUMS also lists .sig sidecars, and a substring
  # grep for "asset" matches "asset.sig" too, feeding sha256sum -c a line
  # naming a file nobody downloaded.
  sums_entry() { awk -v n="$1" '{f=$2; sub(/^\*/, "", f); if (f == n) print}' "$DEEP_DIR/SHA256SUMS" | tr -d '\r'; }
  SUMS_TRUSTED=false
  if deep_dl SHA256SUMS "$sums_url" && deep_dl SHA256SUMS.sig "$sums_url.sig"; then
    sig_decoded=false
    if head -n1 "$DEEP_DIR/SHA256SUMS.sig" | grep -q '^untrusted comment:'; then
      cp "$DEEP_DIR/SHA256SUMS.sig" "$DEEP_DIR/SHA256SUMS.sig.minisign"
      sig_decoded=true
    elif base64 -d < "$DEEP_DIR/SHA256SUMS.sig" > "$DEEP_DIR/SHA256SUMS.sig.minisign" 2>/dev/null; then
      sig_decoded=true
    fi
    expected_ver="${TAG#v}"
    if $sig_decoded \
      && rsign verify -q -p "$ROOT/updater.pub" -x "$DEEP_DIR/SHA256SUMS.sig.minisign" "$DEEP_DIR/SHA256SUMS" \
      && awk -v ver="version:${expected_ver}" '
        /^trusted comment:/ {
          for (i = 1; i <= NF; i++) if ($i == ver) found = 1
        }
        END { exit(found ? 0 : 1) }
      ' "$DEEP_DIR/SHA256SUMS.sig.minisign"; then
      check "sha256sums-signature" ok
      SUMS_TRUSTED=true
    else
      check "sha256sums-signature" fail "minisign signature or version:${expected_ver} does not verify against updater.pub"
    fi
  else
    check "sha256sums-signature" fail "could not download SHA256SUMS(.sig)"
  fi
  declare -A deep_want=()
  if ! $DEEP_ONLY; then
    for n in "${STABLE_ASSETS[@]}"; do
      [[ "$n" == SHA256SUMS ]] && continue
      if $DEEP_ALL || [[ "$n" != "Baluard-amd64-portable.zip" ]]; then deep_want["$n"]=1; fi
    done
  fi
  for n in "${DEEP_EXTRA[@]}"; do deep_want["$n"]=1; done
  if ! $SUMS_TRUSTED; then
    for n in "${!deep_want[@]}"; do
      check "checksum/$n" fail "SHA256SUMS signature did not verify; refusing to checksum against untrusted sums"
    done
  else
  for n in "${!deep_want[@]}"; do
    if [[ -n "$(sums_entry "$n")" ]] && deep_dl "$n" "https://github.com/$REPO/releases/download/$TAG/$n"; then
      if ( cd "$DEEP_DIR" && sums_entry "$n" | sha256sum -c - ); then
        check "checksum/$n" ok
      else
        check "checksum/$n" fail "downloaded bytes do not match the signed SHA256SUMS entry"
      fi
    elif [[ -z "$(sums_entry "$n")" ]]; then
      check "checksum/$n" fail "no SHA256SUMS entry for $n"
    else
      check "checksum/$n" fail "download failed"
    fi
  done
  fi
  if ! $DEEP_ALL && ! $DEEP_ONLY && [[ -z "${deep_want[Baluard-amd64-portable.zip]:-}" ]]; then
    check "checksum/Baluard-amd64-portable.zip" warn "skipped by default; pass --all or --checksum to include"
  fi
fi

echo "---"
echo "release-verify: $PASS passed, $FAIL failed, $WARN warned"
if [[ "$FAIL" -gt 0 ]]; then
  echo "failed: ${FAILED_NAMES[*]}"
  $REPORT && { echo "--report: exiting 0 despite failures"; exit 0; }
  exit 1
fi
$REPORT && echo "--report: all green"
exit 0

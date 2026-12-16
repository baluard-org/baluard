#!/usr/bin/env bash
# Stage the stable-name release set: hardlink versioned build artifacts into
# their unversioned download names, then sign SHA256SUMS with the updater key.
#
# GitHub's releases/latest/download/<file> resolves by exact filename, so the
# published release must carry one stable-named copy of each artifact. Build
# outputs keep their versioned names (the apt/dnf pools and the extension
# submit flow depend on them); only this staged set is uploaded to the release.
#
# usage: stage-release-assets.sh --version <X.Y.Z> [--apk <path>] \
#          [--output <dir>] [--require name1,name2,...] <artifacts-dir>
set -euo pipefail

die() { echo "stage-release-assets: $*" >&2; exit 1; }

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"

VER=""
APK=""
OUT=""
SRC=""
REQUIRE=""
while [[ $# -gt 0 ]]; do
  case "$1" in
    --version) VER="${2:?}"; shift 2 ;;
    --apk) APK="${2:?}"; shift 2 ;;
    --output) OUT="${2:?}"; shift 2 ;;
    --require) REQUIRE="${2:?}"; shift 2 ;;
    -*) die "unknown option $1" ;;
    *) SRC="$1"; shift ;;
  esac
done
[[ -n "$VER" ]] || die "usage: $0 --version <X.Y.Z> [--apk <path>] [--output <dir>] [--require names] <artifacts-dir>"
# prerelease suffixes (-beta.1) are legal; the tag policy is no v prefix
[[ "$VER" =~ ^[0-9]+\.[0-9]+\.[0-9]+(-[0-9A-Za-z.]+)?$ ]] || die "--version must be X.Y.Z[-suffix], got '$VER'"
[[ -n "$SRC" && -d "$SRC" ]] || die "artifacts dir missing: ${SRC:-<none>}"

KEY="${BALUARD_UPDATER_KEY:-$HOME/.tauri/baluard-updater.key}"
if [[ -n "${TAURI_SIGNING_PRIVATE_KEY:-}" ]]; then
  : # secret arrives as env (CI); the -k path form cannot decode the wrapped format
elif [[ -f "$KEY" ]]; then
  export TAURI_SIGNING_PRIVATE_KEY
  TAURI_SIGNING_PRIVATE_KEY="$(cat "$KEY")"
else
  die "updater key not found: set TAURI_SIGNING_PRIVATE_KEY or BALUARD_UPDATER_KEY"
fi
# default to the empty password (the release key is unencrypted) so the signer
# never prompts; ${VAR-} leaves a caller-provided password untouched
export TAURI_SIGNING_PRIVATE_KEY_PASSWORD="${TAURI_SIGNING_PRIVATE_KEY_PASSWORD-}"

ROOT="$(cd "$(dirname "$0")/.." && pwd)"
if [[ -z "$OUT" ]]; then
  OUT="$ROOT/release-upload"
fi
# rm -rf guard: the output must not eat the sources (or the world)
SRC_ABS="$(realpath "$SRC")"
OUT_ABS="$(realpath -m "$OUT")"
if [[ "$OUT_ABS" == "$SRC_ABS" || "$OUT_ABS/" == "$SRC_ABS"/* || "$SRC_ABS/" == "$OUT_ABS"/* \
  || "$OUT_ABS" == "/" || "$OUT_ABS" == "$HOME" ]]; then
  die "refusing --output '$OUT': it overlaps the artifacts dir, /, or \$HOME"
fi
# a failed staging leaves nothing behind: EXIT trap checks the final status
# (an ERR trap would miss die()'s explicit exit)
cleanup() { local rc=$?; if (( rc != 0 )); then rm -rf "$OUT_ABS"; fi; }
trap cleanup EXIT
rm -rf "$OUT_ABS"
mkdir -p "$OUT_ABS"

# target -> first source claiming it; a second claim is a mapping-table bug
declare -A MAP=()
claim() {
  local target="$1" source="$2"
  if [[ -n "${MAP[$target]:-}" ]]; then
    die "collision on $target: '${MAP[$target]}' and '$source' both map to it"
  fi
  MAP[$target]="$source"
}

shopt -s nullglob
unmapped=()
while IFS= read -r f; do
  b="$(basename "$f")"
  target=""
  case "$b" in
    "Baluard_${VER}_amd64.AppImage")          target="Baluard-amd64.AppImage" ;;
    "Baluard_${VER}_amd64.AppImage.sig")      target="Baluard-amd64.AppImage.sig" ;;
    "Baluard_${VER}_amd64.deb")               target="Baluard-amd64.deb" ;;
    "Baluard-${VER}"-*.x86_64.rpm)            target="Baluard-amd64.rpm" ;;
    "baluard-${VER}-linux-amd64.zip")         target="Baluard-cli-amd64.zip" ;;
    # CLI archives for darwin/windows when a leg builds them (self-update
    # targets these stable names); cli- prefixed so they cannot collide
    # with the macOS app zip
    "baluard-cli-${VER}-macos-aarch64.zip")   target="Baluard-cli-darwin-arm64.zip" ;;
    "baluard-cli-${VER}-windows-x86_64.zip")  target="Baluard-cli-windows-x86_64.zip" ;;
    *"${VER}"*aarch64.app.tar.gz.sig)         target="Baluard-arm64.app.tar.gz.sig" ;;
    *"${VER}"*aarch64.app.tar.gz)             target="Baluard-arm64.app.tar.gz" ;;
    "Baluard_${VER}_x64-setup.exe")           target="Baluard-amd64-setup.exe" ;;
    "Baluard_${VER}_x64-setup.exe.sig")       target="Baluard-amd64-setup.exe.sig" ;;
    "Baluard_${VER}_x64-portable.zip")        target="Baluard-amd64-portable.zip" ;;
    "Baluard_${VER}_x64-portable.zip.sig")    target="Baluard-amd64-portable.zip.sig" ;;
    "baluard-extension-${VER}-chrome.zip")    target="Baluard-extension-chrome.zip" ;;
    "baluard-extension-${VER}-firefox.zip")   target="Baluard-extension-firefox.zip" ;;
    # release-grade Developer ID signing and notarization (scripts/
    # build-macos-aarch64-deliverable.sh)
    "baluard-${VER}-macos-aarch64.zip")
                                              target="Baluard-macos-aarch64.zip" ;;
    *"${VER}"*aarch64.dmg.sig)                target="Baluard-arm64.dmg.sig" ;;
    *"${VER}"*aarch64.dmg)                    target="Baluard-arm64.dmg" ;;
    # produced and consumed inside the repo trees; never uploaded
    *.deb.sig | *.rpm.sig | *.tar.gz.sig | *.zip.sig) ;;
    SHA256SUMS | SHA256SUMS.sig | checksums.txt) ;;
    *) unmapped+=("$b") ;;
  esac
  if [[ -n "$target" ]]; then
    claim "$target" "$b"
    # copy, never hardlink: a later in-place rewrite of dist/ would silently
    # mutate the staged copy and stale its recorded hash
    cp -p "$f" "$OUT_ABS/$target"
  fi
# archive-* subtrees hold superseded release artifacts kept for recovery;
# they are deliberately never staged, so prune them instead of letting the
# stale-version guard reject every future release for their presence.
# portable-staging is the portable build's assembly dir, also never a deliverable.
done < <(find "$SRC" -path "$SRC/archive-*" -prune -o -path "$SRC/portable-staging" -prune -o \( -type f -o -type l \) -print)

if [[ -n "$APK" ]]; then
  [[ -f "$APK" ]] || die "--apk path not found: $APK"
  claim "Baluard-android.apk" "$(basename "$APK")"
  cp -p "$APK" "$OUT_ABS/Baluard-android.apk"
fi

# The empty-dist guard must fire before the always-present key staging, or
# every bare call would silently stage a release set of checksums plus key.
[[ ${#MAP[@]} -gt 0 ]] || die "no artifacts mapped from $SRC"

# Content gate for the self-update archives: matching the filename cannot
# see inside a tarball, and every release from 0.8.1 through 0.14.0
# shipped a stale 0.7.5 binary because nothing checked (found by the
# first real self-update; fixed during the 0.14.0 repair).
shopt -s nullglob
for archive in "$OUT_ABS"/Baluard-cli-*.zip; do
  work="$(mktemp -d)"
  python3 - "$archive" "$work" <<'PYEOF'
import os, sys, zipfile
archive, work = sys.argv[1:3]
with zipfile.ZipFile(archive) as z:
    with z.open("baluard") as src, open(f"{work}/baluard", "wb") as dst:
        dst.write(src.read())
    os.chmod(f"{work}/baluard", 0o755)
PYEOF
  got="$("$work/baluard" --version 2>/dev/null || true)"
  rm -rf "$work"
  [[ "$got" == "baluard $VER" ]] ||
    die "staged CLI archive $(basename "$archive") carries '$got', want 'baluard $VER'"
done
shopt -u nullglob

# The README's manual-verify flow downloads the minisign public key from the
# same release page (minisign -V -p updater.pub); it is committed repo
# content, not a build artifact, so it stages from ROOT rather than dist/.
[[ -f "$ROOT/updater.pub" ]] || die "updater public key missing: $ROOT/updater.pub"
claim "updater.pub" "updater.pub"
cp -p "$ROOT/updater.pub" "$OUT_ABS/updater.pub"

if [[ -n "$REQUIRE" ]]; then
  IFS=',' read -r -a NEED <<< "$REQUIRE"
  missing=()
  for name in "${NEED[@]}"; do
    [[ -n "${MAP[$name]:-}" ]] || missing+=("$name")
  done
  [[ ${#missing[@]} -eq 0 ]] || die "required artifacts missing from the staged set: ${missing[*]}"
fi
if [[ ${#unmapped[@]} -gt 0 ]]; then
  die "unmapped artifacts in $SRC (extend the mapping table or remove them): ${unmapped[*]}"
fi

# Stamp the updater payload signatures BEFORE summing: the stamp rewrites
# the .sig bytes and requireSignedVersion clients refuse unstamped comments,
# so sums written before stamping are stale on arrival.
"$SCRIPT_DIR/sign-updater-sigs.sh" --version "$VER" "$OUT_ABS"

# Sorted for stable diffs and locale-independent order; names only, no version strings survive
(cd "$OUT_ABS" && sha256sum ./* | sed 's| \./| |' | LC_ALL=C sort -k2 > SHA256SUMS)

echo "signing SHA256SUMS"
export TAURI_SIGNING_PRIVATE_KEY
# Stamp SHA256SUMS.sig with version:$VER so CLI and portable updaters bind
# SHA256SUMS to the announced release version (F8).
"$SCRIPT_DIR/sign-updater-sigs.sh" --version "$VER" --only-sums "$OUT_ABS"
[[ -s "$OUT_ABS/SHA256SUMS.sig" ]] || die "SHA256SUMS.sig missing after signing"

# PQ-2 (ADR 0117): detached ML-DSA-87 sidecar over SHA256SUMS when the
# anchor seed exists on this machine. Optional in generation 0 — the CLI
# and portable updaters verify the sidecar when present and tolerate its
# absence until the dual-anchor window closes — so legs without the seed
# key keep working.
PQ_ANCHOR_KEY="${BALUARD_PQ_ANCHOR_KEY:-$HOME/.baluard/pq-anchor.key}"
if [[ -s "$PQ_ANCHOR_KEY" ]]; then
  echo "signing SHA256SUMS.pqsig (PQ anchor)"
  CLI_BIN="${BALUARD_CLI:-$SCRIPT_DIR/../target/release/baluard}"
  [[ -x "$CLI_BIN" ]] || die "PQ anchor key present but the baluard CLI is missing at $CLI_BIN"
  (cd "$OUT_ABS" && "$CLI_BIN" update-anchor sign --key "$PQ_ANCHOR_KEY" --tag "$VER" SHA256SUMS >/dev/null) \
    || die "SHA256SUMS.pqsig signing failed"
  [[ -s "$OUT_ABS/SHA256SUMS.pqsig" ]] || die "SHA256SUMS.pqsig missing after signing"
else
  echo "no PQ anchor seed at $PQ_ANCHOR_KEY; skipping SHA256SUMS.pqsig (generation 0)"
fi

# Publish provenance: release-publish refuses an upload set whose marker
# does not match the tag, so a leftover set from another cycle can never
# reach a release. Dot-prefixed so the upload glob skips it.
printf '%s\n' "$VER" > "$OUT_ABS/.staged-version"

echo
echo "staged $(find "$OUT_ABS" -maxdepth 1 -type f | wc -l) files in $OUT_ABS:"
ls -1 "$OUT_ABS"

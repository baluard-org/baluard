#!/usr/bin/env bash
# Hermetic tests for scripts/stage-release-assets.sh (stable-name release staging).
# Pattern: temp sandbox, the script under test copied to scripts/, fake npx shim
# first on PATH, assertions on the staged set, then a PASS line.
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
STAGE="$SCRIPT_DIR/../stage-release-assets.sh"
TMP="$(mktemp -d)"
trap 'rm -rf "$TMP"' EXIT

BIN="$TMP/bin"
mkdir -p "$BIN"
cat > "$BIN/npx" <<'EOF'
#!/usr/bin/env bash
echo "npx $*" >> "$SHIM_LOG"
# `npx --yes @tauri-apps/cli@X signer sign FILE` -> write FILE.sig
if [[ "${4:-}" == "sign" && -n "${5:-}" ]]; then
  printf -- "--- FAKE SIG: %s\n" "$5" > "$5.sig"
fi
exit 0
EOF
chmod +x "$BIN/npx"
cat > "$BIN/rsign" <<'EOF'
#!/usr/bin/env bash
# Fake rsign for the stamp step: sign -W -s KEY -t COMMENT -x OUT FILE,
# writing a sig whose content carries the trusted comment like the real one.
out=""; comment=""
while [[ $# -gt 0 ]]; do
  case "$1" in
    -t) comment="$2" ;;
    -x) out="$2" ;;
  esac
  shift
done
[[ -n "$out" && -n "$comment" ]] || exit 2
{ printf 'untrusted comment: %s\n' "$comment"; printf 'FAKE_RSIGN_SIG\n'; } > "$out"
EOF
chmod +x "$BIN/rsign"

# Hermetic key: a base64-wrapped rsign document (the format the stamp step
# unwraps), never the real ~/.tauri key, and never let an inherited
# TAURI_SIGNING_PRIVATE_KEY (checked first by the script) leak into the run
printf 'untrusted comment: fake\nsecret: fake\n' | base64 > "$TMP/fake-updater-key"
export BALUARD_UPDATER_KEY="$TMP/fake-updater-key"
# Hermetic default: no PQ anchor seed anywhere, so the sidecar branch skips.
export BALUARD_PQ_ANCHOR_KEY="$TMP/absent-pq-key"
export BALUARD_TAURI_BIN="npx --yes @tauri-apps/cli@fake-signer"
unset TAURI_SIGNING_PRIVATE_KEY TAURI_SIGNING_PRIVATE_KEY_PASSWORD

ART="$TMP/artifacts"
OUT="$TMP/release-upload"
VER=0.1.0

# The stage script's content gate runs the archive's baluard binary, so
# fixtures carry a shim that reports the staged version.
make_cli_zip() {
  local dest="$1"
  mkdir -p "$TMP/clibin"
  printf '#!/bin/sh\necho "baluard %s"\n' "$VER" > "$TMP/clibin/baluard"
  chmod 755 "$TMP/clibin/baluard"
  python3 -c 'import os, sys, zipfile
dest, binary = sys.argv[1:3]
with zipfile.ZipFile(dest, "w", zipfile.ZIP_DEFLATED) as z:
    zi = zipfile.ZipInfo("baluard", (1980, 1, 1, 0, 0, 0))
    zi.compress_type = zipfile.ZIP_DEFLATED
    zi.external_attr = (0o755 << 16) | 0o100755
    z.writestr(zi, open(binary, "rb").read())' "$dest" "$TMP/clibin/baluard"
}

make_artifacts() {
  mkdir -p "$ART"
  : > "$ART/Baluard_${VER}_amd64.AppImage"
  : > "$ART/Baluard_${VER}_amd64.AppImage.sig"
  : > "$ART/Baluard_${VER}_amd64.deb"
  : > "$ART/Baluard_${VER}_amd64.deb.sig"
  : > "$ART/Baluard-${VER}-1.x86_64.rpm"
  : > "$ART/Baluard-${VER}-1.x86_64.rpm.sig"
  make_cli_zip "$ART/baluard-${VER}-linux-amd64.zip"
  : > "$ART/baluard-${VER}-linux-amd64.zip.sig"
  : > "$ART/Baluard_${VER}_x64-setup.exe"
  : > "$ART/Baluard_${VER}_x64-setup.exe.sig"
  : > "$ART/baluard-extension-${VER}-chrome.zip"
  : > "$ART/baluard-extension-${VER}-firefox.zip"
  : > "$ART/baluard-extension-${VER}-chrome.zip.sig"
  : > "$ART/baluard-${VER}-macos-aarch64.zip"
  : > "$ART/SHA256SUMS"
  : > "$ART/SHA256SUMS.sig"
  : > "$ART/checksums.txt"
}

EXPECT=(
  Baluard-amd64.AppImage Baluard-amd64.AppImage.sig
  Baluard-amd64.deb Baluard-amd64.rpm
  Baluard-cli-amd64.zip
  Baluard-amd64-setup.exe Baluard-amd64-setup.exe.sig
  Baluard-android.apk
  Baluard-macos-aarch64.zip
  Baluard-extension-chrome.zip Baluard-extension-firefox.zip
  updater.pub SHA256SUMS SHA256SUMS.sig
)

check_set() {
  local expected_count=$#
  local actual_count
  # Dotfiles are staging metadata (e.g. .staged-version), not assets; the
  # upload glob skips them too.
  actual_count="$(find "$OUT" -maxdepth 1 -type f ! -name '.*' | wc -l)"
  if [[ "$actual_count" -ne "$expected_count" ]]; then
    echo "FAIL: expected $expected_count files in output, got $actual_count:" >&2
    find "$OUT" -maxdepth 1 -type f >&2
    exit 1
  fi
  local f
  for f in "$@"; do
    if [[ ! -f "$OUT/$f" ]]; then
      echo "FAIL: missing staged file $f" >&2
      exit 1
    fi
  done
}

# --- Case 1: happy path (local dist layout + --apk) ---
make_artifacts
: > "$TMP/fake.apk"
SHIM_LOG="$TMP/npx.log"
export SHIM_LOG
PATH="$BIN:$PATH" "$STAGE" \
  --version "$VER" --apk "$TMP/fake.apk" --output "$OUT" "$ART" > "$TMP/out1.log" 2>&1

check_set "${EXPECT[@]}"

# Copy semantics: the staged file must be an independent inode (a later
# in-place rewrite of dist/ must not mutate the staged copy)
src_inode="$(stat -c %i "$ART/Baluard_${VER}_amd64.AppImage")"
dst_inode="$(stat -c %i "$OUT/Baluard-amd64.AppImage")"
if [[ "$src_inode" == "$dst_inode" ]]; then
  echo "FAIL: staged AppImage aliases the source artifact (hardlink)" >&2
  exit 1
fi

# SHA256SUMS must list stable names only
if grep -qF "$VER" "$OUT/SHA256SUMS"; then
  echo "FAIL: SHA256SUMS carries versioned names" >&2
  grep -F "$VER" "$OUT/SHA256SUMS" >&2
  exit 1
fi
if ! grep -q "Baluard-amd64.AppImage" "$OUT/SHA256SUMS"; then
  echo "FAIL: SHA256SUMS misses the AppImage entry" >&2
  exit 1
fi
if ! grep -q "updater.pub" "$OUT/SHA256SUMS"; then
  echo "FAIL: SHA256SUMS misses the updater.pub entry" >&2
  exit 1
fi

# SHA256SUMS got stamped with version:$VER through rsign (F8)
if ! grep -q "version:$VER" "$OUT/SHA256SUMS.sig"; then
  echo "FAIL: SHA256SUMS.sig does not carry version:$VER" >&2
  cat "$OUT/SHA256SUMS.sig" >&2
  exit 1
fi

# Stamping rewrites the updater sigs, so the sums must be computed after the
# stamp, not before
if ! grep -q "version:$VER" "$OUT/Baluard-amd64.AppImage.sig"; then
  echo "FAIL: updater sigs are not version-stamped inside staging" >&2
  cat "$OUT/Baluard-amd64.AppImage.sig" >&2
  exit 1
fi
if ! (cd "$OUT" && sha256sum --status -c SHA256SUMS); then
  echo "FAIL: staged SHA256SUMS does not match the staged bytes" >&2
  (cd "$OUT" && sha256sum -c SHA256SUMS 2>&1 | grep -v ": OK") >&2
  exit 1
fi

# Per-asset sigs of non-updater artifacts must be dropped, updater sigs kept
if [[ -f "$OUT/Baluard-amd64.deb.sig" || -f "$OUT/Baluard-extension-chrome.zip.sig" ]]; then
  echo "FAIL: non-updater per-asset sigs leaked into the release set" >&2
  exit 1
fi

# --- Case 2: idempotent re-run ---
PATH="$BIN:$PATH" "$STAGE" \
  --version "$VER" --apk "$TMP/fake.apk" --output "$OUT" "$ART" > "$TMP/out2.log" 2>&1
check_set "${EXPECT[@]}"

# --- Case 3: CI layout (windows CLI archive name, macos dmg) collision-free ---
rm -rf "$ART" "$OUT"
mkdir -p "$ART"
make_cli_zip "$ART/baluard-${VER}-linux-amd64.zip"
make_cli_zip "$ART/baluard-cli-${VER}-macos-aarch64.zip"
: > "$ART/Baluard_${VER}_aarch64.dmg"
: > "$ART/Baluard_${VER}_aarch64.app.tar.gz"
: > "$ART/Baluard_${VER}_aarch64.app.tar.gz.sig"
make_cli_zip "$ART/baluard-cli-${VER}-windows-x86_64.zip"
PATH="$BIN:$PATH" "$STAGE" \
  --version "$VER" --output "$OUT" "$ART" > "$TMP/out3.log" 2>&1
# The darwin and Windows CLI zips are release artifacts since CLI
# self-update targets their stable names; they must be renamed in, not
# dropped or passed through unmapped.
check_set Baluard-cli-amd64.zip Baluard-cli-darwin-arm64.zip Baluard-arm64.dmg \
  Baluard-arm64.dmg.sig Baluard-arm64.app.tar.gz Baluard-arm64.app.tar.gz.sig Baluard-cli-windows-x86_64.zip \
  updater.pub SHA256SUMS SHA256SUMS.sig
if [[ ! -f "$OUT/Baluard-cli-windows-x86_64.zip" ]]; then
  echo "FAIL: windows CLI zip missing from the release set" >&2
  exit 1
fi
if [[ -f "$OUT/baluard-cli-windows-x86_64.zip" ]]; then
  echo "FAIL: windows CLI zip staged under its unmapped name" >&2
  exit 1
fi

# --- Case 4: the retired versionless CLI name must fail loudly, never
# stage (a stale leftover of it shipped 0.7.5 bytes for every release
# from 0.8.1 through 0.14.0) ---
rm -rf "$ART" "$OUT"
mkdir -p "$ART"
make_cli_zip "$ART/baluard-${VER}-linux-amd64.zip"
: > "$ART/baluard-cli-linux-x86_64.tar.gz"
if PATH="$BIN:$PATH" "$STAGE" \
  --version "$VER" --output "$OUT" "$ART" > "$TMP/out4.log" 2>&1; then
  echo "FAIL: retired versionless CLI tarball must not stage" >&2
  exit 1
fi
if ! grep -q "baluard-cli-linux-x86_64.tar.gz" "$TMP/out4.log"; then
  echo "FAIL: unmapped error must name the retired file" >&2
  cat "$TMP/out4.log" >&2
  exit 1
fi

# --- Case 5: unmapped artifact is a loud failure ---
rm -rf "$ART" "$OUT"
make_artifacts
: > "$ART/Baluard_0.0.9_amd64.deb"
if PATH="$BIN:$PATH" "$STAGE" \
  --version "$VER" --apk "$TMP/fake.apk" --output "$OUT" "$ART" > "$TMP/out5.log" 2>&1; then
  echo "FAIL: unmapped artifact case must exit nonzero" >&2
  exit 1
fi
if ! grep -q "Baluard_0.0.9_amd64.deb" "$TMP/out5.log"; then
  echo "FAIL: unmapped error must name the stray file" >&2
  cat "$TMP/out5.log" >&2
  exit 1
fi
if [[ -d "$OUT" ]]; then
  echo "FAIL: a failed staging must leave no partial output dir" >&2
  exit 1
fi

# --- Case 5b: wrong arch or stale version must NOT pass the pinned rows ---
rm -rf "$ART" "$OUT"
mkdir -p "$ART"
make_cli_zip "$ART/baluard-${VER}-linux-amd64.zip"
: > "$ART/baluard-0.0.9-linux-amd64.tar.gz"
: > "$ART/Baluard_${VER}-1.aarch64.rpm"
: > "$ART/Baluard_0.0.9_aarch64.app.tar.gz"
: > "$ART/Baluard_${VER}_x64.dmg"
if PATH="$BIN:$PATH" "$STAGE" \
  --version "$VER" --output "$OUT" "$ART" > "$TMP/out5b.log" 2>&1; then
  echo "FAIL: wrong-arch/stale-version artifacts must exit nonzero" >&2
  exit 1
fi
for stray in "aarch64.rpm" "0.0.9_aarch64.app.tar.gz" "x64.dmg" "0.0.9-linux-amd64"; do
  if ! grep -q "$stray" "$TMP/out5b.log"; then
    echo "FAIL: unmapped error must name the $stray stray" >&2
    cat "$TMP/out5b.log" >&2
    exit 1
  fi
done

# --- Case 5c: --require refuses an incomplete staged set ---
rm -rf "$ART" "$OUT"
mkdir -p "$ART"
make_cli_zip "$ART/baluard-${VER}-linux-amd64.zip"
if PATH="$BIN:$PATH" "$STAGE" \
  --version "$VER" --require "Baluard-amd64.deb,Baluard-amd64.AppImage" \
  --output "$OUT" "$ART" > "$TMP/out5c.log" 2>&1; then
  echo "FAIL: --require must fail when a required artifact is missing" >&2
  exit 1
fi
if ! grep -q "required artifacts missing" "$TMP/out5c.log"; then
  echo "FAIL: --require error must name the missing set" >&2
  cat "$TMP/out5c.log" >&2
  exit 1
fi

# --- Case 5d: an empty artifacts dir must stay a loud failure (the
# always-present updater.pub staging must not satisfy the mapped-set guard) ---
rm -rf "$ART" "$OUT"
mkdir -p "$ART"
if PATH="$BIN:$PATH" "$STAGE" \
  --version "$VER" --output "$OUT" "$ART" > "$TMP/out5d.log" 2>&1; then
  echo "FAIL: empty artifacts dir must exit nonzero" >&2
  exit 1
fi
if ! grep -q "no artifacts mapped" "$TMP/out5d.log"; then
  echo "FAIL: empty-dir error must name the guard" >&2
  cat "$TMP/out5d.log" >&2
  exit 1
fi
if [[ -d "$OUT" ]]; then
  echo "FAIL: a failed staging must leave no partial output dir" >&2
  exit 1
fi

# --- Case 5: dist/archive-*/ subtrees are pruned, not rejected ---
rm -rf "$ART" "$OUT"
make_artifacts
mkdir -p "$ART/archive-0.0.9"
: > "$ART/archive-0.0.9/Baluard_0.0.9_amd64.deb"
: > "$ART/archive-0.0.9/SHA256SUMS"
PATH="$BIN:$PATH" "$STAGE" \
  --version "$VER" --apk "$TMP/fake.apk" --output "$OUT" "$ART" > "$TMP/out5.log" 2>&1
check_set "${EXPECT[@]}"
if grep -rqF "0.0.9" "$OUT/SHA256SUMS"; then
  echo "FAIL: archived artifacts leaked into the staged sums" >&2
  exit 1
fi

# --- Case 6: missing updater key fails fast before staging ---
rm -rf "$ART" "$OUT"
make_artifacts
if PATH="$BIN:$PATH" BALUARD_UPDATER_KEY="$TMP/no-such-key" \
  "$STAGE" \
  --version "$VER" --output "$OUT" "$ART" > "$TMP/out6.log" 2>&1; then
  echo "FAIL: missing updater key must exit nonzero" >&2
  exit 1
fi
if [[ -d "$OUT" ]]; then
  echo "FAIL: staging must not run when the updater key is missing" >&2
  exit 1
fi

# --- Case 7: a PQ anchor seed produces SHA256SUMS.pqsig via the CLI ---
# The crypto itself is covered by the CLI unit tests; the staging contract
# under test is "seed present -> sidecar staged alongside the sums".
rm -rf "$ART" "$OUT"
make_artifacts
printf 'fake-seed-64-hex-chars-not-a-real-key-0000000000000000000000000000\n' \
  > "$TMP/pq-anchor.key"
cat > "$BIN/baluard" <<'SHIM'
#!/usr/bin/env bash
set -euo pipefail
[[ "${1:-}" == "update-anchor" && "${2:-}" == "sign" ]] || {
  echo "fake baluard: unsupported invocation: $*" >&2
  exit 64
}
# Consume the documented flags; write the sidecar the stage script checks.
# The file to sign is the last positional argument after the flags.
file="${@: -1}"
[[ -n "$file" && "$file" != --* ]] || {
  echo "fake baluard: no file to sign" >&2
  exit 65
}
printf 'untrusted comment: fake PQ anchor signature\nfakehex\n' > "$file.pqsig"
SHIM
chmod +x "$BIN/baluard"
if PATH="$BIN:$PATH" BALUARD_PQ_ANCHOR_KEY="$TMP/pq-anchor.key" \
  BALUARD_CLI="$BIN/baluard" \
  "$STAGE" \
  --version "$VER" --apk "$TMP/fake.apk" --output "$OUT" "$ART" > "$TMP/out7.log" 2>&1; then
  :
else
  echo "FAIL: staging with a PQ anchor seed must succeed" >&2
  cat "$TMP/out7.log" >&2
  exit 1
fi
[[ -s "$OUT/SHA256SUMS.pqsig" ]] || {
  echo "FAIL: SHA256SUMS.pqsig missing after staged signing" >&2
  exit 1
}

echo "PASS: test-stage-release-assets.sh"

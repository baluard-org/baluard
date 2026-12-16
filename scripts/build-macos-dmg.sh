#!/usr/bin/env bash
# Build the macOS drag-to-install DMG from Linux: a stapled Baluard.app in,
# a Developer ID signed, notarized, and stapled Baluard_<version>_aarch64.dmg
# out in dist/.
#
# The volume is assembled with xorriso (must be the patched build that
# writes zero HFS+ type/creator; stock xorriso emits '????' FinderInfo,
# which surfaces as a com.apple.FinderInfo xattr and fails
# `codesign --verify --strict` on the mounted app), wrapped into a UDIF
# with libdmg-hfsplus, and signed/notarized/stapled with rcodesign —
# no macOS host involved.
#
# Machine inputs outside the repo (checked up front):
#   ~/Apps/xorriso-patched/bin/xorriso      patched xorriso (override with
#                                           XORRISO_BIN; patch + build recipe
#                                           in scripts/dmg/)
#   dmg, hdutil on PATH                     libdmg-hfsplus (~/.local/bin)
#   cargo on PATH                           builds scripts/dmg/dsstore-gen
#   ~/Dev/Sign-Keys-Certs/baluard/          Developer ID p12 + password +
#                                           ASC API key (notarization)
#   rcodesign on PATH                       signing + notary
#
# usage: build-macos-dmg.sh <staged-app-dir> <version> [--skip-notarize]
set -euo pipefail

ROOT="$(cd "$(dirname "$0")/.." && pwd)"
VERSION="$(awk -F'"' '/^version = /{print $2; exit}' "$ROOT/Cargo.toml")"
DIST="$ROOT/dist"
LOGDIR="$ROOT/logs"
XORRISO="${XORRISO_BIN:-$HOME/Apps/xorriso-patched/bin/xorriso}"
KEYS_DIR="${BALUARD_SIGN_KEYS:-$HOME/Dev/Sign-Keys-Certs/baluard}"
P12="$KEYS_DIR/developer-id-application.p12"
P12_PASSWORD="$KEYS_DIR/p12-password"
API_KEY="$KEYS_DIR/asc-api-key.json"
WORK="$(mktemp -d)"
trap 'rm -rf "$WORK"' EXIT
SKIP_NOTARIZE=0

mkdir -p "$LOGDIR" "$DIST"

fail() { echo "FAIL: $*" >&2; exit 1; }

usage() { echo "usage: build-macos-dmg.sh <staged-app-dir> <version> [--skip-notarize]" >&2; exit 1; }
[[ $# -ge 2 ]] || usage
APP_SRC="$(cd "$1" && pwd)"
VERSION="$2"
[[ -d "$APP_SRC/Baluard.app" ]] || fail "no Baluard.app under $APP_SRC"
if [[ "${3:-}" == "--skip-notarize" ]]; then
  SKIP_NOTARIZE=1
fi
if [[ ! -f "$P12" || ! -f "$P12_PASSWORD" ]]; then
  fail "ASC API key missing: $API_KEY (or pass --skip-notarize)"
fi

for tool in dmg hdutil rcodesign cargo python3; do
  command -v "$tool" >/dev/null || fail "$tool not on PATH"
done
[[ -x "$XORRISO" ]] || fail "patched xorriso missing at $XORRISO (see scripts/dmg/README.md)"

echo "== stage volume =="
STAGE="$WORK/stage"
mkdir -p "$STAGE/.background"
cp -R "$APP_SRC/Baluard.app" "$STAGE/Baluard.app"
ln -s /Applications "$STAGE/Applications"
cp -p "$ROOT/scripts/dmg/bg.tiff" "$STAGE/.background/bg.tiff"

GEN="$ROOT/scripts/dmg/dsstore-gen/target/release/dsstore-gen"
if [[ ! -x "$GEN" ]]; then
  (cd "$ROOT/scripts/dmg/dsstore-gen" && cargo build --release) \
    > "$LOGDIR/macos-dmg-dsstore-gen.log" 2>&1 || fail "dsstore-gen build (see $LOGDIR/macos-dmg-dsstore-gen.log)"
fi
"$GEN" Baluard.app Baluard 660 400 128 180 200 480 200 "$STAGE/.DS_Store" \
  || fail ".DS_Store generation"

echo "== hfs+ volume =="
SERIAL="$(python3 -c "import zlib; print(f'{zlib.crc32(b\"$VERSION\"):016X}')")"
RAW="$WORK/raw.img"
"$XORRISO" -as mkisofs -hfsplus -V Baluard -hfsplus-serial-no "$SERIAL" \
  -o "$RAW" "$STAGE/" > "$LOGDIR/macos-dmg-xorriso.log" 2>&1 \
  || fail "xorriso volume build (see $LOGDIR/macos-dmg-xorriso.log)"

# xorriso lays out an Apple Partition Map; the Apple_HFS partition holds the
# volume. Parse its start sector instead of hardcoding the offset.
HFS="$WORK/hfs.img"
python3 - "$RAW" "$HFS" <<'PYEOF' || exit 1
import struct, sys
raw, out = sys.argv[1], sys.argv[2]
data = open(raw, "rb").read()
sector = None
for i in range(1, 16):
    entry = data[i * 512:(i + 1) * 512]
    if entry[:2] != b"PM":
        break
    ptype = entry[48:96].split(b"\0")[0]
    if ptype == b"Apple_HFS":
        sector = struct.unpack(">I", entry[8:12])[0]
        break
if sector is None:
    sys.exit("no Apple_HFS partition in APM")
open(out, "wb").write(data[sector * 512:])
PYEOF

echo "== volume battery =="
python3 - "$HFS" <<'PYEOF' || fail "volume carries '????' FinderInfo (stock xorriso?)"
import sys
data = open(sys.argv[1], "rb").read()
sys.exit(1 if data.count(b"\x3f" * 8) else 0)
PYEOF
listing="$(hdutil "$HFS" ls /)" || fail "volume unreadable by hdutil"
grep -q "Applications" <<<"$listing" || fail "Applications symlink missing from volume"
grep -q "Baluard.app" <<<"$listing" || fail "Baluard.app missing from volume"
grep -q ".DS_Store" <<<"$listing" || fail ".DS_Store missing from volume"
grep -q ".background" <<<"$listing" || fail "background missing from volume"
# the copied app must be byte-identical to the stapled one
hdutil "$HFS" extract /Baluard.app/Contents/MacOS/baluard-desktop \
  "$WORK/baluard-desktop.from-volume" >/dev/null 2>&1 \
  || fail "could not extract main executable from volume"
cmp "$APP_SRC/Baluard.app/Contents/MacOS/baluard-desktop" \
  "$WORK/baluard-desktop.from-volume" || fail "executable corrupted through volume"

echo "== dmg wrap =="
DMG_UNSIGNED="$WORK/unsigned.dmg"
dmg build "$HFS" "$DMG_UNSIGNED" > "$LOGDIR/macos-dmg-wrap.log" 2>&1 \
  || fail "dmg wrap (see $LOGDIR/macos-dmg-wrap.log)"

DMG="$WORK/Baluard_${VERSION}_aarch64.dmg"
echo "== codesign (Developer ID) =="
signed=0
for attempt in 1 2 3 4 5; do
  if rcodesign sign \
    --code-signature-flags runtime \
    --p12-file "$P12" \
    --p12-password-file "$P12_PASSWORD" \
    "$DMG_UNSIGNED" "$DMG" > "$LOGDIR/macos-dmg-sign.log" 2>&1
  then
    signed=1
    break
  fi
  echo "rcodesign sign attempt ${attempt}/5 failed for the dmg (tsa/network flake); retrying" >&2
  sleep 5
done
[[ "$signed" -eq 1 ]] || fail "Developer ID signing (see $LOGDIR/macos-dmg-sign.log)"
sig_info="$(rcodesign print-signature-info "$DMG")"
grep -q "signature:" <<<"$sig_info" || fail "dmg carries no signature"

if [[ "$SKIP_NOTARIZE" -eq 1 ]]; then
  echo "notarize skipped (--skip-notarize)"
else
  echo "== notarize =="
  submitted=0
  for attempt in 1 2 3 4 5; do
    if submit_out="$(rcodesign notary-submit --api-key-file "$API_KEY" "$DMG" 2>&1)"; then
      submitted=1
      break
    fi
    echo "notary submit attempt ${attempt}/5 failed (network flake); retrying" >&2
    sleep 8
  done
  [[ "$submitted" -eq 1 ]] || { echo "$submit_out" | tail -n 40 > "$LOGDIR/macos-dmg-notarize.log"; fail "notary submit (see $LOGDIR/macos-dmg-notarize.log)"; }
  submission_id="$(grep -oE '[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}' <<<"$submit_out" | head -1)"
  [[ -n "$submission_id" ]] || fail "could not read submission id from notary submit output"
  echo "submission id: $submission_id"

  wait_ok=0
  for attempt in $(seq 1 20); do
    if rcodesign notary-wait --api-key-file "$API_KEY" --max-wait-seconds 60 "$submission_id" >/dev/null 2>&1; then
      wait_ok=1
      break
    fi
    sleep 10
  done
  [[ "$wait_ok" -eq 1 ]] || fail "notary polling kept failing (network); resume later with: rcodesign notary-wait --api-key-file $API_KEY $submission_id"

  final_state="$(rcodesign notary-list --api-key-file "$API_KEY" 2>/dev/null | grep "$submission_id" | awk '{print $NF}' || true)"
  if [[ "${final_state,,}" != "accepted" ]]; then
    rcodesign notary-log --api-key-file "$API_KEY" "$submission_id" 2>&1 | tail -40 > "$LOGDIR/macos-dmg-notarize.log" || true
    fail "notary verdict is '$final_state', want accepted (see $LOGDIR/macos-dmg-notarize.log)"
  fi
  echo "notary verdict: accepted"

  echo "== staple =="
  stapled=0
  for attempt in 1 2 3 4 5; do
    if rcodesign staple "$DMG" > "$LOGDIR/macos-dmg-staple.log" 2>&1; then
      stapled=1
      break
    fi
    echo "staple attempt ${attempt}/5 failed; retrying" >&2
    sleep 5
  done
  [[ "$stapled" -eq 1 ]] || fail "staple (see $LOGDIR/macos-dmg-staple.log)"
fi

OUT="$DIST/Baluard_${VERSION}_aarch64.dmg"
cp -p "$DMG" "$OUT"
echo "DMG_SHA=$(python3 -c "import hashlib,sys; print(hashlib.sha256(open(sys.argv[1],'rb').read()).hexdigest())" "$OUT")"
echo "DMG_BYTES=$(stat -c%s "$OUT")"
ls -la "$OUT"
echo "DMG_OK ($VERSION)"

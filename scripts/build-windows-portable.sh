#!/usr/bin/env bash
# Build the Baluard Windows portable zip (run-from-USB, no installer, no
# admin). Cross-compiles with cargo-xwin like build-windows-installer.sh,
# skips NSIS. Default shape (ADR0128): bundles the ~2 MB Microsoft
# Evergreen Bootstrapper, and the launcher's startup gate offers the
# per-user install when the machine has no (or too old) WebView2 runtime.
# --bundle-webview2 ships the Fixed Version runtime in WebView2/ instead,
# the offline escape-hatch build (~450 MB); its cab stays hash-pinned in
# scripts/windows-portable/webview2.sha256. Platform: Windows 11 x64.
#
# Portable builds never register the browser-bridge manifests and never
# self-update (BALUARD_PORTABLE gates both in the code). Output:
#   dist/Baluard_<version>_x64-portable.zip
set -euo pipefail

BUNDLE_WEBVIEW2=0
for arg in "$@"; do
  case "$arg" in
    --bundle-webview2) BUNDLE_WEBVIEW2=1 ;;
    *) echo "unknown argument: $arg" >&2; exit 1 ;;
  esac
done

ROOT="$(cd "$(dirname "$0")/.." && pwd)"
TARGET="x86_64-pc-windows-msvc"
TRIPLE="$TARGET"
DIST="$ROOT/dist"
STAGE="$DIST/portable-staging"

cd "$ROOT"

for tool in cargo-xwin cargo npm curl zip; do
  if ! command -v "$tool" >/dev/null 2>&1; then
    echo "missing tool: $tool" >&2
    case "$tool" in
      cargo-xwin) echo "  cargo install --locked cargo-xwin" >&2 ;;
      zip)        echo "  Fedora: sudo dnf install zip" >&2 ;;
    esac
    exit 1
  fi
done

if ! rustc --target "$TARGET" --print cfg >/dev/null 2>&1; then
  echo "missing Rust target: $TARGET (rustup target add $TARGET)" >&2
  exit 1
fi

VERSION="$(awk -F'"' '/^\[workspace.package\]/{section=1; next} section && /^version =/{print $2; exit}' "$ROOT/Cargo.toml")"
[[ "$VERSION" =~ ^[0-9]+\.[0-9]+\.[0-9]+(-[0-9A-Za-z.]+)?$ ]] \
  || { echo "cannot read workspace version from $ROOT/Cargo.toml" >&2; exit 1; }

# Release-parity environment: provider OAuth client IDs bake into the
# daemon binary at compile time (same as the installer leg). No updater
# signing key here: --no-bundle produces no updater artifacts, and the
# zip itself is signed afterwards by scripts/sign-release-artifacts.sh.
sec() { grep -m1 "^\(export \)\?$1=" ~/.secrets | cut -d= -f2- | sed -E "s/^\"(.*)\"\$/\1/; s/^'(.*)'\$/\1/"; }
export BALUARD_GITLAB_CLIENT_ID="$(sec BALUARD_GITLAB_CLIENT_ID)"
export BALUARD_CODEBERG_CLIENT_ID="$(sec BALUARD_CODEBERG_CLIENT_ID)"
export BALUARD_BITBUCKET_CLIENT_ID="$(sec BALUARD_BITBUCKET_CLIENT_ID)"
export BALUARD_BITBUCKET_CLIENT_SECRET="$(sec BALUARD_BITBUCKET_CLIENT_SECRET)"
[[ -n "$BALUARD_GITLAB_CLIENT_ID" && -n "$BALUARD_CODEBERG_CLIENT_ID" && -n "$BALUARD_BITBUCKET_CLIENT_ID" && -n "$BALUARD_BITBUCKET_CLIENT_SECRET" ]] \
  || { echo "provider client ids missing or empty in ~/.secrets" >&2; exit 1; }

echo "Cross-compiling Windows sidecars ($TRIPLE)..."
cargo xwin build --release --target "$TARGET" \
  -p baluard-daemon -p baluard-cli -p baluard-nmh -p baluard-portable-launcher \
  --features baluard-daemon/fido2,baluard-daemon/hw-seal,baluard-cli/fido2,baluard-cli/hw-seal

# The tauri build resolves externalBin from this directory; keep it in sync
# with the freshly built sidecars (the installer leg does the same).
BIN_DIR="desktop/src-tauri/binaries"
mkdir -p "$BIN_DIR"
cp "target/$TARGET/release/baluard-daemon.exe" "$BIN_DIR/baluard-daemon-$TRIPLE.exe"
cp "target/$TARGET/release/baluard.exe" "$BIN_DIR/baluard-$TRIPLE.exe"
cp "target/$TARGET/release/baluard-nmh.exe" "$BIN_DIR/baluard-nmh-$TRIPLE.exe"

for var_val in "$BALUARD_GITLAB_CLIENT_ID" "$BALUARD_CODEBERG_CLIENT_ID" "$BALUARD_BITBUCKET_CLIENT_ID" "$BALUARD_BITBUCKET_CLIENT_SECRET"; do
  grep -aq "$var_val" "$BIN_DIR/baluard-daemon-$TRIPLE.exe" \
    || { echo "provider credentials missing from $BIN_DIR/baluard-daemon-$TRIPLE.exe" >&2; exit 1; }
done

echo "Building desktop app (no bundle)..."
(cd desktop && npm run tauri build -- --no-bundle --runner cargo-xwin --target "$TARGET")

REL="src-tauri/target/$TARGET/release"
DESKTOP_EXE="$ROOT/desktop/$REL/baluard-desktop.exe"
[[ -f "$DESKTOP_EXE" ]] || { echo "desktop exe missing: $DESKTOP_EXE" >&2; exit 1; }

# WebView2 payload (ADR0128). Default: the Evergreen Bootstrapper from
# Microsoft's fwlink, PE-checked and sha256-logged (runtime verification
# of its Authenticode signature is the launcher's job). --bundle-webview2:
# the Fixed Version runtime, newest x64 cab scraped from the downloads
# page and hash-checked against the pin file.
WV2_CACHE="$ROOT/target/wv2-fixed"
mkdir -p "$WV2_CACHE"
if [[ "$BUNDLE_WEBVIEW2" == 1 ]]; then
  for tool in 7z python3; do
    command -v "$tool" >/dev/null 2>&1 \
      || { echo "--bundle-webview2 needs $tool" >&2; exit 1; }
  done
  PAGE_FILE="$WV2_CACHE/page.html"
  curl -fsSL --max-time 60 https://developer.microsoft.com/en-us/microsoft-edge/webview2/ -o "$PAGE_FILE"
  CAB_URL="$(python3 "$ROOT/scripts/lib/wv2_cab_url.py" "$PAGE_FILE")"
  [[ -n "$CAB_URL" ]] || { echo "no WebView2 Fixed Version x64 cab URL found on the downloads page" >&2; exit 1; }
  WV2_VERSION="$(sed -E 's/.*FixedVersionRuntime\.([0-9.]+)\.x64\.cab/\1/' <<<"$CAB_URL")"
  CAB="$WV2_CACHE/Microsoft.WebView2.FixedVersionRuntime.$WV2_VERSION.x64.cab"
  if [[ ! -f "$CAB" ]]; then
    echo "Downloading WebView2 Fixed Version $WV2_VERSION..."
    curl -fsSL --max-time 600 -o "$CAB.part" "$CAB_URL" && mv "$CAB.part" "$CAB"
  fi
  ( cd "$WV2_CACHE" && grep -F "$(basename "$CAB")" "$ROOT/scripts/windows-portable/webview2.sha256" | sed 's/\r$//' | sha256sum -c - ) \
    || { echo "cab hash not pinned or mismatched; update scripts/windows-portable/webview2.sha256 only after review:" >&2; sha256sum "$CAB" >&2; exit 1; }

  EXTRACT="$WV2_CACHE/extract-$WV2_VERSION"
  rm -rf "$EXTRACT"
  mkdir -p "$EXTRACT"
  7z x -y -o"$EXTRACT" "$CAB" >/dev/null
  RUNTIME_DIR="$(find "$EXTRACT" -maxdepth 2 -type d -name 'Microsoft.WebView2.FixedVersionRuntime.*' | head -1)"
  [[ -n "$RUNTIME_DIR" && -f "$RUNTIME_DIR/msedgewebview2.exe" ]] \
    || { echo "runtime folder or msedgewebview2.exe missing after cab extraction" >&2; exit 1; }
else
  BOOTSTRAP="$WV2_CACHE/MicrosoftEdgeWebview2Setup.exe"
  echo "Downloading the WebView2 Evergreen Bootstrapper..."
  curl -fsSL --max-time 120 -o "$BOOTSTRAP.part" 'https://go.microsoft.com/fwlink/p/?LinkId=2124703' \
    || { echo "bootstrapper download failed" >&2; exit 1; }
  mv "$BOOTSTRAP.part" "$BOOTSTRAP"
  [[ "$(head -c 2 "$BOOTSTRAP")" == "MZ" ]] \
    || { echo "bootstrapper download is not a Windows executable" >&2; exit 1; }
  [[ "$(stat -c%s "$BOOTSTRAP")" -gt 1000000 ]] \
    || { echo "bootstrapper download is suspiciously small" >&2; exit 1; }
  echo "bootstrapper sha256: $(sha256sum "$BOOTSTRAP" | cut -d' ' -f1)"
fi

echo "Assembling portable staging..."
rm -rf "$STAGE"
mkdir -p "$STAGE/Baluard"
APP="$STAGE/Baluard"
cp "$DESKTOP_EXE" "$APP/"
for side in baluard-daemon baluard baluard-nmh baluard-portable; do
  cp "$ROOT/target/$TARGET/release/$side.exe" "$APP/"
done
cp "$ROOT/scripts/windows-portable/README.txt" "$APP/"
if [[ "$BUNDLE_WEBVIEW2" == 1 ]]; then
  mkdir -p "$APP/WebView2"
  cp -a "$RUNTIME_DIR/." "$APP/WebView2/"
else
  cp "$BOOTSTRAP" "$APP/"
fi

ZIP="$DIST/Baluard_${VERSION}_x64-portable.zip"
mkdir -p "$DIST"
rm -f "$ZIP"
(cd "$STAGE" && zip -qr "$ZIP" Baluard/)
rm -rf "$STAGE"   # staging residue would trip stage-release-assets' unmapped audit

if [[ "$BUNDLE_WEBVIEW2" == 1 ]]; then
  echo "portable zip: $ZIP (bundled WebView2 $WV2_VERSION)"
else
  echo "portable zip: $ZIP (Evergreen Bootstrapper)"
fi
ls -lh "$ZIP"

#!/usr/bin/env bash
#
# build-ios-xcframework.sh — cross-compile baluard-uniffi for iOS + Simulator,
# generate Swift UniFFI bindings, and package BaluardCore.xcframework.
#
# Usage:
#   ./mobile/scripts/build-ios-xcframework.sh                # full features (main app)
#   ./mobile/scripts/build-ios-xcframework.sh --no-p2p       # --no-default-features (autofill extension)
#
# Requires a macOS host with Xcode and rustup targets:
#   rustup target add aarch64-apple-ios aarch64-apple-ios-simulator x86_64-apple-ios-simulator
set -euo pipefail

if [[ "$(uname -s)" != "Darwin" ]]; then
  echo "ERROR: BaluardCore.xcframework must be built on macOS with Xcode." >&2
  exit 1
fi

NO_P2P=0
if [[ "${1:-}" == "--no-p2p" || "${1:-}" == "--extension" ]]; then
  NO_P2P=1
elif [[ -n "${1:-}" ]]; then
  echo "Usage: $0 [--no-p2p]" >&2
  exit 1
fi

SCRIPT_DIR="$(cd "$(dirname "$0")" && pwd)"
MOBILE_DIR="$(cd "$SCRIPT_DIR/.." && pwd)"
REPO_ROOT="$(cd "$MOBILE_DIR/.." && pwd)"

export IPHONEOS_DEPLOYMENT_TARGET="17.0"

# Guard against Homebrew rust shadowing rustup (docs/dev/dev-setup-mobile.md Gotcha 1).
if command -v rustup >/dev/null 2>&1; then
  RUSTC="${RUSTC:-$(rustup which rustc)}"
  export RUSTC
fi

TARGETS=(
  "aarch64-apple-ios"
  "aarch64-apple-ios-simulator"
  "x86_64-apple-ios-simulator"
)

INSTALLED_TARGETS="$(rustup target list --installed)"
for t in "${TARGETS[@]}"; do
  if ! grep -qx "$t" <<<"$INSTALLED_TARGETS"; then
    echo "ERROR: Missing Rust target '$t'. Run: rustup target add ${TARGETS[*]}" >&2
    exit 1
  fi
done

CARGO_ARGS=(rustc -p baluard-uniffi --release --crate-type staticlib)
OUT_NAME="BaluardCore"
if (( NO_P2P )); then
  CARGO_ARGS+=(--no-default-features)
  OUT_NAME="BaluardCoreExtension"
fi

build_target() {
  local target="$1"
  local sdk="$2"
  local arch_flag="$3"
  local sdk_path
  sdk_path="$(xcrun --sdk "$sdk" --show-sdk-path)"
  local cc
  cc="$(xcrun --sdk "$sdk" --find clang)"
  local ar
  ar="$(xcrun --sdk "$sdk" --find ar)"

  echo "==> Building baluard-uniffi ($target, sdk=$sdk)..."
  (
    cd "$REPO_ROOT"
    SDKROOT="$sdk_path" \
    CC="$cc" \
    AR="$ar" \
    CFLAGS="-isysroot $sdk_path -arch $arch_flag -mios-version-min=$IPHONEOS_DEPLOYMENT_TARGET" \
    cargo "${CARGO_ARGS[@]}" --target "$target"
  )
}

build_target "aarch64-apple-ios" "iphoneos" "arm64"
build_target "aarch64-apple-ios-simulator" "iphonesimulator" "arm64"
build_target "x86_64-apple-ios-simulator" "iphonesimulator" "x86_64"

STAGE_DIR="$(mktemp -d)"
trap 'rm -rf "$STAGE_DIR"' EXIT

SIM_FAT_DIR="$STAGE_DIR/sim-fat"
HEADERS_DIR="$STAGE_DIR/headers"
SWIFT_GEN_DIR="$STAGE_DIR/swift-gen"
mkdir -p "$SIM_FAT_DIR" "$HEADERS_DIR" "$SWIFT_GEN_DIR"

IOS_ARM64_LIB="$REPO_ROOT/target/aarch64-apple-ios/release/libbaluard_uniffi.a"
SIM_ARM64_LIB="$REPO_ROOT/target/aarch64-apple-ios-simulator/release/libbaluard_uniffi.a"
SIM_X64_LIB="$REPO_ROOT/target/x86_64-apple-ios-simulator/release/libbaluard_uniffi.a"
SIM_FAT_LIB="$SIM_FAT_DIR/libbaluard_uniffi.a"

echo "==> Creating universal simulator archive via lipo..."
lipo -create "$SIM_ARM64_LIB" "$SIM_X64_LIB" -output "$SIM_FAT_LIB"

echo "==> Generating Swift bindings..."
"$SCRIPT_DIR/regen-bindings.sh" --swift "$SWIFT_GEN_DIR"

cp "$SWIFT_GEN_DIR/BaluardCoreFFI.h" "$HEADERS_DIR/BaluardCoreFFI.h"
cp "$SWIFT_GEN_DIR/BaluardCoreFFI.modulemap" "$HEADERS_DIR/module.modulemap"

OUT_BASE="$MOBILE_DIR/iosApp/Frameworks"
XCFRAMEWORK_OUT="$OUT_BASE/${OUT_NAME}.xcframework"
SWIFT_OUT_DIR="$MOBILE_DIR/iosApp/BaluardCore/Generated"
mkdir -p "$OUT_BASE" "$SWIFT_OUT_DIR"
rm -rf "$XCFRAMEWORK_OUT"

echo "==> Packaging $XCFRAMEWORK_OUT..."
xcodebuild -create-xcframework \
  -library "$IOS_ARM64_LIB" -headers "$HEADERS_DIR" \
  -library "$SIM_FAT_LIB" -headers "$HEADERS_DIR" \
  -output "$XCFRAMEWORK_OUT"

cp "$SWIFT_GEN_DIR/BaluardCore.swift" "$SWIFT_OUT_DIR/BaluardCore.swift"
cp "$SWIFT_GEN_DIR/BaluardCoreFFI.h" "$SWIFT_OUT_DIR/BaluardCoreFFI.h"
cp "$SWIFT_GEN_DIR/BaluardCoreFFI.modulemap" "$SWIFT_OUT_DIR/BaluardCoreFFI.modulemap"

echo "==> Built:"
echo "    $XCFRAMEWORK_OUT"
echo "    $SWIFT_OUT_DIR/BaluardCore.swift"

#!/usr/bin/env bash
#
# run-ios-sim.sh — build Baluard.app for iOS Simulator, boot a simulator,
# install the app, and launch it (macOS + Xcode required).
#
# Usage:
#   ./mobile/scripts/run-ios-sim.sh                  # first available iPhone
#   ./mobile/scripts/run-ios-sim.sh "iPhone 16 Pro"  # specific device name
set -euo pipefail

if [[ "$(uname -s)" != "Darwin" ]]; then
  echo "ERROR: iOS Simulator can only be launched on macOS with Xcode." >&2
  exit 1
fi

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
MOBILE_DIR="$(cd "${SCRIPT_DIR}/.." && pwd)"
PROJECT_PATH="${MOBILE_DIR}/iosApp/Baluard.xcodeproj"
DERIVED_DATA="${MOBILE_DIR}/iosApp/build/sim-derived"
BUNDLE_ID="app.baluard.mobile"
DEVICE_NAME="${1:-${IOS_SIM_DEVICE:-}}"

if [[ ! -d "${MOBILE_DIR}/iosApp/Frameworks/BaluardCore.xcframework" ]]; then
  echo "ERROR: BaluardCore.xcframework missing. Run 'just ios-xcframework' first." >&2
  exit 1
fi

pick_simulator_udid() {
  python3 - "$DEVICE_NAME" <<'PY'
import json, subprocess, sys

target = sys.argv[1].strip()
raw = subprocess.check_output(["xcrun", "simctl", "list", "devices", "available", "-j"])
data = json.loads(raw)
devices = []
for runtime, devs in sorted(data.get("devices", {}).items(), reverse=True):
    if "iOS" not in runtime:
        continue
    for d in devs:
        if d.get("isAvailable"):
            devices.append(d)

if not devices:
    sys.exit(2)

if target:
    for d in devices:
        if d["name"] == target or d["udid"] == target:
            print(d["udid"])
            sys.exit(0)
    print(f"ERROR: No available iOS simulator matching '{target}'.", file=sys.stderr)
    sys.exit(3)

booted = [d for d in devices if d.get("state") == "Booted"]
if booted:
    print(booted[0]["udid"])
    sys.exit(0)

iphones = [d for d in devices if "iPhone" in d.get("name", "")]
print((iphones or devices)[0]["udid"])
PY
}

UDID=""
if ! UDID="$(pick_simulator_udid)"; then
  rc=$?
  if [[ "$rc" -eq 2 ]]; then
    echo "ERROR: No available iOS Simulator runtime/devices found." >&2
    echo "Install one in Xcode (Settings > Components) or run: xcodebuild -downloadPlatform iOS" >&2
  fi
  exit "$rc"
fi

echo "Using simulator: $UDID"
xcrun simctl boot "$UDID" 2>/dev/null || true
open -a Simulator --args -CurrentDeviceUDID "$UDID" 2>/dev/null \
  || open -a DeviceHub 2>/dev/null \
  || true
xcrun simctl bootstatus "$UDID" -b

# Ad-hoc signing keeps the app-group container registered across reinstalls;
# CODE_SIGNING_ALLOWED=NO builds lose it and the AutoFill extension loses the
# vaults (2026-12-02).
xcodebuild \
  -project "$PROJECT_PATH" \
  -scheme Baluard \
  -destination "id=${UDID}" \
  -derivedDataPath "$DERIVED_DATA" \
  CODE_SIGN_IDENTITY="-" \
  build

APP_PATH="${DERIVED_DATA}/Build/Products/Debug-iphonesimulator/Baluard.app"
if [[ ! -d "$APP_PATH" ]]; then
  echo "ERROR: Built app not found at $APP_PATH" >&2
  exit 1
fi

xcrun simctl install "$UDID" "$APP_PATH"

# Ad-hoc installs keep the App Group; a missing group means the AutoFill extension
# cannot see vaults and ios-sim-seed will refuse - surface it here, not only at seed time.
if ! xcrun simctl get_app_container "$UDID" "$BUNDLE_ID" group.app.baluard.mobile >/dev/null 2>&1; then
  echo "WARNING: no App Group container on simulator $UDID after install." >&2
fi

xcrun simctl launch "$UDID" "$BUNDLE_ID"

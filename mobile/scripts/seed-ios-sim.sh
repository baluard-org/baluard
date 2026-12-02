#!/usr/bin/env bash
#
# seed-ios-sim.sh — seed the personal + work demo vaults (password: baluard99)
# and push them into the running/target iOS Simulator's Baluard container.
#
# Usage:
#   ./mobile/scripts/seed-ios-sim.sh                  # booted or first available iPhone
#   ./mobile/scripts/seed-ios-sim.sh "iPhone 17"      # specific device name or UDID
set -euo pipefail

if [[ "$(uname -s)" != "Darwin" ]]; then
  echo "ERROR: iOS Simulator seeding can only run on macOS." >&2
  exit 1
fi

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
REPO_ROOT="$(cd "${SCRIPT_DIR}/../.." && pwd)"
BUNDLE_ID="app.baluard.mobile"
APP_GROUP_ID="group.app.baluard.mobile"
DEVICE_NAME="${1:-${IOS_SIM_DEVICE:-}}"

if [[ ! -x "${REPO_ROOT}/target/release/baluard" ]]; then
  echo "ERROR: target/release/baluard missing. Run 'cargo build --release -p baluard-cli' or 'just ios-sim-seed'." >&2
  exit 1
fi

UDID="$(python3 - "$DEVICE_NAME" <<'PY'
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
)"

xcrun simctl boot "$UDID" 2>/dev/null || true
xcrun simctl bootstatus "$UDID" -b

DATA_DIR="$(xcrun simctl get_app_container "$UDID" "$BUNDLE_ID" data 2>/dev/null || true)"
if [[ -z "$DATA_DIR" ]]; then
  echo "ERROR: $BUNDLE_ID is not installed on simulator $UDID. Run 'just ios-sim' first." >&2
  exit 1
fi

GROUP_DIR="$(xcrun simctl get_app_container "$UDID" "$BUNDLE_ID" "$APP_GROUP_ID" 2>/dev/null || true)"
if [[ -n "$GROUP_DIR" ]]; then
  TARGET_ROOT="${GROUP_DIR}/baluard"
  PREFS_PLIST="${GROUP_DIR}/Library/Preferences/${APP_GROUP_ID}.plist"
else
  # The AutoFill extension reads vaults only from the App Group container; seeding
  # the app-private fallback would look fine in the app and stay invisible to it.
  echo "ERROR: no App Group container for $APP_GROUP_ID on simulator $UDID." >&2
  echo "Unsigned installs get none - rebuild with ad-hoc signing first (just ios-sim)." >&2
  exit 1
fi

TMP_DATA="$(mktemp -d)"
trap 'rm -rf "$TMP_DATA"' EXIT

echo "Seeding demo vaults into scratch directory..."
(cd "$REPO_ROOT" && bash scripts/seed-demo.sh "$TMP_DATA" --yes)

echo "Pushing demo vaults into simulator $UDID..."
xcrun simctl terminate "$UDID" "$BUNDLE_ID" 2>/dev/null || true

mkdir -p "${TARGET_ROOT}/vaults"
for slug in baluard-personal baluard-work; do
  rm -rf "${TARGET_ROOT}/vaults/${slug}"
  cp -R "${TMP_DATA}/vaults/${slug}" "${TARGET_ROOT}/vaults/${slug}"
done

# Both writes are required (2026-12-02): the plist file is what the app's suite
# resolves to in the group container, and the defaults write replaces the empty
# domain cfprefsd cached from the app's earlier reads. Either alone leaves onboarding.
mkdir -p "$(dirname "$PREFS_PLIST")"
if [[ ! -f "$PREFS_PLIST" ]]; then
  plutil -create binary1 "$PREFS_PLIST"
fi
plutil -replace activeVaultPath -string "${TARGET_ROOT}/vaults/baluard-personal" "$PREFS_PLIST"
xcrun simctl spawn "$UDID" defaults write "$APP_GROUP_ID" activeVaultPath "${TARGET_ROOT}/vaults/baluard-personal"

xcrun simctl launch "$UDID" "$BUNDLE_ID"
echo "Seeded baluard-personal and baluard-work (master password: baluard99)."

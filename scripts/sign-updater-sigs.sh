#!/usr/bin/env bash
# Re-sign updater artifacts and SHA256SUMS with version-bearing trusted comments.
#
# Usage: scripts/sign-updater-sigs.sh --version <X.Y.Z> [--only-sums] <artifacts-dir>
#
# Requires: rsign (cargo install rsign2) and python3 (to unwrap the
# base64-wrapped Tauri key once per run).

set -euo pipefail

RSIGN="${RSIGN:-rsign}"
UPDATER_KEY="${BALUARD_UPDATER_KEY:-$HOME/.tauri/baluard-updater.key}"

usage() {
	echo "usage: $0 --version <X.Y.Z> [--only-sums] <artifacts-dir>" >&2
	exit 2
}

VERSION=""
ONLY_SUMS=0
DIR=""
while [[ $# -gt 0 ]]; do
	case "$1" in
	--version)
		VERSION="${2:?}"
		shift 2
		;;
	--only-sums)
		ONLY_SUMS=1
		shift
		;;
	-*) usage ;;
	*)
		DIR="$1"
		shift
		;;
	esac
done

[[ -n "$VERSION" && -n "$DIR" ]] || usage
[[ -d "$DIR" ]] || {
	echo "artifacts dir missing: $DIR" >&2
	exit 1
}

command -v "$RSIGN" >/dev/null || {
	echo "rsign not found; install with: cargo install --locked rsign2" >&2
	exit 1
}
if [[ -z "${TAURI_SIGNING_PRIVATE_KEY:-}" && ! -f "$UPDATER_KEY" ]]; then
	echo "updater key missing: $UPDATER_KEY (set BALUARD_UPDATER_KEY or TAURI_SIGNING_PRIVATE_KEY)" >&2
	exit 1
fi

TMP="$(mktemp -d)"
trap 'rm -rf "$TMP"' EXIT

# The Tauri key file is the base64 wrapping of the rsign secret-key
# document; rsign needs the document itself.
if [[ -n "${TAURI_SIGNING_PRIVATE_KEY:-}" ]]; then
	printf '%s' "$TAURI_SIGNING_PRIVATE_KEY" > "$TMP/wrapped.key"
else
	cp "$UPDATER_KEY" "$TMP/wrapped.key"
fi
python3 - "$TMP/wrapped.key" "$TMP/inner.key" <<'PYEOF'
import base64, sys
raw = open(sys.argv[1]).read()
doc = base64.b64decode("".join(raw.split()))
if not doc.startswith(b"untrusted comment:"):
    sys.exit("unexpected updater key format: not a wrapped rsign secret key")
open(sys.argv[2], "wb").write(doc)
PYEOF
chmod 600 "$TMP/inner.key"

STAMPED=0
shopt -s nullglob
if [[ "$ONLY_SUMS" -eq 1 ]]; then
	targets=("$DIR/SHA256SUMS")
else
	targets=("$DIR"/*.AppImage "$DIR"/*.app.tar.gz "$DIR"/*-setup.exe "$DIR"/*-portable.zip "$DIR"/*.dmg "$DIR"/SHA256SUMS)
fi
for artifact in "${targets[@]}"; do
	base="$(basename "$artifact")"
	sig="$artifact.sig"
	[[ -f "$artifact" ]] || continue
	tmpsig="$TMP/$base.sig"
	"$RSIGN" sign -W -s "$TMP/inner.key" \
		-t "timestamp:$(date +%s)	file:$base	version:$VERSION" \
		-x "$tmpsig" "$artifact"
	mv "$tmpsig" "$sig"
	STAMPED=$((STAMPED + 1))
done

if [[ "$STAMPED" -eq 0 ]]; then
	echo "no updater artifacts found in $DIR" >&2
	exit 1
fi
echo "stamped $STAMPED updater signatures with version $VERSION"

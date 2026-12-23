#!/usr/bin/env bash
# Build the CLI/daemon zip archive that `baluard self-update` downloads and
# the mise backend consumes. The filename carries the workspace version
# so a stale leftover in dist/ can never shadow a fresh build; the
# stage map matches versioned CLI names only.
set -euo pipefail
SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
ROOT="$(cd "$SCRIPT_DIR/.." && pwd)"
VER="$(sed -nE 's/^version = "(.*)"/\1/p' "$ROOT/Cargo.toml" | head -1)"
[[ -n "$VER" ]] || { echo "workspace version not found in Cargo.toml" >&2; exit 1; }
OUT="$ROOT/dist"
mkdir -p "$OUT"
TARGET="$OUT/baluard-${VER}-linux-amd64.zip"

cd "$ROOT"
cargo build --release -p baluard-daemon -p baluard-cli \
  --features baluard-daemon/fido2,baluard-daemon/hw-seal,baluard-cli/fido2,baluard-cli/hw-seal

cli_version="$(./target/release/baluard --version)"
[[ "$cli_version" == "baluard $VER" ]] ||
  { echo "CLI version mismatch: got '$cli_version', want 'baluard $VER'" >&2; exit 1; }
daemon_version="$(./target/release/baluard-daemon --build-info |
  sed -nE 's/.*"version":"([^"]*)".*/\1/p')"
[[ "$daemon_version" == "$VER" ]] ||
  { echo "daemon version mismatch: got '$daemon_version', want $VER" >&2; exit 1; }

python3 - "$ROOT/target/release" "$TARGET" <<'PYEOF'
import os, sys, zipfile
src, out = sys.argv[1:3]
with zipfile.ZipFile(out, "w", zipfile.ZIP_DEFLATED) as z:
    for name in ("baluard", "baluard-daemon"):
        full = os.path.join(src, name)
        zi = zipfile.ZipInfo(name, (1980, 1, 1, 0, 0, 0))
        zi.create_system = 3
        zi.compress_type = zipfile.ZIP_DEFLATED
        zi.external_attr = 0o100755 << 16
        with open(full, "rb") as fh:
            z.writestr(zi, fh.read())
PYEOF
echo "wrote $TARGET (cli $cli_version, daemon $daemon_version)"

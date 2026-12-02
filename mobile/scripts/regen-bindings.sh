#!/usr/bin/env bash
#
# regen-bindings.sh — regenerate the committed UniFFI Kotlin (and optional Swift) bindings.
#
# Run ONLY when the baluard-uniffi Rust API changes. The Kotlin bindings are committed
# and in sync by default; regenerating unnecessarily churns the file.
#
# Usage:
#   ./regen-bindings.sh            # Kotlin + KMP FFI bridge (default)
#   ./regen-bindings.sh --kotlin   # Kotlin + KMP FFI bridge
#   ./regen-bindings.sh --swift [OUT_DIR]   # Swift bindings (.swift, .h, .modulemap)
#   ./regen-bindings.sh --all [SWIFT_OUT]   # Both Kotlin and Swift
#
# UniFFI 0.33 ships no standalone bindgen binary, so this builds a one-off runner
# in a temp dir (kept out of the repo) that calls uniffi_bindgen::bindings::generate.
# See docs/dev/dev-setup-mobile.md Step 5.
set -euo pipefail

MODE="kotlin"
SWIFT_OUT_DIR=""
if [[ "${1:-}" == "--kotlin" ]]; then
  MODE="kotlin"
elif [[ "${1:-}" == "--swift" ]]; then
  MODE="swift"
  SWIFT_OUT_DIR="${2:-}"
elif [[ "${1:-}" == "--all" ]]; then
  MODE="all"
  SWIFT_OUT_DIR="${2:-}"
fi

SCRIPT_DIR="$(cd "$(dirname "$0")" && pwd)"
MOBILE_DIR="$(cd "$SCRIPT_DIR/.." && pwd)"
REPO_ROOT="$(cd "$MOBILE_DIR/.." && pwd)"

CRATE="$REPO_ROOT/crates/baluard-uniffi"
UNIFFI_TOML="$CRATE/src/uniffi.toml"
OUT_DIR="$MOBILE_DIR/shared/src/androidMain/kotlin"
SWIFT_OUT_DIR="${SWIFT_OUT_DIR:-$MOBILE_DIR/iosApp/BaluardCore/Generated}"

[[ -f "$UNIFFI_TOML" ]] || { echo "ERROR: $UNIFFI_TOML missing" >&2; exit 1; }

# Self-heal stale sys-crate link paths before the host build. Homebrew
# upgrades (e.g. libgit2 1.9.6 -> 1.9.7) delete the Cellar dir that a
# *-sys build script cached as an -L search path; the next host link then
# dies with `ld: library 'git2' not found` pointing at the dead path.
# Scan build outputs for nonexistent link-search paths and clean the
# offending crate so its build script re-runs against the live prefix.
clean_stale_sys_crates() {
  local builds="$REPO_ROOT/target/release/build"
  [[ -d "$builds" ]] || return 0
  local out crate name cleaned=0
  for out in "$builds"/*/output; do
    [[ -f "$out" ]] || continue
    crate="$(basename "$(dirname "$out")")"   # e.g. libgit2-sys-8d5f5675
    [[ "$crate" == *-sys-* ]] || continue
    name="${crate%-*}"                           # e.g. libgit2-sys
    while IFS= read -r p; do
      [[ -n "$p" ]] || continue
      if [[ ! -e "$p" ]]; then
        echo "==> Stale link path '$p' in $name build output (brew upgrade?)"
        echo "    -> cargo clean -p $name"
        ( cd "$REPO_ROOT" && cargo clean -p "$name" )
        cleaned=1
        break
      fi
    done < <(grep -oE 'cargo:rustc-link-search=native=[^ ]+' "$out" 2>/dev/null \
             | sed 's/^cargo:rustc-link-search=native=//' || true)
  done
  (( cleaned )) && echo "    (build scripts will re-run on the next build)"
  return 0
}
clean_stale_sys_crates

echo "==> Building host cdylib..."
# A Linux-style OPENSSL_DIR=/usr in the shell breaks openssl-sys on macOS
# because /usr/include does not exist; let openssl-sys auto-detect Homebrew.
if [[ "$(uname -s)" == "Darwin" && -n "${OPENSSL_DIR:-}" && ! -d "${OPENSSL_DIR}/include" ]]; then
  unset OPENSSL_DIR OPENSSL_LIB_DIR OPENSSL_INCLUDE_DIR
fi
( cd "$REPO_ROOT" && cargo build -p baluard-uniffi --release )
# Pick the extension matching the host OS. A Linux target dir can carry a
# stale foreign .dylib (copied from a macOS host); picking by glob order would
# silently generate bindings from that stale artifact.
DYLIB_EXT="so"
[[ "$(uname -s)" == "Darwin" ]] && DYLIB_EXT="dylib"
DYLIB="$REPO_ROOT/target/release/libbaluard_uniffi.$DYLIB_EXT"
[[ -f "$DYLIB" ]] || { echo "ERROR: $DYLIB not built" >&2; exit 1; }

RUNNER_DIR="$(mktemp -d)/uniffi-bindgen-runner"
mkdir -p "$RUNNER_DIR/src"

cat > "$RUNNER_DIR/Cargo.toml" <<'EOF'
[package]
name = "uniffi-bindgen-runner"
version = "0.0.0"
edition = "2021"
publish = false

[[bin]]
name = "uniffi-bindgen-runner"
path = "src/main.rs"

[dependencies]
uniffi_bindgen = "=0.33.0"
anyhow = "1"
camino = "1"
EOF

cat > "$RUNNER_DIR/src/main.rs" <<'EOF'
// Usage: uniffi-bindgen-runner <kotlin|swift> <cdylib> <out_dir> <uniffi.toml>
use anyhow::{anyhow, Result};
use camino::Utf8Path;
use std::path::PathBuf;

fn main() -> Result<()> {
    let mut args = std::env::args().skip(1);
    let lang_arg = args.next().ok_or_else(|| anyhow!("usage: <kotlin|swift> <cdylib> <out_dir> <uniffi.toml>"))?;
    let library = PathBuf::from(args.next().ok_or_else(|| anyhow!("missing <cdylib>"))?);
    let out_dir  = PathBuf::from(args.next().ok_or_else(|| anyhow!("missing <out_dir>"))?);
    let config   = PathBuf::from(args.next().ok_or_else(|| anyhow!("missing <uniffi.toml>"))?);

    let lang = match lang_arg.as_str() {
        "kotlin" => uniffi_bindgen::bindings::TargetLanguage::Kotlin,
        "swift" => uniffi_bindgen::bindings::TargetLanguage::Swift,
        other => return Err(anyhow!("unsupported language '{other}' (expected kotlin or swift)")),
    };

    let library = Utf8Path::from_path(&library).ok_or_else(|| anyhow!("non-utf8 cdylib path"))?.to_path_buf();
    let out_dir = Utf8Path::from_path(&out_dir).ok_or_else(|| anyhow!("non-utf8 out_dir path"))?.to_path_buf();
    let config  = Utf8Path::from_path(&config).ok_or_else(|| anyhow!("non-utf8 uniffi.toml path"))?.to_path_buf();

    uniffi_bindgen::bindings::generate(uniffi_bindgen::bindings::GenerateOptions {
        languages: vec![lang],
        source: library,
        features: vec![],
        all_features: false,
        no_default_features: false,
        target: None,
        out_dir,
        config_override: Some(config),
        format: true,
        crate_filter: Some("baluard_uniffi".to_string()),
        metadata_no_deps: false,
    })
}
EOF

echo "==> Building bindgen runner in $RUNNER_DIR..."
( cd "$RUNNER_DIR" && cargo build --release )

if [[ "$MODE" == "kotlin" || "$MODE" == "all" ]]; then
  echo "==> Generating Kotlin bindings -> $OUT_DIR"
  ( cd "$REPO_ROOT" && "$RUNNER_DIR/target/release/uniffi-bindgen-runner" kotlin "$DYLIB" "$OUT_DIR" "$UNIFFI_TOML" )

  UNIFFI_KT="$OUT_DIR/app/baluard/mobile/uniffi/baluard_uniffi.kt"
  GEN="$OUT_DIR/app/baluard/mobile/uniffi/baluard.kt"
  if [[ -f "$GEN" ]]; then
    mv "$GEN" "$UNIFFI_KT"
  fi

  echo "==> Generating KMP FFI bridge files..."
  python3 "$SCRIPT_DIR/gen-kmp-ffi-bridge.py" \
    "$UNIFFI_KT" \
    "$MOBILE_DIR/shared/src/commonMain/kotlin/app/baluard/mobile/BaluardFfi.kt" \
    "$MOBILE_DIR/shared/src/androidMain/kotlin/app/baluard/mobile/BaluardFfi.android.kt" \
    "$MOBILE_DIR/shared/src/iosMain/kotlin/app/baluard/mobile/BaluardFfi.ios.kt"

  echo "==> Kotlin bindings updated:"
  echo "    $UNIFFI_KT"
  echo "    $MOBILE_DIR/shared/src/commonMain/kotlin/app/baluard/mobile/BaluardFfi.kt"
  echo "    $MOBILE_DIR/shared/src/androidMain/kotlin/app/baluard/mobile/BaluardFfi.android.kt"
  echo "    $MOBILE_DIR/shared/src/iosMain/kotlin/app/baluard/mobile/BaluardFfi.ios.kt"
fi

if [[ "$MODE" == "swift" || "$MODE" == "all" ]]; then
  mkdir -p "$SWIFT_OUT_DIR"
  echo "==> Generating Swift bindings -> $SWIFT_OUT_DIR"
  ( cd "$REPO_ROOT" && "$RUNNER_DIR/target/release/uniffi-bindgen-runner" swift "$DYLIB" "$SWIFT_OUT_DIR" "$UNIFFI_TOML" )
  echo "==> Swift bindings generated:"
  ls -la "$SWIFT_OUT_DIR"
fi

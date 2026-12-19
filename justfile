set unstable
set lists

# ── Baluard build system ──────────────────────────────────────────────────────
# Usage: just <target>
# Help:  just            (lists all targets)
# ────────────────────────────────────────────────────────────────────────────

binary      := "baluard"
daemon      := "baluard-daemon"
build_dir   := "bin"
dist_dir    := "dist"
version     := trim(shell("grep -A1 '^\\[workspace.package\\]' Cargo.toml | grep '^version' | sed 's/.*= *\"\\(.*\\)\".*$/\\1/'"))

os          := if os_family() == "windows" { "windows" } else if os() == "macos" { "macos" } else { "linux" }
arch        := if arch() == "aarch64" { "arm64" } else if arch() == "x86_64" { "amd64" } else { arch() }
ext         := if os == "windows" { ".exe" } else { "" }

libgit2_pkg := absolute_path(join(home_directory(), ".linuxbrew/Cellar/libgit2/1.9.3/lib/pkgconfig"))
openssl_pkg := absolute_path(join(home_directory(), ".linuxbrew/Cellar/openssl@3/3.6.2/lib/pkgconfig"))
libgit2_lib := absolute_path(join(home_directory(), ".linuxbrew/Cellar/libgit2/1.9.3/lib"))
openssl_lib := absolute_path(join(home_directory(), ".linuxbrew/Cellar/openssl@3/3.6.2/lib"))
zlib_lib    := absolute_path(join(home_directory(), ".linuxbrew/opt/zlib-ng-compat/lib"))
# System pkg-config dirs must be explicit when linuxbrew exists: brew's
# pkg-config shadows the system one and never searches /usr/lib64/pkgconfig,
# which breaks gdk/webkit resolution for the desktop build.
linuxbrew_env := if os == "linux" && path_exists(libgit2_lib) { "PKG_CONFIG_PATH=" + libgit2_pkg + ":" + openssl_pkg + ":/usr/lib64/pkgconfig:/usr/share/pkgconfig:$PKG_CONFIG_PATH LD_LIBRARY_PATH=" + libgit2_lib + ":" + zlib_lib + ":" + openssl_lib + ":$LD_LIBRARY_PATH" } else { "" }
# Heavy recipes build through cargo-gc where installed to keep target/ bounded;
# plain cargo elsewhere (CI, containers, hosts without the tool).
cargo_cmd := shell("command -v cargo-gc >/dev/null 2>&1 && echo 'cargo gc' || echo 'cargo'")

# ── Default ─────────────────────────────────────────────────────────────────

default:
	@just --list --unsorted

# ── System dependency preflight ─────────────────────────────────────────────

# Check Linux build dependencies (protoc for cargo builds, WebKitGTK/GTK for the
# desktop app) and print the install command for your distro when something is
# missing. Baluard never installs system packages itself.
# scope: core = protoc (cargo builds/tests) | desktop = adds WebKitGTK/GTK | all
sysdeps scope="all":
	#!/usr/bin/env bash
	set -euo pipefail
	if [[ "$(uname -s)" != "Linux" ]]; then
		echo "Not Linux, skipping system dependency check."
		exit 0
	fi
	# Force system pkg-config dirs: linuxbrew's pkg-config shadows the system one
	# and never searches /usr/lib64/pkgconfig, which would cause false negatives.
	pc_libdirs="/usr/local/lib/pkgconfig:/usr/local/lib64/pkgconfig"
	if machine="$(gcc -dumpmachine 2>/dev/null)"; then
		pc_libdirs="$pc_libdirs:/usr/lib/$machine/pkgconfig"
	fi
	pc_libdirs="$pc_libdirs:/usr/lib64/pkgconfig:/usr/lib/pkgconfig:/usr/share/pkgconfig"
	export PKG_CONFIG_LIBDIR="$pc_libdirs"
	want_desktop=1
	[[ "{{scope}}" == "core" ]] && want_desktop=0
	miss_protoc=0; miss_webkit=0; miss_gtk=0; miss_tray=0; miss_udev=0; miss_u2f=0; miss_tss2=0
	if [[ -z "${PROTOC:-}" ]] && ! command -v protoc >/dev/null 2>&1; then
		miss_protoc=1
	fi
	# Release/sidecar recipes enable hw-seal: the tss2-esys headers
	# must exist even on chipless dev machines (the feature is
	# target-gated, so Linux builds always compile the backend).
	pkg-config --exists tss2-esys 2>/dev/null || miss_tss2=1
	if (( want_desktop )); then
		if command -v pkg-config >/dev/null 2>&1; then
			pkg-config --exists webkit2gtk-4.1 2>/dev/null || miss_webkit=1
			pkg-config --exists gtk+-3.0 2>/dev/null || miss_gtk=1
			pkg-config --exists ayatana-appindicator3-0.1 2>/dev/null || miss_tray=1
		pkg-config --exists libudev 2>/dev/null || miss_udev=1
		else
			miss_webkit=1; miss_gtk=1; miss_tray=1; miss_udev=1
		fi
		# systemd's 60-fido-id.rules already grants uaccess on Fedora and
		# current Ubuntu; libu2f-udev is only a deb-era fallback.
		if [[ ! -r /usr/lib/udev/rules.d/60-fido-id.rules && ! -r /usr/lib/udev/rules.d/70-u2f.rules ]]; then
			if command -v dpkg-query >/dev/null 2>&1; then
				dpkg-query -W -f='${db:Status-Abbrev}' libu2f-udev 2>/dev/null | grep -q '^ii ' || miss_u2f=1
			elif command -v pacman >/dev/null 2>&1; then
				pacman -Q libfido2 >/dev/null 2>&1 || miss_u2f=1
			else
				miss_u2f=1
			fi
		fi
	fi
	if (( miss_protoc == 0 && miss_webkit == 0 && miss_gtk == 0 && miss_tray == 0 && miss_udev == 0 && miss_u2f == 0 && miss_tss2 == 0 )); then
		echo "System dependencies OK."
		exit 0
	fi
	missing=""
	(( miss_protoc )) && missing="protobuf-compiler (protoc)"
	(( miss_webkit )) && missing="${missing:+$missing }webkit2gtk"
	(( miss_gtk ))    && missing="${missing:+$missing }gtk3"
	(( miss_tray ))   && missing="${missing:+$missing }ayatana-appindicator"
	(( miss_udev ))   && missing="${missing:+$missing }libudev"
	(( miss_u2f ))    && missing="${missing:+$missing }U2F udev rules"
	(( miss_tss2 ))   && missing="${missing:+$missing }tpm2-tss headers"
	os_id="$(sed -n 's/^ID=//p' /etc/os-release 2>/dev/null | head -1 | tr -d '"')"
	os_like="$(sed -n 's/^ID_LIKE=//p' /etc/os-release 2>/dev/null | head -1 | tr -d '"')"
	distro="unknown"
	case "$os_id" in
		ubuntu|debian) distro="apt" ;;
		fedora|rhel|rocky|almalinux|nobara) distro="dnf" ;;
		arch|manjaro|endeavouros|garuda|cachyos) distro="pacman" ;;
		*) case "$os_like" in
			*debian*) distro="apt" ;;
			*fedora*|*rhel*) distro="dnf" ;;
			*arch*) distro="pacman" ;;
		esac ;;
	esac
	echo "ERROR: missing system libraries: $missing"
	echo "Baluard does not install system packages for you. Run the command below, then retry:"
	case "$distro:$want_desktop" in
		apt:0)    echo "  sudo apt install protobuf-compiler" ;;
		apt:1)    echo "  sudo apt install protobuf-compiler libwebkit2gtk-4.1-dev libjavascriptcoregtk-4.1-dev libsoup-3.0-dev libgtk-3-dev libayatana-appindicator3-dev libudev-dev libtss2-dev libu2f-udev pkg-config" ;;
		dnf:0)    echo "  sudo dnf install protobuf-compiler" ;;
		dnf:1)    echo "  sudo dnf install protobuf-compiler webkit2gtk4.1-devel gtk3-devel libayatana-appindicator-gtk3-devel libudev-devel tpm2-tss-devel pkgconf-pkg-config" ;;
		pacman:0) echo "  sudo pacman -S protobuf" ;;
		pacman:1) echo "  sudo pacman -S protobuf webkit2gtk-4.1 gtk3 libayatana-appindicator systemd libfido2 tpm2-tss pkgconf" ;;
		*) echo "  Debian/Ubuntu: sudo apt install protobuf-compiler libwebkit2gtk-4.1-dev libjavascriptcoregtk-4.1-dev libsoup-3.0-dev libgtk-3-dev libayatana-appindicator3-dev libudev-dev libtss2-dev libu2f-udev pkg-config"
		   echo "  Fedora:        sudo dnf install protobuf-compiler webkit2gtk4.1-devel gtk3-devel libayatana-appindicator-gtk3-devel libudev-devel tpm2-tss-devel pkgconf-pkg-config"
		   echo "  Arch:          sudo pacman -S protobuf webkit2gtk-4.1 gtk3 libayatana-appindicator systemd libfido2 tpm2-tss pkgconf" ;;
	esac
	(( miss_protoc )) && echo "(alternatively: brew install protobuf, or export PROTOC=/path/to/protoc)"
	exit 1

# Internal: core deps gate (protoc, needed by every cargo build/test)
_sysdeps-core:
	@just sysdeps core

# Internal: desktop deps gate (adds WebKitGTK + GTK for the Tauri app)
_sysdeps-desktop:
	@just sysdeps desktop

# ── Build ───────────────────────────────────────────────────────────────────

# Build all Rust crates (debug)
build: _sysdeps-core
	{{ linuxbrew_env }} {{ cargo_cmd }} build

# Build optimized release binaries (daemon and CLI carry fido2 so a
# locally installed daemon and --direct both manage security-key seals)
build-release: _sysdeps-core
	{{ linuxbrew_env }} cargo build --release --workspace --features baluard-daemon/fido2,baluard-daemon/hw-seal,baluard-cli/fido2,baluard-cli/hw-seal

# Build and install CLI + daemon to ~/.local/bin
install-local: build-release
	@mkdir -p ~/.local/bin
	@cp target/release/{{ binary }} ~/.local/bin/{{ binary }}
	@cp target/release/{{ daemon }} ~/.local/bin/{{ daemon }}
	@echo "Installed: ~/.local/bin/{{ binary }}, ~/.local/bin/{{ daemon }}"

# Build and install to /usr/local/bin (requires sudo)
install: build-release
	@sudo cp target/release/{{ binary }} /usr/local/bin/{{ binary }}
	@sudo cp target/release/{{ daemon }} /usr/local/bin/{{ daemon }}
	@echo "Installed: /usr/local/bin/{{ binary }}, /usr/local/bin/{{ daemon }}"

# Uninstall from ~/.local/bin
uninstall-local:
	@rm -f ~/.local/bin/{{ binary }} ~/.local/bin/{{ daemon }}
	@echo "Uninstalled from ~/.local/bin"

# Uninstall from /usr/local/bin
uninstall:
	@sudo rm -f /usr/local/bin/{{ binary }} /usr/local/bin/{{ daemon }}
	@echo "Uninstalled from /usr/local/bin"

# ── Release staging ──────────────────────────────────────────────────────────

# Build the browser extension store zips into the staging dir. Rebuilds both
# dists from browser/shared and refuses to package when the rebuild differs
# from the committed dists (the drift gate extension.yml enforces in CI).
ext-package artifacts="dist":
	./scripts/build-extension-packages.sh {{ artifacts }}

# Submit the packaged store zips to Firefox AMO and the Chrome Web Store.
# Explicit publishing recipe, never part of release-repositories. Credentials
# come from the environment only: BALUARD_AMO_JWT_KEY + BALUARD_AMO_JWT_SECRET, and
# BALUARD_CHROME_CLIENT_ID + BALUARD_CHROME_CLIENT_SECRET + BALUARD_CHROME_REFRESH_TOKEN +
# BALUARD_CHROME_EXTENSION_ID + BALUARD_CHROME_PUBLISHER_ID. Optional: AMO_METADATA (first
# listed submission) and AMO_UPLOAD_SOURCE (minified-source review).
ext-submit artifacts="dist":
	./scripts/submit-extension-stores.sh {{ artifacts }}

# Collect this release's desktop bundles into dist/ and remove the
# previous release's loose files. The build legs never write dist/ (only
# the macOS deliverable, ext-package, and the CLI archive do), so this
# runs before anything signs or stages from dist/. Refuses to delete
# anything when a bundle is missing, so a partial build cannot destroy
# the previous run's staged set.
dist-collect artifacts="dist":
	./scripts/collect-dist.sh {{ artifacts }}

# Sign release artifacts (minisign sidecars + signed SHA256SUMS). The updater
# key lives at ~/.tauri/baluard-updater.key; see ../pylos/references/linux-repositories.md.
# Defaults to ./dist, the gitignored local staging dir.
release-sign artifacts="dist":
	./scripts/sign-release-artifacts.sh {{ artifacts }}

# Stage the apt, dnf, and F-Droid repositories from signed artifacts (repo keys:
# ~/.baluard/release-gnupg and ~/.baluard/fdroid). The output is the root of
# the baluard-org/repo GitHub Pages site; .nojekyll keeps Pages serving raw files.
repo-stage artifacts="dist" out="repo-out":
	just fdroid-stage mobile/androidApp/build/outputs/apk/fdroid/release/androidApp-fdroid-release.apk {{ out }}
	./scripts/build-apt-repo.sh {{ artifacts }} {{ out }}
	./scripts/build-rpm-repo.sh {{ artifacts }} {{ out }}
	./scripts/build-arch-repo.sh {{ artifacts }} {{ out }}
	cp {{ artifacts }}/SHA256SUMS {{ out }}/SHA256SUMS
	cp {{ artifacts }}/SHA256SUMS.sig {{ out }}/SHA256SUMS.sig
	cp ~/.baluard/release-gnupg/baluard-release.asc {{ out }}/baluard-release.asc
	touch {{ out }}/.nojekyll
	@echo "staged repository at {{ out }}"

# Stage the signed Android APK and signed F-Droid indexes. The repository
# signing key stays outside the public output tree.
fdroid-stage apk="mobile/androidApp/build/outputs/apk/fdroid/release/androidApp-fdroid-release.apk" out="repo-out":
	./scripts/build-fdroid-repo.sh {{ apk }} {{ out }}/fdroid/repo

# Mirror staged repositories into the website worktree. This never commits
# or pushes; unrelated website changes stay untouched.
repo-sync out="repo-out" site="../baluard-org":
	./scripts/sync-site-repos.sh {{ out }} {{ site }}

# Sign existing release artifacts, regenerate all repository metadata, and
# synchronize the website worktree in one fail-fast pipeline.
release-repositories artifacts="dist" out="repo-out" site="../baluard-org":
	just dist-collect {{ artifacts }}
	just ext-package {{ artifacts }}
	just fdroid-stage mobile/androidApp/build/outputs/apk/fdroid/release/androidApp-fdroid-release.apk {{ out }}
	just release-sign {{ artifacts }}
	just repo-stage {{ artifacts }} {{ out }}
	just repo-sync {{ out }} {{ site }}

# ── Test ────────────────────────────────────────────────────────────────────

# Test release repository generation and website synchronization.
test-release-scripts:
	./scripts/tests/test-collect-dist.sh
	./scripts/tests/test-sign-release-artifacts.sh
	./scripts/tests/test-build-fdroid-repo.sh
	./scripts/tests/test-sync-site-repos.sh
	./scripts/tests/test-build-extension-packages.sh
	./scripts/tests/test-submit-extension-stores.sh
	./scripts/tests/test-build-windows-installer.sh
	./scripts/tests/test-build-nmh-manifests.sh
	./scripts/tests/test-bump-version.sh
	./scripts/tests/test-generate-updates-manifest.sh
	./scripts/tests/test-publish-updates-manifest.sh
	./scripts/tests/test-verify-release-live.sh
	./scripts/tests/test-check-changelog.sh
	./scripts/tests/test-android-launcher-icons.sh
	./scripts/tests/test-sign-updater-sigs.sh
	./scripts/tests/test-stage-release-assets.sh
	./scripts/tests/test-upload-play-release.sh
	./scripts/tests/test-extension-verdicts.sh
	./scripts/tests/test-refresh-webview2.sh
	./scripts/tests/test-release-publish.sh
	./scripts/tests/test-verify-release-live.sh
	./scripts/tests/test-dep-freshness.sh
	./scripts/tests/test-play-tracks.sh
	./scripts/tests/test-build-arch-repo.sh
	./scripts/tests/test-build-apt-repo.sh

# Publish the desktop updater channel manifest with rollback safety:
# generate from release-upload (stable names), verify the version read-back,
# back up the live manifest, upload, API-verify, and poll the served bytes.
updates-publish tag:
	#!/usr/bin/env bash
	set -euo pipefail
	scripts/publish-updates-manifest.sh {{ tag }}

# Post-build release checklist (run after the build legs). Verifies the
# built artifacts instead of trusting the build: NMH manifests carry real
# origins, the store APK matches the bump, and every consumed release
# sidecar has the provider client IDs baked in. REPLACE_WITH_ appearing
# once per binary is the option_env! fallback literal and is inert; the
# real check is the presence of the actual IDs.
release-post-checks version:
	#!/usr/bin/env bash
	set -euo pipefail
	fail() { echo "release-post-checks: $*" >&2; exit 1; }
	if grep -rq baluard-unconfigured desktop/src-tauri/nmh-manifests/ 2>/dev/null; then
		fail "NMH manifests carry the unconfigured placeholder"
	fi
	grep -q "versionName = \"{{version}}\"" mobile/androidApp/build.gradle.kts \
		|| fail "store APK versionName is not {{version}}"
	code=$(printf '{{version}}' | awk -F. '{ print $1 * 1000000 + $2 * 1000 + $3 }')
	grep -q "versionCode = $code" mobile/androidApp/build.gradle.kts \
		|| fail "store APK versionCode is not $code"
	gid=$(grep -m1 '^export BALUARD_GITLAB_CLIENT_ID=' ~/.secrets | cut -d= -f2- | sed -E 's/^"//; s/"$//')
	cid=$(grep -m1 '^export BALUARD_CODEBERG_CLIENT_ID=' ~/.secrets | cut -d= -f2- | sed -E 's/^"//; s/"$//')
	bid=$(grep -m1 '^export BALUARD_BITBUCKET_CLIENT_ID=' ~/.secrets | cut -d= -f2- | sed -E 's/^"//; s/"$//')
	bsec=$(grep -m1 '^export BALUARD_BITBUCKET_CLIENT_SECRET=' ~/.secrets | cut -d= -f2- | sed -E 's/^"//; s/"$//')
	[[ -n "$gid" && -n "$cid" && -n "$bid" && -n "$bsec" ]] || fail "provider client ids missing in ~/.secrets"
	sidecars=(
		desktop/src-tauri/binaries/baluard-daemon-x86_64-unknown-linux-gnu
		target/x86_64-pc-windows-msvc/release/baluard-daemon.exe
		target/aarch64-apple-darwin/release/baluard-daemon
		target/release/baluard-daemon
	)
	for bin in "${sidecars[@]}"; do
		[[ -f "$bin" ]] || fail "consumed sidecar missing: $bin (build it before checking)"
		command -v strings >/dev/null || fail "strings not installed"
		grep -qF "$gid" <(strings "$bin") || fail "gitlab client id not baked into $bin"
		grep -qF "$cid" <(strings "$bin") || fail "codeberg client id not baked into $bin"
		grep -qF "$bid" <(strings "$bin") || fail "bitbucket client id not baked into $bin"
		grep -qF "$bsec" <(strings "$bin") || fail "bitbucket client secret not baked into $bin"
		done
	echo "release-post-checks: all green for {{version}}"

# Read-only sweep: every workspace repo settled before cutting a release.
release-preflight:
	#!/usr/bin/env bash
	set -euo pipefail
	rc=0
	for r in . ../baluard-org ../baluard-packages ../baluard-docs; do
	  if ! git -C "$r" fetch origin -q 2>/dev/null; then
	    echo "not settled: $r (fetch failed; ahead/behind would be stale)"; rc=1; continue
	  fi
	  ahead=$(git -C "$r" rev-list --count origin/main..HEAD 2>/dev/null || echo "?")
	  behind=$(git -C "$r" rev-list --count HEAD..origin/main 2>/dev/null || echo "?")
	  dirty=$(git -C "$r" status --porcelain | wc -l)
	  echo "$r: AHEAD=$ahead BEHIND=$behind DIRTY=$dirty"
	  [[ "$ahead" == 0 && "$behind" == 0 && "$dirty" == 0 ]] || { echo "not settled: $r"; rc=1; }
	done
	exit $rc

changelog-check tag="":
	#!/usr/bin/env bash
	set -euo pipefail
	scripts/check-changelog.sh {{ tag }}

# Post-publish gate: changelog invariants, package-site survival, and the
# live sweep in one table. Pass the baluard-packages republish SHA so the
# deploy run is gated too. --report mode (read-only verdicts, exit 0):
# just release-status <tag>
release-verify tag packages-sha:
	#!/usr/bin/env bash
	set -euo pipefail
	scripts/check-changelog.sh {{ tag }}
	scripts/verify-release-live.sh {{ tag }} --packages-sha "{{ packages-sha }}"

release-status tag packages-sha="":
	#!/usr/bin/env bash
	set -euo pipefail
	scripts/verify-release-live.sh {{ tag }} --report --packages-sha "{{ packages-sha }}"

# Run all tests
# BALUARD_DISABLE_KEYRING: hermetic tests. On hosts with a live Secret
# Service whose collection is locked, keyring reads inside vault open/unlock
# block forever on an unlock prompt no GUI answers (CI has no D-Bus and fails
# fast; dev boxes do not). The env var routes keyring-backed paths to their
# fail-closed fallbacks (crate::keyring_disabled).
test: _sysdeps-core
	BALUARD_DISABLE_KEYRING=1 BALUARD_DISABLE_HWKEY=1 {{ linuxbrew_env }} {{ cargo_cmd }} test

# Run the hw-seal suite against a software TPM. Linux only; needs swtpm
# (Fedora: swtpm swtpm-tools, Debian: swtpm swtpm-tools, plus the
# libtss2-tcti-swtpm TCTI that ships with them). Starts a throwaway
# swtpm socket, points tss-esapi at it via TEST_TCTI, and flips
# BALUARD_HW_KEY_TEST=1 so the real-chip tests leave their gate. Every
# other suite ignores that env var.
test-hw-swtpm: _sysdeps-core
	#!/usr/bin/env bash
	set -euo pipefail
	if [[ "$(uname -s)" != "Linux" ]]; then
		echo "swtpm leg is Linux-only."; exit 1
	fi
	if ! command -v swtpm >/dev/null 2>&1 \
		|| ! command -v swtpm_setup >/dev/null 2>&1 \
		|| ! ldconfig -p 2>/dev/null | grep libtss2-tcti-swtpm >/dev/null; then
		echo "swtpm stack missing:"
		echo "  Fedora:        sudo dnf install swtpm swtpm-tools  # TCTI ships in tpm2-tss"
		echo "  Debian/Ubuntu: sudo apt install swtpm swtpm-tools libtss2-tcti-swtpm0"
		exit 1
	fi
	# The swtpm TCTI dials the data port and ctrl=data+1 over TCP, so a
	# candidate is only usable when BOTH ports are free (pair-probe).
	PORT=""
	CTRL_PORT=""
	for candidate in 23210 23212 23214; do
		if ! (exec 3<>"/dev/tcp/127.0.0.1/$candidate") 2>/dev/null \
			&& ! (exec 3<>"/dev/tcp/127.0.0.1/$((candidate + 1))") 2>/dev/null; then
			PORT=$candidate
			CTRL_PORT=$((candidate + 1))
			break
		fi
	done
	[[ -n "$PORT" ]] || { echo "no free swtpm port pair in 23210-23215"; exit 1; }
	DIR=$(mktemp -d)
	SWTPM_PID=""
	cleanup() {
		[[ -n "$SWTPM_PID" ]] && kill "$SWTPM_PID" 2>/dev/null || true
		wait "$SWTPM_PID" 2>/dev/null || true
		rm -rf "$DIR"
	}
	trap cleanup EXIT
	# --createek: the state dir needs the endorsement seed initialized
	# or the real-chip tests fail at connect (proven: without it they
	# die in 0.01s).
	swtpm_setup --tpm2 --tpmstate "$DIR" --createek --display >/dev/null
	swtpm socket --tpm2 --tpmstate "dir=$DIR" \
		--server type=tcp,bindaddr=127.0.0.1,port=$PORT \
		--ctrl type=tcp,bindaddr=127.0.0.1,port=$CTRL_PORT \
	--flags not-need-init,startup-clear &
	SWTPM_PID=$!
	up=0
	for _ in $(seq 1 50); do
		(exec 3<>"/dev/tcp/127.0.0.1/$PORT") 2>/dev/null && up=1 && break
		sleep 0.1
	done
	if [[ "$up" != 1 ]] || ! kill -0 "$SWTPM_PID" 2>/dev/null; then
		echo "swtpm never opened port $PORT"; exit 1
	fi
	echo "swtpm ready on 127.0.0.1:$PORT (state: $DIR)"
	TEST_TCTI="swtpm:host=127.0.0.1,port=$PORT" BALUARD_HW_KEY_TEST=1 \
	BALUARD_DISABLE_KEYRING=1 {{ linuxbrew_env }} {{ cargo_cmd }} test -p baluard-core --features hw-seal hwkey::tpm

# Run tests in release mode
# See the BALUARD_DISABLE_KEYRING note on `test`.
test-release:
	BALUARD_DISABLE_KEYRING=1 {{ linuxbrew_env }} cargo test --release

# Run core library tests only
test-core:
	{{ linuxbrew_env }} {{ cargo_cmd }} test -p baluard-core

# Run CLI integration tests only (spawns the baluard binary against temp vaults)
test-cli:
	{{ linuxbrew_env }} {{ cargo_cmd }} test -p baluard-cli

# E2E harness (Phase 1): builds the cli + daemon binaries
# with the e2e-hooks transport relaxation, then runs the e2e integration
# target against the real daemon. Excluded from `just test` by design:
# `cargo test -p baluard-cli` alone leaves the daemon binary stale.
test-e2e:
	{{ linuxbrew_env }} {{ cargo_cmd }} build -p baluard-cli -p baluard-daemon --features baluard-cli/e2e-hooks,baluard-daemon/e2e-hooks
	BALUARD_DISABLE_KEYRING=1 BALUARD_E2E=1 {{ linuxbrew_env }} {{ cargo_cmd }} test -p baluard-cli --test e2e --features baluard-cli/e2e-hooks

# Desktop E2E (Phase 3): the real app headless via tauri-driver. Needs
# tauri-driver (cargo install tauri-driver --locked), Xvfb, and a fresh
# desktop build; see e2e/desktop/run-e2e-desktop.sh.
e2e-desktop *ARGS:
	bash e2e/desktop/run-e2e-desktop.sh {{ARGS}}

# Windows desktop smoke: drives the quickemu guest's release app over its
# WebView2 CDP port (SSH-tunneled). Needs the VM running, sshd reachable,
# app installed, seed vault present; see ../pylos/references/release-smoke-testing.md.
e2e-windows *ARGS:
	bash e2e/windows/run-smoke-windows.sh {{ARGS}}

# macOS release smoke in the quickemu Sequoia guest over the embedded
# WebDriver port (SSH-tunneled). Same prerequisites shape as e2e-windows:
# VM running, Remote Login reachable with the smoke key, Baluard-smoke.app
# installed, seed vault present; see ../pylos/references/release-smoke-testing.md.
e2e-macos *ARGS:
	bash e2e/macos/run-smoke-macos.sh {{ARGS}}
# Extension: real Chromium + real NMH + real daemon + the bridge pairing
# ceremony (Phase 4, Ring 1). Installs playwright deps
# into e2e/extension on first run.
e2e-extension *ARGS:
	bash e2e/extension/run-e2e-extension.sh

# Geckodriver v0.36.0 lives in e2e/extension/.tools (one-time fetch); the
# popup runs as a tab per the B4 origin split in the ff.mjs header.
# Firefox extension e2e: real Firefox + real NMH + real daemon.
e2e-extension-firefox *ARGS:
	bash e2e/extension/run-e2e-extension-firefox.sh

# Decode the committed golden backup vector with the reference decryptor
# (scripts/decrypt_backup.py). Needs: pip install argon2-cffi cryptography
# (Python's stdlib has neither Argon2id nor AES-GCM). Exits 0 only when the
# third-party implementation reads exactly what Baluard writes.
decrypt-vector:
	BALUARD_BACKUP_PASSPHRASE='correct horse battery staple' \
		python3 scripts/decrypt_backup.py crates/baluard-core/tests/golden/backup-v1.bldbak

# Run native messaging host tests (stdio<->daemon bridge)
test-nmh:
	{{ linuxbrew_env }} {{ cargo_cmd }} test -p baluard-nmh

# Run browser extension tests (vitest + jsdom, mock chrome.* APIs)
test-browser:
	cd browser/shared && npm test

# Run Cloud Run entitlement service tests (Node 22+)
test-entitlements:
	cd services/entitlements && npm test

# Run tests with output
test-verbose:
	{{ linuxbrew_env }} {{ cargo_cmd }} test -- --nocapture

# ── Lint & Format ───────────────────────────────────────────────────────────

# Check formatting
fmt-check:
	cargo fmt --check --all

# Apply formatting
fmt:
	cargo fmt --all

# Run clippy
lint:
	{{ linuxbrew_env }} {{ cargo_cmd }} clippy --all-targets -- -D warnings

# Run clippy with --fix
lint-fix:
	{{ linuxbrew_env }} cargo clippy --fix --allow-dirty --all-targets

# L7 fix: Run cargo-audit to check for known security advisories in dependencies.
# Policy: .cargo/audit.toml (accepted risks carry an ADR citation). The gate
# is hard: no binary = no audit = fail, with an explicit escape for hosts
# that must skip it.
audit:
	@if command -v cargo-audit >/dev/null 2>&1; then \
		cargo audit && cargo audit --file desktop/src-tauri/Cargo.lock; \
	elif [ "${BALUARD_SKIP_AUDIT:-0}" = "1" ]; then \
		echo "audit skipped (BALUARD_SKIP_AUDIT=1)"; \
	else \
		echo "cargo-audit not installed; run 'cargo install cargo-audit --locked' or export BALUARD_SKIP_AUDIT=1 to skip" >&2; \
		exit 1; \
	fi

# Dependency hygiene: cargo-deny (licenses, bans, sources) and cargo-machete
# (unused deps). The advisory ignore list mirrors .cargo/audit.toml (ADR 0115).
# cargo-deny check: licenses, bans, sources, advisories (see deny.toml).
deny:
	@if command -v cargo-deny >/dev/null 2>&1; then \
		cargo deny check; \
	else \
		echo "cargo-deny not installed; see https://github.com/EmbarkStudios/cargo-deny#installation" >&2; \
		exit 1; \
	fi

# cargo-machete: scan the dependency tree for unused crates.
machete:
	@if command -v cargo-machete >/dev/null 2>&1; then \
		cargo machete; \
	else \
		echo "cargo-machete not installed; see https://github.com/bnjbvr/cargo-machete#installation" >&2; \
		exit 1; \
	fi

# The workspace declares rust-version = 1.85 but the stable-track CI jobs
# never compile under it, so dependency drift could silently raise the real
# floor. This compiles the default-feature workspace with exactly 1.85.0.
# The optional fido2 feature needs a newer Rust and is deliberately excluded.
msrv-check:
	V="$(sed -n 's/^rust-version = "\(.*\)"/\1/p' Cargo.toml)"; \
	case "$V" in *.*.*) ;; *) V="$V.0";; esac; \
	rustup run "$V" cargo check --workspace --all-targets --features baluard-core/fido2,baluard-daemon/fido2,baluard-cli/fido2

# ── Full Check ──────────────────────────────────────────────────────────────

# Run all checks: fmt + clippy + audit + dep gates + tests + build
check: fmt-check lint audit deny machete test test-release-scripts build
	@echo "All checks passed."

# ── Desktop (Tauri) ────────────────────────────────────────────────────────

# Kill any running baluard-daemon process (exact binary match only)
_kill_daemon:
	#!/usr/bin/env bash
	set +e
	SOCK="${XDG_RUNTIME_DIR:-$HOME/.local/share/baluard}/baluard.sock"
	[[ "$OSTYPE" == "darwin"* ]] && SOCK="$HOME/Library/Application Support/baluard/baluard.sock"

	# pgrep -x matches exact binary name only — no collateral damage
	pgrep -x 'baluard-daemon' 2>/dev/null | while IFS= read -r pid; do
		[ -z "$pid" ] && continue
		kill "$pid" 2>/dev/null
		echo "Stopped daemon (pid=$pid)"
	done

	# Clean up stale socket
	rm -f "$SOCK"
	sleep 0.2

# Kill ALL running Baluard processes: daemon, desktop app, NMH, CLI.
# Used by desktop-debug so every run starts from a clean stack (no stale
# daemons holding the socket, no orphan NMH workers from a prior browser
# session, no lingering desktop). Exact binary-name match only — no
# collateral damage to other processes.
_kill_procs:
	#!/usr/bin/env bash
	set +e
	SOCK="${XDG_RUNTIME_DIR:-$HOME/.local/share/baluard}/baluard.sock"
	[[ "$OSTYPE" == "darwin"* ]] && SOCK="$HOME/Library/Application Support/baluard/baluard.sock"

	for proc in baluard-daemon baluard-desktop baluard-nmh baluard; do
		pgrep -x "$proc" 2>/dev/null | while IFS= read -r pid; do
			[ -z "$pid" ] && continue
			kill "$pid" 2>/dev/null
			echo "Stopped $proc (pid=$pid)"
		done
	done

	# Clean up stale socket
	rm -f "$SOCK"
	sleep 0.3

# Unconditionally rebuild sidecar binaries (no staleness check)
_sidecar-force:
	#!/usr/bin/env bash
	set -euo pipefail
	TRIPLE=$(rustc -vV | grep host | cut -d' ' -f2)
	mkdir -p desktop/src-tauri/binaries
	{{ linuxbrew_env }} cargo build --release -p baluard-daemon -p baluard-cli -p baluard-nmh --features baluard-daemon/fido2,baluard-daemon/hw-seal,baluard-cli/fido2,baluard-cli/hw-seal
	cp target/release/baluard-daemon "desktop/src-tauri/binaries/baluard-daemon-$TRIPLE"
	cp target/release/baluard "desktop/src-tauri/binaries/baluard-$TRIPLE"
	cp target/release/baluard-nmh "desktop/src-tauri/binaries/baluard-nmh-$TRIPLE"
	# Force-refresh sidecar in tauri target/debug
	mkdir -p desktop/src-tauri/target/debug
	rm -f "desktop/src-tauri/target/debug/baluard-daemon"
	cp "desktop/src-tauri/binaries/baluard-daemon-$TRIPLE" "desktop/src-tauri/target/debug/baluard-daemon"
	rm -f "desktop/src-tauri/target/debug/baluard"
	cp "desktop/src-tauri/binaries/baluard-$TRIPLE" "desktop/src-tauri/target/debug/baluard"
	echo "Sidecar rebuilt (forced): baluard-daemon-$TRIPLE"
	just _sign-sidecar

# Build daemon sidecar for current platform (Tauri needs target-triple suffix)
_sidecar:
	#!/usr/bin/env bash
	set -euo pipefail
	TRIPLE=$(rustc -vV | grep host | cut -d' ' -f2)
	mkdir -p desktop/src-tauri/binaries

	# Staleness check: skip cargo+copy if sidecars are newer than all Rust
	# sources. Reference mtime is the OLDER of (daemon sidecar, NMH binary) so
	# a change to EITHER crate triggers a rebuild (NMH sources can change
	# without touching daemon sources, and vice versa).
	SIDECAR="desktop/src-tauri/binaries/baluard-daemon-$TRIPLE"
	NMH_BIN="desktop/src-tauri/binaries/baluard-nmh-$TRIPLE"
	OLDEST_REFERENCE="$SIDECAR"
	if [ -f "$NMH_BIN" ] && [ "$NMH_BIN" -ot "$OLDEST_REFERENCE" ]; then
	  OLDEST_REFERENCE="$NMH_BIN"
	fi
	if [ -f "$SIDECAR" ] && [ -f "$NMH_BIN" ]; then
	  NEWEST_SRC=$(find crates -name '*.rs' -newer "$OLDEST_REFERENCE" -print -quit 2>/dev/null || true)
	  if [ -z "$NEWEST_SRC" ]; then
	    echo "Sidecars up-to-date (no Rust changes detected)"
	  else
	    {{ linuxbrew_env }} cargo build --release -p baluard-daemon -p baluard-cli -p baluard-nmh --features baluard-daemon/fido2,baluard-daemon/hw-seal,baluard-cli/fido2,baluard-cli/hw-seal
	    cp target/release/baluard-daemon "$SIDECAR"
	    cp target/release/baluard "desktop/src-tauri/binaries/baluard-$TRIPLE"
	    cp target/release/baluard-nmh "desktop/src-tauri/binaries/baluard-nmh-$TRIPLE"
	    echo "Sidecars rebuilt (stale): $SIDECAR, $NMH_BIN"
	  fi
	else
	    {{ linuxbrew_env }} cargo build --release -p baluard-daemon -p baluard-cli -p baluard-nmh --features baluard-daemon/fido2,baluard-daemon/hw-seal,baluard-cli/fido2,baluard-cli/hw-seal
	    cp target/release/baluard-daemon "$SIDECAR"
	    cp target/release/baluard "desktop/src-tauri/binaries/baluard-$TRIPLE"
	    cp target/release/baluard-nmh "desktop/src-tauri/binaries/baluard-nmh-$TRIPLE"
	    echo "Sidecars rebuilt (missing): $SIDECAR, $NMH_BIN"
	fi

	# Force-refresh sidecar in tauri target/debug (tauri-build copies from binaries/
	# to target/debug/ during compilation, but a stale cross-platform binary from
	# another host's cargo build can cause "cannot execute binary file" on exec).
	mkdir -p desktop/src-tauri/target/debug
	rm -f "desktop/src-tauri/target/debug/baluard-daemon"
	cp "desktop/src-tauri/binaries/baluard-daemon-$TRIPLE" "desktop/src-tauri/target/debug/baluard-daemon"
	rm -f "desktop/src-tauri/target/debug/baluard"
	cp "desktop/src-tauri/binaries/baluard-$TRIPLE" "desktop/src-tauri/target/debug/baluard"
	just _sign-sidecar

# Sign daemon sidecar with a stable Apple Development identity.
# Without this, cargo ad-hoc-signs the binary with a random identifier and a
# cdhash-based designated requirement. Every rebuild changes the cdhash, so the
# macOS keychain ACL from "Always Allow" never matches and the daemon is
# re-prompted for the login password on every unlock (device privkey) and every
# sync-tab open (provider tokens). Signing with a real cert makes the DR bind to
# the certificate (stable across rebuilds) — prompt once, then it sticks.
# No-op on non-macOS or when no signing identity is present.
_sign-sidecar:
	#!/usr/bin/env bash
	set -euo pipefail
	[ "{{ os }}" = "macos" ] || { echo "Sign skipped (non-macOS)"; exit 0; }
	TRIPLE=$(rustc -vV | grep host | cut -d' ' -f2)
	SIDECAR="desktop/src-tauri/binaries/baluard-daemon-$TRIPLE"
	TARGET_DEBUG="desktop/src-tauri/target/debug/baluard-daemon"
	[ -f "$SIDECAR" ] || { echo "Not found: $SIDECAR"; exit 1; }
	IDENTITY=$(security find-identity -v -p codesigning ~/Library/Keychains/login.keychain-db 2>/dev/null \
		| grep "Apple Development" | head -1 | awk -F'"' '{print $2}' || true)
	if [ -z "$IDENTITY" ]; then
		echo "⚠ No 'Apple Development' signing identity — keychain will re-prompt each run."
		echo "  Fix: Xcode → Settings → Accounts → add Apple ID, then rerun."
		exit 0
	fi
	for BIN in "$SIDECAR" "$TARGET_DEBUG"; do
		[ -f "$BIN" ] || continue
		codesign --force --sign "$IDENTITY" --identifier app.baluard.desktop.daemon "$BIN"
		echo "Signed: $BIN"
	done

# Install desktop npm dependencies
desktop-deps:
	cd desktop && npm install

# Codesign the Tauri debug binary. Run after first desktop-debug or when Rust changes.
codesign:
	#!/usr/bin/env bash
	set -euo pipefail
	BINARY="desktop/src-tauri/target/debug/baluard-desktop"
	if [ ! -f "$BINARY" ]; then echo "Not found: $BINARY. Run desktop-debug first."; exit 1; fi
	ENTITLEMENTS="desktop/src-tauri/baluard.entitlements"
	IDENTITY=$(security find-identity -v -p codesigning ~/Library/Keychains/login.keychain-db 2>/dev/null \
		| grep "Apple Development" | head -1 | sed 's/.*"\(.*\)".*/\1/' || true)
	if [ -z "$IDENTITY" ]; then
		echo "⚠ No 'Apple Development' signing identity."
		echo "  Fix: Xcode → Settings → Accounts → add Apple ID"
		exit 1
	fi
	codesign --force --sign "$IDENTITY" --entitlements "$ENTITLEMENTS" --options runtime "$BINARY"
	echo "Signed: $BINARY ($IDENTITY)"

# Run desktop app in dev mode
desktop-dev: _sysdeps-desktop _sidecar-force desktop-deps
	#!/usr/bin/env bash
	set -euo pipefail
	# linuxbrew's pkg-config shadows the system one (brew-only default search
	# path); put system dirs on PKG_CONFIG_PATH so webkit/gtk/gdk resolve.
	if [[ "$(uname -s)" == "Linux" ]]; then
		export PKG_CONFIG_PATH="/usr/lib64/pkgconfig:/usr/share/pkgconfig${PKG_CONFIG_PATH:+:$PKG_CONFIG_PATH}"
	fi
	just _kill_daemon
	cd desktop && npm run tauri dev

# Run desktop app with full debug logging (BALUARD_DEBUG=1)
# Logs go to ./logs/ (daemon.log + desktop.log)
# Share: zip logs/ or paste the relevant file
desktop-debug: _sysdeps-desktop _sidecar-force desktop-deps
	#!/usr/bin/env bash
	set -euo pipefail
	# Same pkg-config shadowing guard as desktop-dev.
	if [[ "$(uname -s)" == "Linux" ]]; then
		export PKG_CONFIG_PATH="/usr/lib64/pkgconfig:/usr/share/pkgconfig${PKG_CONFIG_PATH:+:$PKG_CONFIG_PATH}"
	fi
	just _kill_procs
	LOG_DIR="$(pwd)/logs"
	mkdir -p "$LOG_DIR"
	# Clear previous logs for a clean session
	rm -f "$LOG_DIR/daemon.log" "$LOG_DIR/desktop.log"
	echo "Logs → $LOG_DIR/"
	echo "  daemon.log  — IPC routing, crypto, vault operations"
	echo "  desktop.log — Tauri bridge, daemon requests/responses"
	echo ""
	BALUARD_DEBUG=1 BALUARD_LOG_DIR="$LOG_DIR" cd desktop && npm run tauri dev

# Release build legs: each launches detached, logs to /tmp/leg-<leg>.log and
# writes the exit code to /tmp/leg-<leg>.rc. A missing rc file means the leg
# is still running. The inner script is written verbatim from a heredoc, so
# it carries no nested quoting. Startup files provide PATH, JAVA_HOME, the
# SDK env, and the ambient secret variables; the ext-submit credentials are
# unset before any build, and each leg asserts the specific variables it
# needs so a missing value fails loudly.
build-linux:
	#!/usr/bin/env bash
	set -euo pipefail
	if [[ -f /tmp/leg-linux.log && ! -f /tmp/leg-linux.rc ]]; then
	  echo "linux leg looks already running: log exists with no rc; delete /tmp/leg-linux.log to force a relaunch"
	  exit 1
	fi
	cat > /tmp/leg-linux-inner.sh <<'INNER'
	set -euo pipefail
	unset BALUARD_CHROME_CLIENT_ID BALUARD_CHROME_CLIENT_SECRET BALUARD_CHROME_REFRESH_TOKEN BALUARD_AMO_JWT_KEY BALUARD_AMO_JWT_SECRET
	sec() { grep -m1 "^\(export \)\?$1=" ~/.secrets | cut -d= -f2- | sed -E "s/^\"(.*)\"\$/\1/; s/^'(.*)'\$/\1/"; }
	export BALUARD_GITLAB_CLIENT_ID="$(sec BALUARD_GITLAB_CLIENT_ID)"
	export BALUARD_CODEBERG_CLIENT_ID="$(sec BALUARD_CODEBERG_CLIENT_ID)"
	export BALUARD_BITBUCKET_CLIENT_ID="$(sec BALUARD_BITBUCKET_CLIENT_ID)"
	export BALUARD_BITBUCKET_CLIENT_SECRET="$(sec BALUARD_BITBUCKET_CLIENT_SECRET)"
	[[ -n "$BALUARD_GITLAB_CLIENT_ID" && -n "$BALUARD_CODEBERG_CLIENT_ID" && -n "$BALUARD_BITBUCKET_CLIENT_ID" && -n "$BALUARD_BITBUCKET_CLIENT_SECRET" ]] || { echo "provider client ids missing or empty in ~/.secrets"; exit 1; }
	set -a; source ~/.config/environment.d/baluard.conf; set +a
	export TAURI_SIGNING_PRIVATE_KEY="$(cat ~/.tauri/baluard-updater.key)"
	[[ -n "$TAURI_SIGNING_PRIVATE_KEY" ]] || { echo "updater signing key missing"; exit 1; }
	export TAURI_SIGNING_PRIVATE_KEY_PASSWORD=
	just desktop-build
	bash scripts/build-cli-archive.sh
	grep -aq "$BALUARD_GITLAB_CLIENT_ID" desktop/src-tauri/binaries/baluard-daemon-x86_64-unknown-linux-gnu
	grep -aq "$BALUARD_CODEBERG_CLIENT_ID" desktop/src-tauri/binaries/baluard-daemon-x86_64-unknown-linux-gnu
	grep -aq "$BALUARD_BITBUCKET_CLIENT_ID" desktop/src-tauri/binaries/baluard-daemon-x86_64-unknown-linux-gnu
	grep -aq "$BALUARD_BITBUCKET_CLIENT_SECRET" desktop/src-tauri/binaries/baluard-daemon-x86_64-unknown-linux-gnu
	INNER
	rm -f /tmp/leg-linux.rc
	setsid bash -c 'bash -ic "bash /tmp/leg-linux-inner.sh > /tmp/leg-linux.log 2>&1 </dev/null; echo \$? > /tmp/leg-linux.rc"' </dev/null >/dev/null 2>&1 &
	echo "linux leg launched: poll /tmp/leg-linux.rc (tail /tmp/leg-linux.log)"

build-windows:
	#!/usr/bin/env bash
	set -euo pipefail
	if [[ -f /tmp/leg-windows.log && ! -f /tmp/leg-windows.rc ]]; then
	  echo "windows leg looks already running: log exists with no rc; delete /tmp/leg-windows.log to force a relaunch"
	  exit 1
	fi
	cat > /tmp/leg-windows-inner.sh <<'INNER'
	set -euo pipefail
	unset BALUARD_CHROME_CLIENT_ID BALUARD_CHROME_CLIENT_SECRET BALUARD_CHROME_REFRESH_TOKEN BALUARD_AMO_JWT_KEY BALUARD_AMO_JWT_SECRET
	sec() { grep -m1 "^\(export \)\?$1=" ~/.secrets | cut -d= -f2- | sed -E "s/^\"(.*)\"\$/\1/; s/^'(.*)'\$/\1/"; }
	export BALUARD_GITLAB_CLIENT_ID="$(sec BALUARD_GITLAB_CLIENT_ID)"
	export BALUARD_CODEBERG_CLIENT_ID="$(sec BALUARD_CODEBERG_CLIENT_ID)"
	export BALUARD_BITBUCKET_CLIENT_ID="$(sec BALUARD_BITBUCKET_CLIENT_ID)"
	export BALUARD_BITBUCKET_CLIENT_SECRET="$(sec BALUARD_BITBUCKET_CLIENT_SECRET)"
	[[ -n "$BALUARD_GITLAB_CLIENT_ID" && -n "$BALUARD_CODEBERG_CLIENT_ID" && -n "$BALUARD_BITBUCKET_CLIENT_ID" && -n "$BALUARD_BITBUCKET_CLIENT_SECRET" ]] || { echo "provider client ids missing or empty in ~/.secrets"; exit 1; }
	export PATH="$HOME/.cargo/bin:/home/linuxbrew/.linuxbrew/bin:$PATH"
	set -a; source ~/.config/environment.d/baluard.conf; set +a
	export TAURI_SIGNING_PRIVATE_KEY="$(cat ~/.tauri/baluard-updater.key)"
	[[ -n "$TAURI_SIGNING_PRIVATE_KEY" ]] || { echo "updater signing key missing"; exit 1; }
	export TAURI_SIGNING_PRIVATE_KEY_PASSWORD=
	just desktop-windows
	grep -aq "$BALUARD_GITLAB_CLIENT_ID" desktop/src-tauri/binaries/baluard-daemon-x86_64-pc-windows-msvc.exe
	grep -aq "$BALUARD_CODEBERG_CLIENT_ID" desktop/src-tauri/binaries/baluard-daemon-x86_64-pc-windows-msvc.exe
	grep -aq "$BALUARD_BITBUCKET_CLIENT_ID" desktop/src-tauri/binaries/baluard-daemon-x86_64-pc-windows-msvc.exe
	grep -aq "$BALUARD_BITBUCKET_CLIENT_SECRET" desktop/src-tauri/binaries/baluard-daemon-x86_64-pc-windows-msvc.exe
	./scripts/build-windows-portable.sh
	INNER
	rm -f /tmp/leg-windows.rc
	setsid bash -c 'bash -ic "bash /tmp/leg-windows-inner.sh > /tmp/leg-windows.log 2>&1 </dev/null; echo \$? > /tmp/leg-windows.rc"' </dev/null >/dev/null 2>&1 &
	echo "windows leg launched: poll /tmp/leg-windows.rc (tail /tmp/leg-windows.log)"

build-android:
	#!/usr/bin/env bash
	set -euo pipefail
	if [[ -f /tmp/leg-android.log && ! -f /tmp/leg-android.rc ]]; then
	  echo "android leg looks already running: log exists with no rc; delete /tmp/leg-android.log to force a relaunch"
	  exit 1
	fi
	cat > /tmp/leg-android-inner.sh <<'INNER'
	set -euo pipefail
	unset BALUARD_CHROME_CLIENT_ID BALUARD_CHROME_CLIENT_SECRET BALUARD_CHROME_REFRESH_TOKEN BALUARD_AMO_JWT_KEY BALUARD_AMO_JWT_SECRET
	sec() { grep -m1 "^\(export \)\?$1=" ~/.secrets | cut -d= -f2- | sed -E "s/^\"(.*)\"\$/\1/; s/^'(.*)'\$/\1/"; }
	export BALUARD_GITLAB_CLIENT_ID="$(sec BALUARD_GITLAB_CLIENT_ID)"
	export BALUARD_CODEBERG_CLIENT_ID="$(sec BALUARD_CODEBERG_CLIENT_ID)"
	export BALUARD_BITBUCKET_CLIENT_ID="$(sec BALUARD_BITBUCKET_CLIENT_ID)"
	export BALUARD_BITBUCKET_CLIENT_SECRET="$(sec BALUARD_BITBUCKET_CLIENT_SECRET)"
	[[ -n "$BALUARD_GITLAB_CLIENT_ID" && -n "$BALUARD_CODEBERG_CLIENT_ID" && -n "$BALUARD_BITBUCKET_CLIENT_ID" && -n "$BALUARD_BITBUCKET_CLIENT_SECRET" ]] || { echo "provider client ids missing or empty in ~/.secrets"; exit 1; }
	mkdir -p "$HOME/.cache/baluard-tmp"
	export TMPDIR="$HOME/.cache/baluard-tmp"
	set -a; source ~/.config/environment.d/baluard.conf; set +a
	export TAURI_SIGNING_PRIVATE_KEY="$(cat ~/.tauri/baluard-updater.key)"
	[[ -n "$TAURI_SIGNING_PRIVATE_KEY" ]] || { echo "updater signing key missing"; exit 1; }
	export TAURI_SIGNING_PRIVATE_KEY_PASSWORD=
	just android-apk-release
	if [[ "${ANDROID_LEG_UPLOAD:-1}" == "1" ]]; then
	  just play-submit-all
	else
	  echo "ANDROID_LEG_UPLOAD=0: skipping Play upload and track promotion"
	fi
	INNER
	rm -f /tmp/leg-android.rc
	setsid bash -c 'bash -ic "bash /tmp/leg-android-inner.sh > /tmp/leg-android.log 2>&1 </dev/null; echo \$? > /tmp/leg-android.rc"' </dev/null >/dev/null 2>&1 &
	echo "android leg launched: poll /tmp/leg-android.rc (tail /tmp/leg-android.log)"

build-macos:
	#!/usr/bin/env bash
	set -euo pipefail
	if [[ -f /tmp/leg-macos.log && ! -f /tmp/leg-macos.rc ]]; then
	  echo "macos leg looks already running: log exists with no rc; delete /tmp/leg-macos.log to force a relaunch"
	  exit 1
	fi
	cat > /tmp/leg-macos-inner.sh <<'INNER'
	set -euo pipefail
	unset BALUARD_CHROME_CLIENT_ID BALUARD_CHROME_CLIENT_SECRET BALUARD_CHROME_REFRESH_TOKEN BALUARD_AMO_JWT_KEY BALUARD_AMO_JWT_SECRET
	sec() { grep -m1 "^\(export \)\?$1=" ~/.secrets | cut -d= -f2- | sed -E "s/^\"(.*)\"\$/\1/; s/^'(.*)'\$/\1/"; }
	export BALUARD_GITLAB_CLIENT_ID="$(sec BALUARD_GITLAB_CLIENT_ID)"
	export BALUARD_CODEBERG_CLIENT_ID="$(sec BALUARD_CODEBERG_CLIENT_ID)"
	export BALUARD_BITBUCKET_CLIENT_ID="$(sec BALUARD_BITBUCKET_CLIENT_ID)"
	export BALUARD_BITBUCKET_CLIENT_SECRET="$(sec BALUARD_BITBUCKET_CLIENT_SECRET)"
	[[ -n "$BALUARD_GITLAB_CLIENT_ID" && -n "$BALUARD_CODEBERG_CLIENT_ID" && -n "$BALUARD_BITBUCKET_CLIENT_ID" && -n "$BALUARD_BITBUCKET_CLIENT_SECRET" ]] || { echo "provider client ids missing or empty in ~/.secrets"; exit 1; }
	set -a; source ~/.config/environment.d/baluard.conf; set +a
	export TAURI_SIGNING_PRIVATE_KEY="$(cat ~/.tauri/baluard-updater.key)"
	[[ -n "$TAURI_SIGNING_PRIVATE_KEY" ]] || { echo "updater signing key missing"; exit 1; }
	export TAURI_SIGNING_PRIVATE_KEY_PASSWORD=
	scripts/build-macos-aarch64-deliverable.sh
	grep -aq "$BALUARD_GITLAB_CLIENT_ID" desktop/src-tauri/binaries/baluard-daemon-aarch64-apple-darwin
	grep -aq "$BALUARD_CODEBERG_CLIENT_ID" desktop/src-tauri/binaries/baluard-daemon-aarch64-apple-darwin
	grep -aq "$BALUARD_BITBUCKET_CLIENT_ID" desktop/src-tauri/binaries/baluard-daemon-aarch64-apple-darwin
	grep -aq "$BALUARD_BITBUCKET_CLIENT_SECRET" desktop/src-tauri/binaries/baluard-daemon-aarch64-apple-darwin
	INNER
	rm -f /tmp/leg-macos.rc
	setsid bash -c 'bash -ic "bash /tmp/leg-macos-inner.sh > /tmp/leg-macos.log 2>&1 </dev/null; echo \$? > /tmp/leg-macos.rc"' </dev/null >/dev/null 2>&1 &
	echo "macos leg launched: poll /tmp/leg-macos.rc (tail /tmp/leg-macos.log)"

build-ios:
	#!/usr/bin/env bash
	set -euo pipefail
	if [[ -f /tmp/leg-ios.log && ! -f /tmp/leg-ios.rc ]]; then
	  echo "ios leg looks already running: log exists with no rc; delete /tmp/leg-ios.log to force a relaunch"
	  exit 1
	fi
	cat > /tmp/leg-ios-inner.sh <<'INNER'
	set -euo pipefail
	unset BALUARD_CHROME_CLIENT_ID BALUARD_CHROME_CLIENT_SECRET BALUARD_CHROME_REFRESH_TOKEN BALUARD_AMO_JWT_KEY BALUARD_AMO_JWT_SECRET
	sec() { grep -m1 "^\(export \)\?$1=" ~/.secrets | cut -d= -f2- | sed -E "s/^\"(.*)\"\$/\1/; s/^'(.*)'\$/\1/"; }
	cd "$(git rev-parse --show-toplevel)"
	# The Mac archive and the ASC upload both bake the version in; drift here is unrecoverable after upload.
	ws_ver="$(awk -F'"' '/^version = /{print $2; exit}' Cargo.toml)"
	ios_ver="$(grep -m1 'MARKETING_VERSION' mobile/iosApp/Baluard.xcodeproj/project.pbxproj | grep -oE '[0-9]+\.[0-9]+\.[0-9]+')"
	[[ "$ws_ver" == "$ios_ver" ]] || { echo "MARKETING_VERSION ($ios_ver) != workspace version ($ws_ver); bump the pbxproj first"; exit 1; }
	[[ -z "$(git status --porcelain)" ]] || { echo "working tree dirty; commit and push first"; exit 1; }
	[[ -z "$(git log origin/main..HEAD)" ]] || { echo "unpushed commits; push first"; exit 1; }
	keychain_pass="$(sec BALUARD_MACOS_KEYCHAIN_PASS)"
	[[ -n "$keychain_pass" ]] || { echo "BALUARD_MACOS_KEYCHAIN_PASS missing or empty in ~/.secrets"; exit 1; }
	ssh attd-zenx.local 'set -e; cd /Users/esteban/Dev/Baluard/baluard && git pull --ff-only >/dev/null && git rev-parse --short HEAD'
	# A masked archive failure exports the stale xcarchive (hit for
	# real: 0.17.3 ipa exported while 0.18.0 failed to build), so the
	# gates grep the logs, never trust the pipe.
	ssh attd-zenx.local "set -e
	security unlock-keychain -p '$keychain_pass' \$HOME/Library/Keychains/baluard-build.keychain-db
	cd /Users/esteban/Dev/Baluard/baluard
	/opt/homebrew/bin/just ios-xcframework > /tmp/baluard-xfw.log 2>&1
	cd mobile && ./gradlew :shared:linkReleaseFrameworkIosArm64 > /tmp/baluard-link.log 2>&1 && cd ..
	rm -rf build/ios-export build/Baluard.xcarchive
	xcodebuild -project mobile/iosApp/Baluard.xcodeproj -scheme Baluard -configuration Release -destination 'generic/platform=iOS' -archivePath build/Baluard.xcarchive -allowProvisioningUpdates -authenticationKeyPath ~/.appstoreconnect/private_keys/AuthKey_785T7JSXTB.p8 -authenticationKeyID 785T7JSXTB -authenticationKeyIssuerID 2789c7ff-0cd7-4179-9ca2-27e2d1e9bb2c OTHER_CODE_SIGN_FLAGS='--keychain=\$HOME/Library/Keychains/baluard-build.keychain-db' archive > /tmp/baluard-archive.log 2>&1
	grep -q 'BUILD SUCCEEDED' /tmp/baluard-archive.log
	xcodebuild -exportArchive -archivePath build/Baluard.xcarchive -exportOptionsPlist mobile/iosApp/ExportOptions.plist -exportPath build/ios-export -allowProvisioningUpdates -authenticationKeyPath ~/.appstoreconnect/private_keys/AuthKey_785T7JSXTB.p8 -authenticationKeyID 785T7JSXTB -authenticationKeyIssuerID 2789c7ff-0cd7-4179-9ca2-27e2d1e9bb2c > /tmp/baluard-export.log 2>&1
	grep -q 'EXPORT SUCCEEDED' /tmp/baluard-export.log
	ipa_ver="\$(unzip -p build/ios-export/Baluard.ipa Payload/Baluard.app/Info.plist > /tmp/baluard-pl.out && plutil -p /tmp/baluard-pl.out | awk '/ShortVersionString/{print \$3}' | tr -d '\"')"
	[[ "\$ipa_ver" == "$ws_ver" ]] || { echo "exported ipa is version \$ipa_ver, want $ws_ver"; exit 1; }
	ls -la build/ios-export/Baluard.ipa"
	scp -q attd-zenx.local:/Users/esteban/Dev/Baluard/baluard/build/ios-export/Baluard.ipa /tmp/baluard-ios-leg.ipa
	ASC_TIMEOUT=300 asc builds upload --app 6844615233 --ipa /tmp/baluard-ios-leg.ipa
	rm -f /tmp/baluard-ios-leg.ipa
	echo "ios build uploaded; waiting for processing and submitting for review..."
	scripts/asc-submit-ios.sh "$ws_ver"
	INNER
	rm -f /tmp/leg-ios.rc
	setsid bash -c 'bash -ic "bash /tmp/leg-ios-inner.sh > /tmp/leg-ios.log 2>&1 </dev/null; echo \$? > /tmp/leg-ios.rc"' </dev/null >/dev/null 2>&1 &
	echo "ios leg launched: poll /tmp/leg-ios.rc (tail /tmp/leg-ios.log)"

# Linux-only iOS store leg (linux-ios-toolkit pipeline; no Mac - the Kotlin
# framework links on the local macOS VM). Env: IOS_LEG_UPLOAD=0 skips the ASC
# upload for verification runs. Relaunch after a failed run:
# rm -f /tmp/leg-ios-linux.{log,rc} then a bare `just build-ios-linux` with NO
# redirect (the redirect creates the log the guard refuses on).
build-ios-linux:
	#!/usr/bin/env bash
	set -euo pipefail
	if [[ -f /tmp/leg-ios-linux.log && ! -f /tmp/leg-ios-linux.rc ]]; then
	  echo "ios-linux leg looks already running: log exists with no rc; rm -f /tmp/leg-ios-linux.log to force a relaunch"
	  exit 1
	fi
	cat > /tmp/leg-ios-linux-inner.sh <<'INNER'
	set -euo pipefail
	unset BALUARD_CHROME_CLIENT_ID BALUARD_CHROME_CLIENT_SECRET BALUARD_CHROME_REFRESH_TOKEN BALUARD_AMO_JWT_KEY BALUARD_AMO_JWT_SECRET
	cd "$(git rev-parse --show-toplevel)"
	fail() { echo "ios-linux: $*" >&2; exit 1; }
	# Version drift is unrecoverable after upload (same gate as the Mac leg).
	ws_ver="$(awk -F'"' '/^version = /{print $2; exit}' Cargo.toml)"
	ios_ver="$(grep -m1 'MARKETING_VERSION' mobile/iosApp/Baluard.xcodeproj/project.pbxproj | grep -oE '[0-9]+\.[0-9]+\.[0-9]+')"
	[[ "$ws_ver" == "$ios_ver" ]] || fail "MARKETING_VERSION ($ios_ver) != workspace version ($ws_ver); bump the pbxproj first"
	build_num="$(grep -m1 'CURRENT_PROJECT_VERSION' mobile/iosApp/Baluard.xcodeproj/project.pbxproj | grep -oE '[0-9]+')"
	[[ -n "$build_num" ]] || fail "no CURRENT_PROJECT_VERSION in the pbxproj"
	[[ -z "$(git status --porcelain)" ]] || fail "working tree dirty; commit and push first"
	[[ -z "$(git log origin/main..HEAD)" ]] || fail "unpushed commits; push first"
	# Machine-local toolchain guards.
	TOOLKIT="$HOME/Dev/Contrib/linux-ios-toolkit"
	PY="$HOME/.venvs/ios-ship/bin/python"
	export ASC_KEY_ID=785T7JSXTB
	export ASC_ISSUER_ID=2789c7ff-0cd7-4179-9ca2-27e2d1e9bb2c
	export ASC_KEY_PATH="$HOME/Dev/Sign-Keys-Certs/asc-key/AuthKey_785T7JSXTB.p8"
	SDK="$HOME/.config/xtool/darwin.xtoolsdk/Xcode.app/Contents/Developer/Platforms/iPhoneOS.platform/Developer/SDKs/iPhoneOS.sdk"
	[[ -f "$TOOLKIT/tools/asc.py" ]] || fail "linux-ios-toolkit checkout missing at $TOOLKIT"
	grep -q 'autofill-credential-provider' "$TOOLKIT/tools/asc.py" || fail "asc.py lost the entitlements patch (autofill key not in COPY_ENTITLEMENT_KEYS); re-apply or pin the checkout"
	[[ -x "$PY" ]] || fail "python env missing at $PY (cryptography venv for asc.py)"
	[[ -x "$HOME/Apps/swift/usr/bin/clang" ]] || fail "swift toolchain layout flattened (need usr/bin/clang; rebuild the usr/ layout)"
	[[ -f "mobile/iosApp/actool" ]] && grep -q 'print-asset-tag-combinations' mobile/iosApp/actool || fail "mobile/iosApp/actool dispatcher missing (must answer --print-asset-tag-combinations, exec the toolkit actool)"
	command -v rcodesign >/dev/null || fail "rcodesign not on PATH"
	command -v xtool >/dev/null || fail "xtool not on PATH"
	command -v zip >/dev/null || fail "zip not on PATH"
	# Kotlin framework link runs on the local macOS VM (quickemu Sequoia, Xcode 16.4) - no physical Mac.
	# androidMain is excluded from the staleness check: it is not linked into the iOS framework, and its committed uniffi bindings regenerate after every FFI change regardless.
	fw="mobile/shared/build/xcode-frameworks/Release/iphoneos27.2/BaluardShared.framework/BaluardShared"
	stale_kt="$(find mobile/shared/src/commonMain mobile/shared/src/iosMain -name '*.kt' -newer "$fw" -print -quit 2>/dev/null || true)"
	if [[ ! -f "$fw" || -n "$stale_kt" ]]; then
	  VMKEY="$HOME/.local/share/baluard-smoke/mac-guest-key"
	  [[ -r "$VMKEY" ]] || fail "macOS VM ssh key missing at $VMKEY"
	  vm_ssh_port="$(pgrep -af 'macos-sequoia/disk.qcow2' | grep -oE 'hostfwd=tcp::[0-9]+-:22' | head -1 | sed -E 's/.*::([0-9]+)-.*/\1/' || true)"
	  if [[ -z "$vm_ssh_port" ]]; then
	    echo "ios-linux: macOS VM down; booting (first ssh can take ~4 min)..."
	    (cd "$HOME/vms" && setsid "$HOME/.local/bin/quickemu-vnc" --vm macos-sequoia.conf --display none </dev/null >/dev/null 2>&1 &)
	    for _ in $(seq 1 60); do
	      sleep 10
	      vm_ssh_port="$(pgrep -af 'macos-sequoia/disk.qcow2' | grep -oE 'hostfwd=tcp::[0-9]+-:22' | head -1 | sed -E 's/.*::([0-9]+)-.*/\1/' || true)"
	      [[ -n "$vm_ssh_port" ]] && break
	    done
	  fi
	  [[ -n "$vm_ssh_port" ]] || fail "macOS VM did not expose an ssh port"
	  VMSSH="ssh -i $VMKEY -o IdentitiesOnly=yes -o StrictHostKeyChecking=accept-new -o ConnectTimeout=10 -o ServerAliveInterval=5 -o ServerAliveCountMax=2 -p $vm_ssh_port smoketests@localhost"
	  # qemu hostfwd accepts TCP before the guest sshd answers, so ssh can hang forever on the banner; every probe gets a hard timeout.
	  for _ in $(seq 1 60); do
	    timeout 15 $VMSSH 'echo up' >/dev/null 2>&1 && break
	    sleep 10
	  done
	  timeout 15 $VMSSH 'echo up' >/dev/null 2>&1 || fail "macOS VM ssh unreachable after boot wait"
	  timeout 15 $VMSSH 'test -d ~/jdk/Contents/Home' || fail "JDK missing on the macOS VM (expected ~/jdk); install once"
	  timeout 15 $VMSSH 'test -d /Applications/Xcode.app' || fail "Xcode missing on the macOS VM; install once"
	  if [[ -f "$fw" ]]; then
	    echo "ios-linux: Kotlin newer than the linked framework ($stale_kt); relinking on the macOS VM"
	  else
	    echo "ios-linux: Kotlin framework missing; linking on the macOS VM"
	  fi
	  rsync -a --delete -e "ssh -i $VMKEY -o IdentitiesOnly=yes -p $vm_ssh_port" mobile/ smoketests@localhost:baluard-mobile/ --exclude shared/build --exclude androidApp/build --exclude iosApp/xtool --exclude iosApp/Frameworks --exclude .gradle --exclude build
	  $VMSSH 'export JAVA_HOME=$HOME/jdk/Contents/Home; cd ~/baluard-mobile && ./gradlew :shared:linkReleaseFrameworkIosArm64 --no-daemon'
	  rsync -a --delete -e "ssh -i $VMKEY -o IdentitiesOnly=yes -p $vm_ssh_port" smoketests@localhost:baluard-mobile/shared/build/bin/iosArm64/releaseFramework/BaluardShared.framework mobile/shared/build/xcode-frameworks/Release/iphoneos27.2/
	fi
	[[ -r "$ASC_KEY_PATH" ]] || fail "ASC key unreadable at $ASC_KEY_PATH"
	# 1. Rust staticlib cross-compile.
	cat > /tmp/clang-ios-wrapper.sh <<'CC'
	#!/usr/bin/env bash
	exec "$HOME/Apps/swift/usr/bin/clang" -target arm64-apple-ios17.0 -isysroot "$HOME/.config/xtool/darwin.xtoolsdk/Xcode.app/Contents/Developer/Platforms/iPhoneOS.platform/Developer/SDKs/iPhoneOS.sdk" "$@"
	CC
	chmod +x /tmp/clang-ios-wrapper.sh
	export PATH="$HOME/.rustup/toolchains/stable-x86_64-unknown-linux-gnu/bin:$PATH"
	export SDKROOT="$SDK"
	export CC_aarch64_apple_ios=/tmp/clang-ios-wrapper.sh
	export AR_aarch64_apple_ios="$HOME/Apps/swift/usr/bin/llvm-ar"
	export RANLIB_aarch64_apple_ios="$HOME/Apps/swift/usr/bin/llvm-ranlib"
	export RUSTC="$(rustup which rustc)"
	cargo rustc -p baluard-uniffi --release --crate-type staticlib --no-default-features --target aarch64-apple-ios
	# 2. Regenerate Swift bindings + header/modulemap; committed Kotlin bindings must not drift.
	(cd mobile && ./scripts/regen-bindings.sh --swift >/dev/null)
	[[ -z "$(git status --porcelain)" ]] || { git status --porcelain; fail "regenerated bindings drifted; commit them before running the leg"; }
	# 3. Assemble the xcframework slice (header/modulemap come from Generated, not cargo output).
	fwdir=mobile/iosApp/Frameworks/BaluardCore.xcframework/ios-arm64
	cp target/aarch64-apple-ios/release/libbaluard_uniffi.a "$fwdir/libbaluard_uniffi.a"
	cp mobile/iosApp/BaluardCore/Generated/BaluardCoreFFI.h "$fwdir/Headers/BaluardCoreFFI.h"
	cp mobile/iosApp/BaluardCore/Generated/BaluardCoreFFI.modulemap "$fwdir/Headers/module.modulemap"
	# 4. xtool build (the toolkit actool compiles the classic multi-size icon set).
	(cd mobile/iosApp && PATH="$HOME/Apps/swift/bin:$PATH" xtool dev build --configuration release >/dev/null)
	$PY -c "import sys; sys.path.insert(0, '$TOOLKIT/tools'); import car_check; p = car_check.check_car(open('mobile/iosApp/xtool/Baluard.app/Assets.car','rb').read()); print('car_check:', p or 'PASSES'); sys.exit(1 if p else 0)"
	# 5. Stamp, provision, fill team prefix, sign inside-out. No timestamp:
	# Apple's TSA is unreachable from this host and store builds do not need one.
	DARWIN_SDK="$HOME/.config/xtool/darwin.xtoolsdk/Xcode.app/Contents/Developer/Platforms/iPhoneOS.platform/Developer/SDKs" XCODE_VERSION=27.2 XCODE_BUILD=27B52 \
	  $PY "$TOOLKIT/tools/asc.py" stamp mobile/iosApp/xtool/Baluard.app "$build_num"
	APP_GROUPS=group.app.baluard.mobile ASC_ENTITLEMENTS_PATH=mobile/iosApp/Baluard/Baluard.entitlements ASC_EXPORT_OPTIONS=mobile/iosApp/ExportOptions.plist \
	  $PY "$TOOLKIT/tools/asc.py" identity mobile/iosApp/xtool/Baluard.app mobile/iosApp/xtool/ship-signing
	$PY "$TOOLKIT/tools/fill-team-prefix.py" --team CHA7PJT9X2 mobile/iosApp/xtool/Baluard.app
	# xtool dev build strips $(AppIdentifierPrefix) to "", so fill-team-prefix.py
	# sees no placeholder; stamp the team prefix onto BaluardKeychainAccessGroup directly.
	$PY -c "
	import plistlib, sys
	from pathlib import Path
	for p in [
	    Path('mobile/iosApp/xtool/Baluard.app/Info.plist'),
	    Path('mobile/iosApp/xtool/Baluard.app/PlugIns/BaluardAutoFill.appex/Info.plist'),
	]:
	    d = plistlib.loads(p.read_bytes())
	    val = d.get('BaluardKeychainAccessGroup', '')
	    if val == 'app.baluard.shared':
	        d['BaluardKeychainAccessGroup'] = 'CHA7PJT9X2.' + val
	        p.write_bytes(plistlib.dumps(d))
	    elif val != 'CHA7PJT9X2.app.baluard.shared':
	        sys.exit(f'{p}: unexpected BaluardKeychainAccessGroup {val!r}')
	# asc.py copies the profile wildcard CHA7PJT9X2.* verbatim into keychain-access-groups;
	# iOS securityd requires the concrete group name in signed binary entitlements.
	for ep in [
	    Path('mobile/iosApp/xtool/ship-signing/entitlements.plist'),
	    Path('mobile/iosApp/xtool/ship-signing/BaluardAutoFill-entitlements.plist'),
	]:
	    d = plistlib.loads(ep.read_bytes())
	    groups = d.get('keychain-access-groups')
	    if not isinstance(groups, list) or not any(g in ('CHA7PJT9X2.*', 'CHA7PJT9X2.app.baluard.shared') for g in groups):
	        sys.exit(f'{ep}: unexpected keychain-access-groups {groups!r}')
	    d['keychain-access-groups'] = ['CHA7PJT9X2.app.baluard.shared']
	    ep.write_bytes(plistlib.dumps(d))
	"
	SIGN="--pem-file mobile/iosApp/xtool/ship-signing/key.pem --certificate-der-file mobile/iosApp/xtool/ship-signing/cert.der --team-name CHA7PJT9X2 --timestamp-url none"
	rcodesign sign $SIGN --entitlements-xml-file mobile/iosApp/xtool/ship-signing/BaluardAutoFill-entitlements.plist mobile/iosApp/xtool/Baluard.app/PlugIns/BaluardAutoFill.appex
	rcodesign sign $SIGN --entitlements-xml-file mobile/iosApp/xtool/ship-signing/entitlements.plist mobile/iosApp/xtool/Baluard.app
	# 6. Package and validate offline (the validator is App Store ITMS-equivalent).
	ipa=/tmp/baluard-ios-linux-leg.ipa
	rm -f "$ipa"; rm -rf /tmp/ipa-stage-linux
	mkdir -p /tmp/ipa-stage-linux/Payload
	cp -a mobile/iosApp/xtool/Baluard.app /tmp/ipa-stage-linux/Payload/
	(cd /tmp/ipa-stage-linux && zip -qry "$ipa" Payload)
	DARWIN_SDK="$HOME/.config/xtool/darwin.xtoolsdk/Xcode.app/Contents/Developer/Platforms/iPhoneOS.platform/Developer/SDKs" \
	  $PY "$TOOLKIT/tools/asc.py" validate "$ipa"
	ipa_ver="$( $PY -c "import zipfile, plistlib; z = zipfile.ZipFile('$ipa'); n = next(n for n in z.namelist() if n.count('/') == 2 and n.endswith('.app/Info.plist')); print(plistlib.loads(z.read(n))['CFBundleShortVersionString'])" )"
	[[ "$ipa_ver" == "$ws_ver" ]] || fail "packaged ipa is version $ipa_ver, want $ws_ver"
	if [[ "${IOS_LEG_UPLOAD:-1}" == "1" ]]; then
	  # Chunked upload with retry backoff: this box's DNS flaps between
	  # upstream resolvers and asc.py's bare urlopen dies on the first blip.
	  cat > /tmp/upload-retry.py <<'UP'
	import importlib.util, sys, time, zipfile, plistlib, hashlib, urllib.request, urllib.error
	from pathlib import Path
	spec = importlib.util.spec_from_file_location('asc', sys.argv[1])
	asc = importlib.util.module_from_spec(spec); spec.loader.exec_module(asc)
	def resilient(fn, tries=6, delay=5, what=''):
	    last = None
	    for i in range(tries):
	        try: return fn()
	        except (urllib.error.URLError, OSError) as e:
	            last = e; print(f'retry {i+1}/{tries} {what}: {e}', flush=True); time.sleep(delay * (i + 1))
	    sys.exit(f'{what}: failed after {tries} tries: {last}')
	ipa = Path(sys.argv[2]); data = ipa.read_bytes()
	with zipfile.ZipFile(ipa) as z:
	    info_name = next(n for n in z.namelist() if n.count('/') == 2 and n.endswith('.app/Info.plist'))
	    info = plistlib.loads(z.read(info_name))
	upload_id = resilient(lambda: asc.call('POST', '/v1/buildUploads', {'data': {'type': 'buildUploads', 'attributes': {'cfBundleShortVersionString': info['CFBundleShortVersionString'], 'cfBundleVersion': info['CFBundleVersion'], 'platform': 'IOS'}, 'relationships': {'app': asc.rel('apps', '6844615233')}}}))['data']['id']
	print('uploadId', upload_id, flush=True)
	file = resilient(lambda: asc.call('POST', '/v1/buildUploadFiles', {'data': {'type': 'buildUploadFiles', 'attributes': {'assetType': 'ASSET', 'fileName': ipa.name, 'fileSize': len(data), 'uti': 'com.apple.ipa'}, 'relationships': {'buildUpload': asc.rel('buildUploads', upload_id)}}}))['data']
	ops = file['attributes']['uploadOperations']
	for idx, op in enumerate(ops):
	    part = data[op['offset']:op['offset'] + op['length']]
	    headers = {h['name']: h['value'] for h in op.get('requestHeaders') or []}
	    def put():
	        req = urllib.request.Request(op['url'], data=part, method=op['method'], headers=headers)
	        with urllib.request.urlopen(req, timeout=600) as resp: return resp.status
	    print(f'part {idx+1}/{len(ops)} -> ' + str(resilient(put, what=f'part {idx+1}/{len(ops)}')), flush=True)
	resilient(lambda: asc.call('PATCH', f'/v1/buildUploadFiles/{file["id"]}', {'data': {'type': 'buildUploadFiles', 'id': file['id'], 'attributes': {'uploaded': True, 'sourceFileChecksums': {'file': {'hash': hashlib.md5(data).hexdigest(), 'algorithm': 'MD5'}}}}}), what='checksum patch')
	state = {}
	for _ in range(120):
	    try: state = asc.call('GET', f'/v1/buildUploads/{upload_id}')['data']['attributes']['state']
	    except SystemExit: time.sleep(10); continue
	    if state.get('state') in ('COMPLETE', 'FAILED'): break
	    time.sleep(15)
	print(f'buildUpload {upload_id}: {state.get("state")}', flush=True)
	for kind in ('errors', 'warnings', 'infos'):
	    for item in state.get(kind) or []: print(f'  {kind[:-1]} {item.get("code")}: {item.get("description")}', flush=True)
	sys.exit(0 if state.get('state') == 'COMPLETE' else 1)
	UP
	  ASC_KEY_ID=785T7JSXTB ASC_ISSUER_ID=2789c7ff-0cd7-4179-9ca2-27e2d1e9bb2c ASC_KEY_PATH="$ASC_KEY_PATH" \
	    "$PY" /tmp/upload-retry.py "$TOOLKIT/tools/asc.py" "$ipa"
	  echo "ios-linux build uploaded; waiting for processing and submitting for review..."
	  scripts/asc-submit-ios.sh "$ws_ver"
	else
	  echo "IOS_LEG_UPLOAD=0: skipping upload and review submit; ipa at $ipa"
	fi
	INNER
	rm -f /tmp/leg-ios-linux.rc
	setsid bash -c 'bash -ic "bash /tmp/leg-ios-linux-inner.sh > /tmp/leg-ios-linux.log 2>&1 </dev/null; echo \$? > /tmp/leg-ios-linux.rc"' </dev/null >/dev/null 2>&1 &
	echo "ios-linux leg launched: poll /tmp/leg-ios-linux.rc (tail /tmp/leg-ios-linux.log)"

legs-status:
	#!/usr/bin/env bash
	set -euo pipefail
	FAILED=0
	for leg in linux windows android macos ios ios-linux; do
	  rc="/tmp/leg-$leg.rc"; logf="/tmp/leg-$leg.log"
	  if [[ -f "$rc" ]]; then
	    echo "$leg: rc=$(cat "$rc")"
	    [[ "$(cat "$rc")" == "0" ]] || FAILED=1
	  elif [[ -f "$logf" ]]; then
	    echo "$leg: running (log $(wc -c < "$logf") bytes)"
	  else
	    echo "$leg: not launched"
	  fi
	done
	exit "$FAILED"

# Build desktop app (production bundle)
# _sidecar-force (not _sidecar) because the staleness check keys on Rust
# source mtimes only: a version bump that edits manifests alone would ship
# stale sidecars (the 0.2.0 defect).
desktop-build: _sysdeps-desktop _sidecar-force desktop-deps _nmh-manifests
	#!/usr/bin/env bash
	set -euo pipefail
	if [[ "$(uname -s)" == "Linux" ]]; then
		export PKG_CONFIG_PATH="/usr/lib64/pkgconfig:/usr/share/pkgconfig${PKG_CONFIG_PATH:+:$PKG_CONFIG_PATH}"
		# linuxdeploy's bundled strip predates .relr.dyn sections (type 0x13)
		# in Fedora 44+ system libs and fails every AppImage bundle with
		# "failed to run linuxdeploy". NO_STRIP skips its strip pass; the
		# RPM/DEB bundles are unaffected.
		export NO_STRIP=true
	fi
	{{ linuxbrew_env }} cd desktop && npm run tauri build

# Build the Windows desktop installer (NSIS setup.exe) on a Linux/macOS host.
# Cross-compiles the daemon and CLI sidecars with cargo-xwin, then runs tauri
# build with the NSIS bundle. MSI stays a Windows-only build (WiX). Requires
# cargo-xwin, clang, lld, llvm-rc, and makensis; see scripts/build-windows-installer.sh.
desktop-windows: desktop-deps
	./scripts/build-windows-installer.sh

# Diff the NSIS installer fork against the upstream template for the
# installed CLI version; expect exactly the two documented divergences.
nsis-fork-diff:
	#!/usr/bin/env bash
	set -euo pipefail
	ver="$(node -p "require('./desktop/node_modules/@tauri-apps/cli/package.json').version")"
	url="https://raw.githubusercontent.com/tauri-apps/tauri/tauri-cli-v${ver}/crates/tauri-bundler/src/bundle/windows/nsis/installer.nsi"
	curl -sfL "$url" | diff - desktop/src-tauri/installer.nsi || true

# Bump the product version everywhere it lives (Cargo workspace, Android
# versionName/versionCode, extension manifest) and rebuild the committed
# extension dists. Refuses non-semver and non-increasing versions.
bump-version new_version:
	./scripts/bump-version.sh {{new_version}}

# Generate the NMH host manifests the deb/rpm bundles register with each
# browser. BALUARD_CHROME_EXTENSION_ID bakes the real Chrome Web Store origin
# in; without it the chrome manifests get a placeholder (loud stderr warning).
_nmh-manifests:
	./scripts/build-nmh-manifests.sh

# Back up machine-local signing and release material without reproducible
# environments or large Android/Linux artifacts. The ZIP contains secrets.
backup-baluard-dot-home:
	#!/usr/bin/env bash
	set -euo pipefail
	umask 077
	source_dir="$HOME/.baluard"
	downloads="$HOME/Downloads"
	[[ -d "$source_dir" ]] || { echo "Missing $source_dir" >&2; exit 1; }
	[[ -d "$downloads" ]] || { echo "Missing $downloads" >&2; exit 1; }
	command -v zip >/dev/null
	command -v unzip >/dev/null
	archive="$downloads/baluard-dot-home-$(date -u +%Y%m%d-%H%M%S).zip"
	[[ ! -e "$archive" ]] || { echo "Refusing to overwrite $archive" >&2; exit 1; }
	trap 'rm -f -- "$archive"' ERR
	(
		cd "$HOME"
		zip -q -r -y "$archive" .baluard \
			-x '.baluard/fdroidserver-venv' '.baluard/fdroidserver-venv/*' \
			'*.deb' '*.rpm' '*.apk' '*.aab'
	)
	unzip -tq "$archive"
	chmod 600 "$archive"
	trap - ERR
	printf 'Backup: %s\n' "$archive"
	du -h "$archive"

# D79: print (do not run) the updater signing-key generation command.
# The private key never leaves your machine; the PUBLIC key from that
# output replaces REPLACE_WITH_UPDATER_PUBLIC_KEY in
# desktop/src-tauri/tauri.conf.json, and the private key becomes the
# TAURI_SIGNING_PRIVATE_KEY repository secret.
updater-key:
	@echo 'npx @tauri-apps/cli signer generate -w ~/.tauri/baluard-updater.key'

# Print the Android upload-key command. The keystore and passwords stay with you.
android-release-key:
	@echo 'mkdir -p ~/.baluard && keytool -genkeypair -v -keystore ~/.baluard/baluard-android-upload.keystore -alias baluard-upload -keyalg RSA -keysize 4096 -validity 10000'
	@echo 'Back up the keystore and passwords before building the release.'

# Install-and-launch smoke test for a built Linux package (deb or rpm).
# Usage: just smoke-pkg desktop/src-tauri/target/release/bundle/deb/*.deb
# Installs with the distro package manager (declared runtime deps must
# resolve — this catches soname drift), launches under Xvfb, asserts the
# daemon socket appears, saves a screenshot. See scripts/linux-smoke.sh.
smoke-pkg pkg:
	#!/usr/bin/env bash
	set -euo pipefail
	if [[ "$(uname -s)" != "Linux" ]]; then
		echo "Linux only."
		exit 1
	fi
	bash scripts/linux-smoke.sh "{{pkg}}"

# ── App Icons ──────────────────────────────────────────────────────────────

# Upload the play-flavor AAB to a Play testing track through the androidpublisher
# API (BALUARD_PLAY_SERVICE_ACCOUNT_JSON gated; default ~/.baluard/play-service-account.json).
# BALUARD_PLAY_TRACK selects internal (default), alpha (closed), or production with
# BALUARD_PLAY_ALLOW_PRODUCTION=1. Track: https://baluard.app ../pylos/references/google-play.md
play-submit:
	./scripts/upload-play-release.sh

# Both pre-release tracks in one command: internal upload, then alpha (the
# second run assigns the committed bundle instead of re-uploading), then
# the track-parity read-back gate (release-protocol: both pre-release
# tracks carry the same version every release).
play-submit-all:
	./scripts/upload-play-release.sh
	BALUARD_PLAY_TRACK=alpha ./scripts/upload-play-release.sh
	./scripts/upload-play-release.sh --tracks

# Read-only Play verdict: versionCodes on both pre-release tracks, failing
# while either track still serves a code other than the workspace's (the
# store-side close-out check, like ext-verdicts).
play-tracks:
	./scripts/upload-play-release.sh --tracks

# Report store verdicts without submitting anything (AMO version status +
# Chrome item status); with --guard it refuses to let ext-submit stack a
# new submission on a listing still in review.
ext-verdicts *args:
	./scripts/extension-verdicts.sh {{ args }}

# Freshness table for the crates the release checklist names manually
# (libgit2-sys and friends): locked version vs the newest crates.io release.
dep-freshness:
	./scripts/dep-freshness.sh

# Publish the staged release: notes pre-flight (verbatim approval lives in
# the notes file), gh release create --latest, stable-set upload, and the
# live-verify sweep as the final gate.
release-publish tag notes:
	./scripts/release-publish.sh "{{ tag }}" "{{ notes }}"

# Refresh the portable build's WebView2 fixed-runtime pin (review the hash
# before committing). --check prints pinned vs available and exits 0.
wv2-refresh *args:
	./scripts/refresh-webview2.sh {{ args }}

# ── E2E Smoke Test ─────────────────────────────────────────────────────────

# Seed TWO demo vaults (personal + work) with realistic mixed test data.
# Used for multi-vault switch testing. Password for both: baluard99
# Each vault gets a mix: logins, cards, notes, identities, passkeys, banks,
# plus folders and tags. Removes existing demo vaults first (preserves others).
# Seeded data is committed to each vault's git history (baluard sync commit),
# so a manual push carries the entries — not just meta.
# Seed the personal + work demo vaults into the platform data directory.
seed-demo: build-release
	#!/usr/bin/env bash
	set -euo pipefail
	case "$(uname -s)" in
	Darwin) DATA_DIR="$HOME/Library/Application Support/baluard" ;;
	Linux)  DATA_DIR="${XDG_DATA_HOME:-$HOME/.local/share}/baluard" ;;
	MINGW*|MSYS*|CYGWIN*) DATA_DIR="$LOCALAPPDATA/baluard" ;;
	*)      DATA_DIR="${XDG_DATA_HOME:-$HOME/.local/share}/baluard" ;;
	esac
	exec bash scripts/seed-demo.sh "$DATA_DIR"

# Seed the same demo vaults into an explicit directory (fixtures, VMs, emulators).
seed-demo-to-path data-dir: build-release
	#!/usr/bin/env bash
	set -euo pipefail
	exec bash scripts/seed-demo.sh "{{ data-dir }}" --yes

# End-to-end smoke test (requires release build)
e2e: build-release
	#!/usr/bin/env bash
	set -euo pipefail
	VAULT=$(mktemp -d)
	SOCK=$(mktemp -u /tmp/baluard-test-XXXXX)
	CLI="target/release/{{ binary }} --vault-path $VAULT --socket $SOCK"
	echo "Vault: $VAULT Socket: $SOCK"
	echo ""
	echo "=== INIT ===" && printf "testpass123\ntestpass123\n" | target/release/{{ binary }} init --vault-path "$VAULT"
	echo ""
	echo "=== DAEMON ===" && target/release/{{ daemon }} --vault-path "$VAULT" --socket "$SOCK" &>/tmp/baluard-daemon.log & DAEMON_PID=$!; sleep 1
	echo "=== PING ===" && $CLI ping
	echo ""
	echo "=== UNLOCK ===" && $CLI unlock <<< "testpass123"
	echo ""
	echo "=== ADD ===" && $CLI add login --name "Test" --username "user@test.com" --password "secret123"
	UUID=$($CLI list 2>&1 | grep -oE '[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}' | head -1)
	echo "UUID: $UUID"
	echo ""
	echo "=== GET ===" && $CLI get "$UUID" 2>&1
	echo ""
	echo "=== DELETE ===" && $CLI delete "$UUID"
	echo ""
	echo "=== LIST (empty) ===" && $CLI list
	echo ""
	echo "=== LOCK ===" && $CLI lock
	echo ""
	kill $DAEMON_PID 2>/dev/null; wait $DAEMON_PID 2>/dev/null || true
	rm -f "$SOCK" "${SOCK%.sock}.tok"
	rm -rf "$VAULT"
	echo ""
	echo "E2E passed."

# ── Clean ───────────────────────────────────────────────────────────────────

# Clean build artifacts
clean:
	cargo clean
	rm -rf {{ build_dir }} {{ dist_dir }}

# ── Release ─────────────────────────────────────────────────────────────────

# Cross-compile for all targets
cross-compile:
	#!/usr/bin/env bash
	set -euo pipefail
	mkdir -p {{ dist_dir }}
	TARGETS="x86_64-unknown-linux-gnu aarch64-unknown-linux-gnu x86_64-apple-darwin aarch64-apple-darwin"
	for target in $TARGETS; do
	echo "Building for $target..."
	{{ linuxbrew_env }} cargo build --release --target "$target" || echo "SKIP: $target (add rustup target)"
	done
	echo "Done."

# Stage the stable-name release set into release-upload/ (GitHub upload dir).
# The Android APK is not part of dist/: pass it via a direct call, e.g.
# scripts/stage-release-assets.sh --version 0.1.0 --apk ~/.baluard/fdroid/repo/<apk>.apk dist
release-stage dist-dir="dist":
	#!/usr/bin/env bash
	set -euo pipefail
	source scripts/release-common.sh
	version="$(version_from_cargo "$PWD")"
	code="$(version_code "$version")"
	apk="$HOME/.baluard/fdroid/repo/app.baluard.mobile_${code}.apk"
	require_list="$(stable_require_list "$version")"
	apk_args=()
	if [[ -f "$apk" ]]; then
		apk_args=(--apk "$apk")
	fi
	scripts/stage-release-assets.sh --version "$version" \
		"${apk_args[@]+${apk_args[@]}}" \
		--require "$require_list" \
		"{{ dist-dir }}"
	# staging stamps the updater sigs itself, before signing SHA256SUMS

# Build release archives (tar.gz + checksums)
release: build-release
	#!/usr/bin/env bash
	set -euo pipefail
	mkdir -p {{ dist_dir }}
	for bin in target/release/{{ binary }} target/release/{{ daemon }}; do
	[ -f "$bin" ] || { echo "Missing: $bin"; exit 1; }
	done
	ARCHIVE="{{ binary }}-{{ version }}-{{ os }}-{{ arch }}.tar.gz"
	tar -czf "{{ dist_dir }}/$ARCHIVE" \
	-C target/release {{ binary }} {{ daemon }}
	cd {{ dist_dir }} && (command -v shasum >/dev/null 2>&1 && shasum -a 256 "$ARCHIVE" || sha256sum "$ARCHIVE") > checksums.txt
	echo "Release {{ version }}: {{ dist_dir }}/$ARCHIVE"
	cat "$PWD/checksums.txt"

# Build release + ad-hoc codesign (macOS; no-op on Linux)
build-signed: build-release
	#!/usr/bin/env bash
	set -euo pipefail
	if [ "{{ os }}" = "macos" ]; then
	codesign --force -s - target/release/{{ binary }}
	codesign --force -s - target/release/{{ daemon }}
	echo "Signed: target/release/{{ binary }}, target/release/{{ daemon }}"
	else
	echo "Codesign skipped (non-macOS)"
	fi
	mkdir -p {{ build_dir }}
	cp target/release/{{ binary }}{{ ext }} {{ build_dir }}/
	cp target/release/{{ daemon }}{{ ext }} {{ build_dir }}/
	echo "Built: {{ build_dir }}/"

# ── Mobile (Android) ────────────────────────────────────────────────────────
# Build the Android debug APK. Runs on a macOS host: builds the Rust cdylib for
# all 4 ABIs, writes local.properties, runs `./gradlew :androidApp:assembleFdroidDebug`.
# Prereqs + flags: see mobile/scripts/build-android-apk.sh and ../pylos/references/dev-setup-mobile.md.
android-apk:
	cd mobile && ./scripts/build-android-apk.sh

# Build the signed release APK + Play AAB with the real upload keystore
# (~/.baluard/baluard-android-upload.keystore). Set BALUARD_ANDROID_STORE_PASSWORD
# and BALUARD_ANDROID_KEY_PASSWORD in the environment; the script verifies the
# signature with apksigner before reporting success.
android-apk-release:
	cd mobile && ./scripts/build-android-apk.sh --release

# Build + install the debug APK on a connected device (adb). Extra args
# forward to the script, e.g. `just android-install --device 192.168.1.50:38507`

# Android E2E (Phase 2): Maestro flows on a dedicated
# test device or emulator - NEVER a device holding real vaults (flow 01
# wipes app data). One-time Maestro install:
#   curl -Ls "https://get.maestro.mobile.dev" | bash
# Build + install the E2E APK first: mobile/scripts/build-android-apk.sh --e2e --install
# One-time setup: sdkmanager "emulator" "system-images;android-35;google_apis;x86_64"
# and avdmanager create avd -n baluard-e2e -k "system-images;android-35;google_apis;x86_64" -d pixel_5
# Launch the headless local e2e emulator under KVM (boots in ~50s).
emulator:
    #!/usr/bin/env bash
    set -euo pipefail
    SDK="${ANDROID_HOME:-$HOME/Android/Sdk}"
    if adb devices | grep -q "^emulator-5554"; then echo "emulator already running"; exit 0; fi
    setsid "$SDK/emulator/emulator" -avd baluard-e2e -no-window -gpu swiftshader_indirect -no-audio -no-boot-anim -no-snapshot > /tmp/baluard-emulator.log 2>&1 < /dev/null &
    for i in $(seq 1 30); do
      if [ "$(adb -s emulator-5554 shell getprop sys.boot_completed 2>/dev/null | tr -d '\r')" = "1" ]; then
        echo "emulator booted"; exit 0
      fi
      sleep 5
    done
    echo "emulator did not boot in 150s (see /tmp/baluard-emulator.log)"; exit 1

# Run the device-only Maestro flows on the local emulator (dogfooding-phase CI).
e2e-emu SERIAL="emulator-5554":
    #!/usr/bin/env bash
    set -euo pipefail
    SERIAL="${1:-emulator-5554}"
    for f in 01-create-vault 02-lock-unlock 03-add-entry 15-family-create; do
      BALUARD_E2E_MASTER_PW="${BALUARD_E2E_MASTER_PW:?set BALUARD_E2E_MASTER_PW}" \
        mobile/scripts/run-maestro.sh --pin-locale --flow "$f" "$SERIAL"
    done

e2e-android *ARGS:
	mobile/scripts/run-maestro.sh {{ARGS}}
# (needed when wireless debugging shows one phone twice: IP:port + mDNS entry).
android-install *ARGS:
	cd mobile && ./scripts/build-android-apk.sh --install {{ARGS}}

# Build the APK using the committed prebuilt .so (skip cargo-ndk).
android-apk-fast:
	cd mobile && ./scripts/build-android-apk.sh --skip-native

# Regenerate the committed UniFFI Kotlin bindings (run after baluard-uniffi API change).
android-bindings:
	cd mobile && ./scripts/regen-bindings.sh

# ── Mobile (iOS, macOS host) ────────────────────────────────────────────────

# Generate Swift UniFFI bindings (.swift, .h, .modulemap) into mobile/iosApp/BaluardCore/Generated.
ios-bindings:
	cd mobile && ./scripts/regen-bindings.sh --swift

# Build BaluardCore.xcframework (aarch64-apple-ios + universal simulator) on macOS.
ios-xcframework:
	cd mobile && ./scripts/build-ios-xcframework.sh

# Build Baluard.app, boot an iOS Simulator, install, and launch on macOS.
ios-sim device="":
	cd mobile && ./scripts/run-ios-sim.sh "{{ device }}"

# Seed personal + work demo vaults and push them into the iOS Simulator container.
ios-sim-seed device="": build-release
	./mobile/scripts/seed-ios-sim.sh "{{ device }}"

# ── Version ─────────────────────────────────────────────────────────────────

# Show version
version:
	@echo "{{ binary }} {{ version }}"

# ── Browser extension + NMH (Phase 0) ───────────────────────────────────────

nmh := "baluard-nmh"

# Build the native messaging host binary (release).
build-nmh:
	cargo build --release -p {{ nmh }}

# Build both Chrome and Firefox extension bundles (Vite).
ext-build:
	cd browser/shared && npm install && npm run build

ext-build-chrome:
	cd browser/shared && npm run build:chrome

ext-build-firefox:
	cd browser/shared && npm run build:firefox

# Print the NMH binary path (for the host manifest `path` field).
nmh-path:
	@echo "{{ absolute_path('target/release/' + nmh) }}"

# Install the native messaging host manifest for the current OS + browser.
# Usage: just install-nmh-manifest chrome <EXT_ID>   # or firefox <ADDON_ID>
# Writes the host manifest JSON to the per-OS user-level NMH directory and
# points its `path` at the release NMH binary.
install-nmh-manifest browser ext_id:
	#!/usr/bin/env bash
	set -euo pipefail
	BIN="{{ absolute_path('target/release/' + nmh) }}"
	mkdir -p target/release
	cargo build --release -p {{ nmh }}
	case "{{ os }}:{{ browser }}" in
	  linux:chrome)   DIR="$HOME/.config/google-chrome/NativeMessagingHosts" ;;
	  linux:chromium) DIR="$HOME/.config/chromium/NativeMessagingHosts" ;;
	  linux:brave)    DIR="$HOME/.config/BraveSoftware/Brave-Browser/NativeMessagingHosts" ;;
	  linux:edge)     DIR="$HOME/.config/microsoft-edge/NativeMessagingHosts" ;;
	  linux:firefox)  DIR="$HOME/.mozilla/native-messaging-hosts" ;;
	  macos:chrome)   DIR="$HOME/Library/Application Support/Google/Chrome/NativeMessagingHosts" ;;
	  macos:chromium) DIR="$HOME/Library/Application Support/Chromium/NativeMessagingHosts" ;;
	  macos:brave)    DIR="$HOME/Library/Application Support/BraveSoftware/Brave-Browser/NativeMessagingHosts" ;;
	  macos:brave-origin) DIR="$HOME/Library/Application Support/BraveSoftware/Brave-Origin/NativeMessagingHosts" ;;
	  macos:edge)     DIR="$HOME/Library/Application Support/Microsoft Edge/NativeMessagingHosts" ;;
	  macos:firefox)  DIR="$HOME/Library/Application Support/Mozilla/NativeMessagingHosts" ;;
	  *) echo "Unsupported OS/browser combo: {{ os }}/{{ browser }}"; exit 1 ;;
	esac
	mkdir -p "$DIR"
	# Two names until extension 0.1.1 flips NMH_HOST: the new name plus the
	# legacy alias the in-review 0.1.0 store bundles still call.
	for NAME in app.baluard.browser xyz.actitud.baluard; do
	if [ "{{ browser }}" = "firefox" ]; then
	  cat > "$DIR/$NAME.json" <<EOF
	{"name":"$NAME","description":"Baluard bridge","path":"$BIN","type":"stdio","allowed_extensions":["{{ ext_id }}"]}
	EOF
	else
	  cat > "$DIR/$NAME.json" <<EOF
	{"name":"$NAME","description":"Baluard bridge","path":"$BIN","type":"stdio","allowed_origins":["chrome-extension://{{ ext_id }}/"]}
	EOF
	fi
	  echo "Installed NMH manifest -> $DIR/$NAME.json"
	done
	echo "Pointed at: $BIN"
	echo "Next: load browser/chrome/dist or browser/firefox/dist as unpacked/temporary."

# Dev: build Chrome bundle + print load-unpacked instructions.
ext-dev-chrome: ext-build-chrome
	@echo "Load: chrome://extensions -> Developer mode -> Load unpacked -> {{ absolute_path('browser/chrome/dist') }}"

# Dev: build Firefox bundle + print about:debugging instructions.
ext-dev-firefox: ext-build-firefox
	@echo "Load: about:debugging -> This Firefox -> Load Temporary Add-on -> {{ absolute_path('browser/firefox/dist/manifest.json') }}"

# Baluard

[![Sponsor on GitHub](https://img.shields.io/badge/Sponsor-GitHub-ea4aaa?logo=githubsponsors&logoColor=white)](https://github.com/sponsors/estebanforge)
[![Donate on Ko-fi](https://img.shields.io/badge/Donate-Ko--fi-ff5e5b?logo=kofi&logoColor=white)](https://ko-fi.com/estebanforge)
[![Donate via PayPal](https://img.shields.io/badge/Donate-PayPal-00457C?logo=paypal&logoColor=white)](https://paypal.me/tcattd)

Git-native password manager with padded-bucket encrypted storage, device-identity bootstrapping, and multi-platform UI clients.

## Architecture

```
baluard-core    -> Pure Rust: crypto (AES-256-GCM, Argon2id, HPKE, Ed25519, TOTP), vault format, key lifecycle, sharing, git sync, import/export (incl. the encrypted .bldbak container)
baluard-runtime -> Shared orchestration runtime: VaultHost, VaultState, auto-sync coordinator, PIN escrow, provider connect, cross-vault copy
baluard-daemon  -> Background IPC daemon (tokio socket, Protobuf gateway, 378 actions, thin runtime shell)
baluard-cli     -> Terminal client: 46 commands - daemon-first with --direct fallback; vault CRUD, search, generator/TOTP/SSH keygen, providers, sharing, contacts, rotation, backups
baluard-nmh     -> Native messaging host (browser extension bridge, stdio-JSON <-> varint-protobuf)
baluard-uniffi  -> UniFFI bindings consumed by the Kotlin Multiplatform mobile app
baluard-proto   -> Protobuf schema crate shared by daemon, CLI, NMH, and UniFFI
baluard-mcp     -> MCP agent server (loopback HTTP + stdio, per-read approval; ADR 0116)
baluard-portable-launcher -> Windows portable launcher binary
desktop/        -> Tauri v2 desktop app (SolidJS + Tailwind v4: all cipher types, sharing/family admin, backups, health, merged vault view)
browser/        -> MV3 browser extension for Chromium and Firefox (paired companion, merged matches, inline autofill)
mobile/        -> Kotlin Multiplatform / Compose app (Android shipped; iOS pending): multi-vault, sharing/family, biometric, autofill + accessibility fill, backups
```

## Features

- **Encrypted vault as a git repo** - no server; padded buckets (5 tiers) hide metadata; device identity with signed commits and enrollment proofs
- **All 9 cipher types**, TOTP, SSH keys, passkeys (view/delete), custom fields, attachments, password health
- **Sharing & Spaces** - invite-code joins with roles and grants, family Spaces (purpose flag, minors, phrase-only recovery kit, ADR 0064 claim window), merged search/autofill across eligible vaults
- **Backups** - full-fidelity `baluard.vault` JSON, logins-only CSV, and a passphrase-encrypted `.bldbak` container that restores into any vault
- **Git providers** - GitHub/GitLab/Codeberg device-flow or PAT connect, repo creation, clone, auto-sync
- **Quick unlock** - Touch ID / Windows Hello keychain, Android biometric, session PIN (Linux)
- **Clients** - desktop (Tauri), Android app with system autofill, browser extension, and a first-class CLI

## Install the CLI

### mise

```bash
mise use -g github:baluard-org/baluard    # install, keeps baluard + baluard-daemon on PATH
mise upgrade github:baluard-org/baluard   # update
mise uninstall github:baluard-org/baluard
```

mise resolves the `Baluard-cli-<os>-<arch>.tar.gz` release asset and installs both `baluard` and `baluard-daemon`. Pinning an explicit version with `@x.y.z` does not resolve: mise prepends `v` to tags and Baluard release tags carry no prefix. Use `mise upgrade` to move between releases. Newly published releases stay hidden behind mise's supply-chain freshness window for a while before `mise upgrade` offers them.

### Manual tarball

```bash
# Linux; darwin arm64 and windows x86_64 archives carry the same layout
curl -LO https://github.com/baluard-org/baluard/releases/latest/download/Baluard-cli-amd64.tar.gz
# Verify the signed checksums (updater.pub is on the same release page)
curl -LO https://github.com/baluard-org/baluard/releases/latest/download/updater.pub
curl -LO https://github.com/baluard-org/baluard/releases/latest/download/SHA256SUMS
curl -LO https://github.com/baluard-org/baluard/releases/latest/download/SHA256SUMS.sig
base64 -d SHA256SUMS.sig > SHA256SUMS.minisig
minisign -V -p updater.pub -x SHA256SUMS.minisig -m SHA256SUMS
sha256sum -c --ignore-missing SHA256SUMS
# Extract; both binaries go next to each other
tar xzf Baluard-cli-amd64.tar.gz
sudo mv baluard baluard-daemon /usr/local/bin/
```

### In-app updates

`baluard self-update` downloads the latest release, verifies the signed `SHA256SUMS`, and replaces the `baluard` + `baluard-daemon` binaries in place. It never downgrades and refuses mise-managed installs (use `mise upgrade` there).

Every command also checks for a new release at most once per 24 hours and prints a notice on stderr until the CLI is current. Scripts, CI, and agents are exempt; set `BALUARD_NO_UPDATE_CHECK=1` to opt out.

## Quick Start

```bash
cargo install just      # Build runner
git clone https://github.com/baluard-org/baluard.git
cd baluard
just build
just test
```

See **[../pylos/references/dev-setup.md](../pylos/references/dev-setup.md)** for prerequisites, platform setup, and all build commands. For mobile development setup, see **[../pylos/references/dev-setup-mobile.md](../pylos/references/dev-setup-mobile.md)**.

### Try the demo vault

```bash
just seed-demo            # seeds two demo vaults (password: baluard99)
baluard --direct list    # list entries
just desktop-debug       # open in GUI
```

Seeds two demo vaults (`baluard-personal` with 100 entries across all 9 cipher types, and `baluard-work`) plus national IDs, folders, and tags. Password for both vaults: `baluard99`. No daemon needed; runs in `--direct` mode. If existing demo vaults are found, offers to replace them before seeding.

## Documentation

For full documentation, see **[docs/index.md](docs/index.md)**.

| Document | Description |
|----------|-------------|
| [Security White Paper](docs/security/security-white-paper.md) | How Baluard protects your data: cryptography, hardware sealing, sync trust, threat model |
| [Architecture Decisions](../pylos/decisions/) | Design rationale, device fleet, lifecycle, and rotation (ADR 0001 to ADR 0120) |
| [Software Architecture](../pylos/references/software-architecture.md) | Component diagram, data flows, IPC protocol, key lifecycle, cryptographic ceremonies |
| [Threat Model](docs/security/threat-model.md) | Adversaries, attack surfaces, mitigations |
| [2FA Analysis](docs/security/2fa-analysis.md) | TOTP implementation, RFC 6238/4226 compliance |
| [Dev Setup & Workflow](../pylos/references/dev-setup.md) | Prerequisites, build commands, architecture, testing, troubleshooting |
| [Mobile Dev Setup](../pylos/references/dev-setup-mobile.md) | Android SDK, NDK, OpenJDK 17, and Gradle setup for mobile development |
| [Translations & Localization](../pylos/references/translations.md) | Guide for adding and maintaining desktop and mobile language translations |
| [Brand Guidelines](docs/brand/brand-guidelines.md) | Color palette, design tokens, visual identity rules |

## Contributing

See [CONTRIBUTING.md](CONTRIBUTING.md) for guidelines. Start with `just check` before pushing.

## License

[GPL-3.0-or-later](LICENSE): GNU General Public License, version 3, or any later version.

The Baluard name, logo, and brand assets are not covered by the GPL-3.0-or-later license; all rights are reserved. Use requires prior written authorization and consent from the project owner.

# Baluard Security Audit (2026-11-28)

Audit baseline: `baluard` at commit `e65c69f4` (version `0.9.5`). Verification was static source inspection, configuration review, and `cargo audit` / `npm audit` against the lockfiles (no tests were executed on the host).

## Executive Summary

Core cryptography (AES-256-GCM with SHA-256 length-prefixed AAD, Argon2id with bounded parameters, RFC 9180 HPKE over X25519, Ed25519 commit/manifest signatures, `zeroize` + `mlock`), Unix `0600` socket creation, Tauri desktop allowlists (`DESKTOP_ALLOWED_ACTIONS`, CSP, pathless Rust-side export dialogs), and browser passkey isolation (`passkey-bridge` origin stamping and `sender.tab` enforcement) are well structured. Across the full codebase, 24 concrete weaknesses remain (1 Critical, 7 High, 16 Medium), along with 11 Low/hardening gaps.

| ID | Severity | Area | Summary |
|---|---|---|---|
| C1 | Critical | Daemon IPC | `route_request` returns live `session_token` on unauthenticated `TOKEN_EXEMPT_ACTIONS` routes |
| F1 | High | Daemon IPC | Single-vault session token reads sibling vaults via `vaults.list_full_all` and `vault.search`; `vaults.switch` is unauthenticated |
| F2 | High | Git Providers | `effective_instance_url` downgrades non-loopback hosts starting with `localhost` or `127.0.0.1` to plaintext `http://` |
| F3 | High | Git Sync | `FileMode::Link` symlinks are not blocked on pull, conflict resolution, or pre-verification clone |
| F11 | High | MCP Policy | Disabling MCP YOLO mode via `mcp.yolo_set` never calls `MCP_REGISTRY.yolo_kill` |
| F12 | High | Auto-Lock | `last_activity` starts at `0` (idle auto-lock never triggers without `route_request`) and exempt/bridge calls reset it |
| F13 | High | Git Sync | `union_merge_devices_conflict` uses 2-way union (resurrects revoked devices) and `check_commit_paths` rejects non-admin merges |
| F14 | High | Browser Bridge | `kind_omits_or_shrinks_protected` skips `None`/empty lists, allowing `vault.update` to inject `uris` or `fido2_credentials` |
| F4 | Medium | MCP HTTP | `Mcp-Session-Id` allocation and `list_tools` run unauthenticated; `Host` guard uses loose `starts_with` |
| F5 | Medium | Browser Bridge | `cipher.totp_code` and `bridge.match` bypass the bridge read rate cap |
| F6 | Medium | Folder Sync | Predictable lockfile path in `/tmp` allows local lock DoS; conflict helpers follow symlinks via `is_dir()` |
| F7 | Medium | Bridge Pairing | `PairingFile::save_atomic_to` writes 256-bit secrets via `std::fs::write` before `0600` chmod |
| F8 | Medium | Updaters | CLI and portable updaters do not bind signed `SHA256SUMS` to the release tag version |
| F9 | Medium | MCP Management | `mcp.status` leaks pairings across vaults and `mcp.revoke` lacks vault-slug binding |
| F10 | Medium | Supply Chain | 32 ignored advisories in `.cargo/audit.toml`, `npm install` in release CI, unpinned actions, no CI audit gate |
| F15 | Medium | Hardware Keys | Windows `PcpStore` `point_to_blob` panics out-of-bounds on short `Handshake` bytes before AEAD check |
| F16 | Medium | Vault Recovery | `DeviceManager::recover_from_phrase` writes plaintext `device-privkey.json`; legacy rotation methods lack admin/quorum guards |
| F17 | Medium | CLI / IPC | Unconditional `dotenvy::dotenv()` in `cwd`/ancestors plus missing Unix `SO_PEERCRED` check in `IpcStream::connect` |
| F18 | Medium | Agent Policy | `agents.request` / `resolve_item_field` check snake_case instead of camelCase `CipherType` and leave `custom:*` seeds unfiltered |
| F19 | Medium | CLI Routing | `--vault <slug>` silently falls back to `--direct` on daemon `ping` failure |
| F20 | Medium | P2P Sync | `P2pManager::sync_peer` holds `self.inner.lock().await` across network I/O, blocking revocation and stop |
| F21 | Medium | Git Sync | `pull_from_oids` omits delete/modify conflicts where `entry.our` is `None`; `resolve_conflicts` calls `index.add_all(["*"])` |
| F22 | Medium | Git Clone | `clone_remote_cancelable` (`creds: None`) omits credential retry cap and `allowed_hosts` check for SSH keys |
| F23 | Medium | Mobile / Bridge | `MobileDispatcher` skips `uv_bridge_claim_allowed` on passkeys; Android accessibility `performFill` skips origin re-check on `http://` |
| H1 | Low | Secret Files | Windows `write_secret_file` and CLI `write_token_file` lack explicit owner-only DACLs |
| H2 | Low | Crypto Hygiene | `create_kek_canary` and `create_rk_canary` use deterministic `build_nonce(0, vault_id)` |
| H3 | Low | Memory Hygiene | `hpke_wrap::unwrap_key` returns plain `Vec<u8>` instead of `zeroize::Zeroizing<Vec<u8>>` |
| H4 | Low | Daemon IPC | `agents.pending_summary` exposes pending agent `claimed_name`, `need`, and `vault_slug` pre-token |
| H5 | Low | Cleanup | `.bldlegacy` CLI output uses `std::fs::write`; `inline.js` ships `window.__baluardPasskeyPickFirst` |
| H6 | Low | Memory / Logs | `CardData`, `IdentityData`, `SshKeyData`, `SigningKeyData`, `BankAccountData`, `DriversLicenseData`, and `PassportData` derive `Debug`; `PassportData` lacks `Zeroize`/`Drop` |
| H7 | Low | Vault CRUD | `restore_cipher` mutates disk before checking unlocked state and blocks flat-trash restore on legacy personal vaults |
| H8 | Low | MCP Approvals | `complete_mcp_approval` omits ladder validation and `McpRegistry::grant_read` panics on `Instant + Duration` overflow |
| H9 | Low | Git Providers | `GitLabProvider::with_config` does not disable HTTP redirects (`Policy::none()`) when sending `PRIVATE-TOKEN` |
| H10 | Low | Browser Autofill | `fillLoginForm` calls `form.querySelectorAll("input")` (clobberable by `<input name="querySelectorAll">`) and `isVisible` misses `opacity: 0` / off-screen |
| H11 | Low | CLI / Hardening | `prompt_password` returns empty string under `BALUARD_NO_PROMPT`; `oauth` callback listener accepts only one connection (`!=` state check) |

---

## Critical Findings

### C1: Unauthenticated session-token disclosure on `TOKEN_EXEMPT_ACTIONS` routes

Locations:
- `crates/baluard-daemon/src/handler.rs:379-400` (`TOKEN_EXEMPT_ACTIONS`)
- `crates/baluard-daemon/src/handler.rs:578-589` (`ok_resp`)
- `crates/baluard-daemon/src/handler.rs:4312-4325` (`route_request`)
- `crates/baluard-daemon/src/handler.rs:4415-4418` (`vault.info`), `6104-6107` (`vault.biometric_status`), `6162-6165` (`vault.hw_status`), `6242-6245` (`vault.pin_status`), `6598-6645` (`provider.*`)

Mechanics: `route_request` bypasses `verify_session_token` whenever `!action_requires_session_token(&req.action)` (for `vault.info`, `vault.biometric_status`, `vault.hw_status`, `vault.pin_status`, and `provider.*` routes). Immediately afterwards, lines 4322-4324 load `let token = state.get_session_token().await; let token_str = token.as_deref();` and pass `token_str` into `ok_resp(..., token_str)` on those exempt handlers, which populates `GatewayResponse.session_token`.

Impact: Any local same-UID process (including a D80 agent process or a process without OS keyring access) can send an unauthenticated `vault.info` (or exempt status/provider) request targeting an unlocked vault (`req.slug` or active vault) and receive its live 256-bit `session_token` in the response, then use that token to call `vault.list_full`, `vault.export`, `vault.change_password`, `agents.approve`, or `mcp.pair`.

Remediation: Set `token` to `None` inside `route_request` whenever `!action_requires_session_token(&req.action)` (or pass `None` to `ok_resp` on all exempt routes).

---

## High-Severity Findings

### F1: Cross-vault secret read bypass via single-vault session tokens (`vaults.list_full_all`, `vault.search`, `vaults.switch`)

Locations:
- `crates/baluard-daemon/src/handler.rs:962-1085` (`vaults.list_full_all`, `vaults.switch`, `vaults.set_active`, `vaults.close`)
- `crates/baluard-daemon/src/handler.rs:2356-2425` (`handle_vault_search`)

Mechanics: `vaults.list_full_all` calls `active_state.verify_session_token(&req.session_token)` only on the active vault, then calls `merge_fanout_rows(host)` and returns decrypted `ciphers` arrays from every unlocked, merge-eligible sibling vault. Similarly, `handle_vault_search` verifies `req.session_token` only against `active_state`, yet allows `all: true` (fan-out across merge-eligible unlocked vaults) and explicit `vault_slug` targeting any unlocked vault in `host` (including non-merge-eligible organization Spaces). In addition, `vaults.switch`, `vaults.set_active`, and `vaults.close` accept requests without any session token.

Impact: Violates the per-vault capability boundary stated in `docs/security/threat-model.md` ("a per-vault 256-bit session token is required for all cipher/sync operations"). A local caller holding only Vault A's session token can read decrypted secrets from unlocked merge-eligible Vault B via `vaults.list_full_all`, search metadata (`id`, `name`, `username`) in any unlocked vault via `vault.search`, or switch `active_slug` unauthenticated.

Remediation: Require per-target-vault session tokens (mirroring the `source_token` / `target_token` pattern in `vaults.copy_items` at `handler.rs:1152`) for every sibling vault read by `vaults.list_full_all` and `vault.search` (for example via a `tokens` map in the payload, with the desktop Rust `SessionStore` injecting tokens for unlocked vaults). Gate `vaults.switch`, `vaults.set_active`, and `vaults.close` behind a valid session token when switching away from an unlocked vault.

### F2: Plaintext HTTP downgrade for provider credentials (`effective_instance_url`)

Location:
- `crates/baluard-core/src/providers/types.rs:201-244` (`ProviderConfig::effective_instance_url`)

Mechanics: `effective_instance_url` strips the URL scheme into `after_scheme`, extracts `authority`, and checks loopback status with prefix matching: `host_lower.starts_with("localhost") || host_lower.starts_with("127.0.0.1") || host_lower.starts_with("[::1]")`. It then picks `"http://"` when `(insecure || loopback) && !host_lower.starts_with("https://")`. Because `host_lower` comes from `authority` after stripping the scheme, `!host_lower.starts_with("https://")` is always `true`. Any non-loopback hostname beginning with `localhost` or `127.0.0.1` (such as `https://localhost.attacker.com` or `https://127.0.0.1.nip.io`) satisfies `loopback` and is rewritten to `http://`.

Impact: Forces self-hosted GitLab, Forgejo, or GitHub Enterprise traffic onto unencrypted HTTP, exposing OAuth device codes, client secrets, `Authorization: Bearer` headers, and `PRIVATE-TOKEN` PATs on the network.

Remediation: Parse the input with `url::Url`, split off the port, check exact host equality (`host == "localhost" || host == "127.0.0.1" || host == "::1"`), and always emit `https://` for non-loopback hosts unless `BALUARD_ALLOW_INSECURE_INSTANCE` is explicitly set.

### F3: Git tree symlink materialization on clone and pull (`FileMode::Link`)

Locations:
- `crates/baluard-core/src/sync/engine.rs:4625-4639` (`checkout_paths`)
- `crates/baluard-core/src/sync/engine.rs:5014` and `5295` (`checkout_tree`)
- `crates/baluard-core/src/sync/engine.rs:6053-6086` (`resolve_conflicts`)
- `crates/baluard-core/src/sync/engine.rs:6628-6642` (`clone_remote_cancelable`)
- `crates/baluard-core/src/sync/engine.rs:8797-8930` (`check_delta_path`)

Mechanics: `check_delta_path` checks commit paths against the `sync/policy.rs` table and `meta/` rules, but never checks `delta.new_file().mode()` for `git2::FileMode::Link` (`0o120000`) or `git2::FileMode::Commit` (submodules). `checkout_paths` runs `CheckoutBuilder::force()` without setting `core.symlinks = false` in the repository config. In `resolve_conflicts`, path-traversal validation canonicalizes only `parent` and appends `file_name()`, so a pre-existing symlink at `full_path` still passes `starts_with(&canonical_vault)` before `std::fs::write(&full_path, content)` follows it. On clone, `clone_remote_cancelable` executes `RepoBuilder::clone`, which checks out `HEAD` to disk before `verify_fetched_history` runs.

Impact: A compromised team member (for example an Editor, who is authorized to write under `entries/**` and `ciphers/<col>/**`) or a malicious Git remote can push a commit containing a symlink at an authorized path (or on initial clone before verification). Materializing the symlink onto disk lets subsequent writes in `resolve_conflicts` or `apply_revocations` overwrite arbitrary files outside the vault directory (the exact vector `extract.rs` blocks via `reject_symlinks`).

Remediation: Reject any delta whose `new_file().mode()` is `FileMode::Link` or `FileMode::Commit` inside `check_delta_path`, `stage_admitted`, and `verify_fetched_history`, set `core.symlinks = false` whenever opening or initializing a vault repository, check `symlink_metadata` before writing in `resolve_conflicts` / `apply_revocations`, and perform bare-object fetch plus `verify_fetched_history` before checking out the working tree during clone.

### F11: `mcp.yolo_set` with `enabled: false` never revokes the live `YoloWindow`

Location:
- `crates/baluard-daemon/src/mcp.rs:242-304` (`handle_mcp_route` `"mcp.yolo_set"`)
- `crates/baluard-mcp/src/registry.rs:336-343` (`McpRegistry::yolo_kill`)

Mechanics: When `mcp.yolo_set` receives `enabled: false`, it records `"mcp_yolo_killed"` audit events (`"requested"` and `"saved"`), skips the `if payload.enabled { ... }` block, and returns `{"enabled": false, "yolo_expires_in_secs": <remaining>}` without an `else` branch calling `MCP_REGISTRY.yolo_kill(&payload.pairing_id)`.

Impact: Disabling MCP auto-approve leaves the in-memory `YoloWindow` active until its original TTL expires (up to 3600 seconds), allowing the MCP client to keep reading secrets without approval prompts while the UI/audit reports YOLO killed.

Remediation: Add `else { MCP_REGISTRY.yolo_kill(&payload.pairing_id); }` after `if payload.enabled { ... }` in `crates/baluard-daemon/src/mcp.rs:288`.

### F12: Idle auto-lock never triggers without a post-unlock `route_request`, and exempt/bridge traffic resets the timer

Locations:
- `crates/baluard-runtime/src/state.rs:272` (`with_contact_view`), `469-522` (`seconds_since_activity`, `should_auto_lock`), `688-771` (`finish_unlock_session`, `mint_session_token`)
- `crates/baluard-daemon/src/handler.rs:4327` (`route_request`)

Mechanics: `VaultState::with_contact_view` initializes `last_activity` to `0`, and neither `finish_unlock_session` nor `mint_session_token` calls `touch_activity()`. Because `seconds_since_activity()` returns `0` when `last == 0`, `should_auto_lock()` evaluates `elapsed >= timeout_secs` as `false` indefinitely if no `route_request` call arrives after unlock (for example desktop/CLI idle after unlock or HTTP MCP / host-level calls). Conversely, `route_request` calls `state.touch_activity()` unconditionally at line 4327, even for unauthenticated `TOKEN_EXEMPT_ACTIONS` requests (`vault.info`, `provider.*`) and browser-bridge calls via `DaemonDispatcher`.

Impact: An unlocked vault configured with `Minutes(N)` never auto-locks if untouched after unlock, and any unauthenticated local process polling `vault.info` or bridge background request keeps the idle timer reset indefinitely.

Remediation: Call `self.touch_activity()` in `finish_unlock_session` and `mint_session_token`, reset `last_activity` to `0` on `lock()`, and call `state.touch_activity()` in `route_request` only for token-authenticated, non-bridge requests.

### F13: `meta/devices.json` conflict auto-union can resurrect revoked devices and break non-admin merges

Locations:
- `crates/baluard-core/src/sync/engine.rs:5194-5223` (`pull_from_oids`)
- `crates/baluard-core/src/sync/engine.rs:5346-5405` (`union_merge_devices_conflict`)
- `crates/baluard-core/src/sync/engine.rs:8722-8750` (`check_commit_paths`)

Mechanics: `union_merge_devices_conflict` merges `ours.devices` and `theirs.devices` without consulting the merge-base `ancestor` blob, taking the set union (`None => merged.insert(*id, theirs_entry.clone())`) and overwriting an existing entry (including keys) whenever `theirs_entry.last_seen_epoch > ours_entry.last_seen_epoch`. Additionally, `check_commit_paths` strips conflicted paths from the expected tree and exempts only `is_per_device_tree_path(&ps)` (which excludes `meta/devices.json`), routing `meta/devices.json` to `authorize_scoped(..., true)` which requires `Admin`.

Impact: When an Admin revokes a device concurrently with another device bumping `last_seen_epoch`, the 2-way union re-inserts the revoked device back into `meta/devices.json` (the commit-signing and P2P roster). When a non-Admin hits a `meta/devices.json` bump conflict, peers reject the auto-resolved merge commit with `PolicyViolation`.

Remediation: Perform a 3-way merge of `meta/devices.json` against the merge-base `ancestor` blob so deletions relative to base are preserved and `last_seen_epoch` updates cannot alter device keys, and align `check_commit_paths` with `union_merge_devices_conflict` permissions.

### F14: Bridge `vault.update` C21 gate allows injecting `fido2_credentials` and `uris` when existing lists are `None` or empty

Locations:
- `crates/baluard-runtime/src/bridge_policy.rs:582-646` (`kind_omits_or_shrinks_protected`)
- `crates/baluard-runtime/src/bridge_policy.rs:736-748` (`bridge_write_outside_decision_seven`)

Mechanics: `bridge_write_outside_decision_seven` permits `"uris"` and `"fido2_credentials"` inside `vault.update` on the assumption that `bridge_update_preserves_protected` enforces exact equality with the stored lists. However, `kind_omits_or_shrinks_protected` executes `continue;` whenever `existing_list` is `None` (the default serialized state of `LoginData.fido2_credentials`) or empty (`uris: []`), skipping verification of the incoming payload arrays.

Impact: A compromised browser extension holding a bridge token can attach attacker-chosen `uris` to a URI-less login (making that entry match and readable via `bridge.match` and `vault.get` B3 origin checks) or inject arbitrary `fido2_credentials` into existing logins.

Remediation: In `kind_omits_or_shrinks_protected`, when `existing_list` is `None` or empty, reject the update if `incoming` supplies a non-null, non-empty `data.<field>` value.

---

## Medium-Severity Findings

### F4: Unauthenticated MCP HTTP sessions and loose `Host` header validation

Locations:
- `crates/baluard-daemon/src/mcp_http.rs:53-115` (`spawn_server`, `host_origin_guard`)
- `crates/baluard-daemon/src/mcp_http.rs:130-200` (`McpHttpHandler`)

Mechanics: `host_origin_guard` accepts any `Host` header where `h.starts_with("127.0.0.1:") || h.starts_with("localhost:")`. That accepts malformed strings with extra suffixes (`localhost:1234.evil.example`) and mismatched ports while rejecting IPv6 `[::1]:<port>`. More importantly, Bearer pairing-token verification (`extract_pairing_token` and `MCP_REGISTRY.verify_pairing`) runs only inside `call_tool`. `StreamableHttpServerConfig { stateful_mode: true }` with `LocalSessionManager::default()` creates sessions on `POST /mcp` (`initialize`) and serves `list_tools` without authentication.

Impact: Any unauthenticated local client (or any request passing the `Host` prefix check without `Origin`) can enumerate `list_tools` and flood `POST /mcp` (`initialize`) to allocate unbounded stateful sessions in `LocalSessionManager`.

Remediation: Move Bearer pairing-token verification into `host_origin_guard` (or a dedicated auth middleware layer in front of `StreamableHttpService`) so `initialize`, `GET /mcp`, `DELETE /mcp`, and `list_tools` reject unauthenticated requests with `401`, and compare `Host` strictly against `127.0.0.1:{port}`, `localhost:{port}`, and `[::1]:{port}`.

### F5: Uncapped `cipher.totp_code` and `bridge.match` requests on browser bridge

Locations:
- `crates/baluard-runtime/src/bridge_policy.rs:221-235` (`is_capped`)
- `crates/baluard-runtime/src/bridge_policy.rs:369-382` (optional URL check)

Mechanics: `route_bridge_request` charges the 30-requests-per-minute auto-revoke meter (`charge_read`) only for `"vault.get" | "passkey.provider_assert" | "passkey.verify"`. `"cipher.totp_code"` and `"bridge.match"` are excluded. In addition, `vault.get` and `cipher.totp_code` targeting the active vault skip `bridge_read_matches_page` whenever `url` is absent or empty (to support popup fills).

Impact: A compromised extension context holding a bridge token can query `cipher.totp_code` repeatedly without triggering the pairing auto-revocation circuit breaker, and can probe arbitrary URLs via `bridge.match` to enumerate matching entries across all unlocked merge-eligible vaults.

Remediation: Add `"cipher.totp_code"` to `is_capped`, and enforce a separate higher burst/daily throttle (returning a rate-limit error without auto-revoking) on `"bridge.match"`.

### F6: Predictable `/tmp` lockfile path and symlink-following traversal in local folder sync

Locations:
- `crates/baluard-core/src/sync/folder.rs:101-123` (`with_folder_lock`)
- `crates/baluard-core/src/sync/folder.rs:149-199` (`has_icloud_placeholders`, `quarantine_conflicts_in`)

Mechanics: `with_folder_lock` hashes `bare_dir` and opens `std::env::temp_dir().join(format!("baluard-folder-sync-{:016x}.lock", h.finish()))` with `.create(true).open(...)` in world-writable `/tmp`. Additionally, `has_icloud_placeholders` and `quarantine_conflicts_in` recurse on `path.is_dir()`, which follows symlinks inside a cloud-synced bare repository's `refs/` or `objects/` directories.

Impact: On a multi-user Unix host, another local user can pre-create the predictable path and hold an exclusive `flock` (causing permanent folder-sync and P2P-sync DoS) or plant a symlink before the file is opened. Symlinks inside `refs/` or `objects/` can also cause `quarantine_conflicts_in` to traverse and rename files outside the bare repository.

Remediation: Store folder-sync lock files inside `baluard_core::paths::data_dir()` (or `$XDG_RUNTIME_DIR/baluard/`) with `0o600` permissions and `O_NOFOLLOW`, and replace `path.is_dir()` with `entry.file_type().map(|t| t.is_dir()).unwrap_or(false)`.

### F7: `PairingFile::save_atomic_to` writes bridge secrets via `std::fs::write`

Location:
- `crates/baluard-core/src/bridge/pairing.rs:155-175` (`PairingFile::save_atomic_to`)

Mechanics: `save_atomic_to` writes `pairings.json.tmp` (containing plaintext 256-bit `PairingSecret` hex values) using `std::fs::write(&tmp, ...)` and calls `set_permissions(&tmp, 0o600)` only afterwards. It also calls `create_dir_all(parent)` before `set_permissions(parent, 0o700)`.

Impact: Creates a brief world-readable race window under standard umask and follows a pre-planted symlink at `.tmp` if the parent directory is ever permissive.

Remediation: Replace the temp-write and rename logic with `crate::secret_file::write_secret_file(path, json.as_bytes())`.

### F8: Self-updaters do not bind signed `SHA256SUMS` to the release version

Locations:
- `crates/baluard-cli/src/update.rs:148-164` (`verify_sums`)
- `desktop/src-tauri/src/portable_update.rs:191-200` (`stage_update_inner`)
- `scripts/stage-release-assets.sh:159-178` and `scripts/sign-updater-sigs.sh:69-79`

Mechanics: Both `cli/update.rs` and `portable_update.rs` verify `SHA256SUMS` against `updater.pub`, but neither inspects the minisign `trusted_comment` to confirm it matches the expected `release.tag`. Furthermore, `scripts/stage-release-assets.sh` emits unversioned filenames in `SHA256SUMS` and signs it with `$TAURI_BIN signer sign` without a version-bearing trusted comment (`sign-updater-sigs.sh` stamps only `*.AppImage`, `*.app.tar.gz`, and `*-setup.exe`).

Impact: Unlike Tauri's main updater (`requireSignedVersion: true`), the CLI and portable updaters accept any older valid `SHA256SUMS` + `SHA256SUMS.sig` + archive served under a newer `tag_name` response, allowing downgrade or version-substitution if release assets or API responses are swapped.

Remediation: Stamp `SHA256SUMS.sig` (and `Baluard-amd64-portable.zip.sig`) with `version:<VER>` in `sign-updater-sigs.sh`, and assert that `sig.trusted_comment()` carries the matching version in both `cli/update.rs` and `portable_update.rs`.

### F9: Cross-vault authorization and enumeration gaps in `mcp.status` and `mcp.revoke`

Location:
- `crates/baluard-daemon/src/mcp.rs:173-240` (`handle_mcp_route`)

Mechanics: `mcp.status` authenticates the caller against the target/active vault, then returns `MCP_REGISTRY.pairing_views()` for every vault. `mcp.revoke` authenticates against `slug`, then calls `MCP_REGISTRY.revoke_pairing(&payload.pairing_id, ...)` without checking `p.vault_slug == slug` (unlike `mcp.yolo_set` at `mcp.rs:255`, which enforces that check).

Impact: A holder of Vault A's session token can view pairing metadata (`id`, `name`, `vault_slug`) for Vault B and revoke Vault B's MCP pairings.

Remediation: Filter `mcp.status` results to `p.vault_slug == slug`, and reject `mcp.revoke` when the target pairing belongs to a different `vault_slug`.

### F10: Dependency advisory backlog and release CI supply-chain gaps

Locations:
- `.cargo/audit.toml`
- `Cargo.lock` and `desktop/src-tauri/Cargo.lock`
- `.github/workflows/release.yml:96-175`

Mechanics: Running `cargo audit` against both lockfiles shows 32 ignored vulnerability advisories in `.cargo/audit.toml`, including 5 X.509/CRL certificate validation advisories in `rustls-webpki 0.102.8` (`RUSTSEC-2026-0049`, `0098`, `0099`, `0104`, `0382`) and 17 `hickory-proto` / `hickory-resolver` advisories pulled in by `iroh 0.35.0`, 6 `zip` advisories (`RUSTSEC-2026-0367` through `0548`), `rsa` Marvin timing side-channel (`RUSTSEC-2023-0071`), and `rmcp 0.16.0` (`RUSTSEC-2026-0189`, `0462`). `cargo audit` also reports unsound crates (`git2 0.20.4` `RUSTSEC-2026-0183`/`0184`, `lru 0.12.5`/`0.13.0` `RUSTSEC-2026-0002`/`0253`, `glib 0.18.5` `RUSTSEC-2024-0429`) and unmaintained crates (`bincode`, `chrono`, `zvariant`, `zbus_names`, `basic-toml`). In `.github/workflows/release.yml`, the `linux` and `macos` jobs run `npm install` rather than `npm ci` while `TAURI_SIGNING_PRIVATE_KEY` is in the job environment, actions use mutable `@v4` tags instead of commit SHAs, and `cargo-audit` is not wired into CI. `npm audit` in `desktop/` reports transitive dev-only advisories in `undici` and `@vitest/mocker`.

Impact: `iroh` relay TLS connections use `rustls-webpki 0.102.8` with known CRL/name-constraint validation defects; RSA SSH-agent signing carries the upstream Marvin timing side-channel risk; and `npm install` in release jobs can resolve unpinned dependencies alongside the signing secret.

Remediation: Switch `release.yml` `linux` and `macos` jobs to `npm ci`, pin GitHub Actions to full commit SHAs, run `cargo audit` in CI, upgrade `iroh` and `git2` to patched releases to clear `rustls-webpki 0.102.8`, `hickory`, `lru`, and `git2` advisories, and track `zip` 9.x migration.

### F15: Out-of-bounds panic in Windows PCP handshake parsing

Location:
- `crates/baluard-core/src/hwkey/pcp.rs:82-92` (`point_to_blob`)

Mechanics: `point_to_blob` indexes `peer.0[0]`, `&peer.0[1..1 + COORD_LEN]`, and `&peer.0[1 + COORD_LEN..]` (`COORD_LEN = 32`) without verifying `peer.0.len() == POINT_LEN` (65 bytes), whereas `Handshake::new` accepts any slice `<= 65` bytes and `open_bytes_hw_with_ck` passes the unauthenticated `handshake` JSON field to `hw.derive` before AEAD verification.

Impact: A tampered or corrupted `meta/device-privkey.json` with a short `handshake` panics and crashes the daemon during unlock on Windows (`hw-seal`), or constructs a truncated `ECCPUBLICBLOB` for lengths 33..64.

Remediation: Check `if peer.0.len() != POINT_LEN { return Err(malformed("peer point must be 65 bytes")); }` at the start of `point_to_blob`.

### F16: Plaintext device private key write in `recover_from_phrase` and missing guards on legacy rotation methods

Locations:
- `crates/baluard-core/src/device_manager.rs:1495-1505` (`DeviceManager::recover_from_phrase`)
- `crates/baluard-core/src/vault/handle.rs:12089-12196` (`initiate_key_rotation`, `force_evict_and_rotate`, `recover_from_phrase`)

Mechanics: `DeviceManager::recover_from_phrase` writes raw `x25519_private` and `ed25519_private` hex bytes into `meta/device-privkey.json` via `write_secret_file` instead of `device_privkey::seal_file`. Its `VaultHandle` wrapper does not update `self.device_id` or `self.state`, and `VaultHandle::initiate_key_rotation` / `force_evict_and_rotate` lack `assert_can_manage_members()` and `quorum_gate(...)` checks. Currently only called by `baluard-core` tests.

Impact: Violates the C1 at-rest sealing invariant if called in production and omits member-management/quorum enforcement on the legacy `VaultHandle` rotation entrypoints.

Remediation: Seal `meta/device-privkey.json` via `device_privkey::seal_file`, update `self.device_id`/`self.state`, and enforce `assert_can_manage_members()` + `quorum_gate(...)` (or remove the legacy methods in favor of `recover_device_with_kit`, `rotate_root_key`, and `revoke_device_and_rekey`).

### F17: Unconditional `dotenvy::dotenv()` loading and missing Unix `SO_PEERCRED` check in `IpcStream::connect`

Locations:
- `crates/baluard-cli/src/main.rs:2010`
- `crates/baluard-daemon/src/main.rs:127`
- `crates/baluard-core/src/ipc.rs:40-44` (`IpcStream::connect`)

Mechanics: Both `baluard` CLI and `baluard-daemon` invoke `dotenvy::dotenv()` unconditionally at startup, loading `.env` from `cwd` or ancestor directories in release builds. On Unix, `IpcStream::connect` connects to `path` without verifying the peer server UID via `SO_PEERCRED` or `getpeereid` (unlike the Windows named-pipe `server_is_same_user` check).

Impact: Running `baluard` inside an untrusted directory (such as a cloned repository) containing a `.env` file can override `BALUARD_SOCKET`, `BALUARD_DISABLE_KEYRING=1`, `BALUARD_DATA_DIR`, or `BALUARD_CACHE_DIR`, redirecting unlock master passwords to another local socket or forcing plaintext token file storage.

Remediation: Gate `dotenvy::dotenv()` behind `#[cfg(debug_assertions)]` (or an explicit debug flag), and verify the server peer UID matches `geteuid()` in Unix `IpcStream::connect`.

### F18: Snake-case vs camelCase cipher type mismatch in agent policy and unfiltered `custom:*` seeds

Locations:
- `crates/baluard-core/src/types.rs:637` (`CipherType` `#[serde(rename_all = "camelCase")]`)
- `crates/baluard-daemon/src/agents.rs:191-203` (`agents.request`)
- `crates/baluard-daemon/src/agent_run.rs:399-439` (`resolve_item_field`)

Mechanics: `CipherType` serializes in camelCase (`"sshKey"`, `"signingKey"`, `"secureNote"`, `"bankAccount"`, `"driversLicense"`), whereas `agents.request` checks `"ssh_key" | "signing_key"` and `resolve_item_field` checks `"ssh_key" | "signing_key"` plus `"secure_note" | "bank_account" | "drivers_license"`. In addition, `resolve_item_field` returns any `custom:<name>` field value without filtering seed-like names.

Impact: `agents.request` fails to reject SSH and signing key items at request time (and mints grants for them under YOLO mode), while `resolve_item_field` rejects legitimate `secureNote`, `bankAccount`, and `driversLicense` items and can expose seed/recovery custom fields via `custom:*`.

Remediation: Match `"sshKey" | "signingKey"` and `"secureNote" | "bankAccount" | "driversLicense"` consistently in both files, and filter `custom:*` lookups with `baluard_mcp::is_seed_like`.

### F19: `--vault <slug>` silently falls back to `--direct` on daemon ping failure

Location:
- `crates/baluard-cli/src/main.rs:2096-2104`

Mechanics: When `--vault <slug>` is passed, `forced_direct` evaluates `client::request_to("ping", "", cli.socket.as_deref()).is_err()` and switches silently to `ConnectMode::Direct`.

Impact: If the daemon is unreachable or fails `ping`, `--vault <slug>` silently drops into `--direct` mode without notice, bypassing daemon global rate limiting, audit logs, and autosync serialization.

Remediation: Fail with an explicit daemon-unreachable error unless `--direct` is explicitly supplied.

### F20: `P2pManager::sync_peer` holds `self.inner.lock().await` across network I/O and `start` spawns unbounded accept tasks

Location:
- `crates/baluard-runtime/src/p2p.rs:76-86` (`P2pManager::start`), `129-143` (`P2pManager::sync_peer`)

Mechanics: `P2pManager::sync_peer` holds `let guard = self.inner.lock().await;` across `fetch_and_integrate_from_peer(...).await`, which performs QUIC dialing and stream transfers. Separately, `P2pManager::start` spawns an unbounded `tokio::spawn` task per accepted incoming connection.

Impact: A stalled or malicious peer during `sync_peer` blocks `P2pManager::update_roster_pubkeys` (peer revocation) and `P2pManager::stop` (vault lock or app background), while incoming connection floods spawn unbounded tasks.

Remediation: Clone `Endpoint` and `RosterAuthorizer` out of `self.inner.lock().await` before awaiting `fetch_and_integrate_from_peer`, wrap QUIC network operations in timeouts, and bound concurrent incoming connections with a semaphore.

### F21: Delete/modify conflict omission and unrestricted `index.add_all(["*"])` in `resolve_conflicts`

Locations:
- `crates/baluard-core/src/sync/engine.rs:5183-5192` (`pull_from_oids`)
- `crates/baluard-core/src/sync/engine.rs:6087-6105` (`resolve_conflicts`)

Mechanics: `pull_from_oids` collects conflicted file paths by reading only `if let Some(ours) = &entry.our`, omitting delete/modify conflicts where the file was deleted locally (`entry.our` is `None`). Later, `resolve_conflicts` calls `index.add_all(["*"].iter(), ...)` instead of staging only `resolved_files`.

Impact: Local-delete/remote-modify conflicts are omitted from `PullResult::Conflict::files` (leaving unmerged index stages that fail `write_tree`), and `resolve_conflicts` can sweep unrelated dirty worktree paths into a merge commit without `stage_admitted` filtering.

Remediation: Extract conflict paths from `entry.our.as_ref().or(entry.their.as_ref()).or(entry.ancestor.as_ref())`, handle local deletions explicitly, and stage only the resolved paths in `resolve_conflicts`.

### F22: `clone_remote_cancelable` (`creds: None`) omits SSH credential retry cap and `allowed_hosts` check

Location:
- `crates/baluard-core/src/sync/engine.rs:6516-6620` (`clone_remote_cancelable`)

Mechanics: The `creds: None` branch of `clone_remote_cancelable` constructs custom `RemoteCallbacks` inline instead of reusing `credentials::build_callbacks`. The inline closure lacks a `MAX_ATTEMPTS` retry cap on `CredentialType::SSH_KEY`, omits `allowed_hosts` checks before offering SSH agent credentials, and collapses `Unreadable` / `Revoked` `HostKeyResult` states into a generic message.

Impact: An SSH server rejecting agent keys can spin `libgit2` credential callbacks repeatedly, and `allowed_hosts` restrictions are bypassed for SSH agent auth during clone.

Remediation: Delegate the `creds: None` branch to `crate::sync::credentials::build_callbacks` and attach `transfer_progress` on the returned `RemoteCallbacks`.

### F23: `MobileDispatcher` omits `uv_bridge_claim_allowed` and Android accessibility skips `http://` origin re-check

Locations:
- `crates/baluard-runtime/src/bridge_policy.rs:920-954` (`MobileDispatcher::dispatch_inner`)
- `mobile/androidApp/src/androidMain/kotlin/app/baluard/mobile/autofill/BaluardAccessibilityService.kt:137-143` (`performFill`)

Mechanics: `MobileDispatcher::dispatch_inner` forwards `uv` from the JSON payload straight to `state.passkey_provider_register` and `state.passkey_provider_assert` without enforcing `state.uv_bridge_claim_allowed(uv).await` (unlike `DaemonDispatcher` in `handler.rs`). In Android `BaluardAccessibilityService.performFill`, the post-pick `scrapeUri(root) != fill.target` origin re-check is gated on `fill.target.startsWith("https://")` and skipped for `http://` browser pages.

Impact: `MobileDispatcher` (currently test-only, not yet wired to a live mobile transport) would accept spoofed `user_verified: true` claims once wired; on Android, an `http://` browser page that navigates within the 15-second pending fill window is filled without re-verifying the current URL bar.

Remediation: Enforce `state.uv_bridge_claim_allowed(uv).await` inside `MobileDispatcher` (or centrally in `route_bridge_request`), and run the `performFill` origin re-check for both `https://` and `http://` targets.

---

## Low-Severity and Hardening Gaps

1. **Missing Windows owner-only DACLs (`H1`):** `crates/baluard-core/src/secret_file.rs:20-43` (`TODO(DACL)`) and `crates/baluard-cli/src/client.rs:202-206` (`write_token_file`) rely on default parent-directory ACLs on Windows rather than setting an explicit user-SID owner-only DACL.
2. **Deterministic canary nonces (`H2`):** `crates/baluard-core/src/vault/canary.rs:41` (`create_rk_canary`) and `crates/baluard-core/src/vault/canary.rs:83` (`create_kek_canary`) call `build_nonce(0, vault_id)`. Switching both to `build_random_nonce()` eliminates any AES-GCM nonce-reuse risk if a key is ever used twice.
3. **Unwrapped `Vec<u8>` on HPKE unwrap (`H3`):** `crates/baluard-core/src/crypto/hpke_wrap.rs:86-125` (`unwrap_key`) returns `Result<Vec<u8>, CryptoError>` rather than `zeroize::Zeroizing<Vec<u8>>`, requiring every caller to wrap and wipe the buffer manually.
4. **Unauthenticated `agents.pending_summary` (`H4`):** `crates/baluard-daemon/src/agents.rs:331-345` returns pending agent `claimed_name`, `need`, and `vault_slug` to any same-UID socket client without a session token.
5. **Minor file-write and bundle cleanup (`H5`):** `crates/baluard-cli/src/commands/mod.rs:1849` and `1917` write `.bldlegacy` files with `std::fs::write` instead of `write_secret_file`; `browser/shared/src/inline.js:551-570` attaches the `window.__baluardPasskeyPickFirst` and `window.__pkRowIds` e2e test hooks in the shipped isolated-world script.
6. **Secret `Debug` derivations and missing `PassportData` zeroization (`H6`):** `CardData` (`types.rs:721`), `IdentityData` (`types.rs:751`), `SshKeyData` (`types.rs:806`), `SigningKeyData` (`types.rs:836`), `BankAccountData` (`types.rs:894`), `DriversLicenseData` (`types.rs:934`), and `PassportData` (`types.rs:973`) in `crates/baluard-core/src/types.rs` derive `Debug` (unlike `LoginData`), risking plaintext secret emission if logged with `{:?}`; `PassportData` also lacks `Zeroize` and `Drop`.
7. **Pre-lock mutation and legacy-vault rejection in `restore_cipher` (`H7`):** `crates/baluard-core/src/vault/handle.rs:9725-9793` writes the restored cipher file and removes the trash file before `self.rebuild_index()?` verifies that the vault is unlocked, and requires `member_role_for_device` on flat trash without checking whether `meta/members` exists (blocking legacy personal vaults).
8. **Unvalidated MCP approval TTL and `Instant` overflow (`H8`):** `crates/baluard-daemon/src/mcp.rs:766` (`complete_mcp_approval`) passes `ttl_secs` unchecked instead of validating against `READ_LADDER_MINUTES`, and `crates/baluard-mcp/src/registry.rs:365` (`McpRegistry::grant_read`) computes `Instant::now() + Duration::from_secs(ttl_secs)` without `checked_add` (panics on `u64::MAX`).
9. **HTTP redirects enabled with `PRIVATE-TOKEN` (`H9`):** `crates/baluard-core/src/providers/gitlab.rs:46-86` (`GitLabProvider::with_config`) does not configure `.redirect(reqwest::redirect::Policy::none())` on its `reqwest::Client`, while sending the custom `PRIVATE-TOKEN` header.
10. **Autofill visibility and `<form>` DOM clobbering (`H10`):** `browser/shared/src/autofill.js:45-46` calls `form.querySelectorAll("input")` (shadowable by `<input name="querySelectorAll">`), and `isVisible` (`autofill.js:81-84`) checks only zero width/height and does not check `opacity: 0` or off-screen positioning.
11. **CLI no-prompt empty password and OAuth callback single-accept (`H11`):** `BALUARD_NO_PROMPT` empty-password return in `prompt_password` permits empty-password direct/init flows instead of failing closed, and single-accept HTTP OAuth callback handling aborts on stray local requests (using non-constant-time `!=` on `state`).

---

## Prioritized Fix Sequence

1. Strip `session_token` from `route_request` responses on all `TOKEN_EXEMPT_ACTIONS` routes (`handler.rs:4322-4325`), enforce per-vault session tokens on `vaults.list_full_all`, `vault.search`, `vaults.switch`, `mcp.status`, and `mcp.revoke`, and fix `mcp.yolo_set` (`enabled: false`) to call `MCP_REGISTRY.yolo_kill`.
2. Patch `ProviderConfig::effective_instance_url` in `crates/baluard-core/src/providers/types.rs` to match exact loopback hosts via `url::Url`, and disable redirects on `GitLabProvider`.
3. Fix `VaultState` `last_activity` initialization on unlock/mint and restrict `touch_activity()` in `route_request` to authenticated non-bridge calls; tighten `kind_omits_or_shrinks_protected` in `bridge_policy.rs` so `None`/empty lists cannot be populated via bridge `vault.update`.
4. Block `FileMode::Link` and `FileMode::Commit` in `sync/engine.rs`, set `core.symlinks = false`, guard `resolve_conflicts` / `apply_revocations` against symlinks, perform 3-way ancestor-aware merges on `meta/devices.json`, and run `verify_fetched_history` before checkout on clone.
5. Move MCP HTTP Bearer authentication into axum middleware with strict `Host: <loopback>:<port>` checking, cap `cipher.totp_code` / `bridge.match` in `bridge_policy.rs`, fix `agents.rs` / `agent_run.rs` camelCase matching, and release `P2pManager::sync_peer`'s lock before awaiting I/O.
6. Gate `dotenvy::dotenv()` to debug builds, verify Unix `SO_PEERCRED` in `IpcStream::connect`, check `POINT_LEN` in Windows `pcp.rs`, stamp and verify `trusted_comment` versions in release scripts/updaters, move folder-sync locks out of `/tmp`, switch `PairingFile::save_atomic_to` to `write_secret_file`, and harden `release.yml` (`npm ci`, SHA-pinned actions, CI `cargo audit`).

# Baluard Full Security Audit (2026-11-29)

Baseline: `baluard/` at commit `c68ca0ce` (post-0.9.7). Method: read-only static source inspection across 6 waves covering all Rust crates, Desktop (Tauri v2 + SolidJS), Browser Extension (Chrome/Firefox MV3), Mobile (Kotlin Multiplatform Android/iOS + UniFFI), CI/CD workflows, release scripts, and lockfiles. No host Baluard instances were touched and no Linux host tests were executed.

## Executive Summary

All 1 Critical, 7 High, 16 Medium, and 11 Low items from [security-audit-20261128.md](file:///home/esteban/Dev/Baluard/baluard/docs/security/security-audit-20261128.md) were re-checked: **28 are fully fixed**, **6 have residual gaps** (F3, F5, F6, F8, F10, H10/H11), and **1 (`cli/update.rs`) has a broken production download URL**.

Across the full codebase, this audit identified **44 concrete issues** remaining before public 1.0 launch: **11 High**, **19 Medium**, and **14 Low / Hardening**. No new Critical unauthenticated remote secret-exfiltration bugs were found in core crypto, daemon IPC framing, SSH agent wire parsing, or Desktop SolidJS XSS handling.

| ID | Severity | Wave | Area | Summary |
|---|---|---|---|---|
| A1 | High | W2 | Legacy View | Unvalidated `kit_id` path traversal deletes arbitrary vaults (`remove_dir_all`) and panics on `&kit_id[..8]` |
| A2 | High | W5 | Android Autofill | Non-browser native apps can spoof `webDomain` to steal `https://` website credentials (`FormParser.kt:87`) |
| A3 | High | W5 | Android Autofill | `webScheme` is ignored, silently upgrading cleartext `http://` browser pages to `https://` |
| A4 | High | W4 | Browser Passkeys | Opaque-origin (`CSP: sandbox`) documents bypass WebAuthn origin checks via `sender.tab.url` fallback |
| A5 | High | W4 | Portable Launcher | Arbitrary directory deletion and file/binary overwrite via `--apply-update`, `journal.txt`, and `remove_any` |
| A6 | High | W1 | Key Rotation | Flipped-space `initiate_rotation` fails open (`.unwrap_or(true)`), leaking Root Key to unbound/removed devices |
| A7 | High | W2 | MCP Lifecycle | MCP YOLO windows and stdio sessions survive vault lock due to missing `bind_vault` calls |
| A8 | High | W3 | Git Sync (F3 gap) | `verify_commit_signatures` omits `reject_unsafe_tree_modes` on pull; `merged_devices_matches_3way` skips filemode |
| A9 | High | W3 | Favicon Fetch | Redirect SSRF bypasses DNS check and chunked responses buffer unbounded RAM in `try_fetch_icon`/`scrape_icon_links` |
| A10 | High | W6 | Release Scripts | `generate-updates-manifest.mjs` `parseArgs` silently disables `--strict` and `--require-stamped` on every release |
| A11 | High | W6 | Supply Chain | `Cargo.lock` is gitignored; release builds resolve unpinned crates and `audit` job does not gate builds |
| M1 | Medium | W4 | CLI Updater | `DOWNLOAD_BASE` is `"https://github.com"`, causing 404s in production (`baluard self-update` broken) |
| M2 | Medium | W1 | Quorum Approvals | Legacy format-2 approvals (`nonce: None`) serialize as `null`, bypassing `.consumed` tombstone replay check |
| M3 | Medium | W1 | Ownership Contest | Single-slot `ownership-claim.cancelled` file allows replaying an earlier cancelled claim |
| M4 | Medium | W1 | Crypto Signatures | Non-strict Ed25519 `verify` used instead of `verify_strict` across all trust boundaries |
| M5 | Medium | W1 | Hardware CBOR | Negative-integer overflow/wrap and tag-skip length bug in `hwkey/cbor.rs` |
| M6 | Medium | W2 | Agent Runner | `agents.run_signal` omits peer ownership check; `STREAMING_RUNS` unbounded and unreaped |
| M7 | Medium | W2 | Agent Policy | Cross-vault escalation on device-global `agent.policy.set`; missing `is_contact_view()` fence on host agent/MCP routes |
| M8 | Medium | W3 | Provider Tokens | Path traversal via provider `username` in fallback token file storage (`providers/token.rs`) |
| M9 | Medium | W3 | SSH Known Hosts | Out-of-bounds panic in `known_hosts.rs` on lines with 3+ `@`-prefixed tokens |
| M10 | Medium | W3 | Device Enroll | Plaintext `meta/device-privkey.json` persists on disk if `unlock()` fails in `enroll_device_pre_unlock` |
| M11 | Medium | W3 | P2P Sync | `read_frame` pre-allocates up to 64 MiB from unverified length prefix; outbound dialer lacks mid-stream revocation watch |
| M12 | Medium | W4 | CLI IPC | Unchecked integer addition / panic on malformed response varint in `baluard-cli/src/client.rs` |
| M13 | Medium | W4 | Browser Passkeys | Direct `window.postMessage` bypasses timeout clamping and overwrites `pageContextId` to block teardown |
| M14 | Medium | W5 | Desktop Clipboard | Concealment race / Win32 ownership failure; auto-clear stalls indefinitely when window is unfocused |
| M15 | Medium | W5 | Android Save | `AutofillSaveToken` writes plaintext captured passwords unencrypted to disk and can linger |
| M16 | Medium | W5 | Desktop Tauri | Unused `shell:allow-spawn`/`shell:allow-kill` capability and missing `set_content_protected(true)` |
| M17 | Medium | W6 | Release Signing | `TAURI_SIGNING_PRIVATE_KEY` exposed to `npm ci` lifecycle scripts and unpinned `npx --yes` signing calls |
| M18 | Medium | W6 | CI/CD Hardening | Workflow-level `contents: write`, unpinned actions in 5/6 workflows, direct `${{ secrets.* }}` shell interpolation |
| M19 | Medium | W6 | Deps & Arch Repo | 32 ignored advisories in `.cargo/audit.toml` (unblocked `rmcp` and `zip`); Arch repo sets `DatabaseOptional` |
| L1-L14 | Low | W1-W6 | Hardening | Secret `Debug`/zeroize gaps, `getrandom` unchecked, blur-lock suppression, bridge/MCP caps, symlink/TOCTOU, doc drift |

---

## High-Severity Findings

### A1: Path traversal -> arbitrary vault deletion & slice panic in `legacy.contact_view`
- **Locations:** [legacy.rs](file:///home/esteban/Dev/Baluard/baluard/crates/baluard-runtime/src/legacy.rs#L270-L325), [core/legacy.rs](file:///home/esteban/Dev/Baluard/baluard/crates/baluard-core/src/legacy.rs#L531-L619), [handler.rs](file:///home/esteban/Dev/Baluard/baluard/crates/baluard-daemon/src/handler.rs#L3692-L3693)
- **Mechanics:** `open_kit` deserializes `KitBody` without validating `body.kit_id`. `open_contact_view` computes `let target = view_root.join(&body.kit_id);` and if `target.join("meta/kdf-params.json").exists()`, immediately runs `std::fs::remove_dir_all(&target)`. `Path::join` honors `..` and absolute paths, so `kit_id: "../../vaults/<slug>"` or an absolute vault path deletes any local Baluard vault before any clone or signature check runs. Separately, `handler.rs:3693` slices `&opened.kit_id[..8]` without checking length or UTF-8 boundaries.
- **Impact:** `legacy.contact_view` is an unauthenticated, pre-unlock host route. Opening a malicious `.bldlegacy` kit permanently deletes local vaults, writes git clones to arbitrary directories, or panics the handler task.
- **Remediation:** Validate `body.kit_id` strictly (UUID or ASCII `[A-Za-z0-9_-]{8,64}` with no separators or `..`) inside `open_kit` and `open_contact_view`, and replace `&opened.kit_id[..8]` with `.chars().take(8).collect::<String>()`.

### A2: Android Autofill lets non-browser native apps spoof `webDomain`
- **Locations:** [FormParser.kt](file:///home/esteban/Dev/Baluard/baluard/mobile/shared/src/androidMain/kotlin/app/baluard/mobile/platform/FormParser.kt#L62-L88), [BaluardAutofillService.kt](file:///home/esteban/Dev/Baluard/baluard/mobile/androidApp/src/androidMain/kotlin/app/baluard/mobile/autofill/BaluardAutofillService.kt#L197)
- **Mechanics:** `FormParser.parse` gates `node.webDomain` behind `if (browser)` on line 62, but line 87 outside the `when` block unconditionally runs `if (webDomain == null) node.webDomain?.let { webDomain = it }` without checking `browser`. `BaluardAutofillService.parseSave` (line 197) also accepts `node.webDomain` without checking `A11yUri.isBrowserPackage(packageName)`.
- **Impact:** Any malicious native Android app can call `ViewStructure.setWebDomain("bank.com")` in `onProvideAutofillStructure`, bypassing `androidapp://` matching and tricking Baluard into autofilling `https://bank.com` credentials into the attacker's app.
- **Remediation:** Gate `FormParser.kt:87` with `if (browser && webDomain == null)` and `BaluardAutofillService.kt:197` with `if (webDomain == null && A11yUri.isBrowserPackage(packageName))`.

### A3: Android Autofill ignores `webScheme`, silently upgrading `http://` to `https://`
- **Locations:** [AutofillFormParser.kt](file:///home/esteban/Dev/Baluard/baluard/mobile/androidApp/src/androidMain/kotlin/app/baluard/mobile/autofill/AutofillFormParser.kt#L87-L107), [FieldHeuristics.kt](file:///home/esteban/Dev/Baluard/baluard/mobile/shared/src/androidMain/kotlin/app/baluard/mobile/platform/FieldHeuristics.kt#L197-L203)
- **Mechanics:** `AutofillFormParser.adapt` reads `node.webDomain` but ignores `node.webScheme` (available since API 28; `minSdk` is 32). `FieldHeuristics.targetFor` unconditionally prepends `"https://"` to `webDomain`.
- **Impact:** Under an SSL-stripping MITM or captive portal on `http://example.com`, Baluard fabricates `"https://example.com"` and autofills HTTPS-scoped credentials into a cleartext HTTP form.
- **Remediation:** Read `node.webScheme` in `AutofillFormParser.adapt`, pass it through `FieldView`/`FormParser`, and construct `${scheme}://${domain}` in `FieldHeuristics.targetFor` (accepting only `http`/`https`, defaulting to `https` only when null/blank).

### A4: Browser Passkey Bridge opaque-origin (`CSP: sandbox`) WebAuthn bypass
- **Locations:** [passkey-bridge.js](file:///home/esteban/Dev/Baluard/baluard/browser/shared/src/passkey-bridge.js#L33-L40), [passkey-client.js](file:///home/esteban/Dev/Baluard/baluard/browser/shared/src/passkey-client.js#L341-L368)
- **Mechanics:** A top-level document with `Content-Security-Policy: sandbox allow-scripts` has `sender.origin === "null"` while `sender.tab.url` holds `https://example.com/...`. `passkey-bridge.js` does not reject `loc.origin === "null"`, so the sandboxed page can call `window.postMessage` directly. In `passkey-client.js:350-353` (`validateRequest`) and `628-631` (`activeConditionalForTab`), when `sender.origin === "null"`, the ternary falls back to `originOf(senderUrlOf(sender))` (`"https://example.com"`) instead of failing closed.
- **Impact:** Untrusted sandboxed HTML hosted on a WebAuthn RP's domain can trigger passkey creation or assertion for the real origin, bypassing native WebAuthn's `SecurityError`.
- **Remediation:** Reject `loc.origin === "null"` in `passkey-bridge.js:39`, and fail closed (`throw { name: ErrName.SECURITY }` / return `null`) in `passkey-client.js` whenever `sender?.origin === "null"`.

### A5: Portable Launcher arbitrary directory deletion and file/binary overwrite
- **Locations:** [main.rs](file:///home/esteban/Dev/Baluard/baluard/crates/baluard-portable-launcher/src/main.rs#L53-L62), [main.rs](file:///home/esteban/Dev/Baluard/baluard/crates/baluard-portable-launcher/src/main.rs#L171-L315), [main.rs](file:///home/esteban/Dev/Baluard/baluard/crates/baluard-portable-launcher/src/main.rs#L444-L470)
- **Mechanics:** `EntryMode::ApplyUpdate(staging)` accepts any arbitrary path passed via `--apply-update <dir>` without verifying it equals `exe_dir.join("update-staging")`; on failure line 458 runs `std::fs::remove_dir_all(&staging)`, and on success it swaps files into `exe_dir` and spawns `baluard-desktop.exe`. On normal launches, `restore_from_journal` splits `update-staging/journal.txt` into `target\tbackup` and calls `remove_any(&target)` and `rename(&backup, &target)` with zero path containment checks. `remove_any` calls `path.is_dir()` (following symlinks/NTFS junctions) before `remove_dir_all`.
- **Impact:** Tampering with `journal.txt` on a USB/shared drive deletes or overwrites arbitrary user files on next launch; argument injection via `--apply-update <dir>` deletes arbitrary directories or swaps binaries.
- **Remediation:** Restrict `--apply-update` strictly to canonicalized `exe_dir.join("update-staging")` (rejecting symlinks), store single-component filenames in `journal.txt` reconstructed under `install`, and use `symlink_metadata()` in `remove_any`.

### A6: Flipped-space Root Key leak to unbound/removed member devices in `DeviceManager::initiate_rotation`
- **Location:** [device_manager.rs](file:///home/esteban/Dev/Baluard/baluard/crates/baluard-core/src/device_manager.rs#L1007-L1029)
- **Mechanics:** On a flipped team-shape vault (`shape_flipped(vp) == true`), `initiate_rotation` filters `device_pubs` via `member_id_for_device(vp, *dev_id).and_then(|m| member_rows.iter().find(|r| r.id == m).map(...)).unwrap_or(true)`. If a device in `meta/devices.json` has no member binding or its member row is absent/removed, `.unwrap_or(true)` fails open and treats it as admin-equivalent.
- **Impact:** Unbound or orphaned/removed devices still in `meta/devices.json` receive an HPKE-wrapped copy of the newly rotated Root Key in the git-tracked `.txn` file.
- **Remediation:** Change `.unwrap_or(true)` to `.unwrap_or(false)` on flipped vaults (when `meta/members` exists) and require `r.removed.is_none() && r.reset.is_none()`.

### A7: MCP YOLO windows and stdio sessions survive vault lock due to missing `bind_vault`
- **Locations:** [mcp.rs](file:///home/esteban/Dev/Baluard/baluard/crates/baluard-daemon/src/mcp.rs#L249-L312), [mcp.rs](file:///home/esteban/Dev/Baluard/baluard/crates/baluard-daemon/src/mcp.rs#L630-L712), [registry.rs](file:///home/esteban/Dev/Baluard/baluard/crates/baluard-mcp/src/registry.rs#L480-L502)
- **Mechanics:** `VaultState::lock()` clears MCP volatile state via `vault_locked_by_path(&self.vault_path)`, which looks up `vault_slug` in `volatile.vault_paths`. `bind_vault(&slug, &state.vault_path)` is never called in `mcp.yolo_set`, `stdio_session_start`, or `complete_mcp_approval`. After a daemon restart, `vault_paths` is empty until a tool call runs, so locking the vault after enabling YOLO or approving a stdio session silently no-ops.
- **Impact:** MCP YOLO windows (up to 3600s) and stdio sessions survive vault lock/auto-lock and stay active on the next unlock, violating ADR 0116.
- **Remediation:** Call `MCP_REGISTRY.bind_vault(&slug, &state.vault_path)` in `mcp.yolo_set`, `stdio_session_start`, and `agents.approve`, or bind centrally when inserting vaults into `VaultHost`.

### A8: F3 residual gap: `verify_commit_signatures` omits `reject_unsafe_tree_modes` on pull
- **Locations:** [engine.rs](file:///home/esteban/Dev/Baluard/baluard/crates/baluard-core/src/sync/engine.rs#L7380-L7455), [engine.rs](file:///home/esteban/Dev/Baluard/baluard/crates/baluard-core/src/sync/engine.rs#L8908-L9008)
- **Mechanics:** Unlike `verify_fetched_history`, `verify_commit_signatures` (used by `pull_from_oids` and `resolve_conflicts_inner`) never calls `reject_unsafe_tree_modes(&commit_tree)?`. Pre-enrollment vaults skip `check_commit_paths`, and on enrolled vaults `merged_devices_matches_3way` skips checking `entry.filemode()` before continuing past `check_delta_path`.
- **Impact:** A malicious remote or compromised member can inject `FileMode::Commit` (submodule gitlinks) or `FileMode::Link` (symlinks) into pulled vault history.
- **Remediation:** Call `Self::reject_unsafe_tree_modes(&commit.tree()?)?;` unconditionally at the start of `verify_commit_signatures` and verify `entry.filemode() == i32::from(git2::FileMode::Blob)` in `merged_devices_matches_3way`.

### A9: Redirect SSRF and unbounded chunked response buffering in favicon/icon backfill
- **Locations:** [state.rs](file:///home/esteban/Dev/Baluard/baluard/crates/baluard-runtime/src/state.rs#L3477-L3635), [icon_backfill.rs](file:///home/esteban/Dev/Baluard/baluard/crates/baluard-runtime/src/icon_backfill.rs#L220-L252)
- **Mechanics:** `build_icon_client` follows up to 5 redirects checking only `host_fetchable_str` (syntax only, no DNS check), letting any external domain redirect to an `https://` hostname resolving to RFC1918/loopback/metadata IPs. `host_resolves_public` also has a DNS-rebinding TOCTOU gap and omits IPv6 multicast/NAT64/6to4/Teredo. Separately, `try_fetch_icon` and `scrape_icon_links` call `resp.bytes().await` without streaming chunk caps, so chunked responses without `Content-Length` buffer arbitrary bytes into RAM.
- **Impact:** Imported attacker login URLs can probe internal HTTPS services via redirects or spike daemon memory via chunked streams.
- **Remediation:** Disable automatic redirects (`Policy::none()`) and validate each hop (or install a custom `reqwest::dns::Resolve` rejecting blocklisted IPs at connect time), and read bodies via `resp.chunk().await` with a hard byte cap.

### A10: `generate-updates-manifest.mjs` `parseArgs` silently disables `--strict` and `--require-stamped`
- **Locations:** [generate-updates-manifest.mjs](file:///home/esteban/Dev/Baluard/baluard/scripts/generate-updates-manifest.mjs#L52-L75), [publish-updates-manifest.sh](file:///home/esteban/Dev/Baluard/baluard/scripts/publish-updates-manifest.sh#L73-L76), [release.yml](file:///home/esteban/Dev/Baluard/baluard/.github/workflows/release.yml#L352-L356)
- **Mechanics:** `parseArgs` advances `i += 2` for every flag. When invoked with `--strict --require-stamped`, `out.strict` becomes `"--require-stamped"` and `--require-stamped` is skipped; lines 74-75 check `=== true`, so both guards silently evaluate to `false`. `release.yml:352` also omits `--require-stamped`.
- **Impact:** Missing-platform checks and version-stamped-signature checks are bypassed on every release manifest publish.
- **Remediation:** Handle boolean flags with `i += 1` (`out[key] = true`) in `parseArgs` and pass `--require-stamped` in `release.yml`.

### A11: `Cargo.lock` gitignored and `audit` job does not gate release builds
- **Locations:** [.gitignore](file:///home/esteban/Dev/Baluard/baluard/.gitignore#L21), [release.yml](file:///home/esteban/Dev/Baluard/baluard/.github/workflows/release.yml#L30-L263), [security-white-paper.md](file:///home/esteban/Dev/Baluard/baluard/docs/security/security-white-paper.md#L190)
- **Mechanics:** Neither root `Cargo.lock` nor `desktop/src-tauri/Cargo.lock` is tracked in git. Release jobs (`linux`, `macos`, `windows`) run in parallel with `audit` (no `needs: [audit]`) and resolve fresh transitive crate versions without `--locked`.
- **Impact:** Non-reproducible release builds, unreviewed transitive dependency drift at build time, and version divergence between what `audit` checks and what release binaries ship. Contradicts white paper line 190.
- **Remediation:** Track both `Cargo.lock` files (keeping `msrv.yml` generating its own lockfile if needed), add `needs: [audit]` to release build jobs, and pass `--locked` to release builds.

---

## Medium-Severity Findings

### M1: CLI `self-update` broken in production (`DOWNLOAD_BASE` missing release path)
- **Location:** [update.rs](file:///home/esteban/Dev/Baluard/baluard/crates/baluard-cli/src/update.rs#L22), [update.rs](file:///home/esteban/Dev/Baluard/baluard/crates/baluard-cli/src/update.rs#L136-L138), [update.rs](file:///home/esteban/Dev/Baluard/baluard/crates/baluard-cli/src/update.rs#L464-L491)
- **Mechanics:** `DOWNLOAD_BASE` is `"https://github.com"` and `download()` fetches `format!("{base}/{name}")` (`https://github.com/SHA256SUMS`) instead of `https://github.com/baluard-org/baluard/releases/download/v{latest}/{name}`.
- **Impact:** `baluard self-update` 404s in production, blocking CLI security updates and requesting a registrable third-party GitHub namespace path.
- **Remediation:** Construct `format!("{download_base}/{REPO}/releases/download/v{latest}")` inside `self_update_from` and assert exact request paths in unit tests.

### M2: Format-2 quorum approval records (`nonce: None`) bypass consumed tombstone replay check
- **Location:** [approvals.rs](file:///home/esteban/Dev/Baluard/baluard/crates/baluard-core/src/vault/approvals.rs#L220-L266), [approvals.rs](file:///home/esteban/Dev/Baluard/baluard/crates/baluard-core/src/vault/approvals.rs#L336-L340)
- **Mechanics:** `remove_matching` and `consume_other_of_kind` serialize `nonce: None` as JSON `null`, whereas `present` checks `tombstoned(..., "")` where `Value::Null.as_str() == Some("")` is always `false`.
- **Impact:** Replaying a consumed format-2 approval from git history within the 7-day staleness window bypasses the tombstone barrier.
- **Remediation:** Serialize `op.nonce.as_deref().unwrap_or("")` and compare `v["nonce"].as_str().unwrap_or("") == nonce`.

### M3: Single-slot ownership-contest cancellation marker allows replaying an earlier cancelled claim
- **Location:** [members.rs](file:///home/esteban/Dev/Baluard/baluard/crates/baluard-core/src/vault/members.rs#L421-L462)
- **Mechanics:** `consume_ownership_contest` overwrites a single `meta/contests/ownership-claim.cancelled` file with the latest cancelled nonce. Cancelling claim #2 (`N2`) erases cancellation of claim #1 (`N1`), allowing claim #1 to be replayed from git history once its 30-day window elapses.
- **Remediation:** Store one tombstone per cancelled nonce (or append/dedupe cancelled nonces).

### M4: Non-strict Ed25519 verification (`verify` instead of `verify_strict`) across all trust boundaries
- **Location:** [signature.rs](file:///home/esteban/Dev/Baluard/baluard/crates/baluard-core/src/crypto/signature.rs#L23-L31)
- **Mechanics:** Calls `verifying_key.verify(message, signature)` instead of `verify_strict`, permitting co-factored verification, small-order public keys, and malleable signatures on commits, approvals, rotation acks, and contact cards.
- **Remediation:** Switch to `verifying_key.verify_strict(message, signature)`.

### M5: CBOR negative-integer overflow/wrap and tag-skip length bug in `hwkey/cbor.rs`
- **Location:** [cbor.rs](file:///home/esteban/Dev/Baluard/baluard/crates/baluard-core/src/hwkey/cbor.rs#L152), [cbor.rs](file:///home/esteban/Dev/Baluard/baluard/crates/baluard-core/src/hwkey/cbor.rs#L289-L292)
- **Mechanics:** `Value::Negative(-1 - (arg as i64))` panics in debug builds for `arg == i64::MAX as u64` and wraps to a positive `i64` for larger `arg`. `item_end` arm `6` discards the byte count returned by `skip(rest, depth + 1)?`.
- **Remediation:** Reject `arg > i64::MAX as u64` with `i64::try_from` + `checked_sub`, and include `used` in arm `6`.

### M6: `agents.run_signal` omits peer ownership check; `STREAMING_RUNS` unbounded and unreaped
- **Location:** [agent_run.rs](file:///home/esteban/Dev/Baluard/baluard/crates/baluard-daemon/src/agent_run.rs#L746-L971), [agent_run.rs](file:///home/esteban/Dev/Baluard/baluard/crates/baluard-daemon/src/agent_run.rs#L1053-L1106)
- **Mechanics:** `run_signal` calls `libc::killpg` without verifying `guard.peer` matches the caller's process tree (unlike `run_poll`). `run_start` has no concurrency cap, and finished `StreamingRunSession` structs (up to 2 MiB output + cloned `Zeroizing<String>` secrets) are never reaped if unpolled.
- **Remediation:** Enforce the `guard.peer` process-tree check in `run_signal`, cap concurrent runs, and reap finished sessions after a short post-exit TTL.

### M7: Cross-vault escalation on device-global `agent.policy.set` & missing `is_contact_view()` fence
- **Locations:** [agents.rs](file:///home/esteban/Dev/Baluard/baluard/crates/baluard-daemon/src/agents.rs#L671-L756), [handler.rs](file:///home/esteban/Dev/Baluard/baluard/crates/baluard-daemon/src/handler.rs#L892-L901)
- **Mechanics:** `agent-policy.json` (`auto_approve`) applies to SSH keys across all unlocked vaults, but `agent.policy.set` authenticates only against `req.slug` (a low-trust secondary vault can enable global `auto_approve`). Also, host-level `agents.*`, `agent.policy.*`, and `mcp.*` routes run before `CONTACT_VIEW_ALLOWED` and never reject `state.is_contact_view()`.
- **Remediation:** Reject `state.is_contact_view()` on mutating agent/MCP routes, and scope SSH `auto_approve` per-vault (or require confirmation against every unlocked vault with opted-in keys).

### M8: Path traversal via provider `username` in fallback token file storage
- **Location:** [token.rs](file:///home/esteban/Dev/Baluard/baluard/crates/baluard-core/src/providers/token.rs#L88-L103)
- **Mechanics:** `token_file_path` joins `data_dir()/tokens/baluard-{provider}-{username}.json` without validating `username`. A malicious self-hosted GitLab/Forgejo instance returning a `username` with `../` can write/delete `.json` files outside `tokens/` on Android or `BALUARD_DISABLE_KEYRING=1`.
- **Remediation:** Reject path separators/`..`/NUL in `username` or hex/SHA-256 encode the filename component.

### M9: Out-of-bounds panic in SSH `known_hosts` parser
- **Location:** [known_hosts.rs](file:///home/esteban/Dev/Baluard/baluard/crates/baluard-core/src/sync/known_hosts.rs#L82-L100)
- **Mechanics:** The `@`-marker `while` loop can advance `idx` to `parts.len()`, after which line 100 indexes `parts[idx]` before the bounds check on line 124. Any `~/.ssh/known_hosts` line with 3+ `@`-tokens crashes sync.
- **Remediation:** Check `if idx + 2 >= parts.len() { continue; }` immediately after the marker loop.

### M10: Plaintext `meta/device-privkey.json` persists on disk if `unlock()` fails in `enroll_device_pre_unlock`
- **Location:** [providers.rs](file:///home/esteban/Dev/Baluard/baluard/crates/baluard-runtime/src/providers.rs#L874-L937)
- **Mechanics:** Writes unsealed private keys to `meta/device-privkey.json` at line 883 and relies on `handle.unlock()` at line 936 to reseal them. Any error or crash in between leaves unsealed keys on disk.
- **Remediation:** Seal via `device_privkey::seal_file` directly (or remove the unsealed file on error).

### M11: P2P `read_frame` pre-allocates up to 64 MiB & outbound dialer lacks mid-stream revocation watch
- **Location:** [p2p.rs](file:///home/esteban/Dev/Baluard/baluard/crates/baluard-core/src/sync/p2p.rs#L242-L310), [p2p.rs](file:///home/esteban/Dev/Baluard/baluard/crates/baluard-core/src/sync/p2p.rs#L367-L386)
- **Mechanics:** `read_frame` allocates `vec![0u8; len]` up front for any `len <= 64 MiB` before receiving bytes, and `fetch_and_integrate_from_peer` does not `select!` on `wait_for_revocation` during transfer.
- **Remediation:** Read frame bodies incrementally in bounded chunks and `select!` outbound sync on `wait_for_revocation`.

### M12: CLI IPC client unchecked integer addition / panic on malformed response varint
- **Location:** [client.rs](file:///home/esteban/Dev/Baluard/baluard/crates/baluard-cli/src/client.rs#L354-L365)
- **Mechanics:** `offset + resp_len as usize` wraps in release builds for `resp_len = u64::MAX`, bypassing `resp_end > buf.len()` and panicking on `&buf[offset..resp_end]`.
- **Remediation:** Use `usize::try_from(resp_len)` and `offset.checked_add(len)` matching `baluard-nmh`.

### M13: Browser Passkey Bridge direct `window.postMessage` bypasses timeout clamping & overwrites `contextId`
- **Locations:** [passkey-bridge.js](file:///home/esteban/Dev/Baluard/baluard/browser/shared/src/passkey-bridge.js#L174-L230), [passkey-client.js](file:///home/esteban/Dev/Baluard/baluard/browser/shared/src/passkey-client.js#L421-L434)
- **Mechanics:** Bypassing `passkey-page.js` lets a page send unclamped `timeout` values (pinning parked sessions in `chrome.storage.session` indefinitely) and overwrite `pageContextId` so `forwardDestroy()` is dropped when the user disables passkeys.
- **Remediation:** Re-clamp `timeout` inside `passkey-client.js:armTimeout` and latch `pageContextId` once on initial `HELLO`.

### M14: Desktop clipboard concealment race / Win32 ownership failure & focus-stalled auto-clear
- **Locations:** [clipboard.js](file:///home/esteban/Dev/Baluard/baluard/desktop/src/lib/clipboard.js#L22-L55), [lib.rs](file:///home/esteban/Dev/Baluard/baluard/desktop/src-tauri/src/lib.rs#L963-L1064)
- **Mechanics:** Plaintext is written via `navigator.clipboard.writeText` before `clipboard_mark_concealed` runs (racing OS clipboard history/cloud sync, and failing Windows `SetClipboardData` ownership because WebView2 owns the clipboard). `tryClear` calls `navigator.clipboard.readText()`, which throws when unfocused, leaving copied secrets on the clipboard indefinitely after switching apps and across vault lock.
- **Remediation:** Move atomic write + concealment marker + timed clear + lock-clear into a native Rust Tauri command.

### M15: Android Autofill save handoff writes plaintext passwords unencrypted to disk
- **Location:** [AutofillSaveToken.kt](file:///home/esteban/Dev/Baluard/baluard/mobile/androidApp/src/androidMain/kotlin/app/baluard/mobile/autofill/AutofillSaveToken.kt#L26-L65)
- **Mechanics:** Writes plaintext `username`/`password` JSON to `filesDir/autofill_save_token`; if `MainActivity` is dismissed/killed before `consume()`, the plaintext file lingers indefinitely.
- **Remediation:** Encrypt the handoff file with AndroidKeystore / `TokenEncryption` and sweep expired tokens on `BaluardApplication.onCreate`.

### M16: Desktop Tauri unused `shell:allow-spawn`/`shell:allow-kill` & missing screen-capture protection
- **Locations:** [default.json](file:///home/esteban/Dev/Baluard/baluard/desktop/src-tauri/capabilities/default.json#L25-L34), [tauri.conf.json](file:///home/esteban/Dev/Baluard/baluard/desktop/src-tauri/tauri.conf.json#L12-L24)
- **Mechanics:** `default.json` grants `shell:allow-spawn`/`shell:allow-kill` to the webview even though JS never imports `@tauri-apps/plugin-shell`. The main window never enables `set_content_protected(true)` (unlike Android `FLAG_SECURE`).
- **Remediation:** Remove the unused shell capabilities and enable `set_content_protected(true)` on the main window.

### M17: `TAURI_SIGNING_PRIVATE_KEY` exposed to `npm ci` & unpinned `npx --yes` signing calls
- **Locations:** [release.yml](file:///home/esteban/Dev/Baluard/baluard/.github/workflows/release.yml#L105-L195), [sign-release-artifacts.sh](file:///home/esteban/Dev/Baluard/baluard/scripts/sign-release-artifacts.sh#L19-L56), [build-macos-aarch64-deliverable.sh](file:///home/esteban/Dev/Baluard/baluard/scripts/build-macos-aarch64-deliverable.sh#L190)
- **Mechanics:** `release.yml` passes `TAURI_SIGNING_PRIVATE_KEY` in the same step as `npm ci` (exposing it to npm lifecycle scripts). Local signing scripts run `npx --yes @tauri-apps/cli@2.12.4 signer sign` while holding the private key.
- **Remediation:** Run `npm ci` in a separate secret-free step; replace `npx --yes` signing with `rsign` (`scripts/sign-updater-sigs.sh`).

### M18: GitHub Actions hardening gaps across workflows
- **Locations:** [release.yml](file:///home/esteban/Dev/Baluard/baluard/.github/workflows/release.yml#L26-L27), [mobile-alpha.yml](file:///home/esteban/Dev/Baluard/baluard/.github/workflows/mobile-alpha.yml#L15-L80), [linux-smoke.yml](file:///home/esteban/Dev/Baluard/baluard/.github/workflows/linux-smoke.yml), [msrv.yml](file:///home/esteban/Dev/Baluard/baluard/.github/workflows/msrv.yml), [extension.yml](file:///home/esteban/Dev/Baluard/baluard/.github/workflows/extension.yml), [decrypt-vector.yml](file:///home/esteban/Dev/Baluard/baluard/.github/workflows/decrypt-vector.yml)
- **Mechanics:** Workflow-level `contents: write` in `release.yml` and `mobile-alpha.yml`; unpinned mutable action tags (`@v4`/`@v3`/`@v2`/`@stable`) in 5 of 6 workflows; direct `${{ secrets.* }}` shell interpolation in `release.yml:168,230` and `mobile-alpha.yml:80`.
- **Remediation:** Set top-level `permissions: contents: read`, scope `contents: write` per release job, pin all actions to 40-char commit SHAs, and pass secrets via `env:`.

### M19: Stale `.cargo/audit.toml` ignores (unblocked `rmcp`/`zip`) & Arch pacman `DatabaseOptional`
- **Locations:** [audit.toml](file:///home/esteban/Dev/Baluard/baluard/.cargo/audit.toml#L8-L66), [Cargo.toml](file:///home/esteban/Dev/Baluard/baluard/Cargo.toml#L19), [desktop/src-tauri/Cargo.toml](file:///home/esteban/Dev/Baluard/baluard/desktop/src-tauri/Cargo.toml#L59), [build-arch-repo.sh](file:///home/esteban/Dev/Baluard/baluard/scripts/build-arch-repo.sh#L121-L125)
- **Mechanics:** `.cargo/audit.toml` ignores 32 advisories, including `rmcp` (`RUSTSEC-2026-0189`/`0462`, now unblocked since workspace MSRV moved to `1.91`) and `zip = "=2.6.1"` (6 advisories, even though `zip 9.9.0` is already in desktop's lockfile), plus 23 `iroh 0.35.0` transitive advisories (`rustls-webpki 0.102.8`, `hickory`, `curve25519-dalek`, `lru`). Separately, `build-arch-repo.sh:123` emits `SigLevel = Required DatabaseOptional` despite signing `baluard.db.tar.zst`, allowing DB signature stripping.
- **Remediation:** Upgrade `rmcp >= 1.4.0` and `zip 9.x`, drop their 8 ignores, track `iroh` upgrade, and change Arch `SigLevel` to `Required DatabaseRequired`.

---

## Low-Severity & Hardening Gaps

1. **L1 (Wave 1) Residual secret `Debug`/zeroize gaps:** [totp.rs](file:///home/esteban/Dev/Baluard/baluard/crates/baluard-core/src/crypto/totp.rs#L12-L24) (`TotpParams`), [pairing.rs](file:///home/esteban/Dev/Baluard/baluard/crates/baluard-core/src/bridge/pairing.rs#L97-L109) (`PairingEntry`), [legacy.rs](file:///home/esteban/Dev/Baluard/baluard/crates/baluard-core/src/legacy.rs#L134-L171) (`KitBody`), [types.rs](file:///home/esteban/Dev/Baluard/baluard/crates/baluard-core/src/types.rs#L1612-L1619) (`GeneratorHistoryEntry`), and [types.rs](file:///home/esteban/Dev/Baluard/baluard/crates/baluard-core/src/types.rs#L1817-L1842) (`Cipher.notes`) derive `Debug`; intermediate ECDH shared secrets in `pcp.rs:318-339` and `secure_enclave.rs:201-205` and JSON buffers in `handle.rs:7648,7733` / `device_privkey.rs:236-238` lack `Zeroizing`.
2. **L2 (Wave 1) Unchecked `getrandom::fill`:** [fido.rs](file:///home/esteban/Dev/Baluard/baluard/crates/baluard-core/src/hwkey/fido.rs#L467) discards the `Result` of `getrandom::fill(&mut challenge)`.
3. **L3 (Wave 1) `SecureEnclaveStore` consent prefix & slice panics:** [secure_enclave.rs](file:///home/esteban/Dev/Baluard/baluard/crates/baluard-core/src/hwkey/secure_enclave.rs#L164-L204) ignores `_consent` prefix verification and uses panicking `copy_from_slice`.
4. **L4 (Wave 2) Unauthenticated blur-lock suppression & unthrottled `agents.mcp_start`:** [host.rs](file:///home/esteban/Dev/Baluard/baluard/crates/baluard-runtime/src/host.rs#L473-L481) skips `VaultTimeout::Immediately` blur-lock when any unauthenticated pending request exists; [agents.rs](file:///home/esteban/Dev/Baluard/baluard/crates/baluard-daemon/src/agents.rs#L544-L556) omits `check_agent_request_rate` on `agents.mcp_start`.
5. **L5 (Wave 2) Shared MCP `CapMeter` & uncapped `passkey.list`:** [registry.rs](file:///home/esteban/Dev/Baluard/baluard/crates/baluard-mcp/src/registry.rs#L376-L390) shares one cap map between search and secret reads; [bridge_policy.rs](file:///home/esteban/Dev/Baluard/baluard/crates/baluard-runtime/src/bridge_policy.rs#L220-L224) omits `charge_match` on `passkey.list`.
6. **L6 (Wave 3) F6 residual gap:** [folder.rs](file:///home/esteban/Dev/Baluard/baluard/crates/baluard-core/src/sync/folder.rs#L230-L241) (`move_to_quarantine`) does not check `symlink_metadata` on `.baluard-quarantine` before renaming files into it.
7. **L7 (Wave 3) Unvalidated `verification_uri` scheme:** [gitlab.rs](file:///home/esteban/Dev/Baluard/baluard/crates/baluard-core/src/providers/gitlab.rs#L260-L265) returns server-supplied `verification_uri` without asserting `https://` (or loopback `http://`).
8. **L8 (Wave 3) Bitwarden JSON date parser overflow:** [bw_json.rs](file:///home/esteban/Dev/Baluard/baluard/crates/baluard-core/src/import/bw_json.rs#L239-L287) lacks upper/lower bounds on month/day/time/year before arithmetic.
9. **L9 (Wave 4) Browser inline autofill shadow-host CSS & `isVisible` gaps:** [inline.js](file:///home/esteban/Dev/Baluard/baluard/browser/shared/src/inline.js#L96-L101) exposes `[data-baluard-inline]` to page author CSS; [autofill.js](file:///home/esteban/Dev/Baluard/baluard/browser/shared/src/autofill.js#L95-L110) does not check ancestor opacity, positive off-screen coords, or `clip-path`/1px honeypots.
10. **L10 (Wave 4) Service worker `sender.frameId === 0` defense-in-depth:** [background.js](file:///home/esteban/Dev/Baluard/baluard/browser/shared/src/background.js#L223-L240) does not reject non-zero `frameId` or `"null"` origin inside `senderUrl` (currently mitigated by `allFrames: false`).
11. **L11 (Wave 4) CLI & NMH hardening:** [commands/mod.rs](file:///home/esteban/Dev/Baluard/baluard/crates/baluard-cli/src/commands/mod.rs#L1927-L1930) (`prompt_yes_no`) auto-confirms destructive re-keying under `BALUARD_NO_PROMPT`; [commands/mod.rs](file:///home/esteban/Dev/Baluard/baluard/crates/baluard-cli/src/commands/mod.rs#L6381-L6425) (`backup-extract`) omits Windows DACLs; [baluard-nmh/src/main.rs](file:///home/esteban/Dev/Baluard/baluard/crates/baluard-nmh/src/main.rs#L64-L71) debug log append omits `O_NOFOLLOW`.
12. **L12 (Wave 5) Desktop/UniFFI error-path zeroization & FFI unwind:** [desktop/src-tauri/src/lib.rs](file:///home/esteban/Dev/Baluard/baluard/desktop/src-tauri/src/lib.rs#L153-L163) skips `.zeroize()` on `?` errors; [baluard-uniffi/src/lib.rs](file:///home/esteban/Dev/Baluard/baluard/crates/baluard-uniffi/src/lib.rs#L170) takes unzeroized secret args and `BaluardError` lacks `From<uniffi::UnexpectedUniFFICallbackError>`.
13. **L13 (Wave 5) Android Passkeys `OriginValidator` & DAL fetch:** [OriginValidator.kt](file:///home/esteban/Dev/Baluard/baluard/mobile/androidApp/src/androidMain/kotlin/app/baluard/mobile/passkeys/OriginValidator.kt#L61-L68) omits `scheme == "https"` check; [AssetLinkFetcher.kt](file:///home/esteban/Dev/Baluard/baluard/mobile/androidApp/src/androidMain/kotlin/app/baluard/mobile/passkeys/AssetLinkFetcher.kt#L18-L27) has DNS-rebinding TOCTOU and omits CGNAT/ULA blocks.
14. **L14 (Wave 6) Local release scripts, repo hygiene & doc drift:** [justfile](file:///home/esteban/Dev/Baluard/baluard/justfile#L670-L775) stages secret-loading scripts in `/tmp/leg-*-inner.sh`; `._CHANGELOG.md` and `.interop.log` sit in repo root outside `.gitignore`; [threat-model.md](file:///home/esteban/Dev/Baluard/baluard/docs/security/threat-model.md#L49) still says Windows has no transport and [security-white-paper.md](file:///home/esteban/Dev/Baluard/baluard/docs/security/security-white-paper.md#L190-L202) cites `0.9.5` and lockfiles.

---

## Prioritized Pre-1.0 Fix Sequence

1. **Immediate blockers (A1-A7):** Fix `legacy.contact_view` `kit_id` path traversal (`A1`), Android Autofill `webDomain` spoofing and `webScheme` HTTP downgrade (`A2`, `A3`), Browser Passkey opaque-origin bypass (`A4`), Portable Launcher `--apply-update`/`journal.txt`/`remove_any` (`A5`), flipped-space `initiate_rotation` fail-open (`A6`), and MCP `bind_vault` lock-clear (`A7`).
2. **Sync, network & release integrity (A8-A11, M1):** Add `reject_unsafe_tree_modes` to `verify_commit_signatures` (`A8`), harden favicon fetch redirects + chunked streaming (`A9`), fix `generate-updates-manifest.mjs` `parseArgs` (`A10`), commit `Cargo.lock` + gate release builds on `audit` (`A11`), and fix CLI `self-update` `DOWNLOAD_BASE` (`M1`).
3. **Crypto, daemon & sync hardening (M2-M13):** Fix quorum `nonce: None` tombstones (`M2`), multi-nonce contest cancellation (`M3`), Ed25519 `verify_strict` (`M4`), `hwkey/cbor.rs` bounds (`M5`), `agents.run_signal` ownership + reaping (`M6`), `agent.policy.set` scoping + `is_contact_view()` fence (`M7`), provider `username` token path (`M8`), `known_hosts` panic (`M9`), `enroll_device_pre_unlock` sealing (`M10`), P2P frame/revocation (`M11`), CLI IPC checked_add (`M12`), and passkey timeout/contextId (`M13`).
4. **Client polish & supply chain (M14-M19, L1-L14):** Native Rust Desktop clipboard write+conceal+clear (`M14`), encrypted Android `AutofillSaveToken` (`M15`), Desktop shell capability removal + `set_content_protected` (`M16`), isolate `TAURI_SIGNING_PRIVATE_KEY` from `npm ci` + pin all GitHub Actions + upgrade `rmcp`/`zip` + Arch `DatabaseRequired` (`M17`-`M19`), and sweep Low hardening items (`L1`-`L14`).

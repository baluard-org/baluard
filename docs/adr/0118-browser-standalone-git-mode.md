# ADR 0118. Browser Extension Standalone Git Mode

> Status: Accepted (2026-12-07; shipped in 0.15.0). Amends ADR 0024 (adds a third backend mode alongside native messaging and ADR 0114 mobile tethering). Reuses the WASM build pattern proven in ADR 0114 Spike E (`docs/designs/spike-e-snow-wasm.md`).

## Context

ADR 0024 pairs the browser extension with the local desktop daemon over `nativeMessaging`, and ADR 0114 adds a mobile-tethered mode over a WebSocket relay. Both modes assume the user has another Baluard runtime available: either a running desktop app on the same machine or an Android phone reachable through a relay.

A user on a borrowed computer or locked-down work workstation often cannot install `baluard-daemon` or `baluard-nmh`, and may not have their phone or a configured relay available. They still need to look up logins, fill credentials, and copy TOTP codes from their vault.

Three constraints shape the design:

1. **No master-password-only unlock from Git.** Per ADR 0003, `meta/device-privkey.json` is gitignored and never committed to the Git provider. A master password alone derives the KEK (`Argon2id`) and verifies `meta/kek-canary.enc`, but cannot unwrap `meta/keywrap/<device_id>.json` without the local device private key. On a fresh machine with only the Git repository, the Root Key is wrapped only in `meta/recovery-kit.json` (or legacy `meta/recovery.json`) under the 24-word BIP-39 recovery phrase.
2. **No new device enrollment on borrowed machines.** Enrolling the browser as a persistent vault device would require generating a device keypair, storing private key material in browser storage, and pushing a signed commit to `meta/keywrap/`. That breaks read-only access and leaves long-lived credentials on an untrusted host.
3. **MV3 browser environment.** Extension background workers cannot link `libgit2` (`git2-rs`), cannot access OS keyrings, and in Chromium suspend after roughly 30 seconds of idle time, which clears module-scope JS and WASM memory.

## Decision

1. **Ship inside the existing single browser extension with a user-selectable mode.** Do not create a separate store listing or extension ID. Keep one Chrome Web Store and Firefox Add-ons package (`browser/shared/`) with a mode picker in settings and first-run setup: `native` (ADR 0024, default), `tether` (ADR 0114), and `standalone` (this ADR). In `background.js`, route popup and autofill requests through one transport interface so `popup.jsx`, `content.js`, `inline.js`, and `autofill.js` stay shared. Lazy-load the WASM module only when `standalone` (or `tether`) is active so `native` bridge users pay zero startup cost.

2. **Scope v1 strictly to read-only operations.** Support `bridge.match`, `vault.get`, popup search/list, `cipher.totp_code`, and manual vault refresh. Refuse all write actions (`vault.add`, `vault.update`, passkey registration, key generation) in standalone mode and mark the UI as read-only.

3. **Unlock without enrolling a device, using the 24-word recovery phrase.**
   - Unwrap the Root Key in WASM from `meta/recovery-kit.json` (or legacy `meta/recovery.json`) using the user's 24-word BIP-39 phrase, verifying `root_check` on format 2 kits.
   - When `meta/kek-canary.enc` is present, optionally verify the master password as an extra local check before revealing entries, without persisting either secret.
   - Derive the Space Group Key and per-item keys in WASM memory, decrypt `ciphers/<uuid>.enc` envelopes (since `meta/index.enc` is gitignored and local-only), build the in-memory index, and run URI matching (`uri-match`).
   - Team-mode Shared Spaces (ADR 0085) where the user is a non-Owner member without a Root Key remain out of scope for standalone mode and require an enrolled device (desktop or ADR 0114 tether).

4. **Fetch encrypted vault files directly over provider HTTPS APIs.**
   - Support GitHub, GitLab, and Codeberg using the extension's existing `host_permissions` (`http://*/*`, `https://*/*`), avoiding page CORS restrictions.
   - Fetch the repository tree and required encrypted blobs (`meta/recovery-kit.json`, `meta/rk-canary.enc`, `meta/kdf-params.json`, `meta/kek-canary.enc`, and `ciphers/<uuid>.enc` files) via provider REST APIs, or read-only Git Smart HTTP (`git-upload-pack`) as a future optimization.
   - Authenticate with a fine-grained read-only Personal Access Token (recommended for borrowed PCs) or OAuth Device Flow / PKCE. Never request write scopes when a read-only token suffices.

5. **Compile a minimal `baluard-core` WASM subset to `wasm32-unknown-unknown`.**
   - Feature-gate `baluard-core` (or add a thin `crates/baluard-browser-wasm` crate) with `default-features = false` so `git-sync` (`git2`), `p2p` (`iroh`), `fido2`, `keyring`, `reqwest`, `tokio`, and `dirs` are excluded.
   - Include only crypto primitives (`argon2`, `aes-gcm`, `hkdf`, `hpke` classic + hybrid `X25519MLKEM768`, `bip39`, `sha1`/`hmac` for TOTP), vault envelope/index/cipher/recovery-kit parsers, and `uri-match` (`public-suffix`, `regex-lite`, `url`).
   - Instantiate the WASM module in the extension background using plain `fetch` + `WebAssembly.instantiate` under MV3 `'wasm-unsafe-eval'` CSP (proven in ADR 0114 Spike E).

6. **Enforce borrowed-PC ephemeral memory and wipe guarantees.**
   - Default to memory-only operation: zero disk cache in `chrome.storage.local`, `localStorage`, or IndexedDB for vault blobs, keys, or tokens.
   - Hold decrypted keys and provider token in memory only (or `chrome.storage.session` when the user opts into surviving MV3 service-worker suspension across tabs, cleared automatically on browser exit).
   - Provide an explicit "Lock and Wipe" action and an idle auto-lock timer that zeroizes WASM linear memory buffers, drops the WASM instance, clears `chrome.storage.session`, and discards the provider token.

7. **Defer full first-parent commit-signature history walks (D22) in v1.** Verify `root_check` AEAD seals on `meta/recovery-kit.json` and AAD integrity on every envelope; record the absence of full git commit-chain verification in v1 as an explicit trade-off until a lightweight commit-chain verifier over provider APIs or `git-upload-pack` is added.

## Consequences

Users on borrowed or work machines where native installation is blocked can read and autofill credentials and TOTP codes using only the browser extension, a read-only provider token, and their recovery phrase. No desktop binary, native messaging host, or mobile relay is required.

Requiring the 24-word recovery phrase instead of only the master password preserves ADR 0003's security invariant (master password alone cannot unlock a remote vault) and avoids enrolling ephemeral devices into the repository history. When a user on a trusted or shared-team browser explicitly opts into "Remember this vault on this browser" (default off), the extension seals `{ root_key, provider_token, refresh_token }` locally in `chrome.storage.local` using Argon2id with a separate local random salt and AES-256-GCM bound to `provider`, `repo`, `baseUrl`, `branch`, and `vaultId`. Nothing is pushed to Git, so ADR 0003 holds remotely; locally, however, a stolen browser profile with `chrome.storage.local` becomes an offline master-password target, and plaintext vault metadata (provider, repo, slug) remains readable to users of that browser profile. On shared PCs, multiple users may each remember their own vault and switch between them by entering their own master password, while `chrome.storage.session` never stores master passwords or recovery phrases.

Single-threaded WASM `Argon2id` (when verifying `meta/kek-canary.enc`) runs 2x to 4x slower than native without `SharedArrayBuffer` and allocates KDF memory inside WASM linear memory. Skipping disk caching means each fresh unlock fetches the tree and index from the Git provider over HTTPS, which is acceptable for read-only lookups on typical vault sizes.

Corporate browsers that block unapproved extensions via enterprise policy remain out of scope; this mode solves the "cannot install local software" problem, not locked-down browser policies.

## References

- [ADR 0003](0003-key-hierarchy-device-bootstrapping.md): Key hierarchy and retirement of password-only remote unlock
- [ADR 0024](0024-browser-extension-paired-companion-bridge.md): Paired-companion browser extension bridge
- [ADR 0085](0085-sharing.md): Shared Spaces and member collection access
- [ADR 0114](0114-browser-tethered-to-mobile.md): Mobile-tethered browser extension and Spike E WASM evidence
- `docs/designs/spike-e-snow-wasm.md`: MV3 WASM instantiation in Chrome and Firefox
- `crates/baluard-core/Cargo.toml`: Feature flags and WASM-compatible dependencies
- `browser/shared/src/background.js`: Extension background transport seam

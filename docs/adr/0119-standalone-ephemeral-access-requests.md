# ADR 0119. Standalone Ephemeral Access Requests over the Side-Channel Message Bus

> Status: Accepted (2026-12-07; shipped in 0.16.0). Amends [ADR 0003](0003-key-hierarchy-device-bootstrapping.md), [ADR 0107](0107-side-channel-message-bus.md), and [ADR 0118](0118-browser-standalone-git-mode.md).

## Context

[ADR 0118](0118-browser-standalone-git-mode.md) lets the browser extension unlock a vault on a borrowed machine using only HTTPS calls to the Git provider and client-side WASM, without installing `baluard-daemon` or `baluard-nmh`. Because `meta/device-privkey.json` is never committed to Git (ADR 0003), standalone mode currently requires typing the 24-word BIP-39 recovery phrase (`meta/recovery-kit.json`) on that untrusted machine.

Carrying the 24-word phrase to a borrowed PC is inconvenient, and a host-level keylogger capturing the 24-word phrase alongside the Git repository compromises the vault epoch permanently. Meanwhile, the side-channel message bus (`refs/notes/baluard-msgs`, specified in [ADR 0107](0107-side-channel-message-bus.md) and implemented in [ADR 0109](0109-msg-bus-implementation.md)) already exists as a dormant transport on the Git repository with no central server.

This ADR defines an optional, server-free unlock path for standalone mode: the browser extension generates a one-time ephemeral keypair in RAM, posts an access request to `refs/notes/baluard-msgs`, and waits for the user to approve the request on an already-enrolled desktop or mobile device after typing an 8-character verification code and re-entering the master password. The 24-word phrase remains the mandatory fallback.

## Decision

1. **Scope and boundary with ADR 0114.**
   - [ADR 0114](0114-browser-tethered-to-mobile.md) (mobile tethering over a relay) remains strictly safer for phone users because the Root Key never leaves the phone. The unique value of this ADR is supporting a desktop approver (or relay-free approval) using only the user's Git provider.
   - **GitHub-only in v1:** Support `refs/notes/baluard-msgs` writes via GitHub's Git Data API (which can create blobs, trees, root-parented commits, and `refs/notes/*` updates). GitLab (whose Commits API is branch-bound) and Codeberg (PAT-only, read-only trees/commits API) remain on the 24-word phrase fallback in v1; the extension UI hides the approval-request option for non-GitHub providers. Keep the crypto payload transport-agnostic so Smart-HTTP `git-receive-pack` or other transports can plug in later.
   - **Owner-only:** Non-owner Shared Space members (ADR 0085) never hold the Root Key and cannot approve standalone access. Daemon and mobile approval handlers must fail closed if the vault has no Root Key.

2. **Ephemeral key lifecycle and ADR 0003 amendment.**
   - **Amendment to ADR 0003:** Unlike normal bootstrapping, a hybrid-encrypted Root Key (`access.grant`) is pushed to `refs/notes/baluard-msgs` in Git. ADR 0003's guarantee holds only under two conditions: (a) the browser's ephemeral private key lives exclusively in WASM/RAM and is zeroized on lock, tab close, or cancellation, making historical `access.grant` objects in Git permanently undecryptable once the session ends; and (b) the encapsulation uses the post-quantum hybrid X-Wing suite (`0x0002`, [ADR 0117](0117-post-quantum-transition.md)) so Harvest-Now-Decrypt-Later attacks against Git history cannot recover the Root Key.
   - **Root Key revocation:** If a borrowed PC is suspected compromised while unlocked, rotating the Root Key epoch (ADR 0101) revokes the exposed Root Key. The approver UI should surface a post-unlock reminder/action to rotate if needed.

3. **Cryptographic protocol (Master Password + Trusted Device enforced).**
   - **Ephemeral keypair and verification code:** In WASM, `begin_access_request` generates a hybrid X-Wing keypair `(eph_priv, eph_pub)` (1216-byte public key, stored only in the extension's `Mutex` session state), a random `req_id` / `nonce`, and a random **8-character Crockford base32 code** (40 bits). The code is shown on the borrowed PC screen and is never committed to Git.
   - **Request authentication tag:** The extension computes `kek_subkey = HKDF-SHA256(kek, info = "baluard-access-code-kek-v1")`, `code_key = Argon2id(code || kek_subkey, salt = SHA256("baluard-access-code-v1" || vault_id || nonce))`, and `tag = HMAC-SHA256(code_key, "baluard-access-req-v1" || vault_id || epoch || at || eph_pub || nonce)` (`req_id` is derived from the canonical envelope containing `tag`). Mixing `kek_subkey` ensures offline code grinding requires the master password, and binding `at` and `eph_pub` prevents tag replay or key replacement.
   - **Approver verification and Master Password binding:** On the trusted device (desktop or mobile), the user types the 8-character code and re-enters the **master password** (never reusing an unlocked handle, since ADR 0003 does not retain the KEK). The approver verifies at most the 8 newest pending requests against the typed code, derives `KEK` transiently, and computes `grant_mac_key = HKDF-SHA256(KEK, "baluard-access-grant-v1")`.
   - **Grant sealing:** The approver constructs `plaintext = RootKey || HMAC-SHA256(grant_mac_key, vault_id || epoch || req_id || H(eph_pub) || RootKey)` and seals it with hybrid X-Wing HPKE (`0x0002`) to `eph_pub` using `info = "baluard-access-grant-v1" || vault_id || epoch || req_id || H(eph_pub)`.
   - **Extension unwrap:** In WASM, `complete_access_grant` decapsulates `enc` using `eph_priv`, checks the `HMAC` tag using the user's typed master password (`KEK`), verifies `meta/rk-canary.enc`, zeroizes `eph_priv` and `KEK`, and calls the shared post-unlock session setup. Because the MAC binds the `KEK` and `RootKey` together, an attacker with repo write access cannot substitute a forged vault or fake `RootKey` even while keeping a genuine `meta/kek-canary.enc`.

4. **ADR 0107 amendment and trigger record.**
   - **Exemption for `access` topic:** `crates/baluard-core/src/sync/msgbus.rs` adds `ACCESS_TOPIC = "access"` and `ACCESS_PRUNE_SECS = 600` (10 minutes). In `read_board_tree`, entries with `topic == "access"` branch before the `enc` and `sig` gates (keeping path, `at`, `id`, and `MAX_MSG_BYTES` checks) and populate a separate `Board.sealed: Vec<SealedMsg>` list so unverified messages never enter `Board.msgs`. `prune_entries` drops `msgs/access/*` older than `ACCESS_PRUNE_SECS` by path alone. `MsgOut` gains `enc: Option<String>` (desktop grants are signed when a key exists).
   - **Local first-seen TTL:** Because the borrowed PC's clock (`at`) is untrusted, the approver tracks first-seen time locally (alongside `msg-board/<vault_id>.json`) and expires requests 5 minutes after first sight, while rejecting `at` values outside a tight skew window in the approver.
   - **ADR 0107 trigger answers:**
     1. *No natural carrier:* Standalone mode has no `main` write access and no daemon/relay channel; `main` carries only committed vault state, `gossip` is deny-only head announcements, and `attachments` is content-addressed blobs pinned from `main`.
     2. *No mixed-fleet blocker:* Older clients do not read `access.*` entries and skip `enc` messages; no protocol break occurs.
     3. *Litmus test (explicit waiver):* A hostile `access.request` can cause the approver UI to display a Pending Approvals card. This is mitigated by (a) never rendering untrusted strings from the message body (showing only request age, count, and requiring the user to type the 8-character code from the PC), and (b) capping verification at the 8 newest requests.
     4. *Mandatory fallback:* The 24-word BIP-39 recovery phrase ([ADR 0118](0118-browser-standalone-git-mode.md)) remains available and unblocked even if `refs/notes/baluard-msgs` is flooded above `HARD_CAP` (256).

5. **GitHub write flow and ADR 0118 §4 amendment.**
   - **Amendment to ADR 0118 §4:** OAuth Device Flow on GitHub already requests `repo` scope (`browser/shared/src/git-provider.js`). Posting `access.request` uses that existing token via GitHub's Git Data API (finding the vault root commit via `GET /commits?per_page=1` and `Link: rel=last`, creating blob/tree/commit parented on the `refs/notes/baluard-msgs` tip or vault root, and updating the ref with compare-and-swap retry on 422). Fine-grained single-repo PATs remain available as an advanced option.
   - **Token lifecycle and honest risk disclosure:** The extension fetches the encrypted vault bundle first, posts `access.request`, polls for `access.grant`, and discards the Git token from JS memory and `chrome.storage.session` immediately upon unlock. Because GitHub Device Flow tokens cannot be self-revoked without an OAuth `client_secret` and malware on a borrowed PC could copy the token while active, the UI must clearly inform the user of this risk before requesting, state that manual vault refresh is unavailable after token discard, and link to `github.com/settings/applications` after unlock.

6. **MV3 lifecycle and daemon/UI surfaces.**
   - **Extension polling context:** MV3 service workers suspend after roughly 30 seconds of idle time, which would destroy the WASM instance and `eph_priv`. Hold the WASM instance, `eph_priv`, and polling loop in a dedicated extension tab (or offscreen document) until unlock completes or times out.
   - **Daemon and mobile routes:** Avoid collision with Shared Space `access_requests` routes; expose `vault.standalone_requests`, `vault.approve_standalone`, and `vault.deny_standalone` in `baluard-daemon` and `baluard-uniffi`.
   - **Home UI card:** Desktop and mobile Home screens poll on auto-sync / manual refresh and render a **Pending Approvals** card when valid `access.request` entries exist, showing only request count/age, the 8-character code input, master password prompt, and **Approve** / **Deny** / **Check now** actions.

## Implementation Plan

1. **Core (`crates/baluard-core`):**
   - Update `src/sync/msgbus.rs`: `ACCESS_TOPIC`, `ACCESS_PRUNE_SECS`, `enc: Option<String>`, `Board.sealed`, path-only prune for `msgs/access/*`.
   - Update `src/sync/engine.rs`: `read_access_requests`, `publish_access_grant`, `publish_access_deny`, local first-seen TTL tracking, and hybrid X-Wing HPKE sealing + `KEK` MAC generation.
2. **WASM (`crates/baluard-browser-wasm`):**
   - Verify `hpke` X-Wing (`0x0002`) builds cleanly for `wasm32-unknown-unknown` and measure bundle-size delta.
   - Add `begin_access_request` (including in-WASM canonical JSON writer and `id`/path derivation) and `complete_access_grant`, factoring the post-root-key unlock tail (`lib.rs`) into one shared helper.
   - Add pinned cross-test vectors (`baluard-core` seals, `baluard-browser-wasm` opens; canonical `id` matches).
3. **Extension (`browser/shared/`):**
   - Add GitHub Git Data API `postMsgBusEntry` and root-commit lookup in `src/git-provider.js`, plus token discard on unlock.
   - Host the request/poll lifecycle in a dedicated extension tab/offscreen context in `src/standalone.js` and `src/popup.jsx` with clear risk notice and 24-word phrase toggle.
4. **Daemon, Mobile & Desktop:**
   - Wire `vault.standalone_requests`, `vault.approve_standalone`, and `vault.deny_standalone` in `baluard-daemon` and `baluard-uniffi`.
   - Add the **Pending Approvals** Home card on desktop and mobile with i18n parity (`en`, `es`, `fr`, `pt`).

## Consequences

- Users on borrowed PCs with GitHub-hosted vaults can unlock standalone mode using their master password plus an 8-character code approval from desktop or mobile, without carrying or typing their 24-word recovery phrase.
- Non-GitHub providers (GitLab, Codeberg) and non-owner Shared Space members stay on existing paths in v1.
- The `refs/notes/baluard-msgs` channel gains its first active consumer under explicit ADR 0107 amendments, while the 24-word phrase remains the fallback against board flooding or offline approvers.

## References

- [ADR 0003](0003-key-hierarchy-device-bootstrapping.md)
- [ADR 0107](0107-side-channel-message-bus.md)
- [ADR 0109](0109-msg-bus-implementation.md)
- [ADR 0114](0114-browser-tethered-to-mobile.md)
- [ADR 0117](0117-post-quantum-transition.md)
- [ADR 0118](0118-browser-standalone-git-mode.md)
- `crates/baluard-core/src/sync/msgbus.rs`
- `crates/baluard-browser-wasm/src/lib.rs`
- `browser/shared/src/git-provider.js`
- `browser/shared/src/standalone.js`

# Baluard: Threat Model

> Formal adversary model for Baluard.
> Covers: adversary classes, in-scope threats, local socket security, bucket metadata leakage, biometric attack surface, attachment handling, import parser risks, TOTP secret lifecycle, and JIT sync security.

---

## Summary Table

| Adversary Class | Capability Level | Primary Threat | Security Guarantee |
|-----------------|-----------------|----------------|-------------------|
| A, Honest-but-curious Git Provider | Passive read of all repository objects | Metadata inference (bucket distribution), timing analysis | Cannot read entry plaintexts. File names are opaque random UUIDs; entry sizes are uniform buckets (5KB, 30KB, 100KB, 250KB, 2MB). Cover commits obscure commit timing. |
| B, Malicious Git Provider | Active: can modify refs, inject corrupted index | Rollback attacks, corrupted index injection | index.enc auto-healed locally by baluard-core. Rebuilt from entries if corrupted or conflicted. Unsigned commits rejected on enrolled vaults. Integrity manifest checkpoints (Ed25519, plus ML-DSA-65 under the roster AND policy) detect rollback. |
| C, Local Process (on same device) | Read IPC socket or pipes | Intercept IPC commands, steal secrets | Unix: `0600` socket permissions + SO_PEERCRED (Linux) / getpeereid (macOS). Windows: named-pipe transport shipped with a per-user DACL (GENERIC_ALL restricted to the daemon user's SID, pipe name suffixed with that SID) and client-side verification of the server process owner before writing. Capability-based authorization: a per-vault 256-bit session token is required for all cipher/sync operations (R7-2). |
| D, Local Attacker (physical disk access) | Read stored files directly | Offline brute force or cache recovery | Files are AES-256-GCM encrypted. Keys are isolated in host OS Keyring or `zeroize`-protected memory. |
| E, Malware with OS root privileges | Full process memory interception | Dump memory, steal secrets | `zeroize`-protected memory with `mlock` guards prevents standard paging and core dump leakage. Key material mlock'd to prevent swap persistence (R7-3). Multi-vault (Phase 6) widens the amount of resident key material; bounded by per-vault auto-lock. See T15. |
| F, Evicted Space Member | Possesses historical local git checkout | Read new entries or make unauthorized commits | Rotated Space Group Key renders future additions unreadable. Root key rotation re-encrypts all entries under new epoch. Git credential rotation is out-of-band (user must rotate deploy keys/PATs manually). |
| G, Active Git Remote Adversary | Modify encrypted files on git remote | Swap/replace entries, cause victim to decrypt wrong data | SHA-256 hashed AAD identity binding in every envelope blocks swap attacks (T5). Git commit signing (Ed25519) provides repository-level integrity. |
| H, Malicious Import File | Supply crafted CSV/JSON/XML/1PUX file | Parser exploitation, injected malicious data | Import parsers run in Rust (memory-safe). Parsed into `CipherInput` structs, batch-created. No code execution from import data. |
| I, OS Keychain Compromise | Extract master password from OS keyring | Full vault access without user interaction | Biometric unlock is opt-in. Keychain-stored MP is no stronger than the OS keychain itself. See T10. |

---

## Design Principle: Brokered Capabilities, Never Bearer Secrets

Baluard trusts exactly one boundary: the Rust daemon. Every privileged operation is **brokered** there. The client (Tauri webview, CLI, mobile UI, browser extension) is untrusted by default and receives **scoped capabilities**, never raw key material.

This is the **capability broker** pattern, the opposite of bearer authority:

- **Bearer authority**: whoever holds the secret wields it. A key handed to a client can end up anywhere that client's output goes.
- **Brokered capability**: authority delegated as a narrow, revocable handle. The broker holds the secret and performs the action on the holder's behalf.

The client never holds a vault key. It holds a token that *permits the daemon* to use the key on its behalf.

Scope note (BL0127): this brokered model describes the daemon-backed surfaces. The standalone browser-wasm mode (ADR 0118, documented in the security white paper) deliberately inverts it for that one surface: the wasm session keeps the Root Key in extension memory and derives keys client-side, because no daemon participates. Remote-capability statements below apply to the daemon surfaces; standalone-mode key residency is a documented exception, not a violation.

| What the client receives | What never crosses the boundary | Reference |
|---|---|---|
| Per-vault 256-bit session token (opaque, constant-time verified) | Root Key, Space Group Key, Item Keys | T2, T15 |
| Derived numeric TOTP code | TOTP seed | T9 |
| Signed passkey assertion (COSE outputs) | Passkey private key | WebAuthn ceremony |
| Brokered vault unlock (run server-side) | Master password (never returned over IPC) | T10 |
| Scoped bridge token (allowlist-enforced) | Long-lived daemon session | Browser extension bridge |
| Tether signing credential (non-extractable WebCrypto, phone-tethered sessions only) | **Deliberate deviation (ADR 0114)**: a remote-capable credential the browser holds until pairing revocation; bounded by per-action phone consent and daily caps | T17 |

**Invariants**

1. A same-UID process that did not take part in the unlock exchange holds no capability and is refused (T2, R7-2). The CLI stores its session token in the OS keyring (audit C2 closed); a plaintext `baluard.tok` file exists only as a fallback when no keyring service is available.
2. Authority is **per-vault scoped**: a token minted for vault A is rejected for a vault B operation (multi-vault, Phase 6).
3. Capabilities are **revocable and short-lived**: tokens die on lock, on close, and on daemon shutdown. One carve-out (ADR 0114, Accepted 2026-11-20): the phone-tether signing credential (T17) lives until pairing revocation, not until lock — it must survive daemon restarts to be useful, so the daily caps, phone consent, and revocation carry the bound instead.
4. The transport is **authenticated**: `0600` socket, peer-credential UID check (SO_PEERCRED on Linux, getpeereid on macOS), and user-SID owner-only DACL on Windows named pipes.

The session token is a capability in the object-capability sense: it is the only authority the client holds, it grants a scoped set of operations, and it does not expose the underlying secrets. This is why "token-gated IPC" and "capability-based authorization" name the same mechanism in Baluard.

---

## 1. In-Scope Threats & Security Controls

### T1: Git Provider Observing File Counts and Sizes
- **Threat**: Attacker infers vault contents based on specific file size signatures.
- **Control**: All entries under `ciphers/` and `trash/` are padded to uniform bucket sizes (Xs:5KB, S:30KB, M:100KB, L:250KB, XL:2MB) prior to encryption. Filenames are opaque random UUIDs (collection directories use a salted hash). Attacker only observes counts of files per size bucket. `Tier::fit()` auto-selects the smallest bucket that fits the plaintext plus the padding length prefix.
- **Attachments (audit C4, fixed)**: attachment blobs join the same tier padding and carry AAD binding (vault + cipher + attachment + tier + epoch + seq), so neither exact plaintext sizes nor same-cipher blob swaps are available to a push-capable attacker. Input cap is 1.9 MB so the padded XL envelope stays within budget.
- **Attachments side channel**: blobs no longer ride `main`; they publish to a signed, content-addressed append-only line at `refs/notes/baluard-attachments`, so a provider observing branch history sees ciphertext tree entries only, keyed by the SHA-256 of the stored bytes. The provider sees the same per-bucket size classes as before plus raw padded byte counts on the line (identical to the old main-tree exposure). Deletion is logical until the owner runs compaction, which force-replaces the line with only still-referenced files.

### T2: Local IPC Interception
- **Threat**: Another application on the same machine connects to the daemon and requests secrets.
- **Control**: IPC sockets are locked to `0600` permissions, allowing only the current user's process to connect. Peer credential verification (SO_PEERCRED on Linux, getpeereid on macOS) rejects connections from other UIDs. The Windows transport is a named pipe created with an explicit DACL granting access only to the daemon user's SID (the `CreateNamedPipe` default would allow Everyone read), and the client verifies the server-side process owner before sending vault data.
- **R7-2 Enhancement**: After unlock, the daemon generates a random 256-bit session token. All subsequent requests for cipher data, sync operations, and device listing must include this token. Without it, the daemon rejects the request. This prevents any same-UID process from extracting secrets after unlock without having participated in the unlock exchange.

### T3: Mobile Autofill Timing and Exfiltration Attacks
- **Threat**: Network attacker maps when mobile users autofill credentials by observing network traffic or git fetch spikes during input focus.
- **Control**: Mobile autofill is strictly offline-first. The autofill service resolves credentials purely from local storage on disk (`VaultState::autofill_query`) with no network calls or sync operations on the fill path.

### T4: Evicted Space Member (Offboarding Revocation)
- **Threat**: Evicted member tries to decrypt new entries pushed to the Space.
- **Control**: Removing a member rotates the Space Group Key and the affected collection keys and re-wraps the new keys for the surviving members; the evicted member's key wraps are dropped (ADR 0085). Future commits are unreadable to the evicted user. Bytes already fetched stay decryptable to them: revocation is eventual by design.

### T5: Active Git Remote Adversary (Swap/Rollback)
- **Threat**: The git remote host (or any party with push access) modifies vault entries by renaming, replacing, or rolling back encrypted files. Without integrity binding, the victim decrypts the wrong entry and sends its contents to an attacker-controlled service (CVE-2020-28086 class attack).
- **Control**: Every encrypted envelope includes AES-256-GCM AAD (Additional Authenticated Data). The AAD is derived via SHA-256 hash over length-prefixed fields: `vault_id || object_type || object_id || tier || alg_id || key_epoch || update_seq`, plus the envelope format version, with domain separation prefix `baluard-aad-v3`. On decryption, the daemon recomputes expected AAD from caller parameters and asserts before decryption. Mismatches are rejected with `Corrupt("cipher identity mismatch")`. This blocks swap attacks, rename attacks, and cross-entry cut-and-paste.
- **Control**: Git commit signing (Ed25519, plus ML-DSA-65 once the roster requires it) provides repository-level integrity. Enrolled vaults refuse to create or accept unsigned commits; pre-enrollment local vaults commit unsigned until the first enrollment.
- **Control**: Signed integrity manifest checkpoints detect rollback. Fresh devices bootstrap trust from the manifest.

### T6: Key Material Paged to Swap
- **Threat**: OOM kill, `kill -9`, or process crash bypasses Rust `Drop` destructors. Key material (RootKey, ItemKey, TOTP secrets) may persist in RAM pages or be paged to swap/hibernation files, where it can be recovered by anyone with disk access.
- **Control**: The long-lived vault keys (RootKey 64 bytes, ItemKey 32 bytes, space group keys) are `mlock`'d immediately on creation. `munlock` + zeroize on drop. Best-effort and silent per key (individual mlock failures are not logged); the daemon logs the resident key budget and RLIMIT_MEMLOCK at unlock. Not fatal (RLIMIT_MEMLOCK may be low on some systems). TOTP `TotpParams.secret` is zeroized on drop. Accepted residuals: derived subkeys, wrapped-key buffers, and transport seals (PIN escrow KEK, P2P devkey seal) are `Zeroizing` but not mlocked; `munlock` releases the whole page, so a key sharing an allocator page with transient buffers unpins early; and the `hmac` crate keeps the TOTP keyed state without a wipe hook.

---

### T7: Attachment Plaintext Leakage
- **Threat**: During upload or download, unencrypted attachment data exists in process memory or as a temp file on disk.
- **Control**: Attachments are encrypted with the cipher's item key (AES-256-GCM, random nonce) in memory. No temp files are written. Plaintext is zeroized in both daemon and CLI after use. Max attachment size: 1.9 MB (`MAX_ATTACHMENT_SIZE`), enforced before encryption to prevent resource exhaustion.
- **Line fetch path (post side-channel move)**: downloads fall back to fetching the stored blob from `refs/notes/baluard-attachments` when the worktree copy is absent. Every fetched blob is verified against its content pin (SHA-256 of the stored bytes) inside the fetch before it can reach decryption, so a hostile remote cannot substitute foreign bytes; ref-absent reads surface as "not finished syncing" rather than an error. The upload path holds its base64 transport buffer only long enough to decode, and zeroizes it immediately after.

### T8: Import Parser Exploitation
- **Threat**: A crafted import file (CSV, JSON, XML, 1PUX) exploits a parser bug to cause memory corruption or code execution.
- **Control**: All import parsers are written in Rust (memory-safe). Parsed data flows into typed `CipherInput` structs before batch-creation. No code execution from import data. Parser errors produce `BaluardError` without panicking.

### T9: TOTP Secret Exposure
- **Threat**: TOTP secret is extracted from daemon memory or intercepted over IPC.
- **Control**: TOTP secrets are stored encrypted in the vault (part of Login cipher data). The dedicated code route (`cipher.totp_code`) returns only the derived numeric code; the stored `otpauth://` URI also rides inside full cipher reads (`vault.get`, `vault.list_full`) because the editor round-trips it. Treat the seed as session-scope material behind the session token, not socket-absent. `TotpParams.secret` is zeroized on drop. TOTP codes are short-lived (30/60s), limiting replay window.

### T10: Biometric Unlock / OS Keychain Compromise
- **Threat**: An attacker with access to the OS keychain extracts the stored master password, gaining full vault access without user interaction.
- **Control**: Biometric unlock is opt-in (disabled by default). On macOS, the master password is stored using the native `security-framework` API with `SecAccessControl` configured for biometric validation (`AccessControlOptions::BIOMETRY_ANY`), ensuring Touch ID / Face ID is required on read. On other platforms, it uses the `keyring` crate (utilizing Windows Credential Manager, Linux libsecret, etc.). The daemon performs vault unlock server-side: the secret never returns over IPC. Users who distrust the OS keychain should not enable biometric unlock.
- **Residual**: On macOS the keychain entry carries a biometric/passcode access control, so every read prompts; on Linux and Windows the system keyring has no per-read gate, so any process running as the same user reads it silently. The desktop and mobile show a warning at enable time on those platforms. Compromise implies the attacker has already reached code execution inside the user session.

### T11: Reprompt Grant Window Abuse
- **Threat**: A same-UID process exploits the 30-second reprompt grant window to access a protected cipher after the user authenticates.
- **Control (as implemented)**: Reprompt opens a temporary vault handle, verifies the master password, and holds the result for 30 seconds. No grant token is minted — a returned token would be a bearer capability the client could replay; the daemon keeps the window internal, and the verification route is rate-limited on the shared per-vault budget (audit C23). Against the same-UID adversary this is a UX deterrent, not a security boundary; the session token (R7-2) is still required.

### T12: Online Brute Force (Master Password)
- **Threat**: An attacker with local or daemon access attempts rapid password guesses.
- **Control (layered, stated honestly)**: Three layers apply, each with a known limit. (1) Argon2id KDF (memory-hard) makes each attempt computationally expensive; this is the layer that dominates attack cost and cannot be reset. (2) An in-memory IPC rate limiter throttles guessable routes (unlock, bridge pairing, bridge reads); its state is volatile, so a daemon restart resets it (audit C7), and it covers only the routes it is wired into (see `rate_limit.rs` for the authoritative list; audit C22). (3) An on-disk attempt counter in vault metadata records exponential backoff, but it is a file the attacker can edit or delete, so it is advisory only against a same-UID adversary (audit C6).
- **Residual (BL0126, identity sealing; tracked under T12 because the oracle feeds offline password guessing)**: The per-human identity seed must not be an offline password verifier in the synced repository. Vault creation stays passphrase-sealed, and a vault migrates to an OS-keystore-sealed identity at a full unlock while it has exactly one enrolled device: the synced blob is re-sealed under a random keyring key (the repository no longer publishes anything the master password opens), the passphrase salt stays in the meta, and the device keeps a passphrase-sealed fallback copy at `meta/identity-local.enc` (device-local, never synced). Gaps that remain by design: a device enrolled after the migration has no keyring entry and cannot open the founder identity until the per-device identity transfer ships (tracked follow-up; kit recovery restores the identity from the escrow); the old passphrase-sealed blob remains readable in git history on every vault, because history rewrite is out of scope by doctrine — migration stops publishing a fresh openable blob, it does not scrub the past. Recovery from either state stays the recovery phrase via the escrow.

### T13: Recovery Phrase Exposure
- **Threat**: The BIP-39 24-word recovery phrase is written down, photographed, or observed during vault creation.
- **Control**: The phrase is displayed once during creation and never stored in plaintext. Derived via BIP-39 from 256 bits of CSPRNG entropy. The recovery phrase bypasses all device enrollment and quorum controls. Physical security of the phrase is the user's responsibility. **Mandatory write-down verification** during creation (user must re-enter 4 random words) reduces the risk that the user proceeds without actually writing it down.
- **Residual**: The phrase IS the root of trust. If compromised, full vault access is possible from any device. No mitigating control exists beyond physical protection. With `EnrollmentPolicy::Personal`, the phrase can also be used to enroll new devices (non-destructive). With `Strict`, it only works via destructive `recover_from_phrase`.

### T14: Cover Commit Correlation
- **Threat**: A git remote adversary (compromised host, MITM, or rogue admin) observes commit timestamps, push timing, frequency patterns, and tree diffs to infer active usage hours, edit frequency, file count changes, or silence gaps.
- **Control**: Cover commit delays use CSPRNG-backed timing jitter. Commit content is padded to uniform bucket sizes, so diff sizes are indistinguishable from real commits.
- **Defense Mechanism**: Cover commits are no-op commits (same tree as HEAD) combined with static commit messages (`COMMIT_MESSAGE` in engine.rs), a generic git author (`"Baluard User" <vault@baluard.local>`), encrypted metadata, and timestamp normalization on vault lock. Timing jitter helpers exist (`push_with_jitter`/`pull_with_jitter` in engine.rs) but are NOT wired into the sync cycle — push/pull timing jitter is planned, not active.
- **Scheduling Policy**:
  * **Triggered Cover Commits**: After every real vault operation that triggers a `commit_all()`, a cover commit is scheduled at a uniform random delay (Min: 30 minutes, Max: 4 hours).
  * **Periodic Cover Commits**: A background timer fires cover commits independently of user activity at uniform random intervals of 2–6 hours (no extra ±30 minute offset) if the vault is unlocked.
  * **Push Policy**: Cover commits accumulate locally and push on the next sync push or periodic auto-sync to avoid detectable push correlation patterns.
  * **Interactions**:
    * *Real commit*: Schedule cover commit at T+random(30m, 4h).
    * *Timer fires*: Create no-op commit if vault is unlocked.
    * *Push*: Push all local commits (real + cover) on the next sync push.
    * *Lock*: Cancel pending cover commit timers.
    * *Unlock*: Start periodic cover timer.
- **Residual**: High-frequency push patterns may still leak usage timing. Mitigation is probabilistic, not deterministic.

### T15: Concurrent Multi-Vault Key Material (Phase 6)
- **Threat**: When a user keeps two or more vaults unlocked simultaneously (the Phase 6 keep-unlocked / switch-pointer model), up to N Root Keys and their derived Item/Space Group Keys are resident in daemon memory at once for as long as each vault is within its own auto-lock window. This widens the blast radius of any single memory-exposure event (actor E: `kill -9`, OOM, core dump, memory-scraping malware) from one vault to all currently-unlocked vaults.
- **Control**:
  * **Per-vault auto-lock bounds the exposure window.** Each vault independently zeroizes its key material on its own `auto_lock_minutes` idle timer. The user controls residency per vault via settings; nothing raises the default timer for multi-vault setups.
  * **All existing key-protection controls still apply, unchanged.** Every Root/Item Key remains `mlock`'d immediately on creation and zeroized on drop (T6); the daemon socket is `0600` with peer-credential UID checks and a **per-vault** 256-bit session token (R7-2), so a same-UID process cannot read a vault's data without that vault's token.
  * **Switching never touches key material.** `vaults.switch` flips only the `active` pointer; it performs no zeroization and no token rotation, so it cannot widen or reset any vault's residency. Key material leaves memory only via per-vault auto-lock, explicit `lock`/`vaults.close`, or daemon shutdown.
  * **Explicit unload.** `vaults.close` removes one vault from the in-memory map and zeroizes its keys (via Arc-drain, in-flight handlers finish and zeroize on last drop) without disturbing other open vaults, letting a user reduce exposure on demand.
  * **Lock-all on unattended/device events.** Desktop window blur (debounced) sends `vaults.on_app_blur`, which locks every open vault whose timeout policy is `Immediately` and skips vaults with a live agent grant or a pending approval prompt; the default `Minutes(15)` and `OnAppExit` policies do not lock on blur. OS suspend and screen-lock hooks are not wired yet (the per-platform hooks are a follow-up); the idle timer covers those cases today. App quit locks all as well.
  * **Aggregate `mlock` budget monitoring.** Each unlocked vault mlocks its Root Key (64 B) and SGK (32 B); Item Keys (32 B each) are derived per operation and dropped after. With N vaults the total mlocked footprint scales with N and can approach `RLIMIT_MEMLOCK` on low-default systems (older Linux defaults are 64 KB). The daemon logs the aggregate baseline and the soft `RLIMIT_MEMLOCK` at unlock time and warns when the baseline is within 2x of the limit; per-key `mlock` failure remains best-effort and silent per T6.
- **Residual**: For the window a vault sits idle-but-unlocked, its keys are exposed to the same memory-interception vectors as a single-vault setup (T6/E). Multi-vault increases the *amount* of simultaneously-exposed material, not the strength of protection per key. The per-vault timeout setting is the user's legibility and control surface. See [ADR 0088](https://github.com/baluard-org/pylos/blob/main/decisions/ADR0088-git-providers-multi-vault.md) Phase 6.

### T16: Mobile Autofill Process Isolation & Intent Spoofing
- **Threat**: Untrusted Android apps intercept filled credentials, spoof save-login prompts via exported activities, or trigger OOM denial of service. Malicious apps could also craft custom URL schemes (`androidapp://`) to harvest web credentials.
- **Control**:
  * **Memory-capped process isolation**: `BaluardAutofillService` runs in a dedicated `:autofill` process. Unlocking executes `unlock_with_kek` using the Keystore-held biometric KEK, skipping the 64-256 MB Argon2id master KDF to prevent low-memory termination.
  * **One-time save handoff token**: when saving new credentials, `onSaveRequest` generates a random single-use token (`AutofillSaveToken`) in app sandbox storage before launching `MainActivity`. Callers without the token cannot inject prefilled entries into the create form.
  * **Scheme isolation**: `UriMatchStrategy::matches` strictly separates `androidapp://` URIs from web schemes (`https://`). An app cannot harvest credentials for a web domain by declaring an identical package name.
  * **App-to-web phishing protection**: Web credentials never auto-fill into native apps. When `suggest_app_logins` is enabled, package-derived candidate domains are validated against public suffixes and shown only as suggestions alongside an explicit trust confirmation. User decisions are bound per `(package, domain)` pair; package-name lookalikes (`com.mybank.evil`) cannot inherit trust from another app.
  * **Accessibility fill bounds**: the quick-settings tile accessibility service operates strictly on user demand (no background overlay, no continuous screen monitoring), copies TOTP to clipboard instead of typing, and caps retries to 3 attempts per selection.

### T17: Browser-Stored Tether Signing Credential (ADR 0114, Accepted)
- **Threat**: For phone-tethered sessions (ADR 0114), the extension stores a signing credential for tether sessions in browser storage. The design intent is a non-extractable WebCrypto key (Ed25519 signing key; P-256 ECDSA fallback on Chrome < 137; the browser holds no Noise static — per-session X25519 ephemerals live inside the tether wasm module, per the 2026-11-20 design review). As implemented, the credential is a raw 32-byte Ed25519 seed held base64 in `chrome.storage.local` (`tetherIdentitySeed`) and imported into the wasm module per session, not yet a non-extractable WebCrypto key; the practical difference is that an extension-context compromise can export the seed and drive tether sessions from anywhere until the phone revokes, where a non-extractable key would force the attacker to keep driving the extension origin. This is the one deliberate deviation from the brokered-capabilities model above: a remote-capable credential held in the browser, valid until the phone revokes the pairing, authenticating to the tether relay with no per-session daemon involvement. It is NOT device-bound: browser storage persists inside the browser profile directory, so any profile copy (malware with file read, unencrypted backup, disk image) clones a working credential, and in-origin script can use the key as a signing oracle for the lifetime of the profile.
- **Control**: The credential is generated at pairing from 32 random bytes and pinned during the QR ceremony with proof of possession, so a foreign key cannot pair or re-handshake against a phone that pinned a different key. The channel authenticates the extension by this signature (NK: no Noise static in the browser, ADR 0114 decision 3; signature payload spec in ADR 0114 Appendix A item 3); the phone enforces this on every session: msg1 carries a version and unix-ms timestamp with a 30 s skew check and a 60 s seen-ephemeral replay cache, and the phone refuses every application frame until the extension's signed transport frame 1 (nonce echo plus Ed25519 signature over the device-auth context, role, suite and handshake hash) verifies inside a 10 s deadline, with every failure destroying the session. The planned phone-signed first response frame (role 0x02) is deferred until the phone persists its per-pairing identity across process restarts. The request channel enforces per-action phone consent (decision 5b): every application frame other than ping is parsed as a strict-CBOR request envelope and answered with a closed status reply by a pairing-level gate (single-use request ids, 3 pending slots, an action-class table covering the whole bridge allowlist). Secret-yielding requests (`vault.get`, `cipher.totp_code`) require one-tap phone approval (with optional 30 min / 10 min idle / 20-read origin-bound site grants, wiped on lock/pause/revoke/close, and a 120 s fill bundle from `vault.get` to `cipher.totp_code`), `PASSKEY` requests require phone-side biometric user verification and are never grantable, and write/unlock classes are refused with `blocked`. Per-pairing persisted counters enforce the 5a distinct-domain match caps and the combined secret-yielding read cap of 200 per rolling 24 h with immediate auto-revoke. Pairing revocation from the phone is immediate. `chrome.storage.sync` is banned for pairing material. Upgrading the storage to a non-extractable WebCrypto key with a sign callback into the wasm module is tracked as follow-up hardening.
- **Residual**: A profile-directory copy carries a usable credential until the phone revokes; the phone's cap trip and notification are the detection path. A compromised extension can only lie in the browser UI; the phone consent screen (showing vault-verified entry metadata and marking the browser's origin as a claim) is the source of truth. The residual class is comparable to the accepted browser-compromise threat 2 of ADR 0092, minus desktop-UID adjacency (the credential cannot mint desktop session tokens) and plus network reach (the desktop-daemon pairing secret never left the machine). Users who cannot accept it keep the default desktop-daemon path, which stores no credential in the browser.

## 2. Platform Trust Boundaries

```
+-------------------------------------------------------------+
| TRUSTED BOUNDARY (Rust Daemon, zeroize memory, mlock)       |
|                                                             |
|  +----------------------+  +-----------------------------+  |
|  | Root Key / SGK /     |  | Device Private Key          |  |
|  | Item Keys            |  | (sealed file on disk,       |  |
|  | (zeroize + mlock)    |  |  zeroize on load)           |  |
|  +----------------------+  +-----------------------------+  |
+------------------------------+------------------------------+
                               |
              +----------------+----------------+
              |                                 |
    SEMI-TRUSTED boundary            SEMI-TRUSTED boundary
    (OS Keyring / Keychain)          (Protobuf IPC Gateway)
    - Biometric: MP stored here      - Unix Socket 0600
    - OAuth PAT stored here          - Session token gated
    - Keyring = OS security          - SO_PEERCRED / getpeereid
              |                                 |
              |       Unified IPC Protobuf      |
              |       v (Unix Socket 0600)       |
+-------------------------------------------------------------+
| SEMI-TRUSTED (Tauri v2 SolidJS Webview, CLI, KMP UI)       |
|                                                             |
|  - No cryptographic logic or direct vault keys in UI        |
|  - Communicates strictly via HandleRequest(action, payload) |
|  - TOTP codes, not secrets. Attachments streamed, not cached|
+------------------------------+------------------------------+
                               | Network / Git Synchronization
                               v
+-------------------------------------------------------------+
| UNTRUSTED (Git Provider Host, Host OS Filesystem)           |
|                                                             |
|  - entries/*.enc (Uniformly padded, UUID hashed)            |
|  - index.enc (Encrypted fast-lookup index)                  |
|  - meta/device_activity.json (Plaintext, UUIDs only)        |
|  - meta/devices.json (Plaintext, public keys + names)       |
+-------------------------------------------------------------+
```

### Browser extension bridge (untrusted)

The browser extension is untrusted like every client. It holds a scoped bridge token whose `BRIDGE_ALLOWED_ACTIONS` allowlist (`crates/baluard-core/src/bridge/token.rs`) carries the eleven bridge actions `bridge.match`, `bridge.search`, `vault.get`, `vault.add`, `vault.update` (field-gated), `cipher.totp_code`, `generator.history_add`, `generator.history_clear`, `bridge.config`, `bridge.request_unlock`, and `sync.autosync_status`, plus the six passkey actions `passkey.list`, `passkey.provider_register`, `passkey.provider_assert`, `passkey.store_registered`, `passkey.consume_assertion`, and `passkey.verify`; the desktop two-phase `finish_register` and `finish_assert` routes stay off it. The `passkey.list` projection carries names, usernames, rp ids, favorite flags, `has_password`, counters, a `private_key_missing` marker, and the cipher id; key bytes never cross IPC. Signing and counter persistence stay in the daemon behind the ceremony id. A compromised extension can list paired-vault passkey metadata, mutate its field-gated slice of cipher data, and complete sign-ins; that capability is inherent to browser passkeys and is bounded by the `enablePasskeys` setting (default ON for 1Password/Bitwarden parity and existing-install continuity, ADR 0095; new installs can turn it off in extension settings, and installs made before the default flip keep their stored value), explicit pairing, and daemon-side origin validation.

`bridge.search` (popup-wide entry search) widens the extension's read surface in one deliberate, bounded way: the metadata projection (id, name, cipher type, favorite, username, vault attribution, server-capped at 20 rows) now spans every unlocked merge-eligible vault instead of only origin-matching entries, so a compromised extension learns entry names and usernames across vaults without needing a matching page. It cannot turn that into secret access on its own: `vault.get`/`cipher.totp_code` for a NON-active vault still require the page URL origin binding, with one exception — a read with no page URL (the user-picked path, identical to URI-less entries) is honored for a foreign vault only when the cipher id was surfaced by that pairing's most recent search window (`BridgeTokenEntry.search_hits`, replaced wholesale by each search, capped at `BRIDGE_SEARCH_HIT_MEMORY`). A blind UUID guess therefore still fails; the residual risk is that a compromised extension can steer the user to pick any listed entry and then read it — the same trust decision as the user picking a URI-less entry, made visible in the daemon log by the no-URL read path.

---

## 3. Residual Risks

1. **Host OS Root Compromise**: If malware obtains root-level keylogger or debugger capabilities, it can intercept user input (Master Password) or compromise the OS Keyring. No defense within application scope.
2. **Metadata Pattern Inference**: High-frequency Git pushes reveal active usage periods. Mitigated through optional cover commits with CSPRNG jitter (T14). Probabilistic, not deterministic.
3. **Lost Device Quorum Override**: Single-device emergency force-evict relies on the user proving possession of both the Master Password (KEK) and the remaining hardware token. If both are compromised, the vault is fully taken over.
4. **Revoked Device Stale Snapshot**: A revoked device retains a readable copy of the vault at the epoch of revocation. Root key rotation ensures the copy becomes stale, but historical data remains readable. Fundamental to serverless model.
5. **Git Credentials Out-of-Band**: Revoking vault access does NOT revoke git push access. User must manually rotate deploy keys/PATs on GitHub/GitLab. Fleet dashboard shows persistent warning, but no automated enforcement.
6. **Recovery Phrase is Root of Trust**: If the BIP-39 phrase is compromised, full vault access is possible from any device, bypassing all device enrollment and quorum controls. No mitigating control beyond physical protection.
7. **Plaintext Metadata Files**: `meta/devices.json` (public keys) and `meta/device_activity.json` (UUIDs, timestamps) are plaintext in the git repo. Acceptable for single-user private repos, but leaks sync patterns to anyone with repo read access, and enables cross-vault correlation when one provider account hosts several vaults (audit C5). Device display names no longer leak: since the C5 code fix they live encrypted in `meta/settings.enc` (device UUID → name map) and are stripped from the git-tracked registry on every unlock (fold-and-strip migration; names may briefly persist in devices.json between a pre-unlock enrollment and the first unlock). Residual: UUIDs, timestamps, and key material hashes remain visible.
8. **Keywrap Cleanup After Revocation (Mitigated)**: `revoke_device_and_rekey` removes the revoked device's `meta/keywrap/<device>.json` file during root-key rotation; the recovery phrase remains the fallback if all device wraps are lost.
9. **Mobile TLS Trust (Android)**: provider API traffic uses the platform TLS stack and the OS trust store, outside the app's network security config; no certificate pinning. Decision: accept OS trust store, skip pinning (rotation outages hurt availability for marginal gain against a device-compromise adversary that already wins otherwise; audit M9).
10. **RSA verification and signing surfaces**: vault confidentiality and integrity carry no RSA; the algorithm appears only in FIDO attestation-certificate verification (Yubico chains are RSA PKCS#1 v1.5), the SSH agent's support for a user's own RSA keys, and the release signing key (Google mandates RSA for Play app signing, so F-Droid APKs and the Play key-copy path carry its RSA signature, while Play's hybrid RSA-4096 + ML-DSA-65 covers new apps on Android 16+). A demonstrated break of RSA (none exists as of 2026-11) would enable forged hardware attestations (a weaker genuine-key signal, not an auth bypass: login still requires the token's own P-256 key), forged RSA SSH client keys, and forged app updates. Accepted until evidence exists; the migration path is ECDSA P-256 for the signing key (APK signature scheme v3 supports ECDSA, not Ed25519) and Ed25519-only SSH keys.
11. **Post-quantum posture (ADR 0117, shipped through Waves PQ-0..PQ-5)**: at-rest key establishment is the X25519MLKEM768 hybrid with suite gates, a signed min-client floor, and a sticky local ratchet against downgrades; commit signatures gain an ML-DSA-65 second header under a roster-derived AND policy with a 90-day Ed25519-only grace window; the updater anchor carries a detached ML-DSA-87 sidecar; the SSH agent serves imported ssh-mldsa44-ed25519 keys; desktop transit negotiates X25519MLKEM768 via aws-lc-rs. Residual: classic wraps already in git history stay exposed to harvest-now-decrypt-later until their vault runs a PQ epoch rotation (rotation removes future risk, it does not scrub history); Ed25519-only TOFU anchors persist until devices re-attest with PQ keys; ml-dsa/ml-kem 0.1.x crates are unaudited, so the hybrid covers algorithmic breaks, not implementation bugs; passkeys remain P-256 at the FIDO ecosystem's pace; hardware-sealed devices stay classical pending platform ML-KEM support. Full detail: `docs/security/post-quantum-readiness.md`.
12. **Mobile hybrid-seed storage**: Android has no hardware-backed ML-KEM, so the device's hybrid (X-Wing) seed and the ML-DSA signing seed live only in the software-sealed `meta/device-privkey.json` envelope (or the injected keystore's per-device record on mobile), sealed under the same KEK-derived devkey seal as the classical keys. This matches the classical trust level: an attacker who can read the sealed file can already read the classical keys, so the hybrid seed gains no new software exposure; on-device hardware protection for PQ keys waits on platform keystore support (ADR 0117 PQ-5).

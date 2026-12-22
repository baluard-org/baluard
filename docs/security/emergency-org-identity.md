# Emergency, org, and identity: how recovery layers fit together

Status: design record + shipped-kit reference, updated 2026-12-22 to match the tree. Covers Legacy Contact (the trusted-contact feature that replaced the deleted time-gated emergency escrow, ADR 0100), the personal identity recovery phrase, and the Space Recovery Kit (power-pack S4-7). Written 2026-09-29 (wave 42).

## 1. The three layers

| Layer | What it protects | Mechanism | Where |
|---|---|---|---|
| Personal identity recovery | One human's vault | 24-word BIP-39 phrase wraps the Root Key (`meta/recovery.json`); recovery resets the device registry and enrolls one fresh device | `recovery.rs` + `device_manager.rs::recover_from_phrase` |
| Legacy Contact | Delegated read-only access after owner silence | Owner arms a kit letter plus four-word passphrase; the contact opens the kit after the silence window, verified against owner-signed heartbeats; the kit carries a Root Key layer sealed under an escrow key that lives only in the kit; deny/replace rotates the Root Key | `legacy.rs` core + runtime, `meta/legacy/<kit_id>.json`, `meta/legacy.enc`; desktop owner/contact UI, daemon `legacy.*` routes, CLI `legacy` verbs; mobile deferred |
| Space Recovery Kit | A Space whose every admin device is lost | 24-word BIP-39 phrase wraps the Space's Root Key in `meta/recovery-kit.json` (git-tracked, syncs with the repo) | `vault/recovery_kit.rs` (shipped 2026-09-29) |

The registry-reset rule matters: the personal flow resets the device
registry because one human's vault has no peers. A Space kit recovery
MUST NOT do that — the roster is what every peer verifies signatures
against, and wiping it would orphan the whole Space.

## 2. What recovery means in a Space

A kit-recovered device joins as a **fresh member row**, never the
personal vault's registry reset. The shipped ceremony is phrase-only
(`recover_device_with_kit` in `vault/space_access.rs`):

1. Install Baluard fresh and clone the Space's git remote. The clone
   needs no keys — git transport is public to anyone with repo access.
2. Run recovery with the phrase: the kit wrap (format 2, `root_check`
   sealed) unwraps the Root Key and the result verifies against the root
   canary (`meta/rk-canary.enc`).
3. Enroll a fresh device whose keywrap carries that Root Key. The new
   member row is Owner when no live admin survives (or the recoverer is
   the only live row, in which case the founder is tombstoned with the
   reset-successor marker) and Admin beside the surviving guardian
   otherwise. Personal vaults with no member directory refuse.
4. The device signs its first commit with the kit phrase's signer key
   (peers verify it against the kit's verifier key), restores the
   escrowed identity from `meta/identity-escrow.json` when present, and
   unlocks through the normal admin path. Rotate the Root Key after
   recovery so every lost device's keywrap dies.

Old admin devices, if any survive, keep working untouched.

## 3. Who approves recovery in an org

Nobody — that is the point. Approval in band is impossible when every
admin device is gone, so **possession of the phrase is the approval**.
This is ADR 0061's code-is-approval doctrine one level deeper: the phrase is
the only credential left. Two consequences, both deliberate:

- The kit bypasses the quorum gate by design. Quorum exists so living
  admins constrain each other; the kit exists for when no quorum can
  convene. A Space that wants both sets quorum 2 for everyday sensitive
  ops and accepts that the safe overrides everything.
- The only off switch is an admin disabling the kit (removing the
  file). There is no expiry, no request flow, no status machine. A
  removed file and a phrase in a safe are the entire model.

Legacy Contact serves a different scenario (delegated access while the
owner is alive to veto): the kit opens only after the configured silence
window, verified against owner-signed heartbeats, and the owner can deny
or replace it, which rotates the Root Key for future writes.

## 4. Interaction with the Team-shape flip

The kit wraps the Root Key, and the flip never destroys the Root Key —
it only stops distributing it to members (S3-7b). So:

- Pre-flip and post-flip kits are the same artifact; the flip does not
  touch the kit file.
- A post-flip recovery works end to end: the recovered Root Key
  verifies against the canary, and the admin unlock tail opens
  `meta/space.enc` under the Root-Key HKDF to obtain the SMK, so every
  member-visible meta file reads normally.
- Root rotation rewraps the kit in both rotation paths (`rotate_root_key`
  and `revoke_device_and_rekey`), so the phrase in the safe keeps
  working after any rotation. Re-enabling rotates the phrase: the old
  phrase dies the moment the new kit is written.

## 5. Shipped today and the follow-up

Shipped (core, tested; ceremony + routes 2026-09-29):

- `space_recovery_kit_enable` / `_disable` / `_status` (Owner/Admin
  gated, founder equivalence) on `VaultHandle`.
- `rewrap_kit` wired into both rotation paths (P4 failure semantics).
- `recover_root_from_kit` (phrase + vault-id checked unwrap; format 2
  `root_check` seal).
- The recovery ceremony itself: `recover_device_with_kit` (canary
  verified, fresh device enrolled as a new member row per section 2,
  refuses vaults with no member directory).
- Surfaces: daemon routes (`space.kit_enable/_disable/_status`
  token-gated admin; host-level `vault.recover_kit`), the desktop
  Space settings section (enable/disable/status, one-time phrase
  panel), and the CLI disaster path: `baluard vaults recover-kit
  <slug>`.

Shipped (0.8.0): the desktop login screen carries the recovery UI
(`RecoverVaultScreen`, the "Forgot your master password?" path) and mobile
onboarding restores a kit through `recoverKitForPath`. The CLI disaster path
`baluard vaults recover-kit <slug>` remains the natural fresh-machine tool.

## 6. Boundaries and threat model

- Whoever holds the phrase holds the Space, whenever the kit file
  exists. Store the phrase accordingly (physical safe, not a note app).
- Losing both the phrase and every admin device loses the Space. The
  kit is the last key, not a backup service.
- The kit file is plaintext metadata: the only secret inside is a
  ciphertext wrapped to the phrase. Members can read the file locally
  (meta reads are ungoverned) and can decrypt nothing.
- A hostile admin can rewrite the kit, but gains nothing: admins
  already hold the Root Key. The kit only matters when no admin device
  survives.
- Domain separation: `space-recovery-kit` (this kit) vs
  `recovery-keywrap` (personal vault phrase) vs the Legacy Contact kit's
  own `baluard/legacy-layer/v1` layer seal. A phrase for one mechanism
  opens nothing in the others, and the kit's vault-id field stops a
  phrase from opening a different Space's clone.

# 2FA / Second Factor Analysis

**Status**: Threat analysis. The second-factor roadmap this file once carried is superseded by ADR 0097 and ADR 0096; the remaining-work table lives at the bottom
**Last updated**: 2026-12-04
**Reviewers**: Peer review (analysis + synthesis)

---

## Context

Baluard is a serverless, local-first password manager. No backend. No cloud. Vault is encrypted files on disk. Sync via optional git remote.

The question: **What does 2FA mean when there is no server to enforce it?**

---

## Threat Model

| Attacker has | Can they unlock the vault? | What stops them? |
|---|---|---|
| Master password only | No, no vault files | Nothing needed. Files are the second factor. |
| Disk access only | No, no master password | Encryption. Argon2id KDF. |
| Master password + disk access | **Yes** | Nothing. Game over regardless of 2FA. |
| Running session (unattended machine) | Yes, daemon has keys in memory | Auto-lock timer. Screen lock integration. |
| GitHub PAT + remote repo access | No, vault contents are encrypted | End-to-end encryption. Git repo is ciphertext. |
| Master password + GitHub access | No, still no disk access to vault files | Local-only decryption. |

**Key insight**: In a serverless app, there is no remote attack surface for vault unlock. The "second factor" is the physical device holding the encrypted files.

---

## Why TOTP Is Theater Here

TOTP's security model:

```
Traditional (server-based):
  User holds: password + TOTP code (from authenticator app)
  Server holds: password hash + TOTP shared secret
  Attack separation: compromising the password hash ≠ compromising the TOTP secret
  Result: real second factor

Serverless (Baluard):
  User holds: master password + TOTP code
  Vault holds: KEK-derived encryption + TOTP shared secret
  Attack separation: same master password decrypts BOTH the vault AND the TOTP secret
  Result: attacker derives KEK → decrypts TOTP secret → generates valid codes
```

If the TOTP secret is encrypted with the same KEK that protects the vault, the attacker who knows the master password can derive the KEK, decrypt the TOTP secret, and generate valid codes. The second factor collapses into the first.

**Derived TOTP secret** (`HKDF(master_password_hash, device_salt)`) is equally theater: the salt is on disk, the master password is known, so the TOTP secret is derivable.

TOTP only adds real security if the shared secret is stored behind a **different security boundary** than the master password. In a serverless app, that means hardware.

---

## Status: The Hardware Seal Is Shipped (At-Rest, Not 2FA)

The analysis above stood, and ADR 0097 (hardware-backed device key seals) implemented the
conclusion. ADR 0096 added the FIDO2 security-key backend on the same framework. The tier
roadmap that used to live in this file is retired; the sections below record what exists,
what remains, and what was deliberately not built.

### What shipped (ADR 0097 / 0096)

The vault's device key at `meta/device-privkey.json` is sealed under
`baluard-devkey-seal-v2-hw`: an ECDH between the device security chip's non-exportable
private key and a fresh ephemeral key, HKDF-combined with the KEK subkey, AES-256-GCM
envelope. Unlock is AND: master password plus chip. A disk image plus a correct password
guess is no longer sufficient, which closes adversary D's offline brute-force path for
sealed vaults. The master password stays the single user-facing credential; the chip is a
silent second lock on the at-rest seal.

The chips ship on mainstream hardware, so no YubiKey is required: TPM 2.0 through PCP on
Windows, TPM 2.0 through `tss-esapi` on Linux (needs `/dev/tpmrm0` access, absent on many
desktops and VMs), and the FIDO2 backend for users who prefer a physical key (desktop and
Android NFC/USB). A Secure Enclave backend exists on macOS, but release shipping is
pending on-device verification and provisioning profile packaging. Per-use consent (a
biometric gate on every unlock) exists on Secure Enclave only. Machines without a usable
chip simply hide the guard card.

`crates/baluard-core/src/hwkey/` holds the `HardwareKeyStore` trait and all backends. The
chip backends compile under the `hw-seal` feature, which every release recipe now enables;
`BALUARD_DISABLE_HWKEY=1` remains the kill-switch.

### Honest limits (also in the ADR)

The chip guards data at rest, not an open session. Same-user malware can ask the chip
silently on Windows and Linux, where the chosen primitives have no per-use gate; only
Secure Enclave ACL consent or a FIDO tap prove user presence. Calling the silent chip key
"2FA" would overclaim: the promise is "the device is part of the lock", not "a person
approved this unlock". Recovery runs through the existing 24-word phrase path, which never
consults hardware; losing the chip routes the device through phrase rescue like any new
device. The test `phrase_rescue_after_simulated_hardware_death` pins this contract.

### What remains open

| Work | Effort | Status |
|---|---|---|
| Enable `hw-seal` in build recipes so shipped builds install chip backends | Days | Done (release recipes + deb/rpm/aur deps) |
| Binding-gone detection ("sealed file present, chip binding gone") routed to phrase rescue | Days | Done (typed error + login-screen routing + phrase ack gate) |
| Windows PCP real-hardware acceptance | Weeks | Release build shipped (0.16.0); hardware acceptance sign-off pending |
| macOS on-device verification + entitlement | Weeks | Pending (backend exists; not shipped) |
| `swtpm` leg in CI | Days | Pending (local leg done: `just test-hw-swtpm`) |
| OS keychain sync gate (former Tier 3): separate auth for git sync | Days | Planned |
| TOTP for device enrollment (former Tier 4): ephemeral secret, liveness check only | Days | Planned (not implemented) |
| FIDO2-only unlock, no master password (former Tier 5) | Weeks | Orgs era |
| Platform-keystore device key seal (Android Keystore, iOS Secure Enclave) | Weeks | Post-1.0 (mobile identity sealing on the platform keystore shipped in 0.21.0; this row is the device key seal) |

### Why TOTP for vault unlock stays rejected

Everything in "Why TOTP Is Theater Here" still holds. A TOTP secret stored in the vault,
or derived from the master password plus a disk salt, collapses into the first factor. The
one legitimate TOTP use is device-enrollment confirmation: an ephemeral secret, a QR scan,
a 6-digit code that dies in 60 seconds, proving both devices are physically present. That
is a liveness check, not a second factor, and it is not a persistent vault credential.

---

## Open Questions

1. **Signing identity stability on macOS**: does the daemon's stable signing identity
   survive local install rebuilds without stranding Secure Enclave references? (ADR 0097
   open question; blocks on-device verification.)

2. **`tss-esapi` packaging**: build dependencies and minimum Rust version on Fedora 43
   and Ubuntu 26.04, and runtime `libtss2` availability across deb/rpm targets.

3. **Org/team vaults**: different threat model (multiple users, not just multiple
   devices). Deferred to org feature design.

---

## Cross-References

- [ADR 0097 hardware-backed device key seals](https://github.com/baluard-org/pylos/blob/main/decisions/ADR0097-hardware-backed-keys.md), the seal design and phase status
- [ADR 0096 YubiKey seal](https://github.com/baluard-org/pylos/blob/main/decisions/ADR0096-yubikey-seal.md), the FIDO2 backend
- [the ADR index](https://github.com/baluard-org/pylos/blob/main/references/adr-index.md), device lifecycle, enrollment, epoch rotation (ADR 0101)
- [threat-model.md](threat-model.md), formal threat model
- [software-architecture.md](https://github.com/baluard-org/pylos/blob/main/references/software-architecture.md), key hierarchy, derivation, and cryptographic ceremonies

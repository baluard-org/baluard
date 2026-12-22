# Post-Quantum Readiness Assessment

**Status:** Implemented through ADR 0117 (Waves PQ-0 through PQ-5 landed December 2026); this document replaces the 2026-06-17 gap assessment, which described the pre-PQ tree. Historical framing kept where still true.
**Trigger:** Cloudflare and Google post-quantum roadmap announcements (2026); the December 2026 ONCD/NSA/CISA joint statement on AI-disclosed cryptanalytic advances; EO 14412.
**Scope:** Baluard's local cryptographic stack and the sync payloads it writes. Live transport to git providers is shared with the providers (see Transit).
**Plan of record:** [ADR 0117](https://github.com/baluard-org/pylos/blob/main/decisions/ADR0117-post-quantum-transition.md).

## Summary

Baluard's at-rest confidentiality is now post-quantum for freshly wrapped material: every per-device Root-Key wrap, member wrap, kit, escrow, and outbox seal can use the X25519MLKEM768 (X-Wing) hybrid, devices mint hybrid keys on unlock, and a PQ epoch rotation re-wraps the vault and stamps a signed minimum-client floor so classical wraps in git history stop protecting anything new. Signatures are versioned and dual-capable: roster records carry algorithm bytes, commits carry a second ML-DSA header old binaries ignore, the AND policy raises requirements from the roster, and the updater anchor carries a detached ML-DSA-87 sidecar. Ed25519 remains the workhorse signature while ml-dsa 0.1.x is unaudited, exactly as the ADR orders.

The residual gaps are deliberate and documented: classic wraps already written to git history stay exposed to harvest-now-decrypt-later (rotation is the remediation for future wraps, not a scrub of the past), Ed25519 commit signatures remain forgeable by a CRQC until devices publish PQ signing keys and the AND policy engages, and passkeys stay P-256 at the FIDO ecosystem's pace. The December 2026 joint statement assesses the underlying risk as present-but-not-immediate, which matches the staged rollout.

## What is PQ now (shipped, with anchors)

| Surface | Construction | Wave |
|---|---|---|
| Per-device Root-Key wraps | X25519MLKEM768 hybrid HPKE (`crypto/hpke_wrap.rs`, suite 0x0002, recipient key SHA-256-bound into the HPKE info; suite pinned by KAT) | PQ-1 |
| Member/kit/escrow/outbox/packages seals | Same hybrid via `wrap_for_recipient`/`unwrap_for_recipient`; never a classic fallback on `Some(Hybrid)` | PQ-1 |
| Device and member records | Optional hybrid public keys published in signed roster records; unknown-field preservation keeps future keys intact | PQ-0/PQ-1 |
| Epoch rotation | `pq-rotate` re-encrypts everything under a new epoch, revokes excluded devices after a green rotation, stamps `meta/min-client-version.json` (Ed25519-signed, semver-gated) | PQ-0/PQ-1 |
| Downgrade resistance | Suite gates fail closed on unknown suites; sticky local ratchet (`meta/pq-ratchet.json`, gitignored) never lets a client accept less than it has seen; roster delta rules refuse stripping a published key | PQ-0/PQ-1 |
| Commit signatures | Second `baluard-pqsig` git header (ML-DSA-65 over `[algo] ++ unsigned content`), AND policy derived from the roster entry, 90-day Ed25519-only grace then automatic sticky floor | PQ-2 |
| Roster/enrollment records | Algorithm byte plus optional ML-DSA-65 verifying key inside the signed bytes | PQ-2 |
| Updater anchor | Detached ML-DSA-87 sidecar over SHA256SUMS (`updater-pq.pub` committed; seed is a release-machine secret); CLI and portable updaters verify when present, require it from generation 1 | PQ-2 |
| Desktop transit TLS | rustls + aws-lc-rs with `prefer-post-quantum`; hermetic loopback handshake test proves X25519MLKEM768, live probes confirm GitHub and GitLab serve it (`desktop/src-tauri/tests/pq3_tls.rs`) | PQ-3 |
| SSH agent | Imported OpenSSH 10.6 hybrid `ssh-mldsa44-ed25519` keys list and sign (composite draft-ietf-lamps-pq-composite-sigs-18; hand-decoded container because the ssh-key crate has no ML-DSA) | PQ-4 |
| Forward-compat | Pre-PQ (vault-format v3) binaries refuse hybrid wraps, oversized markers, and newer clients with an update-needed error, never a confusing KEM-length failure | PQ-0 |

## Deliberate residual gaps

- **Harvested classic wraps in git history.** The remote carries every HPKE wrap ever committed. PQ-1's epoch rotation re-keys the vault, which removes future risk; it cannot retro-scrub history. The ADR says this plainly: rotation is the remediation, not a scrub.
- **Ed25519-only signing until keys publish.** Genesis, enrollment, and any device that has not published an ML-DSA key remain Ed25519-only, and the TOFU trust anchors (first transfer, recovery phrase) stay Ed25519 until re-attestation. The 90-day window and sticky floor raise the bar per device once keys land.
- **ml-dsa maturity.** RustCrypto `ml-dsa` 0.1.2 and the `ml-kem` inside the hpke crate's X-Wing are unaudited. The hybrid construction covers algorithmic breaks, not implementation bugs; maturity gates live in the ADR.
- **Passkeys.** Ceremony credentials are ES256 (P-256); imported credentials may be Ed25519. PQ WebAuthn is a FIDO/W3C ecosystem decision Baluard tracks rather than leads.
- **SLH-DSA fallback.** Named in the ADR for the anchor, but the crate has no stable release; ML-DSA-87 fills the role until one exists.

## Transit

- Desktop application HTTP (favicon fetch, provider OAuth, portable updater): rustls with aws-lc-rs, `prefer-post-quantum` on — negotiates X25519MLKEM768 with PQ-capable peers (proven by test).
- CLI updater, git2 HTTPS, provider traffic outside the desktop: OpenSSL 3.5, whose TLS 1.3 defaults include X25519MLKEM768.
- Git over SSH: inherits OpenSSH 10 defaults (`mlkem768x25519-sha256` KEX).
- iroh P2P: rides upstream; the iroh upgrade carrying PQ TLS clears the tracked pins together.
- Device pairing: no Noise handshake exists (verified 2026-12-03); device enrollment is the signed payload with TOFU at first transfer. The separate phone-tethered browser channel (ADR 0114) does use Noise (`Noise_XN_25519_ChaChaPoly_BLAKE2s` ceremony, `Noise_NK_25519_ChaChaPoly_BLAKE2s` session, via snow); that channel is classical X25519 + ChaCha20-Poly1305 today and is not PQ-protected.

## Size and schema impact (measured, not projected)

- Hybrid public key: 1216 bytes (2432 hex); hybrid encapsulated key: 1120 bytes; ML-DSA-65: 1952-byte key, 3309-byte signature; ML-DSA-87: 2592-byte key, 4627-byte signature. The dual-signature commit header adds roughly 4.4 KB of base64 to commits from PQ-published devices.
- Wire sizes are covered by the PQ-5 record-size tests: kit files with a hybrid recipient stay far under the 64 KiB kit cap, and a fully PQ-loaded enrollment payload stays far under the 64 KiB record caps at the NMH/IPC edges.
- Git history grows: one re-encryption-shaped commit per epoch rotation (same shape as `revoke_device_and_rekey`), plus ~4.4 KB per dual-signed commit. External git signature tooling never sees the PQ header — verification is Baluard-internal, as planned.
- The signing seed on disk is 32 bytes (the FIPS 204 seed), sealed the same way as the classical keys; only the expanded key is derived transiently.

## Inherited risks (out of Baluard's control)

- **Git sync transport.** The TLS leg to GitHub, GitLab, and Codeberg is the provider's; both GitHub and GitLab serve X25519MLKEM768 today (live-probed).
- **OS keyring / DPAPI / libsecret**, **provider OAuth/PAT issuance** — unchanged from the prior assessment.
- **Hardware keystores.** TPM/Secure Enclave backends cannot hold ML-KEM keys; hardware-sealed devices stay classical for sealing and signing pending platform support (documented in the ADR, surfaced through the rotation report).

## Local surfaces that are NOT a PQ risk

Unchanged from the prior assessment: the plaintext token-gated IPC socket runs no asymmetric primitive; HMAC TOTP is symmetric (SHA-1 default stays borderline-post-Grover, not a PQ gap); BIP-39 phrase derivation is symmetric — its PQ exposure was the X25519 escrow, which the hybrid seals (PQ-1 wraps the recovery kit and escrow via `wrap_for_recipient`).

## PQ threat table

| Threat (post-Q-Day / classical advance) | Current defense | Residual risk |
|---|---|---|
| Break of X25519 (quantum or classical) | X-Wing hybrid wraps; the ML-KEM half holds independently | Classic wraps already in git history stay exposed until their vault runs a PQ epoch rotation |
| CRQC forges device identity | Ed25519 + optional ML-DSA-65 dual signatures under the roster-derived AND policy | Devices that have not published PQ keys are still Ed25519-only; TOFU anchors until re-attestation |
| CRQC forges git commits / manifest | Dual-signature policy + sticky generation floor + 90-day window + min-client marker | Pre-PQ-0 released binaries cannot check the marker; update-everywhere before pq-upgrade is mandatory |
| CRQC unwinds recovery escrow | Hybrid-wrapped recovery kit; phrase rotation re-wraps under the hybrid | Same history caveat as any classic wrap |
| CRQC forges passkey assertions | ES256 ceremony creds; ecosystem-tracked | Passkey impersonation, upstream-paced |
| Malicious updater | Minisign (Ed25519) + detached ML-DSA-87 sidecar; dual-anchor window before the sidecar becomes required | Generation 0 tolerates a missing sidecar by design |
| Downgrade to classical-only | Suite gates, sticky ratchet, roster delta rules, AND policy with automatic floor raise | Mixed fleets need v0.13.4+ everywhere before the cutover (the update-everywhere warning) |

## Verification status

- PQ-0 (`822c2dab`), PQ-1 (`573b3fcf`), the PQ-1 review round (`754aee38`), PQ-2 (`be560a15`), PQ-3 (`6db9f1ed`), and PQ-4 (`2c9f8a5b`) landed 2026-12-03, each gated by the full hermetic workspace suite, fmt, clippy, and the release-script tests where release tooling changed.
- Interop gates live in `crates/baluard-core/tests/pq1_interop.rs`: a real pre-PQ vault fixture opens on v4; hybrid wraps and unknown suites fail closed; the mixed-fleet rotation cutover runs end to end; and Gate 4 drives the dual-signature publish, the downgrade refusal, and old-binary compatibility through the unchanged Ed25519 path.
- Suite 0x0002 is pinned to a fixed KAT (any output change is a reviewed event, never silent); the ML-DSA KATs pin digests of the primitive outputs.
- The updater sidecar verifier is exercised with locally generated anchor pairs; the committed `updater-pq.pub` stays out of test data.
- PQ-4's claim corrections: the old pass-through premise was disproven at source (the agent signs in-process), and the "Noise pairing surface" from the review round closed as verified-absent (the device-pairing path has none; the later ADR 0114 tether channel is separate).
- PQ-5 record-size checks live in `crates/baluard-core/src/vault/recovery_kit.rs` (kit with hybrid recipient under 64 KiB) and `crates/baluard-core/src/device_manager.rs` (fully PQ-loaded enrollment payload under 64 KiB).

## References

- Plan of record: [ADR 0117](https://github.com/baluard-org/pylos/blob/main/decisions/ADR0117-post-quantum-transition.md)
- Threat model: `docs/security/threat-model.md`
- Forward secrecy model: `docs/security/forward-secrecy-model.md`
- Hybrid HPKE and suites: `crates/baluard-core/src/crypto/hpke_wrap.rs`
- Dual signatures: `crates/baluard-core/src/sync/engine.rs` (`enforce_pq_commit_policy`), `crates/baluard-core/src/crypto/pq_sig.rs`
- Updater anchor: `crates/baluard-cli/src/update.rs`, `updater-pq.pub`
- SSH hybrid serving: `crates/baluard-daemon/src/ssh_agent_keys.rs`
- Interop gates: `crates/baluard-core/tests/pq1_interop.rs`
- Cloudflare: https://blog.cloudflare.com/post-quantum-roadmap/
- Google: https://blog.google/innovation-and-ai/technology/safety-security/cryptography-migration-timeline/
- ONCD/NSA/CISA joint statement (2026-12-02): https://www.nsa.gov/Press-Room/Press-Releases-Statements/Press-Release-View/Article/4662453/

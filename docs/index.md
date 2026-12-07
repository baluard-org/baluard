# Baluard Documentation

> Architecture, security, and development documentation. Implementation history lives in git; the docs below describe the system as it ships. User-facing changes per release are listed in the root [CHANGELOG.md](../CHANGELOG.md).

## Architecture Decision Records

Every design decision has a numbered record in [../pylos/decisions/](../../pylos/decisions/). The numbering follows the design chronology: the original core and platform records, the frontend and sharing series, the larger design records in lineage order, and the domain appendix.

| Range | Content |
|-------|---------|
| 0001-0011 | Core: Rust memory security, padded buckets, key hierarchy, conflict resolution, sync, the protobuf gateway, daemon and mobile tiers, zero-knowledge sharing |
| 0012-0061 | Frontend architecture, quick unlock, browser bridge, conflict panel, Android autofill, item sharing, collections, roles, and mobile surfaces |
| 0062-0084 | Quorum and power-pack records, enrollment proofs, updater and Linux distribution, scoped agent credential access, signing keys and certificates |
| 0085-0100 | The larger design records: sharing, family spaces, power pack, git providers, mobile apps, Android autofill and tile, browser extension, conflict panel, passkeys, YubiKey seal, hardware-backed keys, merged search, encrypted backup, legacy contact |
| 0101-0116 | Domain appendix; the subscription and entitlement series (0102-0104), vault empty and side channels (0105-0109), desktop UI stack, SSH agent, local folder and P2P sync transports, browser tethering, the dependency advisory backlog, and the MCP agent server |
| 0117-0120 | Post-quantum transition (hybrid X25519MLKEM768 keywrap, ML-DSA commit signatures), browser standalone Git mode (`baluard-browser-wasm`), standalone ephemeral access requests, and persistent device enrollment over the side-channel message bus |

See [the ADR index](../../pylos/references/adr-index.md) for the full numbered list.

## Security

| Document | Description |
|----------|-------------|
| [Security White Paper](security/security-white-paper.md) | The public trust document: architecture as security model, key hierarchy, hardware sealing, sync verification, threat residuals, assurance status |
| [Threat Model](security/threat-model.md) | Adversaries, attack surfaces, mitigations (incl. T15 multi-vault key material, T10 biometric) |
| [Cover Commit Policy](security/threat-model.md#t14-cover-commit-correlation) | Timing-noise scheduling rules and rationale |
| [2FA Analysis](security/2fa-analysis.md) | TOTP implementation, RFC 6238/4226 compliance, second-factor analysis (roadmap superseded by ADR 0097) |
| [Forward Secrecy Model](security/forward-secrecy-model.md) | Tradeoff documentation for post-revocation ciphertext (audit finding L8) |
| [Post-Quantum Readiness](security/post-quantum-readiness.md) | Cryptographic assessment and transition roadmap for quantum safety |
| [Legacy Contact](security/legacy-contact.md) | The trusted-contact recovery feature: arming, silence windows, the contact's read-only view, and its honest limits (shipped 2026-10-26) |
| [Emergency Org Identity](security/emergency-org-identity.md) | How the Space Recovery Kit escrows org identity and what recovery restores |

## Architecture & Development

Architecture records, domain entities, plans, quirks, conventions, and developer/release guides live in `../pylos/`.

## Design

| Document | Description |
|----------|-------------|
| [Brand Guidelines](brand/brand-guidelines.md) | Color palette, design tokens, visual identity rules |
| [Design Language Tokens](brand/design-language-tokens.json) | Machine-readable design tokens (single source for the CSS pipeline) |
| [App Icons](brand/app-icons.md) | Regenerate the platform icon set from `assets/baluard-appicon.svg` via the tauri CLI |
| [Store Kits](../assets/store/) | Chrome Web Store and Google Play listing graphics |

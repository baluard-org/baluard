# Baluard Documentation

> Architecture, security, and development documentation. Implementation history lives in git; the docs below describe the system as it ships. User-facing changes per release are listed in the root [CHANGELOG.md](../CHANGELOG.md).

## Architecture Decision Records

Every design decision has a numbered record in the sibling [pylos repository](https://github.com/baluard-org/pylos/tree/main/decisions). The numbering follows the design chronology: the original core and platform records, the frontend and sharing series, the larger design records in lineage order, and the domain appendix. Numbers skip where a record was superseded and deleted.

| Range | Content |
|-------|---------|
| 0001-0011 | Core: Rust memory security, padded buckets, key hierarchy, conflict resolution, sync, the protobuf gateway, daemon and mobile tiers, zero-knowledge sharing |
| 0012-0061 | Frontend architecture, quick unlock, browser bridge, conflict panel, Android autofill, item sharing, collections, roles, and mobile surfaces |
| 0062-0084 | Quorum and power-pack records, enrollment proofs, updater and Linux distribution, scoped agent credential access, signing keys and certificates |
| 0085-0100 | The larger design records: sharing, family spaces, power pack, git providers, mobile apps, Android autofill and tile, browser extension, conflict panel, passkeys, YubiKey seal, hardware-backed keys, merged search, encrypted backup, legacy contact |
| 0101-0120 | Domain appendix; the subscription and entitlement series (0103-0104), vault empty, attachment side channel, and message bus (0105-0109), SSH agent (0110-0111), local folder and P2P sync transports (0112-0113), browser tethering (0114), the dependency advisory backlog (0115), the MCP agent server (0116), post-quantum transition (0117), browser standalone Git mode (`baluard-browser-wasm`, 0118), standalone ephemeral access requests (0119), and persistent device enrollment over the side-channel message bus (0120) |
| 0122-0130 | Supporter gates (0122), per-vault P2P NodeId discovery (0123), rostered-device proofs on regular commits (0124), cipher type conversion (0125), macOS DMG from the Linux release chain (0126), desktop UI stack (0127), Windows portable WebView2 on demand (0128), and mobile sync background policy (0130) |

See [the ADR index](https://github.com/baluard-org/pylos/blob/main/references/adr-index.md) for the full numbered list.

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

Architecture records, domain entities, plans, quirks, conventions, and developer/release guides live in the sibling [pylos repository](https://github.com/baluard-org/pylos).

## Design

| Document | Description |
|----------|-------------|
| [Brand Guidelines](brand/brand-guidelines.md) | Color palette, design tokens, visual identity rules |
| [Design Language Tokens](brand/design-language-tokens.json) | Machine-readable mirror of the CSS tokens in `desktop/src/app.css` |
| [App Icons](brand/app-icons.md) | Regenerate the platform icon set from `assets/baluard-appicon.svg` via the tauri CLI |
| [Store Kits](../assets/store/) | Chrome Web Store and Google Play listing graphics |

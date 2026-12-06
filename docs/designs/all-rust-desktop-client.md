# Design: all-Rust desktop client (desktop/src-rune) for Windows, macOS, Linux

Status: Proposed. Operationalizes the native path in [ADR 0108](../adr/0108-desktop-ui-stack.md) (Accepted 2026-11-14): Tauri v2 + SolidJS stays in production; this plan runs the ADR's spike to its product-level gate and, if it passes, executes the cutover behind gates G0-G5 and kill triggers KT1-KT8. Independent review 2026-12-06 folded in (six blockers and twelve should-fixes applied; every finding zero-trust verified against the tree at c635ec67). Rune issue-tracker sweep and HEAD code pass 2026-12-07 (dev f7c0022) folded in: first-party tray, single-instance, login items, secret clipboard, i18n catalogs, notifications, GPU-loss policy, and kit markdown/sortable/tree cover most shell gaps; no first-party updater or biometry; kit text scale still open upstream.

Owner: Esteban
Scope: desktop, proto, daemon-client extraction, runtime (read-mostly), release scripts, e2e, CI

## Problem

ADR 0108 records why the native path is worth pursuing: V8/JavaScript heap retention defeats zeroization discipline for revealed secrets; three webview drivers (WebKitGTK, WKWebView, WebView2) mean per-driver bugs the project cannot patch; and the WebView2/WebKitGTK runtime dependencies bloat packaging. The framework primitive layer passed instrumented Orca on Linux and one narrated Windows pass; what remains open is the product-level a11y gate (Baluard's own screens and custom widgets), rewrite velocity, and OS integration breadth. This plan turns that spike decision into an executable migration: one all-Rust client per OS, same daemon, same vault, no user-visible breaking change.

## Goal

One all-Rust desktop binary per OS (Windows, macOS, Linux), talking to `baluard-daemon` over the existing socket, with feature parity to the current app, equal-or-better screen-reader support on all three OSes, and in-place upgrades from the installed Tauri desktop that preserve vault data, settings, browser-extension pairing, and the update opt-out. The Rune client becomes the default desktop only when every gate in this plan passes; otherwise Tauri continues and the track ends with no waste beyond the spikes.

## Non-goals

- No strangler migration inside the existing desktop process. WebView and winit/wgpu event loops cannot share one process; the seam is the daemon socket, not the DOM.
- No new business logic in the UI crate. The daemon stays the only vault actor.
- No waterkit or robius-authentication on security paths. Single-maintainer or archived crates do not carry a password manager's unlock path.
- No 1.0 schedule risk. Porting starts after 1.0 ships; pre-1.0 work is confined to items that pay off for CLI and mobile anyway.
- No new security features riding the port (lock-on-suspend is a standing TODO in the shell today; it stays out of scope here).
- No telemetry or crash-reporting introduction. A new data flow in a privacy-first product is its own decision, not part of this port.
- Mobile (KMP) and browser extension are out of scope, but shared-protocol hygiene they benefit from is in scope.

## Ground truth this plan rests on

All read from the tree at c635ec67, 2026-12-06.

- Frontend: `desktop/src`, 191 .js/.jsx/.ts/.tsx files, 52,724 lines; two wordlist data files account for ~16.4k lines and test files for ~10k, leaving roughly 26k lines of product UI. Largest components: SettingsModal.jsx 1,945; SyncTab.jsx 1,519; PeopleTab.jsx 1,301; CipherDetail.jsx 1,126; AddEditCipherForm.jsx 909; VaultView.jsx 834; LoginScreen.jsx 828; VaultContext.jsx 488. Daemon action call sites are spread wider than the big four: PeopleTab 26, SettingsModal 23, SyncTab 21, SpaceTab 15, VaultContext 14, OutboxesTab 10, SwitchUnlockModal 10, CollectionsTab 9.
- IPC choke point: `desktop/src/lib/daemon.js` routes every domain action through one Tauri command `daemon_request` with `slug` routing and per-vault session tokens. The JS `MUTATION_ACTIONS` set (~70 names) is NOT a mirror of the daemon's `COVER_MUTATION_ACTIONS` (bridge_policy.rs:831, ~35 entries) and already drifted (it lacks `vault.pq_rotate_epoch`). Session expiry has three rejection shapes and dispatches `baluard:session-expired`. Orchestration that belongs in the runtime is verified in the UI: SyncTab sequences provider.status, provider.create_repo, vault.setup_sync, and runs sync.pull then sync.push client-side; VaultContext holds cipherLoadGen race guards.
- Tauri shell: lib.rs 2,726 lines, 25 commands total (22 in lib.rs plus updater_check/updater_install/updater_status in updater.rs). Security behavior lives shell-side, not JS-side: `DESKTOP_ALLOWED_ACTIONS` (lib.rs:212, ~221 actions) with a hard `in_path`/`out_path` forbidden-key guard and D2 deny logging; a `SessionStore` (lib.rs:549-677) holding tokens in an in-memory zeroizing map, injected into five actions, with daemon respawn on "Cannot connect"; blur-lock (lib.rs:2464-2546: focus loss, 1.5 s debounce, `vaults.on_app_blur`, `baluard://blur-locked`); graceful-exit teardown on `RunEvent::Exit` (lock vaults, stop daemon); the desktop D2 boundary means the webview is treated as untrusted today.
- Shell modules: daemon_ctl.rs 645 (spawn/health; kills or replaces a daemon whose version differs from the app's expected version), updater.rs 333 (channel pick; the tauri-plugin-updater does download, minisign verify, install and rollback), portable_update.rs 484 (NOT framework-agnostic: imports `tauri::{AppHandle, Emitter}` and emits progress through the app), deep_link.rs 363, tray_linux.rs 249 (pure-Rust ksni: SNI over D-Bus, because tray-icon's only Linux backend is the deprecated libayatana appindicator with Gtk-CRITICALs under Wayland, per the src-tauri Cargo.toml note), window_geometry.rs 168. macOS app menu (About, Check for Updates, Settings Cmd+,, Sync Cmd+R, Edit/Window menus), Dock reopen handler, hide-on-close-to-tray, single-instance window raise, desktop.log file logging, window icon, and close_response (Quit/Hide/Minimize) round out the shell.
- JS services outside the action bus: clipboard auto-clear (default 60 s, value-checked, clipboard.js:17), update.js (updater flow, auto-check opt-out + last-check in localStorage), vaultPrefetch.js. The JS side also calls plugin APIs directly (biometry, autostart, dialog pickers, opener at 5 sites, getVersion) and listens to events (`menu:*`, `deep-link://*`, `updater://progress`, `tray://host-offline`).
- WebView-held state that must survive the switch: localStorage keys `baluard-theme`, `baluard-locale`, the updater auto-check opt-out and last-check time (update.js:39-75), `baluard.trayHint.v1`, the clone-warned set, categories-collapsed. Losing the update opt-out silently re-enables update checks: a privacy regression.
- Existing shared transport: `baluard_core::ipc::IpcStream` (varint framing). Client code is duplicated today: `crates/baluard-cli/src/client.rs` persists tokens to keyring/file with a process-global slug override and runs `check_daemon_ipc_range`, while the desktop keeps zeroizing in-memory tokens and has no IPC-range check. The ADR names the spike target `crates/baluard-desktop-rune` (throwaway); production lives in desktop/src-rune (below).
- desktop/src-tauri is outside the workspace (own Cargo.lock); the root workspace members never list it. The MSRV question is closed as of c635ec67: `rust-version` in root Cargo.toml (1.91) is the single source, `just msrv-check` derives the toolchain from it, and only a stale comment in the justfile still says 1.85. Rune builds with rustc 1.99.1 (ADR 0108), so src-rune carries its own `rust-toolchain.toml` and stays outside msrv-check.
- Supply-chain gates: `just deny` runs `cargo deny check` at the root only; desktop/src-tauri is covered by `cargo audit` alone; deny.toml has `allow-git = []`. A git-pinned Rune dependency therefore needs its own deny.toml in src-rune plus a sources allow entry, not a root-file edit. Repo rule: every advisory ignore cites an ADR. Cargo.lock is untracked on purpose (AGENTS.md), so src-rune's lock needs an explicit tracking exception for diff audits.
- Packaging reality (release.yml + tauri.conf.json): targets are deb, rpm, appimage, dmg, app, nsis (no MSI). The bundler carries three externalBin sidecars (`baluard-daemon`, `baluard`, `baluard-nmh`) plus NMH manifests; deb/rpm install them system-wide for Chrome, Chromium, Edge and Firefox, and the forked installer.nsi/installer-hooks.nsh write the NMH registry keys on Windows. The Windows installer is built locally, not in CI; Windows and macOS legs cross-compile from Linux (cargo-xwin, cargo-zigbuild). Signing is not provisioned: macOS is ad-hoc, Windows and Linux unsigned (release.yml TODO(signing)). macOS ships an aarch64 deliverable. The Windows portable is baluard-portable-launcher plus bundled WebView2. AppImage is the only self-updating Linux format, and a Rune AppImage cannot bundle the Vulkan ICD.
- ADR 0108 thresholds (pre-registered, inherited verbatim by gate G1 below): zero blocking a11y defects; memory canary absent from process memory after lock (canary secret in a real entry, unlock, reveal, lock, `gcore` dump and search, identical dump against the Tauri build as control); rewrite velocity within a fixed multiple of SolidJS; a failed screen-reader pass on either OS ends the Rune path for the cycle. GPU lifecycle must recover (device-lost, suspend/resume, re-focus), not panic. Remaining-untested list from the ADR carries into Spike B: Wayland fractional scaling and mixed-DPI, IME through ibus/fcitx5, NVIDIA proprietary on Linux, VoiceOver (NSAccessibility bridge unexercised), long-run memory with large vaults, clipboard concealment flags per platform. Fallback if the spike fails on velocity or breadth: GPUI-Kit, with its own a11y gate first. Governance asymmetry is standing context: Rune accepts no external PRs.
- Test assets on this machine: release smoke VMs (windows-11, macos-sequoia, ubuntu-24.04 built 2026-11-07 for Orca/a11y testing, fedora-45 for the newest-GNOME edge), e2e suites per client, local git-server fixture.
- Rune HEAD pass (dev f7c0022, 2026-12-07): first-party modules now cover tray (`rune::Tray` with its own SNI implementation, tray/sni.rs, cross-OS), single-instance (`rune::single_instance`, open_url::instance, D-Bus extra interfaces supported), login items (`login_item` module: Windows AppUserModelID, macOS agent plist), a secret clipboard lifecycle (`clipboard/secret.rs`: Pending/Holding/Cleared/Replaced/Failed FSM, per-clipboard Hold records, value-checked holding, clear_now and delay-based clearing, keep_alive), notifications (`rune-notify`: UNUserNotificationCenter + Windows toasts with AppUserModelID), i18n (`rune-i18n`: build-time catalogs from flat JSON, compile-time-checked keys, plural keys), GPU loss (`App::gpu_loss_policy(GpuLossPolicy::Recover | Terminal)` with a host-side latched-wake classifier), focus primitives (`El::on_focus_lost` distinguishing window deactivation from in-window moves, plus `on_focus_gained`), a11y (`El::live_region`, custom actions/VoiceOver rotor, aria-current, an a11y tree dump for tests, vendored patched accesskit forks for Windows headings/landmarks and Linux roles/tables), spellcheck (Linux backend), and kit widgets (markdown, mermaid, math, chart, diff, code_editor, sortable lists with keyboard moves, tree/table with nested rows, combobox, overlays). Still absent upstream: an updater, biometry, and kit components following OS text scale (issue #3626 open; WCAG desktop audit goal issue #111 open). Known open framework bugs: tray submenus and shortcut labels (#3835), Windows menu-bar access keys for custom-titlebar windows (#3877), X11 swapchain-resize perf on Cinnamon (#3577).

## Architecture

### Process model

Unchanged from today: the desktop client is a daemon front-end. src-rune spawns or connects to `baluard-daemon`, authenticates per-vault session tokens, and never touches vault crypto or storage. Lock screen, unlock, enroll, and sync flows stay daemon-owned. The client renders state and forwards intent. The UI polls today (AutoSync 10 s status, vault-switcher 30 s heartbeat, agent-approval poll); the FSM layer rebuilds those timers as-is. A daemon event subscription would retire polling for both clients but is out of scope here; note it so polling is not cemented into flow designs.

### Workspace layout

```
desktop/src-rune/             # own Cargo workspace root, mirrors desktop/src-tauri isolation
  Cargo.toml                  # [workspace] + rune rev pin + copied [patch.crates-io] block
  rust-toolchain.toml         # Rune's required rustc (ADR 0108: built with 1.99.1)
  deny.toml                   # own: sources allow for the Rune pin, own advisory list (ignores cite ADRs)
  crates/
    baluard-ui-kit/           # Baluard's own component vocabulary (below)
    baluard-shell/            # extracted framework-agnostic OS services (below)
    baluard-biometry/         # ~350-line first-party: LocalAuthentication + Windows Hello
    baluard-rune-app/         # the binary: views, FSMs, rune-i18n loading, themes
  themes/baluard/theme.json   # brand tokens compiled to rune-kit Kit
```

Isolation rules: the root workspace members never include desktop/src-rune; the Rune patch block lives only in src-rune/Cargo.toml; netwatch stays the core workspace's only patch; the UI binary must not link `baluard-core` (crypto, git2, iroh, netwatch patch). It consumes the daemon through the extracted transport crate plus baluard-proto types only.

### Daemon client extraction

Build one shared client crate in the core workspace (`crates/`): transport and framing over `baluard_core::ipc::IpcStream` (deduplicating the two varint implementations), a `TokenStore` trait with two implementations (CLI's keyring/file store; the desktop's in-memory zeroizing map), and the request helpers (`request_to`, `request_with_session`, `GatewayResponse`). The desktop client gains the IPC-range gate the CLI already has (`check_daemon_ipc_range`). The CLI consumes the same crate. This satisfies the non-goal above: the client crate carries no crypto.

### Shell crate (baluard-shell)

Copy-then-delete, no Tauri adapters, no retrofit into the shipping 1.x app: daemon spawn/health (daemon_ctl.rs), signed-feed update engine rewritten from scratch (below), window geometry persistence, desktop-prefs store (including the localStorage keys migrated in 1.1-1.4), dialogs (rfd). Tray, single-instance, deep-link, autostart, notifications, and the clipboard with secret handling come from Rune first-party now (see ground truth); baluard-shell adapts them behind traits and owns only what Rune lacks: the updater, the daemon supervisor, and prefs. The current Tauri shell keeps its own code until cutover; the crates are deleted with desktop/src and desktop/src-tauri at retirement.

### Updater (the hard part)

The tauri-plugin-updater owns download, minisign verification (`version:` trusted-comment stamp, `requireSignedVersion=true`, release-protocol), NSIS launch, .app.tar.gz swap, and AppImage swap with rollback. No off-the-shelf Rust crate replaces it and Rune ships no updater at HEAD (tracker sweep 2026-12-07 confirms; opencode-rune hand-rolls one), so this stays the largest shell item. baluard-shell re-implements the engine against the frozen Tauri 1.x contract: same latest.json manifest, same minisign key and comment-stamp versioning, same per-format install behavior (NSIS launch on Windows, .app replacement on macOS, AppImage swap on Linux, deb/rpm via repos, portable via the portable path). portable_update.rs is a reference for the portable flow only; nothing moves as-is. Re-estimated as a from-scratch engine: this is the single largest shell item.

### Tray

Rune first-party: `rune::Tray` implements SNI over D-Bus itself on Linux (no ksni, no libayatana), Win32, and macOS, with `TrayEvent` forwarding. Spike C verifies Baluard's menu needs (Quit/Hide/Minimize, host status) against open gaps #3835 (no submenus or shortcut labels; the Tauri tray menu is flat today, so likely unblocked) and #3836's host-visibility handling. The tray host-offline FSM (`close_response`, `tray_host_online`) carries over unchanged.

### Biometry

First-party `baluard-biometry` (unchanged: no first-party biometry exists in Rune at HEAD and robius-authentication stays archived): macOS LocalAuthentication via objc2 bindings, Windows Hello via the `windows` crate (`KeyCredentialManager`/`UserConsentVerifier`, matching tauri-plugin-biometry's behavior), Linux: absent by design (password + keyring, as today). Biometric unlock gates a locally cached key, never replaces it. Audited line-by-line, tested on both VMs.

### Theming and i18n

Brand tokens compile to a rune-kit `Kit` (`themes/baluard/theme.json`), light and dark, OKLab-derived. i18n targets Rune's first-party `rune-i18n` (build-time catalogs from flat JSON, compile-time-checked keys including plurals), which postdates ADR 0108's rust-i18n decision; the existing JSON bundles (en.json 1,671 lines; index.jsx implements flatten, `{var}`, `_plural`) port to its catalog layout, and the key schema is the parity contract. No retranslation. Spike B verifies rune-i18n covers what the UI needs (plurals, locale-aware date/number formatting) before dropping rust-i18n from the fallback plan; non-Latin glyph fallback for vault data stays a spike item, as does kit following OS text scale (#3626, open upstream: a Baluard-side text-scale override may be needed).

### State machines and the component vocabulary

Multi-step flows (unlock, enroll approval/poll, import, update apply) use `rune::machine` pure `step(&mut State, Event) -> Effects` transitions per the repo FSM standard. The facade strategy is deliberately narrow: baluard-ui-kit owns Baluard's product-level components (SecretField on rune-kit's secure TextInput, ListRow, Modal, FormRow, Toast), not a re-export of rune-kit. Views use Rune types where the builder is the DSL. Churn detection at bump time: `--tree`/`--snap` golden snapshots per surface, diffed in CI.

## Shell parity contract

Every OS capability the UI uses outside `daemon_request`, with its src-rune replacement. This table is the acceptance checklist for Phase 4.

| Current (Tauri side) | src-rune replacement |
|---|---|
| daemon_request + SessionStore (zeroizing tokens, daemon respawn on Cannot connect) | shared client crate + TokenStore::in_memory + respawn logic |
| DESKTOP_ALLOWED_ACTIONS D2 allowlist (221 actions, in_path/out_path forbidden) | retained as defense in depth at the client/daemon boundary; the untrusted-process assumption is re-recorded in the security white paper (in-process Rust changes the threat model) |
| blur-lock (focus loss, 1.5 s debounce, on_app_blur, blur-locked event) | `El::on_focus_lost` (distinguishes window deactivation from in-window focus moves, #2449) + `on_focus_gained` + same debounce FSM; Wayland focus-event reliability stays a G2/G3 measurement |
| RunEvent::Exit teardown (lock vaults, stop daemon) | app-exit hook with identical ordering |
| daemon_status / daemon_version | same client, health probe |
| show_window / exit_app / single-instance window raise | winit window lifecycle + launch forwarding |
| save_recovery_phrase / legacy_read_letter | rfd save dialog + fs, direct Rust |
| clipboard_mark_concealed / clipboard_write_concealed | Rune clipboard `Secret` lifecycle (value-checked Holding, clear_now, delay, keep_alive, per-clipboard Hold) covering the 60 s auto-clear; platform concealment flags verified in Spike B |
| export_save_plain / backup_save_encrypted / backup_import_encrypted | rfd + fs; heavy work off-UI-thread via rune::task; in_path/out_path stays forbidden |
| tray_host_offline / update_tray_icon / close_response | `rune::Tray` (own SNI on Linux, Win32, macOS), host-offline FSM, Quit/Hide/Minimize menu semantics |
| macOS app menu + Dock reopen + hide-on-close | native menu API + app hooks; Windows menu-bar access keys for custom titlebar (#3877) only matter if we ship a custom titlebar: default to the system one |
| set_allow_screenshots | Windows SetWindowDisplayAffinity, macOS NSWindow sharingType, Linux no-op (as today); raw window handle from winit |
| get_desktop_prefs / set_run_in_background / set_close_to_tray / set_start_hidden | baluard-shell prefs (now the single store holding the migrated localStorage keys) + Rune `login_item` for autostart |
| get_render_state / set_compatible_rendering | dropped: WebKitGTK workarounds with no Rune meaning |
| updater_status / updater_check / updater_install | baluard-shell updater engine (frozen contract, from-scratch) |
| notify_agent_request | rune-notify (UNUserNotificationCenter / Windows toast AppUserModelID) + tray badge |
| deep-link + single-instance plugins | Rune first-party: `rune::single_instance` launch forwarding + runtime URL-scheme claim (#636); baluard-shell registers and routes |
| wdio-webdriver smoke plugin | retired; headless Rune tests + per-VM install/launch/unlock/lock check |
| JS plugin API sites (biometry, autostart, dialog pickers, opener, getVersion) | baluard-biometry, `login_item`, rfd, open, env! version |
| JS event listeners (menu:*, deep-link://*, updater://progress, tray://host-offline) | direct in-process callbacks / FSM events |

## UI parity inventory

The port is done when every surface below renders, works, and passes its headless + a11y checks.

- Login/unlock (828), SetupScreen, CreateVaultScreen, RecoveryScreen/RecoverVaultScreen
- VaultSwitcher and SwitchUnlockModal; VaultView (834) list, folders tree, tags, search, sort, trash, archive
- CipherRow/CipherDetail (1,126): TOTP display, secret reveal/mask with conceal + auto-clear copy
- AddEditCipherForm (909): all item types, custom fields, attachments upload
- SettingsModal (1,945): every tab incl. sync, bridge, agents, appearance, language, AboutTab, UpdateBanner, UpdateSettingsRow, IconBackfillSection
- SyncTab (1,519) + ConflictResolutionPanel + history
- PeopleTab (1,301), GroupsTab, CollectionsTab, policies: invite, roles, transfer, claim
- Enrollment: approve/deny requests, AgentApprovalModal, AskAccessModal, StandaloneApprovalsCard, DeviceFleetPanel, BridgeUnlockBanner
- CloneFromProviderScreen (761), import wizards, packages
- SpaceTab (693), contacts, OutboxesTab, LegacyTab/letter flows, McpPairingsSection
- ShareDialog, OpenSharedModal, GeneratorModal, ConfirmModal family, ConsolePanel, StorageCleanupGate (223), VaultDiagnostics, toast system
- Web-platform dependencies, with named replacements where the kit now provides them: markdown rendering with sanitization (marked + DOMPurify → rune-kit markdown module + a sanitization policy for link targets), sortable/reorderable lists (kit sortable: keyboard moves, edge auto-scroll #3123; Reorder #1396), tree/table with nested rows (kit tree/table #3798), mermaid/math if legacy content needs them (kit mermaid/math). Still needing a named replacement: Intl date/number formatting, canvas avatar resize and favicon luminance sampling (image-decode crate), blob downloads, HTML file inputs, Inter and Atkinson Mono (embedded fonts), non-Latin glyph fallback
- ADR 0108 held concerns: high contrast, forced colors, OS font scaling, reduced motion; a panic hook that never prints secret memory

## Phases

Version mapping: 1.0 ships Tauri. 1.1-1.4 = Baluard 1.x Tauri maintenance plus Phase 0a groundwork (prefs migration, channel opt-in command) and the ADR spike. A 1.4-preview channel distributes the Rune build in lockstep (same version line, same bundled daemon version, distinct app identifier). 1.5 = Rune becomes the default desktop if gates G1-G5 all passed. Tauri retires at a fixed version (1.6), shipped as a separate download afterward, not double-packaged.

### Phase 0a: groundwork that pays off regardless (starts now, no Rune involved, ~0.5 em)

Restricted to items with standalone value for CLI/mobile/shipping 1.x; no up-front payload typing (typed payloads happen per screen during the port).

- Move WebView-held settings (theme, locale, updater opt-out + last-check, trayHint, clone-warned, categories-collapsed) into desktop-prefs.json behind Tauri commands; both clients then read one store. Acceptance: no behavioral change in 1.x, keys listed in this doc.
- Ship the updater channel opt-in command in the Tauri client (1.1-1.4 groundwork) so a stable install can later reach the preview feed.
- Kill the MUTATION_ACTIONS drift: add a mutated flag to daemon responses so clients stop maintaining a parallel name list. Acceptance: daemon.js MUTATION_ACTIONS deleted, sync indicator driven by the response flag.
- Extract the shared daemon client crate (transport + TokenStore trait + IPC-range gate; CLI moves onto it). Acceptance: CLI behavior identical, socket tests pass, no baluard-core linkage in the client crate.
- Provision signing: Authenticode certificate and Apple Developer ID (release.yml TODO), or explicitly decide the preview ships ad-hoc and rewrite KT1/KT5 accordingly. This is a procurement item with lead time; it gates Spike C.
- Provision an installed Baluard 1.0 baseline on windows-11 and macos-sequoia VMs (Spike C's upgrade source).

Gate G0 (review, not kill): Esteban signs the parity contracts and the UI inventory in this doc.

### Phase 0b: the ADR spike, extended (timeboxed 2-3 weeks, ~1.5 em, disposable workspace, after 1.0 ships)

Spike B (ADR 0108 product-level gate + OS integration): three hard screens (login with masked SecretField, vault list with virtualized rows, Settings tab with combobox + table + stacked modal + markdown-with-links + drag-reorder), so the hardest widgets gate earliest instead of surfacing at Phase 3. Inherit the ADR thresholds verbatim: zero blocking a11y defects on the three screens across Orca (ubuntu-24.04), NVDA (windows-11), VoiceOver (macos-sequoia); memory canary absent after lock vs Tauri control; rewrite velocity recorded as a ratio against the SolidJS implementation of the same screens; GPU device-lost, suspend/resume, re-focus recovery (GpuLossPolicy::Recover is the framework default; verify it holds); Wayland fractional scaling and mixed-DPI (mostly fixed upstream, re-measured); IME via ibus/fcitx5; NVIDIA proprietary driver (fixes landed upstream, re-measured); CpuPainter on a no-Vulkan VM; clipboard concealment flags; rune-i18n plurals and locale date/number formatting; secure-field undo and cache clearing; panic-hook secret check. Kill triggers KT2, KT3, KT4.

Spike A (build and supply chain): src-rune workspace, rev pin + patch block, own deny.toml, clippy -D warnings, CI artifacts (deb, rpm, AppImage, dmg, app, nsis, portable launcher), cross-compile proof of wgpu/Metal/DX12 legs from Linux, Cargo.lock diff audit procedure. Kill trigger KT1.

Spike C (shell and upgrade handoff; precondition: signing provisioned in Phase 0a and an installed 1.0 on the VMs): rune::Tray menu coverage on all three OSes (Baluard's flat menu vs open gaps #3835/#3877), deep link + single-instance forward via the first-party APIs, baluard-biometry on both VMs, rune-notify; then the critical one: real in-place auto-update from installed Tauri 1.0 to the Rune build on Windows (NSIS), macOS (.app swap), and Linux (AppImage swap + deb), preserving settings (desktop-prefs.json), NMH pairing, and shortcuts. Kill trigger KT5.

Gate G1 (Go/No-Go): all ADR thresholds pass and Spikes A and C pass, or the track ends (fallback per ADR: GPUI-Kit re-open). Record the decision in this ADR's monitoring log.

### Phase 1: skeleton (~1.5 em)

baluard-ui-kit vocabulary components, theme.json light/dark, navigation shell, rune-i18n wiring, daemon connection + session-expiry FSM, blur-lock FSM. Packaging pipelines per OS wired into existing release scripts; signing dry-run per the Phase 0a provisioning outcome. CI: clippy/deny/headless-snap for src-rune. Acceptance: binary launches on all three OSes, connects to the daemon, shows a themed empty shell; artifacts install cleanly.

Gate G2: the shell binary passes a bare install on all three VMs, and blur-lock fires on focus loss under Wayland and X11.

### Phase 2: core surfaces (~3.0 em)

Login/unlock, VaultSwitcher, VaultView, CipherRow/Detail with conceal + TOTP, AddEditCipherForm, GeneratorModal, attachments upload/download, trash/archive, folders/tags, localStorage-migrated prefs surfaced in settings. Headless tests per surface (render trees + AccessKit assertions), ported from JSX test intent. Acceptance: a daily-driver subset (login, browse, create, edit, copy) works against real vaults on the VMs; screen readers complete the login-browse-copy loop.

Gate G3: the 50% milestone review. Recompute total effort; KT8 if the projection exceeds 21 engineer-months.

### Phase 3: full parity (~4.0 em)

SettingsModal (all tabs), SyncTab + conflict resolution, PeopleTab/Groups/Collections/policies, enrollment + agent approval + fleet panel + BridgeUnlockBanner, imports + CloneFromProvider, SpaceTab/contacts/OutboxesTab/LegacyTab/McpPairingsSection, ShareDialog/OpenSharedModal, StorageCleanupGate, VaultDiagnostics, ConsolePanel, i18n completion. This is the densest UI in the product (~9-10k lines) and is priced accordingly. Acceptance: parity checklist fully ticked, zero P1 gaps against the Tauri app.

Gate G4: feature-complete, all parity items green.

### Phase 4: shell services parity (~2.5 em, overlaps Phase 3)

baluard-shell complete per the parity contract, including the from-scratch updater engine and the security rows (blur-lock, exit teardown, D2 boundary note). baluard-biometry shipped on macOS + Windows. NMH/sidecar packaging parity: externalBin sidecars, NMH manifests, deb/rpm system-wide install, NSIS registry keys. Acceptance: the parity contract table is fully green, upgrade matrix passes.

### Phase 5: quality, a11y, performance (~2.0 em)

Full a11y parity matrix per OS per screen (done means the screen reader finishes every flow). Perf budget with measured baselines: cold start, unlock latency, 10k-item scroll, idle RAM tray-minimized (Tauri control measured first in Phase 0a), CpuPainter worst case. Rune --script/--tree golden snapshots green in CI. Acceptance: smoke checks green on windows-11, macos-sequoia, ubuntu-24.04, fedora-45; budgets met on minimum-spec hardware.

Gate G5: release candidate. 1.4-preview ships to volunteers in lockstep with the Tauri 1.4 release.

### Phase 6: beta and cutover (~2.0 em spread)

Preview feedback loop, bug bash, Tauri 1.x under UI feature freeze (bugfix + security only). Cutover at 1.5: Rune is the default desktop; Tauri ships as a separate download until 1.6, then retires (sidecars, manifests, and installer templates deleted with it). Acceptance: crash-free rate and support volume match the Tauri baseline before the default flips.

## Per-OS matrix

| Concern | Linux | macOS | Windows |
|---|---|---|---|
| Packaging | deb, rpm, AppImage (Vulkan ICD limitation: CpuPainter or bundled software fallback inside AppImage), portable tarball; drops libwebkit2gtk, adds libxkbcommon + libwayland | .app + notarized dmg (Developer ID; aarch64 deliverable, universal only if provisioned) | NSIS only (no MSI today); WebView2 dependency disappears |
| Updater | deb/rpm via repos; AppImage swap (only self-updating Linux format) | .app.tar.gz swap, notarization | NSIS relaunch with file-lock handoff |
| Biometry | none (password + keyring, as today) | TouchID via baluard-biometry | Windows Hello via baluard-biometry |
| Tray | rune::Tray first-party SNI (libayatana is deprecated; tray-icon unusable) | rune::Tray (native menu) | rune::Tray (Win32; access keys gap #3877 if custom titlebar) |
| Deep link / single instance | scheme via .desktop + launch forwarding | Info.plist schemes + AppleEvent cold start | registry scheme + mutex forwarding |
| A11y | AT-SPI via AccessKit (Orca; ubuntu VM bench) | AX via AccessKit (VoiceOver; NSAccessibility bridge unexercised: spike item) | UIA via AccessKit (NVDA, Narrator) |
| Clipboard | Rune clipboard (native Wayland/X11 incl. primary selection) + Secret lifecycle auto-clear | rune clipboard (NSPasteboard) + Secret lifecycle; ConcealedType verified in Spike B | rune clipboard (Win32) + Secret lifecycle; history/sync exclusion verified in Spike B |
| Render | CpuPainter without Vulkan; X11 feature kept; NVIDIA proprietary is a spike item | Metal-backed wgpu | DX12-backed wgpu (cargo-xwin cross-compile proof in Spike A) |
| VM bench | ubuntu-24.04, fedora-45 | macos-sequoia | windows-11 |

## Supply chain and CI

- Pin exact 40-char Rune revs, never branches. Every bump: copy the patch block at the same rev, run check_rune_pins.py, audit the src-rune/Cargo.lock diff (explicit tracking exception; the repo keeps locks untracked), monthly cadence, emergency branch only for release blockers. The patched-fork set grew beyond winit/wgpu/naga/parley: Rune now also vendors patched accesskit_windows (headings and landmarks), accesskit_atspi_common, accesskit_unix (table roles), accesskit_macos, sctk-adwaita, and tiny-skia-path, each maintained by Rune's own vendor scripts.
- src-rune gets its own deny.toml: sources allow for the Rune git origin and its patched forks, own advisory ignore list (each ignore cites an ADR, per repo rule). The root just deny stays root-scoped; a `just deny-rune` recipe covers src-rune.
- Keep a Baluard mirror of the Rune tree; upstream force-push or removal must not brick a release.
- Governance risk, standing: Rune accepts no external PRs (ADR peer-review finding). Security patches to wgpu, winit, or AccessKit arrive only through Anomaly bumps; a Baluard fix is a private fork by default. Budget one contingency line for carrying a diverging patch, and track upstream fix latency in the monitoring log.
- CI adds: src-rune clippy/deny/headless-snap golden-diff job; artifact builds per OS join release.yml behind the same cross-compile legs proven in Spike A.

## Testing strategy

- Tier 1 headless (per commit): rune headless + fixed clock, render-tree and AccessKit node assertions per surface (Rune ships an a11y tree dump for exactly this), --tree/--snap golden snapshots, ported from JSX test intent.
- Tier 2 VM checks (per release): Rune --script driving the packaged binary plus one install, launch, unlock, lock check per OS VM. The wdio suite retires when Tier 1 + Tier 2 cover it. No test IPC socket in release artifacts; if a control channel proves unavoidable, it is a compile-time feature like today's `smoke`, never shipped.
- Tier 3 a11y audit (per milestone): human-driven Orca/NVDA/VoiceOver pass on the parity checklist, results logged per screen into the ADR monitoring log.
- Upgrade matrix: installed-state 1.0/1.1/1.2 to Rune preview, per OS per channel, settings and vault untouched, NMH pairing preserved.
- Perf bench: cold start, unlock, 10k-item list scroll, tray-idle RAM vs measured Tauri control, CpuPainter worst case, on minimum-spec Intel iGPU and the no-Vulkan VM.

## Risks

| Rank | Risk | Mitigation |
|---|---|---|
| 1 | Supply-chain contagion: the workspace-global Rune patch set now spans winit, wgpu-hal, naga, parley_engine, sctk-adwaita, tiny-skia-path, and four patched accesskit forks, outside crates.io/RustSec tooling, with no external-PR intake for fixes | Isolated workspace, exact revs, mirror, lock-diff audit, own deny.toml, contingency line for a diverging patch, upstream latency tracked in the ADR log |
| 2 | Rune youth: breaking churn in layout/focus/event models where the El builder is the DSL and a facade cannot hide it | Product-level component vocabulary (not a re-export facade), golden-snapshot churn detector, monthly bump cadence, KT6 on churn tax |
| 3 | A11y regression on Windows/macOS: WebView gives ARIA for free today; VoiceOver is unexercised by us | ADR thresholds gate at Spike B with three hard screens; per-screen a11y matrix is a phase gate; a failed screen-reader pass ends the cycle per the ADR |
| 4 | Updater engine rewrite breaks the no-breaking-changes promise (formats: NSIS, .app, AppImage, repos, portable) | Frozen Tauri 1.x contract (latest.json, minisign + version stamp), from-scratch engine priced at 3.0 em, KT5 requires real in-place upgrades on three OSes |
| 5 | Linux hardware matrix: old GPUs, X11-only distros, VMs without Vulkan, NVIDIA proprietary | CpuPainter benchmarked in Spike B on real minimum-spec hardware; explicit matrix list with measured Tauri baselines; KT3 on failures |
| 6 | Preview channel and daemon coexistence (two clients fighting over daemon version, scheme, tray, prefs, NMH manifests) | Lockstep releases with the same bundled daemon, distinct app identifier, channel opt-in shipped in Tauri 1.1-1.4 before any preview exists |
| 7 | Secret hygiene in a new text stack (undo buffers, caches, IME composition) | SecretField built on rune-edit's secure module (masking, hidden-field content hashing); Spike B verifies undo history and caches clear with the secret and baluard-ui-kit adds whatever is missing; memory canary at Spike B and re-run per milestone; panic hook audit; white paper note |
| 8 | Dual-track drift: Tauri 1.x keeps gaining features | UI feature freeze when Phase 2 starts; Tauri = bugfix + security only |
| 9 | Packaging parity gaps silently break browser-extension pairing (sidecars, NMH manifests, registry keys) | Packaging-parity rows are Phase 4 acceptance items, not release afterthoughts; upgrade matrix exercises NMH pairing end-to-end |

## Kill triggers (measurable; any one ends the track)

- KT1: Spike A cannot produce installable, deny-clean, clippy-clean artifacts on all three OSes (deb, rpm, AppImage, dmg, nsis, portable) without patching core workspace crates, or the wgpu cross-compile legs fail from Linux.
- KT2: Any blocking a11y defect on Orca, NVDA, or VoiceOver in Spike B or at a later gate that requires forking accesskit, parley, or rune itself to fix. Per the ADR, a failed screen-reader pass on either OS ends the Rune path for the cycle.
- KT3: Memory canary found in process memory after lock (vs the Tauri control), or more than 5% of the named hardware/VM matrix (ubuntu-24.04 Wayland, ubuntu-24.04 X11, fedora-45, no-Vulkan VM, minimum-spec Intel iGPU, NVIDIA proprietary) showing black windows, broken clipboard auto-clear, unusable CpuPainter latency, or idle RAM above the measured Tauri baseline + 25%.
- KT4: Dead keys or CJK IME (ibus/fcitx5) fail on any target OS, or SecretField keeps plaintext in undo/cache after lock.
- KT5: No reliable in-place upgrade from installed Tauri 1.0 to the Rune build on Windows (NSIS), macOS (.app), and Linux (AppImage + deb) with settings, NMH pairing, and shortcuts preserved.
- KT6: Pin maintenance consumes more than 15% of frontend capacity over the first 60 days of porting, or Rune goes more than 90 days without a fix date for a blocking windowing/a11y issue (upstream accepts no PRs; only an upstream fix counts).
- KT7: Rewrite velocity at the ADR's Spike B measurement exceeds the pre-registered multiple of SolidJS, or widget-breadth gaps force GPUI-Kit re-evaluation per the ADR fallback.
- KT8: At the 50% milestone (G3), projected total effort exceeds 21 engineer-months.

## Effort and staffing

Re-estimated after the review and the 2026-12-07 Rune pass, likely 17 engineer-months (range 10-21): Phase 0a 0.5, spikes 1.5 (three OSes, three screen readers, IME, canary, GPU lifecycle, plus the shell/upgrade spike), Phase 1 1.5, Phase 2 3.0, Phase 3 4.0 (the dense ~9-10k-line UI), Phase 4 2.5 (the updater engine from scratch still dominates; tray, login items, single-instance, notifications, and the clipboard come from Rune now), Phase 5 2.0, Phase 6 2.0. Three dedicated engineers: roughly 6-8 calendar months after 1.0. Two engineers: 9-12. Pushes to the high end: patching rune-kit or rune-edit for IME/zeroize/a11y gaps, AppImage Vulkan limitation forcing extra work, updater edge cases per format, Tauri 1.x not frozen.

## Open questions

- Signing procurement lead time (Authenticode, Developer ID) and the ad-hoc fallback decision for the preview channel; gates Spike C.
- cargo-packager-updater as a base for the updater engine: coverage of minisign version-stamp verification, NSIS launch, .app swap, AppImage swap unverified; evaluate in Phase 0a, assume from-scratch until proven. Confirmed no first-party Rune updater exists.
- Windows daemon spawn path in the Rune client: the Tauri setup call site is cfg(unix)-guarded for `start_daemon`; confirm the Windows spawn flow daemon_ctl.rs owns and port it explicitly.
- Secure-field undo semantics: rune-edit has a `secure` module (masking, revealed-state, hidden-field content hashing) and kit `TextInput::secure()` gates copy, but whether undo history is cleared with the secret is unproven; Spike B verifies and baluard-ui-kit's SecretField adds whatever is missing (undo disabled, buffer clearing).
- Clipboard concealment flags (Windows history/sync exclusion, macOS ConcealedType): Rune's secret clipboard covers lifecycle and value-checked clearing; the per-platform concealment metadata needs Spike B verification.
- rune-i18n fit: plurals and locale-aware date/number formatting for the full en.json schema; verified at Spike B before dropping rust-i18n from the fallback plan.
- rune::Tray menu coverage vs Baluard's needs (flat menus only today, #3835 open): confirmed at Spike C.
- Kit OS text-scale support (#3626 open): decide at Spike B whether a Baluard-side text-scale override is needed for the low-vision parity item.
- Desktop passkey ceremonies (browser-passkeys design): confirm the daemon owns the whole ceremony and the UI only renders prompts, so nothing new lands in the client.

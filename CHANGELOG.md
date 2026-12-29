# Changelog

Notable user-facing changes per release.

## [UNRELEASED]

## 1.0.3 - 2026-12-29

- Desktop: returning focus to the window now pulls remote changes (at most once every 10 minutes per attempt) instead of logging an unknown action warning.
- Desktop: custom SSH and folder remotes now show as active instead of disconnected, empty remotes are recognized for first-push setup, and SSH auth refusals map to clearer copy.
- Mobile: shares the foreground pull cooldown and empty-remote probe fixes from desktop.

## 1.0.2 - 2026-12-28

- Mobile (Android): fixed autofill in Chrome and Brave native third-party mode by accepting Chromium input nodes without a class name, and fixed Brave channel package names and compatibility caps.

## 1.0.1 - 2026-12-25

- Mobile (Android): restored browser domain trust in autofill by parsing privileged-app allowlists as JSON objects and pinning release signatures only.
- Mobile (Android): added the required accessibility fill disclosure before enabling the AccessibilityService fallback, with a home setup card and updated store listing text.
- Mobile (Android): accepted the paid Fellowship package (`app.baluard.mobile.thefellowship`) during the listing migration while keeping existing installs active.

## 1.0.0 - 2026-12-23

- Desktop: added the command palette (`Cmd+K` on macOS, `Ctrl+K` on Windows and Linux) with entry search, non-secret detail matching, settings jump, and sequential quick copy (`Cmd/Ctrl+U`, `Cmd/Ctrl+P`, `Cmd/Ctrl+T`).
- Desktop: added a clickable shortcut keycap inside the empty vault search box to open the command palette.
- Release: macOS and CLI zip archives now preserve Unix execute permissions when extracted.

## 0.22.0 - 2026-12-22

- Mobile (Android): passkey sign-in for native apps now accepts `android:apk-key-hash:` origins, fixing `OriginMissingDomain` failures.
- Mobile: sync-after-change and Wi-Fi-only settings now apply inside the runtime, including Android autofill and background flushes.
- Mobile: Wi-Fi-only now defaults to off. Enabling it holds automatic pushes on metered networks until Wi-Fi returns, and pending edits re-arm when the policy unblocks.
- Mobile: pending sync icon now uses the warning color so it stays visible on light backgrounds.

## 0.21.4 - 2026-12-21

- Desktop: fixed a detail pane lockup that blocked opening, editing, or closing entries until restarting the app.

## 0.21.3 - 2026-12-20

- Mobile (Android): switched `MainActivity` to `adjustResize` to remove the blank gap above the keyboard on the entry edit screen, and added `imePadding` (plus scrolling on unlock) across non-`Scaffold` form screens so focused fields remain reachable.
- Mobile: fixed the autosync status icon blinking between the checkmark and refresh states after a successful background push, and cleared pending push state when switching vaults.

## 0.21.2 - 2026-12-20

- Mobile: replaced the duplicated entry title in the detail top bar with a localized "Viewing entry" label, auto-sized long header card names to stay on one line, and ellipsized default top bar titles.
- Mobile: kept the Android predictive back exit animation visible behind the exiting card, hid the floating entry edit footer while the keyboard is open (keeping errors visible above the keyboard), and aligned top bar trailing icons with the content margin.
- Desktop: added a clickable `https://baluard.app` project link in About (native macOS About panel and Settings -> About on Windows, Linux, and macOS), animated switching between open entries in the detail pane, and added the entry count badge to the No folder row.

## 0.21.1 - 2026-12-19

- Mobile: pinned Delete, Cancel, and Save to a floating bottom bar on the entry edit screen with inline errors displayed above the buttons, added inline New folder creation in the Folder dropdown, and aligned section header trailing actions with the title.
- Mobile: fixed saving secure note edits and updating entries with redacted passkeys without losing stored key material.

## 0.21.0 - 2026-12-19

- Security: broad hardening across vault sync, key handling, bridge access, and mobile trust surfaces. Sync blocks cipher domain shadowing on staging and merges, rotates keys on member access loss with crash-resumable markers, shows member key fingerprints in quorum approval prompts, persists the browser bridge daily read cap across restarts and re-authentication, scopes attachment blobs, seals mobile identity with the platform keystore, and wipes residual key and plaintext buffers on drop.
- Tether: added the mobile-paired browser request channel with device-authenticated pairing, persisted rate counters, mobile consent prompts, ephemeral origin-bound site grants, extension status mapping with re-pair prompts, and passkey requests gated by biometric verification.
- macOS: shipped a signed, notarized Apple Silicon DMG (`Baluard-arm64.dmg`) with a Retina background, clear drag-to-Applications guidance, and a stamped signature alongside the zip archive.
- Windows: slimmed the portable zip by installing WebView2 on demand instead of bundling the full offline runtime.
- Desktop: extracted the daemon client, moved preferences to a dedicated file, and reworked toast notifications into a closable top-center stack.
- Mobile: added a No Folder row to the hub folders card, enlarged entry detail field row action icons, and removed the extra gap under the hub search field.
- Browser extensions: enlarged and restyled the inline autofill icon.

## 0.20.2 - 2026-12-15

- Browser extensions: autofill credit cards into forms, map custom fields to matching HTML inputs, resume two-step login and 2FA flows across pages or revealed panels, enable optional auto-submit (off by default), and fill TOTP codes more reliably across Shadow DOM and segmented OTP inputs.
- Desktop: keep entry card height steady when copying a field or TOTP code so the copy checkmark no longer shifts the view.

## 0.20.1 - 2026-12-15

- Mobile (iOS): AutoFill extension launches cleanly from Safari and third-party apps, with keychain access groups stamped in entitlements, non-interactive biometric probing, and clear biometric enrollment diagnostics.
- Mobile: right-align the device-approval button and format card numbers with dashes.
- Desktop: align the TOTP copy layout and enlarge entry card icons.

## 0.20.0 - 2026-12-14

- Desktop, CLI, and mobile: you can now convert an entry from one type to another. Turn an old login you no longer use into a secure note (or into an identity, card, bank account, and more) and keep its contents: fields that exist in both types carry over, secrets move into masked fields, whatever does not fit the new type lands in a labeled block at the end of the notes, and the confirmation dialog names every field and where it went before anything is written. Some conversions refuse on purpose: entries with passkeys (delete the passkey first), signing keys in any direction, and converting into an SSH key, because an empty key is useless.
- Desktop and mobile: entry actions now live behind a menu on the entry screen. Convert, Share (desktop), Archive, and Delete sit in one place, and Archive and Delete always ask for confirmation before they act. On mobile this is the first release with archive and delete available from the entry screen at all.
- Desktop, CLI, and mobile: converting an entry on two devices at the same time no longer wedges sync. Identical conversions merge cleanly, and divergent ones raise a normal sync conflict that names both types in plain language instead of an internal code.
- Desktop, CLI, and mobile: fixing an entry from another device or the browser extension no longer wipes fields the request left out. An omitted password is salvaged into a masked field, an omitted authenticator key is kept, and payloads with a broken type are refused instead of half-applied.
- Mobile (Android): every change you make (add, edit, convert, archive, delete, restore) now schedules the next sync push promptly, and emptying the trash arms sync again. Changes reach your other devices without waiting for an unrelated action.
- Mobile (Android): the approval screen's button label no longer truncates, and the button and code sit centered.

## 0.19.0 - 2026-12-13

- Desktop, CLI, and mobile: sync recovers on vaults whose history carried a broken merge. Some devices could get stuck forever refusing to sync (a repeated post-quantum downgrade error, or a fresh download failing with a policy violation) when vault history contained an interrupted device-key rotation. The bad merge is now verified in a way that lets every stuck device, and every future download, heal itself with a normal sync. No commands, no re-install.
- Desktop and mobile: sync conflicts now show a decision screen instead of stalling. When two devices change the same entries, a panel names each entry and what changed on each side, and one pick resolves the whole set. A stuck "a conflict may be waiting" state with no visible panel is gone.
- Mobile (Android): new-device approval works reliably. Requests no longer fail instantly on vaults with two or more devices enrolled, the other device's approval card shows Approve next to Deny (it previously rendered Deny only), both screens show how long the request still has, and the requesting screen tells you clearly to sync the other device. The code field now formats itself the same way both screens show it (caps with a dash in the middle), whatever you type.
- Mobile (Android): provider sign-in with GitHub (and GitLab, Codeberg, Bitbucket) no longer fails with an API error on some devices. The in-app browser login worked; only the final token exchange was broken.
- Mobile (Android): a pending approval survives a sync landing mid-approval (the request is matched after the sync, not before), sync no longer wedges in a hidden conflict state after an app restart mid-merge, and approval refuses safely when the vault's keys rotated mid-approval instead of writing stale state.
- Desktop, CLI, and mobile: approval requests no longer hang when a sync lands while you are approving; the request is matched against the vault state after the sync, not before.

## 0.18.2 - 2026-12-11

- Desktop, CLI, and mobile: fix fresh clones and phrase enrollment failing with `policy violation: device ... may not write meta/enrollments/<id>.proof` on vaults whose history carries an already-enrolled device's enrollment proof inside a regular commit. Existing clones kept syncing; only new devices joining such a vault were blocked.

## 0.18.1 - 2026-12-10

- Desktop and mobile: add custom Git remote clone onboarding, Settings sync-mode overview cards (Git and P2P), and an onboarding sync overview explaining optional Git and P2P sync.
- Desktop and daemon: fix `sd_notify` readiness, P2P wire error handling, runtime P2P handler wiring, light-theme contrast on sync pickers, and Sync General / Relay UI polish.
- Mobile (Android): show the Baluard launcher icon in the post-unlock passkey chooser modal.

## 0.18.0 - 2026-12-10

- Mobile and desktop: peer-to-peer sync is here. Your devices find each other automatically and sync directly over the network without touching your git provider first. Peers show in the sync settings with their last-seen time, the endpoint survives backgrounding and app restarts, and the desktop tray reports the P2P status at a glance. Connections are peer-authenticated end to end, and only encrypted node IDs are ever published to your vault's git history. Part of Baluard Supporter.
- Browser extension and mobile (Android): pair the extension with your phone. Scan the pairing QR with the app, confirm the matching 12-digit code on both screens, and the phone answers the extension's Test-connection pings whenever the app is running. Pairing survives app restarts; remove the pairing from either side at any time.
- Desktop and CLI: you can now host your own pairing relay. The desktop app gains a "Host relay for my devices" toggle in settings, and the CLI gains `baluard relay`. The relay is vault-free, holds no keys, and only passes opaque encrypted frames between your own devices.
- Mobile (Android): manual git sync and online backup are now free on every tier. Baluard Supporter (9.99 USD/year, 14-day free trial) keeps gating automatic background sync, peer-to-peer sync, and shared vaults. A one-time Supporter banner appears after your first successful manual sync.
- Desktop (macOS): the app is now signed with a Developer ID certificate and notarized by Apple, so Gatekeeper opens it without the right-click exception flow. The download also carries a stapled ticket, so the check works offline. The release asset is now `Baluard-macos-aarch64.zip` (the old `non-notarized` name is gone).
- CLI: release archives move from `.tar.gz` to `.zip` (`Baluard-cli-amd64.zip`). CLI installs from before this release must reinstall manually once: their self-update targets the old filename, which no longer ships.

## 0.17.4 - 2026-12-08

- Mobile (Android): system back gestures now preview the destination screen in the Twitter style, with the current screen shrinking, rounding its corners, and sliding away as you swipe. Every screen gets it, including settings sub-pages and the Git provider flow.
- Mobile (iOS): navigation now follows the platform standard, with left-edge swipe back and UIKit-style push and pop transitions.

## 0.17.3 - 2026-12-08

- Desktop and mobile: onboarding now creates a personal vault directly without asking for Personal vs. Family up front.
- Desktop and mobile (Space settings): create a dedicated Family Space from settings, or convert an existing personal vault into a Family Space with a clear confirmation warning.

## 0.17.2 - 2026-12-07

- Browser extension: the popup now preserves your search query, expanded entry cards, settings view, and scroll position across close and reopen (such as clicking into a page to paste a copied username), and clears that session state when locked or refreshed.
- Desktop: the updater now refuses update feeds older than 30 days, so a rolled-back release channel cannot serve an old, signed version as an update.

## 0.17.1 - 2026-12-07

- CLI (`baluard self-update`): prints the platform-specific daemon restart command when `baluard-daemon` is updated so running daemons do not stay on an older binary.
- Desktop and sync diagnostics: post-quantum key downgrade and update-required errors now surface clearly in sync diagnostics and desktop error notifications instead of appearing as `other` or an unexpected error.

## 0.17.0 - 2026-12-07

- Desktop, mobile, CLI, and browser extension (standalone Git mode): Bitbucket Cloud joins GitHub, GitLab, and Codeberg as a supported vault sync provider, using browser OAuth 2.0 on desktop, mobile, and CLI with Atlassian API token (`email:token`) fallback across all surfaces.
- Desktop and CLI (MCP agent server): the MCP transport SDK moved to the maintained 3.x line, closing its DNS-rebinding and client-buffering advisories instead of carrying recorded exceptions; the loopback guard and per-read approval flow are unchanged.

## 0.16.0 - 2026-12-06

- Browser extension (standalone Git mode): ephemeral access requests over the Git message bus let you unlock a vault on a borrowed computer by approving an 8-character code on an enrolled desktop or mobile device alongside your master password, without carrying or typing your 24-word recovery phrase.
- Desktop and mobile: persistent device enrollment over the Git message bus lets a new device join your vault after an enrolled device approves the request with physical presence and master-password confirmation, without needing your 24-word recovery phrase.
- Browser extension, desktop, and mobile: redesigned welcome, onboarding, and settings screens with plain-language wording, clearer setup choices, and collapsible advanced options.
- Desktop and CLI (Linux TPM 2.0 and Windows TPM/PCP): hardware-backed device key sealing now ships enabled in release builds, binding local vault unlock to the device's security chip alongside the master password, with a recovery-phrase acknowledgment gate, chip-unavailable rescue routing, and a chip-guard badge in the fleet panel. macOS Secure Enclave remains pending on-device verification and provisioning profile packaging.

## 0.15.1 - 2026-12-04

- Browser extension: entry cards expand in the popup to show secure notes, custom fields, and the entry type's own fields (card, identity, bank account, SSH key, and more), each with a copy button and a reveal toggle for sensitive values.
- Browser extension: the popup now follows the browser language, with translations in Spanish, French, and Portuguese alongside English.
- Browser extension: standalone Git mode loads real vaults with all their entries again (some entries were skipped or the vault arrived empty), shows the active vault while browsing, and remembers the vault list for faster reconnects.
- Browser extension: sign-in and unlock steps show progress instead of freezing, and standalone unlocking now requires both the 24-word recovery phrase and the master password.

## 0.15.0 - 2026-12-04

- Browser extension: a standalone Git mode unlocks a vault and autofills logins with the extension alone, syncing straight to GitHub, GitLab, or Codeberg, so borrowed computers no longer need the desktop app installed.
- Browser extension: several vaults can be remembered and switched from the popup, and each can be forgotten individually.
- Browser extension: standalone sessions lock automatically after 15 minutes idle, and the Git provider sign-in now runs in the background so the popup stays usable during login.

## 0.14.3 - 2026-12-04

- SSH key generation now offers the post-quantum ML-DSA-44 + Ed25519 hybrid (the default on desktop, mobile, and the CLI) plus Ed25519, ECDSA P-256/P-384/P-521, and RSA 3072/4096 for hosts that reject newer algorithms.
- Android: the action menu in the autofill picker no longer draws the platform's grey dialog panel above it.

## 0.14.2 - 2026-12-04

- New SSH keys are post-quantum by default: `baluard ssh keygen` now generates OpenSSH's hybrid ML-DSA-44+Ed25519 key type (usable with OpenSSH 10.6+ servers); pass `--key-type ed25519` or `ecdsa256` for a classical key.
- SSH keys generated by OpenSSH 10.6 itself now import and serve through the Baluard agent (the hybrid key container parser now matches OpenSSH's wire format).
- Android and iOS: typing in the vault search box no longer closes the keyboard after the first letter; the whole word now types through.
- Android: the autofill login picker no longer shows a stray grey system panel above its action menu; the picker screen is now excluded from the autofill framework entirely.
- Android: uniform spacing between home screen sections and between section titles and their cards; the favorites header now matches the other sections exactly.

## 0.14.1 - 2026-12-03

- Sync no longer deadlocks after a device publishes its post-quantum key while its push is still queued: a key that never reached the remote no longer trips the anti-strip guard, so the queued commit merges and publishes on the next cycle.
- Fixed the CLI self-update archive: every release since 0.8.1 shipped a stale 0.7.5 binary inside it (self-update refused it); the archive is now built by the release pipeline itself and checked for the right version before publishing.

## 0.14.0 - 2026-12-03

- Post-quantum protection for vault confidentiality: every device and member key wrap now uses the X25519MLKEM768 hybrid, and a PQ epoch rotation re-wraps the vault so older classical wraps in sync history stop protecting anything new. Older Baluard versions cannot open PQ vaults; update every device before running the PQ upgrade (baluard device pq-upgrade).
- Signatures are PQ-ready: devices can publish ML-DSA signing keys, commits carry a second post-quantum signature alongside Ed25519 once a device has published, and the update channel gains an ML-DSA-87 anchor signature that future updaters verify.
- SSH agent users can now import and serve OpenSSH 10.6 hybrid ssh-mldsa44-ed25519 keys; desktop TLS negotiates post-quantum key exchange with GitHub and GitLab.
- iOS AutoFill offers Baluard logins, passkeys, and one-time codes (iOS 18+) in the system QuickType bar and credential lists. Identity sync now also runs only in the foreground, matching the system's background-write rejection.
- The Baluard lock logo gets a subtle drop shadow in light mode so it reads against the light background

## 0.13.3 - 2026-12-01

- The password generator dialog is 50 percent wider by default, so passphrases fit on one line instead of wrapping mid-word

## 0.13.2 - 2026-12-01

- Typography: thinner, tighter text across the apps - Android ships Inter as a single variable font with exact weights and Bitwarden-style spacing, and desktop body copy renders slightly lighter with tighter letter spacing (also a smaller APK)

## 0.13.1 - 2026-12-01

- Android: entry-card titles render one weight step lighter so long names stay readable while scrolling
- CLI: `baluard self-update` works again; it built the release download URL with a `v` prefix our release tags never carry, so every update attempt failed with "failed to download"

## 0.13.0 - 2026-12-01

- CLI: commands run with `--vault` no longer fail with "Invalid session token" when an old per-vault token lingers in the keyring; the stale entry is dropped and the fresh session token is used
- CLI: `baluard sync` with no subcommand now runs a full two-way sync (commit pending changes, pull, push) on the active vault, like the sync button in the apps; the subcommands are unchanged and `baluard sync --help` still lists them
- Android: the home search only stays pinned while you are searching; when results show, the list fades beneath it under a soft edge instead of cutting off, and with the box empty it scrolls away like the rest of the content
- Browser extension: the popup gains an entry search over every unlocked vault, capped at 20 metadata-only results; fills and copies picked from search ride the same user-picked path the popup already uses, and the origin check still guards site autofill
- Desktop: Escape closes the settings and password-generator dialogs even when focus is outside them; nested dialogs close innermost first
- Desktop and browser extension: when the extension finds no logins for the current site, a new "Add entry for this site" button opens the Baluard app with the add-entry form prefilled with the site URL and page title
- Android: on the vault home, the category list's View all moved from the bottom of the list to the section header, matching the favorites section; the in-list row is gone
- Android: interface text renders one weight step lighter; the bundled Inter face reads bolder than the system font it replaced, and the weight ladder is now shifted to match (Regular and Medium now render identically).

## 0.12.0 - 2026-11-30

- Android: tapping a login in the autofill picker now opens an action menu: autofill, autofill and save (remembers the site or app for next time), copy the username, password, or one-time code, or open the entry in the full app. The picker no longer offers to fill Baluard's own fields, and its search field shows the same lime focus border as the home screen.
- Desktop and Android: hidden custom fields are masked by default in the entry editor, with a toggle to reveal each one while you type.
- All apps: favicon contrast plates now work as intended on dark and light themes alike: dark icons get a light backing plate, light icons a dark one, sized like the icon tile.
- Desktop: a Settings toggle lets you allow screenshots and screen recordings of the app window. Capture protection stays on by default; turning the toggle on takes effect immediately.
- Desktop: the add-attachment control now uses the same button style as the other add controls.
- All apps: vaults upgrade to format v3 automatically the first time you unlock, and the upgrade syncs to your other devices. Older app versions cannot open a vault once it has migrated, so update everywhere before unlocking.
- All apps: secrets now render in Atkinson Hyperlegible Mono, a typeface designed so 0/O and 1/l/I are hard to confuse, with digits and symbols tinted in their own colors for faster reading.
- All apps: interface text now uses the bundled Inter typeface, so the app looks the same on every operating system.
- All apps: redesigned the light theme (Baluard Light): warm paper surfaces with deep green and burnt-orange accents, and a softer logo shadow.
- Search results now surface entries whose name matches first, with deeper matches following alphabetically (username, URIs, notes, and custom field names; on Android this also includes field values and all entry content). The Android home search box stays pinned at the top while you scroll, and the first 100 results load immediately with more following as you scroll.

## 0.10.0 - 2026-11-29

- CLI: `baluard status` shows the daemon, the SSH agent, and all registered vaults in one glance.
- All apps: a security hardening pass across the vault core, daemon, sync, clients, and release CI.
- Desktop and Android: notes reading is redesigned. Android opens notes in a full-screen reader and the desktop dialog gains a parsed and code view, with copy-all on both. Line numbers in the code view never end up in your copies.
- Desktop and Android: dark favicons get an automatic contrast plate, so icons that vanish into a dark theme stay visible. Light icons get the same treatment on light themes.
- Android: back gestures no longer play a double animation, and the Baluard icon in the system passkey sheets now uses the launcher icon so it renders in every slot.

## 0.9.7 - 2026-11-29

- All apps: dependency refresh across the Rust stack, desktop, browser, and Android toolchains. Behavior stays the same, and a vault made by any earlier version still opens untouched.
- Browser: the passkey picker window now opens centered on your browser window instead of the top-left corner.
- Android: the Baluard icon next to each account in the system passkey sheets now carries the app's grey background, matching the icon in the provider header instead of reading as a white tile.

## 0.9.6 - 2026-11-28

- CLI: `baluard backup-extract` turns a backup zip plus the recovery phrase into a full offline dump (entries and decrypted attachments as owner-only plaintext), no installed app or restore ceremony needed.
- All apps: security hardening from the November 28 audit across vault, sync, browser, and agent surfaces.
- Desktop: the approval duration you pick for an agent read request now lasts as long as shown; it previously expired sixty times faster.
- Android: the passkey picker and save sheets show the Baluard logo next to each account.
- Android: autofill now fills http:// pages too, not just https.

## 0.9.5 - 2026-11-26

- Desktop: the attachments paperclip on entry rows draws its full loop again; a broken arc left it looking cut off at the top.
- Android: the supporter status is now called Baluard Fellowship everywhere in the app, and the Settings card carries the Fellowship golden lock. Same entitlement, clearer name; nothing about access, billing, or the vault changes.

## 0.9.4 - 2026-11-26

- Desktop: two new opt-in settings under General: "Launch Baluard at system login" and "Start hidden in the tray". Both are off by default, and launching at login still asks for your master password.
- Android: swiping back previews the screen you are returning to, and the current screen shrinks toward your thumb as you swipe.
- Desktop: vault entries now show small icons in the list when an item has attachments, passkeys, or one-time codes.
- Browser: the PK badge is gone. Pages with passkey matches still show a badge with the count.
- Desktop: closing an entry no longer leaves its row highlighted in the list.

## 0.9.3 - 2026-11-26

- All apps: the sync warning no longer sticks forever when an app-internal change, like a settings update, left modifications behind without queuing a sync. The next sync now carries those changes, and a device already stuck in that state clears the warning on its own after this update.
- All apps: "Sync now" also commits your local changes and retries after a failure instead of forgetting them, and it stays paused while a sync conflict waits for your decision.

## 0.9.2 - 2026-11-26

- Browser: passkey sign-ins on sites that require extra identity verification now work: the extension asks for your master password in a small popout, verifies it, and retries the sign-in. Previously these sign-ins always failed with an error.
- All apps: security hardening for passkeys used through the browser extension: a "verified" result is honored only after a fresh master-password check, and a plain picker click now counts as presence, not verification.
- All apps: syncing now refuses to release the provider access token when the sync URL is malformed (no host). Previously such a URL passed the check and the token went out anyway.

## 0.9.1 - 2026-11-25

- Desktop: the "Check for Updates..." menu action now works on every screen, including the lock and login screens. Previously it only responded inside the vault.
- Desktop: a manual update check that finds nothing new now shows a toast instead of staying silent.
- Desktop: agent activity cards show timestamps.
- Android: purchases are verified directly on device with Google Play. The supporter status in Settings now appears only when the Fellowship companion app is installed.
- Desktop: the entry list could open with fewer entries than the vault holds, until a restart. Fixed.

## 0.9.0 - 2026-11-24

- All apps: sharing settings are regrouped into "Shared Vaults" and "Direct sharing", with contacts and outbox available on mobile too.
- All apps: vault settings changes now sync to other devices right away. Previously a settings change could sit uncommitted on a device and keep the sync status warning forever.
- Desktop: switching entries no longer loses the entries you already loaded.

## 0.8.10 - 2026-11-24

- All apps: enrolling a vault that was cloned from another device no longer fails with an enrollment error. The vault is opened only after the recovery phrase is verified.
- All apps: vault diagnostics now lists the files behind a local-changes warning, so a stuck device names the file instead of only a count.

## 0.8.9 - 2026-11-24

- All apps: a joined device no longer reports a permanent unsaved-changes warning from its own device bookkeeping, and that bookkeeping no longer blocks pulls. Devices keep their own sync state instead of overwriting each other's, so update all devices to let the vault converge.

## 0.8.8 - 2026-11-24

- All apps: a sync that was interrupted mid-pull no longer blocks the device from syncing again. The next sync clears the stale state and recovers on its own, and concurrent syncs stay out of each other's way.

## 0.8.7 - 2026-11-24

- All apps: vault diagnostics no longer warns about local changes not synced yet when the only local files are already-synced attachment files, and it now lists attachment files that have not reached your other devices yet, with a nudge to run a sync.
- Browser: the copy-TOTP button on entries without a TOTP code is now muted: it no longer lights up on hover and ignores clicks.

## 0.8.5 - 2026-11-23

- Desktop and Android: colors across the app now meet the WCAG 2.2 AA contrast standard, so text, links, buttons, and status colors stay readable in light and dark mode.
- Android: the whole app follows the desktop design language, with the same dark palette and a matching light theme.

## 0.8.4 - 2026-11-22

- Desktop: vault diagnostics moved to About, Advanced, matching the mobile app, and Sync goes back to sync-only settings.

## 0.8.3 - 2026-11-22

- Android: vault diagnostics moved out of Security into its own full page under About, Advanced, with a refresh button in the title bar and clearer remote status wording. Security goes back to security-only settings.

## 0.8.2 - 2026-11-22

- All apps: a Vault diagnostics screen that settles "my devices show different numbers" without debugging blind. Find it under Settings, Sync, Vault diagnostics on desktop and under Settings on mobile: one screen with the vault's sync verdict (in sync, behind, waiting on you, offline, or failing), both devices' commit points, entry counts read straight from the vault history, and the last sync error with its cause class. A Copy report action puts the whole picture on the clipboard, pre-redacted for sharing: commit ids, counts, and timing, never entry names or passwords. Counts and history stay readable even while the vault is locked.

## 0.8.1 - 2026-11-21

- Android: website icons now actually show on your entries. The "Show website icons" option saved icons but nothing displayed them; your entry list and entry screens do now, and Settings gains a "Fetch missing icons" action that fills in imported and older entries. Icons use the same site look as the desktop app.

- Linux: the installer works again on Fedora 45 and future OpenSSL updates. The Fedora 45 release ships OpenSSL 4, so the app installed but refused to start; Baluard now carries its own crypto library instead of depending on the system one, across rpm, deb, and AUR alike.

## 0.8.0 - 2026-11-21

- All apps: recover a vault with its 24-word phrase when the master password is gone. New vaults mint a recovery kit at creation; older vaults turn it on in Settings, under Space. The desktop sign-in screen now has a "Forgot your master password?" link, mobile reaches the same flow from its welcome screen, and `baluard vaults recover-kit` covers the command line. Recovery works on the device in hand or on a fresh install, and your entries stay.

- Windows: a portable Baluard that runs without installing. Unzip it anywhere, including a USB stick, start it with no admin rights, and take it with you. The app updates itself in place, like the installed version.

## 0.7.6 - 2026-11-19

- Browser: Baluard now offers passkeys on sites where another password manager (1Password) already installed its own hook, even when that manager's passkey offering is turned off. Before this fix, Baluard showed an error instead of offering to sign in or save.
- Browser: the passkey popout has a refreshed look that matches the app: the Baluard logo, cleaner cards, and the "Use another method" action stays at the bottom.

## 0.7.5 - 2026-11-19

- Browser: passkey interception now survives the browser pausing the extension in the background, the top cause of Baluard's passkey offer never appearing on a site. Registration state self-repairs when it goes stale, and a sign-in waiting in the credential picker keeps waiting through a pause instead of silently dying.

- Sync: vaults can now sync or back up to a plain folder on disk, including a cloud-synced folder, with the encryption unchanged. Desktop settings, mobile settings, and the CLI (`baluard sync clone-url --folder`) all reach it, and an optional direct device-to-device channel syncs between your own devices over the internet with no server in the middle.

- Windows and macOS: fixed cloning a vault and then enrolling a passkey failing with a misleading "Vault is not unlocked" error. A fresh clone now asks for the recovery phrase as it should, and a failed attempt no longer wedges the clone screen.

- Desktop: the About tab now shows the running daemon version next to the app version, so support asks for both in one screenshot.

- Browser: saving a login no longer leaves a stale save prompt behind after it expires, and the entry form keeps your typed password when the vault merely needs unlocking rather than an auth failure.

- CLI: new `baluard agent` commands for scripted vault access (URI and environment lookups, structured output, streaming) and a tidied command list; the old names keep working in scripts.

- All apps: a deep security-hardening pass. Secrets are wiped from memory as soon as each operation ends, damaged vault files and hostile inputs fail closed instead of crashing, and crashes at app boundaries can no longer take the whole daemon down.

- All apps: wording improvements across the Spanish, French, and Brazilian Portuguese translations.

## 0.7.4 - 2026-11-18

- Browser: the extension offers passkeys by default, matching 1Password and Bitwarden. Installs that already turned the setting off keep it off; installs that never touched it turn on with this update.

- Browser: every passkey sign-in now shows the credential picker first, so nothing is sent to a site without a confirm, even when only one credential matches.

- Browser: a new Default password manager setting turns off the browser's own offer to save passwords, so only Baluard asks to save your logins. It turns on with this update; turning it off hands saving back to the browser. The next extension update asks to re-approve a permission for this.

- Browser and mobile: autofill gets the brand lock icon, and the mobile keyboard no longer offers to save a login when Baluard itself filled the fields. Picking a username without a password still saves both.

- Desktop: the update banner links release notes on baluard.app/changelog, opened at the offered version.

- Mobile and desktop: a failed master password attempt now empties the password field, so no wrong guess stays in the form for the next try.

- Desktop: large vaults now render the entry list in pages (500 on first paint, 100 more as you scroll near the bottom), so startup stays fast with thousands of entries. The entry count in the header still reflects the full list, and searching narrows the page to your matches.

- All apps: Baluard is now licensed GPL-3.0-or-later. The About screen shows the new notice in every language.

## 0.7.3 - 2026-11-17

- Windows: the SSH agent now works there too. Baluard serves vault SSH keys on Windows' standard OpenSSH agent pipe, so ssh and git sign through the vault with no extra setup.

- Linux: AppImage installs now connect the browser extension automatically on first launch, matching the deb and rpm installs; the manual registration step is gone.

- The browser extension shows a badge while passkey interception is on, and the badge now follows the real on/off state instead of going stale.

- CLI: a new `baluard ssh` command group (status, serve, install, uninstall) sets up SSH-agent use in the terminal on Linux, and device enrollment failures on a fresh clone are fixed.

- Sync integrity repair no longer flags trashed entries or shared-folder entries as corruption, so unrelated devices no longer get paused with update prompts over clean data.

- Desktop: the "No folder" row works as a real filter and no longer shows entries that belong to other folders.

- Desktop: entry forms and the entry detail bar now put the primary action on the right and destructive actions on the left, matching the rest of the app.

- Mobile: entry deletion now lives in the edit screen, the Free up space card shows its description above the button instead of a huge empty box, and the categories list no longer runs under the top bar.

## 0.7.2 - 2026-11-16

- The SSH agent now serves imported RSA keys, including the legacy PKCS#1 and PKCS#8 PEM formats. Signatures follow what your SSH client asks for: rsa-sha2-256, rsa-sha2-512, or ssh-rsa for older servers.
- The per-key "Serve via SSH agent" toggle moved into the entry form's top row, next to favorite and require-password-to-view.

## 0.7.1 - 2026-11-16

- Fixed the master-password prompt not responding on desktop: typing worked, but clicking Confirm or Cancel and pressing Enter did nothing, which blocked enabling the SSH agent, exporting an encrypted backup, revealing the recovery phrase, and any other flow that re-asks for the master password.

- Fixed the macOS Close to system tray toggle not saving its state, so closing the window never hid the Dock icon. The setting now persists and the Dock icon hides as described.

## 0.7.0 - 2026-11-15

- The daemon can act as an OpenSSH agent: turn on SSH agent in Settings, mark individual SSH keys for serving, and terminal apps and git sign through the local agent socket. Signing asks for approval on every use unless you enable automatic approval. The SSH agent switches apply per device, so turning the agent on here does not turn it on anywhere else.

- The browser extension can offer vault passkeys to websites that use WebAuthn: signing in with a saved passkey and saving new ones work in the browser, with a picker when several credentials match. New installs offer them by default; the Passkeys toggle lives in the extension settings.

- Android: sites whose passkey sign-in requires user verification now ask for the master password instead of failing.

- macOS: new Close to system tray option under Run in the background. When it is on, closing the window also hides the Dock icon and Baluard lives only in the system tray until you open it again. Off by default; with it off, the Dock icon stays while Baluard runs in the background.

- Fixed the copy path on Chromium and the inline TOTP ring.

- Site icons on slow or unresponsive hosts are less likely to be skipped while entries fetch in the background.

## 0.6.0 - 2026-11-14

- Large vaults no longer freeze the desktop when you edit an entry: the app now refreshes only the entry you touched instead of reloading the entire vault, and vault lists load in pages, so big collections stay fast. (Desktop, with the same change backing the mobile list.)

- Importing passwords now shows progress while it works and reports results inside the import section instead of a toast.

- The update dialog opens and installs with a small animation instead of snapping.

- When another device cleans up shared attachment storage, the app now pauses saving changes and asks you to get the latest updates, so the cleanup sticks for everyone instead of being quietly undone. Reading and autofill keep working; entries are never touched, and your own unsent changes stay queued until you get the updates. (Desktop and mobile.)

- Attachment files now live outside the vault's main history, on a signed side channel that keeps the branch history lean: every file is pinned to its encrypted bytes (rotation updates the pin), syncing carries new files to the side channel before the entry lands, and a fresh clone downloads files on demand instead of carrying them in the git tree. Deleting an entry no longer pins its storage forever: Settings > Sync has a "Free up space" action that reclaims files nothing references anymore, on desktop and mobile. When another device runs that cleanup, this device shows a short notice in the same section with a "Got it" button, so a history rewrite is never silent. The notice also says who cleaned up (a verified device), how many files it reclaimed, and how much space that freed.

## 0.5.5 - 2026-11-13

- Desktop: Settings now has an About tab showing the installed version.
- Desktop: sidebar rows and list transitions got a visual pass. Selected folders read as cards, and the entry list animates when you switch views.
- Mobile: a failed sync now says why. The toast carries the real error from the sync engine instead of a bare "Sync failed.", and a skipped pull (blocked by uncommitted local changes) says so too.

## 0.5.2 - 2026-11-13

- Mobile: a biometric or security-key unlock now arms background sync again, so the vault no longer claims sync is missing when it is configured.

## 0.5.1 - 2026-11-13

- Desktop: the generate-password button now shows the same password icon as the mobile app.

## 0.5.0 - 2026-11-13

- The sync status dot now sits in the window's top-right corner on Windows and Linux, matching macOS, instead of hanging below the header row.
- Clicking sync now shows Syncing in the corner dot while it runs and returns to the green up-to-date mark when it finishes, instead of getting stuck on Changes pending.
- The tag field in the entry editor now shows the same rounded focus border as every other field instead of a sharp box around the input.
- Folder counts line up in the same column as the category counts, and hovering a folder no longer nudges the rows below it.
- Focusing the vault search no longer draws a second, sharp-cornered box around the input; the rounded border around the whole field (magnifier included) is the single highlight.

## 0.4.6 - 2026-11-12

- On mobile, the sync button now shows a muted upload icon while your latest changes are queued to sync (about five seconds), then a brief check or offline mark when that push finishes, so leaving the app right after an edit no longer feels silent.
- The hidden `baluard-gossip` branch that syncing added to your Git repository is gone: the bookkeeping channel moved to a ref that Git hosting sites do not show, and syncing once removes the old branch from your repository. Your repository now shows a single branch.

## 0.4.5 - 2026-11-12

- Downloading a vault over an existing local copy no longer asks for a password to delete the local copy, and the folder is fully removed, with a warning that unsynced local changes are lost and a check that the folder really is that vault. Setting up a downloaded vault on a new device works instead of failing.
- The "Delete from this device" and "Delete and re-import" actions work now: a security gate written before those screens existed was rejecting them.
- Downloaded vaults now set up with the master password and the 24-word recovery phrase together, because the device key that opens a downloaded copy never syncs; the login screen offers the same setup when a downloaded vault refuses the password.
- Downloading a vault whose name collides with a local folder now offers to delete that folder and download a fresh copy from online, and the dialog wording talks about vaults rather than folders.
- The app now opens on the chooser between creating a vault, downloading one from your Git provider, and opening a local vault when there are no vaults on the device - on a fresh install and after detaching your last vault alike.
- Pressing the theme toggle on the login screen no longer knocks it out of its corner. A shared button-effect stylesheet was quietly overriding the position of every pressed button.
- Detaching a vault now stays detached. Previously the app could quietly re-adopt a forgotten vault from its folder on the next launch.
- The theme toggle on the unlock, setup, and recovery screens stays pinned to its corner on macOS; it could jump and half-clip when pressed.

## 0.4.1 - 2026-11-11

- On the welcome screen, opening a vault saved online comes second and opening a local vault moved under an Advanced divider. When a downloaded vault already exists on this device, a dialog now offers opening the existing copy or deleting it (master password required) and importing again; a leftover folder without a vault entry can be adopted directly.
- Pressing the theme toggle on the unlock and setup screens no longer stretches it into a tall strip; the button stays in its corner.

## 0.4.0 - 2026-11-11

- Passkeys imported from Bitwarden JSON exports now include their private key, so they work after import, and passkey secrets are no longer shown in plain text when an entry is viewed as JSON.
- On Linux, the search field icons stay put instead of drifting out of the search box.
- The floating theme button now shows what the next press does (a sun to go light, a moon to go dark), and when your choice matches what your system already provides it hands control back to the system preference.
- Notification popups now appear in the bottom-right corner instead of the top-right, where they covered the theme button.
- Fixed top-and-bottom clipping on the unlock, join, welcome, and download screens when the window is not maximized: content now scrolls instead of being cut off.
- Opening a vault saved online from GitHub, GitLab, or Codeberg works again: the sign-in steps no longer require an unlocked vault first, and provider or download failures now explain themselves instead of a generic error.
- The Android Sync button now reports what actually happened: Already up to date when nothing was new, an honest message when no sync is set up, a conflict is waiting, another sync is running, or the server rejected this device, instead of always showing Synced. A conflict resolved by keeping your local changes is pushed automatically on the next sync.
- New command `baluard vault empty`: deletes every entry in a personal vault in one step, optionally scrubbing them from the synced git history as well, confirmed with your 24 recovery words. See ADR 0105.
- The entry editor no longer loses focus after every keystroke on the desktop.
- Sync toasts on the desktop now show the real result of each operation (for example "Already up to date." or "Pushed to origin.") instead of a generic success line.
- The Last synced time in Sync settings now advances with every successful sync, not only when a vault is first connected.
- On Android, the Sync buttons on the vault and list screens now respect your subscription state and open the upgrade sheet instead of reporting success without syncing.
- Fixed adding new entries from the desktop app, which failed with a generic error message since the 0.1.0 release.
- Linux: the tray icon is rebuilt on the modern StatusNotifierItem protocol, so GNOME users with a tray extension (AppIndicator Support, Tray Icons Reloaded, Tray Icons, or Status Icons) get a working icon again, and it appears without restarting the app once an extension is installed. The deprecated tray library behind the startup warnings is gone, and on GNOME without any tray extension, Baluard now says so and points at installing one; closing the window there minimizes it (reachable from the Activities overview) instead of hiding it into a tray that does not exist.
- Closing the window now follows the new Run in the background setting: on (the default), Baluard keeps running in the tray so browser autofill stays working; off, closing quits Baluard. The old hide-from-Dock toggle is gone.

## 0.3.1 - 2026-11-10

- The keyboard's autofill chips now end with an Open Baluard chip that opens the full login picker, and keyboard chips are capped so crowded keyboards stay stable.
- The vault header orders sync, the generator, and the new-entry button left to right, on desktop and mobile.
- The mobile vault settings page separates its sections with dividers and breathing room, and the recovery-kit row keeps its label instead of collapsing.
- The settings page no longer shows two entries named Vault: the family-space section is now called Space.
- Update notifications show more of the release notes and carry a View changelog link that opens the release page in your browser.

## 0.3.0 - 2026-11-10

- The Linux and F-Droid package repositories moved to packages.baluard.app; the site's install instructions point there, and the served repositories keep the newest three versions of each package.

- Baluard now ships an Arch Linux pacman repository at packages.baluard.app and an AUR package (`baluard-bin`), both GPG-signed with the release key.

- Relaunching Baluard while it is already running now brings the window back to the front instead of doing nothing, and Ctrl+Q quits on Linux and Windows.
- The desktop window remembers where you left it and is pulled back on screen at startup even if it was dragged off the edge of a monitor.
- With Auto-lock timeout set to On app exit, the vault no longer locks itself after about four hours away. Closing the window pauses the background activity that keeps the session alive, and a hidden four-hour session cap then logged you out on return; the cap now steps aside for On app exit.
- The desktop login screen presents the biometric prompt on its own when Quick Unlock is set up, like the big password managers; cancel falls back to the password form and the button retries.
- The Android autofill picker header now carries the Baluard logo and wordmark on the left and the Choose a login prompt on the right, with more room below the status bar.
- The git backup setup is now a full settings page on mobile, with proper room for the own-server flow.
- Setting up Git backup on mobile now offers the same one-tap browser sign-in as onboarding (GitHub and Codeberg in the browser, GitLab with a device code); a vault that already backs up shows its status instead of the wizard.
- Desktop sync setup: the repository name now defaults to the vault's own name, a custom-server vault no longer triggers a wrong-provider warning, a failed credential check no longer hangs the setup screen, and a typed access token is always honored even if an account is already connected.
- Desktop: the site-icon backfill now respects the Show website icons setting; the fetch button was unreachable.

## 0.2.4 - 2026-11-09

- The autofill login picker now looks like the app's entry cards, with a search bar on top. It only lists entries that match the site you are filling; search finds anything else, ignoring accents, and never floods the sheet with more than twenty suggestions.

- Settings > Sync gains a site-icon backfill: after importing a vault, one click fetches the missing website icons entry by entry (2-second budget per site, slow sites skipped), with progress and cancel.

- Showing a recovery phrase now ends with a second confirmation that asks whether you really stored the words, and the words screen states clearly that they are the only way to recover the vault.

- Settings screens have more breathing room: clearer spacing between entries and their dividers, and the cards on the Sharing screen now carry their own action buttons.

- The Passkeys setting in Autofill now actually opens Android's passkey-provider picker; before, the button did nothing.

- Buttons and fields with long labels no longer clip their text in Spanish, Portuguese, or French.

## 0.2.3 - 2026-11-08

- Filled fields now breathe a soft neon halo three times after the fill ring, about one second per breath, and then return to their normal look.

## 0.2.2 - 2026-11-08

- Deleting a vault can now also delete its repository on the provider. Deleting the remote repository always requires your 24-word recovery phrase; removing the vault from this device alone asks for the master password. Disconnecting sync with repository deletion asks for the phrase too.
- The autofill picker that lists all your logins now renders as a normal opaque screen instead of a see-through overlay over the browser page.

## 0.2.1 - 2026-11-08

- The Android launcher icon now matches the new grey app icon.
- Opening Baluard from the autofill dropdown or a keyboard suggestion no longer renders the app see-through over the page you were on.

## 0.2.0 - 2026-11-08

- Baluard now ships on Google Play. Subscriptions there are verified through Google's servers, so trial starts and lapses hold correctly.

## 0.1.12 - 2026-11-07

- Android autofill no longer puts logins into verification-code boxes, and the one-time code lands on your clipboard with a confirmation whenever a fill has one.
- App-to-web suggestions are now on by default: logins saved for a website can fill inside an app after you confirm that app once. Turn it off in Settings > Security.
- Importing a backup is much faster: large imports no longer decrypt the whole vault again after every entry.
- Backing out of the supporter upgrade sheet on mobile now returns you to where you were instead of dead-ending.
- On the Play build, subscription status is now verified through Google's servers, so trial starts and lapses hold correctly.
- The Android download is now a single arm64 build, so it is about 70 MB smaller to install.

## 0.1.10 - 2026-11-07

- The Google Play build now gates sync, authenticator codes, and shared-vault member management behind the Baluard Supporter subscription, with an in-app upgrade sheet and a 14-day trial handled by Google Play. Subscribing or lapsing applies without restarting the app. Your vault stays on the device either way. The F-Droid build stays fully free and carries no billing code.

## 0.1.8 - 2026-11-06

- The delete confirmation and the import dialog on mobile now show real text instead of raw keys like detail.deleteBody.

## 0.1.7 - 2026-11-06

- The app icon is a grey tile with the lock casting a soft shadow onto it, so it stays visible on dark taskbars and docks.

- The desktop app now locks itself whenever the daemon reports the session as dead, including expiry and re-unlock from another client, instead of showing a stale vault.

- Two-factor fields with names like user[totp_code] are now detected and filled, on both the popup Fill and the inline menu, and picking an entry on a two-factor field inserts only the code. Detection distinguishes real code boxes from look-alike payment, setup, and search fields, and prefers explicitly marked ones.

- The extension view-in-app button now uses the accent color so it reads as opening the app, not copying to the clipboard.

- On the extension popup, the copy-code button's border is a live countdown for the current two-factor code: it starts fully red and drains clockwise into the regular border color, snapping back full when the code rotates. The ring reads the entry's window length, so no code is generated until you copy.

- The browser extension pulses a soft ring on the fields it just filled and fades it out after two seconds, so you can see what it touched.

- The macOS Check for Updates menu item now checks in the background without opening Settings.

- The vault list has a sync button next to New that runs the same pull and push as settings; the top-right dot is a passive indicator again since it cannot be clicked reliably.

## 0.1.6 - 2026-11-06

- Desktop one-time codes now show a live countdown with a depleting bar and a copy button, like on mobile, and a failed code fetch shows an error with a retry instead of hiding the code.
- When the daemon rejects the session token, the desktop now drops to the lock screen instead of leaving a stale but normal-looking vault where live features silently fail.
- Mobile settings are grouped into focused drill-down categories so each screen is easier to scan.
- Desktop settings and sharing screens get a polish pass: more consistent controls, easier-to-scan navigation, better contrast, and motion that respects reduced-motion preferences.

## 0.1.5 - 2026-11-06

- The Chrome extension store update pipeline is fully automated: uploads are CRX3-signed with the store-registered key and submitted through the API.
- The desktop app now has a native macOS menu (About, Settings, Check for updates, Sync now) and the web-style right-click menu no longer appears outside text fields.
- Buttons across the desktop app give a brief press ripple for tactile feedback.
- The People tab is now called Sharing on desktop and mobile, with clearer wording about what it does.

## 0.1.4 - 2026-11-05

- The desktop sidebar has a TOTP filter showing every entry that carries a one-time code seed, with a count, like on mobile.
- Long unbroken strings in secure notes now scroll horizontally inside the notes card instead of running past its edge.
- One-time codes now work when an entry carries just the secret instead of a full otpauth:// URI, so imports from other password managers show codes without editing every entry.
- Desktop folders are listed alphabetically at every level instead of in creation order.
- Password history dates now read YYYY-MM-DD instead of an ambiguous locale date.
- Entries with several websites now list them all in the entry view, each with open and copy buttons, and the order can be changed by dragging (first one is the primary).
- The browser extension gains a view button on every match: it opens that entry in the desktop app, asking to unlock first when the vault is locked.
- The sync dot in the desktop title bar is clickable: clicking it syncs immediately, with a short cooldown.
- The CLI can update itself, notices when a newer release is available, and installs through a mise path too.
- CLI fixes: vaults list honors --direct on machines with a running daemon, removing an entry's last passkey now sticks, and --output json in direct mode matches the daemon format (it also no longer exposes passkey private keys).

## 0.1.3 - 2026-11-05

- The browser extension now pairs through the canonical host name (app.baluard.browser). Older 0.1.0 extensions keep working: every installer and app registration also carries the previous name.
- The macOS and Windows desktop apps now register the browser-extension bridge themselves: the app writes and refreshes the native-messaging manifests on startup (macOS) or the installer registers them with the app manifest beside it (Windows), so the extension works right after installing the app, with no extra setup.

- Fixed a cross-device sync failure: joining a vault from a second device could push an incomplete enrollment that every other device then refused, breaking sync for all of them. Enrollments now land as one complete signed commit, and a sync that would overwrite your unsaved local edits stops with a clear message instead of silently discarding them.
- Desktop apps can now update themselves: the app checks for new signed releases, asks before downloading anything, and restarts into the new version. The check runs in the background on a slow jittered schedule and can be turned off in Settings; a manual "Check for updates" button lives there too. Linux updates work from the AppImage; deb and rpm users keep updating through the package repositories.
- The Windows installer now installs to %LOCALAPPDATA%\\Programs\\Baluard instead of %LOCALAPPDATA%\\Baluard, keeping the app out of the folder that holds your vault data, and no longer shows the uninstall-previous-version page on reinstalls. Existing installs move to the new folder on their next update or reinstall; your vaults and settings stay where they are.

## 0.1.2 - 2026-11-05

- The desktop app now brings the daemon back automatically after a crash, instead of showing "Daemon is not running" until a manual restart.
- A security-key enumeration crash or hang can no longer take the daemon down: the HID probe runs in a short-lived child process, and a hung probe is killed after five seconds instead of stalling shutdown.
- macOS builds are now published on the releases page as a zip named non-notarized: the app inside is ad-hoc signed, so Gatekeeper's quarantine marker must be removed once before first launch (development builds on Apple Silicon; an x86_64 build exists for local VM debugging only and is not published).
- The in-app "What is git?" explainer pages are gone on desktop and mobile. The link now opens <https://baluard.app/what-the-git/> in the system browser, so the explainer can be corrected without shipping an app release.

## 0.1.1 - 2026-11-04

- Fixed sync setup on macOS: the desktop sent an empty payload when polling the daemon about an OAuth sign-in, so the first GitHub connection always died with a generic error. The browser round-trip itself was fine.
- Sync setup converged on one shared implementation for desktop and mobile: an existing empty provider repo is adopted instead of refused, and pushes stay on the transport the vault itself stored, even when a personal git config rewrites GitHub URLs to SSH.
- Sync setup failures now say what actually went wrong instead of collapsing into "An unexpected error occurred".
- The Windows build carries the named-pipe IPC work end to end, hardened after real-VM smoke testing: per-user pipe names, server identity checks on both sides, and an explicit DACL.
- The daemon shuts down within two seconds even when a stuck hardware-key probe used to hold it alive past SIGTERM.
- Deleting a vault with delete-from-disk no longer leaves its Quick Unlock entry behind in the OS keychain.
- The CLI finished the Cipher-to-Entry wording rename.
- New app icon on desktop and mobile: a larger lock with a light rim, plus a clearer tray glyph.
- Known gaps: the Windows installer is unsigned (SmartScreen warns) and does not yet bundle the VC++ redistributable; the macOS app stays a dev-smoke handoff build while a signed pipeline is pending.

## 0.1.0 - 2026-11-01

- Desktop for Linux: deb, rpm, and AppImage. The deb and rpm register the browser bridge system-wide for Chrome, Chromium, Edge, and Firefox.
- Desktop for Windows: NSIS installer bundling the CLI, daemon, and browser bridge.
- CLI and daemon in `Baluard-cli-amd64.tar.gz`.
- Browser extension zips for manual install; both stores carried the same version under review.
- Android APK, also live in the F-Droid repo at <https://baluard.app/fdroid/repo/>.
- Debian and Fedora installs straight from the package repos at <https://baluard.app/repo/>.
- Every artifact listed in the signed SHA256SUMS; update signatures use the minisign public key pinned at <https://baluard.app/security/>.
- Known gap: no macOS builds yet.

## 0.0.1 - 2026-10-01

- First beta.

## 2026-05-04 - Project begins

- Work on Baluard starts. The repository's visible history begins with the migration from a dual Rust+Go codebase to a pure-Rust core with UniFFI bindings for mobile.

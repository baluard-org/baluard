//! Baluard CLI: command-line interface for the git-native password manager.

mod client;
mod commands;
mod mcp_stdio;
mod update;

use baluard_core::types::{CipherInput, CipherKind, LoginData};
use clap::{Parser, Subcommand};

/// How to connect to the vault.
#[derive(Clone, Copy, Debug)]
pub enum ConnectMode {
    /// Route through baluard-daemon over Unix socket.
    Daemon,
    /// Call baluard-core directly (no daemon).
    Direct,
}

#[derive(Parser)]
#[command(name = "baluard", version, about = "Git-native password manager")]
struct Cli {
    /// Vault path (defaults to current directory).
    #[arg(long, global = true, default_value = ".")]
    vault_path: String,

    /// Target a specific vault by slug (uses --direct mode if not active vault).
    #[arg(long, global = true)]
    vault: Option<String>,

    /// Use baluard-core directly instead of the daemon.
    #[arg(long, global = true)]
    direct: bool,

    /// Daemon socket path (default: platform-specific, see `baluard_core::paths::socket_path`).
    #[arg(long, global = true)]
    socket: Option<String>,

    #[command(subcommand)]
    command: Commands,
}

/// Where the OpenSSH agent setup commands land.
#[derive(Subcommand)]
enum SshAction {
    /// Show daemon and agent endpoint state (default).
    Status,
    /// Start the daemon if it is not running; the agent comes with it.
    Serve,
    /// Install and start an opt-in systemd user unit (Linux).
    Install,
    /// Disable and remove the installed systemd user unit (Linux).
    Uninstall,
    /// Generate an SSH keypair daemon-side.
    Keygen {
        /// mldsa44-ed25519 (post-quantum hybrid, default) | ed25519 | ecdsa256 | ecdsa384 | ecdsa521 | rsa | rsa3072
        #[arg(long, default_value = "mldsa44-ed25519")]
        key_type: String,
        #[arg(long, default_value = "")]
        comment: String,
        /// Also store as a new SSH-key entry with this name.
        #[arg(long)]
        store: Option<String>,
    },
    /// Show or change what this device may do with vault SSH keys.
    Policy {
        /// Turn the SSH agent on for this device.
        #[arg(long)]
        enable: bool,
        /// Turn the SSH agent off for this device.
        #[arg(long)]
        disable: bool,
        /// Sign without asking for approval on every use.
        #[arg(long)]
        auto_approve: bool,
        /// Ask for approval on every sign.
        #[arg(long)]
        no_auto_approve: bool,
    },
}

#[derive(Subcommand)]
enum AgentAction {
    /// List requests waiting for a human decision.
    Pending,
    /// Approve a pending request by id.
    Approve { request_id: String },
    /// Deny a pending request by id.
    Deny { request_id: String },
    /// List live agent grants.
    List,
    /// Revoke every agent grant for this vault.
    Revoke,
    /// Enable or disable agent auto-approval (5m default; --yolo for indefinite).
    AutoApprove {
        /// Turn auto-approval on.
        #[arg(long)]
        on: bool,
        /// Turn auto-approval off.
        #[arg(long)]
        off: bool,
        /// Duration before auto-approval expires (e.g. 5m, 4h, 1h30m). Defaults to 5m.
        #[arg(long)]
        duration: Option<String>,
        /// Keep auto-approval on indefinitely until turned off.
        #[arg(long)]
        yolo: bool,
    },
    /// Show or change what this device may do with vault SSH keys.
    Policy {
        /// Turn the SSH agent on for this device.
        #[arg(long)]
        enable: bool,
        /// Turn the SSH agent off for this device.
        #[arg(long)]
        disable: bool,
        /// Sign without asking for approval on every use.
        #[arg(long)]
        auto_approve: bool,
        /// Ask for approval on every sign.
        #[arg(long)]
        no_auto_approve: bool,
    },
}

/// MCP server subcommands (ADR 0116).
#[derive(Subcommand)]
enum McpAction {
    /// Serve the MCP stdio endpoint for the coding agent that spawned this
    /// process. Access is read-only and human-approved on first connect.
    Serve {
        /// Vault slug to pin the session to (defaults to the active vault).
        #[arg(long)]
        vault: Option<String>,
    },
}

/// Hidden release tooling for the PQ updater anchor (ADR 0117 PQ-2).
/// The seed is a release-machine secret (like the minisign/tauri key) and
/// must never live in the repo; only the verifying key is committed.
#[derive(Subcommand)]
enum UpdateAnchorCommand {
    /// Generate a fresh ML-DSA-87 anchor seed; print the verifying key.
    #[command(hide = true)]
    Keygen {
        /// Where to write the 32-byte seed (hex, 0600).
        #[arg(long)]
        out: std::path::PathBuf,
    },
    /// Produce `<file>.pqsig`, a detached ML-DSA-87 signature sidecar.
    #[command(hide = true)]
    Sign {
        /// File to sign (typically SHA256SUMS).
        file: std::path::PathBuf,
        /// Seed source; defaults to ~/.baluard/pq-anchor.key.
        #[arg(long)]
        key: Option<std::path::PathBuf>,
        /// Release tag bound into the signature (required: the sidecar
        /// must not verify for a different tag than it was minted for).
        #[arg(long)]
        tag: String,
    },
}

#[derive(Subcommand)]
#[allow(clippy::large_enum_variant)] // Pre-existing: Commands has unit + struct variants of widely different sizes
enum Commands {
    /// Show version, daemon, vaults, and SSH agent state at a glance.
    Status,

    /// Inspect and decide agent credential requests (human approver surface).
    Agent {
        #[command(subcommand)]
        action: AgentAction,
    },

    /// Run an MCP (Model Context Protocol) server for coding agents.
    Mcp {
        #[command(subcommand)]
        action: McpAction,
    },

    /// Host the tether rendezvous relay for phones and browser extensions
    /// (ADR 0114). Vault-free; no vault, daemon, or unlock needed.
    Relay {
        /// Listen address (plain HTTP; terminate TLS at your reverse proxy).
        #[arg(long, default_value = "127.0.0.1:6010")]
        listen: String,
        /// Maximum concurrent rooms across all peers.
        #[arg(long, default_value = "256")]
        max_rooms: usize,
        /// Rooms one client IP may create at once.
        #[arg(long, default_value = "4")]
        max_rooms_per_ip: usize,
        /// Honor X-Forwarded-For for per-IP room limits (only behind a proxy).
        #[arg(long)]
        trust_proxy: bool,
    },

    /// Set up the OpenSSH agent the daemon serves for this machine.
    Ssh {
        #[command(subcommand)]
        action: Option<SshAction>,
    },

    /// Create a new vault with master password.
    Init {
        /// KDF profile: mobile-low, desktop-std, desktop-high.
        #[arg(long, default_value = "desktop-std")]
        profile: String,
        /// Display name (shown in sidebar).
        #[arg(long)]
        name: Option<String>,
        /// Vault slug (machine-friendly ID, e.g. "baluard-personal"). Defaults to auto-generated from name.
        #[arg(long)]
        slug: Option<String>,
        /// Theme: light, dark, system.
        #[arg(long)]
        theme: Option<String>,
        /// Language: en, es.
        #[arg(long)]
        lang: Option<String>,
        /// Auto-lock timeout in minutes.
        #[arg(long)]
        auto_lock: Option<u32>,
        /// Create the vault as a FAMILY vault (ADR 0086):
        /// purpose, Shared collection, Guardians group, team shape.
        #[arg(long)]
        family: bool,
        /// Machine-readable output for scripts and test harnesses.
        #[arg(long)]
        json: bool,
    },

    /// Unlock vault in the daemon (verifies master password).
    Unlock,

    /// Lock vault in the daemon (zeroizes keys).
    Lock,

    /// Sync vault with remote. Run bare for a full two-way sync (commit
    /// pending changes, pull, push) on the active vault - the same cycle
    /// the apps' sync button drives.
    Sync {
        #[command(subcommand)]
        action: Option<SyncAction>,
    },

    /// Add a new cipher.
    Add {
        #[command(subcommand)]
        cipher: CipherAddCommand,
    },

    /// Get a cipher by ID or name.
    Get {
        /// Cipher ID or name prefix.
        id: String,
        /// Decrypt and show cipher content (requires master password).
        #[arg(long)]
        decrypt: bool,
        /// Output format for decrypted content.
        #[arg(long, default_value = "quiet")]
        output: String,
        /// Machine-readable JSON output.
        #[arg(long)]
        json: bool,
    },

    /// Run a command with human-approved credentials injected into its environment.
    Run {
        /// Environment injection: NAME=baluard://[vault/]item/field or NAME=ITEM_ID:FIELD.
        #[arg(long = "env", visible_alias = "inject")]
        env: Vec<String>,
        /// Template env file (KEY=baluard://... or literal KEY=VALUE lines). Repeat for multiple files.
        #[arg(long = "env-file")]
        env_file: Vec<std::path::PathBuf>,
        /// Command execution timeout (e.g. 60s, 5m, 1h; default 60s, max 1h).
        #[arg(long)]
        timeout: Option<String>,
        /// Plain-language reason shown on the approval prompt.
        #[arg(long, default_value = "credential access")]
        need: String,
        /// Command and arguments, after --.
        #[arg(last = true, required = true)]
        command: Vec<String>,
    },

    /// Render a configuration template containing {{ baluard://... }} references.
    Inject {
        /// Input template file (defaults to stdin, or pass - for stdin).
        #[arg(short = 'i', long = "in")]
        input: Option<std::path::PathBuf>,
        /// Output file path (written 0600; omit or pass - for stdout).
        #[arg(short = 'o', long = "out")]
        output: Option<std::path::PathBuf>,
        /// Overwrite an existing output file even if modified outside baluard inject.
        #[arg(long)]
        force: bool,
        /// Plain-language reason shown on the approval prompt.
        #[arg(long, default_value = "template injection")]
        need: String,
    },

    /// Read a single field value by reference (baluard://[vault/]item/field) using your unlocked session.
    Read {
        /// Secret reference URI (baluard://[vault/]item/field).
        reference: String,
    },

    /// List all ciphers.
    List {
        /// Show archived entries instead of active ones.
        #[arg(long)]
        archived: bool,
        /// Machine-readable JSON output (metadata only).
        #[arg(long)]
        json: bool,
    },

    /// Delete a cipher by ID.
    Delete {
        /// Cipher ID.
        id: String,
    },

    /// Archive a cipher (hide from main list).
    Archive {
        /// Cipher ID.
        id: String,
    },

    /// Unarchive a cipher (restore to main list).
    Unarchive {
        /// Cipher ID.
        id: String,
    },

    /// Edit an existing cipher.
    Edit {
        /// Cipher ID.
        id: String,
        /// New name.
        #[arg(long)]
        name: Option<String>,
        /// New favorite status.
        #[arg(long)]
        favorite: Option<bool>,
        /// New folder ID.
        #[arg(long)]
        folder: Option<String>,
        /// Replace tags (comma-separated). Use "" to clear all.
        #[arg(long, value_delimiter = ',')]
        tags: Option<Vec<String>>,
    },

    /// Convert an entry to another type. Every value is kept: mapped fields
    /// move to the new type, secrets become hidden fields, the rest moves
    /// into the notes.
    Convert {
        /// Cipher ID.
        id: String,
        /// Target type: login, secureNote, card, identity, bankAccount,
        /// driversLicense, or passport.
        target: String,
    },

    /// Manage enrolled devices.
    Device {
        #[command(subcommand)]
        action: DeviceCommands,
    },

    /// Get or set vault settings.
    Settings {
        #[command(subcommand)]
        action: SettingsAction,
    },

    /// Configure or flush enterprise audit server reporting.
    Audit {
        #[command(subcommand)]
        action: AuditAction,
    },

    /// Active-vault operations.
    Vault {
        #[command(subcommand)]
        action: VaultSubAction,
    },

    /// Manage the trash.
    Trash {
        #[command(subcommand)]
        action: TrashAction,
    },

    /// Search entries by name or username.
    /// Custom Git remote: store the vault's access credentials
    /// (device-local, gitignored, 0600). Present flags update; flags with
    /// empty values clear that field. Absent flags stay untouched.
    Credential {
        #[command(subcommand)]
        action: CredentialsAction,
    },
    Search {
        /// Text to match (case-insensitive substring).
        query: String,
        /// Search every unlocked merge-eligible vault, not just the active one.
        #[arg(long)]
        all: bool,
        /// Search one explicit vault by slug (an organization Space included).
        #[arg(long, value_name = "SLUG")]
        vault: Option<String>,
        /// Machine-readable JSON output (metadata only).
        #[arg(long)]
        json: bool,
    },

    /// Generate a password or passphrase. Printed once, never stored
    /// unless a vault is open (best-effort history, like the apps).
    Generate {
        /// password | passphrase
        #[arg(default_value = "password")]
        kind: String,
        /// Password length.
        #[arg(long)]
        length: Option<usize>,
        /// Passphrase word count.
        #[arg(long)]
        words: Option<usize>,
        /// Exclude uppercase letters.
        #[arg(long)]
        no_upper: bool,
        /// Exclude digits.
        #[arg(long)]
        no_numbers: bool,
        /// Exclude symbols.
        #[arg(long)]
        no_symbols: bool,
        /// Passphrase separator.
        #[arg(long, default_value = "-")]
        sep: String,
    },

    /// Show the live TOTP code for an entry (id or name substring).
    Totp {
        /// Entry id, or a case-insensitive name substring.
        target: String,
    },

    /// Git provider accounts: connect, status, repositories.
    Provider {
        #[command(subcommand)]
        action: ProviderAction,
    },

    /// Space collections: list, create, assign entries, manage grants.
    Collection {
        #[command(subcommand)]
        action: CollectionAction,
    },

    /// Space members and their pending asks (joins, access requests).
    Member {
        #[command(subcommand)]
        action: MemberAction,
    },

    /// Manage shared-folder access groups (admin).
    Group {
        #[command(subcommand)]
        action: GroupAction,
    },

    /// Advisory policy recommendations (admin).
    Policy {
        #[command(subcommand)]
        action: PolicyAction,
    },

    /// Pending sensitive-op approvals (quorum asks) for this vault.
    Approval {
        #[command(subcommand)]
        action: ApprovalAction,
    },

    /// Legacy Contact: hand a trusted person a recovery kit that
    /// opens only after you go quiet.
    Legacy {
        #[command(subcommand)]
        action: LegacyAction,
    },

    /// Space lifecycle: team-shape conversion, purpose, and the
    /// recovery kit.
    Space {
        #[command(subcommand)]
        action: SpaceAction,
    },

    /// Recent share events for this vault.
    Activity {
        /// How many events to show (max 500).
        #[arg(long, default_value_t = 50)]
        limit: u64,
    },

    /// Contact cards and the Level 2 identity check.
    Contact {
        #[command(subcommand)]
        action: ContactAction,
    },

    /// Manage folders.
    Folder {
        #[command(subcommand)]
        action: FolderAction,
    },

    /// Manage tags.
    Tag {
        #[command(subcommand)]
        action: TagAction,
    },

    /// Manage passkeys (FIDO2/WebAuthn credentials).
    Passkey {
        #[command(subcommand)]
        action: PasskeyAction,
    },

    /// Import entries from external format.
    Import {
        /// Format: baluard-encrypted, baluard, bw-json, bw-csv, chrome-csv, firefox-csv, lastpass-csv, 1password-1pux, 1password-csv, keepass-xml.
        format: String,
        /// Path to import file.
        path: String,
    },

    /// Export vault entries.
    Export {
        /// Format: baluard (full backup, default), baluard-encrypted (with --encrypted), bw-json, bw-csv.
        #[arg(short, long, default_value = "baluard")]
        format: String,
        /// Output file path.
        path: String,
        /// Encrypt the backup with a passphrase (.bldbak, restorable into any Baluard vault).
        #[arg(long)]
        encrypted: bool,
        /// Generate a 6-word backup passphrase and print it once (with --encrypted).
        #[arg(long)]
        generate: bool,
        /// Overwrite an existing file without asking (scripting/E2E only).
        #[arg(long)]
        force: bool,
    },

    /// Extract a plaintext migration dump (JSON + attachments) from a backup zip.
    BackupExtract {
        /// Path to the backup zip (a vault-folder zip or a mirror zip).
        zip_path: String,
        /// Output directory for the plaintext dump (created new).
        #[arg(short, long)]
        out: String,
    },

    /// Show password health report (weak, reused, old passwords).
    Health,

    /// Manage file attachments on vault entries.
    Attachment {
        #[command(subcommand)]
        action: AttachmentAction,
    },

    /// Ping the daemon to check connectivity.
    Ping,

    /// Update the CLI + daemon binaries in place from the latest release.
    SelfUpdate,

    /// Release tooling for the PQ updater anchor (hidden; not user surface).
    #[command(subcommand)]
    UpdateAnchor(UpdateAnchorCommand),

    /// Manage vaults (list, switch, prune stale).
    Vaults {
        #[command(subcommand)]
        action: VaultAction,
    },
}

#[derive(Subcommand)]
enum DeviceCommands {
    /// List enrolled devices.
    List,
    /// Show rotation status.
    RotationStatus,
    /// Abort a stalled rotation (requires --direct).
    RotationAbort,
    /// Show current device enrollment details.
    Info,
    /// Enroll this device into an existing vault using the recovery phrase.
    /// Non-destructive: existing devices remain in the registry.
    /// Requires the vault's `enrollment_policy` to be `Personal`.
    EnrollWithPhrase {
        /// The 24-word BIP-39 recovery phrase for the existing vault.
        /// Will prompt if not provided.
        #[arg(long)]
        phrase: Option<String>,
        /// Skip the typed 'enroll' confirmation (scripting/E2E only).
        #[arg(long)]
        yes: bool,
    },
    /// Revoke a device by UUID.
    Revoke {
        /// Device UUID to revoke.
        device_id: String,
    },
    /// Show device update status for the latest vault security protection.
    PqStatus,
    /// Complete the security upgrade across devices and enforce the new floor.
    PqUpgrade {
        /// Remove enrolled devices that have not updated yet so protection can finish.
        #[arg(long)]
        remove_outdated: bool,
    },
}

#[derive(Subcommand)]
enum VaultAction {
    /// Register an already-existing vault directory (e.g. moved from
    /// another machine or restored from a backup) so it appears in the
    /// app again. Non-destructive: no key material is touched. If this
    /// device was never enrolled into the vault, run
    /// `baluard devices enroll-with-phrase` afterwards.
    Add {
        /// Path to the vault directory (must contain a .baluard marker).
        path: String,
        /// Override the registry slug (default: the vault's marker slug).
        #[arg(long)]
        slug: Option<String>,
    },
    /// List all registered vaults with their in-daemon state.
    List,
    /// Switch the active vault (instant if already unlocked;
    /// prompts for the master password if locked).
    Switch {
        /// Vault slug.
        slug: String,
    },
    /// Close a vault: remove it from the daemon's in-memory map.
    /// Keys zeroize once any in-flight request drains. The vault stays
    /// registered; reopen with `baluard vaults switch <slug>`.
    Close {
        /// Vault slug.
        slug: String,
    },
    /// Set the default vault for next launch (persists `active_vault` in
    /// the registry). Distinct from `switch`, which is the live focus change.
    SetDefault {
        /// Vault slug.
        slug: String,
    },
    /// Remove registry entries whose vault directory no longer exists on
    /// disk (e.g. deleted or never-restored `/tmp` test vaults). The vault
    /// files are not touched; only stale registry pointers are dropped.
    /// If the active vault is pruned, the first remaining slug (alphabetical)
    /// is promoted so the daemon still auto-selects on next launch.
    Prune {
        /// Show what would be removed without changing the registry.
        #[arg(long)]
        dry_run: bool,
    },
    /// Detach a vault from Baluard: drop the registry entry so the vault
    /// no longer appears in the app. Without `--delete-from-disk` the
    /// vault directory is left on disk and can be re-attached via
    /// `baluard open <path>`. Works pre-unlock (the vault does not need to
    /// be unlocked or even open in the daemon).
    Detach {
        /// Vault slug.
        slug: String,
        /// Also remove the vault directory from disk. Requires typing the
        /// slug a second time as confirmation. Permanent — no recovery.
        #[arg(long)]
        delete_from_disk: bool,
    },
    /// Copy selected entries from one unlocked vault into another
    /// (family-spaces founding flow: bring items from a personal vault
    /// into a new family vault). Both vaults must be unlocked in the
    /// daemon. The target assigns fresh ids and re-encrypts under its
    /// own keys; filing follows the target's defaults. Attachments are
    /// not copied and are reported.
    CopyItems {
        /// Vault slug to copy FROM.
        source: String,
        /// Vault slug to copy INTO.
        target: String,
        /// Cipher UUID to copy (repeat for several).
        #[arg(long = "cipher")]
        ciphers: Vec<String>,
        /// Copy every entry in the source vault.
        #[arg(long)]
        all: bool,
    },
    /// Re-point a registered vault's sync origin to a new URL without
    /// announcing (S3-8 power-user escape hatch; the admin migrate in
    /// the app is the normal path and every device follows it
    /// automatically). Keyless: no unlock, no key material touched.
    Repoint {
        /// Vault slug.
        slug: String,
        /// New sync address (https://, ssh://, or git@).
        url: String,
    },
    RecoverKit {
        /// Vault slug (the fresh clone of the Space).
        slug: String,
        /// Device name for the recovered device (prompted when omitted).
        device_name: Option<String>,
    },
}

#[derive(Clone, Debug, Subcommand)]
pub enum CredentialsAction {
    /// Store or update credentials for this vault's custom remote.
    Set {
        /// The remote host the token is bound to (release happens only
        /// when the URL host matches).
        #[arg(long)]
        host: String,
        #[arg(long)]
        token: Option<String>,
        #[arg(long)]
        username: Option<String>,
        #[arg(long)]
        ssh_passphrase: Option<String>,
        /// Path to a PEM private key file; contents are stored
        /// device-side (the key never rides git).
        #[arg(long)]
        key_file: Option<String>,
    },
    /// Clear stored credentials (each flag empties that field; with all
    /// secret fields empty the file is removed).
    Clear {
        #[arg(long)]
        token: bool,
        #[arg(long)]
        username: bool,
        #[arg(long)]
        ssh_passphrase: bool,
        #[arg(long)]
        key: bool,
    },
}

#[derive(Subcommand)]
enum SettingsAction {
    /// Show current settings.
    Get,
    /// Set a setting (key=value).
    Set {
        /// Setting key and value (e.g., default_uri_match=host).
        kv: String,
    },
    /// Show space policy knobs (sharing settings).
    SpaceGet,
    /// Set a space policy knob (key=value).
    SpaceSet {
        /// Knob key and value (e.g., guest_enabled=true).
        kv: String,
    },
}

#[derive(Subcommand, Debug, PartialEq, Eq)]
enum AuditAction {
    /// Show enterprise audit reporter status and configuration.
    Status,
    /// Configure the enterprise audit server endpoint.
    Set {
        /// Audit collector base URL (https:// or loopback http://).
        #[arg(long)]
        endpoint_url: String,
        /// Enterprise org ID.
        #[arg(long)]
        org_id: String,
        /// Actor/member ID reported with events.
        #[arg(long)]
        actor_id: String,
        /// Enrolled device ID matching org_roster_keys.
        #[arg(long)]
        device_id: String,
        /// Save configuration in disabled state.
        #[arg(long)]
        disabled: bool,
        /// Maximum events per POST batch (1-100).
        #[arg(long, default_value_t = 100)]
        batch_size: usize,
        /// Background flush interval in seconds.
        #[arg(long, default_value_t = 60)]
        flush_interval_secs: u64,
    },
    /// Disable reporting and delete the saved audit configuration.
    Clear,
    /// Flush queued audit events to the configured server now.
    Flush,
}

#[derive(Subcommand)]
enum VaultSubAction {
    /// Permanently remove every entry, folder and tag from the active
    /// vault (settings, devices and collections survive). Confirmed with
    /// the vault's 24 recovery words.
    Empty {
        /// Also rewrite git history: squash to one signed commit and
        /// force-push, leaving no entry blobs in any commit. Other
        /// devices must re-clone afterwards.
        #[arg(long)]
        rewrite_history: bool,
        /// Recovery phrase (24 words). Prefer the masked prompt; scripts
        /// can use BALUARD_RECOVERY_PHRASE.
        #[arg(long)]
        phrase: Option<String>,
        /// Quiet scripting run: no banner. The phrase is still required.
        #[arg(long)]
        yes: bool,
    },
    /// Rotate this vault's root key. Other enrolled devices adopt the
    /// rekey on their next unlock; the recovery phrase rotates too.
    RotateKey,
}

#[derive(Subcommand)]
enum AttachmentAction {
    /// Upload a file attachment to an entry.
    Upload {
        /// Entry ID.
        item_id: String,
        /// Path to file to attach.
        file: String,
    },
    /// Download an attachment from an entry.
    Download {
        /// Entry ID.
        item_id: String,
        /// Attachment ID.
        attachment_id: String,
        /// Output file path.
        output: String,
    },
    /// Delete an attachment from an entry.
    Delete {
        /// Entry ID.
        item_id: String,
        /// Attachment ID.
        attachment_id: String,
    },
    /// Reclaim encrypted attachment files no entry references anymore.
    Compact,
    /// List attachments on an entry.
    List {
        /// Entry ID.
        item_id: String,
    },
}

#[derive(Subcommand)]
enum TrashAction {
    /// List entries in the trash.
    List,
    /// Restore a trashed entry.
    Restore {
        /// Cipher ID.
        id: String,
    },
    /// Permanently delete trash older than N days (0 = everything).
    Purge {
        /// Age threshold in days.
        #[arg(long, default_value_t = 30)]
        days: u32,
    },
}

#[derive(Subcommand)]
enum ProviderAction {
    /// Connect an account. Device flow where the provider supports it,
    /// otherwise connect with a personal access token (--pat).
    Connect {
        /// github | gitlab | bitbucket | codeberg
        provider: String,
        /// Connect with a personal access token instead of a flow.
        #[arg(long)]
        pat: bool,
        /// Override the instance URL (self-hosted).
        #[arg(long)]
        instance: Option<String>,
        /// Override the OAuth client id.
        #[arg(long)]
        client_id: Option<String>,
    },
    /// Show every provider's connection state.
    List,
    /// Validate one account's stored token against the provider.
    Status { provider: String },
    /// Disconnect and revoke the stored token.
    Disconnect { provider: String },
    /// List the account's repositories.
    Repos { provider: String },
    /// List repositories that carry a Baluard marker.
    VaultRepos { provider: String },
    /// Create a private repository (name normalized, baluard- prefixed).
    CreateRepo { provider: String, name: String },
}

#[derive(Subcommand)]
enum CollectionAction {
    /// List collections with their grants.
    List,
    /// Create a collection.
    Create { name: String },
    /// Assign an entry to a collection; omit --to to unassign.
    Assign {
        /// Entry id, or a case-insensitive name substring.
        cipher: String,
        /// Collection id or exact name.
        #[arg(long)]
        to: Option<String>,
    },
    /// Grant a member or group access to a collection.
    Grant {
        /// Collection id or exact name.
        collection: String,
        /// member | group
        #[arg(long)]
        kind: String,
        #[arg(long)]
        target_id: String,
        /// read | write | manage
        #[arg(long, default_value = "read")]
        access: String,
        /// Expiry as unix seconds.
        #[arg(long)]
        expires_at: Option<u64>,
    },
    /// Delete a collection. Refused while it still has entries.
    Delete {
        /// Collection id or exact name.
        collection: String,
    },
    /// Revoke a member or group's access to a collection.
    Revoke {
        /// Collection id or exact name.
        collection: String,
        /// member | group
        #[arg(long)]
        kind: String,
        #[arg(long)]
        target_id: String,
    },
}

#[derive(Subcommand)]
enum MemberAction {
    /// List members with roles and trust.
    List,
    /// Mint a member invite. The returned code travels to the joiner
    /// out-of-band; pass --username so the joiner's clone seat can be
    /// granted on the connected provider.
    Invite {
        /// editor or viewer (admin requires a verified contact card on
        /// the joiner's side; the owner seat cannot be invited).
        #[arg(long, default_value = "editor")]
        role: String,
        /// Joiner's provider username (grant clone access).
        #[arg(long)]
        username: Option<String>,
    },
    /// Stage a joiner's out-of-band intro reply into the join queue.
    Stage {
        /// The intro code the joiner sent you.
        code: String,
    },
    /// Change a member's role (admin or owner). Keywraps follow the
    /// role: demotion strips the member's Root-Key keywraps, promotion
    /// mints them (admin rank needs a verified contact on the member).
    SetRole {
        /// Member id from `baluard members list`.
        member_id: String,
        /// admin, editor, or viewer.
        role: String,
    },
    /// Replace a member's stolen device in one op: reset with a
    /// replacement invite carrying their grants, optionally revoke and
    /// rekey the stolen devices, and rotate the collections they could
    /// open. The invite code prints once.
    ReplaceDevice {
        /// Member id from `baluard members list`.
        member_id: String,
        /// Skip the revoke-and-rekey leg (reset + rotations only).
        #[arg(long)]
        no_revoke: bool,
    },
    /// Remove members from the vault. Rotates the keys of every
    /// collection they could open. Destructive.
    Remove {
        /// Member ids from `baluard members list`.
        member_ids: Vec<String>,
        /// Confirm without the typed prompt.
        #[arg(long)]
        yes: bool,
        /// Proceed while the provider seat check is unreachable.
        #[arg(long)]
        offline_override: bool,
    },
    /// Reset a member row (lost or stolen device). The member rejoins
    /// with the one-time reset code; groups and grants are pruned and
    /// must be re-granted. Destructive.
    Reset {
        /// Member id from `baluard members list`.
        member_id: String,
        /// Confirm without the typed prompt.
        #[arg(long)]
        yes: bool,
    },
    /// Hand ownership to another member (you keep admin rank).
    Transfer {
        /// Member id from `baluard members list`.
        member_id: String,
        /// Confirm without the typed prompt.
        #[arg(long)]
        yes: bool,
    },
    /// Claim ownership when the owner cannot act (admin rank). On a
    /// family vault this starts the owner's contest window instead of
    /// taking effect immediately.
    Claim {
        /// Member id from `baluard members list`.
        member_id: String,
    },
    /// Show a pending ownership claim against the current owner.
    ContestStatus,
    /// Cancel a pending ownership claim (owner only).
    ContestCancel,
    /// Set or clear a member's email (empty --email clears it).
    SetEmail {
        /// Member id from `baluard members list`.
        member_id: String,
        /// New email, or omit with --clear to remove it.
        #[arg(long)]
        email: Option<String>,
        /// Remove the email instead of setting one.
        #[arg(long)]
        clear: bool,
    },
    /// Flag or unflag a member as a minor (family vaults only).
    SetMinor {
        /// Member id from `baluard members list`.
        member_id: String,
        /// Set the flag; omit to clear it.
        #[arg(long)]
        minor: bool,
    },
    /// File your own departure request. Owners must transfer first.
    Leave,
    /// List pending departure requests (admin).
    Leaves,
    /// Execute an approved departure: removal with tombstone 'left',
    /// collection-key rotation for everything the leaver could open,
    /// and a kit re-issue (new phrase shown once) if a kit existed.
    ApproveLeave {
        /// Member id from `baluard members leaves`.
        member_id: String,
        /// Confirm without the typed prompt.
        #[arg(long)]
        yes: bool,
        /// Proceed while the provider seat check is unreachable.
        #[arg(long)]
        offline_override: bool,
    },
    /// List pending asks: join confirmations and access requests.
    Requests,
    /// Confirm a pending join (the member becomes a space member).
    ApproveJoin {
        /// Join request id from `baluard members requests`.
        req_id: String,
    },
    /// Drop a pending join.
    DenyJoin {
        /// Join request id from `baluard members requests`.
        req_id: String,
    },
    /// Approve a collection access ask. Ids come from
    /// `baluard members requests`.
    Approve {
        request_id: String,
        requester_member_id: String,
    },
    /// Deny a collection access ask.
    Deny {
        request_id: String,
        requester_member_id: String,
    },
}

#[derive(Subcommand)]
enum GroupAction {
    /// List access groups with their members.
    List,
    /// Create an access group. Grants can target it by name.
    Create {
        /// Group name.
        name: String,
    },
    /// Rename a group.
    Rename {
        /// Group id from `baluard groups list`.
        id: String,
        /// New group name.
        name: String,
    },
    /// Delete a group. Access given only through the group is removed.
    Delete {
        /// Group id from `baluard groups list`.
        id: String,
        /// Confirm without the typed prompt.
        #[arg(long)]
        yes: bool,
    },
    /// Add a member to a group.
    AddMember {
        /// Group id from `baluard groups list`.
        id: String,
        /// Member id from `baluard members list`.
        member_id: String,
    },
    /// Remove a member from a group.
    RemoveMember {
        /// Group id from `baluard groups list`.
        id: String,
        /// Member id from `baluard members list`.
        member_id: String,
    },
}

#[derive(Subcommand)]
enum ApprovalAction {
    /// List the sensitive-op asks waiting on this device's approval.
    List,
}

#[derive(Subcommand)]
enum LegacyAction {
    /// Arm Legacy Contact for this vault: hand a contact a recovery
    /// kit that opens only after you go quiet.
    Arm {
        /// Days of silence before your contact can open the vault
        /// (0-365; 14 is the suggested minimum).
        #[arg(long, default_value_t = 30)]
        days: u64,
        /// The kit passphrase. Asked twice when omitted.
        #[arg(long)]
        passphrase: Option<String>,
        /// A short personal note carried in the clear in the kit.
        #[arg(long, default_value = "")]
        letter: String,
        /// Who the kit is for (stored only in your own settings).
        #[arg(long, default_value = "")]
        contact: String,
    },
    /// Show whether Legacy Contact is armed and how the silence
    /// window is running.
    Status,
    /// Refuse a request: the contact loses access and the vault
    /// re-keys immediately.
    Deny,
    /// Turn Legacy Contact off. Nothing is deleted and the vault
    /// does not re-key.
    Disarm,
    /// Hand the kit to someone else: the old kit stops working and
    /// the vault re-keys immediately.
    Replace {
        /// Days of silence for the new kit.
        #[arg(long, default_value_t = 30)]
        days: u64,
        /// The new kit passphrase. Asked twice when omitted.
        #[arg(long)]
        passphrase: Option<String>,
        /// A short personal note carried in the clear in the kit.
        #[arg(long, default_value = "")]
        letter: String,
        /// Who the new kit is for.
        #[arg(long, default_value = "")]
        contact: String,
    },
    /// Show the kit again to send it to your contact.
    Resend,
}

#[derive(Subcommand)]
enum PolicyAction {
    /// List advisory policy recommendations.
    List,
    /// Replace the recommendations with a JSON object. Advisory only:
    /// members see the suggestions, nothing is enforced.
    Set {
        /// JSON object, e.g. '{"share_defaults":"ask"}'.
        json: String,
    },
}

#[derive(Subcommand)]
enum SpaceAction {
    /// Prepare the space (write the member-wrap scaffolding).
    Prepare,
    /// Show the space status report.
    Status,
    /// Convert the vault to team shape (org conversion; needs a
    /// family or organization purpose).
    Flip,
    /// Set the vault purpose: family or org. Immutable once set.
    SetPurpose {
        /// family or org.
        purpose: String,
    },
    /// Enable the Space Recovery Kit (or rotate it, showing the new
    /// phrase once). Second-admin confirmation applies when armed.
    KitEnable,
    /// Disable the recovery kit (needs a kit to exist). Confirm with
    /// --yes or the typed prompt.
    KitDisable {
        /// Confirm without the typed prompt.
        #[arg(long)]
        yes: bool,
    },
    /// Show whether the recovery kit is enabled.
    KitStatus,
    /// Move the vault's git remote to a new clone URL.
    Migrate {
        /// New repository clone URL.
        clone_url: String,
    },
}

#[derive(Subcommand)]
enum ContactAction {
    /// List the address book with trust and verification codes.
    List,
    /// Print this device's card code and verification code.
    MyCard,
    /// Import a contact's card code (lands unverified).
    Import {
        /// The card code they shared out-of-band.
        code: String,
    },
    /// Record the Level 2 check: the codes matched out-of-band.
    Verify {
        /// Identity pubkey from `baluard contacts list`.
        pubkey: String,
    },
    /// Remove a contact from the address book.
    Remove {
        /// Identity pubkey from `baluard contacts list`.
        pubkey: String,
    },
}

#[cfg(feature = "p2p")]
#[derive(Subcommand)]
enum P2pAction {
    /// Enable P2P sync and start the endpoint.
    Enable,
    /// Disable P2P sync and stop the endpoint.
    Disable,
    /// Show P2P sync status and NodeId.
    Status,
    /// Sync directly with an enrolled peer NodeId.
    Sync {
        /// Peer NodeId (Ed25519 public key).
        peer: String,
    },
}

#[derive(Subcommand)]
enum FolderAction {
    /// Create a new folder.
    Create {
        /// Folder name.
        name: String,
    },
    /// List all folders.
    List,
    /// Rename a folder.
    Rename {
        /// Folder ID.
        id: String,
        /// New folder name.
        name: String,
    },
    /// Delete a folder (unassigns all entries).
    Delete {
        /// Folder ID.
        id: String,
    },
}

#[derive(Subcommand)]
enum TagAction {
    /// Create a new tag.
    Create {
        /// Tag name.
        name: String,
    },
    /// List all tags.
    List,
    /// Rename a tag across all entries.
    Rename {
        /// Current tag name.
        old: String,
        /// New tag name.
        new: String,
    },
    /// Delete a tag from all entries.
    Delete {
        /// Tag name.
        name: String,
    },
}

#[derive(Subcommand)]
enum PasskeyAction {
    /// List passkeys, optionally filtered by RP ID.
    List {
        /// Filter by relying party ID (e.g. "github.com").
        #[arg(long)]
        rp_id: Option<String>,
    },
    /// Delete a passkey credential.
    Delete {
        /// Login cipher ID.
        id: String,
        /// Credential ID (base64url) of the passkey to remove.
        #[arg(long)]
        credential_id: String,
    },
    /// Rename a passkey credential.
    Rename {
        /// Login cipher ID.
        id: String,
        /// Credential ID (base64url) of the passkey to rename.
        #[arg(long)]
        credential_id: String,
        /// New name for the passkey.
        name: String,
    },
}

#[derive(Subcommand)]
enum SyncAction {
    /// Initialize git repo for sync.
    Init,
    /// Set remote URL.
    Remote {
        /// Remote URL (HTTPS or SSH).
        #[arg(required_unless_present = "folder")]
        url: Option<String>,
        /// Local folder path for zero-config folder sync (ADR 0112).
        #[arg(long, conflicts_with = "url")]
        folder: Option<std::path::PathBuf>,
    },
    /// Push local changes to remote.
    Push,
    /// Commit pending local changes (no network). The signer is this
    /// device's key; peers verify the commit on their next pull.
    Commit,
    /// Pull remote changes.
    Pull,
    /// Revoke a bad commit via an append-only signed manifest (works
    /// under branch protection; never rewrites history).
    Revoke {
        /// Commit hash to revoke.
        commit: String,
        /// Why this commit is being revoked.
        #[arg(short, long)]
        reason: String,
    },
    /// Show sync status.
    Status,
    /// Manage optional P2P sync (ADR 0113).
    #[cfg(feature = "p2p")]
    P2p {
        #[command(subcommand)]
        action: P2pAction,
    },
    /// Custom Git remote: test the connection (an ls-remote pre-flight).
    Probe {
        /// The repository URL to test.
        url: String,
        #[arg(long)]
        token: Option<String>,
        #[arg(long)]
        username: Option<String>,
        #[arg(long)]
        ssh_passphrase: Option<String>,
        /// PEM private key material (device file or paste).
        #[arg(long)]
        key_file: Option<String>,
    },
    /// Custom Git remote: bless an SSH host key the daemon observed.
    Trust { attempt_id: String },
    /// Show commit log.
    Log {
        /// Number of commits to show.
        #[arg(long, default_value = "10")]
        limit: usize,
    },
    /// Clone a remote vault from a provider (daemon only).
    Clone {
        /// Provider: github, gitlab, bitbucket, or codeberg.
        provider: String,
        /// Repository full name (e.g. user/vault).
        repo: String,
        /// Override the local slug (default: repo name).
        #[arg(long)]
        slug: Option<String>,
    },
    /// Clone a vault from a plain git URL (daemon only). Auth comes from
    /// your own git setup (ssh-agent for ssh://, a connected provider
    /// token or BALUARD_GIT_TOKEN for https) — Baluard stores nothing.
    CloneUrl {
        /// Git clone URL (https://, ssh://, or git@host:path).
        #[arg(required_unless_present = "folder")]
        url: Option<String>,
        /// Local folder path containing a bare `<slug>.git` repo (ADR 0112).
        #[arg(long, conflicts_with_all = ["url", "provider"])]
        folder: Option<std::path::PathBuf>,
        /// Override the local slug (default: last URL path segment).
        #[arg(long)]
        slug: Option<String>,
        /// Hint the provider whose stored token should authenticate an
        /// https clone (github, gitlab, bitbucket, or codeberg).
        #[arg(long)]
        provider: Option<String>,
    },
}

// ── Cipher Add Subcommands ─────────────────────────────────────────────────

#[derive(Subcommand)]
enum CipherAddCommand {
    /// Add a login entry (username, password, URI).
    Login {
        #[arg(long)]
        name: String,
        /// Username.
        #[arg(long)]
        username: Option<String>,
        /// Password (omitted = interactive prompt).
        #[arg(long)]
        password: Option<String>,
        /// URI.
        #[arg(long)]
        uri: Option<String>,
        /// TOTP URI (otpauth://...).
        #[arg(long)]
        totp_uri: Option<String>,
        /// Notes.
        #[arg(long)]
        notes: Option<String>,
        /// Folder ID.
        #[arg(long)]
        folder: Option<String>,
        /// Tags (comma-separated).
        #[arg(long, value_delimiter = ',')]
        tags: Vec<String>,
        /// Mark as favorite.
        #[arg(long, default_value_t = false)]
        favorite: bool,
    },

    /// Add a payment card.
    Card {
        #[arg(long)]
        name: String,
        /// Cardholder name.
        #[arg(long)]
        cardholder_name: Option<String>,
        /// Card brand (Visa, Mastercard, etc).
        #[arg(long)]
        brand: Option<String>,
        /// Card number.
        #[arg(long)]
        number: Option<String>,
        /// Expiration month.
        #[arg(long)]
        exp_month: Option<String>,
        /// Expiration year.
        #[arg(long)]
        exp_year: Option<String>,
        /// CVV/CVC.
        #[arg(long)]
        code: Option<String>,
        /// Notes.
        #[arg(long)]
        notes: Option<String>,
        /// Folder ID.
        #[arg(long)]
        folder: Option<String>,
        /// Tags (comma-separated).
        #[arg(long, value_delimiter = ',')]
        tags: Vec<String>,
        /// Mark as favorite.
        #[arg(long, default_value_t = false)]
        favorite: bool,
    },

    /// Add a secure note.
    #[command(visible_alias = "note")]
    SecureNote {
        #[arg(long)]
        name: String,
        /// Note content.
        #[arg(long)]
        notes: Option<String>,
        /// Folder ID.
        #[arg(long)]
        folder: Option<String>,
        /// Tags (comma-separated).
        #[arg(long, value_delimiter = ',')]
        tags: Vec<String>,
        /// Mark as favorite.
        #[arg(long, default_value_t = false)]
        favorite: bool,
    },

    /// Add an identity record.
    Identity {
        #[arg(long)]
        name: String,
        #[arg(long)]
        title: Option<String>,
        #[arg(long)]
        first_name: Option<String>,
        #[arg(long)]
        middle_name: Option<String>,
        #[arg(long)]
        last_name: Option<String>,
        #[arg(long)]
        username: Option<String>,
        #[arg(long)]
        company: Option<String>,
        #[arg(long)]
        email: Option<String>,
        #[arg(long)]
        phone: Option<String>,
        #[arg(long)]
        address1: Option<String>,
        #[arg(long)]
        address2: Option<String>,
        #[arg(long)]
        address3: Option<String>,
        #[arg(long)]
        city: Option<String>,
        #[arg(long)]
        state: Option<String>,
        #[arg(long)]
        postal_code: Option<String>,
        #[arg(long)]
        country: Option<String>,
        /// Notes.
        #[arg(long)]
        notes: Option<String>,
        /// Folder ID.
        #[arg(long)]
        folder: Option<String>,
        /// Tags (comma-separated).
        #[arg(long, value_delimiter = ',')]
        tags: Vec<String>,
        /// Mark as favorite.
        #[arg(long, default_value_t = false)]
        favorite: bool,
    },

    /// Add an SSH key.
    #[command(visible_alias = "ssh")]
    SshKey {
        #[arg(long)]
        name: String,
        /// Public key (OpenSSH format).
        #[arg(long)]
        public_key: Option<String>,
        /// Private key (PEM format).
        #[arg(long)]
        private_key: Option<String>,
        /// Key fingerprint.
        #[arg(long)]
        fingerprint: Option<String>,
        /// Opt this key in to the daemon's SSH agent serve.
        #[arg(long, default_value_t = false)]
        serve_via_agent: bool,
        /// Notes.
        #[arg(long)]
        notes: Option<String>,
        /// Folder ID.
        #[arg(long)]
        folder: Option<String>,
        /// Tags (comma-separated).
        #[arg(long, value_delimiter = ',')]
        tags: Vec<String>,
        /// Mark as favorite.
        #[arg(long, default_value_t = false)]
        favorite: bool,
    },

    /// Add a bank account.
    #[command(visible_alias = "bank")]
    BankAccount {
        #[arg(long)]
        name: String,
        #[arg(long)]
        bank_name: Option<String>,
        #[arg(long)]
        name_on_account: Option<String>,
        #[arg(long)]
        account_type: Option<String>,
        #[arg(long)]
        account_number: Option<String>,
        #[arg(long)]
        routing_number: Option<String>,
        #[arg(long)]
        branch_number: Option<String>,
        #[arg(long)]
        swift_code: Option<String>,
        #[arg(long)]
        iban: Option<String>,
        /// Notes.
        #[arg(long)]
        notes: Option<String>,
        /// Folder ID.
        #[arg(long)]
        folder: Option<String>,
        /// Tags (comma-separated).
        #[arg(long, value_delimiter = ',')]
        tags: Vec<String>,
        /// Mark as favorite.
        #[arg(long, default_value_t = false)]
        favorite: bool,
    },

    /// Add a driver's license.
    #[command(visible_alias = "license")]
    DriversLicense {
        #[arg(long)]
        name: String,
        #[arg(long)]
        first_name: Option<String>,
        #[arg(long)]
        middle_name: Option<String>,
        #[arg(long)]
        last_name: Option<String>,
        #[arg(long)]
        date_of_birth: Option<String>,
        #[arg(long)]
        license_number: Option<String>,
        #[arg(long)]
        issuing_country: Option<String>,
        #[arg(long)]
        issuing_state: Option<String>,
        #[arg(long)]
        issue_date: Option<String>,
        #[arg(long)]
        expiration_date: Option<String>,
        /// Notes.
        #[arg(long)]
        notes: Option<String>,
        /// Folder ID.
        #[arg(long)]
        folder: Option<String>,
        /// Tags (comma-separated).
        #[arg(long, value_delimiter = ',')]
        tags: Vec<String>,
        /// Mark as favorite.
        #[arg(long, default_value_t = false)]
        favorite: bool,
    },

    /// Add a passport.
    Passport {
        #[arg(long)]
        name: String,
        #[arg(long)]
        surname: Option<String>,
        #[arg(long)]
        given_name: Option<String>,
        #[arg(long)]
        date_of_birth: Option<String>,
        #[arg(long)]
        sex: Option<String>,
        #[arg(long)]
        birth_place: Option<String>,
        #[arg(long)]
        nationality: Option<String>,
        #[arg(long)]
        passport_number: Option<String>,
        #[arg(long)]
        issuing_country: Option<String>,
        #[arg(long)]
        issue_date: Option<String>,
        #[arg(long)]
        expiration_date: Option<String>,
        /// Notes.
        #[arg(long)]
        notes: Option<String>,
        /// Folder ID.
        #[arg(long)]
        folder: Option<String>,
        /// Tags (comma-separated).
        #[arg(long, value_delimiter = ',')]
        tags: Vec<String>,
        /// Mark as favorite.
        #[arg(long, default_value_t = false)]
        favorite: bool,
    },

    /// Add a cipher from a CipherInput JSON file (use - for stdin).
    Json {
        /// Path to JSON file, or - for stdin.
        path: String,
    },
}

/// Parse a folder ID string into a UUID, returning a descriptive error on failure.
fn parse_folder_id(
    folder: Option<&String>,
) -> Result<Option<uuid::Uuid>, Box<dyn std::error::Error>> {
    folder
        .map(|f| {
            uuid::Uuid::parse_str(f).map_err(|e| format!("Invalid folder UUID '{f}': {e}").into())
        })
        .transpose()
}

/// Build a CipherInput from a CipherAddCommand subcommand.
fn build_cipher_input(cipher: CipherAddCommand) -> Result<CipherInput, Box<dyn std::error::Error>> {
    match cipher {
        CipherAddCommand::Json { path } => {
            let json_str = if path == "-" {
                use std::io::Read;
                let mut buf = String::new();
                std::io::stdin().read_to_string(&mut buf)?;
                buf
            } else {
                std::fs::read_to_string(&path)?
            };
            serde_json::from_str(&json_str)
                .map_err(|e| format!("Invalid CipherInput JSON: {e}").into())
        }
        CipherAddCommand::Login {
            name,
            username,
            password,
            uri,
            totp_uri,
            notes,
            folder,
            tags,
            favorite,
        } => {
            let cipher_password = match password {
                Some(p) => {
                    commands::warn_argv_secret("--password");
                    Some(p)
                }
                None if std::env::var_os("BALUARD_NO_PROMPT").is_some() => None,
                None => {
                    let pw = commands::prompt_password("Password: ")?;
                    if pw.is_empty() { None } else { Some(pw) }
                }
            };
            if totp_uri.is_some() {
                commands::warn_argv_secret("--totp-uri");
            }
            Ok(CipherInput {
                name,
                folder_id: parse_folder_id(folder.as_ref())?,
                collection_id: None,
                kind: CipherKind::Login(LoginData {
                    username,
                    password: cipher_password,
                    uris: uri
                        .map(|u| vec![baluard_core::types::LoginUri::new(u)])
                        .unwrap_or_default(),
                    totp_uri,
                    autofill_on_page_load: false,
                    password_revision_date: None,
                    fido2_credentials: None,
                    favicon: None,
                }),
                favorite,
                notes,
                custom_fields: vec![],
                created_at: None,
                password_history: vec![],
                attachments: vec![],
                archived: false,
                reprompt: false,
                tags,
            })
        }
        CipherAddCommand::Card {
            name,
            cardholder_name,
            brand,
            number,
            exp_month,
            exp_year,
            code,
            notes,
            folder,
            tags,
            favorite,
        } => {
            if number.is_some() {
                commands::warn_argv_secret("--number");
            }
            if code.is_some() {
                commands::warn_argv_secret("--code");
            }
            Ok(CipherInput {
                name,
                folder_id: parse_folder_id(folder.as_ref())?,
                collection_id: None,
                kind: CipherKind::Card(baluard_core::types::CardData {
                    cardholder_name,
                    brand,
                    number,
                    exp_month,
                    exp_year,
                    code,
                }),
                favorite,
                notes,
                custom_fields: vec![],
                created_at: None,
                password_history: vec![],
                attachments: vec![],
                archived: false,
                reprompt: false,
                tags,
            })
        }
        CipherAddCommand::SecureNote {
            name,
            notes,
            folder,
            tags,
            favorite,
        } => Ok(CipherInput {
            name,
            folder_id: parse_folder_id(folder.as_ref())?,
            collection_id: None,
            kind: CipherKind::SecureNote,
            favorite,
            notes,
            custom_fields: vec![],
            created_at: None,
            password_history: vec![],
            attachments: vec![],
            archived: false,
            reprompt: false,
            tags,
        }),
        CipherAddCommand::Identity {
            name,
            title,
            first_name,
            middle_name,
            last_name,
            username,
            company,
            email,
            phone,
            address1,
            address2,
            address3,
            city,
            state,
            postal_code,
            country,
            notes,
            folder,
            tags,
            favorite,
        } => Ok(CipherInput {
            name,
            folder_id: parse_folder_id(folder.as_ref())?,
            collection_id: None,
            kind: CipherKind::Identity(baluard_core::types::IdentityData {
                title,
                first_name,
                middle_name,
                last_name,
                username,
                company,
                email,
                phone,
                address1,
                address2,
                address3,
                city,
                state,
                postal_code,
                country,
                ssn: None,
                passport_number: None,
                license_number: None,
            }),
            favorite,
            notes,
            custom_fields: vec![],
            created_at: None,
            password_history: vec![],
            attachments: vec![],
            archived: false,
            reprompt: false,
            tags,
        }),
        CipherAddCommand::SshKey {
            name,
            public_key,
            private_key,
            fingerprint,
            serve_via_agent,
            notes,
            folder,
            tags,
            favorite,
        } => {
            if private_key.is_some() {
                commands::warn_argv_secret("--private-key");
            }
            Ok(CipherInput {
                name,
                folder_id: parse_folder_id(folder.as_ref())?,
                collection_id: None,
                kind: CipherKind::SshKey(baluard_core::types::SshKeyData {
                    public_key,
                    private_key,
                    key_fingerprint: fingerprint,
                    serve_via_agent,
                }),
                favorite,
                notes,
                custom_fields: vec![],
                created_at: None,
                password_history: vec![],
                attachments: vec![],
                archived: false,
                reprompt: false,
                tags,
            })
        }
        CipherAddCommand::BankAccount {
            name,
            bank_name,
            name_on_account,
            account_type,
            account_number,
            routing_number,
            branch_number,
            swift_code,
            iban,
            notes,
            folder,
            tags,
            favorite,
        } => {
            if account_number.is_some() {
                commands::warn_argv_secret("--account-number");
            }
            if routing_number.is_some() {
                commands::warn_argv_secret("--routing-number");
            }
            if branch_number.is_some() {
                commands::warn_argv_secret("--branch-number");
            }
            if swift_code.is_some() {
                commands::warn_argv_secret("--swift-code");
            }
            if iban.is_some() {
                commands::warn_argv_secret("--iban");
            }
            Ok(CipherInput {
                name,
                folder_id: parse_folder_id(folder.as_ref())?,
                collection_id: None,
                kind: CipherKind::BankAccount(baluard_core::types::BankAccountData {
                    bank_name,
                    name_on_account,
                    account_type,
                    account_number,
                    routing_number,
                    branch_number,
                    swift_code,
                    iban,
                    pin: None,
                    bank_contact_phone: None,
                }),
                favorite,
                notes,
                custom_fields: vec![],
                created_at: None,
                password_history: vec![],
                attachments: vec![],
                archived: false,
                reprompt: false,
                tags,
            })
        }
        CipherAddCommand::DriversLicense {
            name,
            first_name,
            middle_name,
            last_name,
            date_of_birth,
            license_number,
            issuing_country,
            issuing_state,
            issue_date,
            expiration_date,
            notes,
            folder,
            tags,
            favorite,
        } => Ok(CipherInput {
            name,
            folder_id: parse_folder_id(folder.as_ref())?,
            collection_id: None,
            kind: CipherKind::DriversLicense(baluard_core::types::DriversLicenseData {
                first_name,
                middle_name,
                last_name,
                date_of_birth,
                license_number,
                issuing_country,
                issuing_state,
                issue_date,
                expiration_date,
                issuing_authority: None,
                license_class: None,
            }),
            favorite,
            notes,
            custom_fields: vec![],
            created_at: None,
            password_history: vec![],
            attachments: vec![],
            archived: false,
            reprompt: false,
            tags,
        }),
        CipherAddCommand::Passport {
            name,
            surname,
            given_name,
            date_of_birth,
            sex,
            birth_place,
            nationality,
            passport_number,
            issuing_country,
            issue_date,
            expiration_date,
            notes,
            folder,
            tags,
            favorite,
        } => Ok(CipherInput {
            name,
            folder_id: parse_folder_id(folder.as_ref())?,
            collection_id: None,
            kind: CipherKind::Passport(baluard_core::types::PassportData {
                surname,
                given_name,
                date_of_birth,
                sex,
                birth_place,
                nationality,
                passport_number,
                issuing_country,
                issue_date,
                expiration_date,
                passport_type: None,
                national_identification_number: None,
                issuing_authority: None,
            }),
            favorite,
            notes,
            custom_fields: vec![],
            created_at: None,
            password_history: vec![],
            attachments: vec![],
            archived: false,
            reprompt: false,
            tags,
        }),
    }
}

fn main() {
    // Install the OS-keyring keystore (BL0126); unavailable keyrings
    // degrade per call to the warned passphrase mode.
    if baluard_core::vault::creation::keyring_keystore_available() {
        baluard_core::vault::creation::set_global_keystore(std::sync::Arc::new(
            baluard_core::vault::creation::KeyringKeystore,
        ));
    }

    // HID-enumerate child mode (hwkey::fido): must run before any CLI
    // state exists; a parent spawns us to keep IOKit crashes out of the
    // calling process.
    #[cfg(feature = "fido2")]
    if std::env::args_os().any(|a| a == baluard_core::hwkey::fido::ENUMERATE_FLAG) {
        baluard_core::hwkey::fido::run_enumerate_child();
    }

    // Load `.env` from cwd (and parents) into process env at startup.
    // `dotenvy` returns `Err` if no `.env` is present — the expected case
    // in CI / production installs. Real env vars take precedence over the
    // file. The `.env` file is gitignored; `.env.example` documents the
    // recognised variables.
    #[cfg(debug_assertions)]
    let _ = dotenvy::dotenv();

    // Hardware-backed key seal: --direct opens sealed device files in
    // this process, so it needs the same stores the daemon registers
    // (platform chip when built with hw-seal, FIDO2 when built with
    // fido2). Without a store every SealedHw vault fails closed.
    if let Some(store) = baluard_core::hwkey::platform_store() {
        baluard_core::hwkey::install(store);
    }
    #[cfg(feature = "fido2")]
    baluard_core::hwkey::install(baluard_core::hwkey::fido::store());

    let cli = Cli::parse();

    // Daily update check + notice; skipped for self-update (it fetches on
    // its own) and run (D80 agents parse output, no noise).
    if !matches!(
        cli.command,
        Commands::SelfUpdate
            | Commands::Run { .. }
            | Commands::Inject { .. }
            | Commands::Relay { .. }
    ) {
        update::startup_notice();
    }

    // Resolve --vault flag.
    //
    // Phase 6 / M2: under the keep-unlocked / switch-pointer model the daemon
    // holds every opened vault in a map. `--vault <slug>` now routes each
    // request to that vault via the proto `slug` field WITHOUT mutating the
    // global active pointer or the registry — so read-only commands like
    // `baluard --vault work list` are side-effect-free and don't race a
    // concurrently-running desktop. If the daemon is unreachable we fall
    // back to direct mode (preserves single-shot scripting).
    let vault_path = if let Some(ref vault_slug) = cli.vault {
        match baluard_core::vault::registry::VaultRegistry::load() {
            Ok(reg) => match reg.get(vault_slug) {
                Some(entry) => entry.path.to_string_lossy().into_owned(),
                None => {
                    eprintln!("error: vault '{vault_slug}' not found in registry");
                    std::process::exit(1);
                }
            },
            Err(e) => {
                eprintln!("error: failed to load registry: {e}");
                std::process::exit(1);
            }
        }
    } else {
        cli.vault_path.clone()
    };

    // If --vault <slug> was given, install the per-request slug override so
    // every daemon call targets that vault without a global switch. Then pick
    // the connect mode: --direct wins if explicitly asked or if the daemon is
    // unreachable. Otherwise stay in daemon mode and let per-request slug
    // routing do the targeting.
    // D80: a self-declared agent must use the scoped approval path instead
    // of the stored user session token.
    if std::env::var("BALUARD_AGENT").ok().as_deref() == Some("1")
        && !matches!(&cli.command, Commands::Run { .. } | Commands::Inject { .. })
    {
        eprintln!(
            "{}",
            serde_json::json!({"error": "BALUARD_AGENT=1 requires `baluard run --inject ... -- <cmd>`"})
        );
        std::process::exit(1);
    }

    let forced_direct = if matches!(
        &cli.command,
        Commands::Run { .. } | Commands::Inject { .. } | Commands::BackupExtract { .. }
    ) {
        // D80 run refuses --direct/--socket in its handler; do not even ping
        // a caller-selected daemon before that refusal. backup-extract is
        // fully offline and must never reach a daemon socket.
        false
    } else if cli.direct {
        true
    } else if let Some(ref vault_slug) = cli.vault {
        // Install the override (idempotent — single process).
        client::set_vault_slug_override(vault_slug);
        if client::request_to("ping", "", cli.socket.as_deref()).is_err() {
            eprintln!(
                "Daemon is not running or unreachable; start the daemon or pass --direct explicitly"
            );
            std::process::exit(1);
        }
        false
    } else {
        false
    };
    let mode = if forced_direct {
        ConnectMode::Direct
    } else {
        ConnectMode::Daemon
    };

    let result = match cli.command {
        Commands::Mcp {
            action: McpAction::Serve { vault },
        } => mcp_stdio::run(vault)
            .map_err(|e| -> Box<dyn std::error::Error> { e.to_string().into() }),
        Commands::Relay {
            listen,
            max_rooms,
            max_rooms_per_ip,
            trust_proxy,
        } => commands::relay::run(commands::relay::RelayArgs {
            listen,
            max_rooms,
            max_rooms_per_ip,
            trust_proxy,
        }),
        Commands::Agent { action } => {
            commands::agent::handle_agent_action(action, cli.socket.as_deref())
        }
        Commands::Ssh { action } => {
            commands::ssh::handle(action.unwrap_or(SshAction::Status), cli.socket.as_deref())
        }
        // Init always direct (creates vault on disk)
        Commands::Init {
            profile,
            name,
            slug,
            theme,
            lang,
            auto_lock,
            family,
            json,
        } => commands::handle_init(
            &cli.vault_path,
            &profile,
            name,
            slug,
            theme,
            lang,
            auto_lock,
            family,
            json,
        ),

        // Vault lifecycle
        Commands::Unlock => commands::handle_unlock(mode, &vault_path, cli.socket.as_deref()),
        Commands::Lock => commands::handle_lock(mode, cli.socket.as_deref()),

        // Sync: daemon-first with direct fallback
        Commands::Sync { action } => match action {
            None => commands::handle_sync_auto(mode, &vault_path, cli.socket.as_deref()),
            Some(SyncAction::Init) => {
                commands::handle_sync_init(mode, &vault_path, cli.socket.as_deref())
            }
            Some(SyncAction::Remote { url, folder }) => commands::handle_sync_remote(
                mode,
                &vault_path,
                cli.socket.as_deref(),
                url.as_deref(),
                folder.as_deref(),
            ),
            Some(SyncAction::Push) => {
                commands::handle_sync_push(mode, &vault_path, cli.socket.as_deref())
            }
            Some(SyncAction::Commit) => commands::handle_sync_commit(&vault_path),
            Some(SyncAction::Pull) => {
                commands::handle_sync_pull(mode, &vault_path, cli.socket.as_deref())
            }
            Some(SyncAction::Revoke { commit, reason }) => commands::handle_sync_revoke(
                mode,
                &vault_path,
                cli.socket.as_deref(),
                &commit,
                &reason,
            ),
            Some(SyncAction::Status) => {
                commands::handle_sync_status(mode, &vault_path, cli.socket.as_deref())
            }
            #[cfg(feature = "p2p")]
            Some(SyncAction::P2p { action }) => match action {
                P2pAction::Enable => {
                    commands::handle_sync_p2p(mode, cli.socket.as_deref(), "enable", "")
                }
                P2pAction::Disable => {
                    commands::handle_sync_p2p(mode, cli.socket.as_deref(), "disable", "")
                }
                P2pAction::Status => {
                    commands::handle_sync_p2p(mode, cli.socket.as_deref(), "status", "")
                }
                P2pAction::Sync { peer } => {
                    commands::handle_sync_p2p(mode, cli.socket.as_deref(), "sync", &peer)
                }
            },
            Some(SyncAction::Probe {
                url,
                token,
                username,
                ssh_passphrase,
                key_file,
            }) => commands::handle_git_probe(
                mode,
                cli.socket.as_deref(),
                &url,
                token,
                username,
                ssh_passphrase,
                key_file,
            ),
            Some(SyncAction::Trust { attempt_id }) => {
                commands::handle_git_trust(mode, cli.socket.as_deref(), &attempt_id)
            }
            Some(SyncAction::Log { limit }) => {
                commands::handle_sync_log(mode, &vault_path, cli.socket.as_deref(), limit)
            }
            Some(SyncAction::Clone {
                provider,
                repo,
                slug,
            }) => commands::handle_sync_clone(
                mode,
                &vault_path,
                cli.socket.as_deref(),
                &provider,
                &repo,
                slug.as_deref(),
            ),
            Some(SyncAction::CloneUrl {
                url,
                folder,
                slug,
                provider,
            }) => commands::handle_sync_clone_url(
                mode,
                cli.socket.as_deref(),
                url.as_deref(),
                folder.as_deref(),
                slug.as_deref(),
                provider.as_deref(),
            ),
        },

        // Cipher CRUD: daemon-first with direct fallback
        Commands::Add { cipher } => match build_cipher_input(cipher) {
            Ok(input) => commands::handle_add(mode, &vault_path, cli.socket.as_deref(), input),
            Err(e) => Err(e),
        },
        Commands::Get {
            id,
            decrypt,
            output,
            json,
        } => commands::handle_get(
            mode,
            &vault_path,
            cli.socket.as_deref(),
            &id,
            decrypt,
            &output,
            json,
        ),
        Commands::Run {
            env,
            env_file,
            timeout,
            need,
            command,
        } => commands::agent::handle_run(
            cli.direct,
            cli.socket.as_deref(),
            &env,
            &env_file,
            timeout.as_deref(),
            &need,
            &command,
        ),
        Commands::Inject {
            input,
            output,
            force,
            need,
        } => commands::agent::handle_inject(
            cli.direct,
            cli.socket.as_deref(),
            input.as_deref(),
            output.as_deref(),
            force,
            &need,
        ),
        Commands::Read { reference } => {
            commands::agent::handle_read(mode, cli.socket.as_deref(), &reference)
        }
        Commands::List { archived, json } => {
            commands::handle_list(mode, &vault_path, cli.socket.as_deref(), archived, json)
        }
        Commands::Delete { id } => {
            commands::handle_delete(mode, &vault_path, cli.socket.as_deref(), &id)
        }

        Commands::Archive { id } => {
            commands::handle_archive(mode, &vault_path, cli.socket.as_deref(), &id)
        }

        Commands::Unarchive { id } => {
            commands::handle_unarchive(mode, &vault_path, cli.socket.as_deref(), &id)
        }

        Commands::Edit {
            id,
            name,
            favorite,
            folder,
            tags,
        } => commands::handle_edit(
            mode,
            &vault_path,
            cli.socket.as_deref(),
            &id,
            name,
            favorite,
            folder,
            tags,
        ),

        Commands::Convert { id, target } => {
            commands::handle_convert(mode, &vault_path, cli.socket.as_deref(), &id, &target)
        }

        // Devices
        Commands::Device { action } => match action {
            DeviceCommands::List => {
                commands::handle_devices(mode, &vault_path, cli.socket.as_deref())
            }
            DeviceCommands::RotationStatus => {
                commands::handle_rotation_status(mode, &vault_path, cli.socket.as_deref())
            }
            DeviceCommands::RotationAbort => {
                commands::handle_rotation_abort(mode, &vault_path, cli.socket.as_deref())
            }
            DeviceCommands::Info => {
                commands::handle_device_info(mode, &vault_path, cli.socket.as_deref())
            }
            DeviceCommands::EnrollWithPhrase { phrase, yes } => {
                commands::handle_enroll_with_phrase(
                    mode,
                    &vault_path,
                    phrase.as_deref(),
                    yes,
                    cli.socket.as_deref(),
                )
            }
            DeviceCommands::Revoke { device_id } => {
                commands::handle_device_revoke(mode, &vault_path, cli.socket.as_deref(), &device_id)
            }
            DeviceCommands::PqStatus => {
                commands::handle_pq_status(mode, &vault_path, cli.socket.as_deref())
            }
            DeviceCommands::PqUpgrade { remove_outdated } => commands::handle_pq_upgrade(
                mode,
                &vault_path,
                cli.socket.as_deref(),
                remove_outdated,
            ),
        },

        // Settings
        Commands::Settings { action } => match action {
            SettingsAction::Get => commands::handle_settings_get(mode, cli.socket.as_deref()),
            SettingsAction::Set { kv } => {
                commands::handle_settings_set(mode, cli.socket.as_deref(), &kv)
            }
            SettingsAction::SpaceGet => {
                commands::handle_space_settings_get(mode, cli.socket.as_deref())
            }
            SettingsAction::SpaceSet { kv } => {
                commands::handle_space_settings_set(mode, cli.socket.as_deref(), &kv)
            }
        },

        Commands::Audit { action } => match action {
            AuditAction::Status => commands::handle_audit_status(mode, cli.socket.as_deref()),
            AuditAction::Set {
                endpoint_url,
                org_id,
                actor_id,
                device_id,
                disabled,
                batch_size,
                flush_interval_secs,
            } => commands::handle_audit_set(
                mode,
                cli.socket.as_deref(),
                &endpoint_url,
                &org_id,
                &actor_id,
                &device_id,
                !disabled,
                batch_size,
                flush_interval_secs,
            ),
            AuditAction::Clear => commands::handle_audit_clear(mode, cli.socket.as_deref()),
            AuditAction::Flush => commands::handle_audit_flush(mode, cli.socket.as_deref()),
        },

        Commands::Credential { action } => {
            commands::handle_credentials(mode, cli.socket.as_deref(), action)
        }
        Commands::Search {
            query,
            all,
            vault,
            json,
        } => commands::handle_search(
            mode,
            cli.socket.as_deref(),
            &query,
            all,
            vault.as_deref(),
            json,
        ),

        Commands::Generate {
            kind,
            length,
            words,
            no_upper,
            no_numbers,
            no_symbols,
            sep,
        } => commands::handle_generate(
            mode,
            cli.socket.as_deref(),
            &kind,
            length,
            words,
            no_upper,
            no_numbers,
            no_symbols,
            &sep,
        ),

        Commands::Totp { target } => commands::handle_totp(mode, cli.socket.as_deref(), &target),

        Commands::Provider { action } => {
            commands::handle_provider(mode, cli.socket.as_deref(), &action)
        }

        Commands::Collection { action } => {
            commands::handle_collections(mode, cli.socket.as_deref(), &action)
        }

        Commands::Member { action } => {
            commands::handle_members(mode, cli.socket.as_deref(), &action)
        }

        Commands::Group { action } => commands::handle_groups(mode, cli.socket.as_deref(), &action),

        Commands::Policy { action } => {
            commands::handle_policies(mode, cli.socket.as_deref(), &action)
        }

        Commands::Approval { action } => {
            commands::handle_approvals(mode, cli.socket.as_deref(), &action)
        }

        Commands::Legacy { action } => {
            commands::handle_legacy(mode, cli.socket.as_deref(), &action)
        }

        Commands::Space { action } => commands::handle_space(mode, cli.socket.as_deref(), &action),

        Commands::Activity { limit } => {
            commands::handle_activity(mode, cli.socket.as_deref(), limit)
        }

        Commands::Contact { action } => {
            commands::handle_contacts(mode, cli.socket.as_deref(), &action)
        }

        Commands::Vault { action } => match action {
            VaultSubAction::Empty {
                rewrite_history,
                phrase,
                yes,
            } => commands::handle_vault_empty(
                mode,
                &vault_path,
                cli.socket.as_deref(),
                rewrite_history,
                phrase.as_deref(),
                yes,
            ),
            VaultSubAction::RotateKey => commands::handle_rotate_root(mode, cli.socket.as_deref()),
        },

        Commands::Trash { action } => match action {
            TrashAction::List => {
                commands::handle_trash_list(mode, &vault_path, cli.socket.as_deref())
            }
            TrashAction::Restore { id } => {
                commands::handle_trash_restore(mode, &vault_path, cli.socket.as_deref(), &id)
            }
            TrashAction::Purge { days } => {
                commands::handle_trash_purge(mode, &vault_path, cli.socket.as_deref(), days)
            }
        },

        Commands::Folder { action } => match action {
            FolderAction::Create { name } => {
                commands::handle_folder_create(mode, &vault_path, cli.socket.as_deref(), &name)
            }
            FolderAction::List => {
                commands::handle_folder_list(mode, &vault_path, cli.socket.as_deref())
            }
            FolderAction::Rename { id, name } => {
                commands::handle_folder_rename(mode, &vault_path, cli.socket.as_deref(), &id, &name)
            }
            FolderAction::Delete { id } => {
                commands::handle_folder_delete(mode, &vault_path, cli.socket.as_deref(), &id)
            }
        },

        Commands::Tag { action } => match action {
            TagAction::Create { name } => {
                commands::handle_tag_create(mode, &vault_path, cli.socket.as_deref(), &name)
            }
            TagAction::List => commands::handle_tag_list(mode, &vault_path, cli.socket.as_deref()),
            TagAction::Rename { old, new } => {
                commands::handle_tag_rename(mode, &vault_path, cli.socket.as_deref(), &old, &new)
            }
            TagAction::Delete { name } => {
                commands::handle_tag_delete(mode, &vault_path, cli.socket.as_deref(), &name)
            }
        },

        Commands::Passkey { action } => match action {
            PasskeyAction::List { rp_id } => commands::handle_passkey_list(
                &mode,
                &vault_path,
                cli.socket.as_deref(),
                rp_id.as_deref(),
            ),
            PasskeyAction::Delete { id, credential_id } => commands::handle_passkey_delete(
                &mode,
                &vault_path,
                cli.socket.as_deref(),
                &id,
                &credential_id,
            ),
            PasskeyAction::Rename {
                id,
                credential_id,
                name,
            } => commands::handle_passkey_rename(
                &mode,
                &vault_path,
                cli.socket.as_deref(),
                &id,
                &credential_id,
                &name,
            ),
        },

        Commands::Import { format, path } => {
            commands::handle_import(cli.socket.as_deref(), &format, &path)
        }

        Commands::Export {
            format,
            path,
            encrypted,
            generate,
            force,
        } => commands::handle_export(
            cli.socket.as_deref(),
            &format,
            &path,
            encrypted,
            generate,
            force,
        ),

        Commands::BackupExtract { zip_path, out } => {
            commands::handle_backup_extract(&zip_path, &out)
        }

        Commands::Health => commands::handle_health(cli.socket.as_deref()),

        Commands::Attachment { action } => match action {
            AttachmentAction::Upload { item_id, file } => {
                commands::handle_attach_upload(cli.socket.as_deref(), &item_id, &file)
            }
            AttachmentAction::Download {
                item_id,
                attachment_id,
                output,
            } => commands::handle_attach_download(
                cli.socket.as_deref(),
                &item_id,
                &attachment_id,
                &output,
            ),
            AttachmentAction::Delete {
                item_id,
                attachment_id,
            } => commands::handle_attach_delete(cli.socket.as_deref(), &item_id, &attachment_id),
            AttachmentAction::Compact => commands::handle_attach_compact(cli.socket.as_deref()),
            AttachmentAction::List { item_id } => {
                commands::handle_attach_list(cli.socket.as_deref(), &item_id)
            }
        },

        Commands::SelfUpdate => update::self_update().map_err(Box::<dyn std::error::Error>::from),
        Commands::UpdateAnchor(action) => match action {
            UpdateAnchorCommand::Keygen { out } => {
                update::anchor_keygen(&out).map_err(Box::<dyn std::error::Error>::from)
            }
            UpdateAnchorCommand::Sign { file, key, tag } => {
                update::anchor_sign(&file, key.as_deref(), &tag)
                    .map_err(Box::<dyn std::error::Error>::from)
            }
        },

        Commands::Ping => {
            match client::request_to("ping", "", cli.socket.as_deref()) {
                Ok(resp) => {
                    if resp.success {
                        println!("{}", resp.payload);
                        println!("Daemon is reachable.");
                    } else {
                        eprintln!("Daemon error: {}", resp.error_message);
                        std::process::exit(1);
                    }
                }
                Err(e) => {
                    eprintln!("Cannot reach daemon: {e}");
                    eprintln!("Start the Baluard background service, then try again.");
                    std::process::exit(1);
                }
            }
            Ok(())
        }
        Commands::Status => commands::handle_status(&cli),
        Commands::Vaults { ref action } => commands::handle_vaults(action, &cli),
    };

    if let Err(e) = result {
        eprintln!("error: {e}");
        std::process::exit(1);
    }
}

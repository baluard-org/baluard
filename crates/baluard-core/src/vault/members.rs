//! S1a slice 1: membership v2 directory (ADR 0085 §4.2).
//!
//! `meta/members/<member_id>.json` — one file per member: id, display
//! name, role, trust. `meta/members/<member_id>/devices/<device_id>.json`
//! — the device-to-member binding (presence = membership). Plaintext by
//! design: the sync-visible surface is UUIDs + display names + trust
//! (plan constraint 8). All writes go through the hardened vault-file
//! writer.
//!
//! Legacy rule (engine.rs): a commit tree without a `meta/members`
//! subtree is pre-S1a and stays admin-equivalent; a tree WITH the
//! subtree is strict — an unbound device is a PendingJoiner.

use serde::{Deserialize, Serialize};
use std::path::{Path, PathBuf};
use uuid::Uuid;

use crate::error::{BaluardError, VaultError};

pub const MEMBERS_DIR: &str = "meta/members";

/// Owner-side pending invites live OUTSIDE the member directory: the
/// strict member-shape validator would reject their two-segment shape,
/// and they are admin working state, not member data.
pub const INVITES_DIR: &str = "meta/invites";

/// Member role. Rank order mirrors sync::policy::CommitRole.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum MemberRole {
    Owner,
    Admin,
    Editor,
    Viewer,
}

/// Trust level from the graded dial (ADR 0085 §4.1).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum TrustLevel {
    #[serde(rename = "self")]
    SelfTrust,
    Channel,
    Verified,
    Admin,
    AdminUnverified,
}

/// One member of the vault (ADR 0085 §4.2). The planned per-provider
/// handle stays deferred until a feature needs it; the optional email
/// arrived with the member-email wave (join-time self-declared, frozen
/// after approval — the admin's out-of-band check at the gate that
/// matters, never an authentication).
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct MemberFile {
    pub id: Uuid,
    pub display_name: String,
    /// Self-declared at join, admin-correctable, then delta-frozen:
    /// strictly decorative (disambiguation in lists), never used in
    /// permissions or matching. `None` on legacy rows.
    #[serde(default)]
    pub email: Option<String>,
    pub role: MemberRole,
    pub trust: TrustLevel,
    /// S1a-4: the member's current identity signing pubkey (hex). `None`
    /// on records written before this field existed.
    #[serde(default)]
    pub identity_signing_pubkey: Option<String>,
    /// S1a-4: the pubkey this one replaced at the last rotation (hex).
    /// Links the rotation to its predecessor so stale-contact
    /// reconciliation can scope the trust reset to real rotations.
    #[serde(default)]
    pub identity_signing_pubkey_previous: Option<String>,
    /// S1a-4: hex Ed25519 signature by the NEW identity key over the
    /// rotation payload — proof of possession of the new key.
    #[serde(default)]
    pub identity_rotation_signature: Option<String>,
    /// S1a-4: unix timestamp of the last identity rotation, if any.
    /// Clients surface this so contact re-verification can happen
    /// (rotation is visible and contestable per §4.1).
    #[serde(default)]
    pub identity_rotated_at: Option<u64>,
    /// S1a-5: member reset marker (§5.F-8, scenario L: device gone AND
    /// phrase gone). Present = the row is tombstoned: its identity is
    /// dead (see the cleared identity fields), its bindings resolve to
    /// nothing, and `successor` is the fresh row the re-join ceremony
    /// adopts. Tombstones are admin-authored; entries are preserved.
    #[serde(default)]
    pub reset: Option<MemberReset>,
    /// S1a-6: removal marker (departure/eviction). Same tombstone
    /// semantics as `reset` but terminal — no successor exists, the
    /// member's devices are struck from the registry, their keywraps
    /// are deleted, and the Root Key rotates so their wrapped copy is
    /// dead. Value = unix seconds at removal.
    #[serde(default)]
    pub removed: Option<u64>,
    /// Family-spaces §6: coarse tombstone reason — "left" (approved
    /// leave record) or "removed" (admin removal). `None` on legacy
    /// tombstones. Admin-authored only; the delta validator denies any
    /// self-service edit of a tombstoned row, so this never rides a
    /// member's own commit.
    #[serde(default)]
    pub removed_reason: Option<String>,
    /// P8c: the member's forge username for the transport seat, recorded
    /// at approval so offboarding can strike the seat without asking
    /// anyone. `None` = no managed seat.
    #[serde(default)]
    pub transport_username: Option<String>,
    /// P1 (Space parts): the member's X25519 identity wrapping pubkey
    /// (hex), extracted from the v2 contact card at approval and kept
    /// current by identity rotation. Collections mint per-member CK
    /// wraps to it (`meta/collections/<c>/<m>.wrap`). `None` on legacy
    /// rows: the SGK-derived wrap covers them until the Team-shape flip.
    #[serde(default)]
    pub identity_wrap_pubkey: Option<String>,
    /// PQ-1: the member's X25519MLKEM768 hybrid identity wrapping pubkey
    /// (1216 bytes, hex). `None` on legacy v3.x rows.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub identity_hybrid_wrap_pubkey: Option<String>,
    /// Forward-compat (ADR 0117 PQ-0): preserve unknown fields when
    /// rewriting a member record.
    #[serde(flatten)]
    pub extra: serde_json::Map<String, serde_json::Value>,
}

/// S1a-5: reset provenance on a tombstoned member row.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct MemberReset {
    /// The successor member row created by the reset.
    pub successor: Uuid,
    /// Unix seconds at reset time.
    pub at: u64,
}

/// Device-to-member binding. Presence of this file = the device belongs
/// to the member (roles resolve through it in the verification walk).
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DeviceBinding {
    pub device_id: Uuid,
    pub member_id: Uuid,
    #[serde(flatten)]
    pub extra: serde_json::Map<String, serde_json::Value>,
}

/// Write (or replace) one member file.
pub fn write_member(vault_path: &Path, member: &MemberFile) -> Result<(), BaluardError> {
    let path = vault_path
        .join(MEMBERS_DIR)
        .join(format!("{}.json", member.id));
    super::write_vault_file(
        &path,
        serde_json::to_string_pretty(member).unwrap().as_bytes(),
    )
    .map_err(|e| BaluardError::from(VaultError::Metadata(format!("write member: {e}"))))
}

/// Write (or replace) one device-to-member binding.
/// All device bindings recorded under one member's subtree. Missing
/// directory reads as empty; malformed files are skipped (the same
/// tolerance the role/device lookups use).
pub fn list_device_bindings(vault_path: &Path, member_id: Uuid) -> Vec<DeviceBinding> {
    let mut out = Vec::new();
    let dir = vault_path
        .join(MEMBERS_DIR)
        .join(member_id.to_string())
        .join("devices");
    let Ok(entries) = std::fs::read_dir(&dir) else {
        return out;
    };
    for entry in entries.flatten() {
        let name = entry.file_name().to_string_lossy().to_string();
        let Some(id_str) = name.strip_suffix(".json") else {
            continue;
        };
        // The filename must be a UUID AND match the payload's
        // device_id: a planted file naming another device in the
        // payload strikes it at removal time otherwise.
        let Ok(stem_id) = Uuid::parse_str(id_str) else {
            continue;
        };
        let Ok(json) = std::fs::read_to_string(entry.path()) else {
            continue;
        };
        if let Ok(b) = serde_json::from_str::<DeviceBinding>(&json)
            && b.member_id == member_id
            && b.device_id == stem_id
        {
            out.push(b);
        }
    }
    out
}

pub fn write_device_binding(
    vault_path: &Path,
    binding: &DeviceBinding,
) -> Result<(), BaluardError> {
    let dir = vault_path
        .join(MEMBERS_DIR)
        .join(binding.member_id.to_string())
        .join("devices");
    std::fs::create_dir_all(&dir).map_err(|e| {
        BaluardError::from(VaultError::Metadata(format!("member devices dir: {e}")))
    })?;
    let path = dir.join(format!("{}.json", binding.device_id));
    super::write_vault_file(
        &path,
        serde_json::to_string_pretty(binding).unwrap().as_bytes(),
    )
    .map_err(|e| BaluardError::from(VaultError::Metadata(format!("write binding: {e}"))))
}

/// Family-spaces §6: the member-authored departure request. The carrying
/// commit's device-key signature authenticates the writer; the record is
/// inert until an admin explicitly approves it.
pub const LEAVE_FORMAT: &str = "baluard.leave.v1";

/// File (or re-confirm) the calling device's leave record. Refuses the
/// Owner row (transfer first) and tombstoned rows; idempotent on re-file
/// so a retry after a sync failure never errors.
pub fn file_leave_record(vault_path: &Path, device_id: Uuid) -> Result<Uuid, BaluardError> {
    let deny = |msg: &str| BaluardError::from(VaultError::InvalidOperation(msg.to_string()));
    let (_, member) = member_file_for_device(vault_path, device_id)
        .ok_or_else(|| deny("this device is not a live vault member"))?;
    if member.role == MemberRole::Owner {
        return Err(deny(
            "transfer ownership before leaving (another guardian must hold the seat)",
        ));
    }
    let path = vault_path
        .join(MEMBERS_DIR)
        .join(member.id.to_string())
        .join("leave.json");
    if path.exists() {
        return Ok(member.id);
    }
    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs();
    let record = serde_json::json!({
        "format": LEAVE_FORMAT,
        "requested_at": now,
    });
    super::write_vault_file(
        &path,
        serde_json::to_string_pretty(&record).unwrap().as_bytes(),
    )
    .map_err(|e| BaluardError::from(VaultError::Metadata(format!("write leave record: {e}"))))?;
    Ok(member.id)
}

/// A pending departure: the live row plus when the request was filed.
#[derive(Debug, Clone, Serialize)]
pub struct PendingLeave {
    pub member_id: Uuid,
    pub display_name: String,
    pub role: MemberRole,
    pub requested_at: u64,
}

/// Every live member row carrying an unapproved leave record. Tombstoned
/// rows never surface — their record died with the row.
pub fn list_leave_records(vault_path: &Path) -> Result<Vec<PendingLeave>, BaluardError> {
    let mut out = Vec::new();
    for member in list_members(vault_path)? {
        if member.reset.is_some() || member.removed.is_some() {
            continue;
        }
        let path = vault_path
            .join(MEMBERS_DIR)
            .join(member.id.to_string())
            .join("leave.json");
        if !path.exists() {
            continue;
        }
        // A malformed or oversized record is one member's hostile
        // subtree write — skip it (the listing stays usable) instead of
        // blinding every pending departure.
        let Ok(meta) = std::fs::symlink_metadata(&path) else {
            continue;
        };
        if !meta.is_file() || meta.len() > 64 * 1024 {
            continue;
        }
        let Ok(data) = std::fs::read_to_string(&path) else {
            continue;
        };
        let Ok(record) = serde_json::from_str::<serde_json::Value>(&data) else {
            continue;
        };
        if record["format"].as_str() != Some(LEAVE_FORMAT) {
            continue;
        }
        out.push(PendingLeave {
            member_id: member.id,
            display_name: member.display_name.clone(),
            role: member.role,
            requested_at: record["requested_at"].as_u64().unwrap_or(0),
        });
    }
    Ok(out)
}

/// True when `member_id` carries a live leave record (the approval
/// execution's precondition).
pub fn leave_record_exists(vault_path: &Path, member_id: Uuid) -> bool {
    vault_path
        .join(MEMBERS_DIR)
        .join(member_id.to_string())
        .join("leave.json")
        .exists()
}

/// Remove the leave record after its approval executed (or when the
/// admin dismisses a stale request). NotFound tolerated.
pub fn consume_leave_record(vault_path: &Path, member_id: Uuid) {
    let _ = std::fs::remove_file(
        vault_path
            .join(MEMBERS_DIR)
            .join(member_id.to_string())
            .join("leave.json"),
    );
}

/// Find the owner member id (role == Owner). `None` when the directory is
/// absent (legacy vault) or carries no owner yet.
/// D61 contest window (family-spaces v1.1 step 8a): a confirmed
/// ownership claim against a LIVE owner on a family vault does not
/// execute immediately. It writes a synced, plaintext contest record
/// the owner can cancel; the claim re-touch executes only after the
/// window passes (explicit action plus notice, never liveness
/// tracking - a deceased owner's succession simply waits out the
/// window). The record is the durable proof the quorum gate was
/// satisfied, so the re-touch claim skips the gate.
pub const OWNERSHIP_CONTEST_FORMAT: &str = "baluard.ownership-contest.v1";
pub const OWNERSHIP_CONTEST_WINDOW_SECS: u64 = 30 * 24 * 3600;

#[derive(serde::Serialize, serde::Deserialize)]
pub struct OwnershipContest {
    pub format: String,
    pub old_owner_id: Uuid,
    pub new_owner_id: Uuid,
    /// Unix seconds when the ask was confirmed at threshold.
    pub confirmed_at: u64,
    /// Unix seconds after which a re-touch claim executes.
    pub window_until: u64,
    /// The signed approvals the gate collected at arm time. The record
    /// rides an Admin-writable directory, so ids and timestamps alone
    /// prove nothing — execution re-verifies these signatures against
    /// the live member rows and the live threshold. Legacy records
    /// without the set are refused (re-run the claim).
    #[serde(default)]
    pub approvals: Vec<crate::vault::approvals::ApprovalEntry>,
    /// Digest of the gated ask, bound into every signature above.
    #[serde(default)]
    pub params_digest: String,
    /// The ask nonce the signatures cover.
    #[serde(default)]
    pub nonce: String,
    /// The ask timestamp inside every signature above.
    #[serde(default)]
    pub ask_initiated_at: u64,
}

fn contest_path(vault_path: &Path) -> PathBuf {
    vault_path.join("meta/contests/ownership-claim.json")
}

pub fn unix_now_pub() -> u64 {
    unix_now()
}

fn unix_now() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

pub fn load_ownership_contest(vault_path: &Path) -> Option<OwnershipContest> {
    let bytes = std::fs::read(contest_path(vault_path)).ok()?;
    serde_json::from_slice(&bytes).ok()
}

/// Writes (or supersedes) the pending contest record for a freshly
/// confirmed claim. Admin-writable meta, so it rides the existing
/// meta/** Admin sync row - every guardian device sees the pending
/// window.
pub fn write_ownership_contest(
    vault_path: &Path,
    old_owner_id: Uuid,
    new_owner_id: Uuid,
    approvals: Vec<crate::vault::approvals::ApprovalEntry>,
    params_digest: String,
    nonce: String,
    ask_initiated_at: u64,
) -> Result<OwnershipContest, BaluardError> {
    let now = unix_now();
    // The window derives from the gate's signed ask time: execution
    // re-derives and requires the equality, so a restored record with
    // a tampered window_until never executes.
    let ask_time = if ask_initiated_at != 0 {
        ask_initiated_at
    } else {
        now
    };
    let record = OwnershipContest {
        format: OWNERSHIP_CONTEST_FORMAT.to_string(),
        old_owner_id,
        new_owner_id,
        confirmed_at: now,
        window_until: ask_time + OWNERSHIP_CONTEST_WINDOW_SECS,
        approvals,
        params_digest,
        nonce,
        ask_initiated_at,
    };
    let path = contest_path(vault_path);
    if let Some(parent) = path.parent() {
        std::fs::create_dir_all(parent)
            .map_err(|e| VaultError::Metadata(format!("contests dir: {e}")))?;
    }
    let body = serde_json::to_string_pretty(&record)
        .map_err(|e| VaultError::Metadata(format!("contest serialization: {e}")))?;
    crate::secret_file::write_secret_file(&path, body.as_bytes())
        .map_err(|e| VaultError::Metadata(format!("contest write: {e}")))?;
    Ok(record)
}

pub fn consume_ownership_contest(vault_path: &Path) {
    let path = contest_path(vault_path);
    // Leave a nonce-keyed marker behind: a restored record (git
    // history) dies on sight against it.
    if let Some(record) = load_ownership_contest(vault_path) {
        let marker = vault_path.join("meta/contests/ownership-claim.cancelled");
        if std::fs::create_dir_all(marker.parent().unwrap_or(vault_path)).is_ok() {
            let mut nonces: std::collections::BTreeSet<String> = std::fs::read_to_string(&marker)
                .map(|raw| {
                    raw.lines()
                        .map(str::trim)
                        .filter(|s| !s.is_empty())
                        .map(ToOwned::to_owned)
                        .collect()
                })
                .unwrap_or_default();
            nonces.insert(record.nonce);
            let joined = nonces.into_iter().collect::<Vec<_>>().join("\n");
            let _ = std::fs::write(&marker, joined.as_bytes());
        }
    }
    let _ = std::fs::remove_file(path);
}

/// True when the pending record names this exact ask and the window
/// has elapsed. A record naming a different ask never executes
/// through this path; the fresh claim supersedes it instead.
pub fn ownership_contest_elapsed(
    vault_path: &Path,
    old_owner_id: Uuid,
    new_owner_id: Uuid,
) -> Option<OwnershipContest> {
    let record = load_ownership_contest(vault_path)?;
    // A cancelled record is dead even if the plaintext record is later
    // restored from git history: the cancel leaves a marker keyed on
    // the record's nonce (local restores can still win a file war on
    // one device, but the marker rides the same Admin sync row).
    let marker = vault_path.join("meta/contests/ownership-claim.cancelled");
    if marker.exists()
        && let Ok(text) = std::fs::read_to_string(&marker)
        && text.lines().any(|line| line.trim() == record.nonce)
    {
        return None;
    }
    if record.old_owner_id == old_owner_id
        && record.new_owner_id == new_owner_id
        && unix_now() >= record.window_until
    {
        Some(record)
    } else {
        None
    }
}

pub fn owner_member_id(vault_path: &Path) -> Option<Uuid> {
    let dir = vault_path.join(MEMBERS_DIR);
    let entries = std::fs::read_dir(&dir).ok()?;
    // S1a-7 review: SORTED scan (an abnormal two-owner state from a
    // mid-transfer crash resolves deterministically on every device)
    // and tombstoned rows never resolve (a reset/removed row cannot
    // own).
    let mut stems: Vec<String> = entries
        .flatten()
        .filter_map(|e| {
            let name = e.file_name().to_string_lossy().to_string();
            name.strip_suffix(".json").map(|s| s.to_string())
        })
        .collect();
    stems.sort();
    for stem in stems {
        if let Ok(json) = std::fs::read_to_string(dir.join(format!("{stem}.json")))
            && let Ok(member) = serde_json::from_str::<MemberFile>(&json)
            && member.role == MemberRole::Owner
            && member.id.to_string() == stem
            && member.reset.is_none()
            && member.removed.is_none()
        {
            return Some(member.id);
        }
    }
    None
}

/// Bind a device to the owner member (before member invites exist, every
/// device of the single human is the owner's). No-op when the vault has
/// no owner member: a legacy layout stays legacy, and a strict vault
/// without an owner refuses the unbound device at verification time.
pub fn bind_to_owner(vault_path: &Path, device_id: Uuid) -> Result<(), BaluardError> {
    if let Some(member_id) = owner_member_id(vault_path) {
        write_device_binding(
            vault_path,
            &DeviceBinding {
                device_id,
                member_id,
                extra: Default::default(),
            },
        )?;
    }
    Ok(())
}

/// Canonical rotation payload: signed by the NEW identity key at
/// rotation; verified at pull by the structural member-record rule.
pub fn identity_rotation_payload(
    member_id: &Uuid,
    new_pubkey: &str,
    previous_pubkey: &str,
) -> Vec<u8> {
    let mut payload = b"baluard-identity-rotate-v1\n".to_vec();
    payload.extend_from_slice(member_id.as_bytes());
    payload.push(b'\n');
    payload.extend_from_slice(new_pubkey.as_bytes());
    payload.push(b'\n');
    payload.extend_from_slice(previous_pubkey.as_bytes());
    payload
}

/// S1a-5: member reset (§5.F-8, scenario L: device gone AND phrase
/// gone). Tombstones `old_member_id` (identity cleared, previous-key
/// set so contact reconciliation resets the dial, bindings dead) and
/// creates the successor row (fresh id, same display name + role,
/// trust back at Channel for re-verification). Returns the successor
/// id and a one-time reset invite bound to it: approval flows through
/// the NORMAL join ceremony but binds the successor row instead of
/// minting a new one. Entries are untouched. Actor gating (admin+,
/// not-self, owner targets admitted for admins per §13) is the
/// caller's job — resetting the Owner row hands the successor the
/// Owner role, so the owner rejoins as self.
pub fn reset_member(
    vault_path: &Path,
    vault_id: Uuid,
    old_member_id: Uuid,
    replacement_template: Option<crate::vault::templates::EmbeddedTemplate>,
) -> Result<(Uuid, String), BaluardError> {
    let deny = |msg: &str| BaluardError::from(VaultError::InvalidOperation(msg.to_string()));
    let path = vault_path
        .join(MEMBERS_DIR)
        .join(format!("{old_member_id}.json"));
    let data = std::fs::read_to_string(&path).map_err(|_| deny("member not found"))?;
    let mut old: MemberFile =
        serde_json::from_str(&data).map_err(|e| deny(&format!("member record unreadable: {e}")))?;
    if old.reset.is_some() || old.removed.is_some() {
        return Err(deny("member is already tombstoned"));
    }
    let successor_id = Uuid::new_v4();
    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs();
    // Destructive step last: the successor row and the invite land
    // BEFORE the tombstone, so a failure anywhere above leaves the old
    // row live and the operation simply retryable (the previous order
    // stranded a tombstoned member when the invite step failed).
    // Tombstone prep: clear the identity so no client treats the old
    // key as current; park it in `previous` so stale-contact
    // reconciliation downgrades address book entries that still carry
    // it. P1: the tombstone must not keep a usable wrap identity — the
    // per-member collection wraps would otherwise survive re-keying.
    old.identity_signing_pubkey_previous = old.identity_signing_pubkey.take();
    old.identity_rotation_signature = None;
    old.identity_wrap_pubkey = None;
    let successor = MemberFile {
        id: successor_id,
        display_name: old.display_name.clone(),
        // The successor keeps the predecessor's self-declared email (the
        // admin can correct it; the rejoin introduction can supersede).
        email: old.email.clone(),
        role: old.role,
        trust: TrustLevel::Channel,
        identity_signing_pubkey: None,
        identity_signing_pubkey_previous: None,
        identity_rotation_signature: None,
        identity_rotated_at: None,
        reset: None,
        removed: None,
        removed_reason: None,
        transport_username: old.transport_username.clone(),
        // The successor re-introduces with a fresh card; approval
        // overwrites this from the card's wrap pubkey.
        identity_wrap_pubkey: None,
        identity_hybrid_wrap_pubkey: None,
        extra: Default::default(),
    };
    write_member(vault_path, &successor)?;
    let code = create_invite(
        vault_path,
        vault_id,
        old.role,
        Some(successor_id),
        None,
        replacement_template,
        false,
    )?;
    old.reset = Some(MemberReset {
        successor: successor_id,
        at: now,
    });
    super::write_vault_file(
        &path,
        serde_json::to_string_pretty(&old).unwrap().as_bytes(),
    )
    .map_err(|e| BaluardError::from(VaultError::Metadata(format!("write tombstone: {e}"))))?;
    Ok((successor_id, code))
}

/// S1a-6: tombstone a member row for REMOVAL (departure/eviction).
/// Terminal — unlike `reset_member` there is no successor. Clears the
/// identity (dead key parked in `previous` so contact reconciliation
/// resets the dial) and returns the device ids bound to the member so
/// the caller can strike them from the registry, delete their keywraps,
/// and rotate the Root Key. Bindings stay on disk (inert: the row
/// resolves no role and no bindings). Entries are preserved. Actor
/// gating is the caller's job.
pub fn remove_member(
    vault_path: &Path,
    member_id: Uuid,
    reason: &str,
) -> Result<Vec<Uuid>, BaluardError> {
    let deny = |msg: &str| BaluardError::from(VaultError::InvalidOperation(msg.to_string()));
    let path = vault_path
        .join(MEMBERS_DIR)
        .join(format!("{member_id}.json"));
    let data = std::fs::read_to_string(&path).map_err(|_| deny("member not found"))?;
    let mut member: MemberFile =
        serde_json::from_str(&data).map_err(|e| deny(&format!("member record unreadable: {e}")))?;
    if member.reset.is_some() || member.removed.is_some() {
        return Err(deny("member is already tombstoned"));
    }
    if member.role == MemberRole::Owner {
        return Err(deny(
            "the owner row cannot be removed (transfer ownership first)",
        ));
    }
    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs();
    member.identity_signing_pubkey_previous = member.identity_signing_pubkey.take();
    member.identity_rotation_signature = None;
    // P1: same as reset — no usable wrap identity past the tombstone.
    member.identity_wrap_pubkey = None;
    member.removed = Some(now);
    member.removed_reason = Some(reason.to_string());
    super::write_vault_file(
        &path,
        serde_json::to_string_pretty(&member).unwrap().as_bytes(),
    )
    .map_err(|e| BaluardError::from(VaultError::Metadata(format!("write removal: {e}"))))?;
    // Collect the member's device ids (bindings stay on disk, inert).
    // Payload-validated: a planted file naming ANOTHER member's device
    // must not strike it at removal time (the filename alone proves
    // nothing — the binding's device_id + member_id pair is the
    // authority, the same rule list_device_bindings applies).
    let mut devices = Vec::new();
    for b in list_device_bindings(vault_path, member_id) {
        devices.push(b.device_id);
    }
    Ok(devices)
}

/// S1a-7: ownership transfer (§4.2, first-class action). A role change
/// on TWO member records: `old_member_id` (the current Owner row) is
/// demoted to Admin (Editor on pair Spaces — S2 IS-5), `new_member_id`
/// is promoted to Owner with SelfTrust. Exactly one Owner row exists
/// before and after — the two writes ship in ONE git commit, so the
/// atomic unit is the commit, not the working tree. Mechanics only;
/// actor gating (owner-only for transfers, admin for claims) is the
/// caller's job.
pub fn commit_ownership_swap(
    vault_path: &Path,
    old_member_id: Uuid,
    new_member_id: Uuid,
) -> Result<(), BaluardError> {
    let deny = |msg: &str| BaluardError::from(VaultError::InvalidOperation(msg.to_string()));
    if old_member_id == new_member_id {
        return Err(deny("the vault is already owned by this member"));
    }
    let old_path = vault_path
        .join(MEMBERS_DIR)
        .join(format!("{old_member_id}.json"));
    let data = std::fs::read_to_string(&old_path).map_err(|_| deny("owner row not found"))?;
    let mut old: MemberFile =
        serde_json::from_str(&data).map_err(|e| deny(&format!("owner record unreadable: {e}")))?;
    if old.role != MemberRole::Owner {
        return Err(deny("only the owner can transfer ownership"));
    }
    if old.reset.is_some() || old.removed.is_some() {
        return Err(deny("owner row is tombstoned"));
    }
    let new_path = vault_path
        .join(MEMBERS_DIR)
        .join(format!("{new_member_id}.json"));
    let data =
        std::fs::read_to_string(&new_path).map_err(|_| deny("successor member not found"))?;
    let mut new: MemberFile = serde_json::from_str(&data)
        .map_err(|e| deny(&format!("successor record unreadable: {e}")))?;
    if new.reset.is_some() || new.removed.is_some() {
        return Err(deny("successor row is tombstoned"));
    }
    // Family-spaces §5 target guard. Minors can never receive ownership
    // (existence check: only an admin handle can create the sealed
    // record, and only an Admin-rank commit can ship it). On family
    // purpose the target must hold Admin rank — the plan's second
    // guardian is an Admin — while pair/org vaults keep their existing
    // transfer semantics (a pair Space has no Admin rank at all).
    if super::family::minor_record_exists(vault_path, &new_member_id) {
        return Err(deny("a minor cannot receive ownership"));
    }
    if super::space::is_family(vault_path) && new.role != MemberRole::Admin {
        return Err(deny("on a family vault, ownership passes only to an admin"));
    }
    // S1a-7 review: PROMOTE first, demote second. A crash between the
    // two writes must never leave ZERO owners (vault bricked); promote-
    // first leaves TWO owners at worst — an abnormal-but-recoverable
    // state the transfer gate tolerates (an owner-role actor can re-run,
    // which demotes the second owner). Each file write is atomic
    // (tmp+rename); the two-file window closes when the commit lands.
    new.role = MemberRole::Owner;
    new.trust = TrustLevel::SelfTrust;
    super::write_vault_file(
        &new_path,
        serde_json::to_string_pretty(&new).unwrap().as_bytes(),
    )
    .map_err(|e| BaluardError::from(VaultError::Metadata(format!("promote owner: {e}"))))?;
    // S2 IS-5 demote split (family-spaces §2): only a PAIR Space has no
    // admins — the demoted owner stays an editor there, or a later reset
    // of their row would mint an Admin invite the pair gate refuses,
    // wedging recovery permanently. A family vault keeps the old Owner
    // at Admin (co-guardian equality); org and personal vaults demote
    // to Admin as before.
    old.role = if super::space::is_pair(vault_path) {
        MemberRole::Editor
    } else {
        MemberRole::Admin
    };
    // S1a-7 review: a demoted owner must not keep SelfTrust — repeated
    // transfers would otherwise accumulate SelfTrust Admin rows.
    if old.trust == TrustLevel::SelfTrust {
        old.trust = TrustLevel::Verified;
    }
    super::write_vault_file(
        &old_path,
        serde_json::to_string_pretty(&old).unwrap().as_bytes(),
    )
    .map_err(|e| BaluardError::from(VaultError::Metadata(format!("demote owner: {e}"))))?;
    Ok(())
}

/// Role of `device_id`'s member, from the on-disk directory. `None` when
/// unbound, legacy (no member directory), or bound to a TOMBSTONED row
/// (S1a-5: reset kills the member's device bindings).
pub fn member_role_for_device(vault_path: &Path, device_id: Uuid) -> Option<MemberRole> {
    // Scan every member subtree. A binding counts only when its payload
    // agrees with its directory AND the row is live; a device counted in
    // MORE THAN ONE subtree is a forgery attempt (any member can write a
    // binding for someone else's device into their own subtree), so the
    // device resolves to NOTHING — fail closed and deterministic, never
    // read_dir order (2026-10-01 review blocker + agy fix round).
    let mut found: Option<MemberRole> = None;
    let dir = vault_path.join(MEMBERS_DIR);
    let entries = std::fs::read_dir(&dir).ok()?;
    for entry in entries.flatten() {
        // Row FILES carry the stem (<uuid>.json); binding-subtree
        // DIRECTORIES have no .json and are skipped here.
        let raw = entry.file_name().to_string_lossy().to_string();
        let Some(stem) = raw.strip_suffix(".json") else {
            continue;
        };
        let stem = stem.to_string();
        // The binding lives under the sibling DIRECTORY (meta/members/
        // <uuid>/devices/), never under the row file's own path.
        let binding_path = dir
            .join(stem.clone())
            .join("devices")
            .join(format!("{device_id}.json"));
        if !binding_path.exists() {
            continue;
        }
        let Ok(binding_json) = std::fs::read_to_string(&binding_path) else {
            continue;
        };
        let Ok(b) = serde_json::from_str::<DeviceBinding>(&binding_json) else {
            continue;
        };
        if b.member_id.to_string() != stem || b.device_id != device_id {
            continue;
        }
        if let Ok(json) = std::fs::read_to_string(entry.path())
            && let Ok(member) = serde_json::from_str::<MemberFile>(&json)
            && member.id.to_string() == stem
            && member.reset.is_none()
            && member.removed.is_none()
        {
            if found.is_some() {
                return None;
            }
            found = Some(member.role);
        }
    }
    found
}

/// The member file for the member `device_id` is bound to, plus its
/// on-disk path. `None` when unbound, legacy (no member directory), or
/// bound to a tombstoned row.
pub fn member_file_for_device(
    vault_path: &Path,
    device_id: Uuid,
) -> Option<(std::path::PathBuf, MemberFile)> {
    let dir = vault_path.join(MEMBERS_DIR);
    let mut matches: Vec<(std::path::PathBuf, MemberFile)> = Vec::new();
    for entry in std::fs::read_dir(&dir).ok()?.flatten() {
        let name = entry.file_name().to_string_lossy().to_string();
        let Some(stem) = name.strip_suffix(".json") else {
            continue;
        };
        // Bindings live at meta/members/<member_id>/devices/<device_id>.json.
        let binding = vault_path
            .join(MEMBERS_DIR)
            .join(stem)
            .join("devices")
            .join(format!("{device_id}.json"));
        if let Ok(json) = std::fs::read_to_string(&binding) {
            // The binding payload is the authority: a file whose
            // device_id names another member proves nothing (the same
            // rule the strict resolver applies) and read_dir order must
            // not pick a winner.
            if let Ok(b) = serde_json::from_str::<DeviceBinding>(&json) {
                if b.device_id != device_id || b.member_id.to_string() != stem {
                    continue;
                }
            } else {
                continue;
            }
            if let Ok(row) = std::fs::read_to_string(entry.path())
                && let Ok(member) = serde_json::from_str::<MemberFile>(&row)
                && member.id.to_string() == stem
                && member.reset.is_none()
                && member.removed.is_none()
            {
                matches.push((entry.path(), member));
            }
        }
    }
    // A device bound in more than one subtree is damage — refuse rather
    // than let directory order decide which member acts.
    if matches.len() != 1 {
        return None;
    }
    matches.pop()
}

/// S1a-5: one member row by id.
pub fn member_file_by_id(vault_path: &Path, member_id: Uuid) -> Option<MemberFile> {
    let json = std::fs::read_to_string(
        vault_path
            .join(MEMBERS_DIR)
            .join(format!("{member_id}.json")),
    )
    .ok()?;
    serde_json::from_str(&json).ok()
}

/// §4.8-1: every member row for the People surface. Walks the directory
/// (row files only — the per-member `devices/` subtrees are skipped).
/// Malformed rows are skipped inert: the directory is git-synced and a
/// corrupt foreign row must not blind the whole People screen.
pub fn list_members(vault_path: &Path) -> Result<Vec<MemberFile>, BaluardError> {
    let dir = vault_path.join(MEMBERS_DIR);
    let mut members = Vec::new();
    let entries = match std::fs::read_dir(&dir) {
        Ok(entries) => entries,
        // No directory = legacy vault (pre-S1a): empty directory, the UI
        // shows the owner-only state.
        Err(_) => return Ok(members),
    };
    for entry in entries.flatten() {
        let path = entry.path();
        if !path.is_file() {
            continue;
        }
        if path.extension().and_then(|e| e.to_str()) != Some("json") {
            continue;
        }
        if let Ok(json) = std::fs::read_to_string(&path)
            && let Ok(member) = serde_json::from_str::<MemberFile>(&json)
        {
            members.push(member);
        }
    }
    members.sort_by(|a, b| b.id.as_bytes().cmp(a.id.as_bytes()));
    Ok(members)
}

/// Strict variant for security decisions: a directory that exists but
/// cannot be read, or a row that exists but is damaged, is an ERROR —
/// the lenient [`list_members`] skips them, which would make a rotation
/// grant every device admin-equivalent wraps.
pub fn list_members_strict(vault_path: &Path) -> Result<Vec<MemberFile>, BaluardError> {
    let dir = vault_path.join(MEMBERS_DIR);
    let mut members = Vec::new();
    let entries = match std::fs::read_dir(&dir) {
        Ok(entries) => entries,
        // No directory = legacy vault (pre-S1a): empty roster.
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(members),
        Err(e) => {
            return Err(VaultError::Metadata(format!("member roster unreadable: {e}")).into());
        }
    };
    for entry in entries.flatten() {
        let path = entry.path();
        if path.extension().and_then(|e| e.to_str()) != Some("json") {
            continue;
        }
        let json = std::fs::read_to_string(&path).map_err(|e| {
            VaultError::Metadata(format!("member row {} unreadable: {e}", path.display()))
        })?;
        let member: MemberFile = serde_json::from_str(&json).map_err(|e| {
            VaultError::Metadata(format!("member row {} damaged: {e}", path.display()))
        })?;
        members.push(member);
    }
    members.sort_by(|a, b| b.id.as_bytes().cmp(a.id.as_bytes()));
    Ok(members)
}

/// S1a-4: record the member's current identity signing pubkey and the
/// rotation timestamp. Self-service: any bound member updates their own
/// record (policy table row `meta/members/<own_id>/**`). The delta is
/// only admitted at verification when `rotation_signature` proves
/// possession of the NEW identity key. No-op on legacy vaults.
pub fn set_member_identity(
    vault_path: &Path,
    device_id: Uuid,
    identity_signing_pubkey: &str,
    previous_pubkey: Option<&str>,
    rotation_signature: &str,
    rotated_at: u64,
    identity_wrap_pubkey: Option<&str>,
) -> Result<(), BaluardError> {
    set_member_identity_with_hybrid(
        vault_path,
        device_id,
        identity_signing_pubkey,
        previous_pubkey,
        rotation_signature,
        rotated_at,
        identity_wrap_pubkey,
        None,
    )
}

/// Record the member's current identity keys (signing + classic wrap + optional
/// hybrid wrap). Refuses stripping a previously published hybrid key.
#[allow(clippy::too_many_arguments)]
pub fn set_member_identity_with_hybrid(
    vault_path: &Path,
    device_id: Uuid,
    identity_signing_pubkey: &str,
    previous_pubkey: Option<&str>,
    rotation_signature: &str,
    rotated_at: u64,
    identity_wrap_pubkey: Option<&str>,
    identity_hybrid_wrap_pubkey: Option<&str>,
) -> Result<(), BaluardError> {
    if let Some((path, mut member)) = member_file_for_device(vault_path, device_id) {
        member.identity_signing_pubkey = Some(identity_signing_pubkey.to_string());
        member.identity_signing_pubkey_previous = previous_pubkey.map(|s| s.to_string());
        member.identity_rotation_signature = Some(rotation_signature.to_string());
        member.identity_rotated_at = Some(rotated_at);
        member.identity_wrap_pubkey = match identity_wrap_pubkey {
            Some(wrap) if !wrap.trim().is_empty() => {
                // A malformed wrap pubkey would brick every later
                // collection re-key; refuse it at the write.
                crate::vault::collections::wrap_pubkey_bytes(wrap)?;
                Some(wrap.trim().to_string())
            }
            _ => None,
        };
        if let Some(hybrid) = identity_hybrid_wrap_pubkey
            .map(str::trim)
            .filter(|s| !s.is_empty())
        {
            if crate::vault::pq_ratchet::decode_hybrid_pubkey_hex(hybrid).is_none() {
                return Err(VaultError::InvalidOperation(
                    "hybrid identity wrap key has invalid length or hex".into(),
                )
                .into());
            }
            member.identity_hybrid_wrap_pubkey = Some(hybrid.to_string());
        }
        super::write_vault_file(
            &path,
            serde_json::to_string_pretty(&member).unwrap().as_bytes(),
        )
        .map_err(|e| {
            BaluardError::from(VaultError::Metadata(format!("update member identity: {e}")))
        })?;
    }
    Ok(())
}

/// Lazily attach `identity_hybrid_wrap_pubkey` to an existing member record
/// on v4 upgrade without altering the Ed25519 identity signing key.
pub fn set_member_hybrid_wrap_pubkey(
    vault_path: &Path,
    device_id: Uuid,
    identity_hybrid_wrap_pubkey: &str,
) -> Result<bool, BaluardError> {
    let trimmed = identity_hybrid_wrap_pubkey.trim();
    if crate::vault::pq_ratchet::decode_hybrid_pubkey_hex(trimmed).is_none() {
        return Err(VaultError::InvalidOperation(
            "hybrid identity wrap key has invalid length or hex".into(),
        )
        .into());
    }
    let Some((path, mut member)) = member_file_for_device(vault_path, device_id) else {
        return Ok(false);
    };
    if member.identity_hybrid_wrap_pubkey.as_deref() == Some(trimmed) {
        return Ok(false);
    }
    if member.identity_hybrid_wrap_pubkey.is_some() {
        return Err(crate::error::CryptoError::HybridDowngradeRefused.into());
    }
    member.identity_hybrid_wrap_pubkey = Some(trimmed.to_string());
    super::write_vault_file(
        &path,
        serde_json::to_string_pretty(&member).unwrap().as_bytes(),
    )
    .map_err(|e| {
        BaluardError::from(VaultError::Metadata(format!(
            "update member hybrid key: {e}"
        )))
    })?;
    Ok(true)
}

/// Device-local member unlock material for `device_id`, if this device
/// is a member device (meta/member-unlock.json, gitignored).
pub fn load_member_unlock(
    vault_path: &Path,
    device_id: Uuid,
) -> Result<Option<MemberUnlock>, BaluardError> {
    let path = vault_path.join("meta/member-unlock.json");
    if !path.exists() {
        return Ok(None);
    }
    let data = std::fs::read_to_string(&path).map_err(|e| {
        BaluardError::from(VaultError::Metadata(format!("read member unlock: {e}")))
    })?;
    let unlock: MemberUnlock = serde_json::from_str(&data).map_err(|e| {
        BaluardError::from(VaultError::Metadata(format!("parse member unlock: {e}")))
    })?;
    if unlock.device_id != device_id {
        return Ok(None);
    }
    Ok(Some(unlock))
}

/// The identity signing pubkey recorded for `device_id`'s member.
pub fn identity_pubkey_for_device(vault_path: &Path, device_id: Uuid) -> Option<String> {
    member_file_for_device(vault_path, device_id).and_then(|(_, m)| m.identity_signing_pubkey)
}

/// §4.8-2: the joiner-side flow state. `introduced` = this device has
/// run the introduction (device-local member unlock material exists);
/// `approved` = the admin's approval artifacts reached this clone (the
/// device's Root Key keywrap landed via sync). Pure filesystem checks —
/// no keys, no unlock attempt — so the desktop can poll it cheaply.
pub fn join_status(vault_path: &Path) -> (bool, bool) {
    let unlock = std::fs::read_to_string(vault_path.join("meta/member-unlock.json"))
        .ok()
        .and_then(|data| serde_json::from_str::<MemberUnlock>(&data).ok());
    let Some(unlock) = unlock else {
        return (false, false);
    };
    // Approval means FULLY synced: the device keywrap AND the member row
    // binding the device must both be present. Keywrap alone is not
    // enough — unlock would open the vault but commits would fail
    // verification as a PendingJoiner.
    // S3-7b: on a team-shape vault the Root Key keywrap is never shipped
    // to members; the space.wrap is the approval deliverable instead.
    let approved = if crate::vault::space_meta::shape_flipped(vault_path) {
        member_file_for_device(vault_path, unlock.device_id).is_some()
            && member_id_for_device(vault_path, unlock.device_id)
                .map(|m| crate::vault::space_meta::has_space_wrap(vault_path, &m))
                .unwrap_or(false)
    } else {
        vault_path
            .join(format!("meta/keywrap/{}.json", unlock.device_id))
            .exists()
            && member_file_for_device(vault_path, unlock.device_id).is_some()
    };
    (true, approved)
}

// ── S1a-2: join ceremony (invite → introduce → approve) ──
//
// Thin offline variant of the §4.1 join queue: the owner mints a
// one-time invite code (secret travels out-of-band; only its hash is
// stored repo-side), the joiner clones + introduces (a code carrying
// their device public keys and a proof of the invite secret), and an
// admin approves asynchronously — which wraps the Root Key to the
// joiner's device and ships the member record via the normal sync
// cycle. No provider API involved; transport staging (P8c) slots in
// here later.

use base64::Engine as _;
use sha2::{Digest, Sha256};
use zeroize::Zeroize;
use zeroize::Zeroizing;

/// Owner-side one-time invite (travels out-of-band inside the code; the
/// repo-side pending file records only the secret hash).
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct InviteCode {
    pub vault_id: Uuid,
    pub invite_id: Uuid,
    pub role: MemberRole,
    /// Random 32 bytes, hex. Proven at introduction; only its hash is
    /// stored repo-side.
    pub secret: String,
}

/// Repo-side pending invite record (admin-owned file).
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PendingInviteFile {
    pub invite_id: Uuid,
    pub role: MemberRole,
    pub secret_hash: String,
    /// S1a-5: member reset invites name the successor row the approval
    /// must bind (display name + role are admin-fixed; the joiner
    /// cannot rename themselves through the introduction).
    #[serde(default)]
    pub target_member: Option<Uuid>,
    /// P8c: the joiner's forge username for the transport seat. The
    /// owner grants a read-only seat at invite time (the joiner must
    /// clone to introduce) and upgrades it to write at approval. `None`
    /// = no transport seat managed (vault synced some other way).
    #[serde(default)]
    pub transport_username: Option<String>,
    /// S3-4: the resolved template (name + collection grants) the
    /// invite was minted from. Resolved at MINT time so the invite is
    /// the contract: a template deleted later changes nothing for
    /// pending invites. Applied by approve_join.
    #[serde(default)]
    pub template: Option<crate::vault::templates::EmbeddedTemplate>,
    /// Screen 6: unix seconds at creation — invites older than the
    /// provider's acceptance window surface as "likely expired" notices
    /// (re-invite = plain re-add). `0` on records written before this
    /// field existed (never treated as stale).
    #[serde(default)]
    pub created_at: u64,
    /// Family-spaces section 5: the approval seals the minor record for
    /// the fresh row, so a child joins already flagged. Mintable only
    /// on family vaults (guardian-controlled, admin-keyed); `false`
    /// on every other invite.
    #[serde(default)]
    pub minor: bool,
}

/// Joiner-side self-introduction (§4.1 join queue, offline thin
/// variant): exported as a code and presented to an admin for async
/// approval. Carries the joiner's device public keys, a proof of the
/// invite secret, and (S1a-3) their identity-signed contact card. No
/// vault secrets exist on the joiner's device yet — the approval ships
/// the keywrap via the normal sync cycle.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Introduction {
    pub vault_id: Uuid,
    pub invite_id: Uuid,
    pub secret: String,
    pub device_id: Uuid,
    pub encryption_public_key: String,
    pub signing_public_key: String,
    pub display_name: String,
    /// The joiner's self-declared email (advisory, delta-frozen after
    /// approval). `None` on introductions that skipped it.
    #[serde(default)]
    pub email: Option<String>,
    /// S1a-3: the joiner's identity-signed contact card (trust dial).
    #[serde(default)]
    pub contact_card: Option<crate::vault::contacts::SignedContactCard>,
    /// S1a-3: Ed25519 signature by the card's identity key over the
    /// device-key payload — binds the introduced device keys to the
    /// verified identity. Required for elevated-role approvals.
    #[serde(default)]
    pub identity_signature: Option<String>,
    /// PQ-1: joiner device's X25519MLKEM768 public key (1216 bytes, hex).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub hybrid_encryption_public_key: Option<String>,
}

impl Introduction {
    /// Canonical payload binding the introduced device keys to the
    /// contact card's identity key (signed by the identity at
    /// introduction; verified at approval for elevated roles).
    pub fn identity_sign_payload(
        invite_id: Uuid,
        device_id: Uuid,
        encryption_public_key: &str,
        signing_public_key: &str,
        identity_signing_pubkey: &str,
    ) -> Vec<u8> {
        Self::identity_sign_payload_with_hybrid(
            invite_id,
            device_id,
            encryption_public_key,
            signing_public_key,
            None,
            identity_signing_pubkey,
        )
    }

    /// Canonical payload binding classic + optional hybrid device keys to the
    /// contact card's identity key. Preserves v1 byte layout when `hybrid` is `None`.
    pub fn identity_sign_payload_with_hybrid(
        invite_id: Uuid,
        device_id: Uuid,
        encryption_public_key: &str,
        signing_public_key: &str,
        hybrid_encryption_public_key: Option<&str>,
        identity_signing_pubkey: &str,
    ) -> Vec<u8> {
        let mut payload = b"baluard-intro-v1\n".to_vec();
        payload.extend_from_slice(invite_id.as_bytes());
        payload.push(b'\n');
        payload.extend_from_slice(device_id.as_bytes());
        payload.push(b'\n');
        payload.extend_from_slice(encryption_public_key.as_bytes());
        payload.push(b'\n');
        payload.extend_from_slice(signing_public_key.as_bytes());
        payload.push(b'\n');
        payload.extend_from_slice(identity_signing_pubkey.as_bytes());
        if let Some(hybrid) = hybrid_encryption_public_key {
            payload.push(b'\n');
            payload.extend_from_slice(hybrid.as_bytes());
        }
        payload
    }

    /// Decode an introduction code (base64url JSON).
    pub fn decode(code: &str) -> Result<Self, BaluardError> {
        let bytes = b64_decode(code)?;
        let json = std::str::from_utf8(&bytes)
            .map_err(|e| BaluardError::from(VaultError::Metadata(format!("bad code: {e}"))))?;
        serde_json::from_str(json)
            .map_err(|e| BaluardError::from(VaultError::Metadata(format!("bad code: {e}"))))
    }

    /// Re-encode an introduction as a code (base64url JSON). Round-trips
    /// with [`Introduction::decode`] — the S1a-8 join queue uses this to
    /// feed staged requests through the standard approval path.
    pub fn encode(&self) -> Result<String, BaluardError> {
        let json = serde_json::to_vec(self)
            .map_err(|e| BaluardError::from(VaultError::Metadata(format!("encode intro: {e}"))))?;
        Ok(b64_encode(&json))
    }
}

/// Device-local member unlock material (meta/member-unlock.json,
/// gitignored): the member's own KDF params + KEK canary. The member's
/// password never touches the founding device's vault-level material.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct MemberUnlock {
    pub device_id: Uuid,
    pub kdf_params: crate::types::KdfParams,
    /// Hex-encoded KEK canary for the member's own password.
    pub kek_canary: String,
    /// S1a-3: the member's own identity seed, sealed under their
    /// kek-derived devkey seal (domain member-identity-v1). Device-local
    /// tracer substitution for the identity-rooted model.
    #[serde(default)]
    pub identity_seed_sealed: Option<String>,
}

fn b64_encode(data: &[u8]) -> String {
    base64::engine::general_purpose::URL_SAFE.encode(data)
}

fn b64_decode(s: &str) -> Result<Vec<u8>, BaluardError> {
    base64::engine::general_purpose::URL_SAFE
        .decode(s)
        .map_err(|e| BaluardError::from(VaultError::Metadata(format!("bad code: {e}"))))
}

fn sha256_hex(data: &[u8]) -> String {
    let mut hasher = Sha256::new();
    hasher.update(data);
    hex::encode(hasher.finalize())
}

/// Owner: mint a one-time invite. Returns the invite code
/// (out-of-band). The repo-side pending record carries the role and the
/// secret hash; it is consumed at approval (single-use).
/// `target_member` (S1a-5) is set on reset invites: approval binds that
/// existing successor row instead of minting a new member.
#[allow(clippy::too_many_arguments)]
pub fn create_invite(
    vault_path: &Path,
    vault_id: Uuid,
    role: MemberRole,
    target_member: Option<Uuid>,
    transport_username: Option<String>,
    template: Option<crate::vault::templates::EmbeddedTemplate>,
    minor: bool,
) -> Result<String, BaluardError> {
    // S1a-7 review: an Owner invite would mint a SECOND owner row at
    // approval, violating the single-owner invariant. Ownership changes
    // go through transfer or claim. A successor-bound reset invite
    // (target_member set, §13) carries no mint: approval binds the
    // existing successor row, so an Owner-role reset invite is safe.
    if role == MemberRole::Owner && target_member.is_none() {
        return Err(BaluardError::from(VaultError::InvalidOperation(
            "ownership cannot be invited; use an ownership transfer".into(),
        )));
    }
    // S2 IS-5: pair Space policy — owner plus one editor/viewer, no
    // more; admin+ roles never mint on a Space. Refusing at mint time
    // keeps the bad invite out of the join queue entirely. A
    // successor-bound reset invite skips the seat count: the reset
    // replaces the bound row (whose seat frees at the tombstone that
    // follows), so counting it would deadlock the stolen-device
    // journey.
    if target_member.is_none() {
        super::space::pair_gate(vault_path, role)?;
    }
    // Family-spaces section 5: the minor flag is mintable only on a
    // family vault, and never on a reset invite (the successor row
    // carries the flag over from the old row instead).
    if minor {
        if !super::space::is_family(vault_path) {
            return Err(BaluardError::from(VaultError::InvalidOperation(
                "the minor flag exists only on family vaults".into(),
            )));
        }
        if target_member.is_some() {
            return Err(BaluardError::from(VaultError::InvalidOperation(
                "a reset invite cannot carry the minor flag; the successor row keeps it".into(),
            )));
        }
        // A minor never arrives with power: admin rank on a family
        // vault would hand a child the SGK and every co-guardian
        // operation. Guardians join as admins; children as editors or
        // viewers only.
        if !matches!(role, MemberRole::Editor | MemberRole::Viewer) {
            return Err(BaluardError::from(VaultError::InvalidOperation(
                "minors can only be invited as editors or viewers".into(),
            )));
        }
    }
    let mut secret = [0u8; 32];

    getrandom::fill(&mut secret).expect("os entropy");
    let invite_id = Uuid::new_v4();
    let secret_hex = hex::encode(secret);
    let pending = PendingInviteFile {
        invite_id,
        role,
        // Hash of the hex-encoded secret (the exact string carriers in
        // the code present at introduction — same domain on both sides).
        secret_hash: sha256_hex(secret_hex.as_bytes()),
        target_member,
        transport_username,
        template,
        created_at: crate::providers::types::now_secs(),
        minor,
    };
    let dir = vault_path.join(INVITES_DIR);
    std::fs::create_dir_all(&dir)
        .map_err(|e| BaluardError::from(VaultError::Metadata(format!("pending dir: {e}"))))?;
    super::write_vault_file(
        &dir.join(format!("{invite_id}.json")),
        serde_json::to_string_pretty(&pending).unwrap().as_bytes(),
    )
    .map_err(|e| BaluardError::from(VaultError::Metadata(format!("write pending invite: {e}"))))?;
    let code = InviteCode {
        vault_id,
        invite_id,
        role,
        secret: secret_hex,
    };
    Ok(b64_encode(serde_json::to_string(&code).unwrap().as_bytes()))
}

/// Read (peek) the pending invite WITHOUT consuming it. Consumption is
/// `consume_pending_invite`.
pub fn read_pending_invite(
    vault_path: &Path,
    invite_id: Uuid,
) -> Result<PendingInviteFile, BaluardError> {
    let path = vault_path
        .join(INVITES_DIR)
        .join(format!("{invite_id}.json"));
    let data = std::fs::read_to_string(&path)
        .map_err(|e| BaluardError::from(VaultError::Metadata(format!("pending invite: {e}"))))?;
    serde_json::from_str(&data)
        .map_err(|e| BaluardError::from(VaultError::Metadata(format!("pending invite: {e}"))))
}

/// Screen 6: every unconsumed pending invite, oldest first. Powers the
/// stale-invite notice (an invite past the provider's acceptance window
/// surfaces as "likely expired — re-invite"). Malformed files are
/// skipped inert: they are admin-authored, and a corrupt foreign copy
/// must not blind the notices surface.
pub fn list_pending_invites(vault_path: &Path) -> Result<Vec<PendingInviteFile>, BaluardError> {
    let dir = vault_path.join(INVITES_DIR);
    let mut invites = Vec::new();
    let entries = match std::fs::read_dir(&dir) {
        Ok(entries) => entries,
        Err(_) => return Ok(invites),
    };
    for entry in entries.flatten() {
        let path = entry.path();
        if path.extension().and_then(|e| e.to_str()) != Some("json") {
            continue;
        }
        if let Ok(json) = std::fs::read_to_string(&path)
            && let Ok(invite) = serde_json::from_str::<PendingInviteFile>(&json)
        {
            invites.push(invite);
        }
    }
    invites.sort_by_key(|i| i.created_at);
    Ok(invites)
}

/// Verify + consume the pending invite for one introduction.
/// Single-use: a wrong secret is NOT consumed (typo can retry); a
/// correct one is.
pub fn consume_pending_invite(
    vault_path: &Path,
    invite_id: Uuid,
    secret: &str,
) -> Result<PendingInviteFile, BaluardError> {
    let path = vault_path
        .join(INVITES_DIR)
        .join(format!("{invite_id}.json"));
    let data = std::fs::read_to_string(&path)
        .map_err(|e| BaluardError::from(VaultError::Metadata(format!("pending invite: {e}"))))?;
    let pending: PendingInviteFile = serde_json::from_str(&data)
        .map_err(|e| BaluardError::from(VaultError::Metadata(format!("pending invite: {e}"))))?;
    // TTL: a leaked invite code must not stay valid forever. Records
    // with created_at 0 (pre-dating the field) keep the old behavior; a
    // future-dated created_at is refused as damage (it would never age
    // out).
    const INVITE_TTL_SECS: u64 = 30 * 24 * 3600;
    if pending.created_at != 0
        && (pending.created_at.saturating_sub(unix_now()) > 10 * 60
            || unix_now().saturating_sub(pending.created_at) >= INVITE_TTL_SECS)
    {
        // Self-clean: the record is dead either way, and removing it
        // here only affects an already-expired invite.
        let _ = std::fs::remove_file(&path);
        return Err(BaluardError::from(VaultError::InvalidOperation(
            "this invitation has expired; ask for a fresh one".into(),
        )));
    }
    if pending.secret_hash != sha256_hex(secret.as_bytes()) {
        // No hash or path in the message: it reaches untrusted hands
        // (the joiner typing a wrong code) and would leak crackable
        // material and server layout.
        return Err(BaluardError::from(VaultError::InvalidOperation(
            "the introduction secret does not match this invitation".into(),
        )));
    }
    std::fs::remove_file(&path)
        .map_err(|e| BaluardError::from(VaultError::Metadata(format!("consume invite: {e}"))))?;
    Ok(pending)
}

// ── S1a-8: repo-backed join queue ──

/// Join requests live at `meta/requests/<req_id>.json` (git-tracked):
/// staged Introduction files awaiting an async admin decision. The admin
/// stages the intro they received out-of-band; the queue makes the
/// handoff listable, deniable, and auditable (the request rides history)
/// instead of living in a command's stdout.
pub const REQUESTS_DIR: &str = "meta/requests";

/// Hard cap on one staged request file. A real Introduction is a few KB
/// (keys + card + signature); anything larger is junk or abuse.
pub const REQUEST_MAX_BYTES: usize = 64 * 1024;

/// One queued introduction, as surfaced to the admin.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct JoinRequest {
    pub req_id: Uuid,
    pub invite_id: Uuid,
    pub device_id: Uuid,
    pub display_name: String,
    #[serde(default)]
    pub email: Option<String>,
    /// Whether the request's secret matches a live pending invite's
    /// hash. Display-only: approval re-verifies through the standard
    /// path regardless.
    pub secret_ok: bool,
}

/// Stage a received introduction into the join queue. Admin-side: the
/// caller received the intro code out-of-band. Newline names are
/// rejected (payload discipline — the canonical payloads are
/// newline-delimited, S1a-3).
pub fn submit_request(vault_path: &Path, intro: &Introduction) -> Result<Uuid, BaluardError> {
    if intro.display_name.contains(['\n', '\r']) {
        return Err(BaluardError::from(VaultError::InvalidOperation(
            "introduction display name contains newlines".into(),
        )));
    }
    let bytes = serde_json::to_vec_pretty(intro)
        .map_err(|e| BaluardError::from(VaultError::Metadata(format!("encode request: {e}"))))?;
    if bytes.len() > REQUEST_MAX_BYTES {
        return Err(BaluardError::from(VaultError::InvalidOperation(
            "introduction too large".into(),
        )));
    }
    let req_id = Uuid::new_v4();
    let dir = vault_path.join(REQUESTS_DIR);
    std::fs::create_dir_all(&dir)
        .map_err(|e| BaluardError::from(VaultError::Metadata(format!("requests dir: {e}"))))?;
    super::write_vault_file(&dir.join(format!("{req_id}.json")), &bytes)
        .map_err(|e| BaluardError::from(VaultError::Metadata(format!("write request: {e}"))))?;
    Ok(req_id)
}

/// List queued requests (sorted by req_id — deterministic for UIs).
/// Malformed files are skipped and COUNTED, never listed: junk in the
/// requests dir is inert until an admin denies it. `secret_ok` checks
/// the request's secret against the live pending invite's hash.
pub fn list_requests(vault_path: &Path) -> Result<(Vec<JoinRequest>, usize), BaluardError> {
    let dir = vault_path.join(REQUESTS_DIR);
    if !dir.exists() {
        return Ok((Vec::new(), 0));
    }
    let mut req_ids: Vec<String> = std::fs::read_dir(&dir)?
        .flatten()
        .filter_map(|e| {
            let name = e.file_name().to_string_lossy().to_string();
            name.strip_suffix(".json").map(|s| s.to_string())
        })
        .collect();
    req_ids.sort();
    let mut out = Vec::new();
    let mut malformed = 0usize;
    for stem in req_ids {
        // S1a-8 review: non-UUID stems are malformed — parsing them to
        // Uuid::nil() would list unmanageable entries (nil.json does not
        // exist, so they could never be approved or denied).
        let Ok(req_id) = Uuid::parse_str(&stem) else {
            malformed += 1;
            continue;
        };
        let path = dir.join(format!("{stem}.json"));
        // S1a-8 review: the size cap is enforced on READ too — the file
        // is git-tracked, so an oversized blob can arrive via pull.
        if std::fs::metadata(&path)
            .map(|m| m.len())
            .unwrap_or(u64::MAX)
            > REQUEST_MAX_BYTES as u64
        {
            malformed += 1;
            continue;
        }
        let Ok(json) = std::fs::read_to_string(&path) else {
            malformed += 1;
            continue;
        };
        let Ok(intro) = serde_json::from_str::<Introduction>(&json) else {
            malformed += 1;
            continue;
        };
        let secret_ok = read_pending_invite(vault_path, intro.invite_id)
            .map(|p| p.secret_hash == sha256_hex(intro.secret.as_bytes()))
            .unwrap_or(false);
        out.push(JoinRequest {
            req_id,
            invite_id: intro.invite_id,
            device_id: intro.device_id,
            display_name: intro.display_name.clone(),
            email: intro.email.clone(),
            secret_ok,
        });
    }
    Ok((out, malformed))
}

/// Read one queued request back as an Introduction (approval input).
pub fn read_request(vault_path: &Path, req_id: Uuid) -> Result<Introduction, BaluardError> {
    let path = vault_path.join(REQUESTS_DIR).join(format!("{req_id}.json"));
    // S1a-8 review: same read-side cap as listing — the file is
    // git-tracked, so an oversized blob can arrive via pull.
    if std::fs::metadata(&path)
        .map(|m| m.len())
        .unwrap_or(u64::MAX)
        > REQUEST_MAX_BYTES as u64
    {
        return Err(BaluardError::from(VaultError::InvalidOperation(
            "introduction too large".into(),
        )));
    }
    let data = std::fs::read_to_string(&path).map_err(|_| {
        BaluardError::from(VaultError::InvalidOperation("request not found".into()))
    })?;
    serde_json::from_str(&data)
        .map_err(|e| BaluardError::from(VaultError::Metadata(format!("parse request: {e}"))))
}

/// Remove a queued request (consumed on approval, dropped on denial).
pub fn consume_request(vault_path: &Path, req_id: Uuid) -> Result<(), BaluardError> {
    let path = vault_path.join(REQUESTS_DIR).join(format!("{req_id}.json"));
    std::fs::remove_file(&path)
        .map_err(|e| BaluardError::from(VaultError::Metadata(format!("consume request: {e}"))))
}

/// The member id `device_id` is bound to (scans device bindings).
/// `None` when unbound or legacy (no member directory).
pub fn member_id_for_device(vault_path: &Path, device_id: Uuid) -> Option<Uuid> {
    // Same counting rule as member_role_for_device: payload agrees with
    // its directory, the row is live, and a device counted in more than
    // one subtree resolves to NOTHING, deterministically (2026-10-01
    // review blocker + agy fix round).
    let mut found: Option<Uuid> = None;
    let dir = vault_path.join(MEMBERS_DIR);
    let entries = std::fs::read_dir(&dir).ok()?;
    for entry in entries.flatten() {
        // Row FILES carry the stem (<uuid>.json); binding-subtree
        // DIRECTORIES have no .json and are skipped here.
        let raw = entry.file_name().to_string_lossy().to_string();
        let Some(stem) = raw.strip_suffix(".json") else {
            continue;
        };
        let stem = stem.to_string();
        // The binding lives under the sibling DIRECTORY (meta/members/
        // <uuid>/devices/), never under the row file's own path.
        let binding_path = dir
            .join(stem.clone())
            .join("devices")
            .join(format!("{device_id}.json"));
        if !binding_path.exists() {
            continue;
        }
        let Ok(binding_json) = std::fs::read_to_string(&binding_path) else {
            continue;
        };
        let Ok(b) = serde_json::from_str::<DeviceBinding>(&binding_json) else {
            continue;
        };
        if b.member_id.to_string() != stem || b.device_id != device_id {
            continue;
        }
        // The row must be live: bindings under tombstoned subtrees are
        // inert by design (reset re-enrollment keeps the old binding).
        let Ok(row_json) = std::fs::read_to_string(entry.path()) else {
            continue;
        };
        let Ok(row) = serde_json::from_str::<MemberFile>(&row_json) else {
            continue;
        };
        if row.reset.is_some() || row.removed.is_some() {
            continue;
        }
        if found.is_some() {
            return None;
        }
        found = Some(b.member_id);
    }
    found
}

/// Update the device-local member unlock file's sealed identity seed
/// after an identity rotation. No-op when the file is absent.
pub fn update_member_unlock_identity_seed(
    vault_path: &Path,
    sealed_hex: &str,
) -> Result<(), BaluardError> {
    let path = vault_path.join("meta/member-unlock.json");
    if !path.exists() {
        return Ok(());
    }
    let data = std::fs::read_to_string(&path).map_err(|e| {
        BaluardError::from(VaultError::Metadata(format!("read member unlock: {e}")))
    })?;
    let mut unlock: MemberUnlock = serde_json::from_str(&data).map_err(|e| {
        BaluardError::from(VaultError::Metadata(format!("parse member unlock: {e}")))
    })?;
    unlock.identity_seed_sealed = Some(sealed_hex.to_string());
    super::write_vault_file(
        &path,
        serde_json::to_string_pretty(&unlock).unwrap().as_bytes(),
    )
    .map_err(|e| BaluardError::from(VaultError::Metadata(format!("write member unlock: {e}"))))
}

/// Move the device's member identity seed between sealing keys when the
/// device key's seal class changes (hw enable/disable/rotate). No-op when
/// the device holds no member unlock row. Returns whether it re-sealed.
pub fn rebind_member_unlock_identity_seed(
    vault_path: &Path,
    from_key: &[u8; 32],
    to_key: &[u8; 32],
) -> Result<bool, BaluardError> {
    let path = vault_path.join("meta/member-unlock.json");
    if !path.exists() {
        return Ok(false);
    }
    let data = std::fs::read_to_string(&path).map_err(|e| {
        BaluardError::from(VaultError::Metadata(format!("read member unlock: {e}")))
    })?;
    let mut unlock: MemberUnlock = serde_json::from_str(&data).map_err(|e| {
        BaluardError::from(VaultError::Metadata(format!("parse member unlock: {e}")))
    })?;
    let Some(sealed_hex) = unlock.identity_seed_sealed.as_deref() else {
        return Ok(false);
    };
    let sealed =
        hex::decode(sealed_hex).map_err(|_| VaultError::Corrupt("member identity seed".into()))?;
    let keys = crate::vault::identity::open_identity(from_key, &sealed)?;
    unlock.identity_seed_sealed = Some(hex::encode(crate::vault::identity::seal_identity(
        to_key, &keys,
    )?));
    super::write_vault_file(
        &path,
        serde_json::to_string_pretty(&unlock).unwrap().as_bytes(),
    )
    .map_err(|e| BaluardError::from(VaultError::Metadata(format!("write member unlock: {e}"))))?;
    Ok(true)
}

/// Validate a self-declared email: trimmed, single-line, no spaces or
/// control characters, must contain one `@` with text on both sides,
/// RFC length caps. Advisory data — the shape check keeps it renderable
/// and sortable, it proves nothing about mailbox ownership. `None` for
/// empty/whitespace input.
pub fn normalize_email(raw: Option<&str>) -> Result<Option<String>, BaluardError> {
    let Some(raw) = raw else {
        return Ok(None);
    };
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return Ok(None);
    }
    if trimmed.contains(['\n', '\r', '\t'])
        || trimmed.chars().any(char::is_control)
        || trimmed.contains(' ')
        || trimmed.len() > 254
    {
        return Err(BaluardError::from(VaultError::InvalidOperation(
            "that does not look like an email address".into(),
        )));
    }
    let parts: Vec<&str> = trimmed.split('@').collect();
    if parts.len() != 2 || parts[0].is_empty() || parts[1].is_empty() {
        return Err(BaluardError::from(VaultError::InvalidOperation(
            "that does not look like an email address".into(),
        )));
    }
    Ok(Some(trimmed.to_string()))
}

/// Joiner: introduce yourself to a cloned vault. Verifies the invite
/// code against the repo-side pending record, then writes DEVICE-LOCAL
/// unlock material (own password, own device keys, own KDF salt). No
/// vault secrets exist on this device yet — the owner's approval ships
/// the keywrap via the normal sync cycle. Returns the introduction code
/// for the owner to approve.
pub fn create_introduction(
    vault_path: &Path,
    code: &str,
    password: &str,
    device_name: &str,
) -> Result<String, BaluardError> {
    create_introduction_with_email(vault_path, code, password, device_name, None)
}

/// Joiner: introduce yourself, declaring an email (advisory, shown to
/// the approving admin and frozen into the member row at approval).
pub fn create_introduction_with_email(
    vault_path: &Path,
    code: &str,
    password: &str,
    device_name: &str,
    email: Option<&str>,
) -> Result<String, BaluardError> {
    // Deterministic refusals first: a bad email must not consume the
    // one-time invite.
    let email = normalize_email(email)?;
    let code_bytes = b64_decode(code)?;
    let invite_json = std::str::from_utf8(&code_bytes)
        .map_err(|e| BaluardError::from(VaultError::Metadata(format!("bad code: {e}"))))?;
    let invite: InviteCode = serde_json::from_str(invite_json)
        .map_err(|e| BaluardError::from(VaultError::Metadata(format!("bad code: {e}"))))?;
    consume_pending_invite(vault_path, invite.invite_id, &invite.secret)?;

    let vault_id = crate::vault::handle::VaultHandle::vault_id_for_path(vault_path)?;
    if vault_id != invite.vault_id {
        return Err(BaluardError::from(VaultError::Metadata(
            "invite is for a different vault".into(),
        )));
    }

    // Fresh device keys + member-local KDF material (fresh salt): the
    // member's password is independent of the founding device's. The
    // joiner also generates their own identity (S1a-3) — the card signed
    // by it is the trust-dial credential.
    let (x25519_secret, x25519_public) = crate::crypto::hpke_wrap::generate_x25519_keypair();
    let (hybrid_seed, hybrid_public) = crate::crypto::hpke_wrap::generate_hybrid_keypair();
    let (ed25519_signing, ed25519_verifying) = crate::crypto::signature::generate_ed25519_keypair();
    let identity = crate::vault::identity::IdentityKeys::generate()?;
    let identity_vk_hex = hex::encode(identity.signing_key().verifying_key().as_bytes());
    let hybrid_pub_hex = hex::encode(&hybrid_public);
    let device_id = Uuid::new_v4();

    let mut kdf_params: crate::types::KdfParams = {
        let raw = std::fs::read_to_string(vault_path.join("meta/kdf-params.json"))
            .map_err(|e| BaluardError::from(VaultError::Metadata(format!("kdf params: {e}"))))?;
        serde_json::from_str(&raw)
            .map_err(|e| BaluardError::from(VaultError::Metadata(format!("kdf params: {e}"))))?
    };
    let mut salt = [0u8; 32];

    getrandom::fill(&mut salt).expect("os entropy");
    kdf_params.salt = salt.to_vec();

    let kek = Zeroizing::new(crate::crypto::kdf::derive_kek(password, &kdf_params)?);
    let session_key = Zeroizing::new(crate::crypto::hkdf_derive::derive_session_key(&kek)?);
    let kek_canary = super::canary::create_kek_canary(&session_key, vault_id)?;
    let devkey_seal = Zeroizing::new(crate::crypto::hkdf_derive::derive_devkey_seal_key(&kek)?);

    // Seal the member's identity seed under the same devkey seal so the
    // identity survives lock/unlock on this device.
    let identity_seed_sealed = hex::encode(crate::vault::identity::seal_identity(
        &devkey_seal,
        &identity,
    )?);

    // Seal the member's device private keys under their OWN kek-derived
    // seal subkey: their password never touches the founding device's
    // vault-level material.
    let mut inner = serde_json::json!({
        "device_id": device_id.to_string(),
        "x25519_private": hex::encode(x25519_secret.to_bytes()),
        "ed25519_private": hex::encode(ed25519_signing.to_bytes()),
        "hybrid_private": hex::encode(&*hybrid_seed),
    })
    .to_string();
    crate::vault::device_privkey::seal_file(
        &vault_path.join("meta/device-privkey.json"),
        &inner,
        &devkey_seal,
        Some(device_id),
    )?;
    inner.zeroize();
    super::device_privkey::write_device_id(vault_path, device_id)?;

    let unlock = MemberUnlock {
        device_id,
        kdf_params,
        kek_canary: hex::encode(&kek_canary),
        identity_seed_sealed: Some(identity_seed_sealed),
    };
    super::write_vault_file(
        &vault_path.join("meta/member-unlock.json"),
        serde_json::to_string_pretty(&unlock).unwrap().as_bytes(),
    )
    .map_err(|e| BaluardError::from(VaultError::Metadata(format!("write member unlock: {e}"))))?;

    let contact_card = crate::vault::contacts::SignedContactCard::sign_with_hybrid(
        device_name,
        &identity_vk_hex,
        &hex::encode(identity.wrapping_pub_bytes()),
        Some(&hex::encode(identity.hybrid_wrapping_pub_bytes())),
        email.as_deref(),
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap_or_default()
            .as_secs(),
        identity.signing_key(),
    )?;
    let intro = Introduction {
        vault_id: invite.vault_id,
        invite_id: invite.invite_id,
        secret: invite.secret,
        device_id,
        encryption_public_key: hex::encode(x25519_public.as_bytes()),
        signing_public_key: hex::encode(ed25519_verifying.as_bytes()),
        display_name: device_name.to_string(),
        email,
        contact_card: Some(contact_card),
        // S1a-3: the identity key signs the device-key payload, binding
        // the introduced device to the verified identity (the gate for
        // elevated roles).
        identity_signature: {
            use ed25519_dalek::Signer;
            let payload = crate::vault::members::Introduction::identity_sign_payload_with_hybrid(
                invite.invite_id,
                device_id,
                &hex::encode(x25519_public.as_bytes()),
                &hex::encode(ed25519_verifying.as_bytes()),
                Some(&hybrid_pub_hex),
                &identity_vk_hex,
            );
            Some(hex::encode(
                identity.signing_key().sign(&payload).to_bytes(),
            ))
        },
        hybrid_encryption_public_key: Some(hybrid_pub_hex),
    };
    Ok(b64_encode(
        serde_json::to_string(&intro).unwrap().as_bytes(),
    ))
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A leaked invite code must not stay valid forever: consumption
    /// past the TTL refuses and removes the pending file.
    #[test]
    fn invite_expired_refuses_consumption() {
        let temp = tempfile::tempdir().unwrap();
        let vault = temp.path();
        let code = create_invite(
            vault,
            Uuid::new_v4(),
            MemberRole::Editor,
            None,
            None,
            None,
            false,
        )
        .unwrap();
        // Find the pending file and backdate it past the TTL.
        let dir = vault.join(INVITES_DIR);
        let path = std::fs::read_dir(&dir)
            .unwrap()
            .next()
            .unwrap()
            .unwrap()
            .path();
        let mut pending: PendingInviteFile =
            serde_json::from_slice(&std::fs::read(&path).unwrap()).unwrap();
        pending.created_at = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_secs()
            - 31 * 24 * 3600;
        std::fs::write(&path, serde_json::to_vec(&pending).unwrap()).unwrap();

        let err = consume_pending_invite(vault, pending.invite_id, &code).unwrap_err();
        assert!(err.to_string().contains("expired"), "{err}");
        assert!(!path.exists(), "stale pending file removed");
    }

    /// §4.8-1: the People listing walks row files only — device binding
    /// subtrees and junk files are skipped, rows sort deterministically,
    /// and a missing directory (legacy vault) is an empty list.
    #[test]
    fn list_members_walks_rows_only() {
        let temp = tempfile::tempdir().unwrap();
        let vault = temp.path();
        let id_a = uuid::Uuid::new_v4();
        let id_b = uuid::Uuid::new_v4();
        let row = |id: uuid::Uuid, name: &str| {
            serde_json::json!({
                "id": id.to_string(),
                "display_name": name,
                "role": "editor",
                "trust": "channel",
            })
        };
        std::fs::create_dir_all(
            vault.join("meta/members/00000000-0000-0000-0000-00000000000/devices"),
        )
        .unwrap();
        std::fs::write(
            vault.join(format!("meta/members/{id_a}.json")),
            row(id_a, "Alice").to_string(),
        )
        .unwrap();
        std::fs::write(
            vault.join(format!("meta/members/{id_b}.json")),
            row(id_b, "Bob").to_string(),
        )
        .unwrap();
        // Device binding subtree + junk must not appear as rows.
        std::fs::write(
            vault.join(
                "meta/members/00000000-0000-0000-0000-00000000000/devices/11111111-1111-1111-1111-111111111111.json",
            ),
            "{}",
        )
        .unwrap();
        std::fs::write(vault.join("meta/members/notes.txt"), "junk").unwrap();
        // Malformed ROW (valid .json name, garbage body): skipped inert.
        std::fs::write(vault.join("meta/members/broken.json"), "{not json").unwrap();

        let members = list_members(vault).unwrap();
        assert_eq!(members.len(), 2);
        // Deterministic order (id bytes descending).
        let ids: Vec<Uuid> = members.iter().map(|m| m.id).collect();
        assert_eq!(ids, {
            let mut sorted = ids.clone();
            sorted.sort_by(|a, b| b.as_bytes().cmp(a.as_bytes()));
            sorted
        });

        // Legacy vault: no directory at all.
        let empty = tempfile::tempdir().unwrap();
        assert!(list_members(empty.path()).unwrap().is_empty());
    }

    /// 2026-10-01 review blocker: any member can write a binding for
    /// SOMEONE ELSE'S device into their own subtree. A device bound in two
    /// subtrees resolves to NOTHING (fail closed, deterministic), a
    /// payload that disagrees with its directory is skipped, and removing
    /// the hostile binding restores resolution.
    #[test]
    fn ambiguous_device_bindings_fail_closed() {
        let temp = tempfile::tempdir().unwrap();
        let vault = temp.path();
        let admin = uuid::Uuid::new_v4();
        let mallory = uuid::Uuid::new_v4();
        let device = uuid::Uuid::new_v4();
        let row = |id: uuid::Uuid, name: &str, role: &str| {
            serde_json::json!({
                "id": id.to_string(),
                "display_name": name,
                "role": role,
                "trust": "channel",
            })
        };
        std::fs::create_dir_all(
            vault
                .join("meta/members")
                .join(admin.to_string())
                .join("devices"),
        )
        .unwrap();
        std::fs::create_dir_all(
            vault
                .join("meta/members")
                .join(mallory.to_string())
                .join("devices"),
        )
        .unwrap();
        std::fs::write(
            vault.join(format!("meta/members/{admin}.json")),
            row(admin, "Owner", "owner").to_string(),
        )
        .unwrap();
        std::fs::write(
            vault.join(format!("meta/members/{mallory}.json")),
            row(mallory, "Mallory", "viewer").to_string(),
        )
        .unwrap();
        // The legitimate binding.
        let binding_json = serde_json::json!({
            "device_id": device.to_string(),
            "member_id": admin.to_string(),
        })
        .to_string();
        std::fs::write(
            vault
                .join("meta/members")
                .join(admin.to_string())
                .join("devices")
                .join(format!("{device}.json")),
            &binding_json,
        )
        .unwrap();
        assert_eq!(
            member_role_for_device(vault, device),
            Some(MemberRole::Owner)
        );
        assert_eq!(member_id_for_device(vault, device), Some(admin));

        // The hostile copy in Mallory's own subtree (policy-legal write,
        // the attack from the review): an AGREEING binding — payload names
        // Mallory, file sits in Mallory's subtree — which the sync walk's
        // path check alone would accept. Resolution must fail CLOSED for
        // both resolvers — never read_dir order, never a Viewer downgrade
        // of the admin.
        let hostile = serde_json::json!({
            "device_id": device.to_string(),
            "member_id": mallory.to_string(),
        })
        .to_string();
        std::fs::write(
            vault
                .join("meta/members")
                .join(mallory.to_string())
                .join("devices")
                .join(format!("{device}.json")),
            hostile,
        )
        .unwrap();
        assert_eq!(member_role_for_device(vault, device), None);
        assert_eq!(member_id_for_device(vault, device), None);

        // Repair: delete the hostile binding, resolution returns.
        std::fs::remove_file(
            vault
                .join("meta/members")
                .join(mallory.to_string())
                .join("devices")
                .join(format!("{device}.json")),
        )
        .unwrap();
        assert_eq!(
            member_role_for_device(vault, device),
            Some(MemberRole::Owner)
        );

        // A payload that disagrees with its directory is a forgery, not a
        // resolution: BOTH resolvers skip it (the role resolver parses the
        // binding too, so a junk second binding cannot DoS role resolution
        // into an ambiguity).
        let foreign = serde_json::json!({
            "device_id": device.to_string(),
            "member_id": mallory.to_string(),
        })
        .to_string();
        std::fs::write(
            vault
                .join("meta/members")
                .join(admin.to_string())
                .join("devices")
                .join(format!("{device}.json")),
            foreign,
        )
        .unwrap();
        assert_eq!(member_id_for_device(vault, device), None);
        assert_eq!(member_role_for_device(vault, device), None);

        // Reset re-enrollment: the SAME device legitimately carries an
        // inert binding under the tombstoned old row plus a live binding
        // under the successor. The tombstoned binding never counts.
        let old_row = uuid::Uuid::new_v4();
        std::fs::create_dir_all(
            vault
                .join("meta/members")
                .join(old_row.to_string())
                .join("devices"),
        )
        .unwrap();
        std::fs::write(
            vault.join(format!("meta/members/{old_row}.json")),
            serde_json::json!({
                "id": old_row.to_string(),
                "display_name": "Old",
                "role": "viewer",
                "trust": "channel",
                "reset": {"successor": admin.to_string()},
            })
            .to_string(),
        )
        .unwrap();
        std::fs::write(
            vault
                .join("meta/members")
                .join(old_row.to_string())
                .join("devices")
                .join(format!("{device}.json")),
            serde_json::json!({
                "device_id": device.to_string(),
                "member_id": old_row.to_string(),
            })
            .to_string(),
        )
        .unwrap();
        // Restore the legit binding in the admin's dir (the foreign one
        // above replaced it).
        std::fs::write(
            vault
                .join("meta/members")
                .join(admin.to_string())
                .join("devices")
                .join(format!("{device}.json")),
            &binding_json,
        )
        .unwrap();
        assert_eq!(member_id_for_device(vault, device), Some(admin));
        assert_eq!(
            member_role_for_device(vault, device),
            Some(MemberRole::Owner)
        );
    }

    /// §4.8-2: the joiner-side status checks. introduced = device-local
    /// member unlock material present; approved = the sync-shipped keywrap
    /// for THAT device landed. Nothing introduced = both false.
    #[test]
    fn join_status_tracks_introduction_and_approval() {
        let temp = tempfile::tempdir().unwrap();
        let vault = temp.path();

        // Fresh clone, nothing done yet.
        assert_eq!(join_status(vault), (false, false));

        // Introduction done: unlock material with a device id. Built via
        // the real struct so the fixture cannot drift from the writer's
        // shape (hand-typed JSON rots when MemberUnlock gains a field).
        let device_id = uuid::Uuid::new_v4();
        let unlock = MemberUnlock {
            device_id,
            kdf_params: crate::types::KdfParams::from_profile(crate::types::KdfProfile::MobileLow),
            kek_canary: "deadbeef".into(),
            identity_seed_sealed: None,
        };
        std::fs::create_dir_all(vault.join("meta")).unwrap();
        std::fs::write(
            vault.join("meta/member-unlock.json"),
            serde_json::to_string(&unlock).unwrap(),
        )
        .unwrap();
        assert_eq!(join_status(vault), (true, false));

        // Approval artifacts arrive via sync: the device keywrap AND the
        // member row + binding. Keywrap alone is not "approved".
        std::fs::create_dir_all(vault.join("meta/keywrap")).unwrap();
        std::fs::write(vault.join(format!("meta/keywrap/{device_id}.json")), "{}").unwrap();
        assert_eq!(join_status(vault), (true, false));

        let member_id = uuid::Uuid::new_v4();
        let member = serde_json::json!({
            "id": member_id.to_string(),
            "display_name": "Joiner",
            "role": "editor",
            "trust": "channel",
        });
        std::fs::create_dir_all(vault.join("meta/members")).unwrap();
        std::fs::write(
            vault.join(format!("meta/members/{member_id}.json")),
            member.to_string(),
        )
        .unwrap();
        assert_eq!(join_status(vault), (true, false));
        std::fs::create_dir_all(
            vault
                .join("meta/members")
                .join(member_id.to_string())
                .join("devices"),
        )
        .unwrap();
        std::fs::write(
            vault
                .join("meta/members")
                .join(member_id.to_string())
                .join("devices")
                .join(format!("{device_id}.json")),
            serde_json::json!({
                "device_id": device_id.to_string(),
                "member_id": member_id.to_string(),
            })
            .to_string(),
        )
        .unwrap();
        assert_eq!(join_status(vault), (true, true));
    }

    /// A corrupt member-unlock file reads as "not introduced" — the join
    /// flow stays at the start instead of hanging or erroring.
    #[test]
    fn join_status_corrupt_unlock_file_is_not_introduced() {
        let temp = tempfile::tempdir().unwrap();
        let vault = temp.path();
        std::fs::create_dir_all(vault.join("meta")).unwrap();
        std::fs::write(vault.join("meta/member-unlock.json"), "{broken").unwrap();
        assert_eq!(join_status(vault), (false, false));
    }

    /// P8c: the transport username rides the pending invite record so
    /// approval can upgrade the seat.
    #[test]
    fn create_invite_persists_transport_username() {
        let temp = tempfile::tempdir().unwrap();
        let vault_id = uuid::Uuid::new_v4();
        let code = create_invite(
            temp.path(),
            vault_id,
            MemberRole::Editor,
            None,
            Some("gituser".into()),
            None,
            false,
        )
        .unwrap();
        let raw = b64_decode(&code).unwrap();
        let invite: InviteCode = serde_json::from_slice(&raw).unwrap();
        let pending = read_pending_invite(temp.path(), invite.invite_id).unwrap();
        assert_eq!(pending.transport_username.as_deref(), Some("gituser"));

        // No username = None (invite-only sharing still works).
        let code = create_invite(
            temp.path(),
            vault_id,
            MemberRole::Viewer,
            None,
            None,
            None,
            false,
        )
        .unwrap();
        let raw = b64_decode(&code).unwrap();
        let invite: InviteCode = serde_json::from_slice(&raw).unwrap();
        let pending = read_pending_invite(temp.path(), invite.invite_id).unwrap();
        assert_eq!(pending.transport_username, None);
    }

    #[test]
    fn normalize_email_shapes() {
        assert_eq!(
            normalize_email(Some("  Bob@Example.IO ")).unwrap(),
            Some("Bob@Example.IO".to_string())
        );
        assert_eq!(normalize_email(Some("   ")).unwrap(), None);
        assert_eq!(normalize_email(None).unwrap(), None);
        for bad in [
            "no-at-sign",
            "two@@ats.io",
            "has space@x.io",
            "newline@x.io\nmore",
            "@local-only.io",
            "nodomain@",
        ] {
            assert!(normalize_email(Some(bad)).is_err(), "{bad}");
        }
    }

    #[test]
    fn create_invite_respects_pair_space_policy() {
        let temp = tempfile::tempdir().unwrap();
        let vault = temp.path();
        super::super::space::set_space_flag(vault, true).unwrap();

        // Admin never mints on a Space.
        let err = create_invite(
            vault,
            Uuid::new_v4(),
            MemberRole::Admin,
            None,
            None,
            None,
            false,
        )
        .unwrap_err();
        assert!(err.to_string().contains("editor or viewer"), "{err}");

        // Owner + one bound editor fills the pair; the next invite
        // refuses at mint time.
        let owner = MemberFile {
            id: Uuid::new_v4(),
            display_name: "Owner".into(),
            email: None,
            role: MemberRole::Owner,
            trust: TrustLevel::SelfTrust,
            identity_signing_pubkey: None,
            identity_signing_pubkey_previous: None,
            identity_rotation_signature: None,
            identity_rotated_at: None,
            reset: None,
            removed: None,
            removed_reason: None,
            transport_username: None,
            identity_wrap_pubkey: None,
            identity_hybrid_wrap_pubkey: None,
            extra: Default::default(),
        };
        write_member(vault, &owner).unwrap();
        write_device_binding(
            vault,
            &DeviceBinding {
                member_id: owner.id,
                device_id: Uuid::new_v4(),
                extra: Default::default(),
            },
        )
        .unwrap();
        create_invite(
            vault,
            Uuid::new_v4(),
            MemberRole::Editor,
            None,
            None,
            None,
            false,
        )
        .unwrap();
        let member = MemberFile {
            id: Uuid::new_v4(),
            display_name: "Pair".into(),
            email: None,
            role: MemberRole::Editor,
            trust: TrustLevel::Channel,
            identity_signing_pubkey: None,
            identity_signing_pubkey_previous: None,
            identity_rotation_signature: None,
            identity_rotated_at: None,
            reset: None,
            removed: None,
            removed_reason: None,
            transport_username: None,
            identity_wrap_pubkey: None,
            identity_hybrid_wrap_pubkey: None,
            extra: Default::default(),
        };
        // Simulate the approval that binds the second member.
        write_member(vault, &member).unwrap();
        write_device_binding(
            vault,
            &DeviceBinding {
                member_id: member.id,
                device_id: Uuid::new_v4(),
                extra: Default::default(),
            },
        )
        .unwrap();
        let err = create_invite(
            vault,
            Uuid::new_v4(),
            MemberRole::Viewer,
            None,
            None,
            None,
            false,
        )
        .unwrap_err();
        assert!(err.to_string().contains("two people"), "{err}");
    }

    #[test]
    fn transfer_demotes_old_owner_to_editor_on_space() {
        let temp = tempfile::tempdir().unwrap();
        let vault = temp.path();
        super::super::space::set_space_flag(vault, true).unwrap();
        let owner = MemberFile {
            id: Uuid::new_v4(),
            display_name: "Owner".into(),
            email: None,
            role: MemberRole::Owner,
            trust: TrustLevel::SelfTrust,
            identity_signing_pubkey: None,
            identity_signing_pubkey_previous: None,
            identity_rotation_signature: None,
            identity_rotated_at: None,
            reset: None,
            removed: None,
            removed_reason: None,
            transport_username: None,
            identity_wrap_pubkey: None,
            identity_hybrid_wrap_pubkey: None,
            extra: Default::default(),
        };
        let partner = MemberFile {
            id: Uuid::new_v4(),
            display_name: "Partner".into(),
            email: None,
            role: MemberRole::Editor,
            trust: TrustLevel::Channel,
            identity_signing_pubkey: None,
            identity_signing_pubkey_previous: None,
            identity_rotation_signature: None,
            identity_rotated_at: None,
            reset: None,
            removed: None,
            removed_reason: None,
            transport_username: None,
            identity_wrap_pubkey: None,
            identity_hybrid_wrap_pubkey: None,
            extra: Default::default(),
        };
        write_member(vault, &owner).unwrap();
        write_member(vault, &partner).unwrap();

        super::commit_ownership_swap(vault, owner.id, partner.id).unwrap();
        let old: MemberFile = serde_json::from_str(
            &std::fs::read_to_string(vault.join(MEMBERS_DIR).join(format!("{}.json", owner.id)))
                .unwrap(),
        )
        .unwrap();
        let new: MemberFile = serde_json::from_str(
            &std::fs::read_to_string(vault.join(MEMBERS_DIR).join(format!("{}.json", partner.id)))
                .unwrap(),
        )
        .unwrap();
        assert_eq!(new.role, MemberRole::Owner);
        // A pair Space has no admins: the demoted owner stays an editor
        // so a later reset of their row mints an invite the gate admits.
        assert_eq!(old.role, MemberRole::Editor);
    }

    #[test]
    fn member_record_roundtrip_preserves_unknown_hybrid_fields() {
        let dir = tempfile::tempdir().unwrap();
        let member_id = Uuid::new_v4();
        let json = serde_json::json!({
            "id": member_id,
            "display_name": "Alice",
            "email": null,
            "role": "editor",
            "trust": "verified",
            "hybrid_wrap_pubkey": hex::encode([8u8; 64]),
        })
        .to_string();
        let mut row: MemberFile = serde_json::from_str(&json).unwrap();
        row.display_name = "Alice Updated".into();
        write_member(dir.path(), &row).unwrap();
        let reloaded_raw = std::fs::read_to_string(
            dir.path()
                .join(MEMBERS_DIR)
                .join(format!("{member_id}.json")),
        )
        .unwrap();
        let reloaded_val: serde_json::Value = serde_json::from_str(&reloaded_raw).unwrap();
        assert_eq!(reloaded_val["display_name"], "Alice Updated");
        assert_eq!(reloaded_val["hybrid_wrap_pubkey"], hex::encode([8u8; 64]));
    }
}

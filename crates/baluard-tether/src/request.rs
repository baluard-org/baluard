//! Tether request channel gate (ADR 0114 decision 5b, build step 1).
//!
//! The request envelope is a strict-CBOR map inside the Noise
//! transport; the action-class table maps every bridge allowlist
//! action to a consent class; the gate FSM owns single-use request
//! ids, pending slots and terminal states. Wave 1 is default-deny:
//! the phone answers every non-ping frame with a status reply and
//! never touches vault data. Consent (decision 5b step 3) turns
//! [`GateDecision::NeedConsent`] into a prompt instead of a refusal;
//! nothing else in the gate changes.

use crate::cbor::{CborError, Reader, write_map_header, write_text, write_uint};
use crate::counters::{PairingCounters, PairingState};
use crate::keys::PairingError;

/// Hard cap on one request envelope plaintext (ADR item 12).
pub const REQUEST_MAX_BYTES: usize = 16 * 1024;
/// Absolute cap the caller may express in `deadline_ms` past `ts_ms`.
pub const REQUEST_MAX_DEADLINE_MS: u64 = 60_000;
/// Pending prompts per pairing (decision 5b: one visible, 3 queued).
pub const REQUEST_MAX_PENDING: usize = 3;
/// Terminal request ids remembered per pairing, oldest evicted.
pub const REQUEST_ID_CACHE_MAX: usize = 256;
/// Site grant absolute lifetime: 30 minutes (decision 5b A).
pub const SITE_GRANT_MAX_AGE_MS: u64 = 30 * 60 * 1000;
/// Site grant idle timeout: 10 minutes (decision 5b A).
pub const SITE_GRANT_IDLE_MS: u64 = 10 * 60 * 1000;
/// Maximum reads per site grant (decision 5b A).
pub const SITE_GRANT_MAX_READS: u32 = 20;
/// Maximum concurrent site grants per pairing (decision 5b A).
pub const SITE_GRANT_MAX_COUNT: usize = 3;

/// Consent class of a bridge action on the tether channel.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ActionClass {
    /// Metadata reads: no tap, caps and notification only (5a).
    Meta,
    /// `vault.get`: one tap, or a site grant.
    Secret,
    /// `cipher.totp_code`: one tap, or covered by the fill bundle.
    Totp,
    /// WebAuthn ceremonies: one tap with user verification, never
    /// grantable.
    Passkey,
    /// Mutations: refused until their own decision exists.
    Write,
    /// Always refused on the tether channel.
    Deny,
}

/// The class table. `baluard_core::bridge::token::BRIDGE_ALLOWED_ACTIONS`
/// is the authoritative allowlist; the drift-guard test at the bottom
/// fails the build when the two lists diverge.
pub fn action_class(action: &str) -> Option<ActionClass> {
    match action {
        "bridge.match"
        | "bridge.search"
        | "bridge.config"
        | "passkey.list"
        | "sync.autosync_status" => Some(ActionClass::Meta),
        "vault.get" => Some(ActionClass::Secret),
        "cipher.totp_code" => Some(ActionClass::Totp),
        "passkey.provider_register" | "passkey.provider_assert" | "passkey.verify" => {
            Some(ActionClass::Passkey)
        }
        "vault.add"
        | "vault.update"
        | "generator.history_add"
        | "generator.history_clear"
        | "passkey.store_registered"
        | "passkey.consume_assertion" => Some(ActionClass::Write),
        "bridge.request_unlock" => Some(ActionClass::Deny),
        _ => None,
    }
}

/// Closed reply status (decision 5b: no free-text status field).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RequestStatus {
    Pending,
    Ok,
    Denied,
    Expired,
    Blocked,
    Throttled,
    Locked,
    Bad,
}

impl RequestStatus {
    pub fn wire(self) -> u64 {
        match self {
            RequestStatus::Pending => 0,
            RequestStatus::Ok => 1,
            RequestStatus::Denied => 2,
            RequestStatus::Expired => 3,
            RequestStatus::Blocked => 4,
            RequestStatus::Throttled => 5,
            RequestStatus::Locked => 6,
            RequestStatus::Bad => 7,
        }
    }

    fn from_wire_u64(v: u64) -> Option<Self> {
        Some(match v {
            0 => RequestStatus::Pending,
            1 => RequestStatus::Ok,
            2 => RequestStatus::Denied,
            3 => RequestStatus::Expired,
            4 => RequestStatus::Blocked,
            5 => RequestStatus::Throttled,
            6 => RequestStatus::Locked,
            7 => RequestStatus::Bad,
            _ => return None,
        })
    }
}

/// One decoded tether request. `payload` keeps the raw CBOR item so a
/// later wave can decode per-action payloads without a format break.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RequestEnvelope {
    pub id: [u8; 16],
    pub ts_ms: u64,
    /// Absolute expiry the phone enforces (`ts_ms + deadline_ms`,
    /// clamped to [`REQUEST_MAX_DEADLINE_MS`]).
    pub deadline_ms: u64,
    pub action: String,
    /// The browser's claimed origin, labelled as a claim everywhere it
    /// is shown (decision 5b A).
    pub origin: Option<String>,
    pub payload: Option<Vec<u8>>,
}

/// Fill bundle window: approving `vault.get` for entry E covers one
/// `cipher.totp_code` for E within 120 s (decision 5b A).
pub const FILL_BUNDLE_TTL_MS: u64 = 120_000;
/// 3 denies within 10 min pause the pairing (decision 5b D).
pub const DENY_PAUSE_WINDOW_MS: u64 = 600_000;
pub const DENY_PAUSE_COUNT: usize = 3;

/// What the gate decided about one request.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum GateDecision {
    /// Allowed without a tap (metadata reads or active fill bundle).
    AutoApproved { class: ActionClass },
    /// The class needs a human tap before anything executes.
    NeedConsent { class: ActionClass },
    /// Answer now with this terminal status.
    Reject(RequestStatus),
}

/// Parses the strict request envelope. Unknown map keys are refused;
/// `payload` may be any single CBOR item and is kept as raw bytes.
pub fn decode_request(plaintext: &[u8]) -> Result<RequestEnvelope, PairingError> {
    let fail = |e: CborError| PairingError::Snow(format!("request:{e}"));
    let mut r = Reader::new(plaintext);
    let count = r.map().map_err(fail)?;
    // Canonical field count: v, t, id, ts_ms, action, deadline_ms and
    // at most ctx + payload.
    if !(6..=8).contains(&count) {
        return Err(PairingError::LengthViolation);
    }
    let mut version: Option<u64> = None;
    let mut kind: Option<&str> = None;
    let mut id: Option<[u8; 16]> = None;
    let mut ts_ms: Option<u64> = None;
    let mut action: Option<String> = None;
    let mut deadline_ms: Option<u64> = None;
    let mut origin: Option<String> = None;
    let mut payload: Option<Vec<u8>> = None;
    let mut seen_keys: [bool; 8] = [false; 8];
    for _ in 0..count {
        let key = r.text(1, 16).map_err(fail)?;
        let slot = match key {
            "v" => 0,
            "t" => 1,
            "id" => 2,
            "ctx" => 3,
            "ts_ms" => 4,
            "action" => 5,
            "payload" => 6,
            "deadline_ms" => 7,
            // Unknown keys refuse (strictness holds for requests).
            _ => return Err(PairingError::LengthViolation),
        };
        // The module doc's duplicate-key rule holds for requests too.
        if seen_keys[slot] {
            return Err(PairingError::LengthViolation);
        }
        seen_keys[slot] = true;
        match key {
            "v" => version = Some(r.uint_value().map_err(fail)?),
            "t" => kind = Some(r.text(1, 8).map_err(fail)?),
            "id" => {
                let raw = r.bytes(16, 16).map_err(fail)?;
                id = Some(raw.try_into().expect("16-byte id"));
            }
            "ts_ms" => ts_ms = Some(r.uint_value().map_err(fail)?),
            "action" => action = Some(r.text(1, 64).map_err(fail)?.to_string()),
            "deadline_ms" => deadline_ms = Some(r.uint_value().map_err(fail)?),
            "ctx" => {
                let ctx_count = r.map().map_err(fail)?;
                if ctx_count > 1 {
                    return Err(PairingError::LengthViolation);
                }
                if ctx_count == 1 {
                    let ctx_key = r.text(1, 16).map_err(fail)?;
                    if ctx_key != "origin" {
                        return Err(PairingError::LengthViolation);
                    }
                    origin = Some(r.text(0, 2048).map_err(fail)?.to_string());
                }
            }
            "payload" => {
                // One opaque byte-string item, captured raw for the
                // per-action decoders of later waves.
                let raw = r.bytes(0, 8192).map_err(fail)?;
                payload = Some(raw.to_vec());
            }
            // Unreachable: the slot map refused unknown keys.
            _ => return Err(PairingError::LengthViolation),
        }
    }
    r.finish().map_err(fail)?;
    let version = version.ok_or(PairingError::LengthViolation)?;
    if version != 1 || kind != Some("req") {
        return Err(PairingError::LengthViolation);
    }
    let id = id.ok_or(PairingError::LengthViolation)?;
    let ts_ms = ts_ms.ok_or(PairingError::LengthViolation)?;
    let action = action.ok_or(PairingError::LengthViolation)?;
    let deadline_ms = ts_ms.saturating_add(
        deadline_ms
            .unwrap_or(REQUEST_MAX_DEADLINE_MS)
            .min(REQUEST_MAX_DEADLINE_MS),
    );
    Ok(RequestEnvelope {
        id,
        ts_ms,
        deadline_ms,
        action,
        origin,
        payload,
    })
}

/// Decoded canonical status reply: `(id, status, payload)`.
pub type DecodedReply = ([u8; 16], RequestStatus, Option<Vec<u8>>);

/// Decodes a canonical status reply into `(id, status, payload)`.
pub fn decode_reply(plaintext: &[u8]) -> Result<DecodedReply, PairingError> {
    let fail = |e: CborError| PairingError::Snow(format!("reply:{e}"));
    let mut r = Reader::new(plaintext);
    let count = r.map().map_err(fail)?;
    if count != 4 && count != 5 {
        return Err(PairingError::LengthViolation);
    }
    let mut kind: Option<&str> = None;
    let mut version: Option<u64> = None;
    let mut id: Option<[u8; 16]> = None;
    let mut status: Option<RequestStatus> = None;
    let mut payload: Option<Vec<u8>> = None;
    for _ in 0..count {
        let key = r.text(1, 8).map_err(fail)?;
        match key {
            "t" if kind.is_none() => kind = Some(r.text(1, 8).map_err(fail)?),
            "v" if version.is_none() => version = Some(r.uint_value().map_err(fail)?),
            "id" if id.is_none() => {
                let raw = r.bytes(16, 16).map_err(fail)?;
                id = Some(raw.try_into().expect("16-byte id"));
            }
            "st" if status.is_none() => {
                let wire = r.uint_value().map_err(fail)?;
                status =
                    Some(RequestStatus::from_wire_u64(wire).ok_or(PairingError::LengthViolation)?);
            }
            "p" if payload.is_none() => {
                let raw = r.bytes(0, REQUEST_MAX_BYTES).map_err(fail)?;
                payload = Some(raw.to_vec());
            }
            _ => return Err(PairingError::LengthViolation),
        }
    }
    r.finish().map_err(fail)?;
    if kind != Some("rep") || version != Some(1) {
        return Err(PairingError::LengthViolation);
    }
    let id = id.ok_or(PairingError::LengthViolation)?;
    let status = status.ok_or(PairingError::LengthViolation)?;
    Ok((id, status, payload))
}

/// Decodes a canonical status reply into `(id, status)`; the phone's
/// tests and the extension client share this shape.
pub fn decode_reply_status(plaintext: &[u8]) -> Result<([u8; 16], RequestStatus), PairingError> {
    let (id, status, _) = decode_reply(plaintext)?;
    Ok((id, status))
}

/// Encodes a canonical status reply.
pub fn encode_reply(id: &[u8; 16], status: RequestStatus) -> Vec<u8> {
    encode_reply_with_payload(id, status, None)
}

/// Encodes a canonical status reply with an optional payload.
pub fn encode_reply_with_payload(
    id: &[u8; 16],
    status: RequestStatus,
    payload: Option<&[u8]>,
) -> Vec<u8> {
    let mut out = Vec::with_capacity(32 + payload.map_or(0, |p| p.len()));
    write_map_header(&mut out, if payload.is_some() { 5 } else { 4 });
    write_text(&mut out, "t");
    write_text(&mut out, "rep");
    write_text(&mut out, "v");
    write_uint(&mut out, 1);
    write_text(&mut out, "id");
    crate::cbor::write_bytes(&mut out, id);
    write_text(&mut out, "st");
    write_uint(&mut out, status.wire());
    if let Some(p) = payload {
        write_text(&mut out, "p");
        crate::cbor::write_bytes(&mut out, p);
    }
    out
}

/// A pending request slot waiting for a human consent tap.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PendingRequest {
    pub id: [u8; 16],
    pub deadline_ms: u64,
    pub class: ActionClass,
    pub epoch: u64,
    pub action: String,
    pub origin: Option<String>,
    pub payload: Option<Vec<u8>>,
    pub cipher_id: Option<String>,
    pub grant_domain: Option<String>,
}

/// Ephemeral in-memory site grant (ADR 0114 decision 5b A).
/// Keyed by `(domain, class)` per pairing; never persisted to disk.
#[derive(Debug, Clone)]
struct SiteGrant {
    domain: String,
    class: ActionClass,
    created_ms: u64,
    last_used_ms: u64,
    reads: u32,
}

impl SiteGrant {
    fn is_valid(&self, now_ms: u64) -> bool {
        now_ms.saturating_sub(self.created_ms) <= SITE_GRANT_MAX_AGE_MS
            && now_ms.saturating_sub(self.last_used_ms) <= SITE_GRANT_IDLE_MS
            && self.reads < SITE_GRANT_MAX_READS
    }
}

/// The pairing-level request FSM: single-use ids, bounded pending
/// slots, terminal-state memory, fill bundle, site grants, and deny
/// escalation.
#[derive(Debug, Default)]
pub struct RequestGate {
    pending: Vec<PendingRequest>,
    seen: Vec<([u8; 16], RequestStatus)>,
    counters: PairingCounters,
    epoch: u64,
    fill_bundle: Option<(String, u64)>,
    grants: Vec<SiteGrant>,
    deny_stamps_ms: Vec<u64>,
    /// Wave 3's consent surface sets this; until then no pending slot
    /// is ever taken, so a quiet phone cannot throttle itself out.
    consent_active: bool,
}

impl RequestGate {
    pub fn counters(&self) -> &PairingCounters {
        &self.counters
    }

    pub fn counters_mut(&mut self) -> &mut PairingCounters {
        &mut self.counters
    }

    pub fn epoch(&self) -> u64 {
        self.epoch
    }

    /// Bumps the session epoch, cancels all pending prompts from
    /// previous sessions, and clears in-memory site grants.
    pub fn bump_epoch(&mut self) {
        self.epoch = self.epoch.saturating_add(1);
        let cancelled: Vec<[u8; 16]> = self.pending.drain(..).map(|p| p.id).collect();
        for id in cancelled {
            self.remember(&id, RequestStatus::Expired);
        }
        self.clear_grants();
    }

    /// Clears all in-memory site grants (called on lock, pause,
    /// revoke, service stop, or session close).
    pub fn clear_grants(&mut self) {
        self.grants.clear();
    }

    /// Grants `(domain, class)` for 30 min / 10 min idle / 20 reads,
    /// capped at 3 concurrent grants per pairing (oldest-used evicted).
    pub fn grant_site(&mut self, domain: &str, class: ActionClass, now_ms: u64) {
        if !matches!(class, ActionClass::Secret | ActionClass::Totp) {
            return;
        }
        let domain = domain.trim().to_ascii_lowercase();
        if domain.is_empty() {
            return;
        }
        self.grants.retain(|g| g.is_valid(now_ms));
        self.grants
            .retain(|g| !(g.domain == domain && g.class == class));
        if self.grants.len() >= SITE_GRANT_MAX_COUNT
            && let Some((idx, _)) = self
                .grants
                .iter()
                .enumerate()
                .min_by_key(|(_, g)| g.last_used_ms)
        {
            self.grants.remove(idx);
        }
        self.grants.push(SiteGrant {
            domain,
            class,
            created_ms: now_ms,
            last_used_ms: now_ms,
            reads: 0,
        });
    }

    fn consume_site_grant(&mut self, domain: &str, class: ActionClass, now_ms: u64) -> bool {
        if !matches!(class, ActionClass::Secret | ActionClass::Totp) {
            return false;
        }
        let domain = domain.trim().to_ascii_lowercase();
        self.grants.retain(|g| g.is_valid(now_ms));
        let Some(pos) = self
            .grants
            .iter()
            .position(|g| g.domain == domain && g.class == class)
        else {
            return false;
        };
        let g = &mut self.grants[pos];
        g.reads += 1;
        g.last_used_ms = now_ms;
        if g.reads >= SITE_GRANT_MAX_READS {
            self.grants.remove(pos);
        }
        true
    }

    /// Number of currently valid site grants (sweeps expired ones).
    pub fn grant_count(&mut self, now_ms: u64) -> usize {
        self.grants.retain(|g| g.is_valid(now_ms));
        self.grants.len()
    }

    /// Arms a 120 s fill-bundle allowance for `cipher_id` after a
    /// `vault.get` approval.
    pub fn arm_fill_bundle(&mut self, cipher_id: String, now_ms: u64) {
        self.fill_bundle = Some((cipher_id, now_ms.saturating_add(FILL_BUNDLE_TTL_MS)));
    }

    fn consume_fill_bundle(&mut self, cipher_id: &str, now_ms: u64) -> bool {
        let valid = self
            .fill_bundle
            .as_ref()
            .is_some_and(|(id, exp)| id == cipher_id && now_ms <= *exp);
        if valid {
            self.fill_bundle = None;
            true
        } else {
            false
        }
    }

    /// Classifies and admits one request.
    pub fn admit(&mut self, req: &RequestEnvelope, now_ms: u64) -> GateDecision {
        self.admit_with_context(req, None, None, now_ms)
    }

    /// Classifies and admits one request, using `cipher_id` (when known)
    /// to match an active fill bundle for `cipher.totp_code`.
    pub fn admit_with_cipher(
        &mut self,
        req: &RequestEnvelope,
        cipher_id: Option<&str>,
        now_ms: u64,
    ) -> GateDecision {
        self.admit_with_context(req, cipher_id, None, now_ms)
    }

    /// Classifies and admits one request with optional `cipher_id` (for
    /// fill-bundle matching) and verified `grant_domain` (for site-grant
    /// matching and offering).
    pub fn admit_with_context(
        &mut self,
        req: &RequestEnvelope,
        cipher_id: Option<&str>,
        grant_domain: Option<&str>,
        now_ms: u64,
    ) -> GateDecision {
        if let Some((_, st)) = self.seen.iter().find(|(id, _)| id == &req.id) {
            return GateDecision::Reject(*st);
        }
        // Before any other check: a retransmitted id whose slot is
        // still open answers Pending, non-terminal and unremembered,
        // so a stale-by-skew or action-changed retransmission can
        // never write a wrong terminal state over a live prompt.
        if self.pending.iter().any(|p| p.id == req.id) {
            return GateDecision::Reject(RequestStatus::Pending);
        }
        let Some(class) = action_class(&req.action) else {
            return self.reject(req.id, RequestStatus::Bad);
        };
        if self.counters.state() != PairingState::Active {
            self.clear_grants();
            return self.reject(req.id, RequestStatus::Blocked);
        }
        if req.ts_ms.abs_diff(now_ms) > crate::params::TIMESTAMP_SKEW_MS {
            return self.reject(req.id, RequestStatus::Expired);
        }
        // Anchored to the phone's clock: an extension-supplied
        // timestamp can never stretch or buy a slot.
        let deadline = now_ms.saturating_add(
            req.deadline_ms
                .saturating_sub(req.ts_ms)
                .min(REQUEST_MAX_DEADLINE_MS),
        );
        if now_ms > deadline {
            return self.reject(req.id, RequestStatus::Expired);
        }
        self.sweep_expired(now_ms);
        match class {
            ActionClass::Deny | ActionClass::Write => self.reject(req.id, RequestStatus::Blocked),
            ActionClass::Passkey => {
                if !self.consent_active {
                    return self.reject(req.id, RequestStatus::Blocked);
                }
                if self.pending.len() >= REQUEST_MAX_PENDING {
                    return self.reject(req.id, RequestStatus::Throttled);
                }
                self.pending.push(PendingRequest {
                    id: req.id,
                    deadline_ms: deadline,
                    class,
                    epoch: self.epoch,
                    action: req.action.clone(),
                    origin: req.origin.clone(),
                    payload: req.payload.clone(),
                    cipher_id: cipher_id.map(str::to_string),
                    grant_domain: None, // PASSKEY is never grantable (decision 5b A)
                });
                GateDecision::NeedConsent { class }
            }
            ActionClass::Meta => {
                if !self.consent_active {
                    return self.reject(req.id, RequestStatus::Blocked);
                }
                GateDecision::AutoApproved { class }
            }
            ActionClass::Secret | ActionClass::Totp => {
                if !self.consent_active {
                    // Default-deny (build step 1): the class is known
                    // but no consent surface exists yet; the id is
                    // remembered so a replay cannot re-enter.
                    return self.reject(req.id, RequestStatus::Blocked);
                }
                if class == ActionClass::Totp
                    && let Some(cid) = cipher_id
                    && self.consume_fill_bundle(cid, now_ms)
                {
                    return GateDecision::AutoApproved { class };
                }
                let grant_domain_norm = grant_domain
                    .map(str::trim)
                    .filter(|s| !s.is_empty())
                    .map(str::to_ascii_lowercase);
                if let Some(ref dom) = grant_domain_norm
                    && self.consume_site_grant(dom, class, now_ms)
                {
                    return GateDecision::AutoApproved { class };
                }
                if self.pending.len() >= REQUEST_MAX_PENDING {
                    return self.reject(req.id, RequestStatus::Throttled);
                }
                self.pending.push(PendingRequest {
                    id: req.id,
                    deadline_ms: deadline,
                    class,
                    epoch: self.epoch,
                    action: req.action.clone(),
                    origin: req.origin.clone(),
                    payload: req.payload.clone(),
                    cipher_id: cipher_id.map(str::to_string),
                    grant_domain: grant_domain_norm,
                });
                GateDecision::NeedConsent { class }
            }
        }
    }

    fn sweep_expired(&mut self, now_ms: u64) {
        let mut expired = Vec::new();
        self.pending.retain(|p| {
            if now_ms > p.deadline_ms {
                expired.push((p.id, RequestStatus::Expired));
                false
            } else {
                true
            }
        });
        for (id, st) in expired {
            self.remember(&id, st);
        }
    }

    /// Wave 3: enables the pending-slot path so consent classes come
    /// back as [`GateDecision::NeedConsent`]. Disabling clears grants.
    pub fn set_consent_active(&mut self, active: bool) {
        self.consent_active = active;
        if !active {
            self.clear_grants();
        }
    }

    /// Resolves a pending slot with a terminal status (wave 3: the
    /// consent surface calls this; `Ok` only ever reaches the vault
    /// dispatcher, never this gate).
    pub fn resolve(&mut self, id: &[u8; 16], status: RequestStatus, now_ms: u64) -> bool {
        let Some(pos) = self.pending.iter().position(|p| &p.id == id) else {
            return false;
        };
        // An expired prompt resolves as Expired whatever the answer.
        let expired = now_ms > self.pending[pos].deadline_ms;
        let terminal = if expired {
            RequestStatus::Expired
        } else {
            status
        };
        self.pending.remove(pos);
        self.remember(id, terminal);
        true
    }

    /// Resolves a pending consent prompt by user decision. Returns the
    /// removed [`PendingRequest`] and terminal status (`Ok`, `Denied`,
    /// or `Expired`). Records 3-deny-in-10-min pause escalation.
    pub fn resolve_pending(
        &mut self,
        id: &[u8; 16],
        approved: bool,
        now_ms: u64,
    ) -> Option<(PendingRequest, RequestStatus)> {
        let pos = self.pending.iter().position(|p| &p.id == id)?;
        let req = self.pending.remove(pos);
        let expired = now_ms > req.deadline_ms || req.epoch != self.epoch;
        let terminal = if expired {
            RequestStatus::Expired
        } else if approved {
            RequestStatus::Ok
        } else {
            let cutoff = now_ms.saturating_sub(DENY_PAUSE_WINDOW_MS);
            self.deny_stamps_ms.retain(|&t| t >= cutoff);
            self.deny_stamps_ms.push(now_ms);
            if self.deny_stamps_ms.len() >= DENY_PAUSE_COUNT {
                self.counters.pause();
                self.clear_grants();
            }
            RequestStatus::Denied
        };
        self.remember(id, terminal);
        Some((req, terminal))
    }

    fn reject(&mut self, id: [u8; 16], status: RequestStatus) -> GateDecision {
        self.remember(&id, status);
        GateDecision::Reject(status)
    }

    fn remember(&mut self, id: &[u8; 16], status: RequestStatus) {
        self.seen.push((*id, status));
        while self.seen.len() > REQUEST_ID_CACHE_MAX {
            self.seen.remove(0);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use baluard_core::bridge::token::BRIDGE_ALLOWED_ACTIONS;

    fn env(action: &str, ts: u64) -> RequestEnvelope {
        RequestEnvelope {
            id: [7u8; 16],
            ts_ms: ts,
            deadline_ms: ts + 5_000,
            action: action.to_string(),
            origin: Some("https://example.com".into()),
            payload: None,
        }
    }

    #[test]
    fn class_table_matches_the_bridge_allowlist_exactly() {
        // Set equality in both directions: the class table covers
        // every allowlist entry and names nothing outside it.
        for action in BRIDGE_ALLOWED_ACTIONS {
            assert!(
                action_class(action).is_some(),
                "unclassified bridge action: {action}"
            );
        }
        for action in [
            "bridge.match",
            "bridge.search",
            "bridge.config",
            "passkey.list",
            "sync.autosync_status",
            "vault.get",
            "cipher.totp_code",
            "passkey.provider_register",
            "passkey.provider_assert",
            "passkey.verify",
            "vault.add",
            "vault.update",
            "generator.history_add",
            "generator.history_clear",
            "passkey.store_registered",
            "passkey.consume_assertion",
            "bridge.request_unlock",
        ] {
            assert!(
                BRIDGE_ALLOWED_ACTIONS.contains(&action),
                "class table names an unallowlisted action: {action}"
            );
        }
        assert_eq!(action_class("vault.unlock"), None);
    }

    #[test]
    fn write_and_deny_classes_refuse_in_the_gate() {
        let mut gate = RequestGate::default();
        assert_eq!(
            gate.admit(&env("vault.add", 1_000), 1_500),
            GateDecision::Reject(RequestStatus::Blocked)
        );
        let mut id = [7u8; 16];
        id[15] = 2;
        let mut e = env("bridge.request_unlock", 1_000);
        e.id = id;
        assert_eq!(
            gate.admit(&e, 1_500),
            GateDecision::Reject(RequestStatus::Blocked)
        );
    }

    #[test]
    fn consent_classes_default_deny_without_a_pending_slot() {
        let mut gate = RequestGate::default();
        let decision = gate.admit(&env("vault.get", 1_000), 1_500);
        assert_eq!(
            decision,
            GateDecision::Reject(RequestStatus::Blocked),
            "wave 1 default-deny: no consent surface exists yet"
        );
        // The id is terminal now: a replay of the same id gets the
        // same refusal without a second slot.
        let again = gate.admit(&env("vault.get", 1_000), 1_600);
        assert_eq!(again, GateDecision::Reject(RequestStatus::Blocked));
        assert_eq!(gate.pending.len(), 0);
    }

    #[test]
    fn consent_active_takes_pending_slots_and_throttles_overflow() {
        let mut gate = RequestGate::default();
        gate.set_consent_active(true);
        for i in 0..3u8 {
            let mut e = env("vault.get", 1_000);
            e.id = [i; 16];
            assert_eq!(
                gate.admit(&e, 1_500),
                GateDecision::NeedConsent {
                    class: ActionClass::Secret
                }
            );
        }
        let mut overflow = env("vault.get", 1_000);
        overflow.id = [9; 16];
        assert_eq!(
            gate.admit(&overflow, 1_500),
            GateDecision::Reject(RequestStatus::Throttled)
        );
    }

    #[test]
    fn far_future_timestamps_cannot_buy_an_unexpiring_slot() {
        let mut gate = RequestGate::default();
        gate.set_consent_active(true);
        let mut e = env("vault.get", 1_000 + 3_600_000);
        e.deadline_ms = 1_000 + 3_600_000 + 30_000;
        // 1 h ahead of the gate's clock is outside the skew window.
        assert_eq!(
            gate.admit(&e, 1_000),
            GateDecision::Reject(RequestStatus::Expired)
        );
    }

    #[test]
    fn pending_retransmission_answers_pending_not_a_second_slot() {
        let mut gate = RequestGate::default();
        gate.set_consent_active(true);
        let e = env("vault.get", 1_000);
        assert!(matches!(
            gate.admit(&e, 1_000),
            GateDecision::NeedConsent { .. }
        ));
        // Retransmission while the slot is open: Pending, non-terminal,
        // not remembered, and no second slot.
        assert_eq!(
            gate.admit(&e, 1_500),
            GateDecision::Reject(RequestStatus::Pending)
        );
        assert_eq!(gate.pending.len(), 1);
        // Resolve, then the id reads the terminal status from `seen`.
        assert!(gate.resolve(&[7u8; 16], RequestStatus::Ok, 2_000));
        assert_eq!(
            gate.admit(&e, 2_500),
            GateDecision::Reject(RequestStatus::Ok)
        );
    }

    #[test]
    fn resolve_after_expiry_records_expired() {
        let mut gate = RequestGate::default();
        gate.set_consent_active(true);
        let e = env("cipher.totp_code", 1_000);
        assert!(matches!(
            gate.admit(&e, 1_000),
            GateDecision::NeedConsent { .. }
        ));
        assert!(gate.resolve(&[7u8; 16], RequestStatus::Ok, 99_000));
        // A retransmission reads the terminal Expired, not Ok.
        assert_eq!(
            gate.admit(&e, 99_500),
            GateDecision::Reject(RequestStatus::Expired)
        );
    }

    #[test]
    fn unknown_actions_and_deadlines_refuse_cleanly() {
        let mut gate = RequestGate::default();
        assert_eq!(
            gate.admit(&env("vault.unlock", 1_000), 1_500),
            GateDecision::Reject(RequestStatus::Bad)
        );
        // A timestamp outside the handshake skew window is stale no
        // matter what deadline it claims (the deadline itself is now
        // phone-anchored, so it cannot expire at admit time).
        const NOW: u64 = 1_800_000_000_000;
        let mut stale = env("vault.get", NOW - 2 * crate::params::TIMESTAMP_SKEW_MS);
        stale.id = [8u8; 16];
        assert_eq!(
            gate.admit(&stale, NOW),
            GateDecision::Reject(RequestStatus::Expired)
        );
    }

    #[test]
    fn envelope_round_trips_and_refuses_shapes() {
        let mut wire = Vec::new();
        crate::cbor::write_map_header(&mut wire, 7);
        // Canonical key order: t, v, id, ctx, ts_ms, action,
        // deadline_ms.
        crate::cbor::write_text(&mut wire, "t");
        crate::cbor::write_text(&mut wire, "req");
        crate::cbor::write_text(&mut wire, "v");
        crate::cbor::write_uint(&mut wire, 1);
        crate::cbor::write_text(&mut wire, "id");
        crate::cbor::write_bytes(&mut wire, &[9u8; 16]);
        crate::cbor::write_text(&mut wire, "ctx");
        crate::cbor::write_map_header(&mut wire, 1);
        crate::cbor::write_text(&mut wire, "origin");
        crate::cbor::write_text(&mut wire, "https://example.com");
        crate::cbor::write_text(&mut wire, "ts_ms");
        crate::cbor::write_uint(&mut wire, 5_000);
        crate::cbor::write_text(&mut wire, "action");
        crate::cbor::write_text(&mut wire, "vault.get");
        crate::cbor::write_text(&mut wire, "deadline_ms");
        crate::cbor::write_uint(&mut wire, 4_000);

        let req = decode_request(&wire).unwrap();
        assert_eq!(req.id, [9u8; 16]);
        assert_eq!(req.action, "vault.get");
        assert_eq!(req.origin.as_deref(), Some("https://example.com"));
        assert_eq!(req.deadline_ms, 9_000);
        assert!(req.payload.is_none());

        // Trailing bytes and non-CBOR input refuse; a duplicate key
        // refuses (the module doc's strictness holds for requests).
        let mut bad = wire.clone();
        bad.push(0x00);
        assert!(decode_request(&bad).is_err());
        assert!(decode_request(b"not cbor").is_err());
        let mut dup = Vec::new();
        crate::cbor::write_map_header(&mut dup, 7);
        crate::cbor::write_text(&mut dup, "t");
        crate::cbor::write_text(&mut dup, "req");
        crate::cbor::write_text(&mut dup, "v");
        crate::cbor::write_uint(&mut dup, 1);
        crate::cbor::write_text(&mut dup, "id");
        crate::cbor::write_bytes(&mut dup, &[1u8; 16]);
        crate::cbor::write_text(&mut dup, "ts_ms");
        crate::cbor::write_uint(&mut dup, 5_000);
        crate::cbor::write_text(&mut dup, "ts_ms");
        crate::cbor::write_uint(&mut dup, 5_000);
        crate::cbor::write_text(&mut dup, "action");
        crate::cbor::write_text(&mut dup, "vault.get");
        crate::cbor::write_text(&mut dup, "deadline_ms");
        crate::cbor::write_uint(&mut dup, 4_000);
        assert!(decode_request(&dup).is_err());
    }

    #[test]
    fn resolve_records_the_terminal_state() {
        let mut gate = RequestGate::default();
        gate.set_consent_active(true);
        assert!(matches!(
            gate.admit(&env("cipher.totp_code", 1_000), 1_000),
            GateDecision::NeedConsent { .. }
        ));
        assert!(gate.resolve(&[7u8; 16], RequestStatus::Ok, 2_000));
        assert!(!gate.resolve(&[7u8; 16], RequestStatus::Ok, 2_000));
    }

    #[test]
    fn fill_bundle_auto_approves_one_totp_for_same_entry_within_120s() {
        let mut gate = RequestGate::default();
        gate.set_consent_active(true);
        gate.arm_fill_bundle("cipher-1".into(), 10_000);

        // Wrong cipher needs consent.
        let mut e_other = env("cipher.totp_code", 11_000);
        e_other.id = [10u8; 16];
        assert_eq!(
            gate.admit_with_cipher(&e_other, Some("cipher-2"), 11_000),
            GateDecision::NeedConsent {
                class: ActionClass::Totp
            }
        );

        // Matching cipher within 120s auto-approves once.
        let mut e_match = env("cipher.totp_code", 12_000);
        e_match.id = [11u8; 16];
        assert_eq!(
            gate.admit_with_cipher(&e_match, Some("cipher-1"), 12_000),
            GateDecision::AutoApproved {
                class: ActionClass::Totp
            }
        );

        // Second TOTP for same cipher is not covered (one-shot).
        let mut e_second = env("cipher.totp_code", 13_000);
        e_second.id = [12u8; 16];
        assert_eq!(
            gate.admit_with_cipher(&e_second, Some("cipher-1"), 13_000),
            GateDecision::NeedConsent {
                class: ActionClass::Totp
            }
        );
    }

    #[test]
    fn three_denies_in_ten_minutes_pauses_pairing_and_epoch_cancels_pending() {
        let mut gate = RequestGate::default();
        gate.set_consent_active(true);
        for i in 0..3u8 {
            let mut e = env("vault.get", 10_000 + u64::from(i) * 1_000);
            e.id = [20 + i; 16];
            assert!(matches!(
                gate.admit(&e, 10_000 + u64::from(i) * 1_000),
                GateDecision::NeedConsent { .. }
            ));
            let (_, st) = gate
                .resolve_pending(&e.id, false, 10_500 + u64::from(i) * 1_000)
                .unwrap();
            assert_eq!(st, RequestStatus::Denied);
        }
        assert_eq!(gate.counters().state(), PairingState::Paused);

        // Resume, open a pending prompt, then bump epoch -> cancelled.
        assert!(gate.counters_mut().resume());
        let mut e4 = env("vault.get", 20_000);
        e4.id = [30u8; 16];
        assert!(matches!(
            gate.admit(&e4, 20_000),
            GateDecision::NeedConsent { .. }
        ));
        gate.bump_epoch();
        assert_eq!(
            gate.admit(&e4, 20_001),
            GateDecision::Reject(RequestStatus::Expired)
        );
    }

    #[test]
    fn reply_with_payload_round_trips() {
        let id = [9u8; 16];
        let encoded =
            encode_reply_with_payload(&id, RequestStatus::Ok, Some(br#"{"code":"123456"}"#));
        let (out_id, st, payload) = decode_reply(&encoded).unwrap();
        assert_eq!(out_id, id);
        assert_eq!(st, RequestStatus::Ok);
        assert_eq!(payload.as_deref(), Some(&br#"{"code":"123456"}"#[..]));
    }

    #[test]
    fn site_grant_covers_matching_domain_and_class_only() {
        let mut gate = RequestGate::default();
        gate.set_consent_active(true);
        gate.grant_site("Example.COM", ActionClass::Secret, 10_000);

        // Matching domain + class auto-approves.
        let mut e1 = env("vault.get", 11_000);
        e1.id = [40u8; 16];
        assert_eq!(
            gate.admit_with_context(&e1, Some("c1"), Some("example.com"), 11_000),
            GateDecision::AutoApproved {
                class: ActionClass::Secret
            }
        );

        // Different class (Totp) still needs consent.
        let mut e2 = env("cipher.totp_code", 12_000);
        e2.id = [41u8; 16];
        assert_eq!(
            gate.admit_with_context(&e2, Some("c1"), Some("example.com"), 12_000),
            GateDecision::NeedConsent {
                class: ActionClass::Totp
            }
        );

        // Different domain still needs consent.
        let mut e3 = env("vault.get", 13_000);
        e3.id = [42u8; 16];
        assert_eq!(
            gate.admit_with_context(&e3, Some("c1"), Some("other.com"), 13_000),
            GateDecision::NeedConsent {
                class: ActionClass::Secret
            }
        );

        // URL-less request (grant_domain = None) never rides a grant.
        let mut e4 = env("vault.get", 14_000);
        e4.id = [43u8; 16];
        assert_eq!(
            gate.admit_with_context(&e4, Some("c1"), None, 14_000),
            GateDecision::NeedConsent {
                class: ActionClass::Secret
            }
        );
    }

    #[test]
    fn site_grant_respects_idle_absolute_and_read_caps() {
        let mut gate = RequestGate::default();
        gate.set_consent_active(true);

        // 20-read cap: 20 reads succeed, 21st needs consent.
        gate.grant_site("a.com", ActionClass::Secret, 10_000);
        for i in 0..20u8 {
            let mut e = env("vault.get", 10_000 + u64::from(i) * 100);
            e.id = [50 + i; 16];
            assert_eq!(
                gate.admit_with_context(&e, Some("c1"), Some("a.com"), 10_000 + u64::from(i) * 100),
                GateDecision::AutoApproved {
                    class: ActionClass::Secret
                }
            );
        }
        let mut e21 = env("vault.get", 15_000);
        e21.id = [80u8; 16];
        assert_eq!(
            gate.admit_with_context(&e21, Some("c1"), Some("a.com"), 15_000),
            GateDecision::NeedConsent {
                class: ActionClass::Secret
            }
        );

        // 10 min idle cap.
        gate.grant_site("b.com", ActionClass::Secret, 20_000);
        let mut e_idle = env("vault.get", 20_000 + SITE_GRANT_IDLE_MS + 1);
        e_idle.id = [81u8; 16];
        assert_eq!(
            gate.admit_with_context(
                &e_idle,
                Some("c1"),
                Some("b.com"),
                20_000 + SITE_GRANT_IDLE_MS + 1
            ),
            GateDecision::NeedConsent {
                class: ActionClass::Secret
            }
        );

        // 30 min absolute cap even when kept warm every 5 min.
        gate.grant_site("c.com", ActionClass::Secret, 100_000);
        for step in 1..=5u64 {
            let t = 100_000 + step * (5 * 60 * 1000);
            let mut e = env("vault.get", t);
            e.id = [90 + step as u8; 16];
            assert_eq!(
                gate.admit_with_context(&e, Some("c1"), Some("c.com"), t),
                GateDecision::AutoApproved {
                    class: ActionClass::Secret
                }
            );
        }
        let t_past = 100_000 + SITE_GRANT_MAX_AGE_MS + 1;
        let mut e_abs = env("vault.get", t_past);
        e_abs.id = [99u8; 16];
        assert_eq!(
            gate.admit_with_context(&e_abs, Some("c1"), Some("c.com"), t_past),
            GateDecision::NeedConsent {
                class: ActionClass::Secret
            }
        );
    }

    #[test]
    fn site_grant_caps_at_three_and_clears_on_epoch() {
        let mut gate = RequestGate::default();
        gate.set_consent_active(true);
        gate.grant_site("one.com", ActionClass::Secret, 1_000);
        gate.grant_site("two.com", ActionClass::Secret, 2_000);
        gate.grant_site("three.com", ActionClass::Secret, 3_000);
        assert_eq!(gate.grant_count(3_000), 3);

        // 4th grant evicts least-recently-used ("one.com").
        gate.grant_site("four.com", ActionClass::Secret, 4_000);
        assert_eq!(gate.grant_count(4_000), 3);

        let mut e_one = env("vault.get", 4_100);
        e_one.id = [100u8; 16];
        assert_eq!(
            gate.admit_with_context(&e_one, Some("c1"), Some("one.com"), 4_100),
            GateDecision::NeedConsent {
                class: ActionClass::Secret
            }
        );

        gate.bump_epoch();
        assert_eq!(gate.grant_count(4_200), 0);
    }

    #[test]
    fn passkey_requires_consent_and_is_never_grantable() {
        let mut gate = RequestGate::default();
        // Default-deny when consent is inactive.
        let e0 = env("passkey.provider_assert", 1_000);
        assert_eq!(
            gate.admit_with_context(&e0, None, Some("example.com"), 1_000),
            GateDecision::Reject(RequestStatus::Blocked)
        );

        gate.set_consent_active(true);
        gate.grant_site("example.com", ActionClass::Passkey, 2_000);
        assert_eq!(gate.grant_count(2_000), 0);

        for (idx, action) in [
            "passkey.provider_assert",
            "passkey.provider_register",
            "passkey.verify",
        ]
        .into_iter()
        .enumerate()
        {
            let mut e = env(action, 3_000 + idx as u64 * 100);
            e.id = [110 + idx as u8; 16];
            assert_eq!(
                gate.admit_with_context(&e, None, Some("example.com"), 3_000 + idx as u64 * 100),
                GateDecision::NeedConsent {
                    class: ActionClass::Passkey
                }
            );
        }

        // Pending queue cap applies to Passkey too (3 pending -> 4th throttled).
        let mut e4 = env("passkey.provider_assert", 3_500);
        e4.id = [114u8; 16];
        assert_eq!(
            gate.admit_with_context(&e4, None, Some("example.com"), 3_500),
            GateDecision::Reject(RequestStatus::Throttled)
        );
    }
}

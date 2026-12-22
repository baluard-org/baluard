//! Phone-side persisted rate counters and pairing lifecycle (ADR 0114
//! decision 5a / 5b).
//!
//! Pure state machine + strict-CBOR snapshot codec. Every limit mirrors
//! `baluard_core::bridge::token` (enforced by a drift-guard test in
//! `request.rs` / here):
//! - Secret reads (`vault.get`, `cipher.totp_code`, `passkey.provider_assert`,
//!   `passkey.verify`): 30 / min (throttles) and 200 / rolling 24 h
//!   (auto-revokes on the 201st read).
//! - `bridge.match`: counted per distinct registrable domain — 500
//!   probed / 24 h, 150 matched / 24 h, 60 new / min (throttles; never
//!   revokes).
//! - Throttle escalation: throttle trips on 3 separate UTC days pause
//!   the pairing until biometric resume.

use crate::cbor::{Reader, write_array_header, write_map_header, write_text, write_uint};
use crate::keys::PairingError;

pub const READ_RATE_LIMIT_PER_MINUTE: usize = 30;
pub const READ_RATE_LIMIT_PER_DAY: usize = 200;
pub const READ_WINDOW_MIN_MS: u64 = 60_000;
pub const WINDOW_DAY_MS: u64 = 86_400_000;

pub const MATCH_PROBED_LIMIT_PER_DAY: usize = 500;
pub const MATCH_MATCHED_LIMIT_PER_DAY: usize = 150;
pub const MATCH_NEW_LIMIT_PER_MINUTE: usize = 60;

pub const META_RATE_LIMIT_PER_MINUTE: usize = 30;
pub const META_RATE_LIMIT_PER_DAY: usize = 500;

pub const THROTTLE_PAUSE_DAYS: usize = 3;
const MAX_DOMAIN_LEN: usize = 255;
const MAX_THROTTLE_DAYS: usize = 64;
const COUNTERS_CBOR_VERSION: u64 = 1;

/// Persisted lifecycle state of one tether pairing (ADR 0114 decision 5b D).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum PairingState {
    #[default]
    Active,
    Paused,
    Revoked,
}

impl PairingState {
    pub fn wire(self) -> u64 {
        match self {
            PairingState::Active => 0,
            PairingState::Paused => 1,
            PairingState::Revoked => 2,
        }
    }

    fn from_wire(v: u64) -> Option<Self> {
        Some(match v {
            0 => PairingState::Active,
            1 => PairingState::Paused,
            2 => PairingState::Revoked,
            _ => return None,
        })
    }
}

/// Outcome of charging one action against [`PairingCounters`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ChargeOutcome {
    Allowed,
    Throttled { newly_paused: bool },
    Revoked,
    Blocked,
}

/// Per-pairing rate counters and lifecycle state.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct PairingCounters {
    state: PairingState,
    read_stamps_ms: Vec<u64>,
    match_probed: Vec<(String, u64)>,
    match_matched: Vec<(String, u64)>,
    throttle_days: Vec<u64>,
    meta_stamps_ms: Vec<u64>,
}

impl PairingCounters {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn state(&self) -> PairingState {
        self.state
    }

    pub fn throttle_day_count(&self) -> usize {
        self.throttle_days.len()
    }

    pub fn reads_in_day(&mut self, now_ms: u64) -> usize {
        self.prune_reads(now_ms);
        self.read_stamps_ms.len()
    }

    pub fn probed_in_day(&mut self, now_ms: u64) -> usize {
        self.prune_probed(now_ms);
        self.match_probed.len()
    }

    pub fn matched_in_day(&mut self, now_ms: u64) -> usize {
        self.prune_matched(now_ms);
        self.match_matched.len()
    }

    /// Charges one secret-yielding read (`vault.get`, `cipher.totp_code`,
    /// `passkey.provider_assert`, `passkey.verify`).
    pub fn charge_secret_read(&mut self, now_ms: u64) -> ChargeOutcome {
        if self.state != PairingState::Active {
            return ChargeOutcome::Blocked;
        }
        self.prune_reads(now_ms);
        if self.read_stamps_ms.len() >= READ_RATE_LIMIT_PER_DAY {
            self.state = PairingState::Revoked;
            return ChargeOutcome::Revoked;
        }
        let min_cutoff = now_ms.saturating_sub(READ_WINDOW_MIN_MS);
        let in_min = self
            .read_stamps_ms
            .iter()
            .filter(|&&t| t >= min_cutoff)
            .count();
        if in_min >= READ_RATE_LIMIT_PER_MINUTE {
            let newly_paused = self.record_throttle(now_ms);
            return ChargeOutcome::Throttled { newly_paused };
        }
        self.read_stamps_ms.push(now_ms);
        ChargeOutcome::Allowed
    }

    /// Charges one `bridge.match` probe for a registrable domain.
    /// Repeat probes of an already-counted domain in the 24 h window
    /// are free.
    pub fn charge_match_probe(&mut self, domain: &str, now_ms: u64) -> ChargeOutcome {
        if self.state != PairingState::Active {
            return ChargeOutcome::Blocked;
        }
        self.prune_probed(now_ms);
        let key = normalize_domain(domain);
        if self.match_probed.iter().any(|(d, _)| d == &key) {
            return ChargeOutcome::Allowed;
        }
        if self.match_probed.len() >= MATCH_PROBED_LIMIT_PER_DAY {
            let newly_paused = self.record_throttle(now_ms);
            return ChargeOutcome::Throttled { newly_paused };
        }
        let min_cutoff = now_ms.saturating_sub(READ_WINDOW_MIN_MS);
        let new_in_min = self
            .match_probed
            .iter()
            .filter(|(_, t)| *t >= min_cutoff)
            .count();
        if new_in_min >= MATCH_NEW_LIMIT_PER_MINUTE {
            let newly_paused = self.record_throttle(now_ms);
            return ChargeOutcome::Throttled { newly_paused };
        }
        self.match_probed.push((key, now_ms));
        ChargeOutcome::Allowed
    }

    /// Charges one `bridge.match` hit (credential matched) for a
    /// registrable domain.
    pub fn charge_match_hit(&mut self, domain: &str, now_ms: u64) -> ChargeOutcome {
        if self.state != PairingState::Active {
            return ChargeOutcome::Blocked;
        }
        self.prune_matched(now_ms);
        let key = normalize_domain(domain);
        if self.match_matched.iter().any(|(d, _)| d == &key) {
            return ChargeOutcome::Allowed;
        }
        if self.match_matched.len() >= MATCH_MATCHED_LIMIT_PER_DAY {
            let newly_paused = self.record_throttle(now_ms);
            return ChargeOutcome::Throttled { newly_paused };
        }
        self.match_matched.push((key, now_ms));
        ChargeOutcome::Allowed
    }

    /// Charges one non-`bridge.match` metadata query (`bridge.search`,
    /// `passkey.list`, `bridge.config`, `sync.autosync_status`).
    pub fn charge_meta_read(&mut self, now_ms: u64) -> ChargeOutcome {
        if self.state != PairingState::Active {
            return ChargeOutcome::Blocked;
        }
        let day_cutoff = now_ms.saturating_sub(WINDOW_DAY_MS);
        self.meta_stamps_ms.retain(|&t| t >= day_cutoff);
        if self.meta_stamps_ms.len() >= META_RATE_LIMIT_PER_DAY {
            let newly_paused = self.record_throttle(now_ms);
            return ChargeOutcome::Throttled { newly_paused };
        }
        let min_cutoff = now_ms.saturating_sub(READ_WINDOW_MIN_MS);
        let in_min = self
            .meta_stamps_ms
            .iter()
            .filter(|&&t| t >= min_cutoff)
            .count();
        if in_min >= META_RATE_LIMIT_PER_MINUTE {
            let newly_paused = self.record_throttle(now_ms);
            return ChargeOutcome::Throttled { newly_paused };
        }
        self.meta_stamps_ms.push(now_ms);
        ChargeOutcome::Allowed
    }

    /// Records a throttle trip on `now_ms`'s UTC day. Returns `true`
    /// when this trip transitions `Active -> Paused`.
    pub fn record_throttle(&mut self, now_ms: u64) -> bool {
        let day = now_ms / WINDOW_DAY_MS;
        if !self.throttle_days.contains(&day) {
            self.throttle_days.push(day);
            while self.throttle_days.len() > MAX_THROTTLE_DAYS {
                self.throttle_days.remove(0);
            }
        }
        if self.state == PairingState::Active && self.throttle_days.len() >= THROTTLE_PAUSE_DAYS {
            self.state = PairingState::Paused;
            return true;
        }
        false
    }

    /// Resumes a paused pairing (after biometric confirmation) and
    /// clears the throttle-day escalation history. Returns `false` if
    /// the pairing is revoked or not paused.
    pub fn resume(&mut self) -> bool {
        if self.state == PairingState::Paused {
            self.state = PairingState::Active;
            self.throttle_days.clear();
            return true;
        }
        false
    }

    /// Pauses an active pairing (e.g. after 3 denies in 10 min).
    pub fn pause(&mut self) -> bool {
        if self.state == PairingState::Active {
            self.state = PairingState::Paused;
            return true;
        }
        false
    }

    /// Permanently revokes the pairing.
    pub fn revoke(&mut self) {
        self.state = PairingState::Revoked;
    }

    /// Encodes the counters and state as a strict-CBOR snapshot for
    /// app-private persistence.
    pub fn encode_cbor(&self) -> Vec<u8> {
        let mut out = Vec::with_capacity(256);
        write_map_header(&mut out, 6);

        write_text(&mut out, "v");
        write_uint(&mut out, COUNTERS_CBOR_VERSION);

        write_text(&mut out, "state");
        write_uint(&mut out, self.state.wire());

        write_text(&mut out, "reads");
        write_array_header(&mut out, self.read_stamps_ms.len());
        for &ts in &self.read_stamps_ms {
            write_uint(&mut out, ts);
        }

        write_text(&mut out, "probed");
        write_array_header(&mut out, self.match_probed.len());
        for (dom, ts) in &self.match_probed {
            write_array_header(&mut out, 2);
            write_text(&mut out, dom);
            write_uint(&mut out, *ts);
        }

        write_text(&mut out, "matched");
        write_array_header(&mut out, self.match_matched.len());
        for (dom, ts) in &self.match_matched {
            write_array_header(&mut out, 2);
            write_text(&mut out, dom);
            write_uint(&mut out, *ts);
        }

        write_text(&mut out, "tdays");
        write_array_header(&mut out, self.throttle_days.len());
        for &day in &self.throttle_days {
            write_uint(&mut out, day);
        }
        out
    }

    /// Decodes a persisted strict-CBOR snapshot.
    pub fn decode_cbor(bytes: &[u8]) -> Result<Self, PairingError> {
        let mut r = Reader::new(bytes);
        let count = r.map().map_err(|_| PairingError::LengthViolation)?;
        let mut version: Option<u64> = None;
        let mut state: Option<PairingState> = None;
        let mut reads: Option<Vec<u64>> = None;
        let mut probed: Option<Vec<(String, u64)>> = None;
        let mut matched: Option<Vec<(String, u64)>> = None;
        let mut tdays: Option<Vec<u64>> = None;

        for _ in 0..count {
            let key = r.text(1, 16).map_err(|_| PairingError::LengthViolation)?;
            match key {
                "v" if version.is_none() => {
                    version = Some(r.uint_value().map_err(|_| PairingError::LengthViolation)?);
                }
                "state" if state.is_none() => {
                    let v = r.uint_value().map_err(|_| PairingError::LengthViolation)?;
                    state = Some(PairingState::from_wire(v).ok_or(PairingError::LengthViolation)?);
                }
                "reads" if reads.is_none() => {
                    reads = Some(read_u64_vec(&mut r, READ_RATE_LIMIT_PER_DAY)?);
                }
                "probed" if probed.is_none() => {
                    probed = Some(read_domain_vec(&mut r, MATCH_PROBED_LIMIT_PER_DAY)?);
                }
                "matched" if matched.is_none() => {
                    matched = Some(read_domain_vec(&mut r, MATCH_MATCHED_LIMIT_PER_DAY)?);
                }
                "tdays" if tdays.is_none() => {
                    tdays = Some(read_u64_vec(&mut r, MAX_THROTTLE_DAYS)?);
                }
                _ => return Err(PairingError::LengthViolation),
            }
        }
        r.finish().map_err(|_| PairingError::LengthViolation)?;
        if version != Some(COUNTERS_CBOR_VERSION) {
            return Err(PairingError::LengthViolation);
        }
        Ok(Self {
            state: state.ok_or(PairingError::LengthViolation)?,
            read_stamps_ms: reads.ok_or(PairingError::LengthViolation)?,
            match_probed: probed.ok_or(PairingError::LengthViolation)?,
            match_matched: matched.ok_or(PairingError::LengthViolation)?,
            throttle_days: tdays.ok_or(PairingError::LengthViolation)?,
            meta_stamps_ms: Vec::new(),
        })
    }

    fn prune_reads(&mut self, now_ms: u64) {
        let cutoff = now_ms.saturating_sub(WINDOW_DAY_MS);
        self.read_stamps_ms.retain(|&t| t >= cutoff);
    }

    fn prune_probed(&mut self, now_ms: u64) {
        let cutoff = now_ms.saturating_sub(WINDOW_DAY_MS);
        self.match_probed.retain(|(_, t)| *t >= cutoff);
    }

    fn prune_matched(&mut self, now_ms: u64) {
        let cutoff = now_ms.saturating_sub(WINDOW_DAY_MS);
        self.match_matched.retain(|(_, t)| *t >= cutoff);
    }
}

fn read_u64_vec(r: &mut Reader<'_>, max_len: usize) -> Result<Vec<u64>, PairingError> {
    let n = r.array().map_err(|_| PairingError::LengthViolation)?;
    if n > max_len {
        return Err(PairingError::LengthViolation);
    }
    let mut out = Vec::with_capacity(n);
    for _ in 0..n {
        out.push(r.uint_value().map_err(|_| PairingError::LengthViolation)?);
    }
    Ok(out)
}

fn read_domain_vec(r: &mut Reader<'_>, max_len: usize) -> Result<Vec<(String, u64)>, PairingError> {
    let n = r.array().map_err(|_| PairingError::LengthViolation)?;
    if n > max_len {
        return Err(PairingError::LengthViolation);
    }
    let mut out = Vec::with_capacity(n);
    for _ in 0..n {
        let pair_len = r.array().map_err(|_| PairingError::LengthViolation)?;
        if pair_len != 2 {
            return Err(PairingError::LengthViolation);
        }
        let dom = r
            .text(1, MAX_DOMAIN_LEN)
            .map_err(|_| PairingError::LengthViolation)?;
        let ts = r.uint_value().map_err(|_| PairingError::LengthViolation)?;
        out.push((dom.to_string(), ts));
    }
    Ok(out)
}

fn normalize_domain(raw: &str) -> String {
    let trimmed = raw.trim().to_ascii_lowercase();
    if trimmed.is_empty() {
        "<empty>".to_string()
    } else if trimmed.len() > MAX_DOMAIN_LEN {
        trimmed[..MAX_DOMAIN_LEN].to_string()
    } else {
        trimmed
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn constants_match_baluard_core_token() {
        assert_eq!(
            READ_RATE_LIMIT_PER_MINUTE,
            baluard_core::bridge::token::READ_RATE_LIMIT_PER_MINUTE as usize
        );
        assert_eq!(
            READ_RATE_LIMIT_PER_DAY,
            baluard_core::bridge::token::READ_RATE_LIMIT_PER_DAY as usize
        );
        assert_eq!(
            READ_WINDOW_MIN_MS,
            baluard_core::bridge::token::READ_RATE_WINDOW_SECONDS * 1_000
        );
        assert_eq!(
            WINDOW_DAY_MS,
            baluard_core::bridge::token::READ_RATE_WINDOW_DAY_SECONDS * 1_000
        );
    }

    #[test]
    fn secret_reads_throttle_at_31_per_min_and_revoke_at_201_per_day() {
        let mut c = PairingCounters::new();
        let mut now = 1_000_000;
        for _ in 0..30 {
            assert_eq!(c.charge_secret_read(now), ChargeOutcome::Allowed);
        }
        assert_eq!(
            c.charge_secret_read(now),
            ChargeOutcome::Throttled {
                newly_paused: false
            }
        );
        assert_eq!(c.state(), PairingState::Active);

        // Advance past minute windows to reach 200 total in the same 24 h.
        for batch in 0..5 {
            now += 70_000;
            for _ in 0..30 {
                assert_eq!(c.charge_secret_read(now), ChargeOutcome::Allowed);
            }
            let _ = batch;
        }
        now += 70_000;
        for _ in 0..20 {
            assert_eq!(c.charge_secret_read(now), ChargeOutcome::Allowed);
        }
        assert_eq!(c.reads_in_day(now), 200);
        // 201st read in rolling 24 h auto-revokes.
        assert_eq!(c.charge_secret_read(now), ChargeOutcome::Revoked);
        assert_eq!(c.state(), PairingState::Revoked);
        assert_eq!(
            c.charge_secret_read(now + 90_000_000),
            ChargeOutcome::Blocked
        );
        assert!(!c.resume());
    }

    #[test]
    fn match_probe_deduplicates_domains_and_throttles_without_revoking() {
        let mut c = PairingCounters::new();
        let mut now = 10_000;
        // Repeat probes of the same domain are free.
        for _ in 0..100 {
            assert_eq!(
                c.charge_match_probe("example.com", now),
                ChargeOutcome::Allowed
            );
        }
        assert_eq!(c.probed_in_day(now), 1);

        // 59 more distinct domains fit in the 1-minute window (total 60).
        for i in 1..60 {
            assert_eq!(
                c.charge_match_probe(&format!("site{i}.com"), now),
                ChargeOutcome::Allowed
            );
        }
        // 61st distinct domain in 1 minute throttles.
        assert_eq!(
            c.charge_match_probe("site60.com", now),
            ChargeOutcome::Throttled {
                newly_paused: false
            }
        );

        // Advance past minute window to fill up to 500 distinct probed.
        let mut count = 60;
        while count < 500 {
            now += 70_000;
            for _ in 0..60 {
                if count >= 500 {
                    break;
                }
                assert_eq!(
                    c.charge_match_probe(&format!("d{count}.org"), now),
                    ChargeOutcome::Allowed
                );
                count += 1;
            }
        }
        assert_eq!(c.probed_in_day(now), 500);
        assert_eq!(
            c.charge_match_probe("overflow.org", now),
            ChargeOutcome::Throttled {
                newly_paused: false
            }
        );
        // Never revokes.
        assert_eq!(c.state(), PairingState::Active);
    }

    #[test]
    fn match_hit_caps_at_150_distinct_domains_per_day() {
        let mut c = PairingCounters::new();
        let now = 50_000;
        for i in 0..150 {
            assert_eq!(
                c.charge_match_hit(&format!("hit{i}.net"), now),
                ChargeOutcome::Allowed
            );
        }
        assert_eq!(c.charge_match_hit("hit0.net", now), ChargeOutcome::Allowed);
        assert_eq!(
            c.charge_match_hit("hit150.net", now),
            ChargeOutcome::Throttled {
                newly_paused: false
            }
        );
        assert_eq!(c.state(), PairingState::Active);
    }

    #[test]
    fn throttle_on_three_separate_days_pauses_until_resume() {
        let mut c = PairingCounters::new();
        let day1 = WINDOW_DAY_MS + 1_000;
        let day2 = 2 * WINDOW_DAY_MS + 1_000;
        let day3 = 3 * WINDOW_DAY_MS + 1_000;

        assert!(!c.record_throttle(day1));
        assert!(!c.record_throttle(day1 + 5_000)); // same day
        assert_eq!(c.throttle_day_count(), 1);
        assert_eq!(c.state(), PairingState::Active);

        assert!(!c.record_throttle(day2));
        assert_eq!(c.throttle_day_count(), 2);
        assert_eq!(c.state(), PairingState::Active);

        assert!(c.record_throttle(day3));
        assert_eq!(c.state(), PairingState::Paused);
        assert_eq!(
            c.charge_match_probe("a.com", day3 + 1),
            ChargeOutcome::Blocked
        );

        assert!(c.resume());
        assert_eq!(c.state(), PairingState::Active);
        assert_eq!(c.throttle_day_count(), 0);
        assert_eq!(
            c.charge_match_probe("a.com", day3 + 2),
            ChargeOutcome::Allowed
        );
    }

    #[test]
    fn cbor_round_trip_preserves_state_and_counters() {
        let mut c = PairingCounters::new();
        let now = 5 * WINDOW_DAY_MS + 1_000;
        assert_eq!(c.charge_secret_read(now), ChargeOutcome::Allowed);
        assert_eq!(
            c.charge_match_probe("example.com", now),
            ChargeOutcome::Allowed
        );
        assert_eq!(
            c.charge_match_hit("example.com", now),
            ChargeOutcome::Allowed
        );
        c.record_throttle(now);

        let encoded = c.encode_cbor();
        let decoded = PairingCounters::decode_cbor(&encoded).expect("decode");
        assert_eq!(decoded, c);
    }
}

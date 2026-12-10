//! Runtime P2P lifecycle manager (ADR 0113): lazy `iroh` endpoint start/stop,
//! roster synchronization, and foreground-only mobile control.
//!
//! p2p-nodeid-discovery proposal: the endpoint runs on a per-vault derived
//! seed (`derive_p2p_node_seed`), the peer roster is the encrypted
//! settings NodeId map (never the plaintext roster pubkeys), and a
//! supervisor task dials enrolled peers on enable, after every successful
//! sync cycle, and on a slow interval fallback.

use std::collections::HashMap;
use std::path::{Path, PathBuf};
use std::str::FromStr;
use std::sync::Arc;

use baluard_core::crypto::hkdf_derive::derive_settings_key;
use baluard_core::sync::engine::PullResult;
use baluard_core::sync::p2p::derive_p2p_node_seed;
use baluard_core::sync::p2p::{
    RosterAuthorizer, build_endpoint, fetch_and_integrate_from_peer, handle_incoming_connection,
};
use iroh::{Endpoint, NodeAddr, NodeId, SecretKey};
use tokio::sync::Mutex;
use tokio::task::JoinHandle;

/// Fallback dial cadence when no sync cycle lands: covers peer appearance
/// (a remote device that just enabled P2P) while this device sits idle.
const P2P_DIAL_INTERVAL: std::time::Duration = std::time::Duration::from_secs(120);

#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize)]
#[serde(tag = "outcome", rename_all = "snake_case")]
pub enum P2pSyncOutcome {
    NoNewCommits,
    AlreadyUpToDate,
    FastForward,
    Merged,
    Conflict { files: Vec<String> },
}

impl From<Option<PullResult>> for P2pSyncOutcome {
    fn from(res: Option<PullResult>) -> Self {
        match res {
            None => Self::NoNewCommits,
            Some(PullResult::AlreadyUpToDate) => Self::AlreadyUpToDate,
            Some(PullResult::FastForward) => Self::FastForward,
            Some(PullResult::Merged) => Self::Merged,
            Some(PullResult::Conflict { files, .. }) => Self::Conflict { files },
        }
    }
}

/// One enrolled peer's reachability, for the status JSON: a missing
/// `last_seen_ms` is the visible reason a stalled sync has no data.
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize)]
pub struct P2pPeerStatus {
    pub node_id: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub last_seen_ms: Option<u64>,
}

#[derive(Debug, Clone, serde::Serialize)]
pub struct P2pStatus {
    pub enabled: bool,
    pub running: bool,
    pub node_id: Option<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub peers: Vec<P2pPeerStatus>,
}

struct ActiveNode {
    endpoint: Endpoint,
    authorizer: RosterAuthorizer,
    accept_task: JoinHandle<()>,
    supervisor_task: JoinHandle<()>,
}

/// Sync-side material the supervisor reads fresh on every dial pass.
/// Capturing it once left a stale meta IKM after a key rotation, which
/// silently froze the roster (revoked peers stayed authorized).
#[derive(Clone)]
pub(crate) struct P2pMaterial {
    pub meta_ikm: zeroize::Zeroizing<[u8; 64]>,
    pub devkey_seal: Option<[u8; 32]>,
    pub device_id: String,
}

#[derive(Clone)]
pub(crate) struct SupervisorContext {
    pub vault_path: PathBuf,
    pub cycle_success: tokio::sync::watch::Receiver<u64>,
    /// Conflict pause mirror: dials stop while autosync is paused.
    pub paused: Arc<std::sync::atomic::AtomicBool>,
    // Deliberately NO autosync cycle lock here: a peer dial can hold a
    // transfer open for up to 180s, and holding the cycle lock that long
    // starves git cycles (they try_lock and bail). Correctness is already
    // guaranteed by the folder lock both integrations take.
}

/// Lazy P2P node manager. Pays zero network/battery cost until `start` is called.
#[derive(Clone)]
pub struct P2pManager {
    inner: Arc<Mutex<Option<ActiveNode>>>,
    enabled: Arc<std::sync::atomic::AtomicBool>,
    /// Latest sync-side material, pushed by the domain whenever it reads
    /// it fresh (enable, resume, roster refresh). None = not armed.
    material: Arc<tokio::sync::watch::Sender<Option<P2pMaterial>>>,
    last_seen: Arc<Mutex<HashMap<NodeId, u64>>>,
}

impl Default for P2pManager {
    fn default() -> Self {
        Self {
            inner: Arc::new(Mutex::new(None)),
            enabled: Arc::new(std::sync::atomic::AtomicBool::new(false)),
            material: Arc::new(tokio::sync::watch::channel(None).0),
            last_seen: Arc::new(Mutex::new(HashMap::new())),
        }
    }
}

/// Read the peer NodeId map straight from settings.enc without a vault
/// handle (supervisor context: owned key material, no borrow of state).
pub(crate) fn decrypt_p2p_node_ids(
    meta_ikm: &[u8; 64],
    vault_path: &Path,
) -> Result<HashMap<String, String>, String> {
    let enc_path = vault_path.join("meta/settings.enc");
    let data = std::fs::read(&enc_path).map_err(|e| format!("settings.enc read: {e}"))?;
    let key = derive_settings_key(meta_ikm).map_err(|e| format!("settings key: {e}"))?;
    let envelope =
        baluard_core::vault::envelope::deserialize(&data).map_err(|e| format!("envelope: {e}"))?;
    let plain = baluard_core::crypto::aead::decrypt(&key, &envelope)
        .map_err(|e| format!("settings decrypt: {e}"))?;
    let enc: baluard_core::vault::manifest::EncryptedSettings =
        serde_json::from_slice(&plain).map_err(|e| format!("settings parse: {e}"))?;
    Ok(enc.p2p_node_ids.unwrap_or_default())
}

/// Peer NodeIds from the map, excluding this device's own entry.
pub(crate) fn peer_node_ids_from_map(
    map: &HashMap<String, String>,
    own_device_id: &str,
) -> Vec<NodeId> {
    map.iter()
        .filter(|(dev, _)| dev.as_str() != own_device_id)
        .filter_map(|(_, id)| NodeId::from_str(id).ok())
        .collect()
}

fn now_ms() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap_or_default()
        .as_millis() as u64
}

impl P2pManager {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn is_enabled(&self) -> bool {
        self.enabled.load(std::sync::atomic::Ordering::Relaxed)
    }

    pub fn set_enabled(&self, on: bool) {
        self.enabled.store(on, std::sync::atomic::Ordering::Relaxed);
    }

    /// Push fresh sync-side material; the supervisor picks it up on the
    /// next dial pass. None disarms (disable).
    /// Arm or disarm the supervisor material. Arming is refused unless an
    /// endpoint is live: storing session key material into a stopped
    /// manager would break the zeroize-on-lock invariant (a lock's stop
    /// would otherwise race a refresh's arm and lose). Clearing is always
    /// allowed. `start` arms via the initial-material parameter while it
    /// still holds the inner lock, bypassing this gate legitimately.
    pub(crate) async fn set_material(&self, m: Option<P2pMaterial>) {
        // The guard must span the check AND the send: a stop racing the
        // arm would otherwise clear after our check and leave the material
        // armed with no endpoint (the exact zeroize-on-lock hole).
        let guard = self.inner.lock().await;
        if m.is_some() && guard.is_none() {
            return;
        }
        self.material.send_replace(m);
    }

    fn material(&self) -> Option<P2pMaterial> {
        self.material.borrow().clone()
    }

    pub async fn running(&self) -> bool {
        self.inner.lock().await.is_some()
    }

    pub async fn status(&self) -> P2pStatus {
        let guard = self.inner.lock().await;
        let last_seen = self.last_seen.lock().await;
        let peers: Vec<P2pPeerStatus> = match guard.as_ref() {
            Some(active) => active
                .authorizer
                .allowed_peers()
                .into_iter()
                .map(|id| P2pPeerStatus {
                    node_id: id.to_string(),
                    last_seen_ms: last_seen.get(&id).copied(),
                })
                .collect(),
            None => Vec::new(),
        };
        P2pStatus {
            enabled: self.is_enabled(),
            running: guard.is_some(),
            node_id: guard.as_ref().map(|n| n.endpoint.node_id().to_string()),
            peers,
        }
    }

    /// Start the `iroh` endpoint on the per-vault derived node seed with the
    /// enrolled peer NodeIds as the roster, and spawn the dial supervisor.
    /// Does not touch the enabled flag: the domain owns it, so a disable
    /// racing a resume cannot silently re-arm the feature.
    pub(crate) async fn start(
        &self,
        node_seed: &[u8; 32],
        vault_path: PathBuf,
        peer_node_ids: &[NodeId],
        supervisor: Option<SupervisorContext>,
        initial_material: Option<P2pMaterial>,
    ) -> Result<String, String> {
        let mut guard = self.inner.lock().await;
        if let Some(active) = guard.as_ref() {
            return Ok(active.endpoint.node_id().to_string());
        }
        let secret_key = SecretKey::from_bytes(node_seed);
        let endpoint = build_endpoint(secret_key)
            .await
            .map_err(|e| e.to_string())?;
        let node_id = endpoint.node_id().to_string();
        let authorizer = RosterAuthorizer::new(peer_node_ids.iter().copied());
        let ep_clone = endpoint.clone();
        let auth_clone = authorizer.clone();
        const MAX_INCOMING_P2P_CONNECTIONS: usize = 16;
        const P2P_HANDSHAKE_TIMEOUT: std::time::Duration = std::time::Duration::from_secs(10);
        const P2P_TRANSFER_TIMEOUT: std::time::Duration = std::time::Duration::from_secs(180);
        let last_seen = self.last_seen.clone();
        let sem = Arc::new(tokio::sync::Semaphore::new(MAX_INCOMING_P2P_CONNECTIONS));
        let accept_task = tokio::spawn(async move {
            while let Some(incoming) = ep_clone.accept().await {
                let Ok(permit) = sem.clone().try_acquire_owned() else {
                    drop(incoming);
                    continue;
                };
                let vp = vault_path.clone();
                let auth = auth_clone.clone();
                let last_seen = last_seen.clone();
                tokio::spawn(async move {
                    let _permit = permit;
                    let Ok(Ok(conn)) = tokio::time::timeout(P2P_HANDSHAKE_TIMEOUT, incoming).await
                    else {
                        return;
                    };
                    let remote = conn.remote_node_id().ok();
                    let authorized = remote.is_some_and(|id| auth.is_allowed(&id));
                    if !authorized {
                        conn.close(1u32.into(), b"unauthorized peer");
                        return;
                    }
                    let transferred = tokio::time::timeout(
                        P2P_TRANSFER_TIMEOUT,
                        handle_incoming_connection(conn, &vp, &auth),
                    )
                    .await;
                    // A completed incoming transfer proves the peer was live.
                    if matches!(transferred, Ok(Ok(_)))
                        && let Some(id) = remote
                    {
                        last_seen.lock().await.insert(id, now_ms());
                    }
                });
            }
        });
        // Arm the initial material BEFORE the supervisor spawns so the
        // first dial pass sees it on every runtime flavor, under the same
        // lock that makes the endpoint live.
        if let Some(m) = initial_material {
            self.material.send_replace(Some(m));
        }
        let supervisor_task = match supervisor {
            Some(ctx) => tokio::spawn(supervise(self.clone(), ctx)),
            None => tokio::spawn(async {}),
        };
        *guard = Some(ActiveNode {
            endpoint,
            authorizer,
            accept_task,
            supervisor_task,
        });
        Ok(node_id)
    }

    /// Stop the `iroh` endpoint (used on vault lock, disable, or mobile
    /// background). Also disarms the supervisor material: the meta IKM is
    /// session key material and must not outlive the stop (zeroize-on-lock
    /// invariant); every resume path re-arms it from a fresh read.
    pub async fn stop(&self) {
        let mut guard = self.inner.lock().await;
        // Clear under the inner lock so a racing set_material arm cannot
        // land after the teardown (zeroize-on-lock).
        self.material.send_replace(None);
        if let Some(active) = guard.take() {
            active.accept_task.abort();
            active.supervisor_task.abort();
            active.endpoint.close().await;
        }
    }

    /// Replace the authorized peer set from the encrypted NodeId map;
    /// immediately disconnects any active stream for a revoked peer.
    pub async fn update_peer_node_ids(&self, ids: impl IntoIterator<Item = NodeId>) {
        let guard = self.inner.lock().await;
        if let Some(active) = guard.as_ref() {
            active.authorizer.update_roster(ids);
        }
    }

    async fn allowed_peers(&self) -> Vec<NodeId> {
        let guard = self.inner.lock().await;
        guard
            .as_ref()
            .map(|n| n.authorizer.allowed_peers())
            .unwrap_or_default()
    }

    /// Dial an enrolled peer, fetch its packfile, and integrate through
    /// `SyncEngine` verification and force-checkout.
    pub async fn sync_peer(
        &self,
        peer: NodeId,
        branch: &str,
        vault_path: &Path,
        device_id: &str,
        devkey_seal: Option<[u8; 32]>,
    ) -> Result<P2pSyncOutcome, String> {
        let (endpoint, authorizer) = {
            let guard = self.inner.lock().await;
            let active = guard
                .as_ref()
                .ok_or_else(|| "P2P sync is not running".to_string())?;
            (active.endpoint.clone(), active.authorizer.clone())
        };
        let res = tokio::time::timeout(
            std::time::Duration::from_secs(180),
            fetch_and_integrate_from_peer(
                &endpoint,
                NodeAddr::new(peer),
                branch,
                vault_path,
                device_id,
                devkey_seal,
                &authorizer,
            ),
        )
        .await
        .map_err(|_| "P2P sync timed out".to_string())?
        .map_err(|e| e.to_string())?;
        self.last_seen.lock().await.insert(peer, now_ms());
        Ok(P2pSyncOutcome::from(res))
    }

    /// Dial every currently-rostered peer sequentially. The folder lock in
    /// the integration path serializes the pulls anyway. Returns per-peer
    /// outcomes for status surfaces.
    pub async fn sync_all_peers(
        &self,
        branch: &str,
        vault_path: &Path,
        device_id: &str,
        devkey_seal: Option<[u8; 32]>,
    ) -> Vec<(String, Result<P2pSyncOutcome, String>)> {
        let peers = self.allowed_peers().await;
        let mut out = Vec::with_capacity(peers.len());
        for peer in peers {
            let res = self
                .sync_peer(peer, branch, vault_path, device_id, devkey_seal)
                .await;
            out.push((peer.to_string(), res));
        }
        out
    }

    /// Derive this vault's node seed from the device signing seed.
    pub(crate) fn derive_node_seed(
        signing_seed: &[u8; 32],
        vault_id: &str,
    ) -> Result<zeroize::Zeroizing<[u8; 32]>, String> {
        derive_p2p_node_seed(signing_seed, vault_id).map_err(|e| e.to_string())
    }
}

/// Dial supervisor: refreshes the peer roster from the encrypted settings
/// map and dials every enrolled peer. Triggers: first run (enable /
/// foreground resume), every successful sync cycle (a landed commit or a
/// pull that may carry newly published NodeIds), and the interval fallback
/// for peer appearance while idle. Exits when the endpoint stops.
async fn supervise(mgr: P2pManager, ctx: SupervisorContext) {
    let mut cycle = ctx.cycle_success.clone();
    loop {
        dial_roster(&mgr, &ctx).await;
        tokio::select! {
            _ = tokio::time::sleep(P2P_DIAL_INTERVAL) => {}
            changed = cycle.changed() => {
                if changed.is_err() {
                    // The autosync handle is gone: vault dropped.
                    return;
                }
            }
        }
        if !mgr.running().await {
            return;
        }
    }
}

async fn dial_roster(mgr: &P2pManager, ctx: &SupervisorContext) {
    // A conflict pause means the git side refuses remote tips; integrating
    // P2P tips behind its back would race the resolution flow.
    if ctx.paused.load(std::sync::atomic::Ordering::Relaxed) {
        return;
    }
    let Some(mat) = mgr.material() else {
        return;
    };
    let map = match decrypt_p2p_node_ids(&mat.meta_ikm, &ctx.vault_path) {
        Ok(m) => m,
        // Fail closed: an undecryptable map (key rotation with a stale
        // snapshot) must clear the roster rather than keep stale peers
        // authorized. The domain refreshes the material on its next
        // fresh read.
        Err(_) => {
            mgr.update_peer_node_ids(std::iter::empty()).await;
            return;
        }
    };
    let ids = peer_node_ids_from_map(&map, &mat.device_id);
    // Always publish the refreshed roster, including the empty set: the
    // last revoked peer must not linger on the authorizer.
    mgr.update_peer_node_ids(ids.iter().copied()).await;
    for peer in ids {
        let _ = mgr
            .sync_peer(
                peer,
                "main",
                &ctx.vault_path,
                &mat.device_id,
                mat.devkey_seal,
            )
            .await;
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn node_from_seed(seed: [u8; 32]) -> NodeId {
        SecretKey::from_bytes(&seed).public()
    }

    #[tokio::test]
    async fn f20_sync_peer_does_not_hold_inner_lock_across_network_io() {
        let mgr = P2pManager::new();
        let seed = [7u8; 32];
        let derived = P2pManager::derive_node_seed(&seed, "vault-a").unwrap();
        let tmp = tempfile::tempdir().unwrap();
        let peer_id = node_from_seed([9u8; 32]);
        let _node = mgr
            .start(&derived, tmp.path().to_path_buf(), &[peer_id], None, None)
            .await
            .unwrap();

        let mgr_sync = mgr.clone();
        let vp = tmp.path().to_path_buf();
        let sync_task = tokio::spawn(async move {
            let _ = mgr_sync
                .sync_peer(peer_id, "main", &vp, "dev-1", None)
                .await;
        });

        // Give sync_peer a moment to pass roster check and enter endpoint.connect.
        tokio::time::sleep(std::time::Duration::from_millis(50)).await;

        // F20: update_peer_node_ids and status must acquire self.inner without stalling.
        tokio::time::timeout(
            std::time::Duration::from_millis(300),
            mgr.update_peer_node_ids([]),
        )
        .await
        .expect("F20: sync_peer must not hold inner lock across network I/O");

        sync_task.abort();
        mgr.stop().await;
    }

    /// p2p-nodeid-discovery decision 1: the endpoint NodeId derives from
    /// the (device seed, vault id) pair and never equals the roster
    /// signing pubkey. Deterministic, so a restart keeps the same NodeId.
    #[tokio::test]
    async fn node_id_is_derived_per_vault_and_deterministic() {
        let signing_seed = [7u8; 32];
        let signing_pubkey = node_from_seed(signing_seed);
        let derived = P2pManager::derive_node_seed(&signing_seed, "vault-one").unwrap();

        let mgr = P2pManager::new();
        let tmp = tempfile::tempdir().unwrap();
        let node_id = mgr
            .start(&derived, tmp.path().to_path_buf(), &[], None, None)
            .await
            .unwrap();
        mgr.stop().await;
        assert_ne!(
            NodeId::from_str(&node_id).unwrap(),
            signing_pubkey,
            "the P2P NodeId must not leak the roster signing pubkey"
        );

        // Deterministic across stop/start on the same manager.
        let again = mgr
            .start(&derived, tmp.path().to_path_buf(), &[], None, None)
            .await
            .unwrap();
        assert_eq!(node_id, again);

        // A different vault derives a different NodeId for the same device.
        let other = P2pManager::derive_node_seed(&signing_seed, "vault-two").unwrap();
        let mgr2 = P2pManager::new();
        let tmp2 = tempfile::tempdir().unwrap();
        let other_id = mgr2
            .start(&other, tmp2.path().to_path_buf(), &[], None, None)
            .await
            .unwrap();
        assert_ne!(node_id, other_id);
        mgr2.stop().await;
    }

    /// The roster is the NodeId set from the encrypted map: listed peers
    /// are authorized, everyone else is refused, and an update revokes.
    #[tokio::test]
    async fn roster_covers_exactly_the_published_node_ids() {
        let mgr = P2pManager::new();
        let derived = P2pManager::derive_node_seed(&[3u8; 32], "vault-r").unwrap();
        let peer_a = node_from_seed([9u8; 32]);
        let peer_b = node_from_seed([10u8; 32]);
        let tmp = tempfile::tempdir().unwrap();
        mgr.start(
            &derived,
            tmp.path().to_path_buf(),
            &[peer_a, peer_b],
            None,
            None,
        )
        .await
        .unwrap();

        let mut expected = vec![peer_a, peer_b];
        expected.sort_by_key(|id| id.as_bytes().to_vec());
        assert_eq!(
            mgr.allowed_peers().await,
            expected,
            "the authorizer must hold exactly the published peers"
        );
        mgr.update_peer_node_ids([peer_a]).await;
        assert_eq!(mgr.allowed_peers().await, vec![peer_a]);
        mgr.stop().await;
    }

    /// status() projects the roster; a peer never seen reports no stamp
    /// so a stalled sync has a visible reason.
    #[tokio::test]
    async fn status_lists_peers_with_last_seen() {
        let mgr = P2pManager::new();
        let derived = P2pManager::derive_node_seed(&[4u8; 32], "vault-s").unwrap();
        let peer = node_from_seed([12u8; 32]);
        let tmp = tempfile::tempdir().unwrap();
        mgr.start(&derived, tmp.path().to_path_buf(), &[peer], None, None)
            .await
            .unwrap();

        let st = mgr.status().await;
        assert!(st.running);
        assert_eq!(st.peers.len(), 1);
        assert_eq!(st.peers[0].node_id, peer.to_string());
        assert_eq!(st.peers[0].last_seen_ms, None);
        mgr.stop().await;
        assert!(!mgr.running().await);
    }

    /// The supervisor decrypts the sealed map itself, dials exactly the
    /// published peers, and skips this device's own entry.
    #[tokio::test]
    async fn supervisor_dials_published_peers_and_skips_self() {
        let (cycle_tx, cycle_rx) = tokio::sync::watch::channel(0u64);
        let dir = tempfile::tempdir().unwrap();
        let vault_path = dir.path().to_path_buf();
        std::fs::create_dir_all(vault_path.join("meta")).unwrap();

        let meta_ikm = zeroize::Zeroizing::new([42u8; 64]);
        let key = derive_settings_key(&meta_ikm).unwrap();
        let peer = node_from_seed([21u8; 32]);
        let self_node = mgr_own_node(&[5u8; 32], "vault-sup");
        let enc: baluard_core::vault::manifest::EncryptedSettings =
            serde_json::from_value(serde_json::json!({
                "vault_timeout": "immediately",
                "p2p_node_ids": {
                    "self-device": self_node,
                    "peer-device": peer.to_string(),
                }
            }))
            .unwrap();
        let json = serde_json::to_vec(&enc).unwrap();
        let env_version = baluard_core::BALUARD_VERSION;
        let nonce = baluard_core::crypto::aead::build_random_nonce();
        let aad = baluard_core::crypto::aead::build_aad_for_version(
            env_version,
            uuid::Uuid::nil(),
            baluard_core::types::ObjectType::Meta,
            uuid::Uuid::nil(),
            None,
            baluard_core::ALG_AES_256_GCM,
            0,
            1,
        );
        let header = baluard_core::types::EnvelopeHeader {
            version: env_version,
            alg_id: baluard_core::ALG_AES_256_GCM,
            key_epoch: 0,
            update_seq: 1,
            tier: None,
        };
        let envelope =
            baluard_core::crypto::aead::encrypt(&key, &json, &aad, &nonce, header).unwrap();
        let enc_path = vault_path.join("meta/settings.enc");
        std::fs::write(
            &enc_path,
            baluard_core::vault::envelope::serialize(&envelope).unwrap(),
        )
        .unwrap();

        let mgr = P2pManager::new();
        let derived = P2pManager::derive_node_seed(&[6u8; 32], "vault-sup").unwrap();
        let ctx = SupervisorContext {
            vault_path: vault_path.clone(),
            cycle_success: cycle_rx,
            paused: Arc::new(std::sync::atomic::AtomicBool::new(false)),
        };
        mgr.start(
            &derived,
            vault_path.clone(),
            &[],
            Some(ctx),
            Some(P2pMaterial {
                meta_ikm,
                devkey_seal: None,
                device_id: "self-device".into(),
            }),
        )
        .await
        .unwrap();

        // The supervisor's first pass must roster exactly the published
        // peers (own entry dropped, envelope-sealed map read back).
        let deadline = std::time::Instant::now() + std::time::Duration::from_secs(5);
        loop {
            let peers = mgr.allowed_peers().await;
            if peers.contains(&peer) {
                assert_eq!(peers, vec![peer], "own entry must not be rostered");
                break;
            }
            assert!(
                std::time::Instant::now() < deadline,
                "supervisor never rostered the published peer"
            );
            tokio::time::sleep(std::time::Duration::from_millis(50)).await;
        }
        mgr.stop().await;
        drop(cycle_tx);
    }
    #[cfg(test)]
    fn mgr_own_node(seed: &[u8; 32], vault_id: &str) -> String {
        P2pManager::derive_node_seed(seed, vault_id)
            .map(|s| SecretKey::from_bytes(&s).public().to_string())
            .unwrap()
    }
}

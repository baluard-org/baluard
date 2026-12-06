//! Runtime P2P lifecycle manager (ADR 0113): lazy `iroh` endpoint start/stop,
//! roster synchronization, and foreground-only mobile control.

use std::path::{Path, PathBuf};
use std::sync::Arc;

use baluard_core::sync::engine::PullResult;
use baluard_core::sync::p2p::{
    RosterAuthorizer, build_endpoint, fetch_and_integrate_from_peer, handle_incoming_connection,
};
use iroh::{Endpoint, NodeAddr, NodeId, SecretKey};
use tokio::sync::Mutex;
use tokio::task::JoinHandle;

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

#[derive(Debug, Clone, serde::Serialize)]
pub struct P2pStatus {
    pub enabled: bool,
    pub running: bool,
    pub node_id: Option<String>,
}

struct ActiveNode {
    endpoint: Endpoint,
    authorizer: RosterAuthorizer,
    accept_task: JoinHandle<()>,
}

/// Lazy P2P node manager. Pays zero network/battery cost until `start` is called.
#[derive(Clone, Default)]
pub struct P2pManager {
    inner: Arc<Mutex<Option<ActiveNode>>>,
    enabled: Arc<std::sync::atomic::AtomicBool>,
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

    pub async fn status(&self) -> P2pStatus {
        let guard = self.inner.lock().await;
        P2pStatus {
            enabled: self.is_enabled(),
            running: guard.is_some(),
            node_id: guard.as_ref().map(|n| n.endpoint.node_id().to_string()),
        }
    }

    /// Start the `iroh` endpoint and accept loop using the device's Ed25519
    /// signing seed and active enrolled roster.
    pub async fn start(
        &self,
        signing_seed: &[u8; 32],
        vault_path: PathBuf,
        roster_pubkeys: &[[u8; 32]],
    ) -> Result<String, String> {
        let mut guard = self.inner.lock().await;
        if let Some(active) = guard.as_ref() {
            return Ok(active.endpoint.node_id().to_string());
        }
        let secret_key = SecretKey::from_bytes(signing_seed);
        let endpoint = build_endpoint(secret_key)
            .await
            .map_err(|e| e.to_string())?;
        let node_id = endpoint.node_id().to_string();
        let authorizer = RosterAuthorizer::from_pubkeys(roster_pubkeys);
        let ep_clone = endpoint.clone();
        let auth_clone = authorizer.clone();
        const MAX_INCOMING_P2P_CONNECTIONS: usize = 16;
        const P2P_HANDSHAKE_TIMEOUT: std::time::Duration = std::time::Duration::from_secs(10);
        const P2P_TRANSFER_TIMEOUT: std::time::Duration = std::time::Duration::from_secs(180);
        let sem = Arc::new(tokio::sync::Semaphore::new(MAX_INCOMING_P2P_CONNECTIONS));
        let accept_task = tokio::spawn(async move {
            while let Some(incoming) = ep_clone.accept().await {
                let Ok(permit) = sem.clone().try_acquire_owned() else {
                    drop(incoming);
                    continue;
                };
                let vp = vault_path.clone();
                let auth = auth_clone.clone();
                tokio::spawn(async move {
                    let _permit = permit;
                    let Ok(Ok(conn)) = tokio::time::timeout(P2P_HANDSHAKE_TIMEOUT, incoming).await
                    else {
                        return;
                    };
                    let authorized = conn
                        .remote_node_id()
                        .ok()
                        .is_some_and(|id| auth.is_allowed(&id));
                    if !authorized {
                        conn.close(1u32.into(), b"unauthorized peer");
                        return;
                    }
                    let _ = tokio::time::timeout(
                        P2P_TRANSFER_TIMEOUT,
                        handle_incoming_connection(conn, &vp, &auth),
                    )
                    .await;
                });
            }
        });
        *guard = Some(ActiveNode {
            endpoint,
            authorizer,
            accept_task,
        });
        self.set_enabled(true);
        Ok(node_id)
    }

    /// Stop the `iroh` endpoint (used on vault lock, disable, or mobile background).
    pub async fn stop(&self) {
        let mut guard = self.inner.lock().await;
        if let Some(active) = guard.take() {
            active.accept_task.abort();
            active.endpoint.close().await;
        }
    }

    /// Refresh authorized `NodeId`s from active enrolled device public keys;
    /// immediately disconnects any active stream for a revoked device.
    pub async fn update_roster_pubkeys(&self, roster_pubkeys: &[[u8; 32]]) {
        let ids: Vec<NodeId> = roster_pubkeys
            .iter()
            .filter_map(|k| NodeId::from_bytes(k).ok())
            .collect();
        let guard = self.inner.lock().await;
        if let Some(active) = guard.as_ref() {
            active.authorizer.update_roster(ids);
        }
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
        Ok(P2pSyncOutcome::from(res))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn f20_sync_peer_does_not_hold_inner_lock_across_network_io() {
        let mgr = P2pManager::new();
        let seed = [7u8; 32];
        let tmp = tempfile::tempdir().unwrap();
        let peer_id = SecretKey::from_bytes(&[9u8; 32]).public();
        let _node = mgr
            .start(&seed, tmp.path().to_path_buf(), &[*peer_id.as_bytes()])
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

        // F20: update_roster_pubkeys and status must acquire self.inner without stalling.
        tokio::time::timeout(
            std::time::Duration::from_millis(300),
            mgr.update_roster_pubkeys(&[]),
        )
        .await
        .expect("F20: sync_peer must not hold inner lock across network I/O");

        sync_task.abort();
        mgr.stop().await;
    }
}

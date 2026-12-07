//! Protobuf gateway handler.
//!
//! Deserializes incoming Protobuf GatewayRequest, routes to baluard-core
//! via the shared VaultState, serializes GatewayResponse back.
//!
//! Wire protocol: length-delimited Protobuf (varint prefix).

use crate::host::{SharedVaultHost, SnapshotError, VaultPresence};
use crate::proto::{GatewayRequest, GatewayResponse};
use crate::state::{SharedVaultState, VaultState};
use baluard_runtime::bridge_policy::{
    after_mutation, merge_fanout_rows,
};

use std::sync::Arc;

use anyhow::Result;
use bytes::{Buf, BytesMut};
use prost::Message;
use std::io;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
#[cfg(unix)]
use tokio::net::UnixStream;
use zeroize::Zeroize;

/// Accepted client stream: Unix socket on unix, named pipe on Windows.
#[cfg(unix)]
pub enum IpcStream {
    Unix(tokio::net::UnixStream),
}

#[cfg(windows)]
pub enum IpcStream {
    Pipe(tokio::net::windows::named_pipe::NamedPipeServer),
}

impl tokio::io::AsyncRead for IpcStream {
    fn poll_read(
        self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
        buf: &mut tokio::io::ReadBuf<'_>,
    ) -> std::task::Poll<io::Result<()>> {
        match self.get_mut() {
            #[cfg(unix)]
            IpcStream::Unix(s) => std::pin::Pin::new(s).poll_read(cx, buf),
            #[cfg(windows)]
            IpcStream::Pipe(s) => std::pin::Pin::new(s).poll_read(cx, buf),
        }
    }
}

impl tokio::io::AsyncWrite for IpcStream {
    fn poll_write(
        self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
        buf: &[u8],
    ) -> std::task::Poll<io::Result<usize>> {
        match self.get_mut() {
            #[cfg(unix)]
            IpcStream::Unix(s) => std::pin::Pin::new(s).poll_write(cx, buf),
            #[cfg(windows)]
            IpcStream::Pipe(s) => std::pin::Pin::new(s).poll_write(cx, buf),
        }
    }

    fn poll_flush(
        self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
    ) -> std::task::Poll<io::Result<()>> {
        match self.get_mut() {
            #[cfg(unix)]
            IpcStream::Unix(s) => std::pin::Pin::new(s).poll_flush(cx),
            #[cfg(windows)]
            IpcStream::Pipe(s) => std::pin::Pin::new(s).poll_flush(cx),
        }
    }

    fn poll_shutdown(
        self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
    ) -> std::task::Poll<io::Result<()>> {
        match self.get_mut() {
            #[cfg(unix)]
            IpcStream::Unix(s) => std::pin::Pin::new(s).poll_shutdown(cx),
            #[cfg(windows)]
            IpcStream::Pipe(s) => std::pin::Pin::new(s).poll_shutdown(cx),
        }
    }
}

use baluard_runtime::wire::export_carries_out_path;

/// Typed credential payloads (BL0010): a serde_json::Value tree cannot
/// zeroize its strings, so every route carrying a password parses into
/// Zeroizing fields instead of indexing a Value.
#[derive(serde::Deserialize)]
struct UnlockPayload {
    #[serde(default)]
    slug: Option<String>,
    #[serde(default)]
    password: Option<zeroize::Zeroizing<String>>,
}

#[derive(serde::Deserialize)]
struct CloneFinalizePayload {
    #[serde(default)]
    phrase: Option<zeroize::Zeroizing<String>>,
    #[serde(default)]
    master_password: Option<zeroize::Zeroizing<String>>,
}


/// Maximum frame size: 4MB (largest bucket is 1MB, leave headroom)
const MAX_FRAME_SIZE: usize = 4 * 1024 * 1024;

const GATEWAY_IDLE_TIMEOUT: std::time::Duration = std::time::Duration::from_secs(120);

/// Handle a single client connection (length-delimited Protobuf frames).
/// Verifies peer UID matches daemon UID on Linux (SO_PEERCRED).
pub async fn handle_connection(stream: IpcStream, host: SharedVaultHost) -> Result<()> {
    handle_connection_with_timeout(stream, host, GATEWAY_IDLE_TIMEOUT).await
}

async fn handle_connection_with_timeout(
    stream: IpcStream,
    host: SharedVaultHost,
    idle_timeout: std::time::Duration,
) -> Result<()> {
    // Peer credential check: reject connections from different UIDs
    verify_peer_uid(&stream)?;
    let peer = peer_binding(&stream);

    let (mut reader, mut writer) = tokio::io::split(stream);
    let mut buf = BytesMut::with_capacity(4096);

    loop {
        let frame_len =
            match tokio::time::timeout(idle_timeout, read_length(&mut reader, &mut buf)).await {
                Ok(Ok(Some(len))) => len,
                Ok(Ok(None)) | Err(_) => return Ok(()),
                Ok(Err(e)) => {
                    let resp = error_response(format!("Read error: {e}"));
                    let _ = write_frame(&mut writer, &resp).await;
                    return Err(e);
                }
            };

        if frame_len > MAX_FRAME_SIZE {
            // Close connection on oversized frames — draining the body
            // is complex and a legitimate client should never send >4MB.
            let resp = error_response(format!("Frame too large: {frame_len} bytes"));
            let _ = write_frame(&mut writer, &resp).await;
            return Err(anyhow::anyhow!("Frame too large: {frame_len} bytes"));
        }

        while buf.len() < frame_len {
            let read = match tokio::time::timeout(idle_timeout, reader.read_buf(&mut buf)).await {
                Ok(res) => res?,
                Err(_) => return Ok(()),
            };
            if read == 0 {
                return Ok(());
            }
        }

        let frame_data = buf.split_to(frame_len);
        let request = match GatewayRequest::decode(frame_data) {
            Ok(req) => req,
            Err(e) => {
                let resp = error_response(format!("Invalid request: {e}"));
                write_frame(&mut writer, &resp).await?;
                continue;
            }
        };

        let response = route_host_request_with_peer(request, &host, peer.as_ref()).await;
        let resp_bytes = response.encode_to_vec();
        write_frame(&mut writer, &resp_bytes).await?;
    }
}

/// Read bytes until we can decode a varint length.
async fn read_length(
    reader: &mut (impl AsyncReadExt + Unpin),
    buf: &mut BytesMut,
) -> Result<Option<usize>> {
    loop {
        let mut len = 0u64;
        let mut shift = 0u32;
        let mut bytes_consumed = 0;
        for &byte in buf.chunk().iter() {
            bytes_consumed += 1;
            len |= ((byte & 0x7F) as u64) << shift;
            shift += 7;
            if byte & 0x80 == 0 {
                buf.advance(bytes_consumed);
                return Ok(Some(len as usize));
            }
            if shift >= 70 {
                anyhow::bail!("Varint too long");
            }
        }

        let read = reader.read_buf(buf).await?;
        if read == 0 {
            return if buf.is_empty() {
                Ok(None)
            } else {
                Err(anyhow::anyhow!("Connection closed mid-varint"))
            };
        }
    }
}

/// Write a varint-length-prefixed frame.
async fn write_frame(writer: &mut (impl AsyncWriteExt + Unpin), data: &[u8]) -> Result<()> {
    let mut header = Vec::with_capacity(10);
    encode_varint(data.len() as u64, &mut header);
    writer.write_all(&header).await?;
    writer.write_all(data).await?;
    writer.flush().await?;
    Ok(())
}

fn encode_varint(mut value: u64, buf: &mut Vec<u8>) {
    loop {
        let byte = (value & 0x7F) as u8;
        value >>= 7;
        if value == 0 {
            buf.push(byte);
            break;
        }
        buf.push(byte | 0x80);
    }
}

fn error_response(msg: impl Into<String>) -> Vec<u8> {
    GatewayResponse {
        success: false,
        error_message: msg.into(),
        payload: String::new(),
        session_token: String::new(),
        ipc_version: baluard_core::IPC_PROTOCOL_VERSION,
        ipc_min_version: baluard_core::IPC_PROTOCOL_MIN,
        ipc_max_version: baluard_core::IPC_PROTOCOL_MAX,
    }
    .encode_to_vec()
}

pub(crate) fn err_response(msg: impl Into<String>) -> GatewayResponse {
    GatewayResponse {
        success: false,
        error_message: msg.into(),
        payload: String::new(),
        session_token: String::new(),
        ipc_version: baluard_core::IPC_PROTOCOL_VERSION,
        ipc_min_version: baluard_core::IPC_PROTOCOL_MIN,
        ipc_max_version: baluard_core::IPC_PROTOCOL_MAX,
    }
}

/// IPC handshake gate: refuse clients whose protocol version falls
/// outside the daemon's supported range. Absent (0) means a pre-field
/// client, which speaks version 1. Returns the refusal message.
fn ipc_version_refusal(client: u32) -> Option<String> {
    let v = if client == 0 {
        baluard_core::IPC_PROTOCOL_MIN.max(1)
    } else {
        client
    };
    if !(baluard_core::IPC_PROTOCOL_MIN..=baluard_core::IPC_PROTOCOL_MAX).contains(&v) {
        Some(format!(
            "client speaks IPC protocol {v}; this daemon supports {}-{}; update Baluard",
            baluard_core::IPC_PROTOCOL_MIN,
            baluard_core::IPC_PROTOCOL_MAX
        ))
    } else {
        None
    }
}

/// P6 default-deny: the per-vault dispatcher requires a valid session token
/// for EVERY action except the ones listed here. The old allow-list posture
/// (TOKEN_REQUIRED_ACTIONS) silently granted any NEW route added without a
/// list entry; default-deny fails such routes closed instead.
///
/// Exempt = must work with no session token (pre-unlock or tokenless by
/// nature), and reads no vault secret data:
/// - `vault.lock`: locking is always safe and clears the token itself
/// - `vault.info`: pre-flight check used before unlock (no secret data)
/// - `vault.biometric_status` / `vault.pin_status`: pre-unlock-safe queries
///   the login screen uses to show unlock options
/// - Provider routes `provider.list` / `provider.connect_start` /
///   `provider.connect_poll` / `provider.connect_pat` / `provider.status` /
///   `provider.disconnect` / `provider.repos` / `provider.vault_repos`:
///   keyring + providers.json operations used by the pre-unlock
///   add-existing-vault flow (PAT connect, repo listing for clone/download,
///   disconnect). They touch provider token state in the OS keyring, never
///   vault secrets. These ten (the six listed above plus
///   provider.oauth_start_web and provider.oauth_status_web) are exactly
///   what the host dispatcher forwards through the tokenless sentinel
///   (`SENTINEL_FORWARDED_ACTIONS`)
///   — see that const's invariant.
///
/// Unlock primitives (`vault.biometric_unlock`, `vault.pin_unlock`) never
/// reach this dispatcher — they are intercepted at host level (no token
/// exists to check; their defenses are the OS biometric prompt and the PIN
/// strike-out that nukes the escrow after MAX_PIN_FAILURES).
const TOKEN_EXEMPT_ACTIONS: &[&str] = &[
    "vault.lock",
    "vault.info",
    "vault.biometric_status",
    "vault.pin_status",
    "vault.hw_status",
    "provider.list",
    "provider.connect_start",
    "provider.connect_poll",
    "provider.connect_pat",
    "provider.status",
    "provider.disconnect",
    "provider.repos",
    "provider.vault_repos",
    // OAuth start/status ride the SAME trust class as the routes above
    // (global keyring + providers.json, no vault data) — and the clone
    // wizard calls them from the welcome screen where no vault exists to
    // gate a session token against. create_repo stays gated: it writes to
    // the provider's account, and all of its callers (onboarding setup,
    // sync settings, CLI) run with a vault unlocked.
    "provider.oauth_start_web",
    "provider.oauth_status_web",
];

/// Actions the host dispatcher forwards through the tokenless sentinel
/// `VaultState` (pre-unlock provider onboarding). INVARIANT: every entry
/// MUST be in `TOKEN_EXEMPT_ACTIONS` — the sentinel has no session token,
/// so a gated action forwarded here would be rejected "Vault is locked" on
/// every call. Enforced by `sentinel_forwarded_actions_are_exempt`.
const SENTINEL_FORWARDED_ACTIONS: &[&str] = &[
    "provider.list",
    "provider.connect_start",
    "provider.connect_poll",
    "provider.connect_pat",
    "provider.status",
    "provider.disconnect",
    "provider.repos",
    "provider.vault_repos",
    "provider.oauth_start_web",
    "provider.oauth_status_web",
];

/// Host-only lifecycle actions. They are intercepted by
/// `route_host_request` before `route_request` ever sees them; if one ever
/// reaches the per-vault dispatcher anyway, routing is broken — reject
/// loudly BEFORE the token gate so the tripwire message is not masked by a
/// misleading "vault is locked" token error.
const HOST_ONLY_ACTIONS: &[&str] = &[
    "ping",
    "vault.open",
    "vault.unlock",
    "vault.create",
    "space.create",
    "vault.active",
    "vault.biometric_unlock",
    "vault.pin_unlock",
    "vault.clone_start",
    "vault.clone_progress",
    "vault.clone_finalize",
    "join.introduce",
    "join.poll",
    "vault.recover_kit",
    // Legacy Contact view: pre-unlock by design — the contact holds no
    // password. The passphrase-gated kit is the credential; the session
    // it mints is read-only via CONTACT_VIEW_ALLOWED below.
    "legacy.contact_view",
    "reveals.open_guest",
    // Phrase enrollment is a pre-unlock surface: a fresh clone has no
    // device key and can never unlock, so the session-token gate is a
    // chicken-and-egg. Protection is the C22 rate limiter (Argon2id
    // grindability, same as vault.unlock) + the phrase itself; policy
    // enforcement happens in core against settings.enc decrypted with
    // the phrase-recovered Root Key.
    "vault.enroll_with_phrase",
    "vault.begin_remote_enroll",
    "vault.poll_remote_enroll",
    "vault.cancel_remote_enroll",
    // Custom-remote SSH host-key trust: device-level, pre-unlock (no vault
    // exists during a first clone). Commits only daemon-observed keys.
    "git.git_hostkey_trust",
    // Custom-remote test connection: an ls-remote pre-flight. Host-level,
    // stores nothing.
    "git.git_probe",
    // G24 step 6 (plan section 4.10): the CLI fan-out search. Token-gated
    // IN PLACE against the active vault (same trust as vaults.list_full_all)
    // because the payload crosses vault boundaries.
    "vault.search",
    "agents.request",
    "agents.poll",
    "agents.pending_summary",
    "agents.pending",
    "agents.approve",
    "agents.deny",
    "agents.revoke",
    "agents.audit",
    "agents.list",
    "agents.run",
    "agents.mcp_start",
    "agents.mcp_call",
    "agents.run_start",
    "agents.run_poll",
    "agents.run_signal",
    "agents.inject",
    "agents.revoke_own",
    "agents.set_yolo",
    // The agent policy is device-local state, not vault data: reading it
    // needs no vault and no token.
    "agent.policy.get",
];

/// Default-deny gate for the per-vault dispatcher. Unknown actions require
/// a token — that is the point of the inversion.
fn action_requires_session_token(action: &str) -> bool {
    !TOKEN_EXEMPT_ACTIONS.contains(&action)
}

/// Host-level actions, dispatched by `route_host_request` BEFORE any
/// per-vault token check exists (pre-unlock surface: vault selection,
/// open/unlock/create, provider onboarding, mobile bridge ceremony). The
/// session token is PER-VAULT, so these routes cannot consult it; their
/// protections are the 0600 socket + same-UID peer checks and, for the
/// bridge, its own pairing ceremony (desktop-token / approval / secret
/// gated per route — see `handle_bridge_host_route`). `vaults.list` staying
/// pre-token is a documented limitation (0085-sharing.md §9.8): a shared OS
/// account is not a security boundary. NOTE: `vaults.detach` and
/// `vaults.discard_orphan` are unauthenticated destructive-capable admin
/// routes — same socket-UID trust level. `vaults.discard_orphan` is
/// credential-free BY PRODUCT DECISION (local folder deletion is machine-
/// level control the user already has) and reachable from the webview
/// through the D2 allow-list, so a compromised webview CAN delete any
/// registered vault's local copy and detach it without a credential —
/// that widening is accepted, not denied. Its guards prevent WRONG-TARGET
/// deletes, not unauthorized ones: slug validation, the daemon-derived
/// path, the marker's slug AND vault_id matching the registered entry,
/// and a fail-closed registry read. `vaults.detach` keeps its credential
/// gates: master password for the device-only arm, recovery phrase
/// whenever a remote is deleted.
#[cfg(test)]
const HOST_ACTIONS: &[&str] = &[
    "ping",
    "vault.active",
    "vault.open",
    "vault.unlock",
    "vault.create",
    "space.create",
    "vault.biometric_unlock",
    "vault.pin_unlock",
    "vault.clone_start",
    "vault.clone_progress",
    "vault.clone_finalize",
    "join.introduce",
    "join.poll",
    "vaults.list",
    "vaults.list_full_all",
    "vault.search",
    "bridge.unlock_request",
    "bridge.unlock_request_take",
    "vaults.active",
    "vaults.switch",
    "vaults.set_active",
    "vaults.close",
    "vaults.copy_items",
    "vaults.detach",
    "vaults.register_local",
    "vaults.discard_orphan",
    "vaults.lock_all",
    "vaults.on_app_blur",
    "system.prepare_update",
    "agents.request",
    "agents.poll",
    "agents.pending_summary",
    "agents.pending",
    "agents.approve",
    "agents.deny",
    "agents.revoke",
    "agents.audit",
    "agents.list",
    "agents.run",
    "agents.mcp_start",
    "agents.mcp_call",
    "agents.run_start",
    "agents.run_poll",
    "agents.run_signal",
    "agents.inject",
    "agents.revoke_own",
    "agents.set_yolo",
    // Writing the device policy changes what this machine serves, so
    // it needs a session token like every other state change.
    "agent.policy.set",
    "bridge.list",
    "bridge.config",
    "bridge.match",
    "bridge.pair_start",
    "bridge.pair_approve",
    "bridge.pair_complete",
    "bridge.pending",
    "bridge.reauth",
    "bridge.revoke",
    "reveals.open_guest",
    "vault.recover_kit",
];

/// Build a success GatewayResponse. Attaches session token if available.
pub(crate) fn ok_resp(payload: impl Into<String>, token: Option<&str>) -> GatewayResponse {
    GatewayResponse {
        success: true,
        error_message: String::new(),
        payload: payload.into(),
        session_token: token.unwrap_or("").to_string(),
        ipc_version: baluard_core::IPC_PROTOCOL_VERSION,
        ipc_min_version: baluard_core::IPC_PROTOCOL_MIN,
        ipc_max_version: baluard_core::IPC_PROTOCOL_MAX,
    }
}

/// Helper: parse provider name from JSON payload.
fn parse_provider_name(
    payload: &str,
) -> Result<baluard_core::providers::types::Provider, GatewayResponse> {
    let val: serde_json::Value =
        serde_json::from_str(payload).map_err(|e| err_response(format!("Invalid payload: {e}")))?;
    let name = val["provider"].as_str().unwrap_or("");
    match name {
        "github" => Ok(baluard_core::providers::types::Provider::GitHub),
        "gitlab" => Ok(baluard_core::providers::types::Provider::GitLab),
        "codeberg" => Ok(baluard_core::providers::types::Provider::Codeberg),
        _ => Err(err_response(format!("Unknown provider: {name}"))),
    }
}

/// Helper: parse Advanced Options overrides (client_id, instance_url,
/// client_secret) from a JSON payload. All optional; absent => None =>
/// provider default. The secret is accepted for the flow's lifetime and
/// never persisted to providers.json.
fn parse_provider_config(payload: &str) -> baluard_core::providers::ProviderConfig {
    let Ok(val) = serde_json::from_str::<serde_json::Value>(payload) else {
        return baluard_core::providers::ProviderConfig::defaults();
    };
    baluard_core::providers::ProviderConfig {
        client_id: val["client_id"].as_str().map(str::to_string),
        instance_url: val["instance_url"].as_str().map(str::to_string),
        client_secret: val["client_secret"].as_str().map(str::to_string),
    }
}

async fn refresh_lock_for(
    provider: baluard_core::providers::types::Provider,
) -> std::sync::Arc<tokio::sync::Mutex<()>> {
    baluard_runtime::providers::global_provider_manager().lock_for(provider)
}

/// Load a provider token, auto-refreshing if expired.
///
/// GitLab OAuth tokens expire every 2h and carry a refresh_token; GitHub PATs
/// and long-lived OAuth tokens never expire. When a token is expired and
/// refresh succeeds, the new token is re-stored to the keyring before return
/// so subsequent operations (including git2 credential callbacks) see the
/// fresh value. On refresh failure the stored credentials are cleared and an
/// error is returned so the desktop can transition to State D (re-auth).
///
/// H6: uses a per-provider async mutex + double-checked locking so concurrent
/// callers don't race on refresh (GitLab rolling refresh invalidates the loser).
async fn ensure_valid_token(
    provider: baluard_core::providers::types::Provider,
    info: &baluard_core::providers::ProviderInfo,
) -> Result<baluard_core::providers::ProviderToken, GatewayResponse> {
    // Fast path: not expired.
    let token = baluard_core::providers::token::load_token(provider, &info.username)
        .map_err(|e| err_response(format!("Token not found: {e}")))?;
    if !token.is_expired() {
        return Ok(token);
    }

    // Slow path: acquire per-provider refresh lock.
    let lock = refresh_lock_for(provider).await;
    let _guard = lock.lock().await;

    // Re-read after acquiring the lock (double-checked locking): a concurrent
    // caller may have already refreshed this token while we waited.
    let token = baluard_core::providers::token::load_token(provider, &info.username)
        .map_err(|e| err_response(format!("Token not found: {e}")))?;
    if !token.is_expired() {
        return Ok(token);
    }

    let prov = match baluard_core::providers::provider_for(provider, info.config()) {
        Ok(p) => p,
        Err(e) => return Err(err_response(e.to_string())),
    };

    match prov.refresh_token(&token).await {
        Ok(Some(new_token)) => {
            if let Err(e) =
                baluard_core::providers::token::store_token(provider, &info.username, &new_token)
            {
                return Err(err_response(format!(
                    "Keyring error storing refreshed token: {e}"
                )));
            }
            log::info!(
                "[daemon] refreshed expired {:?} token for @{}",
                provider,
                info.username
            );
            Ok(new_token)
        }
        Ok(None) => {
            // Token is expired but provider returned no refresh (e.g. PAT with
            // user-set expiry). Clear credentials and prompt re-auth.
            let _ = baluard_core::providers::token::disconnect(provider);
            Err(err_response(format!(
                "{:?} token expired and cannot be refreshed. Please reconnect.",
                provider
            )))
        }
        Err(e) => {
            // Only a rejected credential justifies a wipe: Transient or
            // network errors must not force a reconnect (an offline
            // laptop would lose its tokens on the next poll).
            if matches!(
                e,
                baluard_core::providers::types::ProviderError::AuthFailed(_)
            ) {
                let _ = baluard_core::providers::token::disconnect(provider);
                Err(err_response(format!(
                    "{:?} token refresh rejected. Please reconnect.",
                    provider
                )))
            } else {
                Err(err_response(format!(
                    "{:?} token refresh failed (temporary?): {e}",
                    provider
                )))
            }
        }
    }
}

/// Refresh any connected provider whose token is expired, before a sync op.
///
/// git2 credential callbacks load tokens straight from the keyring; if a
/// GitLab token lapsed between operations, the push/pull would fail with an
/// auth error. Calling this first keeps the keyring entry fresh. GitHub
/// tokens never expire (refresh is a no-op). Errors are logged but non-fatal:
/// a failed refresh surfaces on the subsequent sync attempt, not here.
async fn refresh_connected_tokens_if_needed() {
    let state = match baluard_core::providers::token::ProvidersState::load() {
        Ok(s) => s,
        Err(_) => return,
    };
    for provider in baluard_core::providers::types::Provider::all() {
        if let Some(info) = state.get(*provider)
            && ensure_valid_token(*provider, info).await.is_err()
        {
            log::warn!("[daemon] pre-sync token refresh failed for {:?}", provider);
        }
    }
}

pub(crate) fn extract_slug(payload: &str) -> Option<String> {
    let v: serde_json::Value = serde_json::from_str(payload).ok()?;
    v.get("slug")
        .and_then(|s| s.as_str())
        .filter(|s| !s.is_empty())
        .map(|s| s.to_string())
}

/// M4: downgrading the hardware seal (disable, or consent off) demands
/// the master password — the session token alone must not let a
/// compromised webview weaken the seal. Canary-only proof: no chip tap,
/// no full unlock. Guesses burn the per-vault unlock budget.
pub(crate) async fn verify_seal_change_password(
    state: &SharedVaultState,
    master_password: &str,
) -> Result<(), String> {
    if master_password.is_empty() {
        return Err("Master password required to change the hardware seal".into());
    }
    let vault_key = state.vault_path.to_string_lossy().into_owned();
    let permit = match crate::rate_limit::global().claim_attempt(&vault_key) {
        crate::rate_limit::ClaimResult::Allowed(p) => p,
        crate::rate_limit::ClaimResult::Backoff(d) => {
            return Err(format!(
                "Too many failed attempts. Wait {}s before retrying.",
                d.as_secs()
            ));
        }
        crate::rate_limit::ClaimResult::LockedOut(d) => {
            return Err(format!(
                "Vault locked due to too many failed attempts. Wait {}s.",
                d.as_secs()
            ));
        }
    };
    match state.auth().verify_master_password(master_password).await {
        Ok(()) => {
            permit.commit_success();
            Ok(())
        }
        Err(e) => {
            if matches!(e, baluard_runtime::error::RuntimeError::WrongPassword) {
                permit.commit_failure();
            } else {
                permit.commit_neutral();
            }
            Err(e.to_string())
        }
    }
}

/// Outcome of checking the on-disk `.baluard` marker against the
/// registry's vault_id during `vaults.detach`. The caller decides whether
/// a non-`Match` outcome is fatal or just advisory based on the `force`
/// flag — see the route's comments.
enum MarkerCheck {
    Match,
    /// Marker file does not exist (or is empty / could not be opened as
    /// a regular file). Distinct from `Unreadable` because the daemon
    /// can confidently say "no marker here" — `force` may proceed.
    Missing,
    /// Marker file exists but the daemon could not parse or read it
    /// (I/O error, partial write, garbage JSON). Distinct from `Missing`
    /// because the daemon has NOT positively verified that the file is
    /// absent — `force` still proceeds, but the audit log records the
    /// original error so forensics are not lost.
    Unreadable {
        error: String,
    },
    /// Marker file parsed cleanly but its `vault_id` does not match the
    /// registry entry. Almost always a stale registry pointing at a
    /// reused directory.
    Mismatch {
        on_disk: uuid::Uuid,
    },
}

/// The Quick Unlock keychain entry holds the vault's master password; it
/// must not outlive the vault's data directory. Purge only when this
/// discard removes the last registration of the vault_id — the same vault
/// registered twice shares one key. Mirrors vaults.detach's purge.
fn purge_quick_unlock(reg: &baluard_core::vault::registry::VaultRegistry, vault_id: &uuid::Uuid) {
    if baluard_core::keyring_disabled() || reg.vaults.values().any(|e| &e.vault_id == vault_id) {
        return;
    }
    if let Err(e) = baluard_core::biometric::disable(&vault_id.to_string()) {
        log::warn!("quick-unlock entry for {vault_id} left in the keychain: {e}");
    }
}

/// The registry-read guard for `vaults.discard_orphan`: FAIL-CLOSED on an
/// unreadable registry (corrupt file, wrong schema version, I/O error) —
/// the delete never proceeds on a registry we cannot inspect, because the
/// registered/orphan split that picks the delete target depends on it.
fn discard_orphan_registry_error() -> Option<String> {
    match baluard_core::vault::registry::VaultRegistry::load_locked() {
        Ok(_) => None,
        Err(e) => Some(format!(
            "Cannot read the vault registry, so the folder cannot be safely checked for an active registration. Try again, or remove the folder manually: {e}"
        )),
    }
}

/// Top-level Phase 6 dispatcher. Host-level routes (no target vault needed)
/// are served here; everything else resolves a target `Arc<VaultState>` and
/// delegates to `route_request`. The snapshot is taken ONCE per request so a
/// mid-request `switch` cannot re-route an in-flight operation.
pub async fn route_host_request(req: GatewayRequest, host: &SharedVaultHost) -> GatewayResponse {
    // See the note in route_request: the host dispatcher nests every host
    // action's future inline, so its coroutine is stack-fat in debug builds.
    Box::pin(route_host_request_with_peer(req, host, None)).await
}

pub async fn route_host_request_with_peer(
    req: GatewayRequest,
    host: &SharedVaultHost,
    peer: Option<&baluard_runtime::agents::PeerBinding>,
) -> GatewayResponse {
    if let Some(msg) = ipc_version_refusal(req.ipc_version) {
        return err_response(msg);
    }
    let mut resp = Box::pin(route_host_request_inner(req, host, peer)).await;
    resp.ipc_version = baluard_core::IPC_PROTOCOL_VERSION;
    resp.ipc_min_version = baluard_core::IPC_PROTOCOL_MIN;
    resp.ipc_max_version = baluard_core::IPC_PROTOCOL_MAX;
    resp
}

async fn route_host_request_inner(
    req: GatewayRequest,
    host: &SharedVaultHost,
    peer: Option<&baluard_runtime::agents::PeerBinding>,
) -> GatewayResponse {
    log::debug!(
        "[daemon] <- action={} has_token={} slug={} payload_slug={}",
        req.action,
        !req.session_token.is_empty(),
        req.slug,
        extract_slug(&req.payload).is_some()
    );

    if req.action.starts_with("agents.") || req.action.starts_with("agent.policy.") {
        return crate::agents::handle_agent_route(&req, host, peer).await;
    }

    // ADR 0116: MCP management routes are user-session surfaces (pairing,
    // revocation, yolo); tool calls never take this path (they arrive over
    // the HTTP transport or the stdio session routes).
    if req.action.starts_with("mcp.") {
        return crate::mcp::handle_mcp_route(&req, host, peer).await;
    }

    // ── Host-level routes: no target vault needed ──
    match req.action.as_str() {
        // D79: the ping payload doubles as the version handshake. The NMH
        // relay already reports this shape (nmh_version + proto_version); the
        // desktop additionally refuses a `version` that differs from the
        // daemon build it shipped with, so a stale sidecar after an update
        // surfaces instead of serving old code.
        "ping" => {
            return ok_resp(
                serde_json::json!({
                    "version": env!("CARGO_PKG_VERSION"),
                    "proto_version": baluard_core::BALUARD_VERSION,
                })
                .to_string(),
                None,
            );
        }

        // `vaults.*` routes operate on the host map + registry.
        "vaults.list" => {
            let rows = host.list().await;
            return ok_resp(
                serde_json::to_string(&serde_json::json!({"vaults": rows})).unwrap_or_default(),
                None,
            );
        }
        "vaults.active" => {
            let slug = host.active_slug().await;
            return match slug {
                Some(s) => {
                    let presence = match host.get(&s).await {
                        Some(state) => {
                            if state.is_unlocked().await {
                                VaultPresence::Unlocked
                            } else {
                                VaultPresence::Locked
                            }
                        }
                        None => VaultPresence::Closed,
                    };
                    ok_resp(
                        serde_json::json!({
                            "slug": s,
                            "presence": presence.as_str(),
                        })
                        .to_string(),
                        None,
                    )
                }
                None => err_response("No active vault".to_string()),
            };
        }
        // ── vaults.list_full_all (S2-5 merged multi-vault item list) ──
        // Token-gated HERE (not pre-token): the payload carries sibling
        // vaults' decrypted secrets. The caller must hold the ACTIVE
        // vault's session token — the same trust that already grants it
        // `vault.list_full` for the active vault. Bridge pairing tokens
        // never verify against a vault session, so the extension cannot
        // export vaults (preserves the D21 no-export boundary).
        "vaults.list_full_all" => {
            let Some(active_slug) = host.active_slug().await else {
                return err_response("No active vault".to_string());
            };
            let Some(active_state) = host.get(&active_slug).await else {
                return err_response("No active vault".to_string());
            };
            if let Err(e) = active_state.verify_session_token(&req.session_token).await {
                return err_response(e);
            }
            let payload_val = serde_json::from_str::<serde_json::Value>(&req.payload).ok();
            // G24 §4.1/§4.2: the merge is eligibility-gated. An
            // ineligible Space (organization ceiling off, member
            // opt-out, never-classified) keeps its metadata row but
            // carries no ciphers - the deliberate D31 retrofit that
            // makes org friction consistent across surfaces. This
            // includes the ACTIVE row when the user sits in an org
            // Space: the desktop drops active rows here and reads the
            // active vault through vault.list_full, so nothing is
            // lost, and the exemption must NOT live in the shared
            // helper (it would leak org items into bridge.match).
            let exclude_active = payload_val
                .as_ref()
                .and_then(|v| v.get("exclude_active").and_then(|b| b.as_bool()))
                .unwrap_or(false);
            let tokens_map = payload_val
                .as_ref()
                .and_then(|v| v.get("tokens").and_then(|t| t.as_object()));
            let rows = merge_fanout_rows(host).await;
            let mut merged = Vec::with_capacity(rows.len());
            for row in rows {
                let mut obj = row.meta;
                let is_active = obj["active"].as_bool().unwrap_or(false);
                if exclude_active && is_active {
                    merged.push(obj);
                    continue;
                }
                if let Some(state) = row.state {
                    let row_slug = obj["slug"].as_str().unwrap_or("");
                    let authorized = if is_active {
                        true
                    } else {
                        match tokens_map
                            .and_then(|m| m.get(row_slug))
                            .and_then(|v| v.as_str())
                        {
                            Some(tok) => state.verify_session_token(tok).await.is_ok(),
                            None => false,
                        }
                    };
                    if !authorized {
                        merged.push(obj);
                        continue;
                    }
                    match state.ciphers().full_envelope().await {
                        Ok(env) => {
                            if let Some(o) = obj.as_object_mut() {
                                if o["active"].as_bool().unwrap_or(false) {
                                    // Active row keeps the full envelope
                                    // shape (mirrors vault.list_full).
                                    for key in ["ciphers", "folders", "trash", "archived", "tags"] {
                                        o.insert(key.to_string(), env[key].clone());
                                    }
                                } else {
                                    // Sibling rows carry only the item
                                    // list - folders/trash/tags belong to
                                    // their own vault's view, and skipping
                                    // them keeps the merged frame small.
                                    o.insert("ciphers".into(), env["ciphers"].clone());
                                }
                            }
                        }
                        // A vault that locked mid-scan degrades to a
                        // metadata row with CORRECTED presence; never
                        // fail the whole merge.
                        Err(_) => {
                            obj["presence"] = serde_json::json!("locked");
                        }
                    }
                }
                merged.push(obj);
            }
            // Deterministic ordering (the registry is a HashMap).
            merged.sort_by(|a, b| {
                a["slug"]
                    .as_str()
                    .unwrap_or("")
                    .cmp(b["slug"].as_str().unwrap_or(""))
            });
            return ok_resp(
                serde_json::to_string(&serde_json::json!({ "vaults": merged })).unwrap_or_default(),
                None,
            );
        }
        // ── vault.search (G24 step 6, plan section 4.10) ──
        "vault.search" => return handle_vault_search(req, host).await,
        "vaults.switch" => {
            let slug = match extract_slug(&req.payload) {
                Some(s) => s,
                None => return err_response("Missing 'slug' for vaults.switch"),
            };
            let payload_val = serde_json::from_str::<serde_json::Value>(&req.payload).ok();
            let tokens_map = payload_val
                .as_ref()
                .and_then(|v| v.get("tokens").and_then(|t| t.as_object()));
            if let Some(cur_slug) = host.active_slug().await
                && let Some(cur_state) = host.get(&cur_slug).await
                && cur_state.is_unlocked().await
                && let Err(e) = verify_vault_token_from_req(
                    &cur_state,
                    &cur_slug,
                    tokens_map,
                    &req.session_token,
                )
                .await
            {
                return err_response(e);
            }
            // If the vault is in the registry but not in the host map (closed), load and open it.
            if host.get(&slug).await.is_none()
                && let Ok(reg) = baluard_core::vault::registry::VaultRegistry::load_locked()
                && let Some(entry) = reg.get(&slug)
            {
                let path = entry.path.clone();
                let state = host
                    .get_or_insert_with(&slug, move || Arc::new(VaultState::new(path.clone())))
                    .await;
                let _ = state.open().await;
            }
            match host.switch(&slug).await {
                Ok(outcome) => {
                    // Touch registry last_opened OUTSIDE the host write lock
                    // (no I/O in the critical section — best-effort metadata).
                    if let Ok(mut reg) = baluard_core::vault::registry::VaultRegistry::load_locked()
                    {
                        reg.touch(&outcome.slug);
                        let _ = reg.save_locked();
                    }
                    return ok_resp(
                        serde_json::json!({
                            "active": outcome.slug,
                            "presence": outcome.presence.as_str(),
                        })
                        .to_string(),
                        None,
                    );
                }
                Err(crate::host::SwitchError::UnknownSlug(s)) => {
                    return err_response(format!(
                        "Vault '{s}' is not open in the daemon. \
                         Run `baluard unlock --vault {s}` or switch to an open vault."
                    ));
                }
                Err(crate::host::SwitchError::Registry(e)) => {
                    return err_response(format!("Registry error: {e}"));
                }
            }
        }
        "vaults.set_active" => {
            let slug = match extract_slug(&req.payload) {
                Some(s) => s,
                None => return err_response("Missing 'slug' for vaults.set_active"),
            };
            let payload_val = serde_json::from_str::<serde_json::Value>(&req.payload).ok();
            let tokens_map = payload_val
                .as_ref()
                .and_then(|v| v.get("tokens").and_then(|t| t.as_object()));
            if let Some(cur_slug) = host.active_slug().await
                && let Some(cur_state) = host.get(&cur_slug).await
                && cur_state.is_unlocked().await
                && let Err(e) = verify_vault_token_from_req(
                    &cur_state,
                    &cur_slug,
                    tokens_map,
                    &req.session_token,
                )
                .await
            {
                return err_response(e);
            }
            match host.set_active_registry(&slug).await {
                Ok(()) => return ok_resp(serde_json::json!({"active": slug}).to_string(), None),
                Err(crate::host::SwitchError::UnknownSlug(s)) => {
                    return err_response(format!("Vault '{s}' not found in registry"));
                }
                Err(crate::host::SwitchError::Registry(e)) => {
                    return err_response(format!("Registry error: {e}"));
                }
            }
        }
        "vaults.close" => {
            let slug = match extract_slug(&req.payload) {
                Some(s) => s,
                None => return err_response("Missing 'slug' for vaults.close"),
            };
            let payload_val = serde_json::from_str::<serde_json::Value>(&req.payload).ok();
            let tokens_map = payload_val
                .as_ref()
                .and_then(|v| v.get("tokens").and_then(|t| t.as_object()));
            if let Some(target_state) = host.get(&slug).await
                && target_state.is_unlocked().await
                && let Err(e) = verify_vault_token_from_req(
                    &target_state,
                    &slug,
                    tokens_map,
                    &req.session_token,
                )
                .await
            {
                return err_response(e);
            }
            let removed = host.close(&slug).await;
            return if removed {
                ok_resp(serde_json::json!({"closed": slug}).to_string(), None)
            } else {
                err_response(format!(
                    "Vault '{slug}' was not open in the daemon (already closed)"
                ))
            };
        }

        // Family-spaces section 13 step 8b: the selective item-copy
        // founding flow. Both vaults must already be unlocked on this
        // daemon; the route moves no keys and mints no session.
        "vaults.copy_items" => {
            let Ok(v) = serde_json::from_str::<serde_json::Value>(&req.payload) else {
                return err_response("vaults.copy_items needs a JSON payload");
            };
            let source_slug = v["source"]
                .as_str()
                .or_else(|| v["source_slug"].as_str())
                .unwrap_or("")
                .to_string();
            let target_slug = v["target"]
                .as_str()
                .or_else(|| v["target_slug"].as_str())
                .unwrap_or("")
                .to_string();
            if source_slug.is_empty() || target_slug.is_empty() {
                return err_response("Missing 'source' or 'target' slug");
            }
            if source_slug == target_slug {
                return err_response("the source and target vault are the same");
            }
            // Token gate: this route reads every item's plaintext from the
            // source and writes it into the target, so it needs BOTH
            // capabilities (same in-place gating as vaults.list_full_all).
            for (label, token_field, slug) in [
                ("source", "source_token", &source_slug),
                ("target", "target_token", &target_slug),
            ] {
                let Some(tok) = v[token_field].as_str() else {
                    return err_response(format!("missing {token_field}"));
                };
                let Some(st) = host.get(slug).await else {
                    return err_response(format!("{label} vault is not open"));
                };
                if let Err(e) = st.verify_session_token(tok).await {
                    return err_response(format!("{label} vault: {e}"));
                }
            }
            let Some(source_state) = host.get(&source_slug).await else {
                return err_response(format!(
                    "Source vault '{source_slug}' is not open in the daemon"
                ));
            };
            let Some(target_state) = host.get(&target_slug).await else {
                return err_response(format!(
                    "Target vault '{target_slug}' is not open in the daemon"
                ));
            };
            let ids = if v["all"].as_bool().unwrap_or(false) {
                match baluard_runtime::founding::all_source_cipher_ids(&source_state).await {
                    Ok(ids) => ids,
                    Err(e) => return err_response(e),
                }
            } else {
                let Some(list) = v["cipher_ids"].as_array() else {
                    return err_response(
                        "Missing 'cipher_ids' (array of cipher UUIDs) or 'all': true",
                    );
                };
                let mut ids = Vec::with_capacity(list.len());
                for item in list {
                    let Some(s) = item.as_str() else {
                        return err_response("cipher_ids entries must be UUID strings");
                    };
                    match uuid::Uuid::parse_str(s) {
                        Ok(id) => ids.push(id),
                        Err(_) => return err_response(format!("'{s}' is not a cipher UUID")),
                    }
                }
                ids
            };
            return match baluard_runtime::founding::copy_items_between_states(
                &source_state,
                &target_state,
                ids,
            )
            .await
            {
                Ok(json) => ok_resp(json, None),
                Err(e) => err_response(e),
            };
        }

        // vaults.detach: remove a vault from the registry so it no longer
        // appears in the app. Works pre-unlock on locked/closed/unlocked
        // vaults. Optionally deletes the on-disk vault directory when the
        // caller explicitly opts in (delete_from_disk: true) — used by the
        // desktop modal's "Also delete from disk (permanent)" arm and the
        // CLI's `--delete-from-disk` flag.
        //
        // Safety on the destructive arm (defense-in-depth, three layers):
        //   1. **Registry mutation happens first, then `host.close()`** —
        //      if `save_locked()` fails, the in-memory state is unchanged
        //      and the operation is a clean no-op. The previous order
        //      (close first, save second) leaked a locked-but-still-
        //      registered vault on save failure.
        //   2. **The .baluard marker gate is enforced on disk delete**.
        //      Three states:
        //        - `Match`: registry and disk agree, proceed.
        //        - `Missing` / `Unreadable`: daemon cannot verify. Refused
        //          by default, bypassed by `force=true` (typed-name modal
        //          or CLI slug retyping already established intent).
        //        - `Mismatch`: POSITIVE evidence the directory is a
        //          different vault. Refused UNCONDITIONALLY — `force` does
        //          not override this, because the typed-name gate echoes
        //          the registry's own `display_name` and proves nothing
        //          about the directory contents. The user must fix the
        //          marker, rename the directory, or `rm -rf` manually.
        //   3. **A missing directory is treated as already-deleted**
        //      (idempotent stale-registry cleanup), not an error.
        //
        // The destructive arm also deletes the vault's Quick Unlock
        // keychain entry (it holds the master password) — only when this
        // is the last registration sharing the vault_id.
        //
        // Returns { slug, deleted_from_disk, path }.
        "vaults.detach" => {
            let payload: serde_json::Value = match serde_json::from_str(&req.payload) {
                Ok(v) => v,
                Err(e) => return err_response(format!("Invalid payload: {e}")),
            };
            let Some(slug) = payload["slug"].as_str() else {
                return err_response("Missing 'slug' for vaults.detach");
            };
            let delete_from_disk = payload["delete_from_disk"].as_bool().unwrap_or(false);
            // `force` opts in to overriding the `Missing` / `Unreadable`
            // marker states. It does NOT bypass `Mismatch` — see safety
            // layer 2 above. The desktop modal (typed-name match) and the
            // CLI (`--delete-from-disk` with slug retyping) always set
            // `force=true` on the destructive arm.
            let force = payload["force"].as_bool().unwrap_or(false);
            let delete_remote = payload["delete_remote"].as_bool().unwrap_or(false);

            // Peek before removal: the passphrase gate and the remote
            // deletion both need the entry while the registry still holds
            // it, and a refusal here must leave everything untouched.
            let peeked = match baluard_core::vault::registry::VaultRegistry::load_locked() {
                Ok(reg) => reg,
                Err(e) => return err_response(format!("Registry load failed: {e}")),
            };
            let peeked_entry = match peeked.get(slug).cloned() {
                Some(e) => e,
                None => {
                    return err_response(format!("Vault '{slug}' is not registered in Baluard"));
                }
            };

            // Any destructive arm (delete from disk, delete the remote
            // repository) demands the passphrase gate first. A wrong
            // answer rate-limits and leaves registry, disk, and remote
            // untouched. The canary check is sync Argon2 — keep it off
            // the async workers.
            // A gone directory has nothing to verify against: skip the
            // gate so the idempotent already-absent branch can clean the
            // stale entry. Everything else gates.
            let needs_gate = delete_remote || (delete_from_disk && peeked_entry.path.exists());
            if needs_gate {
                let confirm = payload.get("confirm").cloned();
                let gate_path = peeked_entry.path.clone();
                let gate_vid = Some(peeked_entry.vault_id);
                let gate = tokio::task::spawn_blocking(move || {
                    verify_destroy_confirm(&gate_path, gate_vid, confirm.as_ref(), delete_remote)
                })
                .await
                .map_err(|e| format!("verification task failed: {e}"))
                .and_then(|r| r);
                if let Err(e) = gate {
                    return err_response(e);
                }
            }

            // External side effect runs first: the provider repo is
            // deleted before any local teardown. Failures degrade rather
            // than abort — the detach proceeds and the response carries
            // remote_deleted/remote_error so the UI can tell the user to
            // delete the repository manually (same contract as
            // sync.disconnect).
            let (remote_deleted, remote_error) = if delete_remote {
                match (
                    peeked_entry.provider.as_ref(),
                    peeked_entry.remote_url.as_ref(),
                ) {
                    (Some(provider), Some(url)) => {
                        match try_delete_remote_repo(provider, url).await {
                            Ok(()) => (true, None),
                            Err(e) => (false, Some(e)),
                        }
                    }
                    _ => (
                        false,
                        Some("no provider repository is connected to this vault".to_string()),
                    ),
                }
            } else {
                (false, None)
            };

            // Later refusals must still tell the user what happened to the
            // remote: a deleted repo with a silent local refusal would read
            // as "nothing happened".
            let remote_note = if delete_remote {
                if remote_deleted {
                    " The remote repository was deleted.".to_string()
                } else {
                    // Provider errors can carry trailing periods and raw
                    // bodies; trim so the sentence stays one line.
                    let reason = remote_error
                        .as_deref()
                        .unwrap_or("unknown error")
                        .trim_end_matches('.')
                        .to_string();
                    format!(" The remote repository could NOT be deleted: {reason}.")
                }
            } else {
                String::new()
            };

            // Re-load after the awaits (verification + network): the peek
            // snapshot may be stale, and save_locked() writes the whole
            // registry — removing from a stale snapshot would silently
            // drop concurrent updates.
            let mut reg = match baluard_core::vault::registry::VaultRegistry::load_locked() {
                Ok(reg) => reg,
                Err(e) => return err_response(format!("Registry load failed: {e}")),
            };
            let entry = match reg.remove(slug) {
                Some(e) => e,
                None => {
                    return err_response(format!("Vault '{slug}' is not registered in Baluard"));
                }
            };
            // The gate and the remote delete ran against the peeked
            // snapshot. If another process detached and re-attached the
            // same slug during that window, the fresh entry may point at
            // a DIFFERENT directory or vault — refuse without saving so
            // the concurrent change stands.
            if entry.vault_id != peeked_entry.vault_id || entry.path != peeked_entry.path {
                return err_response(format!(
                    "Vault '{slug}' changed in the registry while the delete was being confirmed; aborting without deleting anything.{remote_note}"
                ));
            }
            // Persist BEFORE `host.close`. If `save_locked` fails, the
            // in-memory state is unchanged — the user gets an error and
            // the vault is intact. `host.close` cannot fail (in-memory
            // only), so persisting first makes the whole operation
            // fail-closed.
            if let Err(e) = reg.save_locked() {
                return err_response(format!("Registry save failed: {e}"));
            }

            let entry_path = entry.path.clone();
            let entry_vault_id = entry.vault_id;

            // Now safe to drop the vault from the in-memory map. Idempotent:
            // no-op if the slug is not in the map (closed vault). Any
            // in-flight handlers zeroize on their last Arc drop. Clearing
            // active matters because the registry removal that just
            // happened would otherwise leave the in-memory pointer
            // dangling until the next switch.
            let _ = host.close(slug).await;

            let mut deleted_from_disk = false;
            // The Quick Unlock entry holds the vault's master password; it
            // must not outlive the vault's data directory. Purge only when
            // this detach removes the last registration of the vault_id —
            // the same vault registered twice shares one key.
            let purge_qu = |reg: &baluard_core::vault::registry::VaultRegistry| {
                if baluard_core::keyring_disabled()
                    || reg.vaults.values().any(|e| e.vault_id == entry_vault_id)
                {
                    return;
                }
                if let Err(e) = baluard_core::biometric::disable(&entry_vault_id.to_string()) {
                    log::warn!("quick-unlock entry for {entry_vault_id} left in the keychain: {e}");
                }
            };
            if delete_from_disk {
                let path = &entry_path;
                if path.exists() {
                    let marker_state =
                        match baluard_core::vault::registry::BaluardMarker::read_from_vault(path) {
                            Ok(Some(m)) if m.vault_id == entry_vault_id => MarkerCheck::Match,
                            Ok(Some(m)) => MarkerCheck::Mismatch {
                                on_disk: m.vault_id,
                            },
                            Ok(None) => MarkerCheck::Missing,
                            Err(e) => MarkerCheck::Unreadable {
                                error: e.to_string(),
                            },
                        };
                    match marker_state {
                        MarkerCheck::Match => {}
                        MarkerCheck::Mismatch { on_disk } => {
                            // UNCONDITIONAL refusal. The on-disk marker
                            // belongs to a different vault; the typed-name
                            // gate the desktop/CLI uses echoes the
                            // registry's own `display_name` and proves
                            // nothing about the directory's actual
                            // contents. Bypassing here would mean
                            // `remove_dir_all` on a directory the daemon
                            // has positive evidence is not the named
                            // vault. Manual cleanup is the only safe path.
                            log::warn!(
                                "[daemon] vaults.detach: REFUSING to delete {} — .baluard \
                                 marker vault_id mismatch (on disk: {on_disk}, registry: \
                                 {entry_vault_id}, slug={slug}). This is the one state \
                                 `force` does not override; user must fix the marker, \
                                 rename the directory, or rm -rf manually.",
                                path.display()
                            );
                            return err_response(format!(
                                "Refusing to delete {}: .baluard marker vault_id does not \
                                 match the registry (on disk: {on_disk}, registry: \
                                 {entry_vault_id}). This is the one marker state the \
                                 `force` flag does not override — the typed-name gate \
                                 proves nothing about the directory's actual contents \
                                 when the marker positively disagrees with the \
                                 registry. To clean up: rename the directory, fix the \
                                 .baluard marker inside it, or remove it manually \
                                 (e.g. `rm -rf`).{remote_note}",
                                path.display()
                            ));
                        }
                        MarkerCheck::Missing => {
                            if !force {
                                return err_response(format!(
                                    "Refusing to delete {}: .baluard marker is missing. \
                                     Pass force=true if the caller has already established \
                                     user intent through another gate (typed-name modal, CLI \
                                     slug retyping).{remote_note}",
                                    path.display()
                                ));
                            }
                            log::warn!(
                                "[daemon] vaults.detach: FORCE-deleting {} despite missing \
                                 .baluard marker (slug={slug}). Caller confirmed intent via \
                                 user-visible gate.",
                                path.display()
                            );
                        }
                        MarkerCheck::Unreadable { error } => {
                            // The marker file was not positively absent — the
                            // daemon could not read or parse it. The user has
                            // typed the vault name in the desktop modal or
                            // retyped the slug in the CLI, so we treat the
                            // intent signal as strong enough to proceed on
                            // `force`, but the original error is preserved
                            // in both the refusal message and the audit log
                            // so the deletion is traceable to a real I/O
                            // failure rather than a "missing marker" claim.
                            if !force {
                                return err_response(format!(
                                    "Refusing to delete {}: .baluard marker could not be \
                                     read ({error}). Pass force=true if the caller has \
                                     already established user intent through another gate \
                                     (typed-name modal, CLI slug retyping).{remote_note}",
                                    path.display()
                                ));
                            }
                            log::warn!(
                                "[daemon] vaults.detach: FORCE-deleting {} despite \
                                 unreadable .baluard marker (error: {error}, slug={slug}). \
                                 Caller confirmed intent via user-visible gate.",
                                path.display()
                            );
                        }
                    }
                    purge_qu(&reg);
                    if let Err(e) = std::fs::remove_dir_all(path) {
                        return err_response(format!(
                            "Detached '{slug}' from Baluard, but disk delete failed: {e}{remote_note}"
                        ));
                    }
                    deleted_from_disk = true;
                    log::warn!(
                        "[daemon] vaults.detach: deleted vault directory {} (slug={slug})",
                        path.display()
                    );
                } else {
                    // Already gone: treat as success so stale-entry cleanup
                    // stays idempotent. The directory is dead, so the Quick
                    // Unlock entry is orphaned the same way.
                    purge_qu(&reg);
                    deleted_from_disk = true;
                    log::info!(
                        "[daemon] vaults.detach: directory {} already absent (slug={slug})",
                        path.display()
                    );
                }
            }

            return ok_resp(
                serde_json::json!({
                    "slug": slug,
                    "deleted_from_disk": deleted_from_disk,
                    "path": entry_path.to_string_lossy(),
                    "remote_deleted": remote_deleted,
                    "remote_error": remote_error,
                })
                .to_string(),
                None,
            );
        }

        // vaults.register_local (Phase 4): register an existing local vault
        // directory (already has a .baluard marker) into the registry without
        // copying it. Used by the "Open local vault" entry point. Pre-unlock /
        // host-level: validates the marker + path, adds the entry, sets it
        // active. Returns { slug, vault_id }.
        "vaults.register_local" => {
            let payload: serde_json::Value = match serde_json::from_str(&req.payload) {
                Ok(v) => v,
                Err(e) => return err_response(format!("Invalid payload: {e}")),
            };
            let Some(path_str) = payload["path"].as_str() else {
                return err_response("Missing 'path' for vaults.register_local");
            };
            let path = std::path::PathBuf::from(path_str);
            let marker = match baluard_core::vault::registry::BaluardMarker::read_from_vault(&path)
            {
                Ok(Some(m)) => m,
                Ok(None) => {
                    return err_response(
                        "Not a Baluard vault: no .baluard marker found at the selected path",
                    );
                }
                Err(e) => return err_response(format!("Failed to read marker: {e}")),
            };
            let now = std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap_or_default()
                .as_secs();
            let entry = baluard_core::vault::registry::VaultEntry {
                slug: marker.slug.clone(),
                display_name: marker.slug.clone(),
                path: path.clone(),
                provider: None,
                remote_url: None,
                last_synced: None,
                last_opened: Some(now),
                vault_id: marker.vault_id,
                merge_opt_in: None,
                merge_ceiling_seen: false,
            };
            match baluard_core::vault::registry::VaultRegistry::load_locked() {
                Ok(mut reg) => {
                    if let Err(e) = reg.add(entry.clone()) {
                        return err_response(format!("Registry add failed: {e}"));
                    }
                    let _ = reg.set_active(&entry.slug);
                    if let Err(e) = reg.save_locked() {
                        return err_response(format!("Registry save failed: {e}"));
                    }
                    return ok_resp(
                        serde_json::json!({
                            "slug": entry.slug,
                            "vault_id": entry.vault_id,
                        })
                        .to_string(),
                        None,
                    );
                }
                Err(e) => return err_response(format!("Registry load failed: {e}")),
            }
        }

        // vaults.discard_orphan: remove a local vault folder so a fresh
        // download can take its place — the clone wizard's "delete local
        // copy and download from online" arm. Works for a REGISTERED vault
        // (the entry is detached, its folder deleted) and for an
        // unregistered orphan blocking the clone target. No credential:
        // local folder deletion is machine-level control the user already
        // has (the folder is a plain directory any file manager can
        // remove); the phrase gate stays on REMOTE deletion (vaults.detach
        // with delete_remote). Wrong-target deletes stay impossible: the
        // slug is validated (C11), the path is derived here, never
        // client-supplied, and a .baluard marker for the same slug must be
        // present. Idempotent on an already-absent path.
        "vaults.discard_orphan" => {
            let payload: serde_json::Value = match serde_json::from_str(&req.payload) {
                Ok(v) => v,
                Err(e) => return err_response(format!("Invalid payload: {e}")),
            };
            let Some(slug) = payload["slug"].as_str() else {
                return err_response("Missing 'slug' for vaults.discard_orphan");
            };
            // C11: same gate as vault.create / clone_start — the slug joins
            // a filesystem path.
            if let Err(e) = baluard_core::vault::slug::validate_slug(slug) {
                return err_response(format!("Invalid vault slug '{slug}': {e}"));
            }
            if let Some(msg) = discard_orphan_registry_error() {
                return err_response(msg);
            }
            // The registered/orphan split picks the target: a registered
            // vault's entry path is authoritative (imported folders need
            // not live in the default vaults directory).
            let peeked = match baluard_core::vault::registry::VaultRegistry::load_locked() {
                Ok(reg) => reg.get(slug).cloned(),
                Err(e) => {
                    return err_response(format!(
                        "Cannot read the vault registry, so the folder cannot be safely checked for an active registration. Try again, or remove the folder manually: {e}"
                    ));
                }
            };
            let target = match &peeked {
                Some(entry) => entry.path.clone(),
                None => baluard_core::paths::vaults_dir().join(slug),
            };
            if !target.exists() {
                if let Some(entry) = &peeked {
                    // Registered but the folder is already gone: drop the
                    // stale entry so the slug is free, mirroring detach's
                    // stale-entry idempotency. Lock and close any handle
                    // that outlived the folder.
                    if let Some(state) = host.get(slug).await
                        && let Err(e) = state.lock().await
                    {
                        log::warn!("could not lock {slug} before discard: {e}");
                    }
                    let _ = host.close(slug).await;
                    let mut reg = match baluard_core::vault::registry::VaultRegistry::load_locked()
                    {
                        Ok(reg) => reg,
                        Err(e) => return err_response(format!("Registry load failed: {e}")),
                    };
                    if reg.remove(slug).is_some() {
                        if let Err(e) = reg.save_locked() {
                            return err_response(format!(
                                "Registry save failed: {e}. Nothing was changed."
                            ));
                        }
                        purge_quick_unlock(&reg, &entry.vault_id);
                    }
                    return ok_resp(serde_json::json!({ "discarded": true }).to_string(), None);
                }
                return ok_resp(serde_json::json!({ "discarded": false }).to_string(), None);
            }
            let marker = match baluard_core::vault::registry::BaluardMarker::read_from_vault(
                &target,
            ) {
                Ok(Some(m)) => m,
                Ok(None) => {
                    return err_response(
                        "The folder at this path has no .baluard marker, so it may not be a Baluard vault. Remove it manually if it is not needed.",
                    );
                }
                Err(e) => return err_response(format!("Failed to read the vault marker: {e}")),
            };
            if marker.slug != slug {
                return err_response(format!(
                    "The folder holds vault '{}' and cannot be discarded as '{slug}'.",
                    marker.slug
                ));
            }
            // The registered entry must point at THIS vault copy, not at a
            // same-slug sibling (a restored backup, a swapped folder).
            // vaults.detach refuses a vault_id mismatch for the same reason.
            if let Some(entry) = &peeked
                && marker.vault_id != entry.vault_id
            {
                return err_response(
                    "The folder holds a different vault than the one registered under this name. Remove it manually if it is not needed.",
                );
            }
            // Re-peek: the registration must not have changed while the
            // marker was being checked (a concurrent register_local or
            // re-attach would otherwise dangle or lose its folder).
            let repeeked = match baluard_core::vault::registry::VaultRegistry::load_locked() {
                Ok(reg) => reg.get(slug).cloned(),
                Err(e) => return err_response(format!("Registry load failed: {e}")),
            };
            match (&peeked, &repeeked) {
                (Some(entry), Some(now))
                    if now.vault_id == entry.vault_id && now.path == entry.path => {}
                (None, None) => {}
                (Some(_), _) => {
                    return err_response(
                        "This vault's registration changed while it was being checked. Try again.",
                    );
                }
                (None, Some(_)) => {
                    return err_response(
                        "A vault with this name was just registered. Discard it from the vault switcher instead.",
                    );
                }
            }
            // Registered case: detach the entry first (persist before the
            // dir delete, so a failed delete leaves an orphan folder the
            // app can re-adopt rather than a dangling entry), and close the
            // host handle so an unlocked vault does not keep living over a
            // deleted directory.
            if let Some(entry) = &peeked {
                let mut reg = match baluard_core::vault::registry::VaultRegistry::load_locked() {
                    Ok(reg) => reg,
                    Err(e) => return err_response(format!("Registry load failed: {e}")),
                };
                if reg.remove(slug).is_some() {
                    if let Err(e) = reg.save_locked() {
                        return err_response(format!(
                            "Registry save failed: {e}. Nothing was changed."
                        ));
                    }
                    purge_quick_unlock(&reg, &entry.vault_id);
                }
                // Lock first: the cover-commit timer holds an Arc clone, so
                // dropping the map entry alone would leave an unlocked
                // state (with keys) alive for hours, able to commit into a
                // re-cloned folder at the same path. lock() stops the
                // timer and zeroizes.
                if let Some(state) = host.get(slug).await
                    && let Err(e) = state.lock().await
                {
                    log::warn!("could not lock {slug} before discard: {e}");
                }
                let _ = host.close(slug).await;
            }
            // Rename first: an atomic rename frees the clone target even
            // when the recursive delete fails (Windows open handles), so a
            // retry of the clone is not blocked by a half-deleted folder.
            let trash = target.with_file_name(format!(
                "{}.trash-{}",
                target.file_name().and_then(|n| n.to_str()).unwrap_or(slug),
                std::time::SystemTime::now()
                    .duration_since(std::time::UNIX_EPOCH)
                    .map(|d| d.as_secs())
                    .unwrap_or(0)
            ));
            let (doomed, renamed) = match tokio::fs::rename(&target, &trash).await {
                Ok(()) => (trash.clone(), true),
                Err(_) => (target.clone(), false),
            };
            if let Err(e) = tokio::fs::remove_dir_all(&doomed).await {
                let state_note = if renamed || peeked.is_some() {
                    "The vault is detached, but"
                } else {
                    "Discard failed:"
                };
                return err_response(format!(
                    "{state_note} the folder could not be fully removed ({e}). Delete {} manually, then download again.",
                    doomed.display()
                ));
            }
            log::info!("[daemon] discard_orphan: removed {}", doomed.display());
            return ok_resp(serde_json::json!({ "discarded": true }).to_string(), None);
        }

        // vaults.lock_all: lock every currently-unlocked vault (zeroize all
        // key material). Fired by the desktop on screen-lock / system sleep /
        // window-blur (app resign-active) so a device becoming unattended
        // caps multi-vault exposure immediately instead of waiting for each
        // vault's idle timer. No token: this is a defensive primitive, not a
        // data-access op. Returns the count of vaults locked.
        "vaults.lock_all" => {
            let locked = host.lock_all().await;
            log::info!("[daemon] lock_all fired: locked {locked} vault(s)");
            return ok_resp(serde_json::json!({"locked": locked}).to_string(), None);
        }

        // system.prepare_update: D79 update prep. Drains each vault's sync
        // cycle (bounded) then locks it, so the desktop may stop this daemon
        // and replace the binaries without killing a commit or re-key
        // mid-flight. No token: lock-class defensive primitive like
        // vaults.lock_all. Returns the locked slugs; a sync that will not
        // drain names its vault in the error.
        "system.prepare_update" => match host.prepare_for_update().await {
            Ok(slugs) => {
                log::info!(
                    "[daemon] prepare_update: drained and locked {} vault(s)",
                    slugs.len()
                );
                return ok_resp(serde_json::json!({ "locked": slugs, }).to_string(), None);
            }
            Err(e) => {
                log::warn!("[daemon] prepare_update refused: {e}");
                return err_response(e);
            }
        },

        // vaults.on_app_blur: policy-driven lock on window blur / minimize.
        // Replaces the old unconditional lock_all the desktop fired on every
        // focus loss. Now each vault locks only if its timeout policy is
        // `Immediately`; `Minutes`/`OnAppExit` are left alone (the
        // idle walker + app exit already cover them). Returns the
        // count locked so the desktop can clear just those tokens.
        "vaults.on_app_blur" => {
            let slugs = host.lock_blur_vaults().await;
            log::info!(
                "[daemon] on_app_blur: locked {} Immediately-policy vault(s)",
                slugs.len()
            );
            return ok_resp(
                serde_json::json!({"locked": slugs.len(), "slugs": slugs}).to_string(),
                None,
            );
        }

        // vault.active (singular): legacy alias for the active-vault lookup.
        // L1: host-level so it works pre-unlock (it only reads the plaintext
        // registry; previously it required a vault snapshot, which was odd
        // and failed when no vault was open). vaults.active (plural) is the
        // richer Phase 6 route (includes presence); this stays for back-compat
        // with the desktop's onMount pre-unlock probe.
        "vault.active" => {
            return match baluard_core::vault::registry::VaultRegistry::load() {
                Ok(reg) => {
                    let entry = reg
                        .active_vault
                        .as_ref()
                        .and_then(|slug| reg.vaults.get(slug));
                    match entry {
                        Some(e) => ok_resp(
                            serde_json::json!({
                                "slug": e.slug,
                                "display_name": e.display_name
                            })
                            .to_string(),
                            None,
                        ),
                        None => err_response("No active vault".to_string()),
                    }
                }
                Err(e) => err_response(format!("Registry error: {e}")),
            };
        }

        // Provider routes: split by whether they need a vault (NEW-1).
        //
        // All eight SENTINEL_FORWARDED_ACTIONS operate on the keyring +
        // providers.json only — no vault needed. They run pre-unlock
        // (first-run sync setup, add-existing-vault clone/download) via a
        // sentinel VaultState that these arms never dereference. Without
        // this they fell through to snapshot_target and failed with "No
        // active vault" on a fresh install (H2).
        //
        // INVARIANT (P6): every entry in SENTINEL_FORWARDED_ACTIONS must be
        // in TOKEN_EXEMPT_ACTIONS — the sentinel has no session token, so a
        // gated action forwarded here would be rejected "Vault is locked"
        // on every call. Enforced by `sentinel_forwarded_actions_are_exempt`.
        //
        // provider.oauth_start_web / oauth_status_web are in the sentinel
        // set too: they touch the global keyring and providers.json, never
        // vault data, and the clone wizard calls them from the welcome
        // screen where no vault exists to check a session token against
        // (NEW-1; the old fall-through 404'd the wizard's first call with
        // "No active vault").
        a if SENTINEL_FORWARDED_ACTIONS.contains(&a) => {
            let sentinel = std::sync::Arc::new(VaultState::new(std::path::PathBuf::new()));
            return route_request(req, &sentinel).await;
        }

        // provider.create_repo stays vault-scoped (it writes to the
        // provider's account and every caller runs with a vault unlocked)
        // → falls through to the vault-snapshot path below.
        _ => {}
    }

    // ── Vault lifecycle: open / unlock / create need host-level handling ──
    // because they may insert a fresh VaultState into the map.
    if req.action.as_str() == "vault.unlock" {
        return handle_vault_unlock(req, host).await;
    }
    if req.action.as_str() == "vault.create" {
        return handle_vault_create(req, host).await;
    }
    // S2 IS-5: a pair Space is a vault created through the standard
    // pipeline with a forced baluard-space- slug and the space shape
    // flag; pair membership is capped by the core policy gates.
    if req.action.as_str() == "space.create" {
        return handle_space_create(req, host).await;
    }
    if req.action.as_str() == "vault.open" {
        return handle_vault_open(req, host).await;
    }
    // §4.8-2 join flow: host-level like the clone routes. A joiner's vault
    // is opened but NEVER unlocked until the admin approves; introduce and
    // poll operate on the vault directory without any session token (they
    // mint no token and read no decrypted secrets — the artifacts they
    // touch are the joiner's own encrypted member-unlock file and the
    // sync-shipped keywrap presence).
    if req.action.as_str() == "join.introduce" {
        return handle_join_introduce(req, host).await;
    }
    if req.action.as_str() == "join.poll" {
        return handle_join_poll(req, host).await;
    }
    // S4-7: Space Recovery Kit claim (host-level, pre-unlock — recovery
    // runs on a fresh install with no session). The phrase gates the
    // crypto; the canary check gates the vault.
    if req.action.as_str() == "vault.recover_kit" {
        return handle_recover_kit(req, host).await;
    }
    // Legacy Contact view: the kit passphrase is the only credential. The
    // route opens the kit, clones the vault copy with the kit's read-only
    // key, verifies the signed silence window, and attaches a read-only
    // session (allowlist-gated) to the host map.
    if req.action.as_str() == "legacy.contact_view" {
        return handle_legacy_contact_view(req, host).await;
    }
    // Phrase enrollment (host-level, pre-unlock): a fresh clone has no
    // device key and can never unlock, so a per-vault session-token gate
    // was a chicken-and-egg. Same protection class as recover_kit: the
    // C22 rate limiter + the 24-word phrase; core enforces the vault's
    // real policy from settings.enc decrypted with the recovered Root Key.
    if req.action.as_str() == "vault.enroll_with_phrase" {
        return handle_enroll_with_phrase(req, host).await;
    }
    // Custom-remote SSH host-key trust: HOST-level (device-level — during a
    // first clone there is no vault and no session token). The route takes
    // only an attempt id and commits what the daemon itself observed, so a
    // compromised client can never bless a key it chose. Same-UID trust
    // class as vaults.list.
    if req.action.as_str() == "git.git_hostkey_trust" {
        return handle_git_hostkey_trust(req);
    }
    // Custom-remote probe: a test-connection ls-remote before anything is
    // written. Host-level (probe target vaults do not exist yet). Request
    // credentials stay in memory and are never stored.
    if req.action.as_str() == "git.git_probe" {
        return handle_git_probe(req);
    }
    // S2 IS-6 passphrase-guest reveal: host-level and vault-agnostic —
    // a guest has NO vault ("Open a shared file" on first-run). Pure
    // compute: bytes in, an Argon2id derivation over the user-supplied
    // passphrase, fields out. Nothing on disk is touched, no token is
    // minted, and the crypto itself gates the payload (wrong passphrase
    // = GCM failure), so the 0600 same-UID socket is the only gate.
    if req.action.as_str() == "reveals.open_guest" {
        return handle_reveal_open_guest(req);
    }
    // Biometric unlock is a host-level lifecycle op: it mints a session
    // token (via state.unlock internally) and the desktop files that token
    // under the vault slug. It therefore must mirror vault.unlock's
    // contract of returning {slug} in the payload, or the desktop's
    // SessionStore drops the token (handler-level routing has no slug in
    // scope). Resolved here so we know which vault to unlock.
    if req.action.as_str() == "vault.biometric_unlock" {
        return handle_vault_biometric_unlock(req, host).await;
    }
    // Session PIN unlock is a host-level lifecycle op for the same reason as
    // biometric_unlock: it mints a session token and must return {slug} so
    // the desktop can file the token under the right vault.
    if req.action.as_str() == "vault.pin_unlock" {
        return handle_vault_pin_unlock(req, host).await;
    }
    // Phase 4 remote vault clone: host-level, pre-unlock (NOT token-gated).
    if req.action.as_str() == "vault.clone_start" {
        return handle_vault_clone_start(req, host).await;
    }
    if req.action.as_str() == "vault.clone_progress" {
        return handle_vault_clone_progress(req, host).await;
    }
    if req.action.as_str() == "vault.clone_finalize" {
        return handle_vault_clone_finalize(req, host).await;
    }

    // ── Browser bridge (bridge.*) — host-level, vault-agnostic (Decision 10) ──
    // The probe clone carries payloads with master passwords; zeroize it
    // when the route declines instead of dropping plain Strings.
    let mut bridge_probe = req.clone();
    if let Some(resp) = handle_bridge_host_route(&bridge_probe, host).await {
        bridge_probe.payload.zeroize();
        return resp;
    }
    bridge_probe.payload.zeroize();

    // ── Bridge-token detection (Decision 5). Branch BEFORE the per-vault ──
    // session-token gate: if the request carries a valid bridge token, we
    // enforce the bridge allowlist (NOT TOKEN_REQUIRED_ACTIONS) + the
    // vault.update field gate, then snapshot the ACTIVE vault (bridge tokens
    // are slug-agnostic). Otherwise fall through to the existing per-vault path.
    //
    // Fast path: bridge tokens are always 64-char hex. If the
    // request's token is empty or a different shape, skip the registry lock
    // entirely so the common desktop/CLI path never contends on the bridge
    // mutex. verify_token does the same length gate, but avoiding the
    // `.read().await` on the hot path matters more for latency.
    if req.session_token.len() == 64 {
        let pairing_id = host.bridge().read().await.verify_token(&req.session_token);
        if let Some(pairing_id) = pairing_id {
            return route_bridge_request(req, host, pairing_id).await;
        }
        // A bridge-shaped (64-hex) token that no longer matches a live
        // registry entry: the daemon restarted, the pairing was revoked, or
        // the token expired (the live token map is in-memory only). `bridge.*`
        // actions are served EXCLUSIVELY via bridge tokens — the desktop/CLI
        // never call them — and they aren't routed in the normal path below,
        // so letting them fall through would surface a confusing
        // `"Unknown action: bridge.match"` to the user. Reject with the
        // shared sentinel so the NMH can drop its stale cache, re-`reauth`,
        // and retry once. (Non-`bridge.*` actions legitimately use 64-hex
        // session tokens, so they keep falling through unchanged.)
        if req.action.starts_with("bridge.") {
            return err_response(baluard_core::bridge::STALE_TOKEN_ERROR);
        }
    }

    // ── Everything else: resolve target slug + snapshot, then delegate ──
    // Phase 6: target slug resolution priority: req.slug (proto field, M2) →
    // payload JSON `slug` (legacy/inline) → active pointer. req.slug is the
    // primary path now; the payload fallback covers older clients.
    let explicit_slug = if !req.slug.is_empty() {
        Some(req.slug.clone())
    } else {
        extract_slug(&req.payload)
    };
    let snapshot = match host.snapshot_target(explicit_slug.as_deref()).await {
        Ok(pair) => pair,
        Err(SnapshotError::NoActive) => {
            return err_response(
                "No active vault. Open or unlock one first, or pass a 'slug'.".to_string(),
            );
        }
        Err(SnapshotError::SlugNotOpen(slug)) => {
            return err_response(format!(
                "Vault '{slug}' is not open in the daemon. \
                 Run `baluard unlock --vault {slug}` first."
            ));
        }
    };

    // The (slug, Arc<VaultState>) snapshot is now pinned for this request.
    let _slug_for_log = snapshot.0.clone();
    let state: SharedVaultState = snapshot.1;
    route_request(req, &state).await
}

// ── Browser bridge routing ─────────────────────────────────────────────
//
// `handle_bridge_host_route`: the bridge.* routes that are NOT token-gated
//   the normal way (pair_start is desktop-token-gated; pair_complete is
//   approval-gated; reauth is secret-gated; list/revoke are desktop-token-
//   gated). Returns Some(resp) when it handled the action, None otherwise.
//
// `route_bridge_request`: the allowlisted actions a bridge token permits,
//   run AFTER bridge-token verification. Enforces BRIDGE_ALLOWED_ACTIONS +
//   the vault.update field gate (no fido2_credentials / uris) + the
//   per-pairing read-rate cap.

/// Handle the pairing/ceremony host routes. Returns None if `req.action` is
/// not a bridge.* route (caller continues to the per-vault path).
async fn handle_bridge_host_route(
    req: &GatewayRequest,
    host: &SharedVaultHost,
) -> Option<GatewayResponse> {
    use crate::bridge as br;
    match req.action.as_str() {
        // Desktop-initiated pairing ceremony (Decision 4 approve-don't-type).
        // pair_start is desktop-token-gated (the "Add browser extension"
        // button). It creates a pending-approval handle; it does NOT mint
        // any token.
        "bridge.pair_start" => {
            // Require a valid desktop session token: pick the active vault
            // and check its token. This proves the caller is the desktop.
            let slug = host.active_slug().await?;
            let state = host.get(&slug).await?;
            if state
                .verify_session_token(&req.session_token)
                .await
                .is_err()
            {
                return Some(err_response("desktop session token required"));
            }
            let payload: serde_json::Value =
                serde_json::from_str(&req.payload).unwrap_or(serde_json::json!({}));
            let browser_hint = payload["browser"]
                .as_str()
                .unwrap_or("a browser")
                .to_string();
            let (request_id, pair_code) =
                host.bridge().write().await.start_pair(browser_hint.clone());
            Some(ok_resp(
                serde_json::json!({
                    "request_id": request_id,
                    // Audit C13: one-time code. The desktop displays it; the
                    // user types it into the extension popup; pair_complete
                    // verifies it before any waiter registration.
                    "pair_code": pair_code,
                    "browser_hint": browser_hint,
                    "ttl_seconds": br::PENDING_TTL_SECONDS,
                })
                .to_string(),
                None,
            ))
        }

        // G24 §4.7 v2: the desktop polls for a browser unlock request.
        // Peek is idempotent; take consumes it (the desktop acting on the
        // ask). NO per-vault token is demanded - the banner must render on
        // the login screen, where nothing is unlocked, and the payload is
        // one slug plus its age (no secrets, no unlock state beyond what
        // vaults.list already exposes pre-token) - the documented §9.8
        // same-UID trust class. Nothing unlocks without the desktop's own
        // unlock flow, so this only carries the ask, never a credential.
        "bridge.unlock_request" | "bridge.unlock_request_take" => {
            let take = req.action.as_str() == "bridge.unlock_request_take";
            let mut reg = host.bridge().write().await;
            // Expired requests are pruned on peek too, not just on take.
            if let Some(p) = reg.pending_unlock() {
                let age = br::now_secs().saturating_sub(p.created_at);
                if age > br::PENDING_TTL_SECONDS {
                    reg.take_unlock_request();
                }
            }
            let pending = if take {
                reg.take_unlock_request()
            } else {
                reg.pending_unlock().cloned()
            };
            let Some(p) = pending else {
                return Some(ok_resp("{}", None));
            };
            let age = br::now_secs().saturating_sub(p.created_at);
            Some(ok_resp(
                serde_json::json!({ "slug": p.slug, "age_seconds": age }).to_string(),
                None,
            ))
        }

        // Called by the extension/NMH. Registered as a waiter and HELD until
        // the desktop user clicks Approve (which resolves the waiter). Not
        // token-gated (the extension has no token yet). If the desktop
        // approves before the extension calls, the next pair_complete
        // proceeds immediately (fast path).
        "bridge.pair_complete" => {
            let payload: serde_json::Value = serde_json::from_str(&req.payload)
                .map_err(|e| format!("Invalid JSON: {e}"))
                .ok()?;
            let name = payload["name"].as_str().unwrap_or("Browser").to_string();
            let browser = payload["browser"].as_str().unwrap_or("unknown").to_string();
            let code = payload["code"].as_str().unwrap_or("").to_string();

            // Audit C13: verify the one-time pair code BEFORE touching the
            // waiter. A wrong-code caller (same-UID process racing the real
            // extension) fails here and never supersedes the legitimate
            // waiter, so it cannot harvest the minted pairing.
            {
                let mut reg = host.bridge().write().await;
                if let Err(msg) = reg.verify_pair_code(&code) {
                    return Some(err_response(msg.to_string()));
                }
            }

            // Fast path: desktop already approved (pending marked Approved).
            let already_approved = host
                .bridge()
                .read()
                .await
                .pending()
                .map(|p| matches!(p.approval, Some(crate::bridge::PairApproval::Approved)))
                .unwrap_or(false);
            if already_approved {
                let mut reg = host.bridge().write().await;
                return Some(finalize_pair(&mut reg, name, browser).await);
            }

            // Slow path: register a waiter and block until the desktop
            // approves or the TTL expires.
            let rx = host
                .bridge()
                .write()
                .await
                .register_waiter(name.clone(), browser.clone());
            let result = tokio::time::timeout(
                std::time::Duration::from_secs(crate::bridge::PENDING_TTL_SECONDS),
                rx,
            )
            .await;
            match result {
                Ok(Ok(_payload)) => {
                    let mut reg = host.bridge().write().await;
                    Some(finalize_pair(&mut reg, name, browser).await)
                }
                _ => {
                    // Timeout or sender dropped (superseded). Fail closed.
                    Some(err_response("pairing timed out or was superseded"))
                }
            }
        }

        // Desktop "Approve" button consumes the pending flag. Token-gated
        // (desktop only).
        "bridge.pair_approve" => {
            let slug = host.active_slug().await?;
            let state = host.get(&slug).await?;
            if state
                .verify_session_token(&req.session_token)
                .await
                .is_err()
            {
                return Some(err_response("desktop session token required"));
            }
            let expect_id = serde_json::from_str::<serde_json::Value>(&req.payload)
                .ok()
                .and_then(|v| v["request_id"].as_str().map(str::to_string));
            let mut reg = host.bridge().write().await;
            match reg.approve_pending(expect_id.as_deref()) {
                Ok(request_id) => Some(ok_resp(
                    serde_json::json!({
                        "request_id": request_id,
                        "approved": true,
                    })
                    .to_string(),
                    None,
                )),
                Err(msg) => Some(err_response(msg.to_string())),
            }
        }

        // NMH spawn-time re-mint (Decision 3/8). Secret-gated, idempotent.
        "bridge.reauth" => {
            let payload: serde_json::Value = serde_json::from_str(&req.payload)
                .map_err(|e| format!("Invalid JSON: {e}"))
                .ok()?;
            let secret_hex = payload["secret"].as_str()?.to_string();
            let mut reg = host.bridge().write().await;
            match reg.reauth(&secret_hex) {
                br::ReauthOutcome::Ok {
                    token_hex,
                    pairing_id,
                } => Some(ok_resp(
                    serde_json::json!({
                        "pairing_id": pairing_id.to_string(),
                        "token": token_hex,
                    })
                    .to_string(),
                    None,
                )),
                br::ReauthOutcome::NotPaired => Some(err_response("not-paired")),
            }
        }

        // Desktop UI: list paired browsers. Token-gated.
        "bridge.list" => {
            let slug = host.active_slug().await?;
            let state = host.get(&slug).await?;
            if state
                .verify_session_token(&req.session_token)
                .await
                .is_err()
            {
                return Some(err_response("desktop session token required"));
            }
            let pf = baluard_core::bridge::pairing::PairingFile::load().unwrap_or_default();
            Some(ok_resp(
                serde_json::json!({ "pairings": pf.pairings }).to_string(),
                None,
            ))
        }

        // Desktop UI: peek the pending pairing ceremony state so the UI can
        // show "extension connected" the moment pair_complete arrives. Token-
        // gated (desktop only).
        "bridge.pending" => {
            let slug = host.active_slug().await?;
            let state = host.get(&slug).await?;
            if state
                .verify_session_token(&req.session_token)
                .await
                .is_err()
            {
                return Some(err_response("desktop session token required"));
            }
            let reg = host.bridge().read().await;
            Some(ok_resp(
                serde_json::json!({
                    "pending": reg.pending().is_some(),
                    "extension_connected": reg.has_waiter(),
                    "browser_hint": reg.pending().map(|p| p.browser_hint.clone()).unwrap_or_default(),
                })
                .to_string(),
                None,
            ))
        }

        // Desktop UI: revoke a paired browser. Token-gated. Drops the
        // in-memory token AND the pairing-file entry.
        "bridge.revoke" => {
            let slug = host.active_slug().await?;
            let state = host.get(&slug).await?;
            if state
                .verify_session_token(&req.session_token)
                .await
                .is_err()
            {
                return Some(err_response("desktop session token required"));
            }
            let payload: serde_json::Value = serde_json::from_str(&req.payload)
                .map_err(|e| format!("Invalid JSON: {e}"))
                .ok()?;
            let pairing_id = payload["pairing_id"]
                .as_str()
                .map(|s| baluard_core::bridge::PairingId::from(s.to_string()))?;
            let mut reg = host.bridge().write().await;
            match reg.revoke(&pairing_id) {
                Ok(()) => Some(ok_resp(
                    serde_json::json!({ "revoked": pairing_id.to_string() }).to_string(),
                    None,
                )),
                Err(msg) => Some(err_response(msg.to_string())),
            }
        }

        _ => None,
    }
}

/// Route an allowlisted action for a verified bridge token.
///
/// Enforces: BRIDGE_ALLOWED_ACTIONS (Decision 7); vault.update field gate
/// (no fido2_credentials, no uris — Decision 13); per-pairing read-rate cap
/// on vault.get / bridge.match; active vault MUST be unlocked.
async fn route_bridge_request(
    req: GatewayRequest,
    host: &SharedVaultHost,
    pairing_id: baluard_core::bridge::PairingId,
) -> GatewayResponse {
    baluard_runtime::bridge_policy::route_bridge_request(req, host, pairing_id, &DaemonDispatcher)
        .await
}

/// Daemon-side per-vault dispatcher behind the bridge policy: executes
/// through the full socket-path action router, unchanged.
struct DaemonDispatcher;

impl baluard_runtime::bridge_policy::BridgeDispatcher for DaemonDispatcher {
    async fn dispatch(&self, req: GatewayRequest, state: &SharedVaultState) -> GatewayResponse {
        route_request_inner(req, state, false).await
    }
}

async fn verify_vault_token_from_req(
    state: &SharedVaultState,
    slug: &str,
    tokens_map: Option<&serde_json::Map<String, serde_json::Value>>,
    fallback_token: &str,
) -> Result<(), String> {
    let map_token = tokens_map
        .and_then(|m| m.get(slug))
        .and_then(|v| v.as_str());
    // A stale per-slug entry in the client's token cache must not shadow
    // the request's own session token: fall through to it before rejecting.
    if let Some(tok) = map_token
        && state.verify_session_token(tok).await.is_ok()
    {
        return Ok(());
    }
    state.verify_session_token(fallback_token).await
}

/// vault.search: the CLI's executable spec of the fan-out contract. Three
/// forms - default searches the active vault, all=true fans out over every
/// unlocked merge-eligible vault (personal first, plan section 4.11), and
/// vault_slug=<slug> is the CLI's "switch vaults": one explicit vault, an
/// organization Space included, which must merely be unlocked. Each searched
/// vault requires its own session token (`tokens` map or `req.session_token`).
async fn handle_vault_search(req: GatewayRequest, host: &SharedVaultHost) -> GatewayResponse {
    let Ok(v) = serde_json::from_str::<serde_json::Value>(&req.payload) else {
        return err_response("Invalid JSON");
    };
    let query = v["query"].as_str().unwrap_or("").trim().to_string();
    if query.is_empty() {
        return err_response("search query is empty");
    }
    let all = v["all"].as_bool().unwrap_or(false);
    let slug = v["vault_slug"].as_str().unwrap_or("").trim().to_string();
    let tokens_map = v.get("tokens").and_then(|t| t.as_object());

    let tag = |mut meta: serde_json::Value, vault_slug: &str, vault_name: &str| {
        if let Some(o) = meta.as_object_mut() {
            o.insert("vault_slug".into(), serde_json::json!(vault_slug));
            o.insert("vault_name".into(), serde_json::json!(vault_name));
        }
        meta
    };

    if !slug.is_empty() {
        let Some(target) = host.get(&slug).await else {
            return err_response(format!("vault '{slug}' is not open in the daemon"));
        };
        if let Err(e) =
            verify_vault_token_from_req(&target, &slug, tokens_map, &req.session_token).await
        {
            return err_response(e);
        }
        let name = baluard_core::vault::registry::VaultRegistry::load_locked()
            .ok()
            .and_then(|r| r.get(&slug).map(|e| e.display_name.clone()))
            .unwrap_or_else(|| slug.clone());
        return match search_state_meta(&target, &query).await {
            Ok(rows) => ok_resp(
                serde_json::json!({
                    "matches": rows.into_iter().map(|m| tag(m, &slug, &name)).collect::<Vec<_>>()
                })
                .to_string(),
                None,
            ),
            Err(e) => err_response(e),
        };
    }

    let Some(active_slug) = host.active_slug().await else {
        return err_response("No active vault".to_string());
    };
    let Some(active_state) = host.get(&active_slug).await else {
        return err_response("No active vault".to_string());
    };
    if let Err(e) = active_state.verify_session_token(&req.session_token).await {
        return err_response(e);
    }

    if all {
        let rows = merge_fanout_rows(host).await;
        let mut matches: Vec<serde_json::Value> = Vec::new();
        let mut vault_rank: Vec<(bool, String, String)> = Vec::new();
        for row in rows {
            let slug = row.meta["slug"].as_str().unwrap_or_default().to_string();
            let name = row.meta["display_name"]
                .as_str()
                .unwrap_or(&slug)
                .to_string();
            let space = row.meta["space"].as_bool().unwrap_or(false);
            let Some(state) = row.state else {
                continue;
            };
            let authorized = if slug == active_slug {
                true
            } else {
                match tokens_map
                    .and_then(|m| m.get(&slug))
                    .and_then(|x| x.as_str())
                {
                    Some(tok) => state.verify_session_token(tok).await.is_ok(),
                    None => false,
                }
            };
            if !authorized {
                continue;
            }
            vault_rank.push((space, slug.clone(), name.clone()));
            let Ok(mut found) = search_state_meta(&state, &query).await else {
                continue;
            };
            for m in found.drain(..) {
                matches.push(tag(m, &slug, &name));
            }
        }
        // Personal first, then favorite, then the name-hit tier, then
        // name, then slug (plan 4.11). The tier restores the per-vault
        // two-tier order search_state_meta produced; without it the merge
        // would flatten name matches in with username-only matches.
        let ql = query.to_lowercase();
        matches.sort_by_key(|m| {
            let slug = m["vault_slug"].as_str().unwrap_or_default();
            let vr = vault_rank
                .iter()
                .find(|(_, s, _)| s == slug)
                .cloned()
                .unwrap_or((true, slug.to_string(), String::new()));
            let name_hit = m["name"]
                .as_str()
                .map(|n| n.to_lowercase().contains(&ql))
                .unwrap_or(false);
            (
                vr.0,
                !m["favorite"].as_bool().unwrap_or(false),
                !name_hit,
                m["name"].as_str().unwrap_or_default().to_lowercase(),
                slug.to_string(),
            )
        });
        return ok_resp(serde_json::json!({ "matches": matches }).to_string(), None);
    }

    match search_state_meta(&active_state, &query).await {
        Ok(rows) => ok_resp(serde_json::json!({ "matches": rows }).to_string(), None),
        Err(e) => err_response(e),
    }
}

/// Metadata-only match over name + username (no decrypts - CipherMeta
/// carries both). Search rows keep only the fields the CLI prints.
async fn search_state_meta(
    state: &SharedVaultState,
    query: &str,
) -> Result<Vec<serde_json::Value>, String> {
    let metas = state.ciphers().list_cipher_meta().await?;
    let q = query.to_lowercase();
    Ok(
        baluard_runtime::bridge_policy::organize_meta_matches(metas, &q)
            .filter_map(|m| serde_json::to_value(&m).ok())
            .map(|mut meta| {
                if let Some(o) = meta.as_object_mut() {
                    o.retain(|k, _| {
                        ["id", "name", "cipher_type", "favorite", "username"].contains(&k.as_str())
                    });
                }
                meta
            })
            .collect(),
    )
}

/// Finalize a pairing after approval: complete_pair (write pairing file +
/// mint first token), then build the response with the secret + token.
async fn finalize_pair(
    reg: &mut crate::bridge::BridgeRegistry,
    name: String,
    browser: String,
) -> GatewayResponse {
    match reg.complete_pair(name, browser) {
        // Audit C13: the response carries NO secret and NO token. Neither
        // the NMH (reads the pairing file) nor the extension (refreshes via
        // reauth) consumes them, and returning the long-lived secret handed
        // a durable vault-read capability to any process that won the
        // pair_complete race. The token stays in the daemon's live registry.
        Ok((pairing_id, _token_hex)) => ok_resp(
            serde_json::json!({
                "pairing_id": pairing_id.to_string(),
                "paired": true,
            })
            .to_string(),
            None,
        ),
        Err(msg) => err_response(msg.to_string()),
    }
}

/// `vault.unlock` (Phase 6): takes an explicit `slug` (or falls back to
/// active). If the slug is not yet in the host map, looks up its path in
/// the registry, builds a fresh `VaultState`, and inserts it. Then runs
/// KDF + unlock on that state. Returns `{ slug, token, info }`.
async fn handle_vault_unlock(mut req: GatewayRequest, host: &SharedVaultHost) -> GatewayResponse {
    // Payload is the master password (plaintext) OR JSON {"slug":"...", "password":"..."}.
    // Support both: try JSON first, fall back to plain-string for backward compat.
    let (slug, password) = match serde_json::from_str::<UnlockPayload>(&req.payload) {
        // A payload without a password key is a plaintext password that
        // happens to parse as JSON (e.g. {"slug":"x"}); treat it as the
        // password string, not as an empty-password envelope.
        Ok(p) => match p.password {
            Some(pw) => (p.slug, pw),
            None => (None, zeroize::Zeroizing::new(req.payload.clone())),
        },
        Err(_) => (None, zeroize::Zeroizing::new(req.payload.clone())),
    };

    // Resolve the slug: req.slug (proto field, M2) > payload `slug` > active.
    let slug = if !req.slug.is_empty() {
        Some(req.slug.clone())
    } else {
        slug
    };
    let slug = match slug {
        Some(s) if !s.is_empty() => Some(s),
        _ => host.active_slug().await,
    };

    // Look up or atomically create the VaultState for this slug (H1: the
    // get-or-insert runs under ONE write lock so two concurrent unlocks of
    // the same not-yet-mapped slug share a single VaultState + token).
    let (slug, state) = match slug {
        Some(s) => {
            // NEW-2: resolve the vault path from the registry UNCONDITIONALLY
            // (a cheap file read). Previously this was gated on
            // `host.get(&s).is_none()`, which left a race: if get() returned
            // Some but the vault was close()'d before get_or_insert_with, the
            // closure ran with reg_path=None and fabricated a bogus
            // /tmp/baluard-{slug} path — poisoning the map. Resolving
            // unconditionally closes that window; the /tmp fallback is gone.
            let path = match baluard_core::vault::registry::VaultRegistry::load_locked() {
                Ok(reg) => match reg.get(&s) {
                    Some(entry) => entry.path.clone(),
                    None => {
                        req.payload.zeroize();
                        return err_response(format!("Vault '{s}' not found in registry"));
                    }
                },
                Err(e) => {
                    req.payload.zeroize();
                    return err_response(format!("Registry error: {e}"));
                }
            };
            if let Some(msg) = cloned_vault_needs_phrase_enroll(&path) {
                req.payload.zeroize();
                return err_response(msg);
            }
            let state = host
                .get_or_insert_with(&s, move || {
                    // Runs at most once, under the host write lock. `path` is
                    // always the real registry path here (no bogus fallback).
                    Arc::new(VaultState::new(path))
                })
                .await;
            (s, state)
        }
        None => {
            req.payload.zeroize();
            return err_response(
                "No active vault and no 'slug' given. Run `baluard unlock --vault <slug>`."
                    .to_string(),
            );
        }
    };

    // Rate-limit (M4) before KDF.
    let vault_key = state.vault_path.to_string_lossy().into_owned();
    let permit = match crate::rate_limit::global().claim_attempt(&vault_key) {
        crate::rate_limit::ClaimResult::Allowed(p) => p,
        crate::rate_limit::ClaimResult::Backoff(d) => {
            req.payload.zeroize();
            return err_response(format!(
                "Too many failed attempts. Wait {}s before retrying.",
                d.as_secs()
            ));
        }
        crate::rate_limit::ClaimResult::LockedOut(d) => {
            req.payload.zeroize();
            return err_response(format!(
                "Vault locked due to too many failed attempts. Wait {}s.",
                d.as_secs()
            ));
        }
    };

    let result = state.unlock(&password).await;
    req.payload.zeroize();

    match result {
        Ok(()) => {
            permit.commit_success();
            let _ = state.ciphers().purge_old_trash(30).await;
            state.start_cover_timer().await;

            // Phase 6 / T15: log the aggregate mlock footprint now that one
            // more vault is unlocked. Best-effort diagnostic; mlock failure
            // itself stays silent per T6.
            host.log_mlock_budget().await;

            // Make this vault the active focus if there is no active yet.
            // (Switching on every unlock would surprise users mid-flow.)
            if host.active_slug().await.is_none() {
                // Best-effort: ignore errors (slug may already be in map).
                let _ = host.switch(&slug).await;
            }

            let token = state.get_session_token().await;
            let info = match state.info().await {
                Ok(i) => i,
                Err(e) => return err_response(e),
            };
            // Embed slug + token so the caller can file the per-vault token.
            let mut info_val: serde_json::Value = serde_json::from_str(&info).unwrap_or_default();
            info_val["slug"] = serde_json::json!(slug);
            ok_resp(
                serde_json::to_string(&info_val).unwrap_or(info),
                token.as_deref(),
            )
        }
        Err(e) => {
            if baluard_core::error::is_password_failure(&e) {
                permit.commit_failure();
                tokio::time::sleep(std::time::Duration::from_secs(2)).await;
            } else {
                permit.commit_neutral();
            }
            err_response(e.to_string())
        }
    }
}

/// A downloaded (cloned) vault carries no device key: `meta/device-privkey.json`
/// is device-local and never syncs, so `vault.open` and `vault.unlock` cannot
/// unwrap the keywrap until the 24-word recovery phrase enrolls this device.
fn cloned_vault_needs_phrase_enroll(path: &std::path::Path) -> Option<String> {
    if !path.join("meta/device-privkey.json").exists()
        && !path.join("meta/member-unlock.json").exists()
        && path.join("meta/recovery.json").exists()
    {
        Some(
            "This downloaded vault has no device key on this machine. Unlock with your 24-word recovery phrase to enroll it."
                .to_string(),
        )
    } else {
        None
    }
}

/// `vault.open` (Phase 6): ensures the vault is loaded in the host map
/// (locked). Idempotent — no-op if already present. Backward-compat shim
/// for clients that call `vault.open` before `vault.unlock`.
async fn handle_vault_open(req: GatewayRequest, host: &SharedVaultHost) -> GatewayResponse {
    // M2: prefer req.slug (proto field), then payload slug, then active.
    let slug = if !req.slug.is_empty() {
        req.slug.clone()
    } else {
        match extract_slug(&req.payload) {
            Some(s) => s,
            None => match host.active_slug().await {
                Some(s) => s,
                None => {
                    // Fall back to registry active or first alphabetical whose path exists
                    if let Ok(reg) = baluard_core::vault::registry::VaultRegistry::load_locked() {
                        let mut candidates = Vec::new();
                        if let Some(active) = reg.active()
                            && std::path::Path::new(&active.path).exists()
                        {
                            candidates.push(active.slug.clone());
                        }
                        let mut others = Vec::new();
                        for entry in reg.vaults.values() {
                            if Some(&entry.slug) != reg.active().map(|a| &a.slug)
                                && std::path::Path::new(&entry.path).exists()
                            {
                                others.push(entry.slug.clone());
                            }
                        }
                        others.sort();
                        candidates.extend(others);

                        if !candidates.is_empty() {
                            candidates[0].clone()
                        } else {
                            return err_response(
                                "vault.open needs a 'slug' or an active vault to open.".to_string(),
                            );
                        }
                    } else {
                        return err_response(
                            "vault.open needs a 'slug' or an active vault to open.".to_string(),
                        );
                    }
                }
            },
        }
    };

    // Already in map? Heal only if an unopened placeholder (`inner = None`)
    // is present; never call `open()` on an already-open/unlocked vault.
    if let Some(state) = host.get(&slug).await {
        if let Some(msg) = cloned_vault_needs_phrase_enroll(&state.vault_path) {
            return err_response(msg);
        }
        if !state.has_handle().await
            && let Err(e) = state.open().await
        {
            return err_response(e);
        }
        // Make this vault the active focus in the host if there is no active slug set.
        if host.active_slug().await.is_none() {
            let _ = host.switch(&slug).await;
        }
        return match state.info().await {
            Ok(info) => ok_resp(inject_slug(info, &slug), None),
            Err(e) => err_response(e),
        };
    }

    // Not in map: resolve path from registry, then atomic try_insert so a
    // failed open evicts only the entry this call inserted.
    let reg = match baluard_core::vault::registry::VaultRegistry::load_locked() {
        Ok(r) => r,
        Err(e) => return err_response(format!("Registry error: {e}")),
    };
    let Some(entry) = reg.get(&slug) else {
        return err_response(format!("Vault '{slug}' not found in registry"));
    };
    let path = entry.path.clone();
    if let Some(msg) = cloned_vault_needs_phrase_enroll(&path) {
        return err_response(msg);
    }
    let fresh = Arc::new(VaultState::new(path));
    let state = match host.try_insert(slug.clone(), fresh).await {
        Ok(ours) => {
            if let Err(e) = ours.open().await {
                host.close_if_same(&slug, &ours).await;
                return err_response(e);
            }
            ours
        }
        Err(existing) => {
            if !existing.has_handle().await
                && let Err(e) = existing.open().await
            {
                return err_response(e);
            }
            existing
        }
    };

    // Make this vault the active focus in the host if there is no active slug set.
    if host.active_slug().await.is_none() {
        let _ = host.switch(&slug).await;
    }
    match state.info().await {
        Ok(info) => ok_resp(inject_slug(info, &slug), None),
        Err(e) => err_response(e),
    }
}

/// `vault.biometric_unlock` (host-level): resolves the slug from req.slug /
/// payload / active, looks up the already-open `VaultState` (the frontend
/// always calls `vault.open` first), then runs biometric unlock. Returns
/// `{slug, success}` plus the session token so the desktop can file the
/// token under the slug. Mirrors `vault.unlock`'s contract: callers rely
/// on `slug` in the payload to file the per-vault session token.
///
/// Uses `host.get` (NOT `get_or_insert_with`): by the time biometric
/// unlock runs, the vault MUST already be open. Silent fabrication would
/// mask a real bug (frontend skipping `vault.open`).
async fn handle_vault_biometric_unlock(
    req: GatewayRequest,
    host: &SharedVaultHost,
) -> GatewayResponse {
    // Resolve slug: req.slug (proto field, M2) > payload `slug` > active.
    let slug = if !req.slug.is_empty() {
        req.slug.clone()
    } else {
        match extract_slug(&req.payload) {
            Some(s) => s,
            None => match host.active_slug().await {
                Some(s) => s,
                None => {
                    return err_response(
                        "No active vault and no 'slug' given. Run `baluard unlock --vault <slug>`."
                            .to_string(),
                    );
                }
            },
        }
    };

    let Some(state) = host.get(&slug).await else {
        return err_response(format!(
            "Vault '{slug}' is not open in the daemon. Run `baluard unlock --vault {slug}` first."
        ));
    };

    // M4 fix: atomically claim a rate-limit slot before running unlock.
    let vault_key = state.vault_path.to_string_lossy().into_owned();
    let permit = match crate::rate_limit::global().claim_attempt(&vault_key) {
        crate::rate_limit::ClaimResult::Allowed(p) => p,
        crate::rate_limit::ClaimResult::Backoff(d) => {
            return err_response(format!(
                "Too many failed attempts. Wait {}s before retrying.",
                d.as_secs()
            ));
        }
        crate::rate_limit::ClaimResult::LockedOut(d) => {
            return err_response(format!(
                "Vault locked due to too many failed attempts. Wait {}s.",
                d.as_secs()
            ));
        }
    };

    match state.auth().biometric_unlock().await {
        Ok(json) => {
            permit.commit_success();
            // biometric_unlock() calls self.unlock() internally, which
            // generates a new session token. Fetch it.
            state.start_cover_timer().await;
            let token = state.get_session_token().await;
            ok_resp(inject_slug(json, &slug), token.as_deref())
        }
        Err(e) => {
            if e.burns_rate_limit() {
                permit.commit_failure();
            } else {
                permit.commit_neutral();
            }
            err_response(e.to_string())
        }
    }
}

/// `vault.pin_unlock` (host-level): mirrors `vault.biometric_unlock`. Resolves
/// the slug, snapshots the already-open `VaultState`, claims a rate-limit slot,
/// then runs session-PIN unlock. On a wrong PIN the daemon's per-vault PIN
/// counter advances and (at the cap) nukes the KEK escrow, forcing the master
/// password. Returns `{slug, success}` + the freshly-minted session token.
async fn handle_vault_pin_unlock(req: GatewayRequest, host: &SharedVaultHost) -> GatewayResponse {
    // Resolve slug: req.slug (proto field, M2) > payload `slug` > active.
    let slug = if !req.slug.is_empty() {
        req.slug.clone()
    } else {
        match extract_slug(&req.payload) {
            Some(s) => s,
            None => match host.active_slug().await {
                Some(s) => s,
                None => {
                    return err_response(
                        "No active vault and no 'slug' given. Run `baluard unlock --vault <slug>`."
                            .to_string(),
                    );
                }
            },
        }
    };

    let Some(state) = host.get(&slug).await else {
        return err_response(format!(
            "Vault '{slug}' is not open in the daemon. Run `baluard unlock --vault {slug}` first."
        ));
    };

    // Rate-limit slot: a burst of wrong PINs is throttled by the same
    // per-vault limiter as password attempts. The PIN escrow's own counter
    // provides the terminal nuke-at-5 policy on top.
    let vault_key = state.vault_path.to_string_lossy().into_owned();
    let permit = match crate::rate_limit::global().claim_attempt(&vault_key) {
        crate::rate_limit::ClaimResult::Allowed(p) => p,
        crate::rate_limit::ClaimResult::Backoff(d) => {
            return err_response(format!(
                "Too many failed attempts. Wait {}s before retrying.",
                d.as_secs()
            ));
        }
        crate::rate_limit::ClaimResult::LockedOut(d) => {
            return err_response(format!(
                "Vault locked due to too many failed attempts. Wait {}s.",
                d.as_secs()
            ));
        }
    };

    let pin_parsed = serde_json::from_str::<serde_json::Value>(&req.payload)
        .map_err(|e| e.to_string())
        .and_then(|v| {
            v["pin"]
                .as_str()
                .map(str::to_string)
                .ok_or_else(|| "missing pin".to_string())
        });
    let pin = match pin_parsed {
        Ok(p) => p,
        Err(msg) => {
            permit.commit_failure();
            return err_response(msg);
        }
    };
    match state.auth().pin_unlock(&pin).await {
        Ok(json) => {
            permit.commit_success();
            // pin_unlock() mints a session token internally. Fetch it.
            state.start_cover_timer().await;
            let token = state.get_session_token().await;
            ok_resp(inject_slug(json, &slug), token.as_deref())
        }
        Err(e) => {
            if e.burns_rate_limit() {
                permit.commit_failure();
            } else {
                permit.commit_neutral();
            }
            err_response(e.to_string())
        }
    }
}

/// Inject the resolved slug into a JSON response payload. The desktop's
/// `SessionStore` files a returned session token under the slug parsed
/// from the payload (`payload["slug"]`); without it the token is dropped.
/// Used by `vault.open` and `vault.biometric_unlock` to match the
/// `vault.unlock` / `vault.create` contract. Falls back to the original
/// body if it isn't valid JSON.
fn inject_slug(body: String, slug: &str) -> String {
    match serde_json::from_str::<serde_json::Value>(&body) {
        Ok(mut v) => {
            v["slug"] = serde_json::json!(slug);
            serde_json::to_string(&v).unwrap_or(body)
        }
        Err(_) => body,
    }
}

/// `vault.create` (Phase 6): creates a new vault, inserts it into the map,
/// sets it active, and registers it in the registry.
/// S2 IS-5: create a pair Space. Delegates to the standard vault.create
/// pipeline (unlock, registry, session token) after forcing the
/// baluard-space- slug, then writes the space shape flag so the pair
/// policy gates (invite + approval) and the vaults.list space marker
/// engage. Payload: the vault.create fields; `slug` is derived from
/// `name` and any client-sent slug is overridden.
async fn handle_space_create(mut req: GatewayRequest, host: &SharedVaultHost) -> GatewayResponse {
    if req.payload.is_empty() {
        return err_response("Missing space creation JSON in payload");
    }
    let parsed: serde_json::Value = match serde_json::from_str(&req.payload) {
        Ok(v) => v,
        Err(e) => {
            req.payload.zeroize();
            return err_response(format!("Invalid space payload: {e}"));
        }
    };
    let Some(name) = parsed["name"].as_str().map(str::to_string) else {
        req.payload.zeroize();
        return err_response("Missing 'name' in space payload".to_string());
    };
    let slug = baluard_core::vault::space::space_slug(&name);
    let mut payload = parsed;
    payload["slug"] = serde_json::json!(slug);
    let rebuilt = payload.to_string();
    // The rebuilt string carries the master password; wipe the original
    // buffer before the handoff (handle_vault_create zeroizes the new one).
    req.payload.zeroize();
    req.payload = rebuilt;
    let resp = handle_vault_create(req, host).await; // lock held inside
    if resp.success
        && let Ok(val) = serde_json::from_str::<serde_json::Value>(&resp.payload)
        && let Some(created_slug) = val["slug"].as_str()
    {
        let path = baluard_core::paths::vaults_dir().join(created_slug);
        if let Err(e) = baluard_core::vault::space::set_space_flag(&path, true) {
            // The vault exists and is open; a failed flag write
            // degrades it to an ungated vault. Warn loudly, do
            // not strand the user mid-wizard.
            log::warn!("[daemon] space.create: flag write failed for '{created_slug}': {e}");
        }
    }
    resp
}

/// Serializes vault.create ceremonies: two concurrent creates for one
/// slug can both pass the on-disk kdf-params guard, and the loser's
/// cleanup would delete the winner's live vault directory.
static CREATE_LOCK: tokio::sync::Mutex<()> = tokio::sync::Mutex::const_new(());

async fn handle_vault_create(mut req: GatewayRequest, host: &SharedVaultHost) -> GatewayResponse {
    let _create_guard = CREATE_LOCK.lock().await;
    if req.payload.is_empty() {
        return err_response("Missing vault creation JSON in payload");
    }
    // Determine slug from payload (preferred) or marker after creation.
    let slug_hint = extract_slug(&req.payload);
    // The VaultState::create_vault() expects a vault_path to already be set
    // on the state. We need a path. Resolve from slug (registry will create
    // the entry later) or fall back to the data_dir vaults/<slug> layout.
    // Enforce the baluard- prefix: users type "personal", the vault
    // becomes "baluard-personal" (the slug joins a filesystem path below).
    let slug = baluard_core::vault::slug::normalize_slug(&slug_hint.unwrap_or_else(|| {
        // Synthesize a slug from a UUID if none was provided. Caller can
        // rename later via the registry.
        format!("vault-{}", &uuid::Uuid::new_v4().to_string()[..8])
    }));
    // C11: the slug reaches a filesystem path join below — reject anything
    // the slug rules disallow (path traversal, separators, dots) before it
    // can escape vaults_dir(). The synthesized UUID fallback always passes.
    if let Err(e) = baluard_core::vault::slug::validate_slug(&slug) {
        return err_response(format!("Invalid vault slug '{slug}': {e}"));
    }
    let vault_path = baluard_core::paths::vaults_dir().join(&slug);

    let state = Arc::new(VaultState::new(vault_path.clone()));
    let result = state.create_vault(&req.payload).await;
    req.payload.zeroize();
    match result {
        Ok(json) => {
            // M3: atomic try-insert — reject a slug already present in the
            // map instead of silently replacing (which would orphan the
            // existing VaultState + its token). Combined with the disk guard
            // inside create_vault (kdf-params.json exists) and the registry
            // add() below, this closes the "on disk + in map + active but
            // absent from registry" hole.
            if let Err(_existing) = host.try_insert(slug.clone(), state.clone()).await {
                // Clean up the vault we just created on disk so we don't
                // leave a stray directory. Best-effort.
                let _ = std::fs::remove_dir_all(&vault_path);
                return err_response(format!(
                    "A vault '{slug}' is already open in the daemon. \
                     Close it first or pick a different slug."
                ));
            }
            let _ = host.switch(&slug).await;

            // Register in the registry so vaults.list sees it. The marker
            // is written by create_vault; read it back for the vault_id.
            let vault_id =
                match baluard_core::vault::registry::BaluardMarker::read_from_vault(&vault_path) {
                    Ok(Some(m)) => m.vault_id,
                    _ => uuid::Uuid::new_v4(),
                };
            let display_name = serde_json::from_str::<serde_json::Value>(&json)
                .ok()
                .and_then(|v| v["vault_name"].as_str().map(String::from))
                .unwrap_or_else(|| slug.clone());
            let entry = baluard_core::vault::registry::VaultEntry {
                slug: slug.clone(),
                display_name,
                path: vault_path.clone(),
                provider: None,
                remote_url: None,
                last_synced: None,
                last_opened: Some(
                    std::time::SystemTime::now()
                        .duration_since(std::time::UNIX_EPOCH)
                        .unwrap_or_default()
                        .as_secs(),
                ),
                vault_id,
                merge_opt_in: None,
                merge_ceiling_seen: false,
            };
            // M3: surface registry errors instead of swallowing them. A
            // collision here (slug already registered) means the vault was
            // created + inserted + made active, but the registry refused —
            // warn loudly so the user can reconcile.
            match baluard_core::vault::registry::VaultRegistry::load_locked() {
                Ok(mut reg) => {
                    if let Err(e) = reg.add(entry) {
                        log::warn!(
                            "[daemon] vault.create: registry add failed for '{slug}': {e}. \
                             Vault is open in the daemon but not registered."
                        );
                    }
                    let _ = reg.set_active(&slug);
                    if let Err(e) = reg.save_locked() {
                        log::warn!("[daemon] vault.create: registry save failed: {e}");
                    }
                }
                Err(e) => {
                    log::warn!(
                        "[daemon] vault.create: registry load failed: {e}. \
                         Vault is open in the daemon but not registered."
                    );
                }
            }

            // Embed slug + token for the caller.
            let mut val: serde_json::Value = serde_json::from_str(&json).unwrap_or_default();
            val["slug"] = serde_json::json!(slug);
            let body = serde_json::to_string(&val).unwrap_or_else(|_| json.clone());
            ok_resp(body, state.get_session_token().await.as_deref())
        }
        Err(e) => err_response(e),
    }
}

/// Mutable per-job state for a remote vault clone. The clone thread updates
/// `phase`/`error`/`result_*`; `progress` (a separate Arc) is updated by git2's
/// `transfer_progress` callback. Polled by `vault.clone_progress`.
#[cfg(feature = "git-sync")]
#[derive(Clone)]
struct CloneJobState {
    phase: String,
    error: Option<String>,
    result_slug: Option<String>,
    result_path: Option<String>,
}

#[cfg(feature = "git-sync")]
#[derive(Clone)]
struct CloneJob {
    state: Arc<std::sync::Mutex<CloneJobState>>,
    progress: Arc<std::sync::Mutex<baluard_runtime::sync::CloneProgress>>,
    /// C16: when the job started, for stale-job eviction (30-minute TTL).
    started_at: std::time::Instant,
}

/// Bundled parameters for a background clone (avoids the clippy
/// `too_many_arguments` lint and keeps the `spawn_blocking` closure tidy).
#[cfg(feature = "git-sync")]
struct CloneParams {
    state: Arc<std::sync::Mutex<CloneJobState>>,
    progress: Arc<std::sync::Mutex<baluard_runtime::sync::CloneProgress>>,
    clone_url: String,
    target: std::path::PathBuf,
    slug: String,
    display_name: String,
    provider: Option<baluard_core::providers::types::Provider>,
    provider_str: Option<String>,
    /// Request-time custom credentials: the target vault directory does
    /// not exist pre-clone, so the vault-file credential arm cannot see
    /// them. Persisted into the clone after registration.
    #[cfg(feature = "git-sync")]
    creds: Option<baluard_runtime::sync::RemoteCredentials>,
}

#[cfg(feature = "git-sync")]
static CLONE_JOBS: std::sync::LazyLock<
    tokio::sync::Mutex<std::collections::HashMap<uuid::Uuid, CloneJob>>,
> = std::sync::LazyLock::new(|| tokio::sync::Mutex::new(std::collections::HashMap::new()));

/// `vault.clone_start` (Phase 4): kick off a background clone of a remote
/// vault repo. Payload JSON: `{ clone_url, provider, slug, display_name }`.
/// Returns `{ job_id }` immediately; poll with `vault.clone_progress`.
///
/// Pre-unlock route (no vault open), so it lives at host level and is NOT in
/// `TOKEN_REQUIRED_ACTIONS`. The slug comes from `provider.vault_repos`
/// (the `.baluard` marker carries it), avoiding a temp-dir dance.
#[cfg(feature = "git-sync")]
/// §4.8-2: run the joiner's introduction on an already-cloned vault.
/// Payload: `{ slug, code, password, device_name }`. Consumes the invite
/// locally, generates the joiner's device keys + member unlock material
/// (their own password, independent KDF salt) + identity, and returns the
/// intro code the joiner hands back to the admin out-of-band. Host-level:
/// the joiner has no session token (their vault never unlocked yet) and
/// the route reads no decrypted secrets.
async fn handle_join_introduce(
    mut req: GatewayRequest,
    _host: &SharedVaultHost,
) -> GatewayResponse {
    let v: serde_json::Value = match serde_json::from_str(&req.payload) {
        Ok(v) => v,
        Err(e) => {
            req.payload.zeroize();
            return err_response(format!("Invalid join payload: {e}"));
        }
    };
    let Some(slug) = v["slug"].as_str().map(str::to_string) else {
        req.payload.zeroize();
        return err_response("Missing 'slug' in join payload".to_string());
    };
    let Some(code) = v["code"].as_str().map(str::to_string) else {
        req.payload.zeroize();
        return err_response("Missing 'code' in join payload".to_string());
    };
    // The joiner's chosen password: zeroizing local copy (same discipline
    // as the unlock path; the serde Value copy drops without scrubbing,
    // matching vault.unlock's documented behavior).
    let password = v["password"]
        .as_str()
        .map(|p| zeroize::Zeroizing::new(p.to_string()));
    // The joiner's optional self-declared email (advisory: shown to the
    // approving admin, frozen into the member row at approval).
    let email = v["email"].as_str().map(str::to_string);
    let Some(device_name) = v["device_name"].as_str().map(str::to_string) else {
        req.payload.zeroize();
        return err_response("Missing 'device_name' in join payload".to_string());
    };
    if device_name.contains(['\n', '\r']) {
        req.payload.zeroize();
        return err_response("device name must not contain newlines".to_string());
    }
    let Some(path) = registry_vault_path(&slug) else {
        req.payload.zeroize();
        return err_response(format!("Unknown vault: {slug}"));
    };
    let result = match password {
        Some(password) => baluard_core::vault::members::create_introduction_with_email(
            &path,
            &code,
            &password,
            &device_name,
            email.as_deref(),
        )
        .map(|intro_code| serde_json::json!({ "intro_code": intro_code }).to_string())
        .map_err(|e| e.to_string()),
        None => Err("Missing 'password' in join payload".to_string()),
    };
    req.payload.zeroize();
    match result {
        Ok(payload) => ok_resp(payload, None),
        Err(e) => err_response(e),
    }
}

/// Phrase enrollment (host-level, pre-unlock). Resolves the target vault
/// from the request slug, falling back to the ACTIVE vault (the CLI posts
/// only the phrase). The C22 rate limiter keys on the vault path — same
/// budget as unlock attempts; the phrase is zeroized on every exit.
/// `git.git_hostkey_trust`: bless a daemon-observed SSH host key. Consumes
/// the pending observation (one trust per handshake) and appends the
/// known_hosts line. Never accepts key material from the client.
fn handle_git_hostkey_trust(req: GatewayRequest) -> GatewayResponse {
    let attempt_id = serde_json::from_str::<serde_json::Value>(&req.payload)
        .ok()
        .and_then(|v| {
            v.get("attempt_id")
                .and_then(|a| a.as_str())
                .map(String::from)
        });
    let Some(attempt_id) = attempt_id else {
        return err_response("Missing 'attempt_id' in payload".to_string());
    };
    match baluard_runtime::sync::trust_host_key(&attempt_id) {
        Ok(trusted) => ok_resp(
            serde_json::json!({
                "trusted": true,
                "host": trusted.host,
                "port": trusted.port,
                "key_type": trusted.key_type,
                "fingerprint": trusted.fingerprint,
            })
            .to_string(),
            None,
        ),
        Err(e) => err_response(e.to_string()),
    }
}

/// `git.git_probe`: test a custom remote URL with optional credentials.
/// Runs a ls-remote against the remote's HEAD and returns a structured
/// result the UI can map to plain language. Never writes anything.
#[cfg(feature = "git-sync")]
fn handle_git_probe(mut req: GatewayRequest) -> GatewayResponse {
    let v: serde_json::Value = match serde_json::from_str(&req.payload) {
        Ok(v) => v,
        Err(e) => {
            req.payload.zeroize();
            return err_response(format!("Invalid payload: {e}"));
        }
    };
    let Some(url) = v["url"].as_str().map(str::to_string) else {
        req.payload.zeroize();
        return err_response("Missing 'url' in payload".to_string());
    };
    let creds = parse_remote_credentials(v.get("credentials"), None);
    let outcome = baluard_runtime::sync::probe_remote(&url, creds.as_ref());

    // The probe payload can carry tokens, passphrases and base64 keys:
    // scrub it however the probe ends.
    req.payload.zeroize();

    match outcome {
        Ok(baluard_runtime::sync::ProbeOutcome::Reachable) => {
            ok_resp(serde_json::json!({ "ok": true }).to_string(), None)
        }
        Ok(baluard_runtime::sync::ProbeOutcome::Failed { kind, detail }) => ok_resp(
            serde_json::json!({ "ok": false, "kind": kind, "detail": detail }).to_string(),
            None,
        ),
        Err(baluard_runtime::sync::BaluardError::Sync(
            baluard_runtime::sync::SyncError::Busy,
        )) => err_response("too many pending connection tests; try again in a moment".to_string()),
        Err(baluard_runtime::sync::BaluardError::Sync(
            baluard_runtime::sync::SyncError::TimedOut,
        )) => err_response(
            "the server did not answer within 20 seconds; check the address".to_string(),
        ),
        Err(e) => err_response(e.to_string()),
    }
}

#[cfg(feature = "git-sync")]
fn parse_remote_credentials(
    val: Option<&serde_json::Value>,
    port_hint: Option<u16>,
) -> Option<baluard_runtime::sync::RemoteCredentials> {
    let c = val?;
    if c.is_null() {
        return None;
    }
    let token = c["token"].as_str().unwrap_or("");
    let username = c["username"].as_str().unwrap_or("");
    let passphrase = c["ssh_passphrase"].as_str().unwrap_or("");
    let key_b64 = c["ssh_key_b64"].as_str().unwrap_or("");
    if token.is_empty() && username.is_empty() && passphrase.is_empty() && key_b64.is_empty() {
        return None;
    }
    Some(baluard_runtime::sync::RemoteCredentials {
        token: (!token.is_empty()).then(|| token.to_string()),
        username: (!username.is_empty()).then(|| username.to_string()),
        ssh_key_b64: (!key_b64.is_empty()).then(|| key_b64.to_string()),
        ssh_passphrase: (!passphrase.is_empty()).then(|| passphrase.to_string()),
        port_hint,
    })
}

#[cfg(not(feature = "git-sync"))]
fn handle_git_probe(_req: GatewayRequest) -> GatewayResponse {
    err_response("git-sync feature not enabled".to_string())
}

async fn handle_enroll_with_phrase(
    mut req: GatewayRequest,
    host: &SharedVaultHost,
) -> GatewayResponse {
    let payload: CloneFinalizePayload = match serde_json::from_str(&req.payload) {
        Ok(p) => p,
        Err(e) => return err_response(format!("Invalid JSON: {e}")),
    };
    // PR-5: Zeroizing owns both secrets, so the wipe happens on scope exit
    // (BL0010) and no serde_json::Value tree retains plaintext copies.
    use zeroize::Zeroize;
    let phrase = match payload.phrase {
        Some(p) => p,
        None => return err_response("missing phrase".to_string()),
    };
    // The seal-at-birth contract: the password seals the fresh device key
    // during enrollment (and is canary-proven before any write). A caller
    // that cannot collect it has no sealed-enroll path.
    let master_password = match payload.master_password {
        Some(p) => p,
        None => return err_response("missing master_password".to_string()),
    };
    // The payload still carries the phrase; scrub it now that the owned
    // copy exists (host-level routes bypass route_request's blanket
    // payload zeroize). The slug is extracted BEFORE the scrub.
    let target_slug = if req.slug.is_empty() {
        match extract_slug(&req.payload) {
            Some(s) => s,
            None => match host.active_slug().await {
                Some(s) => s,
                // Clone finalize runs off-host and only flips the registry
                // active pointer, so the registry is the only trail to a
                // just-cloned vault.
                None => match baluard_core::vault::registry::VaultRegistry::load_locked() {
                    Ok(reg) => match reg.active() {
                        Some(entry) if std::path::Path::new(&entry.path).exists() => {
                            entry.slug.clone()
                        }
                        _ => {
                            return err_response("No active vault".to_string());
                        }
                    },
                    Err(_) => {
                        return err_response("No active vault".to_string());
                    }
                },
            },
        }
    } else {
        req.slug.clone()
    };
    req.payload.zeroize();
    // A fresh clone never enters the host map, and enrollment is the only
    // way to mint a device key for it: resolve from the registry without
    // opening first, because VaultHandle::open requires a device keywrap
    // that does not exist until enrollment writes it.
    let (state, inserted_fresh) = match host.get(&target_slug).await {
        Some(state) => (state, false),
        None => {
            let reg = match baluard_core::vault::registry::VaultRegistry::load_locked() {
                Ok(r) => r,
                Err(e) => {
                    return err_response(format!("Registry error: {e}"));
                }
            };
            let Some(entry) = reg.get(&target_slug) else {
                return err_response(format!("vault '{target_slug}' not found in registry"));
            };
            let fresh = Arc::new(VaultState::new(entry.path.clone()));
            match host.try_insert(target_slug.clone(), fresh).await {
                Ok(ours) => (ours, true),
                Err(existing) => (existing, false),
            }
        }
    };
    let vault_key = state.vault_path.to_string_lossy().into_owned();
    let permit = match crate::rate_limit::global().claim_attempt(&vault_key) {
        crate::rate_limit::ClaimResult::Allowed(p) => p,
        crate::rate_limit::ClaimResult::Backoff(d) => {
            if inserted_fresh {
                host.close_if_same(&target_slug, &state).await;
            }
            return err_response(format!(
                "Too many failed attempts. Wait {}s before retrying.",
                d.as_secs()
            ));
        }
        crate::rate_limit::ClaimResult::LockedOut(d) => {
            if inserted_fresh {
                host.close_if_same(&target_slug, &state).await;
            }
            return err_response(format!(
                "Vault locked due to too many failed attempts. Wait {}s.",
                d.as_secs()
            ));
        }
    };
    let result = state
        .devices().enroll_with_recovery_phrase(&phrase, &master_password)
        .await;
    match result {
        Ok(json) => {
            permit.commit_success();
            if !state.has_handle().await
                && let Err(e) = state.open().await
            {
                log::warn!("post-enroll open failed for {target_slug}: {e}");
            }
            ok_resp(json, None)
        }
        Err(e) => {
            permit.commit_failure();
            if inserted_fresh {
                host.close_if_same(&target_slug, &state).await;
            }
            err_response(e)
        }
    }
}

/// S4-7: recover a lost admin device with the Space Recovery Kit
/// (host-level, pre-unlock). The payload's phrase is the only gate the
/// moment needs: it unwraps the Root Key, the canary verifies the
/// vault, and the fresh device binds to the live Owner member row.
/// Returns the new device id; the caller then unlocks with the master
/// password through the normal path.
/// What a contact's kit-view session may do: browse and read. Writes,
/// sharing, settings, and sync never pass.
const CONTACT_VIEW_ALLOWED: &[&str] = &[
    "vault.info",
    "vault.list",
    "vault.list_full",
    "vault.get",
    "cipher.totp_code",
    "vault.get_settings",
    // Read-only extras the plan promises the contact: taking an
    // encrypted/plain export home and opening entry attachments.
    "vault.export",
    "vault.attach_download",
    "vault.lock",
    "vaults.lock_all",
];

async fn handle_legacy_contact_view(
    mut req: GatewayRequest,
    host: &SharedVaultHost,
) -> GatewayResponse {
    let v: serde_json::Value = match serde_json::from_str(&req.payload) {
        Ok(v) => v,
        Err(e) => {
            req.payload.zeroize();
            return err_response(format!("Invalid payload: {e}"));
        }
    };
    let letter = v["letter"].as_str().map(str::to_string).unwrap_or_default();
    let passphrase = v["passphrase"]
        .as_str()
        .map(|p| zeroize::Zeroizing::new(p.to_string()));
    req.payload.zeroize();
    let Some(passphrase) = passphrase else {
        return err_response("Missing 'passphrase' in payload".to_string());
    };
    if letter.is_empty() {
        return err_response("Missing 'letter' in payload".to_string());
    }

    let opened = match baluard_runtime::legacy::open_contact_view(&letter, &passphrase).await {
        Ok(o) => o,
        Err(e) => return err_response(e.to_string()),
    };

    let kit_prefix: String = opened.kit_id.chars().take(8).collect();
    let slug = baluard_core::vault::slug::normalize_slug(&format!("legacy-view-{kit_prefix}"));
    let target = opened.handle.path.clone();
    let vault_name = opened.vault_name.clone();
    let owner_note = opened.owner_note.clone();
    let silence_days = opened.silence_days;
    let window_days = opened.window_days;

    let state = std::sync::Arc::new(baluard_runtime::VaultState::with_contact_view(target, true));
    state.spaces().contact_attach(opened.handle).await;
    host.insert(slug.clone(), state.clone()).await;
    // Every unlock path flips the daemon's active pointer to the new
    // vault; the contact view is the only vault a contact machine has.
    let _ = host.switch(&slug).await;
    let token = state.get_session_token().await.unwrap_or_default();

    // The token rides the response header too, so the desktop's session
    // store files it under the slug the same way vault.unlock does.
    ok_resp(
        serde_json::json!({
            "slug": slug,
            "token": token,
            "vault_name": vault_name,
            "owner_note": owner_note,
            "silence_days": silence_days,
            "window_days": window_days,
        })
        .to_string(),
        Some(&token),
    )
}

async fn handle_recover_kit(mut req: GatewayRequest, host: &SharedVaultHost) -> GatewayResponse {
    let v: serde_json::Value = match serde_json::from_str(&req.payload) {
        Ok(v) => v,
        Err(e) => {
            req.payload.zeroize();
            return err_response(format!("Invalid recovery payload: {e}"));
        }
    };
    let Some(slug) = v["slug"].as_str().map(str::to_string) else {
        req.payload.zeroize();
        return err_response("Missing 'slug' in recovery payload".to_string());
    };
    let Some(phrase) = v["phrase"]
        .as_str()
        .map(|p| zeroize::Zeroizing::new(p.to_string()))
    else {
        req.payload.zeroize();
        return err_response("Missing 'phrase' in recovery payload".to_string());
    };
    // Same zeroizing discipline as the unlock path: the serde Value copy
    // drops without scrubbing, matching vault.unlock's documented behavior.
    let password = v["password"]
        .as_str()
        .map(|p| zeroize::Zeroizing::new(p.to_string()));
    let Some(device_name) = v["device_name"].as_str().map(str::to_string) else {
        req.payload.zeroize();
        return err_response("Missing 'device_name' in recovery payload".to_string());
    };
    if device_name.contains(['\n', '\r']) {
        req.payload.zeroize();
        return err_response("device name must not contain newlines".to_string());
    }
    let Some(path) = registry_vault_path(&slug) else {
        req.payload.zeroize();
        return err_response(format!("Unknown vault: {slug}"));
    };
    // Same protection class as enroll_with_phrase (M4): the limiter
    // keyed on the vault path; the 24-word entropy stays the real
    // defense since the kit rides the public git repo.
    let vault_key = path.to_string_lossy().into_owned();
    let permit = match crate::rate_limit::global().claim_attempt(&vault_key) {
        crate::rate_limit::ClaimResult::Allowed(p) => p,
        crate::rate_limit::ClaimResult::Backoff(d) => {
            req.payload.zeroize();
            return err_response(format!(
                "Too many failed attempts. Wait {}s before retrying.",
                d.as_secs()
            ));
        }
        crate::rate_limit::ClaimResult::LockedOut(d) => {
            req.payload.zeroize();
            return err_response(format!(
                "Vault locked due to too many failed attempts. Wait {}s.",
                d.as_secs()
            ));
        }
    };
    // Evict any live handle before rewriting meta files (review S7):
    // an open session or autosync loop would race the swap and keep
    // stale device keys in memory. The next unlock reloads from disk.
    host.close(&slug).await;
    let result = match password {
        Some(password) => baluard_core::vault::space_access::SpaceAccessView::recover_device_with_kit(
            &path,
            &phrase,
            &password,
            &device_name,
        )
        .map(|device_id| serde_json::json!({ "device_id": device_id.to_string() }).to_string())
        .map_err(|e| e.to_string()),
        None => Err("Missing 'password' in recovery payload".to_string()),
    };
    req.payload.zeroize();
    match result {
        Ok(payload) => {
            permit.commit_success();
            ok_resp(payload, None)
        }
        Err(e) => err_response(e),
    }
}
fn handle_reveal_open_guest(req: GatewayRequest) -> GatewayResponse {
    let parsed: serde_json::Value = match serde_json::from_str(&req.payload) {
        Ok(v) => v,
        Err(_) => serde_json::json!({}),
    };
    let Some(reveal_b64) = parsed["reveal"].as_str() else {
        return err_response("Missing reveal in payload");
    };
    let Some(passphrase) = parsed["passphrase"].as_str() else {
        return err_response("Missing passphrase in payload");
    };
    if reveal_b64.len() > baluard_core::vault::reveals::MAX_REVEAL_FILE_BYTES * 2 {
        return err_response("That file is too large to be a shared item.");
    }
    use base64::Engine as _;
    let bytes = match base64::engine::general_purpose::STANDARD.decode(reveal_b64.trim()) {
        Ok(b) => b,
        Err(_) => return err_response("Not a valid shared file."),
    };
    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs();
    match baluard_core::vault::reveals::open_guest_reveal(&bytes, passphrase, now) {
        Ok(opened) => match serde_json::to_string(&opened) {
            Ok(json) => ok_resp(json, Some(req.session_token.as_str())),
            Err(e) => err_response(format!("{e}")),
        },
        Err(e) => err_response(format!("{e}")),
    }
}

/// §4.8-2: poll the join flow state. Payload: `{ slug }`. Pulls the
/// remote (tolerant: offline leaves the previous status) so the admin's
/// approval artifacts arrive, then reports `{ introduced, approved }`
/// from pure filesystem checks (member unlock material + keywrap
/// presence). Host-level, same trust level as the clone progress route.
async fn handle_join_poll(req: GatewayRequest, host: &SharedVaultHost) -> GatewayResponse {
    let v: serde_json::Value = match serde_json::from_str(&req.payload) {
        Ok(v) => v,
        Err(e) => return err_response(format!("Invalid join payload: {e}")),
    };
    let Some(slug) = v["slug"].as_str().map(str::to_string) else {
        return err_response("Missing 'slug' in join payload".to_string());
    };
    let Some(path) = registry_vault_path(&slug) else {
        return err_response(format!("Unknown vault: {slug}"));
    };

    // Status FIRST: pulls only happen in the introduced-but-not-approved
    // window — the only state a joiner's vault can be in. An unlocked
    // vault is owned by autosync's cycle lock and is never a joiner
    // target; touching its repo from an unsynchronized engine would race
    // the C3 mutex.
    let (introduced, approved) = baluard_core::vault::members::join_status(&path);
    if !introduced || approved {
        let payload = serde_json::json!({ "introduced": introduced, "approved": approved });
        return ok_resp(payload.to_string(), None);
    }
    if let Some(state) = host.get(&slug).await
        && state.is_unlocked().await
    {
        let payload = serde_json::json!({ "introduced": introduced, "approved": approved });
        return ok_resp(payload.to_string(), None);
    }

    let outcome = baluard_runtime::sync::join_poll(&path);
    let payload = serde_json::json!({ "introduced": outcome.introduced, "approved": outcome.approved });
    ok_resp(payload.to_string(), None)
}

/// Resolve a slug to its on-disk vault path via the local registry
/// (works for never-unlocked joiner clones that were not opened into
/// the host map).
fn registry_vault_path(slug: &str) -> Option<std::path::PathBuf> {
    let slug = baluard_core::vault::slug::normalize_slug(slug);
    let reg = baluard_core::vault::registry::VaultRegistry::load_locked().ok()?;
    let entry = reg.get(&slug)?;
    let path = entry.path.clone();
    if path.exists() { Some(path) } else { None }
}

/// Frontend contract: desktop/src/lib/cloneFlow.js parseCloneClash matches
/// these substrings to turn the refusal into the clash dialog. Changing the
/// wording without updating the matcher silently degrades to a raw error.
const CLONE_REFUSAL_DIR_EXISTS: &str = "Target directory already exists";
const CLONE_REFUSAL_ALREADY_REGISTERED: &str = "is already registered";

async fn handle_vault_clone_start(req: GatewayRequest, _host: &SharedVaultHost) -> GatewayResponse {
    if req.payload.is_empty() {
        return err_response("Missing clone JSON in payload".to_string());
    }
    let v: serde_json::Value = match serde_json::from_str(&req.payload) {
        Ok(v) => v,
        Err(e) => return err_response(format!("Invalid clone JSON: {e}")),
    };
    let Some(clone_url) = v["clone_url"].as_str().map(str::to_string) else {
        return err_response("Missing 'clone_url' in clone payload".to_string());
    };
    let clone_url_port = baluard_core::sync::credentials::port_of(&clone_url);
    let Some(slug) = v["slug"].as_str().map(str::to_string) else {
        return err_response("Missing 'slug' in clone payload".to_string());
    };
    let slug = baluard_core::vault::slug::normalize_slug(&slug);
    let display_name = v["display_name"]
        .as_str()
        .map(str::to_string)
        .unwrap_or_else(|| slug.clone());
    // Provider is optional: clone-url callers cloning a plain git URL may
    // have none. Credential fallbacks then cover ssh-agent / any connected
    // provider token / BALUARD_GIT_TOKEN; private HTTPS repos with no
    // credential source fail closed inside the engine.
    let provider_str = v["provider"].as_str().unwrap_or("");
    let provider: Option<baluard_core::providers::types::Provider> = match provider_str {
        "" => None,
        "github" => Some(baluard_core::providers::types::Provider::GitHub),
        "gitlab" => Some(baluard_core::providers::types::Provider::GitLab),
        "codeberg" => Some(baluard_core::providers::types::Provider::Codeberg),
        // Custom and folder remotes clone a plain/file:// URL with no provider object.
        "custom" | "folder" => None,
        other => return err_response(format!("Unknown provider: {other}")),
    };
    let provider_str_owned: Option<String> = if provider_str.is_empty() {
        None
    } else {
        Some(provider_str.to_string())
    };

    #[cfg(feature = "git-sync")]
    let creds = parse_remote_credentials(v.get("credentials"), Some(clone_url_port));

    // C11: same gate as vault.create — the slug joins a filesystem path.
    if let Err(e) = baluard_core::vault::slug::validate_slug(&slug) {
        return err_response(format!("Invalid vault slug '{slug}': {e}"));
    }
    // Registered wins over folder-exists: a vault registered into the
    // default vaults dir satisfies both checks, and the registered refusal
    // is the honest one — the clone wizard routes it to the open-existing /
    // wipe dialog instead of offering to discard a tracked vault. An
    // unreadable registry refuses the clone: finalize must register into
    // that registry, so proceeding would be a doomed operation.
    match baluard_core::vault::registry::VaultRegistry::load_locked() {
        Ok(reg) => {
            if reg.exists(&slug) {
                return err_response(format!(
                    "A vault '{slug}' {CLONE_REFUSAL_ALREADY_REGISTERED}. Remove it first."
                ));
            }
        }
        Err(e) => {
            return err_response(format!(
                "Cannot read the vault registry, so the clone cannot start safely. Try again: {e}"
            ));
        }
    }
    let target = baluard_core::paths::vaults_dir().join(&slug);
    if target.exists() {
        return err_response(format!(
            "{CLONE_REFUSAL_DIR_EXISTS}: {}. Pick a different slug or remove it.",
            target.display()
        ));
    }

    // Ensure the provider token is fresh before the clone thread reads it
    // from the keyring (mirrors sync.push's refresh-before-op).
    refresh_connected_tokens_if_needed().await;

    let job_id = uuid::Uuid::new_v4();
    let state = Arc::new(std::sync::Mutex::new(CloneJobState {
        phase: "cloning".to_string(),
        error: None,
        result_slug: None,
        result_path: None,
    }));
    let progress = Arc::new(std::sync::Mutex::new(
        baluard_runtime::sync::CloneProgress::default(),
    ));
    {
        let mut jobs = CLONE_JOBS.lock().await;
        // C16: bound concurrent jobs. First evict entries older than 30
        // minutes (wedged clones and finished-but-unpolled jobs), then
        // refuse the 5th concurrent job so the map cannot grow unbounded.
        const MAX_CONCURRENT_CLONES: usize = 4;
        const CLONE_JOB_TTL: std::time::Duration = std::time::Duration::from_secs(30 * 60);
        jobs.retain(|_, job| job.started_at.elapsed() < CLONE_JOB_TTL);
        if jobs.len() >= MAX_CONCURRENT_CLONES {
            return err_response(format!(
                "Too many concurrent clone jobs ({MAX_CONCURRENT_CLONES}). \
                 Poll or finalize an existing job first."
            ));
        }
        jobs.insert(
            job_id,
            CloneJob {
                state: state.clone(),
                progress: progress.clone(),
                started_at: std::time::Instant::now(),
            },
        );
    }

    let state_arc = state.clone();
    let panic_target = target.clone();
    tokio::task::spawn_blocking(move || {
        // A panicked worker would otherwise leave the job in "cloning"
        // until the TTL evicts it; contain the panic and mark it failed.
        let outcome = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            run_clone_to_completion(CloneParams {
                state: state_arc.clone(),
                progress,
                clone_url,
                target,
                slug,
                display_name,
                provider,
                provider_str: provider_str_owned,
                creds,
            })
        }));
        if outcome.is_err() {
            // The panic may have poisoned the state lock mid-write; the
            // marker must land anyway, so recover the guard. A panic after
            // the success write would poison a done job - leave its
            // registered directory alone in that case.
            let mut s = state_arc
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            if s.phase != "done" {
                let _ = std::fs::remove_dir_all(&panic_target);
                s.phase = "failed".to_string();
                s.error = Some("clone worker panicked; the partial clone was removed".to_string());
            }
        }
    });

    ok_resp(
        serde_json::json!({ "job_id": job_id.to_string() }).to_string(),
        None,
    )
}

/// Blocking worker: clone -> verify `.baluard` marker -> register in the
/// registry -> mark the job done. On any failure, cleans up the partial
/// clone directory (orphan prevention) and records the error.
#[cfg(feature = "git-sync")]
fn run_clone_to_completion(params: CloneParams) {
    let CloneParams {
        state,
        progress,
        clone_url,
        target,
        slug,
        display_name,
        provider,
        provider_str,
        creds,
    } = params;
    let result = baluard_runtime::sync::clone_cancelable(
        &baluard_runtime::sync::CloneRequest {
            url: &clone_url,
            target: &target,
            provider,
            credentials: creds.as_ref(),
        },
        Some(progress.clone()),
        None,
    );
    match result {
        Ok(outcome) => {
            {
                let mut s = state.lock().unwrap();
                s.phase = "registering".to_string();
            }
            let vault_id = outcome.vault_id;
            let now = std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap_or_default()
                .as_secs();
            let entry = baluard_core::vault::registry::VaultEntry {
                slug: slug.clone(),
                display_name: display_name.clone(),
                path: target.clone(),
                provider: provider_str.clone(),
                remote_url: Some(clone_url.clone()),
                last_synced: Some(now),
                last_opened: Some(now),
                vault_id,
                merge_opt_in: None,
                merge_ceiling_seen: false,
            };
            let reg_err: Option<String> =
                match baluard_core::vault::registry::VaultRegistry::load_locked() {
                    Ok(mut reg) => match reg.add(entry) {
                        Ok(()) => match reg.set_active(&slug) {
                            Ok(()) => reg
                                .save_locked()
                                .err()
                                .map(|e| format!("registry save: {e}")),
                            Err(e) => Some(format!("registry set_active: {e}")),
                        },
                        Err(e) => Some(format!("registry add: {e}")),
                    },
                    Err(e) => Some(format!("registry load: {e}")),
                };
            if let Some(msg) = reg_err {
                let _ = std::fs::remove_dir_all(&target);
                let mut s = state.lock().unwrap();
                s.phase = "failed".to_string();
                s.error = Some(format!("Registration failed: {msg}"));
                return;
            }
            // Persist the request-time credentials into the clone so the
            // next sync authenticates the same way. A failure surfaces in
            // the job error: a clone that cannot re-authenticate on the
            // next sync is not a finished join.
            if let Some(cfg) = creds.as_ref()
                && let Err(persist_err) =
                    baluard_runtime::sync::persist_credentials(&target, &clone_url, cfg)
            {
                // A clone that cannot re-authenticate is not a finished
                // join: roll back the directory and the registry entry
                // written just above, mirroring the registration-failure
                // path.
                let _ = std::fs::remove_dir_all(&target);
                if let Ok(mut reg) = baluard_core::vault::registry::VaultRegistry::load_locked() {
                    let _ = reg.remove(&slug);
                    let _ = reg.save_locked();
                }
                let mut s = state.lock().unwrap();
                s.phase = "failed".to_string();
                s.error = Some(format!(
                    "Cloned, but storing the credentials failed: {persist_err}. \
The clone was removed; set up the credentials again and retry."
                ));
                return;
            }
            let mut s = state.lock().unwrap();
            s.phase = "done".to_string();
            s.result_slug = Some(slug.clone());
            s.result_path = Some(target.to_string_lossy().to_string());
        }
        Err(e) => {
            // Orphan prevention: remove any partial clone left on disk.
            let _ = std::fs::remove_dir_all(&target);
            let mut s = state.lock().unwrap();
            s.phase = "failed".to_string();
            s.error = Some(baluard_core::sync::credentials::format_sync_error(&e));
        }
    }
}

#[cfg(feature = "git-sync")]
fn parse_job_id(payload: &str) -> Result<uuid::Uuid, GatewayResponse> {
    let v: serde_json::Value =
        serde_json::from_str(payload).map_err(|e| err_response(format!("Invalid payload: {e}")))?;
    let id_str = v["job_id"]
        .as_str()
        .ok_or_else(|| err_response("Missing 'job_id' in payload".to_string()))?;
    uuid::Uuid::parse_str(id_str).map_err(|e| err_response(format!("Invalid job_id: {e}")))
}

/// `vault.clone_progress`: poll a clone job. Returns phase/objects/bytes/pct.
#[cfg(feature = "git-sync")]
async fn handle_vault_clone_progress(
    req: GatewayRequest,
    _host: &SharedVaultHost,
) -> GatewayResponse {
    let job_id = match parse_job_id(&req.payload) {
        Ok(id) => id,
        Err(resp) => return resp,
    };
    let job_arc = {
        let jobs = CLONE_JOBS.lock().await;
        match jobs.get(&job_id).cloned() {
            Some(j) => j,
            None => return err_response(format!("Unknown clone job: {job_id}")),
        }
    };
    let s = job_arc
        .state
        .lock()
        .unwrap_or_else(|e| e.into_inner())
        .clone();
    let p = job_arc.progress.lock().unwrap_or_else(|e| e.into_inner());
    let pct = if p.total_objects > 0 {
        (p.objects_received as u64 * 100 / p.total_objects as u64) as u32
    } else {
        0
    };
    ok_resp(
        serde_json::json!({
            "phase": s.phase,
            "objects_received": p.objects_received,
            "total_objects": p.total_objects,
            "bytes_received": p.bytes_received,
            "pct": pct,
            "error": s.error,
            "done": s.phase == "done",
        })
        .to_string(),
        None,
    )
}

/// `vault.clone_finalize`: consume a finished job, return `{ slug, path }`,
/// remove it from the job map. The caller then runs `vault.unlock <slug>`
/// (which resolves the path from the registry and inserts into the host map).
#[cfg(feature = "git-sync")]
async fn handle_vault_clone_finalize(
    req: GatewayRequest,
    _host: &SharedVaultHost,
) -> GatewayResponse {
    let job_id = match parse_job_id(&req.payload) {
        Ok(id) => id,
        Err(resp) => return resp,
    };
    let job_arc = {
        let mut jobs = CLONE_JOBS.lock().await;
        match jobs.remove(&job_id) {
            Some(j) => j,
            None => return err_response(format!("Unknown clone job: {job_id}")),
        }
    };
    let s = job_arc
        .state
        .lock()
        .unwrap_or_else(|e| e.into_inner())
        .clone();
    match s.phase.as_str() {
        "done" => {
            let p = job_arc.progress.lock().unwrap_or_else(|e| e.into_inner());
            ok_resp(
                serde_json::json!({
                    "slug": s.result_slug,
                    "path": s.result_path,
                    "objects": p.objects_received,
                    "bytes": p.bytes_received,
                })
                .to_string(),
                None,
            )
        }
        "failed" => err_response(s.error.unwrap_or_else(|| "clone failed".to_string())),
        phase => err_response(format!(
            "Clone not finished (phase: {phase}). Poll progress first."
        )),
    }
}

#[cfg(not(feature = "git-sync"))]
async fn handle_vault_clone_start(
    _req: GatewayRequest,
    _host: &SharedVaultHost,
) -> GatewayResponse {
    err_response("git-sync feature not enabled".to_string())
}
#[cfg(not(feature = "git-sync"))]
async fn handle_vault_clone_progress(
    _req: GatewayRequest,
    _host: &SharedVaultHost,
) -> GatewayResponse {
    err_response("git-sync feature not enabled".to_string())
}
#[cfg(not(feature = "git-sync"))]
async fn handle_vault_clone_finalize(
    _req: GatewayRequest,
    _host: &SharedVaultHost,
) -> GatewayResponse {
    err_response("git-sync feature not enabled".to_string())
}

/// Route a GatewayRequest to the appropriate baluard-core function.
///
/// R7-2: Protected actions require a valid session token obtained at unlock.
/// Phase 6: the caller already resolved the target `Arc<VaultState>`; the
/// token check here is per-vault (constant-time compare against THIS vault's
/// token only). A vault-A token is rejected for a vault-B operation.
struct DaemonWireHooks;

impl baluard_runtime::wire::WireHooks for DaemonWireHooks {
    fn before_sync_network(
        &self,
    ) -> std::pin::Pin<Box<dyn std::future::Future<Output = ()> + Send + '_>> {
        Box::pin(async {
            refresh_connected_tokens_if_needed().await;
        })
    }

    fn on_remote_configured<'a>(
        &'a self,
        vault_path: &'a std::path::Path,
        url: &'a str,
    ) -> std::pin::Pin<Box<dyn std::future::Future<Output = ()> + Send + 'a>> {
        let reg_path = vault_path.to_path_buf();
        let remote_url = url.to_string();
        Box::pin(async move {
            let _ = tokio::task::spawn_blocking(move || {
                if let Ok(mut reg) = baluard_core::vault::registry::VaultRegistry::load_locked() {
                    let slug = reg.slug_for_path(&reg_path);
                    let provider = if remote_url.contains("github.com") {
                        Some("github".to_string())
                    } else if remote_url.contains("gitlab.com") {
                        Some("gitlab".to_string())
                    } else if remote_url.contains("codeberg.org") {
                        Some("codeberg".to_string())
                    } else {
                        None
                    };
                    if let Some(slug) = slug.filter(|_| provider.is_some())
                        && let Some(entry) = reg.vaults.get_mut(&slug)
                    {
                        entry.remote_url = Some(remote_url);
                        entry.provider = provider;
                        let _ = reg.save_locked();
                    }
                }
            })
            .await;
        })
    }
}

async fn route_request(req: GatewayRequest, state: &SharedVaultState) -> GatewayResponse {
    // The dispatcher's coroutine carries every action arm's locals; in debug
    // builds that frame alone exceeds the 2 MiB default thread stack, so it
    // lives on the heap (a no-op for the release optimizer).
    Box::pin(route_request_inner(req, state, true)).await
}

async fn route_request_inner(
    mut req: GatewayRequest,
    state: &SharedVaultState,
    record_activity: bool,
) -> GatewayResponse {
    log::debug!(
        "[daemon] <- action={} has_token={}",
        req.action,
        !req.session_token.is_empty()
    );

    // P6 default-deny: everything except TOKEN_EXEMPT_ACTIONS requires a
    // valid session token. A vault-A token is rejected for a vault-B
    // operation (per-vault constant-time compare in verify_session_token).
    // Tripwire first: host-only actions must NEVER get here (they are
    // intercepted by route_host_request). Checking before the token gate
    // keeps the diagnostic honest — a routing bug surfaces as "reached
    // route_request", not as a misleading "vault is locked".
    if HOST_ONLY_ACTIONS.contains(&req.action.as_str()) {
        return err_response(format!(
            "INTERNAL: action '{}' reached route_request (should be handled at host level)",
            req.action
        ));
    }
    // D80: agent grants are process-bound, never user sessions. Every
    // agents.* route is handled at host level; reaching here with this
    // prefix is an attempted privilege-class crossover.
    if req
        .session_token
        .starts_with(baluard_runtime::agents::AGENT_TOKEN_PREFIX)
    {
        return err_response("agent grants cannot call user session routes");
    }
    let requires_token = action_requires_session_token(&req.action);
    if requires_token && let Err(e) = state.verify_session_token(&req.session_token).await {
        return err_response(e);
    }

    // A contact's kit view is read-only by allowlist: browsing, reading
    // entries, and locking. Everything else — writes included — is
    // refused before the route dispatch runs.
    if state.is_contact_view()
        && (!CONTACT_VIEW_ALLOWED.contains(&req.action.as_str())
            // Export is allowed, but only in-process (the desktop
            // Rust-side dialog commands); out_path would hand a token
            // holder a file-write primitive.
            || (req.action == "vault.export" && export_carries_out_path(&req.payload)))
    {
        return err_response("This is a read-only view of the vault.");
    }

    let token = if requires_token {
        state.get_session_token().await
    } else {
        None
    };
    let token_str = token.as_deref();

    // Touch activity timer only on authenticated, non-bridge requests.
    if record_activity && requires_token {
        state.touch_activity();
    }

    let resp = match req.action.as_str() {
        // Host-only actions were already tripped by HOST_ONLY_ACTIONS above
        // (before the token gate). Any further routing bug fails closed via
        // the default-deny token check or the `_ =>` arm below.


        // vault.biometric_unlock is intercepted at host level
        // (handle_vault_biometric_unlock) because it needs the resolved
        // slug to satisfy the desktop's {slug} token-filing contract.

        // Validate master password without storing to keychain.
        // Used by the Tauri biometry plugin flow: validate here, store there.

        "sync.disconnect" => match sync_disconnect(&state.vault_path, &req.payload).await {
            Ok(json) => ok_resp(json, token_str),
            Err(e) => err_response(e),
        },
        "favicon.backfill_start" => match baluard_runtime::icon_backfill::start(state).await {
            Ok(json) => ok_resp(json, token_str),
            Err(e) => err_response(e),
        },
        "favicon.backfill_cancel" => {
            baluard_runtime::icon_backfill::cancel(state);
            ok_resp(r#"{"cancelled":true}"#, token_str)
        }
        "favicon.backfill_status" => {
            ok_resp(baluard_runtime::icon_backfill::status(state), token_str)
        }

        // ── Provider auth (no token required, auth happens before vault unlock) ──
        "provider.list" => {
            use baluard_core::providers::token::ProvidersState;
            use baluard_core::providers::types::Provider;
            let state_file = ProvidersState::load().unwrap_or_default();
            let mut providers = serde_json::Map::new();
            for p in Provider::all() {
                let key = p.to_string();
                if let Some(info) = state_file.get(*p) {
                    // Uniform shape: always include connected + auth_method
                    let mut val = serde_json::to_value(info).unwrap_or_default();
                    val["connected"] = serde_json::Value::Bool(true);
                    val["auth_method"] = serde_json::Value::String(p.auth_method().to_string());
                    providers.insert(key, val);
                } else {
                    providers.insert(
                        key.clone(),
                        serde_json::json!({
                            "provider": key,
                            "connected": false,
                            "auth_method": p.auth_method()
                        }),
                    );
                }
            }
            ok_resp(serde_json::Value::Object(providers).to_string(), token_str)
        }

        "provider.connect_start" => {
            let provider = match parse_provider_name(&req.payload) {
                Ok(p) => p,
                Err(e) => return e,
            };
            match provider.auth_method() {
                "device-flow" => {
                    let config = parse_provider_config(&req.payload);
                    let prov = match baluard_core::providers::provider_for(provider, config) {
                        Ok(p) => p,
                        Err(e) => return err_response(e.to_string()),
                    };
                    match prov.device_flow_start().await {
                        Ok(session) => ok_resp(
                            serde_json::to_string(&session).unwrap_or_default(),
                            token_str,
                        ),
                        Err(e) => err_response(format!("Device flow start failed: {e}")),
                    }
                }
                _ => {
                    // H4/M6: point the caller at the right flow for the auth method.
                    let hint = match provider.auth_method() {
                        "web-oauth" => "provider.oauth_start_web",
                        _ => "provider.connect_pat",
                    };
                    err_response(format!(
                        "Device flow not supported for {}. Use {}.",
                        provider, hint
                    ))
                }
            }
        }

        "provider.connect_poll" => {
            let config = parse_provider_config(&req.payload);
            let payload: serde_json::Value = match serde_json::from_str(&req.payload) {
                Ok(p) => p,
                Err(e) => return err_response(format!("Invalid payload: {e}")),
            };
            let session: baluard_core::providers::types::DeviceFlowSession =
                match serde_json::from_value(payload) {
                    Ok(s) => s,
                    Err(e) => return err_response(format!("Invalid session: {e}")),
                };
            let prov = match baluard_core::providers::provider_for(session.provider, config) {
                Ok(p) => p,
                Err(e) => return err_response(e.to_string()),
            };
            match prov.device_flow_poll(&session).await {
                Ok(status) => match status {
                    baluard_core::providers::types::DeviceFlowStatus::Pending => ok_resp(
                        serde_json::json!({"status": "pending"}).to_string(),
                        token_str,
                    ),
                    baluard_core::providers::types::DeviceFlowStatus::SlowDown {
                        interval_secs,
                    } => {
                        // M11 fix: caller persists this back into the session
                        // and re-polls at the new (longer) interval.
                        ok_resp(serde_json::json!({"status": "slow_down", "interval_secs": interval_secs}).to_string(), token_str)
                    }
                    baluard_core::providers::types::DeviceFlowStatus::Expired => ok_resp(
                        serde_json::json!({"status": "expired"}).to_string(),
                        token_str,
                    ),
                    baluard_core::providers::types::DeviceFlowStatus::Success(token) => {
                        // Validate token and get user info
                        match prov.validate_token(&token).await {
                            Ok(info) => {
                                // Store token in keyring
                                if let Err(e) = baluard_core::providers::token::store_token(
                                    info.provider,
                                    &info.username,
                                    &token,
                                ) {
                                    return err_response(format!("Keyring error: {e}"));
                                }
                                // Store non-sensitive state
                                let mut state_file =
                                    baluard_core::providers::token::ProvidersState::load()
                                        .unwrap_or_default();
                                state_file.set(info.clone());
                                if let Err(e) = state_file.save() {
                                    // Rollback: remove orphaned keyring entry
                                    let _ = baluard_core::providers::token::delete_token(
                                        info.provider,
                                        &info.username,
                                    );
                                    return err_response(format!(
                                        "Failed to save provider state: {e}"
                                    ));
                                }
                                ok_resp(serde_json::json!({"status": "success", "username": info.username}).to_string(), token_str)
                            }
                            Err(e) => err_response(format!("Token validation failed: {e}")),
                        }
                    }
                },
                Err(e) => err_response(format!("Poll failed: {e}")),
            }
        }

        "provider.connect_pat" => {
            let provider = match parse_provider_name(&req.payload) {
                Ok(p) => p,
                Err(e) => return e,
            };
            // B2: parse config BEFORE zeroizing req.payload, else Advanced
            // Options overrides (client_id, instance_url) are silently lost.
            let config = parse_provider_config(&req.payload);
            let payload: serde_json::Value = match serde_json::from_str(&req.payload) {
                Ok(p) => p,
                Err(e) => return err_response(format!("Invalid payload: {e}")),
            };
            let pat = payload["token"].as_str().unwrap_or("").to_string();
            drop(payload);
            req.payload.zeroize();
            if pat.is_empty() {
                return err_response("Missing token in payload");
            }

            let prov = match baluard_core::providers::provider_for(provider, config) {
                Ok(p) => p,
                Err(e) => return err_response(e.to_string()),
            };
            match prov.authenticate_pat(&pat).await {
                Ok((token, info)) => {
                    if let Err(e) = baluard_core::providers::token::store_token(
                        info.provider,
                        &info.username,
                        &token,
                    ) {
                        return err_response(format!("Keyring error: {e}"));
                    }
                    let mut state_file =
                        baluard_core::providers::token::ProvidersState::load().unwrap_or_default();
                    state_file.set(info.clone());
                    if let Err(e) = state_file.save() {
                        let _ = baluard_core::providers::token::delete_token(
                            info.provider,
                            &info.username,
                        );
                        return err_response(format!("Failed to save provider state: {e}"));
                    }
                    ok_resp(
                        serde_json::json!({"status": "success", "username": info.username})
                            .to_string(),
                        token_str,
                    )
                }
                Err(e) => err_response(format!("PAT auth failed: {e}")),
            }
        }

        "provider.status" => {
            let provider = match parse_provider_name(&req.payload) {
                Ok(p) => p,
                Err(e) => return e,
            };
            let state_file =
                baluard_core::providers::token::ProvidersState::load().unwrap_or_default();
            match state_file.get(provider) {
                Some(info) => {
                    match ensure_valid_token(provider, info).await {
                        Ok(token) => {
                            let prov = match baluard_core::providers::provider_for(
                                provider,
                                info.config(),
                            ) {
                                Ok(p) => p,
                                Err(e) => return err_response(e.to_string()),
                            };
                            match prov.validate_token(&token).await {
                                Ok(valid_info) => ok_resp(
                                    serde_json::json!({"valid": true, "username": valid_info.username, "email": valid_info.email}).to_string(),
                                    token_str,
                                ),
                                Err(e) => ok_resp(
                                    serde_json::json!({"valid": false, "error": e.to_string()}).to_string(),
                                    token_str,
                                ),
                            }
                        }
                        Err(_) => ok_resp(
                            serde_json::json!({"valid": false, "error": "token expired or unavailable"}).to_string(),
                            token_str,
                        ),
                    }
                }
                None => ok_resp(
                    serde_json::json!({"connected": false}).to_string(),
                    token_str,
                ),
            }
        }

        "provider.disconnect" => {
            let provider = match parse_provider_name(&req.payload) {
                Ok(p) => p,
                Err(e) => return e,
            };
            // Best-effort server-side token revocation (Phase 4 wiring) then
            // local keyring + providers.json cleanup. Local cleanup always
            // runs even if the revoke call fails (network, PAT, no API).
            match baluard_core::providers::revoke_and_disconnect(provider).await {
                Ok(()) => ok_resp("disconnected", token_str),
                Err(e) => err_response(format!("Disconnect failed: {e}")),
            }
        }

        "provider.oauth_start_web" => {
            let provider = match parse_provider_name(&req.payload) {
                Ok(p) => p,
                Err(e) => return e,
            };
            if !provider.supports_web_oauth() {
                return err_response(format!(
                    "Web-OAuth not supported for {}. Use {}.",
                    provider,
                    if provider.auth_method() == "device-flow" {
                        "device flow"
                    } else {
                        "PAT"
                    }
                ));
            }
            let config = parse_provider_config(&req.payload);
            match baluard_runtime::providers::web_oauth_start(provider, config).await {
                Ok(auth_url) => ok_resp(
                    serde_json::json!({"auth_url": auth_url}).to_string(),
                    token_str,
                ),
                Err(e) => err_response(e),
            }
        }

        "provider.oauth_status_web" => {
            let provider = match parse_provider_name(&req.payload) {
                Ok(p) => p,
                Err(e) => return e,
            };
            match baluard_runtime::providers::web_oauth_status(provider).await {
                Ok(json) => ok_resp(json, token_str),
                Err(e) => err_response(e),
            }
        }

        "provider.repos" => {
            let provider = match parse_provider_name(&req.payload) {
                Ok(p) => p,
                Err(e) => return e,
            };
            let payload: serde_json::Value = match serde_json::from_str(&req.payload) {
                Ok(p) => p,
                Err(e) => return err_response(format!("Invalid payload: {e}")),
            };
            let page = (payload["page"].as_u64().unwrap_or(1)).min(100) as u8;
            let per_page = (payload["per_page"].as_u64().unwrap_or(30)).min(100) as u8;
            let state_file =
                baluard_core::providers::token::ProvidersState::load().unwrap_or_default();
            let info = match state_file.get(provider) {
                Some(i) => i,
                None => return err_response(format!("{} not connected", provider)),
            };
            let token = match ensure_valid_token(provider, info).await {
                Ok(t) => t,
                Err(e) => return e,
            };
            let prov = match baluard_core::providers::provider_for(provider, info.config()) {
                Ok(p) => p,
                Err(e) => return err_response(e.to_string()),
            };
            match prov.list_repos(&token, page, per_page).await {
                Ok(repos) => ok_resp(serde_json::to_string(&repos).unwrap_or_default(), token_str),
                Err(e) => err_response(format!("Failed to list repos: {e}")),
            }
        }

        "provider.vault_repos" => {
            let provider = match parse_provider_name(&req.payload) {
                Ok(p) => p,
                Err(e) => return e,
            };
            let state_file =
                baluard_core::providers::token::ProvidersState::load().unwrap_or_default();
            let info = match state_file.get(provider) {
                Some(i) => i,
                None => return err_response(format!("{} not connected", provider)),
            };
            let token = match ensure_valid_token(provider, info).await {
                Ok(t) => t,
                Err(e) => return e,
            };
            let prov = match baluard_core::providers::provider_for(provider, info.config()) {
                Ok(p) => p,
                Err(e) => return err_response(e.to_string()),
            };
            match prov.detect_vault_repos(&token).await {
                Ok(repos) => ok_resp(serde_json::to_string(&repos).unwrap_or_default(), token_str),
                Err(e) => err_response(format!("Failed to detect vault repos: {e}")),
            }
        }

        "provider.create_repo" => {
            let provider = match parse_provider_name(&req.payload) {
                Ok(p) => p,
                Err(e) => return e,
            };
            let payload: serde_json::Value = match serde_json::from_str(&req.payload) {
                Ok(p) => p,
                Err(e) => return err_response(format!("Invalid payload: {e}")),
            };
            let name = baluard_core::vault::slug::normalize_slug(&match payload["name"].as_str() {
                Some(n) => n.to_string(),
                None => return err_response("Missing repo name"),
            });
            let state_file =
                baluard_core::providers::token::ProvidersState::load().unwrap_or_default();
            let info = match state_file.get(provider) {
                Some(i) => i,
                None => return err_response(format!("{} not connected", provider)),
            };
            let token = match ensure_valid_token(provider, info).await {
                Ok(t) => t,
                Err(e) => return e,
            };
            let prov = match baluard_core::providers::provider_for(provider, info.config()) {
                Ok(p) => p,
                Err(e) => return err_response(e.to_string()),
            };
            match prov.create_private_repo(&token, &name).await {
                Ok(repo) => ok_resp(serde_json::to_string(&repo).unwrap_or_default(), token_str),
                Err(e) => err_response(format!("Failed to create repo: {e}")),
            }
        }

        "vault.setup_sync" => {
            let payload: serde_json::Value = match serde_json::from_str(&req.payload) {
                Ok(p) => p,
                Err(e) => return err_response(format!("Invalid payload: {e}")),
            };
            let provider = match payload["provider"].as_str() {
                Some(p) => p.to_string(),
                None => return err_response("Missing provider"),
            };
            let repo_name = payload["repo_name"].as_str().unwrap_or("").to_string();
            let existing_clone_url = payload["clone_url"].as_str().map(|s| s.to_string());

            let is_custom = provider == "custom";
            let is_folder = provider == "folder";
            let folder_path = payload["folder_path"]
                .as_str()
                .map(std::path::PathBuf::from);
            if is_custom && existing_clone_url.is_none() {
                return err_response("A custom remote needs the full repository URL (clone URL)");
            }
            if is_folder && folder_path.is_none() {
                return err_response("A folder remote needs folder_path");
            }

            // C5: the device UUID keys commit signing and roster roles.
            let device_id = state.device_id().await;
            let devkey_seal = state.devkey_seal().await;
            let vault_path = state.vault_path.clone();

            #[cfg(feature = "git-sync")]
            let sync_result = if is_folder {
                baluard_runtime::providers::setup_sync_remote_folder(
                    &vault_path,
                    devkey_seal,
                    folder_path.as_deref().expect("checked above"),
                    &device_id,
                )
                .await
            } else if is_custom {
                baluard_runtime::providers::setup_sync_remote_custom(
                    &vault_path,
                    devkey_seal,
                    existing_clone_url.expect("checked above"),
                    &device_id,
                )
                .await
            } else {
                let prov_type = baluard_core::providers::types::Provider::all()
                    .iter()
                    .find(|p| p.to_string() == provider)
                    .copied();
                let Some(prov_type) = prov_type else {
                    return err_response(format!("Unknown provider: {provider}"));
                };
                baluard_runtime::providers::setup_sync_remote(
                    &vault_path,
                    devkey_seal,
                    prov_type,
                    &repo_name,
                    existing_clone_url,
                    &device_id,
                )
                .await
            };
            #[cfg(not(feature = "git-sync"))]
            let sync_result = Err(String::from("git sync is not available in this build"));
            #[cfg(not(feature = "git-sync"))]
            let _ = (
                &repo_name,
                existing_clone_url,
                &provider,
                &device_id,
                devkey_seal,
                &vault_path,
            );

            match sync_result {
                Ok(json) => ok_resp(json, token_str),
                Err(e) => err_response(e),
            }
        }

        action => match state.wire().dispatch(action, &mut req.payload, &DaemonWireHooks).await {
            Ok(reply) => ok_resp(reply.body, token_str),
            Err(e) => err_response(e.to_string()),
        },
    };

    // Schedule cover commit + arm auto-sync after successful vault
    // mutations (shared with the bridge policy's mobile dispatcher).
    after_mutation(state, &req.action, &resp).await;

    // Zeroize any remaining sensitive data in the request
    req.payload.zeroize();

    log::debug!("[daemon] -> action={} success={}", req.action, resp.success);
    resp
}

pub(crate) fn parse_repo_owner_name(url: &str) -> Option<(String, String)> {
    let cleaned = url.strip_suffix(".git").unwrap_or(url);
    // Exactly owner/name after the host: GitLab subgroup paths
    // (group/sub/repo) refuse rather than delete a truncated — wrong —
    // project path.
    let tail = cleaned
        .strip_prefix("https://")
        .or_else(|| cleaned.strip_prefix("http://"))
        .or_else(|| cleaned.strip_prefix("ssh://"))
        .and_then(|rest| rest.split_once('/').map(|(_, t)| t))
        .or_else(|| {
            cleaned
                .strip_prefix("git@")
                .and_then(|rest| rest.split_once(':').map(|(_, t)| t))
        })?;
    let (owner, name) = tail.split_once('/')?;
    if owner.is_empty() || name.is_empty() || name.contains('/') {
        return None;
    }
    Some((owner.to_string(), name.to_string()))
}

/// Convert a git remote URL (SSH or HTTPS) to a browser URL for the repo.
/// SSH:  git@github.com:owner/name.git -> https://github.com/owner/name
/// HTTPS: https://gitlab.com/owner/name.git -> https://gitlab.com/owner/name
/// Used to offer a manual-delete link when the provider-side delete fails.
pub(crate) fn repo_web_url_from_remote(remote_url: &str) -> Option<String> {
    let cleaned = remote_url.strip_suffix(".git").unwrap_or(remote_url);
    let ssh = cleaned.strip_prefix("git@").and_then(|rest| {
        let (host, path) = rest.split_once(':')?;
        Some(format!("https://{host}/{path}"))
    });
    if let Some(url) = ssh {
        return Some(url);
    }
    if cleaned.starts_with("https://") || cleaned.starts_with("http://") {
        return Some(cleaned.to_string());
    }
    None
}

#[cfg(feature = "git-sync")]
/// Verify the destructive-operation credential: master-password canary or
/// 24-word recovery-kit phrase, checked against the vault directory. Both
/// destructive surfaces (vaults.detach arms and sync.disconnect's remote
/// delete) funnel through here so a repository holding a vault can never
/// be removed without the passphrase. Wrong answers are rate-limited per
/// vault. `require_phrase` (set whenever the remote repository is being
/// deleted) accepts only the phrase: the master password defends the
/// daily session, while the 256-bit phrase is the break-glass secret —
/// it cannot be offline-guessed from the repo's own ciphertext and it is
/// not the credential users share for emergency access.
fn verify_destroy_confirm(
    vault_path: &std::path::Path,
    vault_id: Option<uuid::Uuid>,
    confirm: Option<&serde_json::Value>,
    require_phrase: bool,
) -> Result<(), String> {
    let Some(c) = confirm else {
        return Err("This destructive operation requires 'confirm': {\"kind\": \"password\"|\"phrase\", \"value\": ...}".to_string());
    };
    let kind = c["kind"]
        .as_str()
        .ok_or("confirm.kind must be \"password\" or \"phrase\"")?;
    if require_phrase && kind != "phrase" {
        return Err(
            "Deleting the remote repository requires the 24-word recovery phrase; the master password cannot authorize it.".to_string(),
        );
    }
    if require_phrase
        && !baluard_core::vault::recovery_kit::kit_exists(vault_path)
            .map_err(|e| format!("cannot inspect the vault's recovery kit: {e}"))?
    {
        return Err(
            "Deleting the remote repository requires the 24-word recovery phrase, but no recovery kit is set up for this vault. Enable the recovery kit in Settings first.".to_string(),
        );
    }
    let value = c["value"]
        .as_str()
        .filter(|v| !v.is_empty())
        .ok_or("confirm.value must be the master password or the 24-word recovery phrase")?;
    let limiter = baluard_runtime::rate_limit::global();
    let key = format!(
        "destroy-confirm:{}",
        vault_id
            .map(|id| id.to_string())
            .unwrap_or_else(|| vault_path.display().to_string())
    );
    let permit = match limiter.claim_attempt(&key) {
        baluard_runtime::rate_limit::ClaimResult::Allowed(p) => p,
        baluard_runtime::rate_limit::ClaimResult::Backoff(d) => {
            return Err(format!(
                "Too many failed attempts. Wait {}s before retrying.",
                d.as_secs_f64().ceil() as u64
            ));
        }
        baluard_runtime::rate_limit::ClaimResult::LockedOut(d) => {
            return Err(format!(
                "Too many failed attempts. Locked for {}s.",
                d.as_secs_f64().ceil() as u64
            ));
        }
    };
    let verdict = match kind {
        "password" => baluard_core::vault::canary::verify_master_password_at(vault_path, value)
            .map_err(|e| e.to_string()),
        "phrase" => match vault_id {
            Some(id) => {
                baluard_core::vault::recovery_kit::recover_root_from_kit(vault_path, id, value)
                    .map(|_root| ())
                    .map_err(|e| e.to_string())
            }
            None => Err(
                "recovery-phrase verification needs the vault id; verify with the master password"
                    .to_string(),
            ),
        },
        other => Err(format!(
            "confirm.kind must be \"password\" or \"phrase\" (got \"{other}\")"
        )),
    };
    match verdict {
        Ok(()) => {
            permit.commit_success();
            Ok(())
        }
        Err(e) => {
            let msg = e.to_string();
            // Environmental failures (disk, config, kitless vault) stay
            // neutral so a transient error does not eat backoff; every
            // unrecognized failure charges — fail closed on rate limiting.
            let neutral = msg.contains("reading kdf params")
                || msg.contains("reading kek canary")
                || msg.contains("No recovery kit is set up");
            if neutral {
                permit.commit_neutral();
            } else {
                permit.commit_failure();
            }
            Err(format!("verification failed: {msg}"))
        }
    }
}

/// Delete the provider-side repository a vault syncs to: resolve
/// slug/provider/owner/name from the registry, refresh the stored token,
/// call the forge's delete. Idempotent on an already-deleted repo (the
/// forges map 404 to RepoNotFound, which lands as Ok). Err carries the
/// human-readable reason; callers decide whether a failure aborts or
/// degrades to a warning.
async fn try_delete_remote_repo(provider_name: &str, remote_url: &str) -> Result<(), String> {
    let provider = baluard_core::providers::types::Provider::all()
        .iter()
        .find(|p| p.to_string() == provider_name)
        .copied()
        .ok_or_else(|| format!("unknown provider '{provider_name}'"))?;
    let state_file = baluard_core::providers::token::ProvidersState::load()
        .map_err(|e| format!("cannot load providers state: {e}"))?;
    let info = state_file
        .get(provider)
        .ok_or_else(|| format!("no connected token for provider '{provider_name}'"))?;
    let token = ensure_valid_token(provider, info).await.map_err(|e| {
        format!(
            "token refresh failed for provider '{provider_name}': {}",
            e.error_message
        )
    })?;
    let prov = baluard_core::providers::provider_for(provider, info.config())
        .map_err(|e| format!("provider init failed: {e}"))?;
    let (owner, name) = parse_repo_owner_name(remote_url).ok_or_else(|| {
        "cannot parse owner/repository from the remote URL; delete the repository manually on the provider"
            .to_string()
    })?;
    match prov.delete_repo(&token, &owner, &name).await {
        Ok(()) => Ok(()),
        Err(baluard_core::providers::types::ProviderError::RepoNotFound(_)) => Ok(()),
        Err(e) => Err(format!("failed to delete remote repo: {e}")),
    }
}

async fn sync_disconnect(
    vault_path: &std::path::Path,
    payload_str: &str,
) -> Result<String, String> {
    let payload: serde_json::Value = if payload_str.is_empty() {
        serde_json::Value::Null
    } else {
        serde_json::from_str(payload_str).map_err(|e| format!("invalid disconnect payload: {e}"))?
    };
    let delete_remote = payload["delete_remote"].as_bool().unwrap_or(false);
    if delete_remote {
        // The passphrase gate runs BEFORE the engine even opens the repo:
        // a wrong answer must leave remote and sync state untouched.
        let vault_id = baluard_core::vault::registry::BaluardMarker::read_from_vault(vault_path)
            .ok()
            .flatten()
            .map(|m| m.vault_id);
        // The phrase arm needs the vault_id from the marker for the kit
        // check; without it the gate would mislead ("verify with the
        // master password") and charge the limiter for a config problem.
        if vault_id.is_none() {
            return Err(
                "Cannot verify the recovery phrase: this vault's .baluard marker is unreadable. Detach without deleting the remote, then delete the repository manually on the provider.".to_string(),
            );
        }
        let confirm = payload.get("confirm").cloned();
        let gate_path = vault_path.to_path_buf();
        tokio::task::spawn_blocking(move || {
            verify_destroy_confirm(&gate_path, vault_id, confirm.as_ref(), true)
        })
        .await
        .map_err(|e| format!("verification task failed: {e}"))
        .and_then(|r| r)?;
    }

    let status = baluard_runtime::sync::status(vault_path)
        .map_err(|e| format!("No git repo: {e}"))?;
    if !status.initialized {
        return Err("No git repo initialized".to_string());
    }
    let remote_url = status
        .remote_url
        .filter(|u| !u.is_empty())
        .ok_or_else(|| "No 'origin' remote".to_string())?;

    // Destructive: delete the repository at the provider. Best-effort: a
    // failure (403/no delete scope, network, not-owner) does NOT abort the
    // disconnect. The user is never trapped, and is told the truth via the
    // returned `remote_deleted` flag + error so the desktop can warn them
    // to delete the repo manually. Only fatal pre-conditions (no git repo,
    // no origin) abort above.
    let mut remote_deleted = false;
    let mut delete_error: Option<String> = None;
    if delete_remote {
        let remote_hint = remote_url.clone();
        let resolved = (async {
            let slug = baluard_core::vault::registry::BaluardMarker::read_from_vault(vault_path)
                .ok()
                .flatten()
                .map(|m| m.slug)?;
            let reg = baluard_core::vault::registry::VaultRegistry::load_locked().ok()?;
            let entry = reg.get(&slug)?;
            let provider_name = entry.provider.clone()?;
            let reg_remote = entry.remote_url.clone()?;
            let url = if remote_hint.is_empty() {
                reg_remote
            } else {
                remote_hint
            };
            Some((provider_name, url))
        })
        .await;
        match resolved {
            Some((provider_name, url)) => {
                match try_delete_remote_repo(&provider_name, &url).await {
                    Ok(()) => remote_deleted = true,
                    Err(e) => delete_error = Some(e),
                }
            }
            None => {
                delete_error = Some(
                    "could not resolve the vault's provider/remote; delete the repository manually on the provider"
                        .to_string(),
                );
            }
        }
    }

    // Remove the remote. After a successful provider-side delete this
    // must not fail the whole route: the response would lose the
    // remote_deleted flag and the registry would still point at the dead
    // repo. Surface both facts instead.
    if let Err(e) = baluard_runtime::sync::remove_remote(vault_path) {
        if remote_deleted {
            return Err(format!(
                "The remote repository was deleted, but removing the local git remote failed: {e}"
            ));
        }
        return Err(format!("Failed to remove remote: {e}"));
    }

    // Clear sync fields in registry
    let slug = baluard_core::vault::registry::BaluardMarker::read_from_vault(vault_path)
        .ok()
        .flatten()
        .map(|m| m.slug);
    if let Some(ref slug_str) = slug
        && let Ok(mut reg) = baluard_core::vault::registry::VaultRegistry::load_locked()
    {
        if let Some(entry) = reg.get_mut(slug_str) {
            entry.provider = None;
            entry.remote_url = None;
            entry.last_synced = None;
        }
        let _ = reg.save_locked();
    }

    // Derive the provider web URL for the repo so the desktop can offer a
    // manual-delete link when the provider-side delete failed.
    let repo_web_url = repo_web_url_from_remote(&remote_url);

    let resp = serde_json::json!({
        "disconnected": true,
        "removed_url": remote_url,
        "remote_deleted": remote_deleted,
        "delete_error": delete_error,
        "repo_web_url": repo_web_url
    });
    serde_json::to_string(&resp).map_err(|e| format!("JSON error: {e}"))
}

// ── Peer credential verification ──

/// D80: resolve process identity once per connection. Agent grants use this
/// rather than trusting a claimed name in the payload.
fn peer_binding(stream: &IpcStream) -> Option<baluard_runtime::agents::PeerBinding> {
    #[cfg(unix)]
    match stream {
        IpcStream::Unix(s) => peer_binding_unix(s),
    }
    #[cfg(windows)]
    {
        // The Windows equivalent (GetNamedPipeClientProcessId) is not wired
        // yet; agent identity stays unresolved and agent grants fail closed
        // at the routing layer, which treats a missing peer as unverified.
        let _ = stream;
        None
    }
}

#[cfg(target_os = "linux")]
pub(crate) fn peer_binding_unix(
    stream: &impl std::os::unix::io::AsRawFd,
) -> Option<baluard_runtime::agents::PeerBinding> {
    let fd = stream.as_raw_fd();
    // SAFETY: ucred is plain data; all-zero is a valid value for the kernel to overwrite.
    let mut cred: libc::ucred = unsafe { std::mem::zeroed() };
    let mut cred_len: libc::socklen_t = std::mem::size_of::<libc::ucred>() as libc::socklen_t;
    // SAFETY: cred_len carries sizeof(ucred); getsockopt writes at most
    // *cred_len bytes into cred.
    let ret = unsafe {
        libc::getsockopt(
            fd,
            libc::SOL_SOCKET,
            libc::SO_PEERCRED,
            &mut cred as *mut _ as *mut _,
            &mut cred_len,
        )
    };
    if ret != 0 || cred.pid <= 0 {
        return None;
    }
    let pid = cred.pid as u32;
    let exe_path = std::fs::read_link(format!("/proc/{pid}/exe"))
        .ok()?
        .to_string_lossy()
        .into_owned();
    let stat = std::fs::read_to_string(format!("/proc/{pid}/stat")).ok()?;
    let start_ticks = linux_start_ticks(&stat)?;
    Some(baluard_runtime::agents::PeerBinding::new(
        pid,
        exe_path,
        start_ticks,
    ))
}

#[cfg(target_os = "linux")]
fn linux_start_ticks(stat: &str) -> Option<u64> {
    // /proc/<pid>/stat field 22. The comm field may contain spaces, so parse
    // after the final ')' instead of splitting the whole line naively.
    let rest = stat.rsplit_once(") ")?.1;
    rest.split_whitespace().nth(19)?.parse().ok()
}

#[cfg(target_os = "macos")]
pub(crate) fn peer_binding_unix(
    stream: &impl std::os::unix::io::AsRawFd,
) -> Option<baluard_runtime::agents::PeerBinding> {
    let fd = stream.as_raw_fd();
    let mut pid: libc::pid_t = 0;
    // SAFETY: pid is a writable pid_t and the length arg pins the write to one pid_t.
    let ret = unsafe {
        libc::getsockopt(
            fd,
            libc::SOL_LOCAL,
            libc::LOCAL_PEERPID,
            &mut pid as *mut _ as *mut _,
            &mut (std::mem::size_of::<libc::pid_t>() as libc::socklen_t),
        )
    };
    if ret != 0 || pid <= 0 {
        return None;
    }
    let mut buf = [0u8; libc::PROC_PIDPATHINFO_MAXSIZE as usize];
    // SAFETY: buf holds PROC_PIDPATHINFO_MAXSIZE bytes; proc_pidpath writes at most bufsize bytes and returns the length written.
    let len =
        unsafe { libc::proc_pidpath(pid, buf.as_mut_ptr() as *mut libc::c_void, buf.len() as u32) };
    if len <= 0 {
        return None;
    }
    let exe_path = String::from_utf8_lossy(&buf[..len as usize]).into_owned();
    // NEW-2: the start time binds the approval against pid reuse exactly
    // like Linux start ticks; refused rather than 0 so a same-pid binding
    // can never match pid_in_process_tree's wildcard arm.
    let Some((_, start_ticks)) = crate::agent_run::macos_proc_info(pid as u32) else {
        return None;
    };
    Some(baluard_runtime::agents::PeerBinding::new(
        pid as u32,
        exe_path,
        start_ticks,
    ))
}

/// Verify the connecting process runs as the same UID as the daemon.
/// Prevents other local users from connecting to the socket.
fn verify_peer_uid(stream: &IpcStream) -> Result<()> {
    #[cfg(unix)]
    match stream {
        IpcStream::Unix(s) => verify_peer_uid_unix(s),
    }
    #[cfg(not(unix))]
    {
        // Gate stack on Windows: every instance is created with a DACL
        // granting GENERIC_ALL only to the daemon user's SID (the default
        // descriptor would hand Everyone a read ACE), and each client
        // re-verifies the server's process SID before writing. That makes
        // the platform equivalent of the SO_PEERCRED same-uid check; no
        // per-credential token check is wired beyond it.
        let _ = stream;
        Ok(())
    }
}

#[cfg(target_os = "linux")]
fn verify_peer_uid_unix(stream: &UnixStream) -> Result<()> {
    use std::os::unix::io::AsRawFd;

    let fd = stream.as_raw_fd();
    // SAFETY: ucred is plain data; all-zero is a valid value for the kernel to overwrite.
    let mut cred: libc::ucred = unsafe { std::mem::zeroed() };
    let mut cred_len: libc::socklen_t = std::mem::size_of::<libc::ucred>() as libc::socklen_t;

    // SAFETY: cred_len carries sizeof(ucred); getsockopt writes at most
    // *cred_len bytes into cred.
    let ret = unsafe {
        libc::getsockopt(
            fd,
            libc::SOL_SOCKET,
            libc::SO_PEERCRED,
            &mut cred as *mut _ as *mut _,
            &mut cred_len,
        )
    };

    if ret != 0 {
        anyhow::bail!("Failed to get peer credentials: SO_PEERCRED failed");
    }

    // SAFETY: geteuid takes no pointers and cannot fail.
    let my_uid = unsafe { libc::geteuid() };
    if cred.uid != my_uid {
        anyhow::bail!(
            "Peer UID {} does not match daemon UID {}. Connection rejected.",
            cred.uid,
            my_uid
        );
    }

    Ok(())
}

#[cfg(target_os = "macos")]
fn verify_peer_uid_unix(stream: &UnixStream) -> Result<()> {
    use libc::{geteuid, getpeereid};
    use std::os::unix::io::AsRawFd;

    let fd = stream.as_raw_fd();
    let mut uid: libc::uid_t = 0;
    let mut gid: libc::gid_t = 0;

    // SAFETY: uid/gid are valid writable uid_t/gid_t and fd is a live connected socket; getpeereid writes one of each.
    let ret = unsafe { getpeereid(fd, &mut uid, &mut gid) };
    if ret != 0 {
        anyhow::bail!("Failed to get peer credentials");
    }

    // SAFETY: geteuid takes no pointers and cannot fail.
    let my_uid = unsafe { geteuid() };
    if uid != my_uid {
        anyhow::bail!(
            "Peer UID {} does not match daemon UID {}. Connection rejected.",
            uid,
            my_uid
        );
    }

    Ok(())
}

/// Same-UID check for a socket the daemon accepted, by raw descriptor.
/// The agent socket already relies on its 0600 mode, but the daemon
/// verifies the peer as well: the socket mode is only as strong as the
/// directory it sits in, and that directory is not ours to trust.
#[cfg(unix)]
pub(crate) fn peer_uid_matches_daemon(fd: std::os::unix::io::RawFd) -> bool {
    #[cfg(target_os = "linux")]
    {
        // SAFETY: ucred is plain data; all-zero is a valid value for the kernel to overwrite.
        let mut cred: libc::ucred = unsafe { std::mem::zeroed() };
        let mut cred_len: libc::socklen_t = std::mem::size_of::<libc::ucred>() as libc::socklen_t;
        // SAFETY: cred_len carries sizeof(ucred); getsockopt writes at most
        // *cred_len bytes into cred.
        let ret = unsafe {
            libc::getsockopt(
                fd,
                libc::SOL_SOCKET,
                libc::SO_PEERCRED,
                &mut cred as *mut _ as *mut _,
                &mut cred_len,
            )
        };
        if ret != 0 {
            return false;
        }
        // SAFETY: geteuid takes no pointers and cannot fail.
        cred.uid == unsafe { libc::geteuid() }
    }
    #[cfg(not(target_os = "linux"))]
    {
        let mut uid: libc::uid_t = 0;
        let mut gid: libc::gid_t = 0;
        // SAFETY: getpeereid writes one uid_t/gid_t each into writable
        // out-args on a live socket; geteuid takes no pointers.
        let ret = unsafe { libc::getpeereid(fd, &mut uid, &mut gid) };
        ret == 0 && uid == unsafe { libc::geteuid() }
    }
}

/// Tripwire for the frontend clash-dialog matcher: if one of these changes,
/// update desktop/src/lib/cloneFlow.js parseCloneClash in the same commit.
#[test]
fn clone_refusal_prefixes_match_the_frontend_matcher() {
    assert_eq!(CLONE_REFUSAL_DIR_EXISTS, "Target directory already exists");
    assert_eq!(CLONE_REFUSAL_ALREADY_REGISTERED, "is already registered");
}

#[cfg(test)]
mod tests {
    use super::{
        HOST_ACTIONS, HOST_ONLY_ACTIONS, SENTINEL_FORWARDED_ACTIONS, TOKEN_EXEMPT_ACTIONS,
        action_requires_session_token, parse_repo_owner_name, repo_web_url_from_remote,
        route_request,
    };
    use crate::proto::GatewayRequest;
    use crate::state::VaultState;

    /// P6: default-deny means an UNLISTED action requires a session token.
    /// This is the property that makes future routes safe by construction.
    #[test]
    fn unknown_action_requires_token() {
        assert!(action_requires_session_token("vault.notes"));
        assert!(action_requires_session_token("not.an.action"));
        assert!(action_requires_session_token(""));
    }

    /// Search ordering: name matches before username-only matches, each
    /// tier alphabetical (Bitwarden parity with desktop/mobile). An entry
    /// hit by BOTH name and username stays in the high tier.
    #[test]
    fn search_puts_name_matches_before_username_matches() {
        let meta = |name: &str, username: Option<&str>| {
            serde_json::from_value(serde_json::json!({
                "id": uuid::Uuid::new_v4(),
                "name": name,
                "folder_id": null,
                "cipher_type": "login",
                "username": username,
                "tier": "s",
                "key_epoch": 1,
                "update_seq": 1,
                "updated_at": 1,
            }))
            .unwrap()
        };
        let rows = vec![
            meta("Zeta", Some("alice")),
            meta("Alice Web", Some("alice")),
            meta("Mike", Some("alice2")),
        ];
        let out: Vec<String> = baluard_runtime::bridge_policy::organize_meta_matches(rows, "alice")
            .map(|m| m.name)
            .collect();
        // "Alice Web" matches by name AND username and still leads the high
        // tier; the username-only hits follow alphabetically.
        assert_eq!(out, ["Alice Web", "Mike", "Zeta"]);
    }

    /// IPC handshake: pre-field (0) and current clients pass; a client
    /// newer or older than the supported range gets an update message,
    /// never a silent protocol mismatch.
    #[test]
    fn ipc_version_gate_ranges() {
        use super::ipc_version_refusal;
        assert!(ipc_version_refusal(0).is_none(), "absent = pre-field = 1");
        assert!(ipc_version_refusal(baluard_core::IPC_PROTOCOL_VERSION).is_none());
        for foreign in [
            baluard_core::IPC_PROTOCOL_MIN.saturating_sub(1).max(2),
            baluard_core::IPC_PROTOCOL_MAX + 1,
            99,
        ] {
            let msg = ipc_version_refusal(foreign).unwrap();
            assert!(msg.contains("update"), "refusal must name the fix: {msg}");
        }
    }

    /// P6: every exempt action skips the gate; a pinned set of destructive
    /// or secret-bearing actions stays gated (default-deny regression pins).
    #[test]
    fn exempt_and_gated_classification() {
        for a in TOKEN_EXEMPT_ACTIONS {
            assert!(!action_requires_session_token(a), "{a} must be exempt");
        }
        for a in [
            "vault.get",
            "vault.export",
            "vault.trash.purge",
            "vault.change_password",
            "vault.rotate_recovery",
            "settings.get",
            "settings.set",
            "sync.pull",
            "sync.push",
            "sync.conflict.resolve",
            "passkey.list",
            "passkey.delete",
            "device.revoke",
            "vault.pq_status",
            "vault.pq_rotate_epoch",
            "cipher.totp_code",
            "packages.export",
            "packages.import",
            "reveals.export_contact",
            "reveals.export_guest",
            "reveals.open_contact",
            "outbox.publish",
            "outbox.unpublish",
            "outbox.revoke",
            "outbox.list",
            "outbox.link",
            "outbox.links",
            "outbox.forget",
            "outbox.read",
            "outbox.entries",
            "outbox.resync",
            "cipher.set_collection",
            "collections.create",
            "collections.sweep",
            "collections.list",
            "collections.rename",
            "collections.delete",
            "collections.grant",
            "collections.revoke",
            "groups.create",
            "groups.rename",
            "groups.delete",
            "groups.member_add",
            "groups.member_remove",
            "space.prepare",
            "space.flip",
            "space.rotate_root",
            "space.kit_enable",
            "space.kit_disable",
            "space.kit_status",
            "space.settings_set",
            "space.set_purpose",
            "members.set_minor",
            "members.set_role",
            "members.leave",
            "members.leave_list",
            "members.leave_approve",
            "members.contest_cancel",
            "members.replace_device",
            "policies.set",
            "collections.request_access",
            "collections.requests_withdraw",
            "collections.requests_approve",
            "collections.requests_deny",
            "collections.catalog_set",
            "contacts.import_card",
            "contacts.mark_verified",
            "contacts.remove",
            "templates.create",
            "templates.list",
            "templates.delete",
        ] {
            assert!(action_requires_session_token(a), "{a} must be gated");
        }
    }

    /// P6 coverage (§8: every action in exactly one token list). Scans this
    /// file's match-arm literals and asserts: (1) exempt and host lists are
    /// disjoint, (2) every exempt entry is a real dispatchable arm, (3) no
    /// host action leaked into the exempt list. Gated actions are
    /// intentionally unlisted — default-deny covers them.
    #[test]
    fn token_lists_cover_all_dispatched_actions() {
        let src = concat!(
            include_str!("handler.rs"),
            "\n",
            include_str!("../../baluard-runtime/src/wire.rs"),
        );
        // Strip comments so example actions in docs don't pollute the scan.
        let mut cleaned = String::with_capacity(src.len());
        for line in src.lines() {
            let cut = line.find("//").unwrap_or(line.len());
            cleaned.push_str(&line[..cut]);
            cleaned.push('\n');
        }

        // Match-arm literals that are NOT IPC actions (provider names,
        // status strings in provider-sync matches).
        const NON_ACTIONS: &[&str] = &["codeberg", "done", "failed", "github", "gitlab"];

        let exempt: std::collections::BTreeSet<&str> =
            TOKEN_EXEMPT_ACTIONS.iter().copied().collect();
        let host: std::collections::BTreeSet<&str> = HOST_ACTIONS.iter().copied().collect();

        // (1) Disjoint: an action must not be both host-intercepted and
        // per-vault exempt.
        assert!(
            exempt.is_disjoint(&host),
            "EXEMPT and HOST_ACTIONS overlap: {:?}",
            exempt.intersection(&host).collect::<Vec<_>>()
        );

        // (2) Every exempt entry is a real scanned arm (a typo would
        // silently exempt nothing; a moved action leaves a stale entry).
        for a in &exempt {
            assert!(
                cleaned.contains(&format!("\"{a}\" =>")),
                "EXEMPT entry {a} is not a match arm in handler.rs"
            );
        }

        // (3) Every host entry still exists in the dispatcher (typo guard).
        for a in &host {
            assert!(
                src.contains(&format!("\"{a}\"")),
                "HOST_ACTIONS entry {a} not found in handler.rs"
            );
        }

        // (4) No action arm is exempt unless it is a vault-data-free or
        // tokenless-by-nature route. Pin the exact exempt surface: an edit
        // that adds to it must consciously update this test.
        let expected_exempt: &[&str] = &[
            "provider.connect_pat",
            "provider.connect_poll",
            "provider.connect_start",
            "provider.list",
            "provider.oauth_start_web",
            "provider.oauth_status_web",
            "provider.repos",
            "provider.status",
            "provider.disconnect",
            "provider.vault_repos",
            "vault.biometric_status",
            "vault.info",
            "vault.lock",
            "vault.pin_status",
            "vault.hw_status",
        ];
        let expected: std::collections::BTreeSet<&str> = expected_exempt.iter().copied().collect();
        assert_eq!(
            exempt, expected,
            "TOKEN_EXEMPT_ACTIONS changed — every addition widens the pre-token surface; update this test with justification"
        );

        // (5) Non-action allowlist stays minimal and real.
        for n in NON_ACTIONS {
            assert!(
                cleaned.contains(&format!("\"{n}\" =>")) || cleaned.contains(&format!("\"{n}\" |")),
                "NON_ACTIONS entry {n} is not a match arm"
            );
        }
    }

    /// P6 invariant: every action the host dispatcher forwards through the
    /// tokenless sentinel VaultState MUST be exempt — the sentinel has no
    /// session token, so a gated action forwarded there would fail with
    /// "Vault is locked" on every call (this exact bug class was caught in
    /// review for provider.connect_pat / disconnect / repos / vault_repos).
    #[test]
    fn sentinel_forwarded_actions_are_exempt() {
        for a in SENTINEL_FORWARDED_ACTIONS {
            assert!(
                !action_requires_session_token(a),
                "sentinel-forwarded action {a} is not exempt: pre-unlock calls would fail with 'Vault is locked'"
            );
        }
    }

    /// P6 tripwire ordering: a host-only action that reaches route_request
    /// (routing bug) must fail with the INTERNAL tripwire, not a misleading
    /// "vault is locked" token error — the tripwire precedes the token gate.
    /// Also pins default-deny on the tokenless sentinel: a gated action with
    /// no token is rejected, never silently executed.
    /// The contact view's write gate: a valid session token on a
    /// contact-view state still cannot write; reads pass. This is the
    /// "confirm writes are refused" leg of the owner-dies E2E.
    #[tokio::test]
    async fn contact_view_refuses_writes_and_allows_reads() {
        let dir = tempfile::tempdir().unwrap();
        let vault_dir = dir.path().join("v");
        let (handle, _secrets) =
            baluard_core::vault::creation::VaultCreator::new(&vault_dir, "test password 123", "t")
                .kdf_profile(baluard_core::types::KdfProfile::MobileLow)
                .initialize_git(false)
                .execute()
                .unwrap();
        let state = std::sync::Arc::new(VaultState::with_contact_view(handle.path.clone(), true));
        state.spaces().contact_attach(handle).await;
        let token = state.get_session_token().await.unwrap();

        // Write with a valid token: refused before the route dispatch.
        let req = GatewayRequest {
            action: "vault.add".to_string(),
            payload: "{}".to_string(),
            session_token: token,
            ..Default::default()
        };
        let resp = route_request(req, &state).await;
        assert!(
            !resp.success && resp.error_message.contains("read-only"),
            "write must be refused as read-only, got: {:?}",
            resp.error_message
        );

        // Read: allowed.
        let req = GatewayRequest {
            action: "vault.info".to_string(),
            ..Default::default()
        };
        let resp = route_request(req, &state).await;
        assert!(resp.success, "vault.info must pass on a contact view");
    }

    /// BL0009: the export gate must decide from the DECODED payload. serde
    /// resolves JSON escapes, so "out\u005fpath" bypassed the old substring
    /// check while deserializing to a real out_path — the path-transport
    /// export (attacker-chosen passphrase and path) that a read-only token
    /// must never reach.
    #[tokio::test]
    async fn contact_view_export_gate_decodes_escapes() {
        let dir = tempfile::tempdir().unwrap();
        let vault_dir = dir.path().join("v");
        let (handle, _secrets) =
            baluard_core::vault::creation::VaultCreator::new(&vault_dir, "test password 123", "t")
                .kdf_profile(baluard_core::types::KdfProfile::MobileLow)
                .initialize_git(false)
                .execute()
                .unwrap();
        let state = std::sync::Arc::new(VaultState::with_contact_view(handle.path.clone(), true));
        state.spaces().contact_attach(handle).await;
        let token = state.get_session_token().await.unwrap();
        let steal = dir.path().join("steal.enc").display().to_string();
        for payload in [
            format!(
                r#"{{"format":"baluard-encrypted","out_path":"{steal}","passphrase":"reknit-pass"}}"#
            ),
            format!(
                r#"{{"format":"baluard-encrypted","out\u005fpath":"{steal}","passphrase":"reknit-pass"}}"#
            ),
            format!(
                r#"{{"format":"baluard-encrypted","out\u005Fpath":"{steal}","passphrase":"reknit-pass"}}"#
            ),
        ] {
            let req = GatewayRequest {
                action: "vault.export".to_string(),
                payload,
                session_token: token.clone(),
                ..Default::default()
            };
            let resp = route_request(req, &state).await;
            assert!(
                !resp.success && resp.error_message.contains("read-only"),
                "out_path export must be refused as read-only, got: {:?}",
                resp.error_message
            );
        }
        assert!(
            !dir.path().join("steal.enc").exists(),
            "the export must never write the attacker-chosen path"
        );
        // The gate must not over-block: an export without out_path (the
        // summary-only transport) and a raw format token ride past it.
        // Duplicate "out_path" keys fail both parses (derived Deserialize
        // rejects duplicates) and a BOM breaks the '{' sniff, so neither
        // writes a file either.
        for payload in [
            r#"{"format":"baluard-encrypted","passphrase":"reknit-pass"}"#.to_string(),
            "baluard".to_string(),
            format!(
                r#"{{"out_path":"{steal}","out_path":"{steal}","format":"baluard-encrypted","passphrase":"reknit-pass"}}"#
            ),
            format!(
                "\u{feff}{{\"format\":\"baluard-encrypted\",\"out_path\":\"{steal}\",\"passphrase\":\"reknit-pass\"}}"
            ),
        ] {
            let req = GatewayRequest {
                action: "vault.export".to_string(),
                payload,
                session_token: token.clone(),
                ..Default::default()
            };
            let resp = route_request(req, &state).await;
            assert!(
                !resp.error_message.contains("read-only"),
                "gate must not over-block out_path-free exports, got: {:?}",
                resp.error_message
            );
        }
        assert!(
            !dir.path().join("steal.enc").exists(),
            "no over-block leg may write the attacker-chosen path"
        );
    }

    #[tokio::test]
    async fn host_only_action_trips_before_token_gate() {
        let sentinel = std::sync::Arc::new(VaultState::new(std::path::PathBuf::new()));
        for action in HOST_ONLY_ACTIONS {
            let req = GatewayRequest {
                action: (*action).to_string(),
                ..Default::default()
            };
            let resp = route_request(req, &sentinel).await;
            assert!(
                !resp.success && resp.error_message.contains("INTERNAL"),
                "host-only action {action} must trip the INTERNAL wire, got: {:?}",
                resp.error_message
            );
        }
        let req = GatewayRequest {
            action: "vault.get".to_string(),
            ..Default::default()
        };
        let resp = route_request(req, &sentinel).await;
        assert!(!resp.success, "gated action without token must fail");
    }

    /// C11: the exact attack strings the vault.create / clone slug gates
    /// must reject before the `vaults_dir().join(&slug)` path join.
    #[test]
    fn slug_gate_rejects_traversal_and_separators() {
        use baluard_core::vault::slug::validate_slug;
        for attack in [
            "../../tmp/x",
            "..",
            "../escape",
            "a/b",
            "a\\b",
            "../..",
            ".hidden",
            "vault/../other",
            "/etc",
        ] {
            assert!(
                validate_slug(attack).is_err(),
                "slug gate must reject {attack:?}"
            );
        }
        // The synthesized fallback shape and a normal user slug must pass.
        assert!(validate_slug("vault-1a2b3c4d").is_ok());
        assert!(validate_slug("my-vault").is_ok());
    }

    /// Covers the URL forms `sync_disconnect` must extract owner/name from.
    /// If this breaks, the destructive delete-remote path silently no-ops
    /// (returns Err on the now-unparseable URL instead of deleting).
    #[test]
    fn parse_repo_owner_name_handles_common_forms() {
        // SSH (git@)
        assert_eq!(
            parse_repo_owner_name("git@github.com:alice/vault.git"),
            Some(("alice".into(), "vault".into()))
        );
        // HTTPS, no .git
        assert_eq!(
            parse_repo_owner_name("https://gitlab.com/bob/secrets"),
            Some(("bob".into(), "secrets".into()))
        );
        // HTTPS with .git suffix stripped
        assert_eq!(
            parse_repo_owner_name("https://codeberg.org/carol/data.git"),
            Some(("carol".into(), "data".into()))
        );
        // Self-hosted GitLab with a port
        assert_eq!(
            parse_repo_owner_name("https://git.example.com:8443/dan/proj.git"),
            Some(("dan".into(), "proj".into()))
        );
    }

    /// Garbage in -> None out. The caller turns this into an explicit error,
    /// never a silent skip of the destructive op.
    #[test]
    fn parse_repo_owner_name_rejects_garbage() {
        // GitLab subgroup paths refuse rather than delete a truncated
        // (wrong) project path.
        assert_eq!(
            parse_repo_owner_name("https://gitlab.com/group/sub/repo.git"),
            None
        );
        assert_eq!(
            parse_repo_owner_name("git@gitlab.com:group/sub/repo.git"),
            None
        );
        assert_eq!(parse_repo_owner_name("not-a-url"), None);
        assert_eq!(parse_repo_owner_name(""), None);
    }

    /// The manual-delete link offered when provider-side delete fails must
    /// resolve to a real browser URL for both SSH and HTTPS remotes.
    #[test]
    fn repo_web_url_from_remote_handles_common_forms() {
        assert_eq!(
            repo_web_url_from_remote("git@github.com:alice/vault.git"),
            Some("https://github.com/alice/vault".into())
        );
        assert_eq!(
            repo_web_url_from_remote("https://gitlab.com/bob/secrets"),
            Some("https://gitlab.com/bob/secrets".into())
        );
        assert_eq!(
            repo_web_url_from_remote("https://codeberg.org/carol/data.git"),
            Some("https://codeberg.org/carol/data".into())
        );
        assert_eq!(repo_web_url_from_remote("not-a-url"), None);
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn gateway_idle_connection_closes_without_answering() {
        use tokio::io::AsyncReadExt;

        let (server, mut client) = tokio::net::UnixStream::pair().unwrap();
        let host = std::sync::Arc::new(baluard_runtime::VaultHost::new());
        let task = tokio::spawn(super::handle_connection_with_timeout(
            super::IpcStream::Unix(server),
            host,
            std::time::Duration::from_millis(40),
        ));
        let mut buf = [0u8; 16];
        let n = client.read(&mut buf).await.unwrap();
        assert_eq!(n, 0, "idle gateway connection should close with EOF");
        task.await.unwrap().unwrap();
    }
}

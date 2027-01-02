//! Baluard desktop Tauri backend.
//!
//! - Starts baluard-daemon on launch, stops on quit
//! - Window close keeps Baluard running in the tray (configurable in Settings)
//! - Proxies vault operations via Protobuf-over-Unix-socket

use prost::Message;
use serde::{Deserialize, Serialize};
use std::io::Write;
use std::path::PathBuf;
use std::sync::Mutex;
use std::time::Duration;
#[cfg(not(target_os = "linux"))]
use tauri::menu::MenuBuilder;
#[cfg(target_os = "macos")]
use tauri::menu::{MenuItemBuilder, SubmenuBuilder};
#[cfg(not(target_os = "linux"))]
use tauri::tray::{MouseButton, MouseButtonState, TrayIconBuilder, TrayIconEvent};
use tauri::{AppHandle, Emitter, Manager, WindowEvent};
use zeroize::Zeroize;

mod daemon_ctl;
mod deep_link;
// Windows-only consumers (portable_install): on other platforms the
// module still compiles for its tests, with the stage_update chain unreachable.
#[cfg_attr(not(windows), allow(dead_code))]
mod portable_update;
#[cfg(target_os = "linux")]
mod tray_linux;
mod updater;
mod window_geometry;
use updater::{updater_check, updater_install, updater_status};

/// Linux: handle to the ksni tray service plus state the UI path needs.
/// desired_dark remembers the last theme request so a theme event that lands
/// before the D-Bus registration completes is applied once the handle exists.
#[cfg(target_os = "linux")]
struct LinuxTrayState {
    handle: Mutex<Option<ksni::Handle<tray_linux::LinuxTray>>>,
    desired_dark: std::sync::atomic::AtomicBool,
    host_offline: std::sync::Arc<std::sync::atomic::AtomicBool>,
}

/// Maximum response size (32MB — bounds allocation against bogus frames
/// while leaving headroom for large multi-vault or unpaginated responses).
const MAX_RESPONSE_SIZE: u64 = 32 * 1024 * 1024;

/// Generated Protobuf types
mod proto {
    #![allow(dead_code)]
    include!(concat!(env!("OUT_DIR"), "/baluard.auth.rs"));
}

use proto::{GatewayRequest, GatewayResponse};

// ── Daemon child process ──

pub(crate) use tauri_plugin_shell::process::CommandChild;

pub(crate) struct Daemon(pub(crate) Option<CommandChild>);
impl Drop for Daemon {
    fn drop(&mut self) {
        // Send SIGTERM first so daemon can zeroize keys gracefully.
        // CommandChild::kill() sends SIGKILL which bypasses signal handlers.
        #[cfg(unix)]
        {
            if let Some(ref child) = self.0 {
                let pid = child.pid() as i32;
                // SAFETY: pid is our own spawned daemon child; kill only signals.
                unsafe {
                    libc::kill(pid, libc::SIGTERM);
                }
                // Give daemon 200ms to zeroize keys before forcing kill
                std::thread::sleep(Duration::from_millis(200));
            }
        }
        // SIGKILL fallback (or primary on non-Unix)
        // CommandChild::kill() takes ownership
        if let Some(child) = self.0.take() {
            let _ = child.kill();
        }
    }
}

// ── Socket path ──

pub(crate) fn default_socket_path() -> PathBuf {
    baluard_core::paths::socket_path()
}

// ── Wire protocol ──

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

fn decode_varint(data: &[u8]) -> Result<(u64, usize), String> {
    let mut value: u64 = 0;
    let mut shift: u32 = 0;
    let mut i = 0;
    while i < data.len() {
        let byte = data[i];
        value |= ((byte & 0x7F) as u64) << shift;
        i += 1;
        if byte & 0x80 == 0 {
            return Ok((value, i));
        }
        shift += 7;
        if shift >= 70 {
            return Err("Varint overflow".into());
        }
    }
    Err("Incomplete varint".into())
}

pub(crate) fn send_request(action: &str, payload: &str) -> Result<String, String> {
    send_request_with_token(action, payload, "", "").map(|r| r.payload)
}

struct IpcReply {
    payload: String,
    session_token: Option<String>,
    mutated: bool,
}

/// Send a Protobuf request with session token + slug.
/// `slug` (Phase 6 / M2): target vault; empty = active vault.
fn send_request_with_token(
    action: &str,
    payload: &str,
    token: &str,
    slug: &str,
) -> Result<IpcReply, String> {
    let socket = default_socket_path();
    let mut stream = baluard_core::ipc::IpcStream::connect(&socket)
        .map_err(|e| format!("Cannot connect to daemon at {}: {}", socket.display(), e))?;

    // I/O timeouts to prevent UI freeze
    stream
        .set_timeouts(Duration::from_secs(30), Duration::from_secs(5))
        .map_err(|e| format!("Set timeout: {e}"))?;

    let mut req = GatewayRequest {
        action: action.to_string(),
        payload: payload.to_string(),
        session_token: token.to_string(),
        slug: slug.to_string(),
        ipc_version: baluard_core::IPC_PROTOCOL_VERSION,
    };
    let body = zeroize::Zeroizing::new(req.encode_to_vec());
    req.payload.zeroize();
    req.session_token.zeroize();

    let mut header = Vec::with_capacity(10);
    encode_varint(body.len() as u64, &mut header);
    stream
        .write_all(&header)
        .map_err(|e| format!("Write: {e}"))?;
    stream.write_all(&body).map_err(|e| format!("Write: {e}"))?;
    stream.flush().map_err(|e| format!("Flush: {e}"))?;
    stream.shutdown().map_err(|e| format!("Shutdown: {e}"))?;
    drop(body);

    // One length-prefixed response frame; read_to_end would hang on
    // Windows, where the client cannot half-close the pipe.
    let buf = zeroize::Zeroizing::new(
        stream
            .read_frame(MAX_RESPONSE_SIZE as usize)
            .map_err(|e| format!("Read: {e}"))?,
    );
    if buf.is_empty() {
        return Err("Daemon closed connection".into());
    }
    if buf.len() as u64 >= MAX_RESPONSE_SIZE {
        return Err("Response exceeds maximum frame size".into());
    }

    let (resp_len, offset) = decode_varint(&buf)?;
    let end = offset + resp_len as usize;
    if end > buf.len() {
        return Err("Response truncated".into());
    }

    let resp = GatewayResponse::decode(&buf[offset..end]).map_err(|e| format!("Decode: {e}"))?;
    log::debug!("daemon -> action={} success={}", action, resp.success);

    if resp.success {
        let new_token = if resp.session_token.is_empty() {
            None
        } else {
            Some(resp.session_token)
        };
        Ok(IpcReply {
            payload: resp.payload,
            session_token: new_token,
            mutated: resp.mutated,
        })
    } else {
        log::warn!(
            "daemon error: action={} error={}",
            action,
            resp.error_message
        );
        Err(resp.error_message)
    }
}

// ── Tauri commands ──

/// D2: the only daemon actions the desktop UI may issue. Built from the
/// `daemon("...")` call sites in `desktop/src`. The webview is the least-
/// trusted component in this architecture: without this gate every
/// host-level (pre-token) route — including the deliberately CLI-only
/// destructive arms — is reachable from JS. Adding a new action to the UI
/// requires extending this list (a debug-build warning names the action on
/// denial, so a miss is loud in development, not silent in production).
const DESKTOP_ALLOWED_ACTIONS: &[&str] = &[
    // bridge (browser extension pairing)
    "bridge.list",
    "bridge.pair_approve",
    "bridge.pair_start",
    // G24 §4.7 v2: the browser unlock-request banner's poll + consume.
    "bridge.unlock_request",
    "bridge.unlock_request_take",
    "bridge.pending",
    "bridge.revoke",
    // ciphers
    "cipher.totp_code",
    // login-screen join flow (host-level, pre-token): without these the
    // desktop joiner can never produce an intro code (2026-10-01 review).
    "join.introduce",
    "join.poll",
    "vault.active",
    "vault.add",
    "vault.archive",
    "vault.attach_compact",
    "vault.attach_resolve",
    "vault.attach_status",
    "vault.attach_ack",
    "vault.msg_status",
    "vault.msg_ack",
    "vault.msg_compact",
    "vault.standalone_requests",
    "vault.approve_standalone",
    "vault.deny_standalone",
    "vault.enroll_requests",
    "vault.approve_enroll",
    "vault.deny_enroll",
    "vault.begin_remote_enroll",
    "vault.poll_remote_enroll",
    "vault.cancel_remote_enroll",
    "vault.attach_delete",
    "vault.attach_download",
    "vault.attach_upload",
    "vault.avatar.get",
    "vault.avatar.set",
    "vault.delete",
    "vault.get",
    "vault.health",
    "vault.hw_status",
    "vault.hw_enable",
    "vault.hw_disable",
    // Custom-remote probe + hostkey trust (the desktop Sync tab's own-server
    // expansion). Host-level daemon routes; no secrets cross.
    "git.git_probe",
    "git.git_hostkey_trust",
    "vault.hw_set_consent",
    "vault.import",
    "vault.export",
    "vault.list",
    "vault.list_full",
    "vault.list_ids",
    "vault.list_full_batch",
    "vault.trash.purge",
    "vault.trash.restore",
    "vault.unarchive",
    "vault.update",
    // vault lifecycle / unlock
    "vault.create",
    "space.create",
    "vault.info",
    "vault.is_admin_device",
    "vault.lock",
    "vault.open",
    "vault.unlock",
    "vault.reprompt_verify",
    "vault.rotate_recovery",
    // quick unlock
    "vault.biometric_disable",
    "vault.biometric_enable",
    "vault.biometric_status",
    "vault.biometric_unlock",
    "vault.pin_disable",
    "vault.pin_enable",
    "vault.pin_status",
    "vault.pin_unlock",
    // multi-vault
    "vaults.close",
    "vaults.detach",
    "vaults.list",
    "vaults.list_full_all",
    "cipher.set_collection",
    "cipher.convert",
    "collections.create",
    "templates.create",
    "templates.list",
    "templates.delete",
    "collections.sweep",
    "collections.list",
    "collections.rename",
    "collections.delete",
    "collections.grant",
    "collections.revoke",
    // S4-2: group management.
    "groups.list",
    "groups.create",
    "groups.rename",
    "groups.delete",
    "groups.member_add",
    "groups.member_remove",
    // S3-7a: space meta key groundwork.
    "space.prepare",
    "space.status",
    "space.flip",
    "space.rotate_root",
    "space.migrate",
    "space.remote",
    "space.settings",
    "space.settings_set",
    // S4-1: sensitive-op approvals (quorum knob).
    "approvals.list",
    "access.review",
    "activity.timeline",
    "policies.set",
    "policies.list",
    // S4-7: Space Recovery Kit (admin surfaces).
    "space.kit_enable",
    "space.kit_disable",
    "space.kit_status",
    // S2: item-sharing send/receive surfaces.
    "reveals.export_guest",
    "packages.import",
    "reveals.open_contact",
    "reveals.open_guest",
    // S2 UI: address book + contact-flavor send.
    "contacts.list",
    "contacts.my_card",
    "contacts.import_card",
    "contacts.mark_verified",
    "contacts.remove",
    // Legacy Contact owner settings and the contact's read-only kit view.
    "legacy.status",
    "legacy.arm",
    "legacy.close",
    "legacy.resend",
    "legacy.contact_view",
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
    "reveals.export_contact",
    "packages.export",
    // S3-6: request-access JIT surfaces.
    "collections.request_access",
    "collections.requests_mine",
    "collections.requests_withdraw",
    "collections.requests_list",
    "collections.requests_approve",
    "collections.requests_deny",
    "collections.catalog_set",
    "collections.catalog_list",
    // People surface: members, join queue, notices, activity.
    "members.list",
    "members.invite",
    "members.remove",
    "members.reset",
    "members.transfer",
    "members.claim",
    "members.set_email",
    "members.set_role",
    "members.contest_status",
    "members.contest_cancel",
    "requests.list",
    "requests.stage",
    "requests.approve",
    "requests.deny",
    "notices.list",
    "activity.events",
    "activity.refusals",
    // D80: only human administration routes. Agent request, poll, and
    // credential execution stay unavailable to the webview.
    "agents.pending",
    "agents.approve",
    "agents.deny",
    "agents.revoke",
    "agents.list",
    "agents.set_yolo",
    // ADR 0116: MCP agent-access management (pairing, revocation, yolo).
    "mcp.status",
    "mcp.pair",
    "mcp.revoke",
    "mcp.yolo_set",
    // The SSH agent policy is device-local state, not vault data.
    "agent.policy.get",
    "agent.policy.set",
    "agents.audit",
    // Enterprise audit server reporting (device-local, disabled by default).
    "audit.config.get",
    "audit.config.set",
    "audit.flush",
    "vaults.register_local",
    "vaults.discard_orphan",
    "vault.enroll_with_phrase",
    "vaults.switch",
    // clone from provider
    "vault.clone_finalize",
    "vault.clone_progress",
    "vault.clone_start",
    "vault.setup_sync",
    "vault.device_activity",
    // device fleet
    "device.revoke",
    // folders / tags
    "folder.create",
    "folder.delete",
    "folder.rename",
    "tag.delete",
    // passkeys
    "passkey.delete",
    "passkey.rename",
    // settings
    "settings.get",
    "settings.set",
    "locale.save",
    // generator / ssh
    "generator.history_add",
    "generator.history_clear",
    "generator.history_list",
    "ssh.generate_key",
    "favicon.get",
    "favicon.backfill_start",
    "favicon.backfill_cancel",
    "favicon.backfill_status",
    // sync
    "sync.autosync_nudge_pull",
    "sync.autosync_status",
    "sync.conflict",
    "sync.conflict.resolve",
    "sync.removal_notice",
    "sync.disconnect",
    "sync.pull",
    "sync.push",
    "sync.now",
    "sync.status_json",
    "sync.diagnostics",
    "sync.p2p.status",
    "sync.p2p.enable",
    "sync.p2p.disable",
    "sync.p2p.sync",
    // providers (connect flows are desktop UI features: device flow,
    // web sign-in, Advanced-Options PAT, repo picking on clone)
    "provider.connect_start",
    "provider.connect_poll",
    "provider.connect_pat",
    "provider.oauth_start_web",
    "provider.oauth_status_web",
    "provider.vault_repos",
    "provider.create_repo",
    "provider.disconnect",
    "provider.list",
    "provider.status",
    "vault.git_credentials_set",
    "members.replace_device",
];

fn desktop_action_allowed(action: &str) -> bool {
    DESKTOP_ALLOWED_ACTIONS.contains(&action)
}

/// D2: destructive daemon params the desktop never sends. Checked against
/// top-level JSON object keys only — never substrings — so cipher names or
/// note text containing e.g. "force" cannot trip the gate. Non-JSON payloads
/// (raw ids) and non-object JSON (strings/numbers) pass: no such action has
/// these params.
fn payload_has_desktop_forbidden_keys(payload: &str) -> bool {
    serde_json::from_str::<serde_json::Value>(payload)
        .ok()
        .and_then(|v| {
            v.as_object().map(|o| {
                // delete_from_disk/force pass because the daemon's confirm
                // gate (master password, rate-limited) authorizes detach's
                // destructive arms. A compromised webview CAN still delete
                // a vault's local folder without a credential through
                // vaults.discard_orphan — an accepted product decision
                // (local folder deletion is machine-level control), with
                // the daemon guarding wrong-target deletes only.
                // in_path/out_path stay forbidden: the raw-path backup
                // transport is a daemon/CLI capability, and admitting it
                // would hand a compromised webview a file read/write
                // oracle. The webview uses the dedicated save/open Tauri
                // commands instead.
                o.contains_key("in_path") || o.contains_key("out_path")
            })
        })
        .unwrap_or(false)
}

#[derive(Serialize)]
struct DaemonResponse {
    success: bool,
    payload: String,
    error: String,
    mutated: bool,
}

fn session_store_unavailable() -> DaemonResponse {
    DaemonResponse {
        success: false,
        payload: String::new(),
        error: "Vault session store is unavailable; restart the desktop app".into(),
        mutated: false,
    }
}

#[tauri::command]
async fn daemon_request(
    action: String,
    payload: String,
    slug: Option<String>,
    app: AppHandle,
) -> DaemonResponse {
    // D2: the webview gets exactly the action set the UI uses — no more.
    // Checked before any state access so a denial costs nothing.
    if !desktop_action_allowed(&action) {
        #[cfg(debug_assertions)]
        log::warn!("[desktop] D2 deny: action={action} not in DESKTOP_ALLOWED_ACTIONS");
        return DaemonResponse {
            success: false,
            payload: String::new(),
            error: format!("Action '{action}' is not available in the desktop app"),
            mutated: false,
        };
    }
    // D2: raw backup-transport paths are daemon/CLI-only; the webview uses
    // the dedicated save/open Tauri commands.
    if payload_has_desktop_forbidden_keys(&payload) {
        #[cfg(debug_assertions)]
        log::warn!("[desktop] D2 deny: action={action} payload carries a forbidden key");
        return DaemonResponse {
            success: false,
            payload: String::new(),
            error: "This operation is only available through the command line".into(),
            mutated: false,
        };
    }

    let store = app.state::<Mutex<SessionStore>>();
    log::debug!(
        "[desktop] -> action={action} slug={slug:?} payload_len={}",
        payload.len()
    );

    // Resolve the effective slug for THIS request. When the caller omits it,
    // the daemon targets the active vault — but the token check is still
    // per-vault, so we must send the ACTIVE vault's token. Fall back to the
    // tracked active_slug to look it up. (M2/Phase 6: no-slug requests like
    // `vault.list_full` would otherwise send an empty token and be rejected.)
    let active_slug = match store.lock() {
        Ok(st) => st.active_slug.clone(),
        Err(_) => return session_store_unavailable(),
    };
    let effective_slug = slug.clone().or(active_slug.clone());
    let stored_token = effective_slug
        .as_ref()
        .and_then(|s| {
            store
                .lock()
                .unwrap()
                .tokens
                .get(s)
                .map(|z| z.as_str().to_owned())
        })
        .unwrap_or_default();

    let payload = if matches!(
        action.as_str(),
        "vaults.list_full_all"
            | "vault.search"
            | "vaults.switch"
            | "vaults.set_active"
            | "vaults.close"
    ) {
        let tokens_map: serde_json::Map<String, serde_json::Value> = {
            let st = match store.lock() {
                Ok(st) => st,
                Err(_) => return session_store_unavailable(),
            };
            st.tokens
                .iter()
                .map(|(k, v)| (k.clone(), serde_json::Value::String(v.as_str().to_owned())))
                .collect()
        };
        let mut obj = if payload.trim().is_empty() {
            serde_json::Map::new()
        } else {
            serde_json::from_str::<serde_json::Map<String, serde_json::Value>>(&payload)
                .unwrap_or_default()
        };
        obj.entry("tokens".to_string())
            .or_insert_with(|| serde_json::Value::Object(tokens_map));
        serde_json::Value::Object(obj).to_string()
    } else {
        payload
    };

    // The socket read/write is blocking (up to the 30s read timeout). Running
    // it inline stalls the webview event loop — the spinner SolidJS renders
    // never paints. spawn_blocking moves it to the Tokio blocking pool so the
    // main thread keeps servicing paint/input events. This is the single most
    // impactful fix for UI freezes during long ops (sync.pull/push,
    // vault.unlock, git operations).
    let slug_for_call = slug.clone().unwrap_or_default();
    let action_for_call = action.clone();
    let result = tauri::async_runtime::spawn_blocking(move || {
        send_request_with_token(&action_for_call, &payload, &stored_token, &slug_for_call)
    })
    .await;

    // spawn_blocking returns Result<inner, JoinError>; flatten so the inner
    // socket result drives the same token bookkeeping below.
    let socket_result: Result<IpcReply, String> = match result {
        Ok(inner) => inner,
        Err(join_err) => Err(format!("IPC task failed: {join_err}")),
    };

    match socket_result {
        Ok(reply) => {
            let data = reply.payload;
            let new_token = reply.session_token;
            let mutated = reply.mutated;
            log::debug!(
                "[desktop] <- action={action} success=true payload_len={}",
                data.len()
            );
            let mut st = match store.lock() {
                Ok(st) => st,
                Err(_) => return session_store_unavailable(),
            };
            // On lock for a slug, drop that slug's token. On unlock/create,
            // store the returned token under the slug.
            if action == "vault.lock" {
                if let Some(s) = &slug {
                    st.tokens.remove(s);
                    if st.active_slug.as_deref() == Some(s.as_str()) {
                        st.active_slug = None;
                    }
                } else {
                    // No slug: legacy lock-all path. Clear everything.
                    st.tokens.clear();
                    st.active_slug = None;
                }
            } else if let Some(t) = new_token {
                // File the token under the slug. Prefer the explicit slug;
                // otherwise parse it from the response payload (vault.unlock /
                // vault.create always return {slug}). If neither yields a slug,
                // don't store — a slug-less token would never be read back.
                let key = slug.clone().or_else(|| {
                    serde_json::from_str::<serde_json::Value>(&data)
                        .ok()
                        .and_then(|v| v["slug"].as_str().map(String::from))
                });
                if let Some(k) = key {
                    st.tokens.insert(k.clone(), zeroize::Zeroizing::new(t));
                    // Unlock/create make the vault active.
                    st.active_slug = Some(k);
                }
            } else {
                // No new token issued (e.g. vaults.switch flips an already-
                // unlocked vault). Still track the active focus from the
                // response so subsequent slug-less requests resolve right.
                if (action == "vaults.switch" || action == "vaults.set_active")
                    && let Some(a) = serde_json::from_str::<serde_json::Value>(&data)
                        .ok()
                        .and_then(|v| v["active"].as_str().map(String::from))
                {
                    st.active_slug = Some(a);
                }
            }
            DaemonResponse {
                success: true,
                payload: data,
                error: String::new(),
                mutated,
            }
        }
        Err(e) => {
            log::warn!("[desktop] <- action={action} error={e}");
            // A daemon crash mid-session used to leave the app dead until a
            // manual restart (2026-11-04 field report). Fire-and-forget the
            // bring-back: this request already failed and the next poll rides
            // the fresh daemon.
            if e.starts_with("Cannot connect to daemon") {
                let app_for_respawn = app.clone();
                drop(tauri::async_runtime::spawn_blocking(move || {
                    crate::daemon_ctl::ensure_daemon_running(&app_for_respawn);
                }));
            }
            // M1: only drop the TARGETED slug's token on a token/lock error.
            // Clearing the whole map on a slug-less error caused a re-unlock
            // storm across every open vault. For slug-less errors we leave
            // the map alone — the 30s heartbeat + next-request rejection is
            // the backstop. Match the specific daemon error strings, not a
            // bare "locked" substring (too broad — "locked" appears in many
            // unrelated messages).
            let is_token_or_lock_err = e.contains("session token") || e.contains("Vault is locked");
            if is_token_or_lock_err {
                let target = slug.as_ref().or(active_slug.as_ref());
                if let Some(s) = target {
                    let mut st = match store.lock() {
                        Ok(st) => st,
                        Err(_) => return session_store_unavailable(),
                    };
                    st.tokens.remove(s);
                    if st.active_slug.as_deref() == Some(s.as_str()) {
                        st.active_slug = None;
                    }
                }
            }
            DaemonResponse {
                success: false,
                payload: String::new(),
                error: e,
                mutated: false,
            }
        }
    }
}

/// Check if daemon is reachable via ping (avoids phantom connections).
/// D5: async + spawn_blocking — the sync version did a blocking socket
/// read (up to the 30s timeout) on the main UI thread.
#[tauri::command]
async fn daemon_status() -> bool {
    tauri::async_runtime::spawn_blocking(|| send_request("ping", "").is_ok())
        .await
        .unwrap_or(false)
}

/// D79 version handshake: the daemon's build version against the one this
/// app shipped with. The frontend blocks on a mismatch — after an update a
/// stale sidecar must be impossible to talk to, not quietly wrong.
#[tauri::command]
async fn daemon_version() -> serde_json::Value {
    #[cfg(unix)]
    {
        let payload = tauri::async_runtime::spawn_blocking(send_ping_payload)
            .await
            .ok()
            .flatten();
        let version = payload
            .as_deref()
            .and_then(daemon_ctl::version_from_ping_payload)
            .unwrap_or_default();
        let expected = env!("BALUARD_DAEMON_VERSION").to_string();
        serde_json::json!({
            "version": version,
            "expected": expected,
            "matches": !version.is_empty() && version == expected,
        })
    }
    #[cfg(not(unix))]
    {
        serde_json::json!({ "version": "", "expected": "", "matches": true })
    }
}

/// Ping the daemon and return its raw payload (helper for the handshake).
fn send_ping_payload() -> Option<String> {
    send_request("ping", "").ok()
}

/// Reveal the main window once the frontend has finished loading and rendering,
/// avoiding the white flash.
#[tauri::command]
fn show_window(window: tauri::WebviewWindow) {
    #[cfg(target_os = "macos")]
    restore_dock(window.app_handle());
    let _ = window.show();
    let _ = window.set_focus();
    // The webview loaded and rendered: the previous run did NOT die before
    // presenting. Clear the Linux watchdog marker here — logout/shutdown
    // SIGTERMs never reach RunEvent::Exit and must not read as crashes.
    // A start-hidden run writes the marker here instead (first present).
    #[cfg(target_os = "linux")]
    render::on_window_presented();
}

/// Full quit from the frontend keyboard shortcut; Linux and Windows have no
/// native menu, so the tray menu was the only exit path. Mirrors the tray
/// Quit so RunEvent::Exit cleanup runs.
#[tauri::command]
fn exit_app(app: AppHandle) {
    app.exit(0);
}

/// Best-effort save of the main window's on-screen rect into the app config
/// dir; restore_window_geometry reads it back on the next launch.
fn save_window_geometry(app: &AppHandle) {
    let Some(w) = app.get_webview_window("main") else {
        return;
    };
    // Matched coordinate pairs (see window_geometry's contract): Linux's
    // set_position writes the CLIENT origin (GTK move_) so it must pair
    // with inner_position, while macOS/Windows pair the frame origin with
    // outer_position. Size is the client size everywhere. Mismatched pairs
    // drift every close/relaunch cycle (the size pair grew by the title bar).
    #[cfg(target_os = "linux")]
    let (pos, size) = (w.inner_position(), w.inner_size());
    #[cfg(not(target_os = "linux"))]
    let (pos, size) = (w.outer_position(), w.inner_size());
    let (Ok(pos), Ok(size)) = (pos, size) else {
        return;
    };
    let Ok(dir) = app.path().app_config_dir() else {
        return;
    };
    let g = window_geometry::SavedGeometry {
        x: pos.x,
        y: pos.y,
        width: size.width,
        height: size.height,
    };
    let Ok(json) = serde_json::to_string(&g) else {
        return;
    };
    if std::fs::create_dir_all(&dir).is_ok() {
        let _ = std::fs::write(dir.join("window.json"), json);
    }
}

/// Re-apply the last saved rect, clamped into the monitor that contains
/// its center, so a window left off-screen or under a panel reappears
/// reachable. A saved rect from a disconnected screen falls back to the
/// current monitor (safe, not faithful).
fn restore_window_geometry(window: &tauri::WebviewWindow) {
    let Ok(dir) = window.path().app_config_dir() else {
        return;
    };
    let Ok(raw) = std::fs::read_to_string(dir.join("window.json")) else {
        return;
    };
    let Some(saved) = window_geometry::parse_saved(&raw) else {
        return;
    };
    // current_monitor() is unreliable for a never-shown window (unmapped GDK
    // windows report the primary), so pick the screen from the saved rect's
    // center and only fall back to the current monitor when none matches.
    let target = match window.available_monitors() {
        Ok(monitors) => {
            let rects: Vec<_> = monitors
                .iter()
                .map(|m| {
                    let p = m.position();
                    let s = m.size();
                    (p.x, p.y, s.width, s.height)
                })
                .collect();
            match window_geometry::monitor_index_for_center(&rects, &saved) {
                Some(i) => monitors.get(i).cloned(),
                None => window.current_monitor().ok().flatten(),
            }
        }
        Err(_) => window.current_monitor().ok().flatten(),
    };
    let Some(mon) = target else {
        return;
    };
    let mp = mon.position();
    let ms = mon.size();
    let g = window_geometry::clamp_geometry(mp.x, mp.y, ms.width, ms.height, saved);
    let _ = window.set_size(tauri::PhysicalSize::new(g.width, g.height));
    let _ = window.set_position(tauri::PhysicalPosition::new(g.x, g.y));
}

/// D1 + D77: save the recovery-key sheet to a user-chosen file — dialog AND
/// write both Rust-side. Replaces `write_text_file(path, contents)`, which
/// accepted any path from the webview (the "scope" was a comment, not
/// code). The webview passes only the phrase + localized strings; it never
/// holds a filesystem path, and no arbitrary-path write command exists.
/// Rendering for both formats (txt, pdf) lives in baluard-core so every
/// surface shares one implementation; the file lands via `write_secret_file`:
/// 0600 from the first byte, atomic rename, symlinks replaced not followed.
///
/// Returns `Ok(false)` when the user cancels the dialog (no file written,
/// not an error). The blocking dialog + write run on the blocking pool
/// (D5 consistency) so an open dialog parks no async worker for the full
/// user-hesitation window.
#[tauri::command]
async fn save_recovery_phrase(
    app: AppHandle,
    format: String,
    title: String,
    warning: String,
    phrase: String,
    file_stem: Option<String>,
) -> Result<bool, String> {
    use tauri_plugin_dialog::DialogExt;

    let phrase = zeroize::Zeroizing::new(phrase);
    let sheet_format = match format.as_str() {
        "txt" => baluard_core::recovery_sheet::SheetFormat::Txt,
        "pdf" => baluard_core::recovery_sheet::SheetFormat::Pdf,
        other => return Err(format!("Unknown recovery sheet format: {other}")),
    };
    let words: Vec<&str> = phrase.split_whitespace().collect();
    // The sheet layout is a fixed 2x12 grid and phrases are exactly 24 words
    // by construction (BIP-39 256-bit). Fail closed on anything else instead
    // of misrendering or indexing out of bounds.
    if words.len() != 24 {
        return Err(format!(
            "Recovery phrase must have exactly 24 words, got {}",
            words.len()
        ));
    }
    let sheet = baluard_core::recovery_sheet::RecoverySheet {
        title: &title,
        warning: &warning,
        words: &words,
    };
    // Render BEFORE the blocking pool: spawn_blocking needs 'static and the
    // sheet borrows this command's locals. Rendering is microseconds; only
    // the dialog wait + file write belong on the pool. Bonus: the secret
    // String is no longer moved into (and copied across) the closure.
    let bytes = zeroize::Zeroizing::new(match sheet_format {
        baluard_core::recovery_sheet::SheetFormat::Txt => sheet.to_txt().into_bytes(),
        baluard_core::recovery_sheet::SheetFormat::Pdf => sheet.to_pdf(),
    });
    let default_stem = file_stem
        .filter(|s| !s.trim().is_empty())
        .unwrap_or_else(|| "baluard-recovery-phrase".to_string());
    let (filter_name, ext, default_name) = match sheet_format {
        baluard_core::recovery_sheet::SheetFormat::Txt => {
            ("Text", "txt", format!("{default_stem}.txt"))
        }
        baluard_core::recovery_sheet::SheetFormat::Pdf => {
            ("PDF", "pdf", format!("{default_stem}.pdf"))
        }
    };

    let saved = tauri::async_runtime::spawn_blocking(move || -> Result<bool, String> {
        let picked = app
            .dialog()
            .file()
            .add_filter(filter_name, &[ext])
            .set_file_name(default_name)
            .blocking_save_file();

        let path = match picked {
            None => return Ok(false), // user cancelled
            Some(tauri_plugin_dialog::FilePath::Path(p)) => p,
            // Non-file URL (e.g. a remote location): refuse rather than guess.
            Some(_) => return Err("Unsupported save location".into()),
        };

        baluard_core::secret_file::write_secret_file(&path, &bytes).map_err(|e| e.to_string())?;
        Ok(true)
    })
    .await
    .map_err(|e| format!("save task failed: {e}"))??;
    Ok(saved)
}

// ── D4: clipboard concealment marker ──
//
// Adds the platform's "this clipboard entry is sensitive" marker to the
// CURRENT clipboard contents, right after the webview's copy lands, so
// clipboard-history tools and cloud clipboard sync skip the entry:
//   macOS:   org.nspasteboard.ConcealedType (Paste, Maccy, Alfred, ...)
//   Windows: ExcludeClipboardContentFromMonitorProcessing (cloud sync)
//            + CanIncludeInClipboardHistory = 0 (Win10+ clipboard history)
//   Linux:   no cross-desktop marker exists on X11/Wayland (KDE's
//            x-kde-passwordManagerHint cannot be attached to a selection
//            the webview already owns) — the 30s auto-clear is the floor.
// Best-effort by design: failures log, never surface. Concealment layers
// on top of the auto-clear, it does not replace it.
mod clipboard_conceal {
    pub fn mark_current() {
        #[cfg(target_os = "macos")]
        macos_mark();
        #[cfg(target_os = "windows")]
        windows_mark();
        #[cfg(not(any(target_os = "macos", target_os = "windows")))]
        log::debug!("[desktop] clipboard concealment: no platform marker on this OS");
    }

    #[cfg(target_os = "macos")]
    pub fn write_atomic(value: &str) -> bool {
        use objc2_app_kit::NSPasteboard;
        use objc2_foundation::{NSData, NSString};

        let pb = NSPasteboard::generalPasteboard();
        pb.clearContents();
        let utf8 = NSString::from_str("public.utf8-plain-text");
        let text_data = NSData::with_bytes(value.as_bytes());
        if !pb.setData_forType(Some(&text_data), &utf8) {
            return false;
        }
        let concealed = NSString::from_str("org.nspasteboard.ConcealedType");
        let empty = NSData::new();
        let _ = pb.setData_forType(Some(&empty), &concealed);
        true
    }

    #[cfg(target_os = "macos")]
    pub fn clear_if_sha256(expected: &[u8; 32]) {
        use objc2_app_kit::NSPasteboard;
        use objc2_foundation::NSString;
        use sha2::{Digest, Sha256};

        let pb = NSPasteboard::generalPasteboard();
        let utf8 = NSString::from_str("public.utf8-plain-text");
        if let Some(data) = pb.dataForType(&utf8) {
            let bytes = unsafe { data.as_bytes_unchecked() };
            let got: [u8; 32] = Sha256::digest(bytes).into();
            if &got == expected {
                pb.clearContents();
            }
        }
    }

    #[cfg(target_os = "windows")]
    pub fn write_atomic(value: &str) -> bool {
        use std::ffi::c_void;
        #[link(name = "user32")]
        unsafe extern "system" {
            fn OpenClipboard(hwnd_new_owner: *mut c_void) -> i32;
            fn EmptyClipboard() -> i32;
            fn CloseClipboard() -> i32;
            fn RegisterClipboardFormatW(lpsz_format: *const u16) -> u32;
            fn SetClipboardData(u_format: u32, h_mem: *mut c_void) -> *mut c_void;
        }
        #[link(name = "kernel32")]
        unsafe extern "system" {
            fn GlobalAlloc(u_flags: u32, dw_bytes: usize) -> *mut c_void;
            fn GlobalLock(h_mem: *mut c_void) -> *mut c_void;
            fn GlobalUnlock(h_mem: *mut c_void) -> i32;
            fn GlobalFree(h_mem: *mut c_void) -> *mut c_void;
        }
        const CF_UNICODETEXT: u32 = 13;
        const GMEM_MOVEABLE: u32 = 0x0002;
        const GMEM_ZEROINIT: u32 = 0x0040;
        let mut utf16: Vec<u16> = value.encode_utf16().collect();
        utf16.push(0);
        let byte_len = utf16.len() * 2;
        unsafe {
            if OpenClipboard(std::ptr::null_mut()) == 0 {
                return false;
            }
            if EmptyClipboard() == 0 {
                CloseClipboard();
                return false;
            }
            let h_text = GlobalAlloc(GMEM_MOVEABLE | GMEM_ZEROINIT, byte_len);
            if h_text.is_null() {
                CloseClipboard();
                return false;
            }
            let p_text = GlobalLock(h_text);
            if !p_text.is_null() {
                std::ptr::copy_nonoverlapping(utf16.as_ptr(), p_text as *mut u16, utf16.len());
                GlobalUnlock(h_text);
            }
            let wrote = !SetClipboardData(CF_UNICODETEXT, h_text).is_null();
            if !wrote {
                GlobalFree(h_text);
                CloseClipboard();
                return false;
            }
            for name in [
                "ExcludeClipboardContentFromMonitorProcessing",
                "CanIncludeInClipboardHistory",
            ] {
                let mut wide: Vec<u16> = name.encode_utf16().collect();
                wide.push(0);
                let fmt = RegisterClipboardFormatW(wide.as_ptr());
                if fmt != 0 {
                    let h = GlobalAlloc(GMEM_MOVEABLE | GMEM_ZEROINIT, 4);
                    if !h.is_null() {
                        let p = GlobalLock(h);
                        if !p.is_null() {
                            (p as *mut u32).write_unaligned(0);
                            GlobalUnlock(h);
                        }
                        if SetClipboardData(fmt, h).is_null() {
                            GlobalFree(h);
                        }
                    }
                }
            }
            CloseClipboard();
        }
        true
    }

    #[cfg(target_os = "windows")]
    pub fn clear_if_sha256(expected: &[u8; 32]) {
        use sha2::{Digest, Sha256};
        use std::ffi::c_void;
        #[link(name = "user32")]
        unsafe extern "system" {
            fn OpenClipboard(hwnd_new_owner: *mut c_void) -> i32;
            fn EmptyClipboard() -> i32;
            fn CloseClipboard() -> i32;
            fn GetClipboardData(u_format: u32) -> *mut c_void;
        }
        #[link(name = "kernel32")]
        unsafe extern "system" {
            fn GlobalLock(h_mem: *mut c_void) -> *mut c_void;
            fn GlobalUnlock(h_mem: *mut c_void) -> i32;
            fn GlobalSize(h_mem: *mut c_void) -> usize;
        }
        const CF_UNICODETEXT: u32 = 13;
        unsafe {
            if OpenClipboard(std::ptr::null_mut()) == 0 {
                return;
            }
            let h = GetClipboardData(CF_UNICODETEXT);
            let mut matches = false;
            if !h.is_null() {
                let size = GlobalSize(h);
                let ptr = GlobalLock(h);
                if !ptr.is_null() && size >= 2 {
                    let slice = std::slice::from_raw_parts(ptr as *const u16, size / 2);
                    let end = slice.iter().position(|&c| c == 0).unwrap_or(slice.len());
                    let text = String::from_utf16_lossy(&slice[..end]);
                    let got: [u8; 32] = Sha256::digest(text.as_bytes()).into();
                    matches = &got == expected;
                }
                if !ptr.is_null() {
                    GlobalUnlock(h);
                }
            }
            if matches {
                EmptyClipboard();
            }
            CloseClipboard();
        }
    }

    #[cfg(target_os = "macos")]
    fn macos_mark() {
        use objc2_app_kit::NSPasteboard;
        use objc2_foundation::{NSData, NSString};

        let pb = NSPasteboard::generalPasteboard();
        let concealed = NSString::from_str("org.nspasteboard.ConcealedType");
        let empty = NSData::new();
        // NSPasteboardType is a NSString alias; adding the type to the
        // existing pasteboard entry does not clear the copied text.
        if !pb.setData_forType(Some(&empty), &concealed) {
            log::warn!("[desktop] pasteboard refused the ConcealedType marker");
        }
    }

    #[cfg(target_os = "windows")]
    fn windows_mark() {
        // Raw Win32 FFI (stable ABI, immune to windows-crate version churn):
        // add the two documented marker formats to the CURRENT clipboard.
        // SetClipboardData without EmptyClipboard adds a format alongside
        // the webview's text instead of replacing it.
        use std::ffi::c_void;

        #[link(name = "user32")]
        unsafe extern "system" {
            fn OpenClipboard(hwnd_new_owner: *mut c_void) -> i32;
            fn CloseClipboard() -> i32;
            fn RegisterClipboardFormatW(lpsz_format: *const u16) -> u32;
            fn SetClipboardData(u_format: u32, h_mem: *mut c_void) -> *mut c_void;
        }
        #[link(name = "kernel32")]
        unsafe extern "system" {
            fn GlobalAlloc(u_flags: u32, dw_bytes: usize) -> *mut c_void;
            fn GlobalLock(h_mem: *mut c_void) -> *mut c_void;
            fn GlobalUnlock(h_mem: *mut c_void) -> i32;
            fn GlobalFree(h_mem: *mut c_void) -> *mut c_void;
        }
        const GMEM_MOVEABLE: u32 = 0x0002;
        const GMEM_ZEROINIT: u32 = 0x0040;

        for name in [
            "ExcludeClipboardContentFromMonitorProcessing",
            "CanIncludeInClipboardHistory",
        ] {
            let mut wide: Vec<u16> = name.encode_utf16().collect();
            wide.push(0);
            // SAFETY: wide is a NUL-terminated UTF-16 buffer; every handle is checked before use and released on every path.
            unsafe {
                // Transient ownership races are not uncommon on Windows: skip
                // THIS marker, still try the next one.
                if OpenClipboard(std::ptr::null_mut()) == 0 {
                    log::warn!("[desktop] clipboard concealment: OpenClipboard failed");
                    continue;
                }
                let fmt = RegisterClipboardFormatW(wide.as_ptr());
                let mut ok = false;
                if fmt != 0 {
                    // GMEM_ZEROINIT: if GlobalLock ever fails, SetClipboardData
                    // still sees a zeroed block (the marker payload is DWORD 0).
                    let h = GlobalAlloc(GMEM_MOVEABLE | GMEM_ZEROINIT, 4);
                    if !h.is_null() {
                        let p = GlobalLock(h);
                        if !p.is_null() {
                            // DWORD 0 = exclude (CanInclude=0 means excluded;
                            // for Exclude... presence is what matters)
                            (p as *mut u32).write_unaligned(0);
                            GlobalUnlock(h);
                        }
                        if SetClipboardData(fmt, h).is_null() {
                            // Ownership not taken; free to avoid the leak.
                            GlobalFree(h);
                        } else {
                            ok = true;
                        }
                    }
                }
                if !ok {
                    log::warn!("[desktop] clipboard concealment: marker {name} not set");
                }
                CloseClipboard();
            }
        }
    }
}

/// D4: mark the current clipboard entry as concealed (see
/// `clipboard_conceal`). Called from JS right after a secret copy.
#[tauri::command]
async fn clipboard_mark_concealed(app: AppHandle) -> Result<(), String> {
    app.run_on_main_thread(clipboard_conceal::mark_current)
        .map_err(|e| e.to_string())
}

#[tauri::command]
async fn clipboard_write_concealed(
    app: AppHandle,
    value: String,
    auto_clear_ms: u64,
) -> Result<bool, String> {
    let value = zeroize::Zeroizing::new(value);
    #[cfg(not(any(target_os = "macos", target_os = "windows")))]
    {
        let _ = (app, value, auto_clear_ms);
        Ok(false)
    }
    #[cfg(any(target_os = "macos", target_os = "windows"))]
    {
        use sha2::{Digest, Sha256};
        let digest: [u8; 32] = Sha256::digest(value.as_bytes()).into();
        let val_for_write = value.clone();
        let (tx, rx) = std::sync::mpsc::sync_channel(1);
        app.run_on_main_thread(move || {
            let ok = clipboard_conceal::write_atomic(&val_for_write);
            let _ = tx.send(ok);
        })
        .map_err(|e| e.to_string())?;
        let wrote = rx.recv().unwrap_or(false);
        if wrote && auto_clear_ms > 0 {
            let app_clear = app.clone();
            tauri::async_runtime::spawn(async move {
                tokio::time::sleep(std::time::Duration::from_millis(auto_clear_ms)).await;
                let _ = app_clear.run_on_main_thread(move || {
                    clipboard_conceal::clear_if_sha256(&digest);
                });
            });
        }
        Ok(wrote)
    }
}

/// What closing the main window does. Quit lets the close proceed so the
/// RunEvent::Exit path runs the graceful teardown (lock vaults, stop daemon).
#[derive(Debug, PartialEq, Eq)]
enum CloseResponse {
    Hide,
    Minimize,
    Quit,
}

/// Hide-to-tray requires a tray to hide TO. On Linux a GNOME user without a
/// tray extension would otherwise end up with no window and no icon; there
/// the window minimizes instead (GNOME keeps minimized windows reachable in
/// the Activities overview), keeping the daemon and the extension pairing
/// alive exactly as the Run-in-the-background setting promises.
fn close_response(run_in_background: bool, tray_online: bool) -> CloseResponse {
    if !run_in_background {
        CloseResponse::Quit
    } else if tray_online {
        CloseResponse::Hide
    } else {
        CloseResponse::Minimize
    }
}

/// macOS: bring the Dock icon back when a window becomes reachable again
/// (tray click, tray menu, frontend show, Dock Reopen). No-op elsewhere.
#[cfg(target_os = "macos")]
fn restore_dock(app: &AppHandle) {
    let _ = app.set_dock_visibility(true);
}

#[cfg(target_os = "macos")]
fn show_macos_about_panel(app: &AppHandle) {
    use objc2::MainThreadMarker;
    use objc2::rc::Retained;
    use objc2::runtime::AnyObject;
    use objc2_app_kit::{
        NSAboutPanelOptionApplicationName, NSAboutPanelOptionApplicationVersion,
        NSAboutPanelOptionCredits, NSAboutPanelOptionKey, NSApplication, NSLinkAttributeName,
        NSMutableParagraphStyle, NSParagraphStyleAttributeName, NSTextAlignment,
    };
    use objc2_foundation::{NSAttributedString, NSDictionary, NSString, NSURL};

    const PROJECT_URL: &str = "https://baluard.app";

    let Some(mtm) = MainThreadMarker::new() else {
        return;
    };

    let pkg_info = app.package_info();
    let config = app.config();

    let mut keys: Vec<&NSAboutPanelOptionKey> = Vec::new();
    let mut objects: Vec<Retained<AnyObject>> = Vec::new();

    keys.push(unsafe { NSAboutPanelOptionApplicationName });
    objects.push(Retained::into_super(Retained::into_super(
        NSString::from_str(&pkg_info.name),
    )));

    keys.push(unsafe { NSAboutPanelOptionApplicationVersion });
    objects.push(Retained::into_super(Retained::into_super(
        NSString::from_str(&pkg_info.version.to_string()),
    )));

    let copyright_key = NSString::from_str("Copyright");
    if let Some(copyright) = config.bundle.copyright.as_deref() {
        keys.push(&copyright_key);
        objects.push(Retained::into_super(Retained::into_super(
            NSString::from_str(copyright),
        )));
    }

    let url_str = NSString::from_str(PROJECT_URL);
    if let Some(url) = NSURL::URLWithString(&url_str) {
        let paragraph = NSMutableParagraphStyle::new();
        paragraph.setAlignment(NSTextAlignment::Center);

        let attr_keys = unsafe { [NSLinkAttributeName, NSParagraphStyleAttributeName] };
        let attr_values: Vec<Retained<AnyObject>> = vec![
            Retained::into_super(Retained::into_super(url)),
            Retained::into_super(Retained::into_super(Retained::into_super(paragraph))),
        ];
        let attrs = NSDictionary::from_retained_objects(&attr_keys, &attr_values);
        let credits = unsafe { NSAttributedString::new_with_attributes(&url_str, &attrs) };

        keys.push(unsafe { NSAboutPanelOptionCredits });
        objects.push(Retained::into_super(Retained::into_super(credits)));
    }

    let options = NSDictionary::from_retained_objects(&keys, &objects);
    unsafe {
        NSApplication::sharedApplication(mtm).orderFrontStandardAboutPanelWithOptions(&options);
    }
}

/// Whether a functioning tray exists to hide to. None (no state yet, or the
/// ksni service never registered) reads as offline: minimize is always a
/// safe landing, hide is not.
#[cfg(target_os = "linux")]
fn tray_host_online(app: &AppHandle) -> bool {
    app.try_state::<LinuxTrayState>()
        .map(|s| {
            s.handle.lock().map(|g| g.is_some()).unwrap_or(false)
                && !s.host_offline.load(std::sync::atomic::Ordering::Relaxed)
        })
        .unwrap_or(false)
}

#[cfg(not(target_os = "linux"))]
fn tray_host_online(_app: &AppHandle) -> bool {
    true
}

/// Current liveness of the SNI host, so the frontend can show the
/// install-an-extension guidance even when the offline event fired before it
/// started listening (Tauri does not buffer events).
#[cfg(target_os = "linux")]
#[tauri::command]
fn tray_host_offline(app: AppHandle) -> bool {
    !tray_host_online(&app)
}

#[tauri::command]
fn update_tray_icon(_app: AppHandle, _is_dark: bool) -> Result<(), String> {
    #[cfg(target_os = "linux")]
    {
        use std::sync::atomic::Ordering;
        if let Some(state) = _app.try_state::<LinuxTrayState>() {
            state.desired_dark.store(_is_dark, Ordering::Relaxed);
            let handle = state.handle.lock().ok().and_then(|g| g.clone());
            if let Some(handle) = handle {
                tauri::async_runtime::spawn(async move {
                    handle.update(|t| t.set_dark(_is_dark)).await;
                });
            }
        }
        Ok(())
    }
    #[cfg(not(target_os = "linux"))]
    {
        if let Some(tray) = _app.tray_by_id("main") {
            let icon_bytes = if _is_dark {
                include_bytes!("../icons/tray_white.png").as_slice()
            } else {
                include_bytes!("../icons/tray_black.png").as_slice()
            };
            let icon = tauri::image::Image::from_bytes(icon_bytes).map_err(|e| e.to_string())?;
            tray.set_icon(Some(icon)).map_err(|e| e.to_string())?;
        }
        Ok(())
    }
}

/// Stored session tokens obtained from daemon at unlock/create, keyed by
/// vault slug. Per Phase 6, each unlocked vault has its own token; a
/// vault-A token is rejected for any vault-B operation. The frontend keeps
/// a `Map<slug, token>` in lockstep with this.
///
/// `active_slug` tracks which vault the UI is currently focused on. The
/// daemon resolves a slug-less request to the active vault, but it STILL
/// requires that vault's session token — so for a slug-less request we look
/// up the token under `active_slug`. Updated on unlock/create/switch/
/// set_active. Without this, `vault.list_full` (always slug-less) would send
/// an empty token and be rejected with "Invalid session token".
struct SessionStore {
    tokens: std::collections::HashMap<String, zeroize::Zeroizing<String>>,
    active_slug: Option<String>,
}

/// Days-since-epoch to (year, month, day), Howard Hinnant's civil_from_days.
/// No chrono dependency for one filename date stamp.
fn civil_from_days(z: i64) -> (i64, u32, u32) {
    let z = z + 719_468;
    let era = if z >= 0 { z } else { z - 146_096 } / 146_097;
    let doe = (z - era * 146_097) as u64;
    let yoe = (doe - doe / 1460 + doe / 36524 - doe / 146_096) / 365;
    let y = yoe as i64 + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = (doy - (153 * mp + 2) / 5 + 1) as u32;
    let m = if mp < 10 { mp + 3 } else { mp - 9 } as u32;
    (if m <= 2 { y + 1 } else { y }, m, d)
}

fn today_stamp() -> String {
    let days = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_secs() as i64 / 86_400)
        .unwrap_or(0);
    let (y, m, d) = civil_from_days(days);
    format!("{y:04}-{m:02}-{d:02}")
}

/// Resolve the active vault's session material for a direct Rust-side daemon
/// call (the backup commands below). Errors when nothing is unlocked — the
/// dialogs only make sense inside an open vault anyway.
fn active_session(app: &AppHandle) -> Result<(String, String), String> {
    let store = app.state::<Mutex<SessionStore>>();
    let st = store
        .lock()
        .map_err(|_| "Vault session store is unavailable".to_string())?;
    let slug = st.active_slug.clone().ok_or("No active vault")?;
    let token = st
        .tokens
        .get(&slug)
        .map(|z| z.as_str().to_owned())
        .unwrap_or_default();
    Ok((token, slug))
}

/// Encrypted backup result for the webview: whether a file landed, how many
/// bytes, and the auto-verify entry count for the "checked" toast.
#[derive(serde::Serialize)]
struct BackupSaveResult {
    saved: bool,
    written_bytes: u64,
    entries: u32,
}

/// Plain-export result for the webview: whether a file landed and its size.
#[derive(serde::Serialize)]
struct ExportSaveResult {
    saved: bool,
    written_bytes: u64,
}

/// D1/D77 pattern extended to plain exports: the save dialog AND the daemon
/// round-trip AND the file write all happen Rust-side. The webview passes
/// only the format ("baluard" | "bw-csv"); it never holds a filesystem path
/// nor the exported plaintext — the old Blob download carried no 0600 and
/// handed the whole vault plaintext to webview memory. The export string is
/// zeroized once written; a user cancel is Ok(saved=false), not an error.
#[tauri::command]
async fn export_save_plain(app: AppHandle, format: String) -> Result<ExportSaveResult, String> {
    let is_csv = match format.as_str() {
        "baluard" => false,
        "bw-csv" => true,
        _ => return Err("Unknown export format".to_string()),
    };
    let (token, slug) = active_session(&app)?;
    let default_name = if is_csv {
        format!("baluard-logins-{}.csv", today_stamp())
    } else {
        format!("baluard-backup-{}.json", today_stamp())
    };
    tauri::async_runtime::spawn_blocking(move || {
        use tauri_plugin_dialog::DialogExt;
        let picked = app
            .dialog()
            .file()
            .add_filter(
                if is_csv {
                    "Spreadsheet (logins only)"
                } else {
                    "Baluard backup"
                },
                if is_csv { &["csv"] } else { &["json"] },
            )
            .set_file_name(&default_name)
            .blocking_save_file();
        let out_path = match picked {
            None => {
                return Ok(ExportSaveResult {
                    saved: false,
                    written_bytes: 0,
                });
            }
            Some(tauri_plugin_dialog::FilePath::Path(p)) => p,
            Some(_) => return Err("Unsupported save location".to_string()),
        };
        let payload = if is_csv {
            r#"{"format":"bw-csv"}"#.to_string()
        } else {
            r#"{"format":"baluard"}"#.to_string()
        };
        let data = send_request_with_token("vault.export", &payload, &token, &slug)?.payload;
        // The response payload IS the exported plaintext; scrub it once the
        // 0600 write lands (the whole-vault-plaintext lesson from §9).
        let data = zeroize::Zeroizing::new(data);
        baluard_core::secret_file::write_secret_file(&out_path, data.as_bytes())
            .map_err(|e| format!("Export write failed: {e}"))?;
        Ok(ExportSaveResult {
            saved: true,
            written_bytes: data.len() as u64,
        })
    })
    .await
    .map_err(|e| format!("Export task failed: {e}"))?
}

/// D1/D77 pattern for backups: the save dialog AND the daemon round-trip AND
/// the file write all happen Rust-side. The webview passes only the
/// passphrase; it never holds a filesystem path and never receives container
/// bytes. Container bytes returned by the daemon are written 0600 via
/// write_secret_file; a user cancel is Ok(saved=false), not an error.
#[tauri::command]
async fn backup_save_encrypted(
    app: AppHandle,
    passphrase: String,
) -> Result<BackupSaveResult, String> {
    let (token, slug) = active_session(&app)?;
    let default_name = format!("baluard-backup-{}.bldbak", today_stamp());
    tauri::async_runtime::spawn_blocking(move || {
        use tauri_plugin_dialog::DialogExt;
        let picked = app
            .dialog()
            .file()
            .add_filter("Baluard backup", &["bldbak"])
            .set_file_name(&default_name)
            .blocking_save_file();
        let out_path = match picked {
            None => {
                return Ok(BackupSaveResult {
                    saved: false,
                    written_bytes: 0,
                    entries: 0,
                });
            }
            Some(tauri_plugin_dialog::FilePath::Path(p)) => p,
            Some(_) => return Err("Unsupported save location".to_string()),
        };
        // The passphrase lives only in a zeroized wrapper and the payload
        // carrying it is scrubbed after the request (§8).
        let passphrase = zeroize::Zeroizing::new(passphrase);
        let payload = zeroize::Zeroizing::new(
            serde_json::json!({
                "format": "baluard-encrypted",
                "passphrase": passphrase.as_str(),
                "out_path": out_path.to_string_lossy(),
            })
            .to_string(),
        );
        let data = send_request_with_token("vault.export", &payload, &token, &slug)?.payload;
        drop(payload);
        let v: serde_json::Value =
            serde_json::from_str(&data).map_err(|e| format!("Unexpected export response: {e}"))?;
        Ok(BackupSaveResult {
            saved: true,
            written_bytes: v["written_bytes"].as_u64().unwrap_or(0),
            entries: v["entries"].as_u64().unwrap_or(0) as u32,
        })
    })
    .await
    .map_err(|e| format!("Backup task failed: {e}"))?
}

/// Legacy Contact: pick the kit letter and hand its text to the
/// webview. The letter is the plaintext part of the file plus a sealed
/// body — nothing here is secret until the passphrase opens it, so the
/// text may cross the bridge (the D2 file gate stays: the dialog and
/// the read both live in Rust).
#[tauri::command]
async fn legacy_read_letter(app: AppHandle) -> Result<Option<String>, String> {
    tauri::async_runtime::spawn_blocking(move || {
        use tauri_plugin_dialog::DialogExt;
        let picked = app
            .dialog()
            .file()
            .add_filter("Baluard legacy kit", &["bldlegacy"])
            .blocking_pick_file();
        let path = match picked {
            None => return Ok(None),
            Some(tauri_plugin_dialog::FilePath::Path(p)) => p,
            Some(_) => return Err("Unsupported file location".to_string()),
        };
        let text =
            std::fs::read_to_string(&path).map_err(|e| format!("Could not read the kit: {e}"))?;
        Ok(Some(text))
    })
    .await
    .map_err(|e| format!("Kit task failed: {e}"))?
}

/// Encrypted-backup import: Rust-side open dialog, daemon reads the file
/// from the path. Returns None when the user cancels the dialog; otherwise
/// the daemon import summary JSON. Errors carry the daemon message — the
/// generic "wrong password or damaged file" among them.
#[tauri::command]
async fn backup_import_encrypted(
    app: AppHandle,
    passphrase: String,
) -> Result<Option<String>, String> {
    let (token, slug) = active_session(&app)?;
    tauri::async_runtime::spawn_blocking(move || {
        use tauri_plugin_dialog::DialogExt;
        let picked = app
            .dialog()
            .file()
            .add_filter("Baluard backup", &["bldbak"])
            .blocking_pick_file();
        let in_path = match picked {
            None => return Ok(None),
            Some(tauri_plugin_dialog::FilePath::Path(p)) => p,
            Some(_) => return Err("Unsupported file location".to_string()),
        };
        // The passphrase lives only in a zeroized wrapper and the payload
        // carrying it is scrubbed after the request (§8).
        let passphrase = zeroize::Zeroizing::new(passphrase);
        let payload = zeroize::Zeroizing::new(
            serde_json::json!({
                "format": "baluard-encrypted",
                "passphrase": passphrase.as_str(),
                "in_path": in_path.to_string_lossy(),
            })
            .to_string(),
        );
        let data = send_request_with_token("vault.import", &payload, &token, &slug)?.payload;
        drop(payload);
        Ok(Some(data))
    })
    .await
    .map_err(|e| format!("Import task failed: {e}"))?
}

/// Phase 6 / T15 / M4: blur-lock debounce state.
///
/// `WindowEvent::Focused(false)` fires on every focus loss (alt-tab, native
/// file dialogs, Spotlight, even tooltips). Locking all vaults on each would
/// be punishing for a daily driver. We arm a short debounce: on blur, set
/// `blurred` and schedule a lock after `BLUR_LOCK_DELAY`; if focus returns
/// within that window (transient blur), the pending lock is aborted. Genuine
/// app-switches (blurred longer than the delay) still lock.
struct BlurLockState {
    blurred: std::sync::atomic::AtomicBool,
    pending: std::sync::Mutex<Option<tauri::async_runtime::JoinHandle<()>>>,
}

/// Debounce window for blur-triggered lock-all. Transient blurs (menus,
/// tooltips, brief alt-tab) within this window do NOT lock; genuine
/// app-switches (blurred longer) do. Tuned for password-manager UX: short
/// enough to be secure, long enough to ignore UI chatter.
const BLUR_LOCK_DELAY: std::time::Duration = std::time::Duration::from_millis(1500);

// ── Desktop app preferences (app-global, pre-unlock) ──
//
// Lives at <data_dir>/desktop-prefs.json in plaintext. Unlike VaultSettings
// (per-vault, encrypted), these are client-level behaviors that must apply on
// the login screen and across every vault. The background preference is not
// a vault property, so it does not belong in settings.enc.

fn default_true() -> bool {
    true
}

fn default_system() -> String {
    "system".to_string()
}

fn default_en() -> String {
    "en".to_string()
}

/// App-global desktop preferences. Plaintext on disk; no secrets.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub(crate) struct DesktopPrefs {
    /// Keep Baluard running after the window closes: close hides to the tray
    /// (daemon + browser extension stay alive). Off, closing quits the app.
    /// Default on — it preserves the pre-setting close behavior, and the
    /// browser extension pairs with the daemon this keeps alive.
    #[serde(default = "default_true")]
    run_in_background: bool,
    /// macOS only: with run-in-background on, closing also hides the Dock
    /// icon so Baluard lives only in the system tray until a window opens
    /// again. Windows/Linux need no pref — a hidden window has no taskbar
    /// entry. Default off: the Dock icon is the standard macOS reopen
    /// affordance.
    #[serde(default)]
    close_to_tray: bool,
    /// Start with the window hidden (tray-only launch). Applies to every
    /// launch, system-login autostart included; the tray restores the
    /// window. Default off.
    #[serde(default)]
    start_hidden: bool,
    /// Let the window appear in screenshots and screen recordings. Default
    /// off: content protection (tao maps it to NSWindowSharingType.none on
    /// macOS and SetWindowDisplayAffinity on Windows) hides the window from
    /// OS capture APIs. Hygiene control, not a security boundary: it does
    /// not stop software that already runs as the user.
    #[serde(default)]
    allow_screenshots: bool,
    /// Linux compatible-rendering preference. `None` = automatic (decided
    /// at each launch from GPU detection + crash recovery). `Some(true)`
    /// forces the WebKitGTK workaround on, `Some(false)` forces it off.
    /// See the `render` module for the decision order.
    #[serde(default)]
    compatible_rendering: Option<bool>,
    /// UI theme ("system", "light", or "dark").
    #[serde(default = "default_system")]
    theme: String,
    /// UI locale tag (e.g. "en", "es", "fr", "pt").
    #[serde(default = "default_en")]
    locale: String,
    /// Automatic update check opt-out (D79): true unless the user disables it.
    #[serde(default = "default_true")]
    updater_auto_checks: bool,
    /// Unix epoch ms of the last update check, if any.
    #[serde(default)]
    updater_last_check_at: Option<u64>,
    /// Optional updater channel opt-in ("stable", "beta", "preview").
    /// `None` derives the channel from the running version.
    #[serde(default)]
    pub(crate) updater_channel: Option<String>,
    /// One-time non-Mac tray close hint shown.
    #[serde(default)]
    tray_hint_shown: bool,
    /// Per-provider 2FA clone warning dismissals.
    #[serde(default)]
    clone_warned: std::collections::HashMap<String, bool>,
    /// Sidebar categories collapsed state.
    #[serde(default)]
    categories_collapsed: bool,
}

// Manual Default: the derived impl would give run_in_background = false,
// while the serde field default only fills missing keys in an EXISTING file —
// so fresh installs (no desktop-prefs.json) and corrupt files would load OFF,
// reversing the intended close behavior. Default and serde default must agree.
impl Default for DesktopPrefs {
    fn default() -> Self {
        Self {
            run_in_background: true,
            close_to_tray: false,
            start_hidden: false,
            compatible_rendering: None,
            allow_screenshots: false,
            theme: default_system(),
            locale: default_en(),
            updater_auto_checks: true,
            updater_last_check_at: None,
            updater_channel: None,
            tray_hint_shown: false,
            clone_warned: std::collections::HashMap::new(),
            categories_collapsed: false,
        }
    }
}

/// Capture-exclusion decision: protected unless the user allows screenshots.
/// Single source for the setup hook and the toggle command so the two can
/// never disagree.
fn window_capture_protected(prefs: &DesktopPrefs) -> bool {
    !prefs.allow_screenshots
}

fn desktop_prefs_path() -> std::path::PathBuf {
    baluard_core::paths::data_dir().join("desktop-prefs.json")
}

/// Load desktop prefs; missing/corrupt file falls back to the default
/// (run-in-background on). Never propagates an error — a bad prefs file must
/// not block app launch.
pub(crate) fn load_desktop_prefs() -> DesktopPrefs {
    match std::fs::read_to_string(desktop_prefs_path()) {
        Ok(s) => serde_json::from_str(&s).unwrap_or_default(),
        Err(_) => DesktopPrefs::default(),
    }
}

#[cfg(test)]
mod desktop_prefs_tests {
    use super::DesktopPrefs;

    // The serde field default only fills a MISSING key inside an existing
    // file; the in-memory Default is what missing/corrupt files actually get.
    // These two must agree on run_in_background = true (regression: the
    // derived Default silently shipped close-quits to fresh installs).

    #[test]
    fn in_memory_default_is_run_in_background_on() {
        let d = DesktopPrefs::default();
        assert!(d.run_in_background);
        assert!(d.updater_auto_checks);
        assert_eq!(d.theme, "system");
        assert_eq!(d.locale, "en");
    }

    #[test]
    fn empty_json_object_matches_in_memory_default() {
        let parsed: DesktopPrefs = serde_json::from_str("{}").unwrap();
        let def = DesktopPrefs::default();
        assert_eq!(parsed.run_in_background, def.run_in_background);
        assert_eq!(parsed.theme, def.theme);
        assert_eq!(parsed.locale, def.locale);
        assert_eq!(parsed.updater_auto_checks, def.updater_auto_checks);
        assert_eq!(parsed.updater_last_check_at, def.updater_last_check_at);
        assert_eq!(parsed.updater_channel, def.updater_channel);
        assert_eq!(parsed.tray_hint_shown, def.tray_hint_shown);
        assert_eq!(parsed.clone_warned, def.clone_warned);
        assert_eq!(parsed.categories_collapsed, def.categories_collapsed);
    }

    #[test]
    fn normalize_updater_channel_rejects_unknown_values() {
        assert_eq!(super::normalize_updater_channel(None).unwrap(), None);
        assert_eq!(
            super::normalize_updater_channel(Some("preview".into())).unwrap(),
            Some("preview".into())
        );
        assert!(super::normalize_updater_channel(Some("evil-tag".into())).is_err());
    }

    #[test]
    fn close_quits_when_background_off_even_with_tray() {
        assert_eq!(
            super::close_response(false, true),
            super::CloseResponse::Quit
        );
        assert_eq!(
            super::close_response(false, false),
            super::CloseResponse::Quit
        );
    }

    #[test]
    fn online_tray_hides_and_offline_tray_minimizes_when_background_on() {
        assert_eq!(
            super::close_response(true, true),
            super::CloseResponse::Hide
        );
        // The stranding guard: no tray host must never produce a hidden
        // window with no icon.
        assert_eq!(
            super::close_response(true, false),
            super::CloseResponse::Minimize
        );
    }
    #[test]
    fn empty_json_object_defaults_to_on() {
        let prefs: DesktopPrefs = serde_json::from_str("{}").unwrap();
        assert!(prefs.run_in_background);
    }

    #[test]
    fn legacy_tray_only_key_defaults_to_on_regardless_of_its_value() {
        for v in ["{\"tray_only\": true}", "{\"tray_only\": false}"] {
            let prefs: DesktopPrefs = serde_json::from_str(v).unwrap();
            assert!(prefs.run_in_background, "input: {v}");
        }
    }

    #[test]
    fn explicit_false_still_wins() {
        let prefs: DesktopPrefs = serde_json::from_str("{\"run_in_background\": false}").unwrap();
        assert!(!prefs.run_in_background);
    }

    #[test]
    fn close_to_tray_defaults_off_and_parses_on() {
        assert!(!DesktopPrefs::default().close_to_tray);
        let empty: DesktopPrefs = serde_json::from_str("{}").unwrap();
        assert!(!empty.close_to_tray, "missing key must stay opt-in");
        let on: DesktopPrefs = serde_json::from_str("{\"close_to_tray\": true}").unwrap();
        assert!(on.close_to_tray);
        assert!(on.run_in_background, "unrelated defaults must survive");
    }

    #[test]
    fn capture_protection_truth_table_tracks_allow_screenshots() {
        assert!(super::window_capture_protected(&DesktopPrefs::default()));
        let empty: DesktopPrefs = serde_json::from_str("{}").unwrap();
        assert!(super::window_capture_protected(&empty));
        let mut on = DesktopPrefs::default();
        on.allow_screenshots = true;
        assert!(!super::window_capture_protected(&on));
    }

    #[test]
    fn allow_screenshots_defaults_off_and_parses_on() {
        assert!(!DesktopPrefs::default().allow_screenshots);
        let empty: DesktopPrefs = serde_json::from_str("{}").unwrap();
        assert!(!empty.allow_screenshots, "missing key must stay protected");
        let on: DesktopPrefs = serde_json::from_str("{\"allow_screenshots\": true}").unwrap();
        assert!(on.allow_screenshots, "explicit opt-in must win");
        assert!(on.run_in_background, "unrelated defaults must survive");
    }

    #[test]
    fn run_in_background_true_parses_and_compatible_rendering_defaults_to_auto() {
        let prefs: DesktopPrefs = serde_json::from_str("{\"run_in_background\": true}").unwrap();
        assert!(prefs.run_in_background);
        assert_eq!(prefs.compatible_rendering, None);
    }

    #[test]
    fn start_hidden_defaults_off_and_parses_on() {
        assert!(!DesktopPrefs::default().start_hidden);
        let empty: DesktopPrefs = serde_json::from_str("{}").unwrap();
        assert!(!empty.start_hidden, "missing key must stay opt-in");
        let on: DesktopPrefs = serde_json::from_str("{\"start_hidden\": true}").unwrap();
        assert!(on.start_hidden);
        assert!(on.run_in_background, "unrelated defaults must survive");
    }
}

/// Persist desktop prefs. Best-effort: logs on failure but does not abort —
/// the in-memory apply still takes effect for this session.
fn save_desktop_prefs(prefs: &DesktopPrefs) -> Result<(), String> {
    let path = desktop_prefs_path();
    std::fs::create_dir_all(path.parent().unwrap_or_else(|| std::path::Path::new(".")))
        .map_err(|e| format!("prefs dir create failed: {e}"))?;
    let json =
        serde_json::to_string_pretty(prefs).map_err(|e| format!("prefs serialize failed: {e}"))?;
    std::fs::write(&path, json).map_err(|e| format!("prefs write failed: {e}"))
}

/// Toggle allow-screenshots: persist and apply to the running window right
/// away (unlike run-in-background, which waits for the next close). The save
/// error surfaces so the UI can roll back instead of claiming a pref that the
/// next launch would silently drop.
#[tauri::command]
async fn set_allow_screenshots(app: AppHandle, enabled: bool) -> Result<(), String> {
    // Load-mutate-save: the prefs struct carries more than one field;
    // reconstructing it here would silently wipe the others.
    let mut prefs = tauri::async_runtime::spawn_blocking(load_desktop_prefs)
        .await
        .unwrap_or_default();
    prefs.allow_screenshots = enabled;
    let protected = window_capture_protected(&prefs);
    tauri::async_runtime::spawn_blocking(move || save_desktop_prefs(&prefs))
        .await
        .map_err(|e| format!("prefs save task failed: {e}"))??;
    let win = app
        .get_webview_window("main")
        .ok_or_else(|| "main window not found".to_string())?;
    win.set_content_protected(protected)
        .map_err(|e| e.to_string())
}

/// One hosted tether-relay instance (ADR 0114 decision 6: self-hosting is
/// the desktop answer to "no CLI"). Sending on `stop` flips the watch the
/// relay's party loops select on, so live sessions end with the toggle.
struct HostedRelay {
    stop: tokio::sync::oneshot::Sender<()>,
    listen: std::net::SocketAddr,
}

/// Push the peer-to-peer status line into the tray menus. The frontend
/// maps daemon `sync.p2p.status` to a short label and calls this; the
/// menu item itself stays disabled (status, not a button).
#[tauri::command]
async fn tray_set_p2p(app: tauri::AppHandle, label: String) -> Result<(), String> {
    #[cfg(target_os = "linux")]
    {
        if let Some(handle) = app
            .try_state::<LinuxTrayState>()
            .and_then(|s| s.handle.lock().ok().and_then(|g| g.clone()))
        {
            let _ = handle.update(|t| t.p2p_status = label).await;
        }
    }
    #[cfg(not(target_os = "linux"))]
    {
        if let Some(item) = app
            .try_state::<std::sync::Mutex<Option<tauri::menu::MenuItem<tauri::Wry>>>>()
            .and_then(|s| s.lock().ok().and_then(|g| g.clone()))
        {
            let _ = item.set_text(label);
        }
    }
    Ok(())
}

#[tauri::command]
async fn relay_host_start(
    app: tauri::AppHandle,
    port: Option<u16>,
    trust_proxy: Option<bool>,
) -> Result<String, String> {
    // Bind before taking the state lock so no std-Mutex guard is held
    // across an await (the command future must stay Send).
    let addr = std::net::SocketAddr::from(([127, 0, 0, 1], port.unwrap_or(6010)));
    let listener = tokio::net::TcpListener::bind(addr)
        .await
        .map_err(|e| format!("Cannot bind {addr}: {e}"))?;
    let bound = listener.local_addr().map_err(|e| e.to_string())?;
    let (stop_tx, stop_rx) = tokio::sync::oneshot::channel::<()>();
    let hosted = app.state::<std::sync::Mutex<Option<HostedRelay>>>();
    let mut guard = hosted
        .lock()
        .map_err(|_| "relay state poisoned".to_string())?;
    if guard.is_some() {
        return Err("Relay is already running".into());
    }
    // Proxy front ends set X-Forwarded-For; without the flag every
    // visitor shares the proxy's per-IP room budget.
    let mut config = baluard_relay::RelayConfig::new(bound);
    config.trust_proxy = trust_proxy.unwrap_or(false);
    tokio::spawn(async move {
        let _ = baluard_relay::serve_on(listener, config, async {
            let _ = stop_rx.await;
        })
        .await;
    });
    *guard = Some(HostedRelay {
        stop: stop_tx,
        listen: bound,
    });
    Ok(bound.to_string())
}

#[tauri::command]
async fn relay_host_stop(app: tauri::AppHandle) -> Result<(), String> {
    let hosted = app.state::<std::sync::Mutex<Option<HostedRelay>>>();
    let mut guard = hosted
        .lock()
        .map_err(|_| "relay state poisoned".to_string())?;
    match guard.take() {
        Some(hosted) => {
            let _ = hosted.stop.send(());
            Ok(())
        }
        None => Err("Relay is not running".into()),
    }
}

#[tauri::command]
async fn relay_host_status(app: tauri::AppHandle) -> Option<String> {
    let hosted = app.state::<std::sync::Mutex<Option<HostedRelay>>>();
    let guard = hosted.lock().ok()?;
    guard.as_ref().map(|h| h.listen.to_string())
}

#[derive(Debug, Default, Deserialize)]
struct DesktopPrefsPatch {
    theme: Option<String>,
    locale: Option<String>,
    updater_auto_checks: Option<bool>,
    updater_last_check_at: Option<u64>,
    tray_hint_shown: Option<bool>,
    clone_warned: Option<std::collections::HashMap<String, bool>>,
    categories_collapsed: Option<bool>,
}

fn normalize_updater_channel(channel: Option<String>) -> Result<Option<String>, String> {
    match channel.as_deref() {
        None => Ok(None),
        Some("stable" | "beta" | "preview") => Ok(channel),
        Some(other) => Err(format!("Unsupported updater channel: {other}")),
    }
}

/// Patch WebView-migrated desktop preferences in desktop-prefs.json.
#[tauri::command]
async fn update_desktop_prefs(patch: DesktopPrefsPatch) -> Result<DesktopPrefs, String> {
    let mut prefs = tauri::async_runtime::spawn_blocking(load_desktop_prefs)
        .await
        .unwrap_or_default();
    if let Some(theme) = patch.theme {
        prefs.theme = theme;
    }
    if let Some(locale) = patch.locale {
        prefs.locale = locale;
    }
    if let Some(auto) = patch.updater_auto_checks {
        prefs.updater_auto_checks = auto;
    }
    if let Some(last) = patch.updater_last_check_at {
        prefs.updater_last_check_at = Some(last);
    }
    if let Some(shown) = patch.tray_hint_shown {
        prefs.tray_hint_shown = shown;
    }
    if let Some(warned) = patch.clone_warned {
        prefs.clone_warned.extend(warned);
    }
    if let Some(collapsed) = patch.categories_collapsed {
        prefs.categories_collapsed = collapsed;
    }
    let saved = prefs.clone();
    let _ = tauri::async_runtime::spawn_blocking(move || save_desktop_prefs(&saved)).await;
    Ok(prefs)
}

/// Opt into or clear an explicit updater channel ("stable", "beta", "preview", or null).
#[tauri::command]
async fn set_updater_channel(channel: Option<String>) -> Result<(), String> {
    let normalized = normalize_updater_channel(channel)?;
    let mut prefs = tauri::async_runtime::spawn_blocking(load_desktop_prefs)
        .await
        .unwrap_or_default();
    prefs.updater_channel = normalized;
    let _ = tauri::async_runtime::spawn_blocking(move || save_desktop_prefs(&prefs)).await;
    Ok(())
}

/// Load the stored desktop prefs (window-behavior toggles) for the UI.
#[tauri::command]
async fn get_desktop_prefs() -> DesktopPrefs {
    tauri::async_runtime::spawn_blocking(load_desktop_prefs)
        .await
        .unwrap_or_default()
}

/// Toggle run-in-background: persist. Takes effect on the next window close,
/// so there is no immediate OS state to apply.
#[tauri::command]
async fn set_run_in_background(enabled: bool) -> Result<(), String> {
    // Load-mutate-save: the prefs struct carries more than one field;
    // reconstructing it here would silently wipe the others.
    let mut prefs = tauri::async_runtime::spawn_blocking(load_desktop_prefs)
        .await
        .unwrap_or_default();
    prefs.run_in_background = enabled;
    let _ = tauri::async_runtime::spawn_blocking(move || save_desktop_prefs(&prefs)).await;
    Ok(())
}

/// Toggle close-to-tray (macOS: also hide the Dock icon while the app runs
/// in the background). Persists; applies on the next window close.
#[tauri::command]
async fn set_close_to_tray(enabled: bool) -> Result<(), String> {
    let mut prefs = tauri::async_runtime::spawn_blocking(load_desktop_prefs)
        .await
        .unwrap_or_default();
    prefs.close_to_tray = enabled;
    let _ = tauri::async_runtime::spawn_blocking(move || save_desktop_prefs(&prefs)).await;
    Ok(())
}

/// Toggle start-hidden (tray-only launch). Persists; applies on the next
/// launch, system-login autostart included. The OS autostart registration
/// itself is managed by the autostart plugin, not this pref.
#[tauri::command]
async fn set_start_hidden(enabled: bool) -> Result<(), String> {
    let mut prefs = tauri::async_runtime::spawn_blocking(load_desktop_prefs)
        .await
        .unwrap_or_default();
    prefs.start_hidden = enabled;
    let _ = tauri::async_runtime::spawn_blocking(move || save_desktop_prefs(&prefs)).await;
    Ok(())
}

// ── Linux compatible rendering (WebKitGTK DMABUF workaround) ──
//
// WebKitGTK's DMABUF renderer blank-windows or corrupts on some Linux GPU
// stacks (proprietary NVIDIA most commonly; see Tauri's "Linux Graphics
// Issues" doc). The standard fix is WEBKIT_DISABLE_DMABUF_RENDERER=1.
// Baluard decides it here so non-technical users never touch env vars.
//
// Decision order at launch:
//   1. user/distro env var set  → never touched, reported as-is
//   2. explicit pref            → Some(true)/Some(false) wins
//   3. automatic                → proprietary NVIDIA present, OR the
//                                 previous run never presented a window
//                                 (crash marker). The recovery trigger is
//                                 session-only and surfaced on the login
//                                 screen; making it permanent is a
//                                 Settings toggle.
//
// Marker semantics: written at every Linux launch, cleared the moment the
// frontend calls `show_window` (webview loaded and rendered — the failure
// signal is "died before presenting", not merely "ended uncleanly": logout
// and shutdown SIGTERM the app and must not read as crashes). `RunEvent::Exit`
// clears it too, as a backstop for sessions that never reached the frontend.
#[cfg(target_os = "linux")]
mod render {
    use std::sync::atomic::{AtomicBool, Ordering};

    /// Workaround active for this session (env var on or pref on).
    pub static ACTIVE: AtomicBool = AtomicBool::new(false);
    /// The crash-recovery heuristic triggered THIS session (implies ACTIVE).
    pub static RECOVERY: AtomicBool = AtomicBool::new(false);
    /// This run started with the window hidden (start_hidden pref).
    pub static HIDDEN_START: AtomicBool = AtomicBool::new(false);

    fn marker_path() -> std::path::PathBuf {
        baluard_core::paths::data_dir().join("render-watchdog.flag")
    }

    fn nvidia_proprietary_present() -> bool {
        std::path::Path::new("/proc/driver/nvidia/version").exists()
            || std::path::Path::new("/sys/module/nvidia").exists()
    }

    /// Decide + apply. Must run before the Tauri Builder: it is the only
    /// safe point for `env::set_var` (unsafe in edition 2024, no concurrent
    /// threads yet) and WebKitGTK reads the variable at renderer init.
    /// Returns whether the workaround is active.
    pub fn init() -> bool {
        if let Some(v) = std::env::var_os("WEBKIT_DISABLE_DMABUF_RENDERER") {
            let on = v == "1";
            ACTIVE.store(on, Ordering::Relaxed);
            return on;
        }
        let prefs = super::load_desktop_prefs();
        let saw_marker = marker_path().exists();
        let enable = match prefs.compatible_rendering {
            Some(v) => v,
            None => {
                let heuristic = nvidia_proprietary_present() || saw_marker;
                RECOVERY.store(heuristic && saw_marker, Ordering::Relaxed);
                heuristic
            }
        };
        if enable {
            // SAFETY: single-threaded startup — called from `run()` before
            // the Tauri Builder spawns any thread or loads WebKitGTK.
            unsafe {
                std::env::set_var("WEBKIT_DISABLE_DMABUF_RENDERER", "1");
            }
        }
        ACTIVE.store(enable, Ordering::Relaxed);
        enable
    }

    /// Crash marker: written at every Linux launch, cleared when the
    /// window presents (`show_window`) or on clean exit (`RunEvent::Exit`).
    /// Presence at the NEXT launch means the previous run died before it
    /// ever rendered — the blank-window signature. Constant content, no
    /// secrets. Parent dir is created on demand: a first-run crash must
    /// still leave the marker behind.
    pub fn write_marker() {
        let path = marker_path();
        if let Some(parent) = path.parent() {
            let _ = std::fs::create_dir_all(parent);
        }
        let _ = std::fs::write(&path, b"1");
    }

    pub fn clear_marker() {
        let _ = std::fs::remove_file(marker_path());
    }

    /// First window presentation of a run. A start-hidden run presents
    /// nothing at launch, so its crash marker is written HERE, not at
    /// launch: a hidden run killed before its first Show must not read as
    /// a rendering crash, while a blank-window crash after the first Show
    /// still leaves the marker for the next launch. Normal runs keep the
    /// launch-write, present-clears order.
    pub fn on_window_presented() {
        if HIDDEN_START.load(Ordering::Relaxed) {
            write_marker();
        } else {
            clear_marker();
        }
    }
}

/// Linux rendering state for the UI: drives the login-screen recovery
/// notice and the Settings toggle. One round trip covers both.
#[derive(Debug, Serialize)]
struct RenderState {
    linux: bool,
    active: bool,
    recovery: bool,
    setting: Option<bool>,
}

#[tauri::command]
fn get_render_state() -> RenderState {
    #[cfg(target_os = "linux")]
    {
        RenderState {
            linux: true,
            active: render::ACTIVE.load(std::sync::atomic::Ordering::Relaxed),
            recovery: render::RECOVERY.load(std::sync::atomic::Ordering::Relaxed),
            setting: load_desktop_prefs().compatible_rendering,
        }
    }
    #[cfg(not(target_os = "linux"))]
    {
        RenderState {
            linux: false,
            active: false,
            recovery: false,
            setting: None,
        }
    }
}

/// Persist the compatible-rendering preference. `None` = automatic.
/// WebKitGTK reads the env var at renderer init, so the change applies on
/// the NEXT launch; the UI says so. Never an OS call, never fails visibly.
#[tauri::command]
async fn set_compatible_rendering(value: Option<bool>) {
    let mut prefs = tauri::async_runtime::spawn_blocking(load_desktop_prefs)
        .await
        .unwrap_or_default();
    prefs.compatible_rendering = value;
    let _ = tauri::async_runtime::spawn_blocking(move || save_desktop_prefs(&prefs)).await;
}

// ── App entry ──

#[cfg_attr(mobile, tauri::mobile_entry_point)]
/// True once the Tauri app reports Ready: past that point, Windows panics
/// go to the default handler instead of the startup error box.
#[cfg(target_os = "windows")]
static STARTUP_DONE: std::sync::atomic::AtomicBool = std::sync::atomic::AtomicBool::new(false);

pub fn run() {
    // Windows: the launcher spawns the desktop detached and exits, so a
    // failed webview environment creation would panic and die silently
    // behind windows_subsystem="windows" (ADR0128 fallback dialog). The
    // hook covers startup only: past Ready, panics go to the default
    // handler (workers must not pop modal boxes), and the default hook
    // stays chained so logging is not lost.
    #[cfg(target_os = "windows")]
    {
        static STARTUP_DONE: std::sync::atomic::AtomicBool =
            std::sync::atomic::AtomicBool::new(false);
        let default_hook = std::panic::take_hook();
        std::panic::set_hook(Box::new(move |info| {
            if !STARTUP_DONE.load(std::sync::atomic::Ordering::Relaxed) {
                let detail = info
                    .payload()
                    .downcast_ref::<String>()
                    .map(|s| s.as_str())
                    .or_else(|| info.payload().downcast_ref::<&str>().copied())
                    .unwrap_or("unknown error");
                native_error_box(&format!(
                    "Baluard failed to start.\n\n{detail}\n\nIf this mentions the WebView2 runtime, try reinstalling it from microsoft.com (search: WebView2 runtime)."
                ));
            }
            default_hook(info);
        }));
    }
    // Linux: decide the WebKitGTK rendering workaround first (see the
    // `render` module). Must precede the Builder: set_var is unsafe in
    // edition 2024 and only safe pre-thread-spawn, and WebKitGTK reads the
    // variable when the webview initializes.
    #[cfg(target_os = "linux")]
    {
        if render::init() {
            eprintln!("[desktop] compatible rendering enabled (WEBKIT_DISABLE_DMABUF_RENDERER=1)");
        }
        // init() already consumed the previous run's marker above. A
        // start-hidden run writes its marker on the first window
        // presentation instead (render::on_window_presented), so a hidden
        // run killed before its first Show never reads as a crash.
        let hidden = load_desktop_prefs().start_hidden;
        render::HIDDEN_START.store(hidden, std::sync::atomic::Ordering::Relaxed);
        if !hidden {
            render::write_marker();
        }
    }

    #[tauri::command]
    fn notify_agent_request(
        app: tauri::AppHandle,
        title: String,
        body: String,
    ) -> Result<(), String> {
        use tauri_plugin_notification::NotificationExt;
        app.notification()
            .builder()
            .title(title)
            .body(body)
            .show()
            .map_err(|e| e.to_string())
    }

    let builder = tauri::Builder::default();
    #[cfg(feature = "smoke")]
    let builder = builder.plugin(tauri_plugin_wdio_webdriver::init());
    builder
        // Single instance must register first: on Windows and Linux a deep
        // link relaunches the app and this plugin hands the URL to the
        // running window (macOS delivers it as an event instead).
        .plugin(tauri_plugin_single_instance::init(|app, argv, _cwd| {
            // A plain second launch must surface the existing window instead
            // of dying silently (macOS covers this via RunEvent::Reopen;
            // Linux and Windows have no other path). Unminimize first: on
            // Windows SetForegroundWindow does not restore a minimized one.
            if let Some(w) = app.get_webview_window("main") {
                let _ = w.unminimize();
                let _ = w.show();
                let _ = w.set_focus();
            }
            for arg in argv {
                if arg.starts_with("baluard://") {
                    deep_link::emit_deep_link(app, &arg);
                }
            }
        }))
        .plugin(tauri_plugin_deep_link::init())
        .plugin(tauri_plugin_autostart::init(
            tauri_plugin_autostart::MacosLauncher::LaunchAgent,
            None,
        ))
        .plugin(tauri_plugin_opener::init())
        .plugin(tauri_plugin_shell::init())
        .plugin(tauri_plugin_biometry::init())
        .plugin(tauri_plugin_dialog::init())
        .plugin(tauri_plugin_notification::init())
        .plugin(tauri_plugin_updater::Builder::new().build())
        .on_menu_event(|app, event| {
            match event.id().as_ref() {
                #[cfg(target_os = "macos")]
                "about-baluard" => {
                    show_macos_about_panel(app);
                }
                "check-updates" => {
                    let _ = app.emit("menu:check-updates", ());
                }
                "settings" => {
                    let _ = app.emit("menu:open-settings", ());
                }
                "sync-vault" => {
                    let _ = app.emit("menu:sync-vault", ());
                }
                _ => {}
            }
        })
        .manage(Mutex::new(None::<Daemon>))
        .manage(std::sync::Mutex::new(None::<HostedRelay>))
        .manage(Mutex::new(SessionStore {
            tokens: std::collections::HashMap::new(),
            active_slug: None,
        }))
        .manage(BlurLockState {
            blurred: std::sync::atomic::AtomicBool::new(false),
            pending: std::sync::Mutex::new(None),
        })
        .setup(|app| {
            if let Some(w) = app.get_webview_window("main") {
                // Capture protection on unless the stored pref allows
                // screenshots; the set_allow_screenshots command keeps the
                // running window in sync with later toggles.
                let _ = w.set_content_protected(window_capture_protected(&load_desktop_prefs()));
            }
            // Deep links: macOS (and mobile) deliver scheme opens as events on
            // the running instance; the single-instance hook above covers the
            // relaunch path on Windows and Linux. Windows needs the per-user
            // scheme registration done once from the installed app.
            {
                use tauri_plugin_deep_link::DeepLinkExt;
                #[cfg(windows)]
                if let Err(e) = app.deep_link().register("baluard") {
                    log::warn!("deep link scheme registration failed: {e}");
                }
                let handle = app.handle().clone();
                app.deep_link().on_open_url(move |event| {
                    for url in event.urls() {
                        deep_link::emit_deep_link(&handle, url.as_str());
                    }
                });
            }
            // Always log to file for debuggability.
            // BALUARD_LOG_DIR overrides log directory; defaults to socket dir.
            // BALUARD_DEBUG=1 enables Debug level; otherwise Warn.
            let log_dir = if let Ok(dir) = std::env::var("BALUARD_LOG_DIR") {
                std::path::PathBuf::from(dir)
            } else {
                // A named pipe has no filesystem parent to log next to.
                #[cfg(windows)]
                let fallback = baluard_core::paths::log_dir();
                #[cfg(not(windows))]
                let fallback = default_socket_path().parent()
                    .expect("socket path has parent").to_path_buf();
                fallback
            };
            let _ = std::fs::create_dir_all(&log_dir);

            let level = if std::env::var("BALUARD_DEBUG").unwrap_or_default() == "1" {
                log::LevelFilter::Debug
            } else {
                log::LevelFilter::Warn
            };

            app.handle().plugin(
                tauri_plugin_log::Builder::default()
                    .level(level)
                    .target(tauri_plugin_log::Target::new(
                        tauri_plugin_log::TargetKind::Folder {
                            path: log_dir,
                            file_name: Some("desktop.log".into()),
                        },
                    ))
                    .rotation_strategy(tauri_plugin_log::RotationStrategy::KeepOne)
                    .build(),
            )?;

            // D79: adopt a healthy same-version daemon, replace a stale or
            // unresponsive one, otherwise spawn the bundled sidecar. The
            // lifecycle rules (version handshake, adopt-vs-kill, rollback
            // respawn) live in daemon_ctl so the updater shares them.
            #[cfg(unix)]
            daemon_ctl::start_daemon(app.handle())?;

            // Set window icon explicitly so it shows correctly in alt+tab / cmd+tab
            // even during dev mode (bundle icons only apply to installed apps).
            if let Some(w) = app.get_webview_window("main") {
                let icon = tauri::image::Image::from_bytes(
                    include_bytes!("../icons/128x128.png")
                )?;
                w.set_icon(icon)?;
            }

            // System tray
            #[cfg(target_os = "linux")]
            {
                use ksni::TrayMethods;
                use std::sync::atomic::AtomicBool;
                use std::sync::Arc;
                use tray_linux::LinuxTray;
                // Start dark: SNI has no reliable light/dark signal on most
                // hosts, the theme listener corrects it, and GNOME's top bar
                // is dark — where the light glyph is the visible one.
                let state = LinuxTrayState {
                    handle: Mutex::new(None),
                    desired_dark: AtomicBool::new(true),
                    host_offline: Arc::new(AtomicBool::new(false)),
                };
                app.manage(state);
                let app_handle = app.handle().clone();
                let host_offline = app.state::<LinuxTrayState>().host_offline.clone();
                tauri::async_runtime::spawn(async move {
                    // assume_sni_available routes a missing StatusNotifier
                    // host to watcher_offline instead of failing the spawn,
                    // so installing an extension later lights the icon up
                    // without restarting Baluard.
                    match LinuxTray::new(app_handle.clone(), true, host_offline)
                        .assume_sni_available(true)
                        .spawn()
                        .await
                    {
                        Ok(handle) => {
                            let state = app_handle.state::<LinuxTrayState>();
                            let wanted = state
                                .desired_dark
                                .load(std::sync::atomic::Ordering::Relaxed);
                            // update returns None once the service is gone.
                            if handle.update(|t| t.set_dark(wanted)).await.is_none() {
                                log::debug!("[desktop] linux tray service gone before theme apply");
                            }
                            if let Ok(mut g) = state.handle.lock() {
                                *g = Some(handle);
                            }
                        }
                        Err(e) => log::warn!("[desktop] linux tray failed: {e}"),
                    }
                });
            }
            #[cfg(not(target_os = "linux"))]
            {
                let show = tauri::menu::MenuItem::with_id(app, "show", "Show", true, None::<&str>)?;
                let p2p_status =
                    tauri::menu::MenuItem::with_id(app, "p2p-status", "P2P sync: off", false, None::<&str>)?;
                let quit = tauri::menu::MenuItem::with_id(app, "quit", "Quit", true, None::<&str>)?;
                let menu = MenuBuilder::new(app)
                    .item(&show)
                    .separator()
                    .item(&p2p_status)
                    .separator()
                    .item(&quit)
                    .build()?;
                app.manage(std::sync::Mutex::new(Some(p2p_status)));

                let tray_icon = tauri::image::Image::from_bytes(
                    include_bytes!("../icons/tray_black.png")
                )?;

                let _tray = TrayIconBuilder::with_id("main")
                    .icon(tray_icon)
                    .icon_as_template(true)
                    .tooltip("Baluard")
                    .menu(&menu)
                    .show_menu_on_left_click(false)
                    .on_menu_event(|app, event| match event.id.as_ref() {
                        "show" => {
                            #[cfg(target_os = "macos")]
                            restore_dock(app);
                            if let Some(w) = app.get_webview_window("main") {
                                let _ = w.show();
                                let _ = w.set_focus();
                            }
                        }
                        "quit" => app.exit(0),
                        _ => {}
                    })
                    .on_tray_icon_event(|tray, event| {
                        if let TrayIconEvent::Click {
                            button: MouseButton::Left,
                            button_state: MouseButtonState::Up,
                            ..
                        } = event
                        {
                            let app = tray.app_handle();
                            #[cfg(target_os = "macos")]
                            restore_dock(&app);
                            if let Some(w) = app.get_webview_window("main") {
                                let _ = w.show();
                                let _ = w.set_focus();
                            }
                        }
                    })
                    .build(app)?;
            }

            // Native macOS Application Menu
            #[cfg(target_os = "macos")]
            {
                let pkg_info = app.package_info();
                // Custom item instead of predefined about: muda ignores AboutMetadata::website
                // on macOS and passes credits as plain text without NSLinkAttributeName.
                let about = MenuItemBuilder::with_id("about-baluard", format!("About {}", pkg_info.name))
                    .build(app)?;

                let check_updates = MenuItemBuilder::with_id("check-updates", "Check for Updates...")
                    .build(app)?;
                let settings = MenuItemBuilder::with_id("settings", "Settings...")
                    .accelerator("CmdOrCtrl+,")
                    .build(app)?;

                let app_menu = SubmenuBuilder::new(app, &pkg_info.name)
                    .item(&about)
                    .separator()
                    .item(&check_updates)
                    .separator()
                    .item(&settings)
                    .separator()
                    .services()
                    .separator()
                    .hide()
                    .hide_others()
                    .show_all()
                    .separator()
                    .quit()
                    .build()?;

                let file_menu = SubmenuBuilder::new(app, "File")
                    .item(&MenuItemBuilder::with_id("sync-vault", "Sync Vault")
                        .accelerator("CmdOrCtrl+R")
                        .build(app)?)
                    .separator()
                    .close_window()
                    .build()?;

                let edit_menu = SubmenuBuilder::new(app, "Edit")
                    .undo()
                    .redo()
                    .separator()
                    .cut()
                    .copy()
                    .paste()
                    .select_all()
                    .build()?;

                let view_menu = SubmenuBuilder::new(app, "View")
                    .fullscreen()
                    .build()?;

                let window_menu = SubmenuBuilder::new(app, "Window")
                    .minimize()
                    .maximize()
                    .separator()
                    .close_window()
                    .build()?;

                let app_bar_menu = MenuBuilder::new(app)
                    .items(&[&app_menu, &file_menu, &edit_menu, &view_menu, &window_menu])
                    .build()?;

                app.set_menu(app_bar_menu)?;
            }

            // Record the rendering decision in the log now that the file
            // logger is attached (the decision itself happened in run(),
            // before the builder).
            #[cfg(target_os = "linux")]
            if render::ACTIVE.load(std::sync::atomic::Ordering::Relaxed) {
                log::info!(
                    "[desktop] compatible rendering active (recovery={})",
                    render::RECOVERY.load(std::sync::atomic::Ordering::Relaxed)
                );
            }

            if let Some(w) = app.get_webview_window("main") {
                restore_window_geometry(&w);
            }

            Ok(())
        })
        // Window events → defensive (policy-driven) lock.
        //
        // Phase 6 / T15: when the main window loses focus (app resign-active)
        // we ask the daemon to lock only the vaults whose timeout policy is
        // `Immediately`. Other policies (Minutes / OnAppExit) are
        // honored: backgrounding the app alone no longer forces a lock.
        // Close follows the Run-in-the-background setting.
        //
        // NOTE: OS suspend / screen-lock hooks are platform-specific and
        // not yet wired here. Tauri v2 has no cross-platform power-event
        // API; the remaining pieces are:
        //   macOS:  NSWorkspaceDidSleepNotification / NSWorkspaceScreensDidSleepNotification
        //   Linux:  org.freedesktop.login1.Manager PrepareForSleep (D-Bus)
        //   Windows: WM_POWERBROADCAST (PBT_APMQUERYSUSPEND) / SessionSwitch (WTS_SESSION_LOCK)
        // Window blur covers the common "switched away from the app" case
        // today; the OS hooks above are the follow-up.
        .on_window_event(|window, event| {
            match event {
                WindowEvent::CloseRequested { api, .. } => {
                    // Remember the rect so the next launch can clamp it back
                    // into view (window_geometry). The RunEvent::Exit arm also
                    // saves, but the hide path never exits.
                    save_window_geometry(window.app_handle());
                    let prefs = load_desktop_prefs();
                    let response = close_response(
                        prefs.run_in_background,
                        tray_host_online(window.app_handle()),
                    );
                    match response {
                        CloseResponse::Quit => {
                            // Let the close proceed; the RunEvent::Exit path
                            // runs the graceful teardown (lock vaults, stop
                            // daemon).
                        }
                        CloseResponse::Hide => {
                            api.prevent_close();
                            let _ = window.hide();
                            // close-to-tray: only the tray represents the app
                            // (Windows/Linux taskbars drop hidden windows anyway)
                            #[cfg(target_os = "macos")]
                            if prefs.close_to_tray {
                                let _ = window
                                    .app_handle()
                                    .set_dock_visibility(false);
                            }
                        }
                        CloseResponse::Minimize => {
                            api.prevent_close();
                            let _ = window.minimize();
                        }
                    }
                }
                WindowEvent::Focused(false) => {
                    // M4: arm a debounced lock-all. Transient blurs (menus,
                    // tooltips, brief alt-tab) cancel before the delay elapses;
                    // genuine app-switches lock after BLUR_LOCK_DELAY.
                    let app = window.app_handle();
                    if let Some(blur) = app.try_state::<BlurLockState>() {
                        blur.blurred
                            .store(true, std::sync::atomic::Ordering::Relaxed);
                        // Cancel any previously-armed lock.
                        if let Ok(mut pending) = blur.pending.lock()
                            && let Some(handle) = pending.take()
                        {
                            handle.abort();
                        }
                        // The whole debounce (sleep + recheck + lock + clear)
                        // runs on the blocking pool. This avoids needing
                        // `tokio::time::sleep` (tokio is not a direct dep of
                        // this crate; `tauri::async_runtime` doesn't re-export
                        // its timer) and keeps the synchronous `send_request`
                        // off the async runtime. `abort()` cancels the thread
                        // (the JoinHandle, not the OS thread) — the sleep may
                        // run to completion on abort, but the blurred flag is
                        // rechecked before locking so an aborted-then-focused
                        // window won't spuriously lock.
                        let app_handle = app.clone();
                        let handle = tauri::async_runtime::spawn(async move {
                            let app_for_blocking = app_handle.clone();
                            let _ = tauri::async_runtime::spawn_blocking(
                                move || -> bool {
                                    std::thread::sleep(BLUR_LOCK_DELAY);
                                    // Re-check the flag: a Focused(true) during
                                    // the sleep sets it to false + aborts us.
                                    let Some(blur) =
                                        app_for_blocking.try_state::<BlurLockState>()
                                    else {
                                        return false;
                                    };
                                    if !blur
                                        .blurred
                                        .load(std::sync::atomic::Ordering::Relaxed)
                                    {
                                        return false;
                                    }
                                    match send_request("vaults.on_app_blur", "") {
                                        Ok(body) => {
                                            let slugs = serde_json::from_str::<serde_json::Value>(&body)
                                                .ok()
                                                .and_then(|v| {
                                                    serde_json::from_value::<Vec<String>>(
                                                        v["slugs"].clone(),
                                                    )
                                                    .ok()
                                                })
                                                .unwrap_or_default();
                                            log::info!(
                                                "[desktop] window blur (debounced) → on_app_blur locked {}",
                                                slugs.len()
                                            );
                                            if !slugs.is_empty() {
                                                let _ = app_for_blocking
                                                    .emit("baluard://blur-locked", &slugs);
                                            }
                                        }
                                        Err(e) => log::warn!("[desktop] on_app_blur failed: {e}"),
                                    }
                                    true
                                },
                            )
                            .await;
                            // NOTE: we deliberately do NOT clear the per-vault
                            // token cache here. `on_app_blur` only locks vaults
                            // whose policy is `Immediately`; a `Minutes`/`Never`
                            // vault stays unlocked and must keep its token.
                            // Clearing all tokens would make unlocked vaults
                            // appear locked (empty token → daemon rejection).
                            // The daemon remains authoritative; the frontend's
                            // 30s heartbeat re-syncs per-vault presence.
                        });
                        if let Ok(mut pending) = blur.pending.lock() {
                            *pending = Some(handle);
                        }
                    }
                }
                WindowEvent::Focused(true) => {
                    // Focus returned: cancel any pending blur-lock and clear
                    // the blurred flag.
                    if let Some(blur) = window.app_handle().try_state::<BlurLockState>() {
                        blur.blurred
                            .store(false, std::sync::atomic::Ordering::Relaxed);
                        if let Ok(mut pending) = blur.pending.lock()
                            && let Some(handle) = pending.take()
                        {
                            handle.abort();
                        }
                    }
                }
                _ => {}
            }
        })
        .invoke_handler(tauri::generate_handler![
            daemon_request,
            daemon_status,
            daemon_version,
            notify_agent_request,
            updater_status,
            updater_check,
            updater_install,
            update_desktop_prefs,
            set_updater_channel,
            show_window,
            exit_app,
            update_tray_icon,
            #[cfg(target_os = "linux")]
            tray_host_offline,
            save_recovery_phrase,
            backup_save_encrypted,
            legacy_read_letter,
            backup_import_encrypted,
            export_save_plain,
            clipboard_mark_concealed,
            clipboard_write_concealed,
            get_desktop_prefs,
            tray_set_p2p,
            relay_host_start,
            relay_host_stop,
            relay_host_status,
            set_run_in_background,
            set_close_to_tray,
            set_start_hidden,
            set_allow_screenshots,
            get_render_state,
            set_compatible_rendering
        ])
        .build(tauri::generate_context!())
        .expect("error while building tauri application")
        .run(|app_handle, event| {
            // The startup panic hook stops covering panics once the app
            // is Ready: worker threads panicking later must not pop modal
            // boxes.
            #[cfg(target_os = "windows")]
            if let tauri::RunEvent::Ready = event {
                STARTUP_DONE.store(true, std::sync::atomic::Ordering::Relaxed);
            }
            // macOS: clicking the dock icon while the app is already running
            // (its window hidden to tray on close) fires RunEvent::Reopen.
            // Without this handler the app stays hidden — only the tray icon
            // restored it. Show + focus the main window on reopen. Showing an
            // already-visible window is a harmless no-op, so we don't gate on
            // `has_open_windows` (which stays true while the window exists but
            // is hidden, making it an unreliable visibility signal here).
            // RunEvent::Reopen exists only on macOS (cfg-gated upstream), so
            // the arm is gated to match; other platforms match nothing here.
            #[cfg(target_os = "macos")]
            if let tauri::RunEvent::Reopen { .. } = event {
                restore_dock(app_handle);
                if let Some(w) = app_handle.get_webview_window("main") {
                    let _ = w.show();
                    let _ = w.set_focus();
                }
            }
            // D79: stop the daemon BEFORE the process tears down: SIGTERM,
            // then wait for real exit (the old Drop-only path slept 200ms and
            // hoped). An adopted daemon (started by the CLI or the browser
            // extension) is locked over the socket instead of killed.
            if let tauri::RunEvent::Exit = event {
                // Save last before teardown: Ctrl+Q and the tray Quit skip
                // CloseRequested, so the exit path is the only save that
                // covers every quit route. Harmless on the close-quits route
                // too (CloseRequested already saved; the window may be gone,
                // in which case this saves nothing).
                save_window_geometry(app_handle);
                daemon_ctl::on_app_exit(app_handle.state::<Mutex<Option<Daemon>>>().inner());
            }
            // Linux: clean exit clears the watchdog marker so the next
            // launch does not read this run as a rendering crash. A
            // SIGKILL / blank-window force-quit skips this and leaves the
            // marker behind (that is the signal).
            #[cfg(target_os = "linux")]
            if let tauri::RunEvent::Exit = event {
                render::clear_marker();
            }
            #[cfg(not(target_os = "macos"))]
            {
                let _ = (app_handle, &event);
            }
        });
}

/// Native error dialog for the detached-launch case: there is no window
/// and no terminal to report a failed webview environment through.
#[cfg(target_os = "windows")]
fn native_error_box(text: &str) {
    use windows_sys::Win32::UI::WindowsAndMessaging::{
        MB_ICONERROR, MB_OK, MB_SETFOREGROUND, MB_TOPMOST, MessageBoxW,
    };
    let wide = |s: &str| {
        s.encode_utf16()
            .chain(std::iter::once(0))
            .collect::<Vec<u16>>()
    };
    unsafe {
        MessageBoxW(
            std::ptr::null_mut(),
            wide(text).as_ptr(),
            wide("Baluard").as_ptr(),
            MB_OK | MB_ICONERROR | MB_SETFOREGROUND | MB_TOPMOST,
        );
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    // The diagnostics panel fetches through the allowlist; a missing entry
    // silently renders an empty section because the test mocks daemon().
    #[test]
    fn sync_diagnostics_is_allowed_from_the_webview() {
        assert!(desktop_action_allowed("sync.diagnostics"));
    }

    // D2: raw backup-transport paths stay unreachable from the webview even
    // though `vaults.detach` is allowed. delete_from_disk/force pass now —
    // the credential-gated wipe arms post them and the daemon's confirm
    // gate owns the authorization (the old key-block silently broke both
    // shipped destructive arms).
    #[test]
    fn d2_destructive_path_params_are_denied_but_wipe_params_pass() {
        assert!(desktop_action_allowed("vaults.detach"));
        assert!(desktop_action_allowed("vault.enroll_with_phrase"));
        assert!(desktop_action_allowed("vault.attach_resolve"));
        assert!(desktop_action_allowed("vault.attach_status"));
        assert!(desktop_action_allowed("vault.attach_ack"));
        assert!(desktop_action_allowed("vault.msg_status"));
        assert!(desktop_action_allowed("vault.msg_ack"));
        assert!(desktop_action_allowed("vault.msg_compact"));
        assert!(desktop_action_allowed("vault.standalone_requests"));
        assert!(desktop_action_allowed("vault.approve_standalone"));
        assert!(desktop_action_allowed("vault.deny_standalone"));
        assert!(desktop_action_allowed("vault.attach_compact"));
        assert!(!payload_has_desktop_forbidden_keys(
            "{\"slug\":\"a\",\"delete_from_disk\":true}"
        ));
        assert!(!payload_has_desktop_forbidden_keys(
            "{\"slug\":\"a\",\"force\":true}"
        ));
        assert!(payload_has_desktop_forbidden_keys(
            "{\"format\":\"baluard-encrypted\",\"out_path\":\"/home/u/.bashrc\",\"passphrase\":\"x\"}"
        ));
        assert!(payload_has_desktop_forbidden_keys(
            "{\"format\":\"baluard-encrypted\",\"in_path\":\"/home/u/vault.bldbak\",\"passphrase\":\"x\"}"
        ));
        // The safe arm the UI actually sends passes.
        assert!(!payload_has_desktop_forbidden_keys("{\"slug\":\"a\"}"));
    }

    #[test]
    fn d2_key_check_is_not_a_substring_match() {
        // A cipher name containing the word must not trip the gate: the
        // forbidden string is a nested value, not a top-level key.
        assert!(!payload_has_desktop_forbidden_keys(
            "{\"name\":\"force field login\"}"
        ));
    }

    #[test]
    fn d2_non_object_payloads_pass_the_param_gate() {
        // folder.delete sends a raw id; trash.purge sends a bare number.
        assert!(!payload_has_desktop_forbidden_keys("abc-123"));
        assert!(!payload_has_desktop_forbidden_keys("\"0\""));
        assert!(!payload_has_desktop_forbidden_keys("0"));
    }

    #[test]
    fn d2_allowlist_blocks_unlisted_actions() {
        // Everything the UI calls is allowed…
        for a in [
            "vault.unlock",
            "vaults.detach",
            "sync.pull",
            "sync.now",
            "bridge.pair_start",
            "legacy.status",
            "legacy.arm",
            "legacy.close",
            "legacy.resend",
            "legacy.contact_view",
        ] {
            assert!(desktop_action_allowed(a), "{a} should be allowed");
        }
        // …and host-level routes the UI never calls are not. `ping` goes
        // through daemon_status, not daemon_request; passkey ceremony
        // routes have no desktop caller yet.
        for a in ["ping", "vaults.set_active", "passkey.finish_register"] {
            assert!(!desktop_action_allowed(a), "{a} should be denied");
        }
    }
}

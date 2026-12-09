//! Vault-free tether rendezvous relay (ADR 0114).
//!
//! The relay hosts opaque two-party WebSocket rooms keyed by a 128-bit
//! rendezvous id carried in the path (`/p/<rid base64url>`), so it routes
//! before any crypto and never learns anything beyond frame sizes and
//! timing. ADR 0114 bounds its threat surface to denial of service: the
//! relay can drop, delay, reorder, duplicate, and observe every frame, and
//! the tether design degrades to "phone unreachable" instead of secret
//! exposure. Frame contents are Noise transport messages whose counters
//! enforce ordering client-side; the relay does no frame interpretation.
//!
//! Room contract (first wins, per the pairing design note):
//! - The first connection creates the room and is the creator; the second
//!   joins; every further connection is closed with 1008.
//! - Frames are binary only, forwarded verbatim to the peer. Text frames
//!   close with 1002. Input over `FRAME_CAP` is rejected by the decoder
//!   at the wire boundary before reassembly: the connection simply ends
//!   (a poisoned WebSocket cannot emit a close frame), which clients
//!   treat like any other "relay said no".
//! - A creator waiting for its joiner expires after `pairing_window`
//!   regardless of traffic (the pairing ceremony completes well inside
//!   it), bounding per-IP room squatting.
//! - The creator leaving before a join kills the room at once, so a
//!   probed rid cannot be claimed after the creator drops. After a join,
//!   either side leaving closes the other with 1001 and removes the room.
//! - Inactivity beyond `idle_timeout` closes with 4001; room age beyond
//!   `room_ttl` closes both sides with 4002. Protocol pings count as
//!   liveness within a joined room, matching the tether's 25 s keepalive.
//! - Rooms carry a generation id: a stale party or stale watchdog can
//!   never tear down a fresh room that reused the rid, and a party whose
//!   room vanished is closed promptly instead of lingering until idle.
//! - A reader too slow to drain its 64-slot outbound queue has its room
//!   torn down (backpressure), so one stalled socket can never stall the
//!   shared room table.
//!
//! Failure reporting stays uniform: any close is "relay said no", and
//! clients treat it as unreachable. Abuse accounting is counters only
//! (ADR 0114 cut list), exposed at `GET /stats`, never per-client detail.
//!
//! Operational boundary: no TLS and no disk. TLS terminates at the user's
//! reverse proxy (Caddy, Tailscale Funnel) in front of the plain HTTP
//! listener; `trust_proxy` opts into honoring `X-Forwarded-For` for the
//! per-IP room accounting behind such proxies. The accounting key is the
//! LAST `X-Forwarded-For` entry, the one the nearest trusted proxy added,
//! so a client cannot spoof it by seeding the header.

use std::collections::HashMap;
use std::future::Future;
use std::net::{IpAddr, SocketAddr};
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::Duration;

use axum::extract::ws::{CloseFrame, Message, WebSocket, WebSocketUpgrade};
use axum::extract::{ConnectInfo, Path, State};
use axum::http::{HeaderMap, StatusCode};
use axum::response::IntoResponse;
use axum::routing::get;
use axum::{Json, Router};
use base64::Engine;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use futures_util::stream::{SplitSink, SplitStream};
use futures_util::{SinkExt, StreamExt};
use serde::Serialize;
use tokio::sync::{Mutex, mpsc, watch};
use tokio::task::AbortHandle;

/// Hard wire-frame ceiling. Tether frames are Noise transport messages
/// bounded well below this; the cap is also handed to the WebSocket
/// decoder so oversized input is rejected before reassembly.
pub const FRAME_CAP: usize = 64 * 1024;

const CLOSE_ROOM_FULL: u16 = 1008;
const CLOSE_BAD_FRAME: u16 = 1002;
const CLOSE_PEER_LEFT: u16 = 1001;
const CLOSE_IDLE: u16 = 4001;
const CLOSE_ROOM_TTL: u16 = 4002;

/// Bound on waiting for the peer's close reply after sending ours.
const CLOSE_HANDSHAKE_GRACE: Duration = Duration::from_millis(1000);

/// Bound on a single WebSocket write. A peer that stops reading stalls
/// its pump; the pump then exits, its queue fills, and every later send
/// to it fails fast instead of pinning tasks on a dead socket.
const RELAY_WRITE_TIMEOUT: Duration = Duration::from_secs(10);

/// Monotonic room generation. A rid may be reused after its room dies;
/// the generation makes every teardown stale-safe.
static NEXT_GENERATION: AtomicU64 = AtomicU64::new(1);

/// Relay configuration. Defaults match the self-hosted single-user shape.
#[derive(Clone, Debug)]
pub struct RelayConfig {
    /// Plain HTTP listener; TLS terminates at the front proxy.
    pub listen: SocketAddr,
    /// Concurrent rooms allowed across all peers.
    pub max_rooms: usize,
    /// Concurrent creator rooms allowed per client IP. The accounting key
    /// is the last `X-Forwarded-For` entry when `trust_proxy` is set.
    pub max_rooms_per_ip: usize,
    /// Honor `X-Forwarded-For` for the per-IP accounting key. Set only
    /// when the listener is not directly reachable from the internet.
    pub trust_proxy: bool,
    /// Per-connection inactivity bound.
    pub idle_timeout: Duration,
    /// How long a creator-only room may squat a slot waiting for its
    /// joiner, regardless of traffic. Protocol value is 120 s (the
    /// pairing ceremony's own budget); configurable for tests.
    pub pairing_window: Duration,
    /// Whole-room age bound (ADR 0114 caps sessions at 24 h).
    pub room_ttl: Duration,
}

impl RelayConfig {
    pub fn new(listen: SocketAddr) -> Self {
        Self {
            listen,
            max_rooms: 256,
            max_rooms_per_ip: 4,
            trust_proxy: false,
            idle_timeout: Duration::from_secs(120),
            pairing_window: Duration::from_secs(120),
            room_ttl: Duration::from_secs(24 * 3600),
        }
    }
}

/// Counters-only abuse accounting (ADR 0114 cut list: no per-client logs).
#[derive(Debug, Default)]
pub struct RelayStats {
    pub rooms_created: AtomicU64,
    pub rooms_joined: AtomicU64,
    pub frames_relayed: AtomicU64,
    pub frames_dropped_no_peer: AtomicU64,
    pub rejects_room_full: AtomicU64,
    pub rejects_per_ip: AtomicU64,
    pub rejects_bad_rid: AtomicU64,
    pub closes_idle: AtomicU64,
    pub closes_ttl: AtomicU64,
    pub closes_frame_violation: AtomicU64,
    pub closes_backpressure: AtomicU64,
}

#[derive(Serialize)]
#[cfg_attr(test, derive(serde::Deserialize))]
struct StatsJson {
    rooms_created: u64,
    rooms_joined: u64,
    frames_relayed: u64,
    frames_dropped_no_peer: u64,
    rejects_room_full: u64,
    rejects_per_ip: u64,
    rejects_bad_rid: u64,
    closes_idle: u64,
    closes_ttl: u64,
    closes_frame_violation: u64,
    closes_backpressure: u64,
}

struct Room {
    generation: u64,
    creator_out: mpsc::Sender<Message>,
    joiner_out: Option<mpsc::Sender<Message>>,
    creator_ip: IpAddr,
    /// Aborts the room's watchdog (pairing-window expiry plus TTL) when
    /// the room is removed, so room churn cannot pile up sleeping tasks.
    watchdog: AbortHandle,
}

#[derive(Clone)]
struct RelayState {
    rooms: Arc<Mutex<HashMap<[u8; 16], Room>>>,
    per_ip: Arc<Mutex<HashMap<IpAddr, usize>>>,
    config: Arc<RelayConfig>,
    stats: Arc<RelayStats>,
    /// Test-only liveness counter for this state's watchdog tasks.
    #[cfg(test)]
    watchdog_live: Arc<AtomicU64>,
    /// Flips once when `serve_on`'s shutdown future resolves. Every party
    /// exits promptly (watchdogs are aborted with their room), so a host
    /// (the desktop toggle) stops live sessions instead of letting
    /// upgraded sockets outlive "off".
    shutdown: watch::Receiver<bool>,
}

impl RelayState {
    /// Removes the room only when it is still exactly this generation.
    /// Stale parties and stale watchdogs pass their own generation, so a
    /// rid reused by a fresh room is never torn down from under it.
    /// Returns the removed room WITHOUT aborting its watchdog: the
    /// watchdog task itself removes through here, and an abort would
    /// cancel its own remaining teardown (per-IP decrement, closes).
    /// Non-watchdog callers must call `room.watchdog.abort()`.
    async fn remove_room(&self, rid: &[u8; 16], generation: u64) -> Option<Room> {
        let mut rooms = self.rooms.lock().await;
        if rooms.get(rid).map(|r| r.generation) != Some(generation) {
            return None;
        }
        let room = rooms.remove(rid).expect("generation checked above");
        drop(rooms);
        self.dec_per_ip(&room.creator_ip).await;
        Some(room)
    }

    /// Removes a generation-matched room only while it still has no
    /// joiner: the pairing-window expiry for a creator-only room.
    /// Watchdog-safe: never aborts the watchdog (see remove_room).
    async fn remove_room_if_unjoined(&self, rid: &[u8; 16], generation: u64) -> Option<Room> {
        let mut rooms = self.rooms.lock().await;
        let room = rooms.get(rid)?;
        if room.generation != generation || room.joiner_out.is_some() {
            return None;
        }
        let room = rooms.remove(rid).expect("generation checked above");
        drop(rooms);
        self.dec_per_ip(&room.creator_ip).await;
        Some(room)
    }

    async fn dec_per_ip(&self, ip: &IpAddr) {
        let mut per_ip = self.per_ip.lock().await;
        if let Some(count) = per_ip.get_mut(ip) {
            *count = count.saturating_sub(1);
            if *count == 0 {
                per_ip.remove(ip);
            }
        }
    }

    /// True while a room of exactly this generation exists. Party loops
    /// check it on control frames so an orphan whose room vanished exits
    /// instead of pinging its idle timer forever.
    async fn room_alive(&self, rid: &[u8; 16], generation: u64) -> bool {
        self.rooms.lock().await.get(rid).map(|r| r.generation) == Some(generation)
    }
}

fn close_frame(code: u16) -> Message {
    Message::Close(Some(CloseFrame {
        code,
        reason: "".into(),
    }))
}

fn client_ip(headers: &HeaderMap, fallback: IpAddr, trust_proxy: bool) -> IpAddr {
    // Strictly the last entry of the LAST X-Forwarded-For line: that is
    // the entry the nearest trusted proxy appended. Earlier entries come
    // from the client's own header and are never consulted; a missing or
    // unparseable last entry falls back to the socket address instead of
    // to a client-controlled one.
    if trust_proxy
        && let Some(line) = headers.get_all("x-forwarded-for").iter().next_back()
        && let Ok(text) = line.to_str()
        && let Some(entry) = text.rsplit(',').next()
        && let Ok(ip) = entry.trim().parse::<IpAddr>()
    {
        return ip;
    }
    fallback
}

/// Bind, route, and serve until `shutdown` resolves.
pub async fn serve(
    config: RelayConfig,
    shutdown: impl Future<Output = ()> + Send + 'static,
) -> std::io::Result<()> {
    let listener = tokio::net::TcpListener::bind(config.listen).await?;
    serve_on(listener, config, shutdown).await
}

/// Serve on a caller-bound listener (tests bind port 0 and read the port).
pub async fn serve_on(
    listener: tokio::net::TcpListener,
    config: RelayConfig,
    shutdown: impl Future<Output = ()> + Send + 'static,
) -> std::io::Result<()> {
    let (shutdown_tx, shutdown_rx) = watch::channel(false);
    tokio::spawn(async move {
        shutdown.await;
        let _ = shutdown_tx.send(true);
    });
    // The accept loop must stop on the same signal the party loops watch,
    // so it waits on the watch flip, not on an empty future.
    let mut shutdown_for_serve = shutdown_rx.clone();
    let state = RelayState {
        rooms: Arc::new(Mutex::new(HashMap::new())),
        per_ip: Arc::new(Mutex::new(HashMap::new())),
        config: Arc::new(config),
        stats: Arc::new(RelayStats::default()),
        shutdown: shutdown_rx,
        #[cfg(test)]
        watchdog_live: Arc::new(AtomicU64::new(0)),
    };
    let app = router(state);
    axum::serve(
        listener,
        app.into_make_service_with_connect_info::<SocketAddr>(),
    )
    .with_graceful_shutdown(async move {
        let _ = shutdown_for_serve.changed().await;
    })
    .await
}

fn router(state: RelayState) -> Router {
    Router::new()
        .route("/p/{rid}", get(room_socket))
        .route("/stats", get(stats))
        .with_state(state)
}

async fn stats(State(state): State<RelayState>) -> impl IntoResponse {
    let s = &state.stats;
    let load = |c: &AtomicU64| c.load(Ordering::Relaxed);
    Json(StatsJson {
        rooms_created: load(&s.rooms_created),
        rooms_joined: load(&s.rooms_joined),
        frames_relayed: load(&s.frames_relayed),
        frames_dropped_no_peer: load(&s.frames_dropped_no_peer),
        rejects_room_full: load(&s.rejects_room_full),
        rejects_per_ip: load(&s.rejects_per_ip),
        rejects_bad_rid: load(&s.rejects_bad_rid),
        closes_idle: load(&s.closes_idle),
        closes_ttl: load(&s.closes_ttl),
        closes_frame_violation: load(&s.closes_frame_violation),
        closes_backpressure: load(&s.closes_backpressure),
    })
}

fn decode_rid(raw: &str) -> Option<[u8; 16]> {
    let bytes = URL_SAFE_NO_PAD.decode(raw).ok()?;
    if bytes.len() != 16 {
        return None;
    }
    let mut rid = [0u8; 16];
    rid.copy_from_slice(&bytes);
    Some(rid)
}

async fn room_socket(
    State(state): State<RelayState>,
    Path(rid): Path<String>,
    headers: HeaderMap,
    ws: WebSocketUpgrade,
    peer: ConnectInfo<SocketAddr>,
) -> impl IntoResponse {
    let Some(rid) = decode_rid(&rid) else {
        state.stats.rejects_bad_rid.fetch_add(1, Ordering::Relaxed);
        return (StatusCode::NOT_FOUND, "not found").into_response();
    };
    let ip = client_ip(&headers, peer.0.ip(), state.config.trust_proxy);
    // Reject oversized input at the wire boundary instead of reassembling
    // a hostile 64 MiB message and then refusing it.
    ws.max_message_size(FRAME_CAP)
        .max_frame_size(FRAME_CAP)
        .on_upgrade(move |socket| run_party(state, rid, ip, socket))
}

enum Outcome {
    Creator(u64),
    Joiner(u64),
    Reject(u16),
}

/// Registers the connection and returns the room generation it belongs
/// to inside the outcome.
async fn register(
    state: &RelayState,
    rid: [u8; 16],
    ip: IpAddr,
    out: mpsc::Sender<Message>,
) -> Outcome {
    let mut rooms = state.rooms.lock().await;
    if let Some(room) = rooms.get_mut(&rid) {
        return if room.joiner_out.is_some() {
            state
                .stats
                .rejects_room_full
                .fetch_add(1, Ordering::Relaxed);
            Outcome::Reject(CLOSE_ROOM_FULL)
        } else {
            room.joiner_out = Some(out);
            state.stats.rooms_joined.fetch_add(1, Ordering::Relaxed);
            Outcome::Joiner(room.generation)
        };
    }

    if rooms.len() >= state.config.max_rooms {
        state
            .stats
            .rejects_room_full
            .fetch_add(1, Ordering::Relaxed);
        return Outcome::Reject(CLOSE_ROOM_FULL);
    }
    {
        let mut per_ip = state.per_ip.lock().await;
        let count = per_ip.get(&ip).copied().unwrap_or(0);
        if count >= state.config.max_rooms_per_ip {
            state.stats.rejects_per_ip.fetch_add(1, Ordering::Relaxed);
            return Outcome::Reject(CLOSE_ROOM_FULL);
        }
        per_ip.insert(ip, count + 1);
    }
    let generation = NEXT_GENERATION.fetch_add(1, Ordering::Relaxed);
    let watchdog_state = state.clone();
    #[cfg(test)]
    let watchdog_live = state.watchdog_live.clone();
    let watchdog = tokio::spawn(async move {
        // Pairing-window expiry: a creator-only room dies here even if it
        // keeps traffic alive, bounding per-IP room squatting.
        let pairing = watchdog_state
            .config
            .room_ttl
            .min(watchdog_state.config.pairing_window);
        #[cfg(test)]
        let _watchdog_live = WatchdogGuard(watchdog_live.clone());
        #[cfg(test)]
        watchdog_live.fetch_add(1, Ordering::Relaxed);
        tokio::time::sleep(pairing).await;
        if let Some(room) = watchdog_state
            .remove_room_if_unjoined(&rid, generation)
            .await
        {
            watchdog_state
                .stats
                .closes_idle
                .fetch_add(1, Ordering::Relaxed);
            let _ = room.creator_out.try_send(close_frame(CLOSE_IDLE));
            // The room is gone; without this return the task parks on a
            // 24 h sleeper for nothing.
            return;
        }
        // Whole-room age bound: whoever is still connected at expiry is
        // closed, and the room is gone for any later connection.
        tokio::time::sleep(watchdog_state.config.room_ttl.saturating_sub(pairing)).await;
        if let Some(room) = watchdog_state.remove_room(&rid, generation).await {
            watchdog_state
                .stats
                .closes_ttl
                .fetch_add(1, Ordering::Relaxed);
            let _ = room.creator_out.try_send(close_frame(CLOSE_ROOM_TTL));
            if let Some(joiner) = room.joiner_out {
                let _ = joiner.try_send(close_frame(CLOSE_ROOM_TTL));
            }
        }
    });
    rooms.insert(
        rid,
        Room {
            generation,
            creator_out: out,
            joiner_out: None,
            creator_ip: ip,
            watchdog: watchdog.abort_handle(),
        },
    );
    state.stats.rooms_created.fetch_add(1, Ordering::Relaxed);
    Outcome::Creator(generation)
}

async fn run_party(state: RelayState, rid: [u8; 16], ip: IpAddr, socket: WebSocket) {
    let (party_tx, mut party_rx) = mpsc::channel::<Message>(64);
    let (in_tx, mut in_rx) = mpsc::channel::<Message>(64);
    let (mut sink, mut stream): (SplitSink<WebSocket, Message>, SplitStream<WebSocket>) =
        socket.split();

    let out_pump = tokio::spawn(async move {
        while let Some(msg) = party_rx.recv().await {
            // A write error or a write timeout both mean the socket is
            // done; the pump exits and later sends fail fast.
            match tokio::time::timeout(RELAY_WRITE_TIMEOUT, sink.send(msg)).await {
                Ok(Ok(())) => {}
                _ => break,
            }
        }
    });
    let mut in_pump = tokio::spawn(async move {
        while let Some(Ok(msg)) = stream.next().await {
            if in_tx.send(msg).await.is_err() {
                break;
            }
        }
    });

    let outcome = register(&state, rid, ip, party_tx.clone()).await;
    let self_close = match outcome {
        Outcome::Reject(code) => Some(code),
        Outcome::Creator(generation) => creator_loop(&state, rid, generation, &mut in_rx).await,
        Outcome::Joiner(generation) => joiner_loop(&state, rid, generation, &mut in_rx).await,
    };
    if let Some(code) = self_close {
        let _ = tokio::time::timeout(CLOSE_HANDSHAKE_GRACE, party_tx.send(close_frame(code))).await;
    }

    // Dropping the channel ends the outbound pump; teardown already sent
    // every close frame the contract requires. Bound both pump waits so a
    // stalled socket cannot pin this task, then drain inbound briefly so
    // the peer's close reply completes the handshake instead of racing an
    // abrupt TCP reset.
    drop(party_tx);
    let _ = tokio::time::timeout(CLOSE_HANDSHAKE_GRACE, out_pump).await;
    let _ = tokio::time::timeout(CLOSE_HANDSHAKE_GRACE, &mut in_pump).await;
    in_pump.abort();
}

/// What the party loop got from its inbound side.
enum FrameOutcome {
    Frame(Message),
    /// The idle window elapsed without traffic.
    Idle,
    /// The pump ended (socket broke) or the host shut down. Uniformly
    /// closes with the idle code; only a real idle timeout increments
    /// the idle counter.
    Ended,
}

async fn next_frame(state: &RelayState, in_rx: &mut mpsc::Receiver<Message>) -> FrameOutcome {
    let mut shutdown_rx = state.shutdown.clone();
    tokio::select! {
        msg = in_rx.recv() => match msg {
            Some(m) => FrameOutcome::Frame(m),
            None => FrameOutcome::Ended,
        },
        _ = tokio::time::sleep(state.config.idle_timeout) => FrameOutcome::Idle,
        _ = shutdown_rx.changed() => FrameOutcome::Ended,
    }
}

/// Party-loop core for one side of a room. `from_creator` picks the peer
/// direction; everything else is symmetric.
async fn party_loop(
    state: &RelayState,
    rid: [u8; 16],
    generation: u64,
    in_rx: &mut mpsc::Receiver<Message>,
    from_creator: bool,
) -> Option<u16> {
    loop {
        match next_frame(state, in_rx).await {
            FrameOutcome::Idle => {
                state.stats.closes_idle.fetch_add(1, Ordering::Relaxed);
                break Some(CLOSE_IDLE);
            }
            FrameOutcome::Ended => break Some(CLOSE_IDLE),
            FrameOutcome::Frame(Message::Binary(data)) => {
                // Over-cap input never reaches the loop: the decoder
                // rejects it at the wire boundary and ends the pump.
                if !relay_frame(state, rid, generation, data, from_creator).await {
                    // The room vanished (peer teardown, backpressure, or a
                    // rid reuse): this orphan party exits at once.
                    break Some(CLOSE_PEER_LEFT);
                }
            }
            FrameOutcome::Frame(Message::Text(_)) => {
                state
                    .stats
                    .closes_frame_violation
                    .fetch_add(1, Ordering::Relaxed);
                if let Some(room) = state.remove_room(&rid, generation).await {
                    room.watchdog.abort();
                    notify_peer(&room, from_creator, CLOSE_BAD_FRAME);
                }
                break Some(CLOSE_BAD_FRAME);
            }
            FrameOutcome::Frame(Message::Ping(_) | Message::Pong(_)) => {
                if !state.room_alive(&rid, generation).await {
                    break Some(CLOSE_PEER_LEFT);
                }
            }
            FrameOutcome::Frame(Message::Close(_)) => {
                // The wire already carried this party's close.
                break None;
            }
        }
    }
}

/// Policy close for the OTHER side. try_send, never await: the peer's
/// outbound queue may be full (that is often WHY we are tearing down),
/// and a stalled socket must never stall the healthy party. A dropped
/// close costs nothing: the peer exits via generation miss, idle, or
/// host shutdown.
fn notify_peer(room: &Room, from_creator: bool, code: u16) {
    if from_creator {
        if let Some(joiner) = room.joiner_out.as_ref() {
            let _ = joiner.try_send(close_frame(code));
        }
    } else {
        let _ = room.creator_out.try_send(close_frame(code));
    }
}

async fn creator_loop(
    state: &RelayState,
    rid: [u8; 16],
    generation: u64,
    in_rx: &mut mpsc::Receiver<Message>,
) -> Option<u16> {
    let self_close = party_loop(state, rid, generation, in_rx, true).await;
    // The room dies with the creator either way, so a probed rid cannot
    // outlive its creator. A stale generation makes this a no-op.
    if let Some(room) = state.remove_room(&rid, generation).await {
        room.watchdog.abort();
        notify_peer(&room, true, CLOSE_PEER_LEFT);
    }
    self_close
}

async fn joiner_loop(
    state: &RelayState,
    rid: [u8; 16],
    generation: u64,
    in_rx: &mut mpsc::Receiver<Message>,
) -> Option<u16> {
    let self_close = party_loop(state, rid, generation, in_rx, false).await;
    // The joiner leaving kills the room, and the creator learns which
    // policy fired. A stale generation makes this a no-op.
    if let Some(room) = state.remove_room(&rid, generation).await {
        room.watchdog.abort();
        notify_peer(&room, false, CLOSE_PEER_LEFT);
    }
    self_close
}

/// Forwards one binary frame to the room's other side. Returns false when
/// the room is gone for this generation (the caller must exit) or the
/// peer is unreadable (backpressure teardown).
///
/// The peer sender is cloned under the lock and the lock is released
/// before any await: a stalled reader must never hold the shared room
/// table hostage.
async fn relay_frame(
    state: &RelayState,
    rid: [u8; 16],
    generation: u64,
    data: axum::body::Bytes,
    from_creator: bool,
) -> bool {
    let peer_out = {
        let rooms = state.rooms.lock().await;
        let Some(room) = rooms.get(&rid) else {
            return false;
        };
        if room.generation != generation {
            return false;
        }
        let peer = if from_creator {
            room.joiner_out.as_ref()
        } else {
            Some(&room.creator_out)
        };
        match peer {
            Some(peer_out) => peer_out.clone(),
            None => {
                drop(rooms);
                state
                    .stats
                    .frames_dropped_no_peer
                    .fetch_add(1, Ordering::Relaxed);
                return true;
            }
        }
    };
    match peer_out.try_send(Message::Binary(data)) {
        Ok(()) => {
            state.stats.frames_relayed.fetch_add(1, Ordering::Relaxed);
            true
        }
        Err(mpsc::error::TrySendError::Full(_)) => {
            // The peer stopped serving its socket: tear the room down.
            // Both parties notice via the generation miss on their next
            // frame, control frame, or idle check.
            state
                .stats
                .closes_backpressure
                .fetch_add(1, Ordering::Relaxed);
            if let Some(room) = state.remove_room(&rid, generation).await {
                room.watchdog.abort();
                let _ = room.creator_out.try_send(close_frame(CLOSE_PEER_LEFT));
                if let Some(joiner) = room.joiner_out {
                    let _ = joiner.try_send(close_frame(CLOSE_PEER_LEFT));
                }
            }
            false
        }
        Err(mpsc::error::TrySendError::Closed(_)) => false,
    }
}

/// Test-only liveness probe for a state's watchdog tasks: the guard
/// decrements on ANY exit path, so a parked sleeper is observable.
#[cfg(test)]
struct WatchdogGuard(Arc<AtomicU64>);
#[cfg(test)]
impl Drop for WatchdogGuard {
    fn drop(&mut self) {
        self.0.fetch_sub(1, Ordering::Relaxed);
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::time::Duration;
    use tokio::net::TcpStream;
    use tokio::sync::oneshot;
    use tokio_tungstenite::MaybeTlsStream;
    use tokio_tungstenite::WebSocketStream;
    use tokio_tungstenite::tungstenite::Message as WsMessage;
    use tokio_tungstenite::tungstenite::client::IntoClientRequest;
    use tokio_tungstenite::tungstenite::http::HeaderValue;

    type ClientWs = WebSocketStream<MaybeTlsStream<TcpStream>>;

    struct TestRelay {
        addr: SocketAddr,
        shutdown_tx: Option<oneshot::Sender<()>>,
    }

    async fn spawn_relay(mut config: RelayConfig) -> TestRelay {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        config.listen = listener.local_addr().unwrap();
        let addr = config.listen;
        let (shutdown_tx, shutdown_rx) = oneshot::channel();
        tokio::spawn(async move {
            serve_on(listener, config, async {
                let _ = shutdown_rx.await;
            })
            .await
            .unwrap();
        });
        TestRelay {
            addr,
            shutdown_tx: Some(shutdown_tx),
        }
    }

    impl Drop for TestRelay {
        fn drop(&mut self) {
            if let Some(tx) = self.shutdown_tx.take() {
                let _ = tx.send(());
            }
        }
    }

    fn rid_str(seed: u8) -> String {
        URL_SAFE_NO_PAD.encode([seed; 16])
    }

    async fn connect(addr: SocketAddr, rid: &str) -> ClientWs {
        let (stream, _resp) = tokio_tungstenite::connect_async(format!("ws://{addr}/p/{rid}"))
            .await
            .expect("dial must upgrade");
        stream
    }

    async fn send(ws: &mut ClientWs, data: &[u8]) {
        ws.send(WsMessage::Binary(data.to_vec().into()))
            .await
            .unwrap();
    }

    /// Reads until a binary frame arrives, skipping control frames.
    async fn recv_binary(ws: &mut ClientWs) -> Vec<u8> {
        loop {
            let msg = tokio::time::timeout(Duration::from_secs(3), ws.next())
                .await
                .expect("frame must arrive in time")
                .expect("stream open")
                .expect("transport error");
            match msg {
                WsMessage::Binary(data) => return data.to_vec(),
                WsMessage::Close(frame) => panic!("unexpected close: {frame:?}"),
                WsMessage::Ping(_) | WsMessage::Pong(_) => continue,
                WsMessage::Text(_) => panic!("text frame not expected"),
                WsMessage::Frame(_) => continue,
            }
        }
    }

    /// Reads until a Close frame arrives and returns its code.
    async fn recv_close(ws: &mut ClientWs) -> u16 {
        loop {
            let msg = tokio::time::timeout(Duration::from_secs(3), ws.next())
                .await
                .expect("close must arrive in time")
                .expect("stream end without close frame")
                .expect("transport error");
            match msg {
                WsMessage::Close(frame) => {
                    return u16::from(frame.expect("close carries a frame").code);
                }
                WsMessage::Ping(_) | WsMessage::Pong(_) => continue,
                WsMessage::Binary(_) | WsMessage::Text(_) => continue,
                WsMessage::Frame(_) => continue,
            }
        }
    }

    #[tokio::test]
    async fn frames_relay_both_directions() {
        let relay = spawn_relay(RelayConfig::new("127.0.0.1:0".parse().unwrap())).await;
        let rid = rid_str(1);
        let mut creator = connect(relay.addr, &rid).await;
        let mut joiner = connect(relay.addr, &rid).await;

        send(&mut creator, b"phone-to-extension").await;
        assert_eq!(recv_binary(&mut joiner).await, b"phone-to-extension");
        send(&mut joiner, b"extension-to-phone").await;
        assert_eq!(recv_binary(&mut creator).await, b"extension-to-phone");

        let stats = reqwest_stats(relay.addr).await;
        assert_eq!(stats.rooms_created, 1);
        assert_eq!(stats.rooms_joined, 1);
        assert_eq!(stats.frames_relayed, 2);
    }

    #[tokio::test]
    async fn third_connection_is_closed_room_full() {
        let relay = spawn_relay(RelayConfig::new("127.0.0.1:0".parse().unwrap())).await;
        let rid = rid_str(2);
        let mut _creator = connect(relay.addr, &rid).await;
        let mut _joiner = connect(relay.addr, &rid).await;
        let mut third = connect(relay.addr, &rid).await;
        assert_eq!(recv_close(&mut third).await, CLOSE_ROOM_FULL);
    }

    #[tokio::test]
    async fn bad_rid_is_404() {
        let relay = spawn_relay(RelayConfig::new("127.0.0.1:0".parse().unwrap())).await;
        for bad in ["not-base64!", &URL_SAFE_NO_PAD.encode([9u8; 15])] {
            let err = tokio_tungstenite::connect_async(format!("ws://{}/p/{bad}", relay.addr))
                .await
                .expect_err("bad rid must not upgrade");
            match err {
                tokio_tungstenite::tungstenite::Error::Http(resp) => {
                    assert_eq!(resp.status(), StatusCode::NOT_FOUND, "rid {bad}");
                }
                other => panic!("expected HTTP 404 for {bad}, got {other}"),
            }
        }
    }

    #[tokio::test]
    async fn creator_drop_before_join_kills_room() {
        let relay = spawn_relay(RelayConfig::new("127.0.0.1:0".parse().unwrap())).await;
        let rid = rid_str(3);

        let mut first_creator = connect(relay.addr, &rid).await;
        first_creator.close(None).await.unwrap();
        // Give the teardown a beat so the room is provably gone before the
        // next creator dials.
        tokio::time::sleep(Duration::from_millis(100)).await;

        let mut second_creator = connect(relay.addr, &rid).await;
        let mut joiner = connect(relay.addr, &rid).await;
        send(&mut joiner, b"fresh-room").await;
        assert_eq!(recv_binary(&mut second_creator).await, b"fresh-room");
    }

    #[tokio::test]
    async fn oversize_rejected_at_wire_boundary() {
        let relay = spawn_relay(RelayConfig::new("127.0.0.1:0".parse().unwrap())).await;
        let rid = rid_str(4);
        let mut creator = connect(relay.addr, &rid).await;
        let mut joiner = connect(relay.addr, &rid).await;
        // The decoder rejects over-cap input before reassembly, so the
        // sender's connection dies at the boundary (no 1009 close: the
        // frame never reached the relay's policy layer). The uniform
        // outcome still holds: any close means "relay said no".
        send(&mut creator, &vec![0u8; FRAME_CAP + 1]).await;
        match tokio::time::timeout(Duration::from_secs(3), creator.next()).await {
            // The decoder kills the connection at the boundary. The
            // uniform outcome holds: transport error, bare end, or the
            // relay's close - never a delivered data frame.
            Err(_) => {}
            Ok(Some(Err(_))) => {}
            Ok(None) => {}
            Ok(Some(Ok(WsMessage::Close(_)))) => {}
            Ok(Some(Ok(other))) => panic!("oversize sender got {other:?}"),
        }
        // The room is gone; the joiner is not stranded.
        assert_eq!(recv_close(&mut joiner).await, CLOSE_PEER_LEFT);
        // And the rid is free again.
        let mut fresh = connect(relay.addr, &rid).await;
        let mut fresh_joiner = connect(relay.addr, &rid).await;
        send(&mut fresh, b"again").await;
        assert_eq!(recv_binary(&mut fresh_joiner).await, b"again");
    }

    #[tokio::test]
    async fn text_frame_closes_with_1002() {
        let relay = spawn_relay(RelayConfig::new("127.0.0.1:0".parse().unwrap())).await;
        let rid = rid_str(5);
        let mut creator = connect(relay.addr, &rid).await;
        creator
            .send(WsMessage::Text("plaintext".into()))
            .await
            .unwrap();
        assert_eq!(recv_close(&mut creator).await, CLOSE_BAD_FRAME);
    }

    #[tokio::test]
    async fn per_ip_cap_rejects_extra_creator() {
        let mut config = RelayConfig::new("127.0.0.1:0".parse().unwrap());
        config.max_rooms_per_ip = 1;
        let relay = spawn_relay(config).await;
        let mut first = connect(relay.addr, &rid_str(6)).await;
        let mut second = connect(relay.addr, &rid_str(7)).await;
        let _ = &mut first;
        assert_eq!(recv_close(&mut second).await, CLOSE_ROOM_FULL);
    }

    #[tokio::test]
    async fn idle_timeout_closes_with_4001() {
        let mut config = RelayConfig::new("127.0.0.1:0".parse().unwrap());
        config.idle_timeout = Duration::from_millis(150);
        let relay = spawn_relay(config).await;
        let mut creator = connect(relay.addr, &rid_str(8)).await;
        assert_eq!(recv_close(&mut creator).await, CLOSE_IDLE);
    }

    #[tokio::test]
    async fn room_ttl_closes_both_sides_with_4002() {
        let mut config = RelayConfig::new("127.0.0.1:0".parse().unwrap());
        config.room_ttl = Duration::from_millis(250);
        let relay = spawn_relay(config).await;
        let rid = rid_str(9);
        let mut creator = connect(relay.addr, &rid).await;
        let mut joiner = connect(relay.addr, &rid).await;
        assert_eq!(recv_close(&mut creator).await, CLOSE_ROOM_TTL);
        assert_eq!(recv_close(&mut joiner).await, CLOSE_ROOM_TTL);
    }

    #[tokio::test]
    async fn joiner_leaving_closes_creator_with_1001() {
        let relay = spawn_relay(RelayConfig::new("127.0.0.1:0".parse().unwrap())).await;
        let rid = rid_str(10);
        let mut creator = connect(relay.addr, &rid).await;
        let mut joiner = connect(relay.addr, &rid).await;
        joiner.close(None).await.unwrap();
        assert_eq!(recv_close(&mut creator).await, CLOSE_PEER_LEFT);
    }

    #[tokio::test]
    async fn ping_keeps_idle_connection_alive() {
        let mut config = RelayConfig::new("127.0.0.1:0".parse().unwrap());
        config.idle_timeout = Duration::from_secs(1);
        let relay = spawn_relay(config).await;
        let mut creator = connect(relay.addr, &rid_str(11)).await;
        // Pings every 300 ms keep the connection alive past two idle
        // windows; without the liveness credit the close fires at 1 s.
        for _ in 0..8 {
            tokio::time::sleep(Duration::from_millis(300)).await;
            creator
                .send(WsMessage::Ping(Vec::new().into()))
                .await
                .unwrap();
        }
        // Still alive past the windows: a fresh joiner registers and the
        // creator relays to it before any idle bound fires.
        let mut joiner = connect(relay.addr, &rid_str(11)).await;
        send(&mut creator, b"alive").await;
        assert_eq!(recv_binary(&mut joiner).await, b"alive");
    }

    /// Direct-state helper for generation-semantics tests.
    fn test_state() -> RelayState {
        RelayState {
            rooms: Arc::new(Mutex::new(HashMap::new())),
            per_ip: Arc::new(Mutex::new(HashMap::new())),
            config: Arc::new(RelayConfig::new("127.0.0.1:0".parse().unwrap())),
            stats: Arc::new(RelayStats::default()),
            shutdown: watch::channel(false).1,
            watchdog_live: Arc::new(AtomicU64::new(0)),
        }
    }

    async fn connect_xff(addr: SocketAddr, rid: &str, xff: &str) -> ClientWs {
        let mut req = format!("ws://{addr}/p/{rid}")
            .into_client_request()
            .expect("request builds");
        req.headers_mut()
            .insert("x-forwarded-for", HeaderValue::from_str(xff).unwrap());
        let (stream, _resp) = tokio_tungstenite::connect_async(req)
            .await
            .expect("dial must upgrade");
        stream
    }

    // Blocker regressions from the adversarial review.

    /// B1: a reader that stops draining its socket must never hold the
    /// shared room table hostage; the room tears down instead.
    #[tokio::test]
    async fn slow_reader_tears_down_room() {
        let relay = spawn_relay(RelayConfig::new("127.0.0.1:0".parse().unwrap())).await;
        let rid = rid_str(20);
        let mut creator = connect(relay.addr, &rid).await;
        let joiner = connect(relay.addr, &rid).await;
        // The joiner never reads. Enough volume to fill the TCP buffers,
        // the outbound pump's 64 slots, and trigger backpressure. The
        // flood may hit a reset once the relay tears the room down
        // mid-flood; tolerate send failures.
        for _ in 0..300 {
            if creator
                .send(WsMessage::Binary(vec![7u8; 32 * 1024].into()))
                .await
                .is_err()
            {
                break;
            }
        }
        // The creator must see the room die: the 1001 close, a transport
        // error, or a bare end - never an open socket. Trailing relayed
        // frames may flush before the teardown lands.
        let mut ended = false;
        for _ in 0..8 {
            match tokio::time::timeout(Duration::from_millis(1500), creator.next()).await {
                Err(_) => panic!("creator socket stayed open"),
                Ok(Some(Err(_))) | Ok(None) => {
                    ended = true;
                    break;
                }
                Ok(Some(Ok(WsMessage::Close(f)))) => {
                    assert_eq!(u16::from(f.expect("close frame").code), CLOSE_PEER_LEFT);
                    ended = true;
                    break;
                }
                Ok(Some(Ok(_))) => continue,
            }
        }
        assert!(ended, "creator never saw the room die");
        let stats = reqwest_stats(relay.addr).await;
        assert!(stats.closes_backpressure >= 1);
        // And the shared table still serves a fresh room.
        let mut fresh = connect(relay.addr, &rid_str(21)).await;
        let mut fresh_joiner = connect(relay.addr, &rid_str(21)).await;
        send(&mut fresh, b"ok").await;
        assert_eq!(recv_binary(&mut fresh_joiner).await, b"ok");
        let _ = joiner;
    }

    /// B2: teardown by generation. A stale party or stale watchdog can
    /// never remove a fresh room that reused the rid.
    #[tokio::test]
    async fn room_generation_blocks_stale_teardown() {
        let state = test_state();
        let rid = [9u8; 16];
        let (tx, _rx) = mpsc::channel(8);
        let g1 = match register(&state, rid, "127.0.0.1".parse().unwrap(), tx.clone()).await {
            Outcome::Creator(g) => g,
            _ => panic!("first dial creates"),
        };
        assert_eq!(
            state.remove_room(&rid, g1).await.map(|r| r.generation),
            Some(g1)
        );
        let g2 = match register(&state, rid, "127.0.0.1".parse().unwrap(), tx.clone()).await {
            Outcome::Creator(g) => g,
            _ => panic!("second dial creates"),
        };
        assert_ne!(g1, g2);
        // The stale generation must not touch the fresh room.
        assert!(state.remove_room(&rid, g1).await.is_none());
        assert_eq!(
            state.remove_room(&rid, g2).await.map(|r| r.generation),
            Some(g2)
        );
    }

    /// B3 + B2: closing, recreating, and running past the first room's
    /// TTL must not disturb the reused rid's fresh room.
    #[tokio::test]
    async fn rid_reuse_survives_old_room_watchdogs() {
        let mut config = RelayConfig::new("127.0.0.1:0".parse().unwrap());
        config.room_ttl = Duration::from_millis(500);
        let relay = spawn_relay(config).await;
        let rid = rid_str(22);
        {
            let mut creator = connect(relay.addr, &rid).await;
            creator.close(None).await.unwrap();
        }
        // Fresh room on the same rid. The old room was removed and its
        // watchdog aborted with it, so nothing fires at the old TTL; the
        // fresh room relays normally (inside its own TTL window).
        let mut creator = connect(relay.addr, &rid).await;
        let mut joiner = connect(relay.addr, &rid).await;
        tokio::time::sleep(Duration::from_millis(250)).await;
        send(&mut creator, b"survivor").await;
        assert_eq!(recv_binary(&mut joiner).await, b"survivor");
    }

    /// B7: a creator-only room expires after the pairing window even
    /// when it keeps traffic alive, and frees its per-IP slot.
    #[tokio::test]
    async fn unjoined_room_expires_even_with_traffic() {
        let mut config = RelayConfig::new("127.0.0.1:0".parse().unwrap());
        config.pairing_window = Duration::from_millis(300);
        config.max_rooms_per_ip = 1;
        let relay = spawn_relay(config).await;
        let mut squatter = connect(relay.addr, &rid_str(23)).await;
        // Sustained traffic across the whole window: pings count as
        // liveness for the idle bound but the pairing window ignores it.
        for _ in 0..4 {
            tokio::time::sleep(Duration::from_millis(100)).await;
            squatter
                .send(WsMessage::Ping(Vec::new().into()))
                .await
                .unwrap();
        }
        assert_eq!(recv_close(&mut squatter).await, CLOSE_IDLE);
        // The slot is free again for the same IP.
        let mut next = connect(relay.addr, &rid_str(24)).await;
        let mut joiner = connect(relay.addr, &rid_str(24)).await;
        send(&mut next, b"free").await;
        assert_eq!(recv_binary(&mut joiner).await, b"free");
    }

    /// The pairing-expiry watchdog must not park on the 24 h TTL
    /// sleeper after the room is already gone (the liveness guard
    /// decrements on any exit path).
    #[tokio::test]
    async fn unjoined_expiry_terminates_watchdog() {
        let mut config = RelayConfig::new("127.0.0.1:0".parse().unwrap());
        config.pairing_window = Duration::from_millis(200);
        let state = test_state();
        let state = RelayState {
            config: Arc::new(config),
            ..state
        };
        let rid = [11u8; 16];
        let (tx, _rx) = mpsc::channel(8);
        let _outcome = register(&state, rid, "127.0.0.1".parse().unwrap(), tx).await;
        // The window expires and the task must end, not sleep 24 h. The
        // counter is per-state, so parallel tests cannot pollute it.
        for _ in 0..20 {
            tokio::time::sleep(Duration::from_millis(100)).await;
            if state.watchdog_live.load(Ordering::Relaxed) == 0 {
                return;
            }
        }
        panic!("watchdog task still parked after pairing expiry");
    }

    /// Reviewer coverage gap: the global room cap.
    #[tokio::test]
    async fn max_rooms_cap_closes_with_1008() {
        let mut config = RelayConfig::new("127.0.0.1:0".parse().unwrap());
        config.max_rooms = 1;
        let relay = spawn_relay(config).await;
        let first = connect(relay.addr, &rid_str(25)).await;
        let mut second = connect(relay.addr, &rid_str(26)).await;
        assert_eq!(recv_close(&mut second).await, CLOSE_ROOM_FULL);
        let _ = first;
    }

    /// The per-IP key is the LAST X-Forwarded-For entry (the nearest
    /// trusted proxy's), not the client-controllable first one.
    #[tokio::test]
    async fn trust_proxy_uses_last_xff_hop() {
        let mut config = RelayConfig::new("127.0.0.1:0".parse().unwrap());
        config.trust_proxy = true;
        config.max_rooms_per_ip = 1;
        let relay = spawn_relay(config).await;
        let first = connect_xff(relay.addr, &rid_str(27), "203.0.113.9, 198.51.100.7").await;
        // Same last hop as the first creator, different spoofed first
        // hop: must count as the same IP and be rejected.
        let mut second = connect_xff(relay.addr, &rid_str(28), "10.0.0.1, 198.51.100.7").await;
        assert_eq!(recv_close(&mut second).await, CLOSE_ROOM_FULL);
        // A genuinely different last hop gets its own slot.
        let mut third = connect_xff(relay.addr, &rid_str(29), "198.51.100.9").await;
        let mut third_joiner = connect(relay.addr, &rid_str(29)).await;
        send(&mut third, b"distinct").await;
        assert_eq!(recv_binary(&mut third_joiner).await, b"distinct");
        let _ = first;
    }

    /// B4: a party whose room died exits on its next frame instead of
    /// pinging its idle timer forever.
    #[tokio::test]
    async fn orphaned_party_exits_when_room_dies() {
        let relay = spawn_relay(RelayConfig::new("127.0.0.1:0".parse().unwrap())).await;
        let rid = rid_str(30);
        let mut creator = connect(relay.addr, &rid).await;
        let mut joiner = connect(relay.addr, &rid).await;
        creator.close(None).await.unwrap();
        // The joiner keeps talking BEFORE reading the pushed close (a
        // tungstenite client refuses sends once it saw a close). The
        // ping lands on an already-dead room, so the loop must exit and
        // drop its socket right after the pushed close - a second close
        // frame may race the client's auto-reply, but the connection
        // must END promptly either way. Without the room-alive check the
        // pinging orphan keeps the socket open until the idle bound.
        tokio::time::sleep(Duration::from_millis(150)).await;
        joiner
            .send(WsMessage::Ping(Vec::new().into()))
            .await
            .unwrap();
        assert_eq!(recv_close(&mut joiner).await, CLOSE_PEER_LEFT);
        match tokio::time::timeout(Duration::from_secs(2), joiner.next()).await {
            Err(_) => panic!("orphan socket stayed open"),
            Ok(Some(Ok(WsMessage::Close(_)))) => {}
            Ok(Some(Ok(other))) => panic!("orphan got {other:?}"),
            Ok(None) => {}
            Ok(Some(Err(_))) => {}
        }
    }

    /// Host shutdown ends live sessions: the party loops watch the
    /// shutdown flip and close, so "off" really means off.
    #[tokio::test]
    async fn host_shutdown_ends_live_sessions() {
        let mut relay = spawn_relay(RelayConfig::new("127.0.0.1:0".parse().unwrap())).await;
        let rid = rid_str(31);
        let mut creator = connect(relay.addr, &rid).await;
        let mut joiner = connect(relay.addr, &rid).await;
        send(&mut creator, b"before").await;
        assert_eq!(recv_binary(&mut joiner).await, b"before");
        if let Some(tx) = relay.shutdown_tx.take() {
            let _ = tx.send(());
        }
        // Uniform outcome: whichever party loop finishes first pushes its
        // own close; the peer's room-death close follows. Both codes mean
        // the same thing.
        for party in [&mut creator, &mut joiner] {
            let code = recv_close(party).await;
            assert!(code == CLOSE_IDLE || code == CLOSE_PEER_LEFT, "got {code}");
        }
    }

    /// A joined room outlives the pairing window; the unjoined expiry
    /// only hits creator-only rooms.
    #[tokio::test]
    async fn joined_room_survives_pairing_window() {
        let mut config = RelayConfig::new("127.0.0.1:0".parse().unwrap());
        config.pairing_window = Duration::from_millis(300);
        let relay = spawn_relay(config).await;
        let rid = rid_str(32);
        let mut creator = connect(relay.addr, &rid).await;
        let mut joiner = connect(relay.addr, &rid).await;
        tokio::time::sleep(Duration::from_millis(600)).await;
        send(&mut creator, b"still-here").await;
        assert_eq!(recv_binary(&mut joiner).await, b"still-here");
    }

    async fn reqwest_stats(addr: SocketAddr) -> StatsJson {
        // A bare TCP GET; no HTTP client dependency wanted in tests.
        let body = raw_http(
            addr,
            "GET /stats HTTP/1.1\r\nHost: relay\r\nConnection: close\r\n\r\n",
        )
        .await;
        let json = body.split("\r\n\r\n").nth(1).expect("body present");
        serde_json::from_str(json).expect("stats json")
    }

    async fn raw_http(addr: SocketAddr, request: &str) -> String {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        let mut sock = tokio::net::TcpStream::connect(addr).await.unwrap();
        sock.write_all(request.as_bytes()).await.unwrap();
        let mut raw = Vec::new();
        sock.read_to_end(&mut raw).await.unwrap();
        String::from_utf8_lossy(&raw).into_owned()
    }

    // Hostility matrix from the certified pairing note: the relay must
    // never interpret, dedupe, reorder, or execute anything, and one
    // hostile client must not disturb another room.

    #[tokio::test]
    async fn hostile_looking_payloads_relay_verbatim() {
        let relay = spawn_relay(RelayConfig::new("127.0.0.1:0".parse().unwrap())).await;
        let rid = rid_str(3);
        let mut creator = connect(relay.addr, &rid).await;
        let mut joiner = connect(relay.addr, &rid).await;

        // Payloads that look like protocol bytes the relay could be
        // tempted to parse: an HTTP request, protobuf wire bytes, and
        // a JSON control command. All are opaque noise here.
        let hostile: [&[u8]; 3] = [
            b"GET /vault HTTP/1.1\r\nHost: evil\r\n\r\n",
            b"\x0a\x04\x01\x02\x12\x03abc\x18\x7f",
            b"{{cmd:unlock,key:x}}",
        ];
        for payload in hostile {
            send(&mut creator, payload).await;
            assert_eq!(recv_binary(&mut joiner).await, payload);
        }

        let stats = reqwest_stats(relay.addr).await;
        assert_eq!(stats.frames_relayed, 3);
    }

    #[tokio::test]
    async fn truncated_client_tears_down_room() {
        let relay = spawn_relay(RelayConfig::new("127.0.0.1:0".parse().unwrap())).await;
        let rid = rid_str(4);
        let mut creator = connect(relay.addr, &rid).await;
        let mut joiner = connect(relay.addr, &rid).await;

        send(&mut creator, b"before-drop").await;
        assert_eq!(recv_binary(&mut joiner).await, b"before-drop");

        // Hard TCP drop mid-session, no close frame: the truncated
        // client must tear the room down and give the peer a clean
        // policy close, never a hang.
        drop(creator);
        assert_eq!(recv_close(&mut joiner).await, CLOSE_PEER_LEFT);

        // The freed rid can be re-created; nothing zombie remains.
        let mut fresh = connect(relay.addr, &rid).await;
        let mut fresh_joiner = connect(relay.addr, &rid).await;
        send(&mut fresh, b"again").await;
        assert_eq!(recv_binary(&mut fresh_joiner).await, b"again");
    }

    #[tokio::test]
    async fn duplicate_and_swapped_frames_forward_in_arrival_order() {
        let relay = spawn_relay(RelayConfig::new("127.0.0.1:0".parse().unwrap())).await;
        let rid = rid_str(5);
        let mut creator = connect(relay.addr, &rid).await;
        let mut joiner = connect(relay.addr, &rid).await;

        // Replay + swap: the relay forwards exactly what arrives, in
        // arrival order. Dedupe and ordering are client-side duties
        // (Noise transport counters).
        send(&mut creator, b"frame-b").await;
        send(&mut creator, b"frame-a").await;
        send(&mut creator, b"frame-b").await;

        assert_eq!(recv_binary(&mut joiner).await, b"frame-b");
        assert_eq!(recv_binary(&mut joiner).await, b"frame-a");
        assert_eq!(recv_binary(&mut joiner).await, b"frame-b");
    }

    #[tokio::test]
    async fn hostile_http_requests_create_no_room() {
        let relay = spawn_relay(RelayConfig::new("127.0.0.1:0".parse().unwrap())).await;
        let rid = rid_str(6);

        // Non-upgrade probes against the room path and the stats path:
        // axum's method router answers 405 and no room may appear.
        let post = raw_http(
            relay.addr,
            &format!(
                "POST /p/{rid} HTTP/1.1\r\nHost: relay\r\nConnection: close\r\nContent-Length: 2\r\n\r\nhi"
            ),
        )
        .await;
        assert!(post.starts_with("HTTP/1.1 405"), "post answered {post}");
        let post_stats = raw_http(
            relay.addr,
            "POST /stats HTTP/1.1\r\nHost: relay\r\nConnection: close\r\n\r\n",
        )
        .await;
        assert!(
            post_stats.starts_with("HTTP/1.1 405"),
            "post stats answered {post_stats}"
        );

        let stats = reqwest_stats(relay.addr).await;
        assert_eq!(stats.rooms_created, 0);
        assert_eq!(stats.rooms_joined, 0);
    }

    #[tokio::test]
    async fn hostile_room_does_not_disturb_sibling_room() {
        let relay = spawn_relay(RelayConfig::new("127.0.0.1:0".parse().unwrap())).await;
        let calm_rid = rid_str(7);
        let hostile_rid = rid_str(8);

        let mut calm_creator = connect(relay.addr, &calm_rid).await;
        let mut calm_joiner = connect(relay.addr, &calm_rid).await;
        let mut hostile_creator = connect(relay.addr, &hostile_rid).await;
        let mut hostile_joiner = connect(relay.addr, &hostile_rid).await;

        // The hostile room's oversize sender dies at the wire boundary
        // (decoder cap), its joiner is released, and only that room dies.
        send(&mut hostile_creator, &vec![0u8; FRAME_CAP + 1]).await;
        assert_eq!(recv_close(&mut hostile_joiner).await, CLOSE_PEER_LEFT);

        send(&mut calm_creator, b"still-alive").await;
        assert_eq!(recv_binary(&mut calm_joiner).await, b"still-alive");

        let stats = reqwest_stats(relay.addr).await;
        // No frame ever reached the policy layer, so no violation counts.
        assert_eq!(stats.closes_frame_violation, 0);
        assert_eq!(stats.frames_relayed, 1);
    }
}

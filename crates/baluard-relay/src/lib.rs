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
//!   close with 1002, oversize frames with 1009.
//! - The creator leaving before a join kills the room at once, so a
//!   probed rid cannot be claimed after the creator drops. After a join,
//!   either side leaving closes the other with 1001 and removes the room.
//! - Inactivity beyond `idle_timeout` closes with 4001; room age beyond
//!   `room_ttl` closes both sides with 4002. Protocol pings count as
//!   liveness, matching the tether's 25 s keepalive.
//!
//! Failure reporting stays uniform: any close is "relay said no", and
//! clients treat it as unreachable. Abuse accounting is counters only
//! (ADR 0114 cut list), exposed at `GET /stats`, never per-client detail.
//!
//! Operational boundary: no TLS and no disk. TLS terminates at the user's
//! reverse proxy (Caddy, Tailscale Funnel) in front of the plain HTTP
//! listener; `trust_proxy` opts into honoring `X-Forwarded-For` for the
//! per-IP room accounting behind such proxies.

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
use tokio::sync::{Mutex, mpsc};

/// Hard wire-frame ceiling. Tether frames are Noise transport messages
/// bounded well below this; the cap is checked before any copy.
pub const FRAME_CAP: usize = 64 * 1024;

const CLOSE_ROOM_FULL: u16 = 1008;
const CLOSE_BAD_FRAME: u16 = 1002;
const CLOSE_OVERSIZE: u16 = 1009;
const CLOSE_PEER_LEFT: u16 = 1001;
const CLOSE_IDLE: u16 = 4001;
const CLOSE_ROOM_TTL: u16 = 4002;

/// Bound on waiting for the peer's close reply after sending ours.
const CLOSE_HANDSHAKE_GRACE: Duration = Duration::from_millis(1000);

/// Relay configuration. Defaults match the self-hosted single-user shape.
#[derive(Clone, Debug)]
pub struct RelayConfig {
    /// Plain HTTP listener; TLS terminates at the front proxy.
    pub listen: SocketAddr,
    /// Concurrent rooms allowed across all peers.
    pub max_rooms: usize,
    /// Concurrent creator rooms allowed per client IP. The accounting key
    /// is `X-Forwarded-For`'s first hop only when `trust_proxy` is set.
    pub max_rooms_per_ip: usize,
    /// Honor `X-Forwarded-For` for the per-IP accounting key. Set only
    /// when the listener is not directly reachable from the internet.
    pub trust_proxy: bool,
    /// Per-connection inactivity bound.
    pub idle_timeout: Duration,
    /// Whole-room age bound (ADR 0114 caps sessions at 24 h; the pairing
    /// window is 120 s inside that).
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
}

struct Room {
    creator_out: mpsc::Sender<Message>,
    joiner_out: Option<mpsc::Sender<Message>>,
    creator_ip: IpAddr,
}

#[derive(Clone)]
struct RelayState {
    rooms: Arc<Mutex<HashMap<[u8; 16], Room>>>,
    per_ip: Arc<Mutex<HashMap<IpAddr, usize>>>,
    config: Arc<RelayConfig>,
    stats: Arc<RelayStats>,
}

impl RelayState {
    async fn remove_room(&self, rid: &[u8; 16]) -> Option<Room> {
        let room = self.rooms.lock().await.remove(rid)?;
        let mut per_ip = self.per_ip.lock().await;
        if let Some(count) = per_ip.get_mut(&room.creator_ip) {
            *count = count.saturating_sub(1);
            if *count == 0 {
                per_ip.remove(&room.creator_ip);
            }
        }
        Some(room)
    }
}

fn close_frame(code: u16) -> Message {
    Message::Close(Some(CloseFrame {
        code,
        reason: "".into(),
    }))
}

fn client_ip(headers: &HeaderMap, fallback: IpAddr, trust_proxy: bool) -> IpAddr {
    if trust_proxy
        && let Some(xff) = headers
            .get("x-forwarded-for")
            .and_then(|v| v.to_str().ok())
            .and_then(|v| v.split(',').next())
            .and_then(|v| v.trim().parse().ok())
    {
        return xff;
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
    let state = RelayState {
        rooms: Arc::new(Mutex::new(HashMap::new())),
        per_ip: Arc::new(Mutex::new(HashMap::new())),
        config: Arc::new(config),
        stats: Arc::new(RelayStats::default()),
    };
    let app = router(state);
    axum::serve(
        listener,
        app.into_make_service_with_connect_info::<SocketAddr>(),
    )
    .with_graceful_shutdown(shutdown)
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
    ws.on_upgrade(move |socket| run_party(state, rid, ip, socket))
}

enum Outcome {
    Creator,
    Joiner,
    Reject(u16),
}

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
            Outcome::Joiner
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
        let count = per_ip.entry(ip).or_insert(0);
        if *count >= state.config.max_rooms_per_ip {
            state.stats.rejects_per_ip.fetch_add(1, Ordering::Relaxed);
            return Outcome::Reject(CLOSE_ROOM_FULL);
        }
        *count += 1;
    }
    rooms.insert(
        rid,
        Room {
            creator_out: out,
            joiner_out: None,
            creator_ip: ip,
        },
    );
    state.stats.rooms_created.fetch_add(1, Ordering::Relaxed);

    // Whole-room age bound: whoever is still connected at expiry is
    // closed, and the room is gone for any later connection.
    let ttl_state = state.clone();
    tokio::spawn(async move {
        tokio::time::sleep(ttl_state.config.room_ttl).await;
        let Some(room) = ttl_state.remove_room(&rid).await else {
            return;
        };
        ttl_state.stats.closes_ttl.fetch_add(1, Ordering::Relaxed);
        let _ = room.creator_out.send(close_frame(CLOSE_ROOM_TTL)).await;
        if let Some(joiner) = room.joiner_out {
            let _ = joiner.send(close_frame(CLOSE_ROOM_TTL)).await;
        }
    });
    Outcome::Creator
}

async fn run_party(state: RelayState, rid: [u8; 16], ip: IpAddr, socket: WebSocket) {
    let (party_tx, mut party_rx) = mpsc::channel::<Message>(64);
    let (in_tx, mut in_rx) = mpsc::channel::<Message>(64);
    let (mut sink, mut stream): (SplitSink<WebSocket, Message>, SplitStream<WebSocket>) =
        socket.split();

    let out_pump = tokio::spawn(async move {
        while let Some(msg) = party_rx.recv().await {
            if sink.send(msg).await.is_err() {
                break;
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

    let self_close = match register(&state, rid, ip, party_tx.clone()).await {
        Outcome::Reject(code) => Some(code),
        Outcome::Creator => creator_loop(&state, rid, &mut in_rx).await,
        Outcome::Joiner => joiner_loop(&state, rid, &mut in_rx).await,
    };
    if let Some(code) = self_close {
        let _ = party_tx.send(close_frame(code)).await;
    }

    // Dropping the channel ends the outbound pump; teardown already sent
    // every close frame the contract requires. Then drain inbound briefly
    // so the peer's close reply completes the handshake instead of racing
    // an abrupt TCP reset.
    drop(party_tx);
    let _ = out_pump.await;
    let _ = tokio::time::timeout(CLOSE_HANDSHAKE_GRACE, &mut in_pump).await;
    in_pump.abort();
}

async fn next_frame(state: &RelayState, in_rx: &mut mpsc::Receiver<Message>) -> Option<Message> {
    // An idle timeout reports as a normal end, folding into the pump-ended
    // case the loops already handle.
    tokio::time::timeout(state.config.idle_timeout, in_rx.recv())
        .await
        .unwrap_or_default()
}

/// Returns the close code this party must receive, if any. A peer-
/// initiated close returns None: the wire already carried it.
async fn creator_loop(
    state: &RelayState,
    rid: [u8; 16],
    in_rx: &mut mpsc::Receiver<Message>,
) -> Option<u16> {
    let mut saw_close = false;
    let self_close = loop {
        let Some(msg) = next_frame(state, in_rx).await else {
            break Some(CLOSE_IDLE); // inbound pump ended or idle fired
        };
        match msg {
            Message::Binary(data) => {
                if data.len() > FRAME_CAP {
                    state
                        .stats
                        .closes_frame_violation
                        .fetch_add(1, Ordering::Relaxed);
                    if let Some(room) = state.remove_room(&rid).await
                        && let Some(joiner) = room.joiner_out
                    {
                        let _ = joiner.send(close_frame(CLOSE_OVERSIZE)).await;
                    }
                    break Some(CLOSE_OVERSIZE);
                }
                relay_frame(state, rid, data, true).await;
            }
            Message::Text(_) => {
                state
                    .stats
                    .closes_frame_violation
                    .fetch_add(1, Ordering::Relaxed);
                if let Some(room) = state.remove_room(&rid).await
                    && let Some(joiner) = room.joiner_out
                {
                    let _ = joiner.send(close_frame(CLOSE_BAD_FRAME)).await;
                }
                break Some(CLOSE_BAD_FRAME);
            }
            Message::Ping(_) | Message::Pong(_) => {}
            Message::Close(_) => {
                saw_close = true;
                break None;
            }
        }
    };
    if !saw_close {
        state.stats.closes_idle.fetch_add(1, Ordering::Relaxed);
    }
    // The room dies with the creator either way, so a probed rid cannot
    // outlive its creator.
    if let Some(room) = state.remove_room(&rid).await
        && let Some(joiner) = room.joiner_out
    {
        let _ = joiner.send(close_frame(CLOSE_PEER_LEFT)).await;
    }
    self_close
}

async fn joiner_loop(
    state: &RelayState,
    rid: [u8; 16],
    in_rx: &mut mpsc::Receiver<Message>,
) -> Option<u16> {
    let mut saw_close = false;
    let self_close = loop {
        let Some(msg) = next_frame(state, in_rx).await else {
            break Some(CLOSE_IDLE); // inbound pump ended or idle fired
        };
        match msg {
            Message::Binary(data) => {
                if data.len() > FRAME_CAP {
                    state
                        .stats
                        .closes_frame_violation
                        .fetch_add(1, Ordering::Relaxed);
                    if let Some(room) = state.remove_room(&rid).await {
                        let _ = room.creator_out.send(close_frame(CLOSE_OVERSIZE)).await;
                    }
                    break Some(CLOSE_OVERSIZE);
                }
                relay_frame(state, rid, data, false).await;
            }
            Message::Text(_) => {
                state
                    .stats
                    .closes_frame_violation
                    .fetch_add(1, Ordering::Relaxed);
                if let Some(room) = state.remove_room(&rid).await {
                    let _ = room.creator_out.send(close_frame(CLOSE_BAD_FRAME)).await;
                }
                break Some(CLOSE_BAD_FRAME);
            }
            Message::Ping(_) | Message::Pong(_) => {}
            Message::Close(_) => {
                saw_close = true;
                break None;
            }
        }
    };
    if !saw_close {
        state.stats.closes_idle.fetch_add(1, Ordering::Relaxed);
    }
    // The joiner leaving (idle, clean close, or violation) kills the room,
    // and the creator learns which policy fired.
    if let Some(room) = state.remove_room(&rid).await {
        let _ = room.creator_out.send(close_frame(CLOSE_PEER_LEFT)).await;
    }
    self_close
}

async fn relay_frame(
    state: &RelayState,
    rid: [u8; 16],
    data: axum::body::Bytes,
    from_creator: bool,
) {
    let rooms = state.rooms.lock().await;
    let Some(room) = rooms.get(&rid) else {
        return;
    };
    let peer = if from_creator {
        room.joiner_out.as_ref()
    } else {
        Some(&room.creator_out)
    };
    let Some(peer_out) = peer else {
        drop(rooms);
        state
            .stats
            .frames_dropped_no_peer
            .fetch_add(1, Ordering::Relaxed);
        return;
    };
    if peer_out.send(Message::Binary(data)).await.is_ok() {
        state.stats.frames_relayed.fetch_add(1, Ordering::Relaxed);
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
    async fn oversize_frame_closes_with_1009() {
        let relay = spawn_relay(RelayConfig::new("127.0.0.1:0".parse().unwrap())).await;
        let rid = rid_str(4);
        let mut creator = connect(relay.addr, &rid).await;
        let mut joiner = connect(relay.addr, &rid).await;
        let oversize = vec![0u8; FRAME_CAP + 1];
        send(&mut creator, &oversize).await;
        assert_eq!(recv_close(&mut creator).await, CLOSE_OVERSIZE);
        assert_eq!(recv_close(&mut joiner).await, CLOSE_OVERSIZE);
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
        config.idle_timeout = Duration::from_millis(200);
        let relay = spawn_relay(config).await;
        let mut creator = connect(relay.addr, &rid_str(11)).await;
        // Pings at 100 ms keep the connection alive past three idle
        // windows; without the liveness credit the close fires at 200 ms.
        for _ in 0..6 {
            tokio::time::sleep(Duration::from_millis(100)).await;
            creator
                .send(WsMessage::Ping(Vec::new().into()))
                .await
                .unwrap();
        }
        // Still alive past the windows: a fresh joiner registers and the
        // creator relays to it before any idle bound fires.
        let mut joiner = connect(relay.addr, &rid_str(11)).await;
        tokio::time::sleep(Duration::from_millis(100)).await;
        send(&mut creator, b"alive").await;
        assert_eq!(recv_binary(&mut joiner).await, b"alive");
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

        // The hostile room violates the frame cap; only it may die.
        send(&mut hostile_creator, &vec![0u8; FRAME_CAP + 1]).await;
        assert_eq!(recv_close(&mut hostile_joiner).await, CLOSE_OVERSIZE);

        send(&mut calm_creator, b"still-alive").await;
        assert_eq!(recv_binary(&mut calm_joiner).await, b"still-alive");

        let stats = reqwest_stats(relay.addr).await;
        assert_eq!(stats.closes_frame_violation, 1);
        assert_eq!(stats.frames_relayed, 1);
    }
}

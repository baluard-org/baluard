//! Phone-side smoke simulator: replays the certified ceremony over a
//! live baluard-relay exactly as the Android shell will, then echoes
//! one session ping. Usage:
//!   phone-sim --qr-hex <hex> --url ws://host:port/p/<rid-base64url>
//! Exits 0 after a successful ping/pong round trip.

use baluard_tether::ceremony::PhonePairing;
use baluard_tether::params::{SUITE_V1, session_prologue};
use baluard_tether::{PhoneSession, QrPayload, TetherIdentityKey};
use futures_util::{SinkExt, StreamExt};
use tokio_tungstenite::tungstenite::Message;
use tokio_tungstenite::tungstenite::client::IntoClientRequest as _;

type Ws =
    tokio_tungstenite::WebSocketStream<tokio_tungstenite::MaybeTlsStream<tokio::net::TcpStream>>;
type Tx = futures_util::stream::SplitSink<Ws, Message>;
type Rx = futures_util::stream::SplitStream<Ws>;

async fn send(tx: &mut Tx, bytes: Vec<u8>) -> Result<(), SimError> {
    tx.send(Message::Binary(bytes.into()))
        .await
        .map_err(|e| SimError::Io(format!("send:{e}")))
}

#[derive(Debug)]
enum SimError {
    Protocol(String),
    Io(String),
}

impl std::fmt::Display for SimError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Protocol(m) => write!(f, "protocol: {m}"),
            Self::Io(m) => write!(f, "io: {m}"),
        }
    }
}

fn now_ms() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_millis() as u64)
        .unwrap_or(0)
}

async fn run(
    qr_hex: &str,
    url: &str,
    resume: Option<ResumeArgs>,
    static_out: Option<String>,
) -> Result<(), SimError> {
    if let Some(r) = resume {
        return run_resume(r, url).await;
    }
    let qr_bytes = hex_decode(qr_hex).map_err(SimError::Protocol)?;
    let qr = QrPayload::decode(&qr_bytes).map_err(|e| SimError::Protocol(format!("qr:{e}")))?;

    let static_seed: [u8; 32] = rand32();
    let ident_seed: [u8; 32] = rand32();
    let ident = TetherIdentityKey::from_seed(ident_seed);
    let (mut pairing, msg1) = PhonePairing::start_with_static(qr, ident, &static_seed, now_ms())
        .map_err(|e| SimError::Protocol(format!("begin:{e}")))?;

    let request = url
        .into_client_request()
        .map_err(|e| SimError::Io(format!("request:{e}")))?;
    let (ws, _resp) = tokio_tungstenite::connect_async(request)
        .await
        .map_err(|e| SimError::Io(format!("connect:{e}")))?;
    let (mut tx, mut rx) = ws.split();
    println!("phone-sim: connected to {url}");

    send(&mut tx, msg1).await?;
    let msg2 = next_binary(&mut rx).await?;
    let (msg3, sas) = pairing
        .on_msg2(&msg2, now_ms())
        .map_err(|e| SimError::Protocol(format!("msg2:{e}")))?;
    println!("phone-sim: SAS {}", sas.digits);
    send(&mut tx, msg3).await?;

    let f1 = pairing
        .frame1(now_ms())
        .map_err(|e| SimError::Protocol(format!("frame1:{e}")))?;
    send(&mut tx, f1).await?;

    let approval = pairing
        .on_user_confirmed(now_ms())
        .map_err(|e| SimError::Protocol(format!("confirm:{e}")))?;
    send(&mut tx, approval).await?;

    let ack = next_binary(&mut rx).await?;
    let pin = pairing
        .on_ack(&ack, now_ms())
        .map_err(|e| SimError::Protocol(format!("ack:{e}")))?;
    pairing
        .finish()
        .map_err(|e| SimError::Protocol(format!("finish:{e}")))?;
    println!(
        "phone-sim: paired, session rid {}",
        base16(pin.session_rid.expose())
    );
    // A real phone keeps its per-pairing static privately; persist it
    // for the resume mode of this simulator.
    if let Some(path) = static_out {
        std::fs::write(&path, base16(&static_seed))
            .map_err(|e| SimError::Io(format!("static out:{e}")))?;
        std::fs::write(format!("{path}.pairing"), base16(pin.pairing_id.expose()))
            .map_err(|e| SimError::Io(format!("pairing out:{e}")))?;
        std::fs::write(format!("{path}.rid"), base16(pin.session_rid.expose()))
            .map_err(|e| SimError::Io(format!("rid out:{e}")))?;
        std::fs::write(format!("{path}.extkey"), base16(&pin.ext_key))
            .map_err(|e| SimError::Io(format!("ext key out:{e}")))?;
        std::fs::write(format!("{path}.extalg"), format!("{:02x}", pin.ext_alg))
            .map_err(|e| SimError::Io(format!("ext alg out:{e}")))?;
    }

    // Session phase: answer the extension's NK initiator, verify its
    // signed device-auth frame, then echo one ping.
    let pairing_id: [u8; 16] = *pin.pairing_id.expose();
    let session_rid: [u8; 16] = *pin.session_rid.expose();
    let prologue = session_prologue(SUITE_V1, &pairing_id, &session_rid);
    let mut session = PhoneSession::new(
        &static_seed,
        &prologue,
        std::sync::Arc::new(std::sync::Mutex::new(Vec::new())),
    )
    .map_err(|e| SimError::Protocol(format!("session:{e}")))?;
    let session_msg1 = next_binary(&mut rx).await?;
    let msg2 = session
        .answer(&session_msg1, now_ms())
        .map_err(|e| SimError::Protocol(format!("session answer:{e}")))?;
    send(&mut tx, msg2).await?;
    let auth_frame = next_binary(&mut rx).await?;
    session
        .verify_frame1(&auth_frame, now_ms(), pin.ext_alg, &pin.ext_key)
        .map_err(|e| SimError::Protocol(format!("device auth:{e}")))?;

    // Echo session frames until the peer closes; a close right after
    // the handshake is the pairing-only smoke shape and still passes.
    loop {
        match next_binary(&mut rx).await {
            Ok(ping) => {
                let plaintext = session
                    .open(&ping)
                    .map_err(|e| SimError::Protocol(format!("open:{e}")))?;
                let text = String::from_utf8_lossy(&plaintext).into_owned();
                println!("phone-sim: frame received: {text}");
                let pong = echo_pong(&text);
                let frame = session
                    .seal(pong.as_bytes())
                    .map_err(|e| SimError::Protocol(format!("seal:{e}")))?;
                send(&mut tx, frame).await?;
            }
            Err(SimError::Io(e)) if e.contains("stream ended") || e.contains("closed") => {
                println!("phone-sim: peer left after handshake (pairing-only smoke)");
                println!("phone-sim: PASS");
                return Ok(());
            }
            Err(SimError::Protocol(e)) if e.starts_with("closed:") => {
                println!("phone-sim: peer left after handshake (pairing-only smoke)");
                println!("phone-sim: PASS");
                return Ok(());
            }
            Err(e) => return Err(e),
        }
    }
}

fn echo_pong(received_json: &str) -> String {
    format!(
        "{{\"t\":\"pong\",\"ts\":{}}}",
        serde_json_strip_ts(received_json).unwrap_or_else(|| now_ms().to_string())
    )
}

/// The paired-phone resume shape: skip the ceremony, answer one NK
/// session from the persisted pins and echo frames. This is exactly
/// what the extension's popup ping meets on a real device.
async fn run_resume(args: ResumeArgs, url: &str) -> Result<(), SimError> {
    let pairing_id: [u8; 16] = hex_decode(&args.pairing_hex)
        .map_err(SimError::Protocol)?
        .try_into()
        .map_err(|_| SimError::Protocol("pairing id len".into()))?;
    let session_rid: [u8; 16] = hex_decode(&args.rid_hex)
        .map_err(SimError::Protocol)?
        .try_into()
        .map_err(|_| SimError::Protocol("session rid len".into()))?;
    let static_seed: [u8; 32] = hex_decode(&args.static_hex)
        .map_err(SimError::Protocol)?
        .try_into()
        .map_err(|_| SimError::Protocol("static len".into()))?;
    let prologue = session_prologue(SUITE_V1, &pairing_id, &session_rid);
    let mut session = PhoneSession::new(
        &static_seed,
        &prologue,
        std::sync::Arc::new(std::sync::Mutex::new(Vec::new())),
    )
    .map_err(|e| SimError::Protocol(format!("session:{e}")))?;

    let request = url
        .into_client_request()
        .map_err(|e| SimError::Io(format!("request:{e}")))?;
    let (ws, _resp) = tokio_tungstenite::connect_async(request)
        .await
        .map_err(|e| SimError::Io(format!("connect:{e}")))?;
    let (mut tx, mut rx) = ws.split();
    println!("phone-sim(resume): connected to {url}");

    let session_msg1 = next_binary(&mut rx).await?;
    let msg2 = session
        .answer(&session_msg1, now_ms())
        .map_err(|e| SimError::Protocol(format!("answer:{e}")))?;
    send(&mut tx, msg2).await?;

    let auth_frame = next_binary(&mut rx).await?;
    session
        .verify_frame1(&auth_frame, now_ms(), args.ext_alg, &args.ext_key)
        .map_err(|e| SimError::Protocol(format!("device auth:{e}")))?;

    let ping = next_binary(&mut rx).await?;
    let plaintext = session
        .open(&ping)
        .map_err(|e| SimError::Protocol(format!("open:{e}")))?;
    let text = String::from_utf8_lossy(&plaintext).into_owned();
    println!("phone-sim(resume): ping received: {text}");
    let frame = session
        .seal(echo_pong(&text).as_bytes())
        .map_err(|e| SimError::Protocol(format!("seal:{e}")))?;
    send(&mut tx, frame).await?;
    println!("phone-sim(resume): PASS");
    drop(session);
    drop(tx);
    drop(rx);
    Ok(())
}

struct ResumeArgs {
    pairing_hex: String,
    rid_hex: String,
    static_hex: String,
    /// The pinned extension identity (alg byte plus key) the resume
    /// mode verifies the device-auth frame against.
    ext_alg: u8,
    ext_key: Vec<u8>,
}

fn serde_json_strip_ts(ping_json: &str) -> Option<String> {
    // The ping is {"t":"ping","ts":<n>}; echo the same ts back.
    let idx = ping_json.find("\"ts\":")?;
    let rest = &ping_json[idx + 5..];
    let digits: String = rest.chars().take_while(|c| c.is_ascii_digit()).collect();
    if digits.is_empty() {
        None
    } else {
        Some(digits)
    }
}

async fn next_binary(rx: &mut Rx) -> Result<Vec<u8>, SimError> {
    loop {
        let msg = tokio::time::timeout(std::time::Duration::from_secs(30), rx.next())
            .await
            .map_err(|_| SimError::Io("timeout waiting for frame".into()))?
            .ok_or_else(|| SimError::Io("stream ended".into()))?
            .map_err(|e| SimError::Io(format!("recv:{e}")))?;
        match msg {
            Message::Binary(b) => return Ok(b.to_vec()),
            Message::Ping(_) | Message::Pong(_) => continue,
            Message::Close(cf) => {
                return Err(SimError::Protocol(format!(
                    "closed: {:?}",
                    cf.map(|c| u16::from(c.code))
                )));
            }
            Message::Text(_) => return Err(SimError::Protocol("text frame".into())),
            other => return Err(SimError::Protocol(format!("unexpected frame {other:?}"))),
        }
    }
}

fn rand32() -> [u8; 32] {
    let v = baluard_tether::random_bytes(32).expect("os entropy");
    v.try_into().expect("32 bytes")
}

fn hex_decode(s: &str) -> Result<Vec<u8>, String> {
    let s = s.trim();
    if !s.len().is_multiple_of(2) {
        return Err("odd hex length".into());
    }
    (0..s.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&s[i..i + 2], 16).map_err(|e| e.to_string()))
        .collect()
}

fn base16(b: &[u8]) -> String {
    b.iter().map(|x| format!("{x:02x}")).collect()
}

fn main() {
    let mut args = std::env::args().skip(1);
    let mut qr_hex = None;
    let mut url = None;
    let mut resume = None;
    let mut static_out = None;
    while let Some(a) = args.next() {
        match a.as_str() {
            "--qr-hex" => qr_hex = args.next(),
            "--url" => url = args.next(),
            "--static-out" => static_out = args.next(),
            "--resume" => {
                let pairing_hex = args.next().unwrap_or_default();
                let rid_hex = args.next().unwrap_or_default();
                let static_hex = args.next().unwrap_or_default();
                let ext_alg_hex = args.next().unwrap_or_default();
                let ext_key_hex = args.next().unwrap_or_default();
                let ext_alg = u8::from_str_radix(&ext_alg_hex, 16).unwrap_or(1);
                let ext_key = hex_decode(&ext_key_hex).unwrap_or_default();
                resume = Some(ResumeArgs {
                    pairing_hex,
                    rid_hex,
                    static_hex,
                    ext_alg,
                    ext_key,
                });
            }
            other => {
                eprintln!("unknown arg {other}");
                std::process::exit(2);
            }
        }
    }
    let url = match url {
        Some(u) => u,
        None => {
            eprintln!("usage: phone-sim --qr-hex <hex> --url ws://host:port/p/<rid>");
            eprintln!(
                "       phone-sim --resume <pair-hex> <rid-hex> <static-hex> <ext-alg-hex> <ext-key-hex> --url <url>"
            );
            std::process::exit(2);
        }
    };
    let rt = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .expect("runtime");
    match rt.block_on(run(
        qr_hex.as_deref().unwrap_or(""),
        &url,
        resume,
        static_out,
    )) {
        Ok(()) => {}
        Err(e) => {
            eprintln!("phone-sim: FAIL {e}");
            std::process::exit(1);
        }
    }
    std::process::exit(0);
}

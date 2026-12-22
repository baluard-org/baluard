//! Shared daemon IPC client: transport, `TokenStore` trait, and
//! protocol-range gate. Intentionally free of `baluard-core` linkage so
//! lightweight UI and CLI clients can talk to `baluard-daemon` without
//! pulling crypto, git, or vault storage crates.

pub mod transport;

use std::io::Write;
use std::path::Path;
use std::time::Duration;

use anyhow::{Context, Result, bail};
pub use baluard_proto::{
    GatewayRequest, GatewayResponse, IPC_PROTOCOL_MAX, IPC_PROTOCOL_MIN, IPC_PROTOCOL_VERSION,
};
use prost::Message;
pub use transport::{IpcStream, MAX_FRAME_LEN};
use zeroize::Zeroize;

/// Session-token persistence abstraction implemented by each client
/// (file/env store in CLI, in-memory store in desktop).
pub trait TokenStore {
    fn get_token(&self, socket_path: Option<&Path>, slug: Option<&str>) -> Option<String>;
    fn set_token(&self, socket_path: Option<&Path>, slug: Option<&str>, token: &str, alias: bool);
    fn clear_token(&self, socket_path: Option<&Path>, slug: Option<&str>);
}

/// Send one Protobuf gateway request over `socket` and enforce the
/// reverse IPC-version range gate on the daemon's reply.
pub fn send_request(
    socket: &Path,
    action: &str,
    payload: &str,
    session_token: &str,
    slug: &str,
) -> Result<GatewayResponse> {
    send_request_with_limit(socket, action, payload, session_token, slug, MAX_FRAME_LEN)
}

/// Same as [`send_request`], with an explicit response frame ceiling.
pub fn send_request_with_limit(
    socket: &Path,
    action: &str,
    payload: &str,
    session_token: &str,
    slug: &str,
    max_response_len: usize,
) -> Result<GatewayResponse> {
    let mut stream = IpcStream::connect(socket)
        .with_context(|| format!("Cannot connect to daemon at {}", socket.display()))?;
    stream.set_timeouts(Duration::from_secs(30), Duration::from_secs(5))?;

    let mut req = GatewayRequest {
        action: action.to_string(),
        payload: payload.to_string(),
        session_token: session_token.to_string(),
        slug: slug.to_string(),
        ipc_version: IPC_PROTOCOL_VERSION,
    };
    let mut body = req.encode_to_vec();

    let mut header = Vec::with_capacity(10);
    encode_varint(body.len() as u64, &mut header);
    stream.write_all(&header)?;
    stream.write_all(&body)?;
    stream.flush()?;
    stream.shutdown()?;

    body.zeroize();
    req.payload.zeroize();
    req.session_token.zeroize();

    let buf = stream.read_frame(max_response_len)?;
    let (resp_len, offset) = decode_varint_checked(&buf).context("Invalid response varint")?;

    let resp_len_usize =
        usize::try_from(resp_len).context("Response frame length overflows usize")?;
    let resp_end = offset
        .checked_add(resp_len_usize)
        .context("Response frame offset overflows usize")?;
    if resp_end > buf.len() {
        bail!(
            "Response frame truncated: declared {} bytes but only {} available",
            resp_len,
            buf.len() - offset
        );
    }

    let response = GatewayResponse::decode(&buf[offset..resp_end])
        .context("Failed to decode daemon response")?;

    check_daemon_ipc_range(
        response.ipc_version,
        response.ipc_min_version,
        response.ipc_max_version,
    )?;

    Ok(response)
}

/// Reverse IPC gate: refuse when the daemon's supported range excludes
/// this client's protocol version. All-zero fields mean a pre-field
/// daemon, which speaks version 1.
pub fn check_daemon_ipc_range(cur: u32, min: u32, max: u32) -> Result<()> {
    let (cur, min, max) = if cur == 0 && min == 0 && max == 0 {
        (1, 1, 1)
    } else {
        (cur, min, max)
    };
    if !(min..=max).contains(&IPC_PROTOCOL_VERSION) {
        bail!(
            "daemon speaks IPC protocol {cur} (supports {min}-{max}); this client speaks {IPC_PROTOCOL_VERSION}; update Baluard"
        );
    }
    Ok(())
}

pub fn encode_varint(mut value: u64, buf: &mut Vec<u8>) {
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

pub fn decode_varint_checked(data: &[u8]) -> Result<(u64, usize)> {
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
        if shift >= 64 {
            bail!("Varint overflow");
        }
    }
    bail!("Incomplete varint")
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn ipc_range_gate_handles_current_legacy_and_out_of_range() {
        assert!(check_daemon_ipc_range(0, 0, 0).is_ok());
        assert!(check_daemon_ipc_range(1, 1, 1).is_ok());
        let err = check_daemon_ipc_range(2, 2, 3).unwrap_err();
        assert!(err.to_string().contains("supports 2-3"));
    }

    #[cfg(unix)]
    #[test]
    fn send_request_roundtrips_over_unix_socket() {
        use std::io::Read as _;

        let dir = tempfile::tempdir().unwrap();
        let sock = dir.path().join("daemon.sock");
        let listener = std::os::unix::net::UnixListener::bind(&sock).unwrap();

        let server = std::thread::spawn(move || {
            let (mut conn, _) = listener.accept().unwrap();
            let mut buf = Vec::new();
            conn.read_to_end(&mut buf).unwrap();
            let (len, off) = decode_varint_checked(&buf).unwrap();
            let req = GatewayRequest::decode(&buf[off..off + len as usize]).unwrap();
            assert_eq!(req.action, "vault.info");
            assert_eq!(req.ipc_version, IPC_PROTOCOL_VERSION);

            let resp = GatewayResponse {
                success: true,
                payload: r#"{"ok":true}"#.into(),
                ipc_version: IPC_PROTOCOL_VERSION,
                ipc_min_version: IPC_PROTOCOL_MIN,
                ipc_max_version: IPC_PROTOCOL_MAX,
                mutated: false,
                ..Default::default()
            };
            let body = resp.encode_to_vec();
            let mut frame = Vec::new();
            encode_varint(body.len() as u64, &mut frame);
            frame.extend_from_slice(&body);
            conn.write_all(&frame).unwrap();
        });

        let resp = send_request(&sock, "vault.info", "{}", "tok", "default").unwrap();
        assert!(resp.success);
        assert_eq!(resp.payload, r#"{"ok":true}"#);
        server.join().unwrap();
    }
}

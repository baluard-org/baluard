//! systemd readiness notification (sd_notify protocol, READY=1 only).
//!
//! With the user unit set to Type=notify, `systemctl --user restart` waits
//! for this signal before reporting the unit as started, so a CLI command
//! chained after the restart can no longer race the socket bind. NOTIFY_SOCKET
//! unset (plain runs, e2e harness, non-systemd shells) is a silent no-op.

/// Send READY=1 to the socket named by NOTIFY_SOCKET. Returns false when the
/// variable is unset or delivery fails; both are non-fatal by design.
#[cfg(unix)]
pub fn notify_ready() -> bool {
    let Some(spec) = std::env::var_os("NOTIFY_SOCKET") else {
        return false;
    };
    let ok = notify_ready_at(&std::path::PathBuf::from(&spec));
    if !ok {
        log::warn!(
            "sd_notify delivery failed for NOTIFY_SOCKET={}",
            spec.to_string_lossy()
        );
    }
    ok
}

/// Core sender taking the socket path directly. A leading '@' names a
/// Linux abstract-namespace socket, per the sd_notify(3) convention.
#[cfg(unix)]
fn notify_ready_at(socket: &std::path::Path) -> bool {
    use std::os::unix::net::UnixDatagram;

    let bytes = socket.as_os_str().as_encoded_bytes();
    let dgram = if let Some(abstract_name) = bytes.strip_prefix(b"@") {
        #[cfg(target_os = "linux")]
        {
            use std::os::linux::net::SocketAddrExt;
            use std::os::unix::net::SocketAddr;
            SocketAddr::from_abstract_name(abstract_name).and_then(|addr| {
                let d = UnixDatagram::unbound()?;
                d.connect_addr(&addr)?;
                Ok(d)
            })
        }
        #[cfg(not(target_os = "linux"))]
        {
            let _ = abstract_name;
            return false;
        }
    } else {
        UnixDatagram::unbound().and_then(|d| {
            d.connect(socket)?;
            Ok(d)
        })
    };
    let Ok(dgram) = dgram else {
        return false;
    };
    dgram.send(b"READY=1").map(|n| n == 7).unwrap_or(false)
}

#[cfg(unix)]
#[cfg(test)]
mod tests {
    use super::*;
    use std::os::unix::net::UnixDatagram;

    #[test]
    fn ready_reaches_a_path_socket() {
        let dir = std::env::temp_dir().join(format!("baluard-notify-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let sock = dir.join("notify.sock");
        let _ = std::fs::remove_file(&sock);
        let server = UnixDatagram::bind(&sock).unwrap();
        assert!(notify_ready_at(&sock));
        let mut buf = [0u8; 16];
        let n = server.recv(&mut buf).unwrap();
        assert_eq!(&buf[..n], b"READY=1");
        let _ = std::fs::remove_file(&sock);
    }

    #[test]
    fn missing_socket_is_a_quiet_no_op() {
        let nowhere =
            std::env::temp_dir().join(format!("baluard-notify-none-{}", std::process::id()));
        let _ = std::fs::remove_file(&nowhere);
        assert!(!notify_ready_at(&nowhere));
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn abstract_address_form_connects() {
        use std::os::linux::net::SocketAddrExt;
        use std::os::unix::net::SocketAddr;

        // Abstract sockets need no filesystem node; use a likely-unique name.
        let suffix = format!(
            "baluard-notify-test-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        );
        let name = std::path::PathBuf::from(format!("@{suffix}"));
        let addr = SocketAddr::from_abstract_name(suffix.as_bytes()).unwrap();
        let server = UnixDatagram::bind_addr(&addr).unwrap();
        assert!(notify_ready_at(&name));
        let mut buf = [0u8; 16];
        let n = server.recv(&mut buf).unwrap();
        assert_eq!(&buf[..n], b"READY=1");
    }
}

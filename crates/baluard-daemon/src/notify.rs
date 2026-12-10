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
    notify_ready_at(&std::path::PathBuf::from(spec))
}

/// Core sender taking the socket path directly. A leading '@' names a
/// Linux abstract-namespace socket, per the sd_notify(3) convention.
#[cfg(unix)]
fn notify_ready_at(socket: &std::path::Path) -> bool {
    use std::os::unix::net::UnixDatagram;

    let addr = socket.as_os_str().to_owned();
    let dgram = if addr.as_encoded_bytes().starts_with(b"@") {
        let mut bytes = addr.as_encoded_bytes().to_vec();
        bytes[0] = 0;
        let abstract_path = unsafe {
            // SAFETY: systemd writes the abstract address as UTF-8; only the
            // leading byte changed from '@' to NUL.
            std::path::PathBuf::from(std::ffi::OsString::from_encoded_bytes_unchecked(bytes))
        };
        UnixDatagram::unbound().and_then(|d| d.connect(abstract_path).map(|_| d))
    } else {
        UnixDatagram::unbound().and_then(|d| d.connect(socket).map(|_| d))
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

    #[test]
    fn abstract_address_form_connects() {
        // Abstract sockets need no filesystem node; use a likely-unique name.
        let name = std::path::PathBuf::from(format!(
            "@baluard-notify-test-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        let mut bytes = name.as_os_str().as_encoded_bytes().to_vec();
        bytes[0] = 0;
        // SAFETY: same abstract-address construction as notify_ready_at.
        let server_addr = unsafe { std::ffi::OsString::from_encoded_bytes_unchecked(bytes) };
        let server = UnixDatagram::bind(std::path::Path::new(&server_addr)).unwrap();
        assert!(notify_ready_at(&name));
        let mut buf = [0u8; 16];
        let n = server.recv(&mut buf).unwrap();
        assert_eq!(&buf[..n], b"READY=1");
    }
}

//! Client-side IPC transport to the daemon.
//!
//! Unix: a Unix socket at `paths::socket_path()`. Windows: a named pipe —
//! std has no named-pipe API, so the client goes through `windows-sys`
//! here; the daemon's server side uses tokio's named-pipe support.

use std::io;
use std::path::Path;
use std::time::Duration;

/// Frames larger than this are refused: mirrors the daemon's
/// MAX_FRAME_SIZE so a bogus length prefix cannot balloon an allocation.
pub const MAX_FRAME_LEN: usize = 4 * 1024 * 1024;

/// Blocking client connection to the daemon. Sync on purpose: the CLI and
/// the NMH worker threads are not async, and the desktop client must not
/// freeze the UI on a stalled daemon (hence the timeouts).
pub struct IpcStream {
    #[cfg(unix)]
    inner: std::os::unix::net::UnixStream,
    #[cfg(windows)]
    handle: windows_sys::Win32::Foundation::HANDLE,
    #[cfg(windows)]
    read_timeout: Option<Duration>,
}

// The HANDLE is owned (closed on drop) and never shared; reads and writes
// happen from whichever thread owns the stream.
#[cfg(windows)]
unsafe impl Send for IpcStream {}
#[cfg(windows)]
unsafe impl Sync for IpcStream {}

impl IpcStream {
    #[cfg(unix)]
    pub fn connect(path: &Path) -> io::Result<Self> {
        let inner = std::os::unix::net::UnixStream::connect(path)?;
        if !unix_peer_matches_euid(&inner)? {
            return Err(io::Error::new(
                io::ErrorKind::PermissionDenied,
                "socket peer does not belong to this user; refusing to talk to it",
            ));
        }
        Ok(Self { inner })
    }

    #[cfg(windows)]
    pub fn connect(path: &Path) -> io::Result<Self> {
        use std::os::windows::ffi::OsStrExt;
        use windows_sys::Win32::Foundation::{
            ERROR_FILE_NOT_FOUND, ERROR_PIPE_BUSY, GENERIC_READ, GENERIC_WRITE,
            INVALID_HANDLE_VALUE,
        };
        use windows_sys::Win32::Storage::FileSystem::{
            CreateFileW, OPEN_EXISTING, SECURITY_IDENTIFICATION, SECURITY_SQOS_PRESENT,
        };
        use windows_sys::Win32::System::Pipes::{GetNamedPipeServerProcessId, WaitNamedPipeW};

        let wide: Vec<u16> = path
            .as_os_str()
            .encode_wide()
            .chain(std::iter::once(0))
            .collect();
        let mut handle = std::ptr::null_mut();
        for attempt in 0..3u32 {
            // SAFETY: wide is a NUL-terminated UTF-16 path; the handle is validated before any use.
            handle = unsafe {
                CreateFileW(
                    wide.as_ptr(),
                    GENERIC_READ | GENERIC_WRITE,
                    0,
                    std::ptr::null(),
                    OPEN_EXISTING,
                    SECURITY_SQOS_PRESENT | SECURITY_IDENTIFICATION,
                    std::ptr::null_mut(),
                )
            };
            if !handle.is_null() && handle != INVALID_HANDLE_VALUE {
                break;
            }
            let err = io::Error::last_os_error();
            if err.raw_os_error() == Some(ERROR_PIPE_BUSY as i32) && attempt < 2 {
                // SAFETY: wide is the same NUL-terminated UTF-16 pipe name opened above.
                unsafe {
                    WaitNamedPipeW(wide.as_ptr(), 100);
                }
                continue;
            }
            if err.raw_os_error() == Some(ERROR_FILE_NOT_FOUND as i32) {
                return Err(io::Error::new(io::ErrorKind::NotFound, err));
            }
            return Err(err);
        }
        if handle.is_null() || handle == INVALID_HANDLE_VALUE {
            return Err(io::Error::new(io::ErrorKind::TimedOut, "pipe is busy"));
        }

        let mut server_pid: u32 = 0;
        // SAFETY: handle is a live pipe handle and server_pid is writable.
        if unsafe { GetNamedPipeServerProcessId(handle, &mut server_pid) } == 0 {
            let err = io::Error::last_os_error();
            // SAFETY: handle is a live pipe handle; CloseHandle only releases it.
            unsafe {
                windows_sys::Win32::Foundation::CloseHandle(handle);
            }
            return Err(err);
        }
        if !server_is_same_user(server_pid) {
            // SAFETY: handle is a live pipe handle; CloseHandle only releases it.
            unsafe {
                windows_sys::Win32::Foundation::CloseHandle(handle);
            }
            return Err(io::Error::new(
                io::ErrorKind::PermissionDenied,
                "pipe server does not belong to this user; refusing to talk to it",
            ));
        }

        Ok(Self {
            handle,
            read_timeout: None,
        })
    }

    pub fn shutdown(&mut self) -> io::Result<()> {
        #[cfg(unix)]
        {
            self.inner.shutdown(std::net::Shutdown::Write)
        }
        #[cfg(windows)]
        {
            Ok(())
        }
    }

    pub fn set_timeouts(&mut self, read: Duration, write: Duration) -> io::Result<()> {
        #[cfg(unix)]
        {
            self.inner.set_read_timeout(Some(read))?;
            self.inner.set_write_timeout(Some(write))?;
            Ok(())
        }
        #[cfg(windows)]
        {
            let _ = write;
            self.read_timeout = Some(read);
            Ok(())
        }
    }

    pub fn read_frame(&mut self, max_len: usize) -> io::Result<Vec<u8>> {
        use std::io::Read as _;
        let mut len: u64 = 0;
        let mut shift = 0u32;
        let mut byte = [0u8; 1];
        let mut out = Vec::new();
        loop {
            if shift >= 70 {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    "response varint overflow",
                ));
            }
            let n = self.read(&mut byte)?;
            if n == 0 {
                if out.is_empty() {
                    return Ok(out);
                }
                return Err(io::Error::new(
                    io::ErrorKind::UnexpectedEof,
                    "unexpected EOF while reading varint length",
                ));
            }
            out.push(byte[0]);
            len |= ((byte[0] & 0x7F) as u64) << shift;
            if byte[0] & 0x80 == 0 {
                break;
            }
            shift += 7;
        }
        if len as usize > max_len {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                format!("response frame too large: {len} > {max_len}"),
            ));
        }
        let header_len = out.len();
        out.resize(header_len + len as usize, 0);
        self.read_exact(&mut out[header_len..])?;
        Ok(out)
    }
}

impl io::Read for IpcStream {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        #[cfg(unix)]
        return io::Read::read(&mut self.inner, buf);
        #[cfg(windows)]
        {
            use windows_sys::Win32::Foundation::{ERROR_BROKEN_PIPE, ERROR_PIPE_NOT_CONNECTED};
            use windows_sys::Win32::Storage::FileSystem::ReadFile;
            use windows_sys::Win32::System::Pipes::PeekNamedPipe;

            if buf.is_empty() {
                return Ok(0);
            }
            let deadline = self.read_timeout.map(|t| std::time::Instant::now() + t);
            loop {
                let mut available: u32 = 0;
                // SAFETY: handle is live; the null pointers select the availability-only form and available is writable.
                let ok = unsafe {
                    PeekNamedPipe(
                        self.handle,
                        std::ptr::null_mut(),
                        0,
                        std::ptr::null_mut(),
                        &mut available,
                        std::ptr::null_mut(),
                    )
                };
                if ok == 0 {
                    let err = io::Error::last_os_error();
                    if err.raw_os_error() == Some(ERROR_BROKEN_PIPE as i32)
                        || err.raw_os_error() == Some(ERROR_PIPE_NOT_CONNECTED as i32)
                    {
                        return Ok(0);
                    }
                    return Err(err);
                }
                if available > 0 {
                    break;
                }
                match deadline {
                    Some(d) if std::time::Instant::now() >= d => {
                        return Err(io::Error::new(
                            io::ErrorKind::TimedOut,
                            "daemon read timed out",
                        ));
                    }
                    _ => std::thread::sleep(Duration::from_millis(20)),
                }
            }
            let len = buf.len().min(u32::MAX as usize) as u32;
            let mut read: u32 = 0;
            // SAFETY: buf is writable for len bytes, read is writable, and the handle is live.
            let ok = unsafe {
                ReadFile(
                    self.handle,
                    buf.as_mut_ptr(),
                    len,
                    &mut read,
                    std::ptr::null_mut(),
                )
            };
            if ok == 0 {
                let err = io::Error::last_os_error();
                if err.raw_os_error() == Some(ERROR_BROKEN_PIPE as i32) {
                    return Ok(0);
                }
                return Err(err);
            }
            Ok(read as usize)
        }
    }
}

impl io::Write for IpcStream {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        #[cfg(unix)]
        return io::Write::write(&mut self.inner, buf);
        #[cfg(windows)]
        {
            use windows_sys::Win32::Storage::FileSystem::WriteFile;

            let len = buf.len().min(u32::MAX as usize) as u32;
            let mut written: u32 = 0;
            // SAFETY: buf is readable for len bytes, written is writable, and the handle is live.
            let ok = unsafe {
                WriteFile(
                    self.handle,
                    buf.as_ptr(),
                    len,
                    &mut written,
                    std::ptr::null_mut(),
                )
            };
            if ok == 0 {
                return Err(io::Error::last_os_error());
            }
            Ok(written as usize)
        }
    }

    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}

impl Drop for IpcStream {
    fn drop(&mut self) {
        // SAFETY: handle is live until this Drop runs exactly once.
        #[cfg(windows)]
        unsafe {
            windows_sys::Win32::Foundation::CloseHandle(self.handle);
        }
    }
}

/// Raw SID bytes for this process's token user, empty on failure.
#[cfg(windows)]
pub fn own_sid() -> Option<Vec<u8>> {
    use windows_sys::Win32::Foundation::CloseHandle;
    use windows_sys::Win32::Security::{
        GetLengthSid, GetTokenInformation, TOKEN_QUERY, TOKEN_USER, TokenUser,
    };
    use windows_sys::Win32::System::Threading::{GetCurrentProcess, OpenProcessToken};

    // SAFETY: token out-slots are written by OpenProcessToken and closed on every
    // path; the token buffer is sized by the first GetTokenInformation call.
    unsafe {
        let mut token = std::ptr::null_mut();
        if OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &mut token) == 0 {
            return None;
        }
        let mut len = 0u32;
        GetTokenInformation(token, TokenUser, std::ptr::null_mut(), 0, &mut len);
        let mut buf = vec![0u8; len as usize];
        let ok = GetTokenInformation(token, TokenUser, buf.as_mut_ptr() as *mut _, len, &mut len);
        CloseHandle(token);
        if ok == 0 {
            return None;
        }
        let user = &*(buf.as_ptr() as *const TOKEN_USER);
        let psid = user.User.Sid;
        let n = GetLengthSid(psid) as usize;
        let mut out = vec![0u8; n];
        std::ptr::copy_nonoverlapping(psid as *const u8, out.as_mut_ptr(), n);
        Some(out)
    }
}

#[cfg(windows)]
fn server_is_same_user(pid: u32) -> bool {
    use windows_sys::Win32::Foundation::CloseHandle;
    use windows_sys::Win32::Security::{
        EqualSid, GetTokenInformation, TOKEN_QUERY, TOKEN_USER, TokenUser,
    };
    use windows_sys::Win32::System::Threading::{
        OpenProcess, OpenProcessToken, PROCESS_QUERY_LIMITED_INFORMATION,
    };

    // SAFETY: process/token handles are checked before use and closed on every path.
    unsafe {
        let Some(own) = own_sid() else {
            return false;
        };
        let process = OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, 0, pid);
        if process.is_null() {
            return false;
        }
        let mut token = std::ptr::null_mut();
        let ok = OpenProcessToken(process, TOKEN_QUERY, &mut token);
        CloseHandle(process);
        if ok == 0 {
            return false;
        }
        let mut len = 0u32;
        GetTokenInformation(token, TokenUser, std::ptr::null_mut(), 0, &mut len);
        let mut buf = vec![0u8; len as usize];
        let ok = GetTokenInformation(token, TokenUser, buf.as_mut_ptr() as *mut _, len, &mut len);
        CloseHandle(token);
        if ok == 0 {
            return false;
        }
        let user = &*(buf.as_ptr() as *const TOKEN_USER);
        let theirs = user.User.Sid;
        EqualSid(own.as_ptr() as *mut _, theirs) != 0
    }
}

#[cfg(unix)]
fn unix_peer_matches_euid(stream: &std::os::unix::net::UnixStream) -> io::Result<bool> {
    use std::os::unix::io::AsRawFd;
    let fd = stream.as_raw_fd();
    #[cfg(any(target_os = "linux", target_os = "android"))]
    {
        // SAFETY: ucred is plain data; zeroed memory is valid before getsockopt fills it.
        let mut cred: libc::ucred = unsafe { std::mem::zeroed() };
        let mut cred_len: libc::socklen_t = std::mem::size_of::<libc::ucred>() as libc::socklen_t;
        // SAFETY: cred_len carries sizeof(ucred); getsockopt writes into cred on a live socket.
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
            return Err(io::Error::last_os_error());
        }
        // SAFETY: geteuid takes no pointers and cannot fail.
        Ok(cred.uid == unsafe { libc::geteuid() })
    }
    #[cfg(not(any(target_os = "linux", target_os = "android")))]
    {
        let mut uid: libc::uid_t = 0;
        let mut gid: libc::gid_t = 0;
        // SAFETY: getpeereid writes uid/gid into valid writable stack locals for a live socket.
        let ret = unsafe { libc::getpeereid(fd, &mut uid, &mut gid) };
        if ret != 0 {
            return Err(io::Error::last_os_error());
        }
        // SAFETY: geteuid takes no pointers and cannot fail.
        Ok(uid == unsafe { libc::geteuid() })
    }
}

#[cfg(all(test, unix))]
mod tests {
    use super::*;

    #[test]
    fn f17_unix_connect_verifies_same_uid_peer() {
        let dir = tempfile::tempdir().unwrap();
        let sock = dir.path().join("test.sock");
        let listener = std::os::unix::net::UnixListener::bind(&sock).unwrap();
        let handle = std::thread::spawn(move || {
            let _ = listener.accept();
        });
        let stream =
            IpcStream::connect(&sock).expect("same-UID unix connect must pass SO_PEERCRED");
        drop(stream);
        let _ = handle.join();
    }
}

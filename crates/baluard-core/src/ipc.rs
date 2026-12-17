//! Client-side IPC transport (re-exported from `baluard-daemon-client`)
//! plus Windows server-side named-pipe DACL helpers.

pub use baluard_daemon_client::transport::{IpcStream, MAX_FRAME_LEN};

#[cfg(windows)]
/// "S-1-5-..." string for the current process token's user SID, parsed
/// from the raw SID bytes. Pipe names are machine-global, so the SID
/// (not the spoofable USERNAME env) segments them per user.
pub fn windows_pipe_user_suffix() -> String {
    let Some(sid) = baluard_daemon_client::transport::own_sid() else {
        return "default".into();
    };
    sid_string(&sid)
}

/// SECURITY_ATTRIBUTES granting GENERIC_ALL only to this user's SID.
/// The CreateNamedPipe default DACL hands read access to Everyone, which
/// would let any local account hold a connected instance open. The daemon
/// passes this to every pipe instance it creates.
#[cfg(windows)]
pub fn user_dacl_security_attributes() -> Option<UserSecurityAttributes> {
    use windows_sys::Win32::Foundation::GENERIC_ALL;
    use windows_sys::Win32::Security::{
        ACL, ACL_REVISION, AddAccessAllowedAceEx, InitializeAcl, InitializeSecurityDescriptor,
        SetSecurityDescriptorDacl,
    };
    use windows_sys::Win32::System::SystemServices::SECURITY_DESCRIPTOR_REVISION;

    let sid = baluard_daemon_client::transport::own_sid()?;
    let mut acl_buf = [0u8; 512];
    let acl_len = 16 + 8 + 8 + sid.len();
    if acl_len > acl_buf.len() {
        return None;
    }
    // SAFETY: sd is zeroed and writable; acl_buf covers acl_len bytes, size-checked above.
    unsafe {
        let mut sd: SECURITY_DESCRIPTOR = std::mem::zeroed();
        if InitializeSecurityDescriptor(&mut sd as *mut _ as *mut _, SECURITY_DESCRIPTOR_REVISION)
            == 0
        {
            return None;
        }
        if InitializeAcl(
            acl_buf.as_mut_ptr() as *mut ACL,
            acl_len as u32,
            ACL_REVISION,
        ) == 0
        {
            return None;
        }
        if AddAccessAllowedAceEx(
            acl_buf.as_mut_ptr() as *mut ACL,
            ACL_REVISION,
            0,
            GENERIC_ALL,
            sid.as_ptr() as *mut _,
        ) == 0
        {
            return None;
        }
        if SetSecurityDescriptorDacl(
            &mut sd as *mut _ as *mut _,
            1,
            acl_buf.as_ptr() as *const ACL,
            0,
        ) == 0
        {
            return None;
        }
        Some(UserSecurityAttributes {
            sd,
            acl: acl_buf,
            sa: SECURITY_ATTRIBUTES {
                nLength: std::mem::size_of::<SECURITY_ATTRIBUTES>() as u32,
                lpSecurityDescriptor: std::ptr::null_mut(),
                bInheritHandle: 0,
            },
        })
    }
}

#[cfg(windows)]
mod security {
    pub use windows_sys::Win32::Security::{SECURITY_ATTRIBUTES, SECURITY_DESCRIPTOR};
}
#[cfg(windows)]
use security::{SECURITY_ATTRIBUTES, SECURITY_DESCRIPTOR};

/// Owns the SD + ACL backing the pointer handed to pipe creation. The
/// daemon must keep this alive for the duration of each create call.
#[cfg(windows)]
pub struct UserSecurityAttributes {
    sd: SECURITY_DESCRIPTOR,
    acl: [u8; 512],
    sa: SECURITY_ATTRIBUTES,
}

#[cfg(windows)]
impl UserSecurityAttributes {
    pub fn as_ptr(&mut self) -> *mut SECURITY_ATTRIBUTES {
        use windows_sys::Win32::Security::SetSecurityDescriptorDacl;
        // SAFETY: sd.Dacl points into self.acl; the struct must not move again
        // between as_ptr() and the end of the pipe-create call, or the DACL
        // pointer dangles.
        unsafe {
            SetSecurityDescriptorDacl(
                &mut self.sd as *mut _ as *mut _,
                1,
                self.acl.as_ptr() as *const _,
                0,
            );
        }
        self.sa.lpSecurityDescriptor = &mut self.sd as *mut _ as *mut _;
        &mut self.sa
    }
}

/// Send wrapper for [`UserSecurityAttributes`].
#[cfg(windows)]
pub struct SendablePipeAttrs(UserSecurityAttributes);

#[cfg(windows)]
// Safety: see the type doc.
unsafe impl Send for SendablePipeAttrs {}

#[cfg(windows)]
impl SendablePipeAttrs {
    pub fn new(attrs: UserSecurityAttributes) -> Self {
        Self(attrs)
    }

    pub fn as_ptr(&mut self) -> *mut std::ffi::c_void {
        self.0.as_ptr() as *mut std::ffi::c_void
    }
}

/// Render raw SID bytes as the "S-1-5-..." text form without Win32 allocs.
#[cfg(windows)]
fn sid_string(sid: &[u8]) -> String {
    if sid.len() < 8 {
        return "default".into();
    }
    let count = sid[1] as usize;
    if sid.len() < 8 + count * 4 {
        return "default".into();
    }
    let mut authority: u64 = 0;
    for &b in &sid[2..8] {
        authority = (authority << 8) | b as u64;
    }
    let mut out = format!("S-{}-{authority}", sid[0]);
    for i in 0..count {
        let sub = u32::from_le_bytes(sid[8 + i * 4..12 + i * 4].try_into().unwrap());
        out.push_str(&format!("-{sub}"));
    }
    out
}

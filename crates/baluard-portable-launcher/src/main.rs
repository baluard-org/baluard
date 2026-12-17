//! Portable-build entry point (Windows). Sets the portable environment:
//! all state on the drive next to the executable, a per-copy IPC pipe so
//! an installed Baluard (or a second portable copy) is never touched, and
//! a startup WebView2 gate (ADR0128): the machine's runtime is checked
//! against the SDK floor and the bundled Microsoft bootstrapper installs
//! the Evergreen runtime per-user when absent. With no arguments it
//! launches the desktop app; any arguments forward to the CLI, so one
//! executable serves both entry points. `--apply-update <dir>`
//! is an internal mode: the desktop app extracts a verified release zip to
//! a staging folder and re-runs the launcher with it, and this process
//! swaps the files in place (old files renamed aside, `data\` untouched)
//! before relaunching the app. `BALUARD_PORTABLE`
//! also gates browser-bridge registration, self-update,
//! and the SSH agent listener in baluard-core, baluard-cli, and
//! baluard-daemon; in-app updates use the portable flow instead.

#![cfg_attr(not(windows), allow(dead_code, unused_imports))]

use std::path::{Path, PathBuf};
#[cfg(windows)]
use windows_sys::Win32::Foundation::HANDLE;

const DESKTOP_EXE: &str = "baluard-desktop.exe";
const CLI_EXE: &str = "baluard.exe";
const WEBVIEW2_DIR: &str = "WebView2";
const BOOTSTRAP_EXE: &str = "MicrosoftEdgeWebview2Setup.exe";
const DATA_DIR_NAME: &str = "data";
/// Minimum supported runtime: webview2-com-sys 0.39.1 vendors SDK
/// 1.0.3800.47, whose documented full-API floor is runtime
/// 145.0.3800.47 (learn.microsoft.com webview2 release-notes
/// sdk/1-0-3800-47). Bump with the dependency; the launcher crate must
/// carry the same crate version as the desktop lockfile.
const MIN_WEBVIEW2_VERSION: &str = "145.0.3800.47";

/// Environment the launcher removes from its own process before applying
/// the portable values, so a parent shell carrying stale BALUARD_* or
/// WebView2 overrides cannot leak into the child.
const INHERITED_KEYS: &[&str] = &[
    "BALUARD_PORTABLE",
    "BALUARD_DATA_DIR",
    "BALUARD_SOCKET",
    "BALUARD_LOG_DIR",
    "BALUARD_CACHE_DIR",
    "BALUARD_DISABLE_KEYRING",
    "BALUARD_NO_UPDATE_CHECK",
    "WEBVIEW2_BROWSER_EXECUTABLE_FOLDER",
    "WEBVIEW2_USER_DATA_FOLDER",
    // A hostile parent could otherwise steer runtime selection or inject
    // browser flags (e.g. a remote debugging port) into the vault UI.
    "WEBVIEW2_ADDITIONAL_BROWSER_ARGUMENTS",
    "WEBVIEW2_RELEASE_CHANNEL_PREFERENCE",
    "WEBVIEW2_CHANNEL_SEARCH_KIND",
];

/// Which program to start for this invocation.
#[derive(Debug, PartialEq)]
enum EntryMode {
    Desktop,
    Cli,
    ApplyUpdate(PathBuf),
}

/// clap requires a subcommand, so an argument-less CLI run is only a help
/// message: no-args is free to mean "open the app". A bare --apply-update
/// without a path falls through to the CLI, which rejects the unknown
/// argument with a clear usage error.
fn entry_mode(args: &[String]) -> EntryMode {
    match args.first() {
        None => EntryMode::Desktop,
        Some(arg) if arg == update::UPDATE_ARG => match args.get(1) {
            Some(dir) => EntryMode::ApplyUpdate(PathBuf::from(dir)),
            None => EntryMode::Cli,
        },
        Some(_) => EntryMode::Cli,
    }
}

/// Pipe name derived from the install folder: two copies of the zip on one
/// machine must never adopt each other's daemon (the daemon adoption check
/// only compares versions, so a shared name would show copy A's vault in
/// copy B). Sanitized to pipe-safe characters and version-stable; the
/// daemon's user-DACL keeps other local users out regardless.
fn pipe_name(exe_dir: &Path) -> String {
    format!(r"\\.\pipe\baluard-portable-{}", instance_tail(exe_dir))
}

/// Per-copy discriminator: sanitized tail of the install folder, shared by
/// the IPC pipe and the update-swap mutex so both scope to one copy.
fn instance_tail(exe_dir: &Path) -> String {
    let sanitized: String = exe_dir
        .to_string_lossy()
        .to_lowercase()
        .chars()
        .filter(|c| c.is_ascii_alphanumeric())
        .collect();
    // Tail of the path: drives differ at the front (D:\ vs E:\), which is
    // exactly what must NOT collide; short shared suffixes stay readable.
    let start = sanitized.len().saturating_sub(64);
    sanitized[start..].to_string()
}

/// Environment applied to this process before spawning anything, so every
/// child inherits the portable posture: state on the drive, per-copy pipe,
/// keyring off (tokens fall back to a file in data\), CLI update checks
/// off, and the in-folder runtime hatch when valid. The browser-executable
/// override is set only when the hatch holds a loader-usable runtime:
/// pointing it at a missing folder would defeat the Evergreen fallback.
fn env_pairs(exe_dir: &Path, has_webview: bool) -> Vec<(&'static str, String)> {
    let data_dir = exe_dir.join("data");
    let mut pairs = vec![
        ("BALUARD_PORTABLE", "1".to_string()),
        ("BALUARD_DATA_DIR", data_dir.to_string_lossy().into_owned()),
        ("BALUARD_SOCKET", pipe_name(exe_dir)),
        (
            "BALUARD_LOG_DIR",
            data_dir.join("logs").to_string_lossy().into_owned(),
        ),
        (
            "BALUARD_CACHE_DIR",
            data_dir.join("cache").to_string_lossy().into_owned(),
        ),
        ("BALUARD_DISABLE_KEYRING", "1".to_string()),
        ("BALUARD_NO_UPDATE_CHECK", "1".to_string()),
        (
            "WEBVIEW2_USER_DATA_FOLDER",
            data_dir.join("webview").to_string_lossy().into_owned(),
        ),
    ];
    if has_webview {
        pairs.push((
            "WEBVIEW2_BROWSER_EXECUTABLE_FOLDER",
            exe_dir.join(WEBVIEW2_DIR).to_string_lossy().into_owned(),
        ));
    }
    pairs
}

fn exe_dir() -> Result<PathBuf, String> {
    let exe = std::env::current_exe().map_err(|e| format!("current_exe: {e}"))?;
    exe.parent()
        .map(Path::to_path_buf)
        .ok_or_else(|| "executable has no parent directory".to_string())
}

/// In-folder fixed-runtime hatch: valid only when the loader-consumed exe
/// is actually present, so a stale or half-deleted folder cannot win
/// resolution (the update swap removes it after the ADR0128 migration).
fn hatch_dir(exe_dir: &Path) -> Option<PathBuf> {
    let dir = exe_dir.join(WEBVIEW2_DIR);
    dir.join("msedgewebview2.exe").is_file().then_some(dir)
}

/// Stale-bundle migration on normal launches: the in-app update swap of a
/// pre-gate build (0.20.x) ran from the OLD launcher binary, which has no
/// removal step, so the bundled folder can survive the swap until this
/// launch. Bootstrapper + folder together mark the copy as default shape
/// and the folder as a leftover bundle; a folder without the bootstrapper
/// is a user escape hatch and stays.
fn remove_stale_runtime(exe_dir: &Path) {
    if !exe_dir.join(BOOTSTRAP_EXE).is_file() {
        return;
    }
    let target = exe_dir.join(WEBVIEW2_DIR);
    if target.symlink_metadata().is_ok() {
        // Best effort: a leftover the gate cannot see through still fails
        // the hatch validation, never silently wins resolution.
        let _ = std::fs::remove_dir_all(&target);
    }
}

/// Leading run of digits and dots: runtime version strings can carry a
/// channel suffix ("143.0.x.y-beta"), which never compares.
fn parse_runtime_version(s: &str) -> Option<Vec<u32>> {
    let num = s
        .trim()
        .split(|c: char| !c.is_ascii_digit() && c != '.')
        .next()?;
    let mut parts = Vec::new();
    for part in num.split('.') {
        if part.is_empty() {
            return None;
        }
        parts.push(part.parse().ok()?);
    }
    (!parts.is_empty()).then_some(parts)
}

/// Lexicographic compare with zero padding: a higher major wins outright
/// (146.0.0.0 beats floor 145.0.3800.47 even though its later components
/// are smaller), and a truncated version only fails against nonzero
/// floor components at its end.
fn version_meets_floor(found: &[u32], floor: &[u32]) -> bool {
    for (i, m) in floor.iter().enumerate() {
        match found.get(i).copied().unwrap_or(0).cmp(m) {
            std::cmp::Ordering::Less => return false,
            std::cmp::Ordering::Greater => return true,
            std::cmp::Ordering::Equal => {}
        }
    }
    true
}

/// Startup decision for the WebView2 runtime (ADR0128). Absent offers
/// install only; below floor offers install plus run-anyway; an in-folder
/// runtime that wins resolution offers run-anyway only, because
/// installing the Evergreen runtime cannot change that folder's
/// precedence.
#[derive(Debug, PartialEq)]
enum GateAction {
    Proceed,
    OfferInstall,
    OfferInstallOrRun,
    OfferRunAnyway,
}

fn gate_action(version: Option<&str>, hatch: bool) -> GateAction {
    let floor = parse_runtime_version(MIN_WEBVIEW2_VERSION).expect("MIN_WEBVIEW2_VERSION parses");
    let meets = version
        .and_then(parse_runtime_version)
        .is_some_and(|v| version_meets_floor(&v, &floor));
    match (meets, hatch, version.is_some()) {
        (true, _, _) => GateAction::Proceed,
        (false, _, false) => GateAction::OfferInstall,
        (false, true, true) => GateAction::OfferRunAnyway,
        (false, false, true) => GateAction::OfferInstallOrRun,
    }
}

/// In-place update swap. On Windows a running executable can be RENAMED
/// but not overwritten, so every replacement goes rename-aside first; the
/// retry window covers the seconds the old desktop and its webview
/// processes need to exit.
/// In-place update swap. On Windows a running executable can be RENAMED
/// but not overwritten, so every replacement is two renames: old file into
/// update-backup\, staged file into place. Renames are same-volume and
/// O(1), so no copies, no extra disk, and a rollback is two renames back.
mod update {
    use std::path::{Path, PathBuf};
    use std::time::{Duration, Instant};

    pub const UPDATE_ARG: &str = "--apply-update";
    const BACKUP_DIR: &str = "update-backup";
    pub(crate) const STAGING_DIR: &str = "update-staging";
    const JOURNAL: &str = "journal.txt";
    /// Per-operation retry window: renames wait out the old desktop and
    /// its webview processes exiting. Each operation gets its OWN window:
    /// a shared deadline would be spent before later entries run.
    const OP_DEADLINE: Duration = Duration::from_secs(20);
    const RETRY_PAUSE: Duration = Duration::from_millis(500);

    fn fs_retry<F, T>(what: &str, op: F) -> Result<T, String>
    where
        F: Fn() -> std::io::Result<T>,
    {
        let deadline = Instant::now() + OP_DEADLINE;
        loop {
            match op() {
                Ok(v) => return Ok(v),
                Err(e) => {
                    if Instant::now() >= deadline {
                        return Err(format!("{what}: {e}"));
                    }
                    std::thread::sleep(RETRY_PAUSE);
                }
            }
        }
    }

    fn remove_any(path: &Path) -> std::io::Result<()> {
        let meta = std::fs::symlink_metadata(path)?;
        if meta.file_type().is_dir() && !meta.file_type().is_symlink() {
            std::fs::remove_dir_all(path)
        } else {
            std::fs::remove_file(path)
        }
    }

    fn is_single_normal_name(name: &str) -> bool {
        if name.is_empty() || name == "." || name == ".." {
            return false;
        }
        let mut comps = Path::new(name).components();
        matches!(comps.next(), Some(std::path::Component::Normal(_))) && comps.next().is_none()
    }

    fn backup_path(install: &Path, name: &std::ffi::OsStr) -> PathBuf {
        install.join(BACKUP_DIR).join(name)
    }

    /// Swap every staging entry into the install folder. `data` is skipped
    /// defensively even though a release zip never carries it: a user
    /// staging from a live folder must not be able to clobber vaults
    /// (case-insensitive: NTFS and exFAT are).
    ///
    /// The desktop exe goes LAST so an early failure still leaves a
    /// launchable install behind. A journal (target/backup pairs) written
    /// before the first rename lets cleanup_previous restore the exact old
    /// tree if this process dies mid-swap.
    pub fn apply_update(staging: &Path, install: &Path) -> Result<(), String> {
        // Read before the swap: the loop empties staging, so a post-hoc
        // check would never see a zip-shipped runtime folder.
        let staged_runtime = staging.join(super::WEBVIEW2_DIR).is_dir();
        if !staging.join(super::DESKTOP_EXE).is_file() {
            return Err("update package is incomplete (no desktop app inside)".into());
        }
        let backup_dir = install.join(BACKUP_DIR);
        std::fs::create_dir_all(&backup_dir).map_err(|e| format!("create backup dir: {e}"))?;
        let mut entries: Vec<PathBuf> = std::fs::read_dir(staging)
            .map_err(|e| format!("read staging: {e}"))?
            .filter_map(|e| e.ok().map(|e| e.path()))
            .filter(|p| p.file_name().is_some_and(|n| n != JOURNAL))
            .collect();
        entries.sort();
        entries.sort_by_key(|p| p.file_name() == Some(std::ffi::OsStr::new(super::DESKTOP_EXE)));
        let mut applied: Vec<(PathBuf, Option<PathBuf>)> = Vec::new();
        let journal = staging.join(JOURNAL);
        let write_journal = |applied: &[(PathBuf, Option<PathBuf>)]| -> std::io::Result<()> {
            use std::io::Write;
            let mut out = std::io::BufWriter::new(std::fs::File::create(&journal)?);
            for (target, backup) in applied {
                let Some(name) = target.file_name().and_then(|n| n.to_str()) else {
                    continue;
                };
                let has_backup = if backup.is_some() { "1" } else { "0" };
                writeln!(out, "{name}\t{has_backup}")?;
            }
            out.flush()
        };
        let result = (|| -> Result<(), String> {
            for entry in &entries {
                let Some(name) = entry.file_name() else {
                    continue;
                };
                if name.eq_ignore_ascii_case(super::DATA_DIR_NAME) {
                    continue;
                }
                let target = install.join(name);
                if target.symlink_metadata().is_ok() {
                    let backup = backup_path(install, name);
                    let _ = remove_any(&backup);
                    fs_retry("move old file aside", || std::fs::rename(&target, &backup))
                        .inspect_err(|_| rollback(install, &applied))?;
                    applied.push((target.clone(), Some(backup.clone())));
                } else {
                    applied.push((target.clone(), None));
                }
                write_journal(&applied).map_err(|e| {
                    rollback(install, &applied);
                    format!("write journal: {e}")
                })?;
                if let Err(e) =
                    fs_retry("move update into place", || std::fs::rename(entry, &target))
                {
                    rollback(install, &applied);
                    return Err(e);
                }
            }
            Ok(())
        })();
        if result.is_ok() {
            let _ = std::fs::remove_file(&journal);
            let _ = std::fs::remove_dir_all(&backup_dir);
            let _ = std::fs::remove_dir_all(staging);
            if !staged_runtime {
                // ADR0128 migration: a pre-gate zip's bundled runtime must
                // not survive the swap, or an unpatched Chromium keeps
                // winning resolution. Best effort: if removal fails, the
                // gate's below-floor dialog still catches the folder.
                let target = install.join(super::WEBVIEW2_DIR);
                if target.symlink_metadata().is_ok() {
                    fs_retry("remove stale bundled runtime", || remove_any(&target)).ok();
                }
            }
            Ok(())
        } else {
            result
        }
    }

    /// Restore the exact old tree: renamed-aside files go back over their
    /// targets; pure new copies (no old file existed) are removed.
    fn rollback(install: &Path, applied: &[(PathBuf, Option<PathBuf>)]) {
        for (target, backup) in applied.iter().rev() {
            if let Some(backup) = backup {
                if backup.exists() {
                    let _ = remove_any(target);
                    let _ = std::fs::rename(backup, target);
                }
            } else {
                let _ = remove_any(target);
            }
        }
        // Empty backup dir from the rolled-back renames; a failed restore
        // leaves files behind, so only an empty dir is ever removed.
        let _ = std::fs::remove_dir(install.join(BACKUP_DIR));
    }

    /// Crash recovery + leftover sweep on normal launches. A journal from
    /// a swap that died mid-way restores the old tree INSTEAD of sweeping;
    /// otherwise the backup dir and staging folder are leftovers from a
    /// completed swap or a rolled-back failure. Only those two launcher-
    /// owned paths are ever touched.
    pub fn cleanup_previous(install: &Path) {
        let staging = install.join(STAGING_DIR);
        let journal = staging.join(JOURNAL);
        if journal.is_file() {
            restore_from_journal(install, &journal);
            let _ = std::fs::remove_dir_all(&staging);
            return;
        }
        let _ = remove_any(&install.join(BACKUP_DIR));
        let _ = std::fs::remove_dir_all(&staging);
    }

    fn restore_from_journal(install: &Path, journal: &Path) {
        let Ok(text) = std::fs::read_to_string(journal) else {
            return;
        };
        for line in text.lines().rev() {
            let Some((name, flag)) = line.split_once('\t') else {
                continue;
            };
            if !is_single_normal_name(name) {
                continue;
            }
            let target = install.join(name);
            if flag == "0" {
                let _ = remove_any(&target);
            } else if flag == "1" {
                let backup = backup_path(install, std::ffi::OsStr::new(name));
                if backup.exists() {
                    let _ = remove_any(&target);
                    let _ = std::fs::rename(&backup, &target);
                }
            }
        }
        let _ = remove_any(&install.join(BACKUP_DIR));
    }
}

#[cfg(windows)]
mod win {
    use super::*;
    use std::os::windows::ffi::OsStrExt;
    use std::os::windows::process::CommandExt;
    use std::process::Command;
    use std::time::{Duration, Instant};
    use windows_sys::Win32::Foundation::CloseHandle;
    use windows_sys::Win32::Security::Cryptography::{
        CERT_INFO, CERT_NAME_SIMPLE_DISPLAY_TYPE, CERT_QUERY_CONTENT_FLAG_PKCS7_SIGNED_EMBED,
        CERT_QUERY_FORMAT_FLAG_BINARY, CERT_QUERY_OBJECT_FILE, CMSG_SIGNER_CERT_INFO_PARAM,
        CertCloseStore, CertFreeCertificateContext, CertGetNameStringW,
        CertGetSubjectCertificateFromStore, CryptMsgClose, CryptMsgGetParam, CryptQueryObject,
        HCERTSTORE,
    };
    use windows_sys::Win32::Security::WinTrust::{
        WINTRUST_ACTION_GENERIC_VERIFY_V2, WINTRUST_DATA, WINTRUST_DATA_0, WINTRUST_FILE_INFO,
        WTD_CACHE_ONLY_URL_RETRIEVAL, WTD_CHOICE_FILE, WTD_REVOKE_NONE, WTD_STATEACTION_CLOSE,
        WTD_STATEACTION_VERIFY, WTD_UI_NONE, WinVerifyTrust,
    };
    use windows_sys::Win32::System::Console::SetConsoleCtrlHandler;
    use windows_sys::Win32::System::Threading::{
        CREATE_NEW_PROCESS_GROUP, CREATE_NO_WINDOW, DETACHED_PROCESS,
    };
    use windows_sys::Win32::UI::WindowsAndMessaging::{
        IDNO, IDOK, IDYES, MB_ICONERROR, MB_ICONINFORMATION, MB_ICONWARNING, MB_OK, MB_OKCANCEL,
        MB_SETFOREGROUND, MB_TOPMOST, MB_YESNO, MB_YESNOCANCEL, MessageBoxW,
    };

    fn wide(s: &str) -> Vec<u16> {
        s.encode_utf16()
            .chain(std::iter::once(0))
            .collect::<Vec<u16>>()
    }

    fn message_box_ex(text: &str, style: u32) -> i32 {
        unsafe {
            MessageBoxW(
                std::ptr::null_mut(),
                wide(text).as_ptr(),
                wide("Baluard portable").as_ptr(),
                style | MB_SETFOREGROUND | MB_TOPMOST,
            )
        }
    }

    fn message_box(text: &str) {
        message_box_ex(text, MB_OK | MB_ICONERROR);
    }

    fn to_wide(path: &Path) -> Vec<u16> {
        path.as_os_str().encode_wide().collect()
    }

    fn wide_path(path: &Path) -> Vec<u16> {
        path.as_os_str()
            .encode_wide()
            .chain(std::iter::once(0))
            .collect()
    }

    fn fatal_gui(text: &str) -> ! {
        message_box(text);
        std::process::exit(1);
    }

    fn spawn_desktop(exe_dir: &Path) -> Result<(), String> {
        let desktop = exe_dir.join(DESKTOP_EXE);
        if !desktop.is_file() {
            return Err(format!("{DESKTOP_EXE} not found next to the launcher"));
        }
        Command::new(&desktop)
            .creation_flags(DETACHED_PROCESS | CREATE_NEW_PROCESS_GROUP)
            .spawn()
            .map(|_| ())
            .map_err(|e| format!("failed to start {DESKTOP_EXE}: {e}"))
    }

    /// Named per-copy mutex scoping the update swap: a second launcher run
    /// during the swap must not sweep backups/staging mid-flight (B3).
    /// Returns the raw handle; the OS releases it if this process dies.
    fn acquire_update_lock(exe_dir: &Path, wait_ms: u32) -> Result<HANDLE, &'static str> {
        use windows_sys::Win32::Foundation::{
            GetLastError, WAIT_ABANDONED, WAIT_OBJECT_0, WAIT_TIMEOUT,
        };
        use windows_sys::Win32::System::Threading::{CreateMutexW, WaitForSingleObject};
        let name = format!(
            "Local\\baluard-portable-apply-{}",
            super::instance_tail(exe_dir)
        );
        let wide: Vec<u16> = name.encode_utf16().chain(std::iter::once(0)).collect();
        let handle = unsafe { CreateMutexW(std::ptr::null_mut(), 0, wide.as_ptr()) };
        if handle.is_null() {
            return Err("could not create the update lock");
        }
        // ERROR_ALREADY_EXISTS (183) means another run owns it: wait for
        // the swap to finish. WAIT_ABANDONED is safe to accept: the previous
        // holder died, and cleanup_previous recovers from the journal.
        let _ = unsafe { GetLastError() };
        let wait = unsafe { WaitForSingleObject(handle, wait_ms) };
        if wait == WAIT_OBJECT_0 || wait == WAIT_ABANDONED {
            Ok(handle)
        } else if wait == WAIT_TIMEOUT {
            Err("update-in-progress-timeout")
        } else {
            Err("update lock wait failed")
        }
    }

    fn release_update_lock(handle: HANDLE) {
        use windows_sys::Win32::Foundation::CloseHandle;
        use windows_sys::Win32::System::Threading::ReleaseMutex;
        unsafe {
            ReleaseMutex(handle);
            CloseHandle(handle);
        }
    }

    fn update_in_progress_box() {
        message_box("Baluard is updating. Try again in a minute.");
    }

    /// Machine runtime resolution through the WebView2 loader, statically
    /// linked here (webview2-com-sys): the same lookup order and answer
    /// the desktop's own environment creation will see. An explicit folder
    /// probes the in-folder hatch. Error covers both absent and unusable.
    fn query_runtime_version(folder: Option<&Path>) -> Result<String, String> {
        use webview2_com_sys::Microsoft::Web::WebView2::Win32::GetAvailableCoreWebView2BrowserVersionString;
        use windows_core::{PCWSTR, PWSTR};
        let mut pw: PWSTR = PWSTR::null();
        let folder = folder.map(|p| windows_core::HSTRING::from_wide(&to_wide(p)));
        let result = match &folder {
            Some(h) => unsafe { GetAvailableCoreWebView2BrowserVersionString(h, &mut pw) },
            None => unsafe {
                GetAvailableCoreWebView2BrowserVersionString(PCWSTR::null(), &mut pw)
            },
        };
        if let Err(e) = result {
            return Err(e.to_string());
        }
        if pw.is_null() {
            return Err("loader returned no version".to_string());
        }
        let version = unsafe { pw.to_string() }.map_err(|e| e.to_string())?;
        unsafe {
            windows_sys::Win32::System::Com::CoTaskMemFree(pw.as_ptr().cast());
        }
        Ok(version)
    }

    /// Stale-bundle migration on normal launches: the in-app update swap
    /// of a pre-gate build (0.20.x) ran from the OLD launcher binary, which
    /// has no removal step, so the bundled folder can survive the swap
    /// until this launch. Bootstrapper + folder together mark the copy as
    /// default shape and the folder as a leftover bundle; a folder without
    /// the bootstrapper is a user escape hatch and stays.
    fn ensure_runtime(exe_dir: &Path) {
        let hatch = hatch_dir(exe_dir);
        let mut hatch_in_use = hatch.is_some();
        let version = match query_runtime_version(hatch.as_deref()) {
            Ok(v) => Some(v),
            Err(_) if hatch_in_use => {
                // Broken hatch folder: stop pointing the child at it and
                // resolve the machine runtime instead.
                unsafe { std::env::remove_var("WEBVIEW2_BROWSER_EXECUTABLE_FOLDER") };
                hatch_in_use = false;
                query_runtime_version(None).ok()
            }
            Err(_) => None,
        };
        match gate_action(version.as_deref(), hatch_in_use) {
            GateAction::Proceed => {}
            GateAction::OfferInstall => {
                let text = "Baluard needs the Microsoft WebView2 runtime to show its interface, and this machine does not have it.\n\nInstall it now? It installs for your Windows user only, needs no admin rights, and needs internet once. Baluard starts when it finishes.";
                if message_box_ex(text, MB_OKCANCEL | MB_ICONWARNING) != IDOK {
                    std::process::exit(1);
                }
                finish_install(exe_dir, false);
            }
            GateAction::OfferInstallOrRun => {
                let text = format!(
                    "This machine has an older Microsoft WebView2 runtime.\n\nFound version {}, but Baluard needs {} or newer.\n\nYes: install the current runtime (recommended). No: start anyway, some things may not work. Cancel: do not start Baluard.",
                    version.unwrap_or_default(),
                    MIN_WEBVIEW2_VERSION
                );
                match message_box_ex(&text, MB_YESNOCANCEL | MB_ICONWARNING) {
                    IDYES => finish_install(exe_dir, true),
                    IDNO => {}
                    _ => std::process::exit(1),
                }
            }
            GateAction::OfferRunAnyway => {
                let text = format!(
                    "This copy of Baluard portable carries an older bundled WebView2 runtime.\n\nFound version {}, but Baluard needs {} or newer. It may not work correctly.\n\nStart anyway?",
                    version.unwrap_or_default(),
                    MIN_WEBVIEW2_VERSION
                );
                if message_box_ex(&text, MB_YESNO | MB_ICONWARNING) != IDYES {
                    std::process::exit(1);
                }
            }
        }
    }

    /// Run the bootstrapper, then re-check from scratch: a policy-frozen
    /// Edge Updater can exit 0 without changing anything, so the process
    /// exit code proves nothing. With a runnable older runtime
    /// (run_anyway_escape), a failed or no-op install falls back to the
    /// run-anyway prompt instead of a hard block.
    fn finish_install(exe_dir: &Path, run_anyway_escape: bool) {
        let installed = install_runtime(exe_dir);
        let version = query_runtime_version(None).ok();
        if installed && matches!(gate_action(version.as_deref(), false), GateAction::Proceed) {
            return;
        }
        let found = version.unwrap_or_else(|| "none".to_string());
        let policy_note = "If this machine is managed by an organization, its policy may block or pin the runtime.";
        if run_anyway_escape {
            let reason = if installed {
                format!(
                    "The WebView2 runtime did not update (found {found}, need {MIN_WEBVIEW2_VERSION} or newer)."
                )
            } else {
                format!("The WebView2 install did not finish (found {found}).")
            };
            let text = format!(
                "{reason}\n\n{policy_note}\n\nStart anyway with the older runtime? Some things may not work."
            );
            if message_box_ex(&text, MB_YESNO | MB_ICONWARNING) == IDYES {
                return;
            }
            std::process::exit(1);
        }
        message_box(&format!(
            "The WebView2 runtime is still not usable after installing (found {found}, need {MIN_WEBVIEW2_VERSION} or newer).\n\n{policy_note} Baluard cannot start without it."
        ));
        std::process::exit(1);
    }

    fn install_runtime(exe_dir: &Path) -> bool {
        let _install_lock = match acquire_install_lock(exe_dir) {
            Ok(handle) => handle,
            Err(()) => {
                message_box("A WebView2 install is already running. Try again in a minute.");
                return false;
            }
        };
        let src = exe_dir.join(BOOTSTRAP_EXE);
        if !src.is_file() {
            message_box(
                "The WebView2 installer is missing from this copy of Baluard portable.\n\nInstall the runtime from microsoft.com (search: WebView2 runtime) and start Baluard again.",
            );
            return false;
        }
        let temp =
            std::env::temp_dir().join(format!("baluard-webview2-{}.exe", std::process::id()));
        if let Err(e) = std::fs::copy(&src, &temp) {
            message_box(&format!(
                "Could not stage the WebView2 installer for verification: {e}"
            ));
            return false;
        }
        let locked = match lock_deny_write(&temp) {
            Ok(handle) => handle,
            Err(e) => {
                let _ = std::fs::remove_file(&temp);
                message_box(&format!(
                    "Could not lock the WebView2 installer for verification: {e}"
                ));
                return false;
            }
        };
        // Verify-then-run on the same locked handle: on a
        // writable-install-folder drive, a check on a fresh copy could be
        // swapped before execution.
        if let Err(e) = unsafe { verify_microsoft_signed(&temp, locked) } {
            let _ = unsafe { CloseHandle(locked) };
            let _ = std::fs::remove_file(&temp);
            message_box(&format!(
                "The bundled WebView2 installer failed its signature check and was not run.\n\n{e}\n\nThis copy of Baluard portable may be damaged or tampered with. Re-download it from baluard.app."
            ));
            return false;
        }
        let mut text = "Installing the Microsoft WebView2 runtime.\n\nThis can take a minute or two and shows no window of its own; Baluard opens when it finishes.".to_string();
        if unsafe { is_elevated_process() } {
            text.push_str(
                "\n\nNote: Baluard was started from an elevated session, so the runtime installs for all users of this machine.",
            );
        }
        message_box_ex(&text, MB_OK | MB_ICONINFORMATION);
        let outcome = run_silent_installer(&temp);
        let _ = unsafe { CloseHandle(locked) };
        let _ = std::fs::remove_file(&temp);
        match outcome {
            Ok(0) => true,
            Ok(code) => {
                message_box(&format!(
                    "The WebView2 installer did not finish (exit code {code}).\n\nCheck your internet connection; if this machine is managed, policy or antivirus software may be blocking the installer. Start Baluard again to retry."
                ));
                false
            }
            Err(e) => {
                message_box(&format!(
                    "The WebView2 installer did not finish ({e}).\n\nCheck your internet connection; if this machine is managed, policy or antivirus software may be blocking the installer. Start Baluard again to retry."
                ));
                false
            }
        }
    }

    /// Per-copy install mutex: a second launcher run must not start a
    /// second bootstrapper for the same copy.
    fn acquire_install_lock(exe_dir: &Path) -> Result<HANDLE, ()> {
        use windows_sys::Win32::Foundation::{CloseHandle, ERROR_ALREADY_EXISTS, GetLastError};
        use windows_sys::Win32::System::Threading::CreateMutexW;
        let name = format!(
            "Local\\baluard-portable-webview2-{}",
            super::instance_tail(exe_dir)
        );
        let handle = unsafe { CreateMutexW(std::ptr::null_mut(), 0, wide(&name).as_ptr()) };
        if handle.is_null() {
            return Err(());
        }
        if unsafe { GetLastError() } == ERROR_ALREADY_EXISTS {
            unsafe { CloseHandle(handle) };
            return Err(());
        }
        Ok(handle)
    }

    /// Handle held deny-write across verification AND the installer run:
    /// the file another process could swap is the file being executed.
    fn lock_deny_write(path: &Path) -> Result<HANDLE, String> {
        use windows_sys::Win32::Foundation::{GENERIC_READ, GetLastError, INVALID_HANDLE_VALUE};
        use windows_sys::Win32::Storage::FileSystem::{
            CreateFileW, FILE_ATTRIBUTE_NORMAL, FILE_SHARE_READ, OPEN_EXISTING,
        };
        let handle = unsafe {
            CreateFileW(
                wide_path(path).as_ptr(),
                GENERIC_READ,
                FILE_SHARE_READ,
                std::ptr::null(),
                OPEN_EXISTING,
                FILE_ATTRIBUTE_NORMAL,
                std::ptr::null_mut(),
            )
        };
        if handle == INVALID_HANDLE_VALUE {
            return Err(format!("{} (error {})", path.display(), unsafe {
                GetLastError()
            }));
        }
        Ok(handle)
    }

    fn run_silent_installer(temp: &Path) -> Result<u32, String> {
        const INSTALL_TIMEOUT: Duration = Duration::from_secs(600);
        let start = Instant::now();
        let mut child = Command::new(temp)
            .args(["/silent", "/install"])
            .creation_flags(CREATE_NO_WINDOW)
            .spawn()
            .map_err(|e| format!("start installer: {e}"))?;
        loop {
            match child.try_wait() {
                Ok(Some(status)) => return Ok(status.code().unwrap_or(1).max(0) as u32),
                Ok(None) if start.elapsed() < INSTALL_TIMEOUT => {
                    std::thread::sleep(Duration::from_millis(500));
                }
                Ok(None) => {
                    let _ = child.kill();
                    return Err("installer timed out".to_string());
                }
                Err(e) => return Err(format!("wait installer: {e}")),
            }
        }
    }

    /// Authenticode verify + Microsoft signer pin on the locked handle.
    /// WinVerifyTrust alone accepts any trusted publisher, so the gate is
    /// the subject name. WTD_REVOKE_NONE: offline machines must not hang
    /// on CRL fetches, and the subject pin carries the trust decision.
    unsafe fn verify_microsoft_signed(path: &Path, locked: HANDLE) -> Result<(), String> {
        let wide = wide_path(path);
        let mut file_info = WINTRUST_FILE_INFO {
            cbStruct: std::mem::size_of::<WINTRUST_FILE_INFO>() as u32,
            pcwszFilePath: wide.as_ptr(),
            hFile: locked,
            pgKnownSubject: std::ptr::null_mut(),
        };
        let mut trust = WINTRUST_DATA {
            cbStruct: std::mem::size_of::<WINTRUST_DATA>() as u32,
            pPolicyCallbackData: std::ptr::null_mut(),
            pSIPClientData: std::ptr::null_mut(),
            dwUIChoice: WTD_UI_NONE,
            fdwRevocationChecks: WTD_REVOKE_NONE,
            dwUnionChoice: WTD_CHOICE_FILE,
            Anonymous: WINTRUST_DATA_0 {
                pFile: &mut file_info,
            },
            dwStateAction: WTD_STATEACTION_VERIFY,
            hWVTStateData: std::ptr::null_mut(),
            pwszURLReference: std::ptr::null_mut(),
            dwProvFlags: WTD_CACHE_ONLY_URL_RETRIEVAL,
            dwUIContext: 0,
            pSignatureSettings: std::ptr::null_mut(),
        };
        let action = WINTRUST_ACTION_GENERIC_VERIFY_V2;
        // SAFETY: trust points at file_info, which outlives both calls.
        let status = unsafe {
            WinVerifyTrust(
                std::ptr::null_mut(),
                &action as *const _ as *mut _,
                &mut trust as *mut _ as *mut core::ffi::c_void,
            )
        };
        trust.dwStateAction = WTD_STATEACTION_CLOSE;
        unsafe {
            let _ = WinVerifyTrust(
                std::ptr::null_mut(),
                &action as *const _ as *mut _,
                &mut trust as *mut _ as *mut core::ffi::c_void,
            );
        }
        if status != 0 {
            return Err(format!("Authenticode verification failed (0x{status:08X})"));
        }
        unsafe { signer_is_microsoft(&wide) }
    }

    unsafe fn signer_is_microsoft(path_wide: &[u16]) -> Result<(), String> {
        let mut encoding: u32 = 0;
        let mut content: u32 = 0;
        let mut format: u32 = 0;
        let mut store: HCERTSTORE = std::ptr::null_mut();
        let mut msg: *mut core::ffi::c_void = std::ptr::null_mut();
        let ok = unsafe {
            CryptQueryObject(
                CERT_QUERY_OBJECT_FILE,
                path_wide.as_ptr() as *const core::ffi::c_void,
                CERT_QUERY_CONTENT_FLAG_PKCS7_SIGNED_EMBED,
                CERT_QUERY_FORMAT_FLAG_BINARY,
                0,
                &mut encoding,
                &mut content,
                &mut format,
                &mut store,
                &mut msg,
                std::ptr::null_mut(),
            )
        };
        if ok == 0 || msg.is_null() {
            return Err("the installer carries no embedded signature".to_string());
        }
        let result = unsafe { signer_name_from_msg(store, msg, encoding) };
        unsafe {
            let _ = CryptMsgClose(msg);
            let _ = CertCloseStore(store, 0);
        }
        result
    }

    unsafe fn signer_name_from_msg(
        store: HCERTSTORE,
        msg: *const core::ffi::c_void,
        encoding: u32,
    ) -> Result<(), String> {
        let mut size: u32 = 0;
        if unsafe {
            CryptMsgGetParam(
                msg,
                CMSG_SIGNER_CERT_INFO_PARAM,
                0,
                std::ptr::null_mut(),
                &mut size,
            )
        } == 0
            || size == 0
        {
            return Err("no signer information in the installer signature".to_string());
        }
        // u64-aligned: CERT_INFO has 8-byte alignment; the raw Vec<u8>
        // cast would hand the API a misaligned pointer.
        let mut buf = vec![0u64; size.div_ceil(8) as usize];
        if unsafe {
            CryptMsgGetParam(
                msg,
                CMSG_SIGNER_CERT_INFO_PARAM,
                0,
                buf.as_mut_ptr().cast::<u8>() as *mut core::ffi::c_void,
                &mut size,
            )
        } == 0
        {
            return Err("could not read the installer signer information".to_string());
        }
        let cert = unsafe {
            CertGetSubjectCertificateFromStore(
                store,
                encoding,
                buf.as_ptr().cast::<u8>() as *const CERT_INFO,
            )
        };
        if cert.is_null() {
            return Err("the signer certificate is not present in the installer".to_string());
        }
        let mut name_buf = [0u16; 256];
        let chars = unsafe {
            CertGetNameStringW(
                cert,
                CERT_NAME_SIMPLE_DISPLAY_TYPE,
                0,
                std::ptr::null(),
                name_buf.as_mut_ptr(),
                name_buf.len() as u32,
            )
        };
        unsafe {
            let _ = CertFreeCertificateContext(cert);
        }
        if chars <= 1 {
            return Err("could not read the signer name".to_string());
        }
        let name = String::from_utf16_lossy(&name_buf[..chars as usize - 1]);
        // Exact subject pin: starts_with would admit lookalike O names.
        if name != "Microsoft Corporation" {
            return Err(format!("signer is \"{name}\", not Microsoft Corporation"));
        }
        Ok(())
    }

    /// The launcher never elevates itself; an already-elevated parent
    /// shell would turn the bootstrapper into a per-machine install, and
    /// the dialog must say so.
    unsafe fn is_elevated_process() -> bool {
        use windows_sys::Win32::Security::{
            AllocateAndInitializeSid, CheckTokenMembership, FreeSid, PSID, SECURITY_NT_AUTHORITY,
        };
        use windows_sys::Win32::System::SystemServices::{
            DOMAIN_ALIAS_RID_ADMINS, SECURITY_BUILTIN_DOMAIN_RID,
        };
        let mut sid: PSID = std::ptr::null_mut();
        if unsafe {
            AllocateAndInitializeSid(
                &SECURITY_NT_AUTHORITY,
                2,
                SECURITY_BUILTIN_DOMAIN_RID as u32,
                DOMAIN_ALIAS_RID_ADMINS as u32,
                0,
                0,
                0,
                0,
                0,
                0,
                &mut sid,
            )
        } == 0
        {
            return false;
        }
        let mut member: i32 = 0;
        let ok = unsafe { CheckTokenMembership(std::ptr::null_mut(), sid, &mut member) };
        unsafe { FreeSid(sid) };
        ok != 0 && member != 0
    }

    pub fn run() -> ! {
        let exe_dir = match super::exe_dir() {
            Ok(dir) => dir,
            Err(e) => fatal_gui(&e),
        };
        for key in INHERITED_KEYS {
            unsafe { std::env::remove_var(key) };
        }
        // In-app updates from a pre-gate build leave the stale bundle until
        // this launch; must precede env_pairs so the override never points
        // at the folder being removed.
        remove_stale_runtime(&exe_dir);
        let has_webview = hatch_dir(&exe_dir).is_some();
        for (key, value) in env_pairs(&exe_dir, has_webview) {
            // SAFETY: single-threaded startup, before any child spawns.
            unsafe { std::env::set_var(key, value) };
        }
        let data_dir = exe_dir.join(DATA_DIR_NAME);
        if let Err(e) = std::fs::create_dir_all(&data_dir) {
            fatal_gui(&format!("cannot create data folder: {e}"));
        }

        let args: Vec<String> = std::env::args().skip(1).collect();
        match entry_mode(&args) {
            EntryMode::Desktop => {
                // Wait out a running swap (up to 60 s), then sweep
                // leftovers. A held lock past the wait means a big stick
                // is still swapping: tell the user instead of racing it.
                const SWAP_WAIT_MS: u32 = 60_000;
                match acquire_update_lock(&exe_dir, SWAP_WAIT_MS) {
                    Ok(handle) => {
                        super::update::cleanup_previous(&exe_dir);
                        release_update_lock(handle);
                    }
                    Err("update-in-progress-timeout") => update_in_progress_box(),
                    Err(e) => fatal_gui(e),
                }
                ensure_runtime(&exe_dir);
                if let Err(e) = spawn_desktop(&exe_dir) {
                    fatal_gui(&e);
                }
                std::process::exit(0);
            }
            EntryMode::ApplyUpdate(staging) => {
                let expected_staging = exe_dir.join(update::STAGING_DIR);
                let valid_staging = std::fs::symlink_metadata(&staging)
                    .is_ok_and(|m| !m.file_type().is_symlink())
                    && std::fs::canonicalize(&staging).ok()
                        == std::fs::canonicalize(&expected_staging).ok()
                    && expected_staging.is_dir();
                if !valid_staging {
                    fatal_gui("invalid update staging directory");
                }
                // Hold the lock for the whole swap; the OS releases it on
                // exit, so a killed launcher cannot strand it.
                let lock = match acquire_update_lock(&exe_dir, 0) {
                    Ok(handle) => handle,
                    Err("update-in-progress-timeout") => {
                        update_in_progress_box();
                        std::process::exit(1);
                    }
                    Err(e) => fatal_gui(e),
                };
                if let Err(e) = super::update::apply_update(&staging, &exe_dir) {
                    // The swap rolled back to the old tree: relaunch it so
                    // the user keeps a working app instead of a dead stick.
                    let _ = std::fs::remove_dir_all(&staging);
                    message_box(&format!(
                        "Update failed. The previous version was restored.\n\n{e}"
                    ));
                    let _ = spawn_desktop(&exe_dir);
                    std::process::exit(1);
                }
                let _ = lock; // held until process exit
                // Fresh hatch state: the swap may have removed the stale
                // runtime folder (ADR0128 migration). The override is
                // cleared first because env_pairs only sets, never unsets:
                // a var pointing at the removed folder would defeat the
                // Evergreen resolution below.
                unsafe {
                    std::env::remove_var("WEBVIEW2_BROWSER_EXECUTABLE_FOLDER");
                }
                for (key, value) in env_pairs(&exe_dir, hatch_dir(&exe_dir).is_some()) {
                    // SAFETY: single-threaded startup, before any child spawns.
                    unsafe { std::env::set_var(key, value) };
                }
                ensure_runtime(&exe_dir);
                if let Err(e) = spawn_desktop(&exe_dir) {
                    fatal_gui(&e);
                }
                std::process::exit(0);
            }
            EntryMode::Cli => {
                let cli = exe_dir.join(CLI_EXE);
                if !cli.is_file() {
                    eprintln!("{CLI_EXE} not found next to the launcher");
                    std::process::exit(1);
                }
                // Errors below stay on stderr: CLI mode serves scripts, and a
                // modal dialog would hang them.
                unsafe {
                    // The launcher must not die on Ctrl-C before the child:
                    // the console signal would orphan the CLI mid-operation.
                    SetConsoleCtrlHandler(None, 1);
                }
                let status = Command::new(&cli).args(&args).status();
                let code = match status {
                    Ok(s) => s.code().unwrap_or(1),
                    Err(e) => {
                        eprintln!("failed to start {CLI_EXE}: {e}");
                        1
                    }
                };
                std::process::exit(code);
            }
        }
    }
}

#[cfg(not(windows))]
fn run() -> ! {
    eprintln!("baluard-portable is the Windows portable-build launcher");
    std::process::exit(1)
}

fn main() {
    #[cfg(windows)]
    win::run();
    #[cfg(not(windows))]
    run();
}

#[cfg(test)]
mod tests {
    use super::*;

    fn dir(name: &str) -> PathBuf {
        PathBuf::from(format!(r"C:\Baluard\{name}"))
    }

    #[test]
    fn desktop_mode_without_args() {
        assert_eq!(entry_mode(&[]), EntryMode::Desktop);
        assert_eq!(entry_mode(&["vault".into(), "list".into()]), EntryMode::Cli);
    }

    #[test]
    fn runtime_versions_parse_with_channel_suffixes() {
        assert_eq!(
            parse_runtime_version("145.0.3800.47"),
            Some(vec![145, 0, 3800, 47])
        );
        assert_eq!(
            parse_runtime_version("143.0.2903.86-beta"),
            Some(vec![143, 0, 2903, 86])
        );
        assert_eq!(
            parse_runtime_version("145.0.3800.47 (x64)"),
            Some(vec![145, 0, 3800, 47])
        );
        assert_eq!(parse_runtime_version("no version here"), None);
        assert_eq!(parse_runtime_version("145."), None);
        assert_eq!(parse_runtime_version(""), None);
    }

    #[test]
    fn floor_comparison_pads_missing_components() {
        let floor = [145, 0, 3800, 47];
        assert!(version_meets_floor(&[145, 0, 3800, 47], &floor));
        assert!(version_meets_floor(&[145, 0, 3801, 0], &floor));
        assert!(version_meets_floor(&[146, 0, 0, 0], &floor));
        // Truncated: "145" pads to 145.0.0.0, under the floor's build.
        assert!(!version_meets_floor(&[145], &floor));
        assert!(!version_meets_floor(&[144, 99, 9999, 99], &floor));
        assert!(!version_meets_floor(&[145, 0, 3800, 46], &floor));
    }

    #[test]
    fn hatch_requires_the_loader_exe() {
        let root = std::env::temp_dir().join(format!("baluard-hatch-test-{}", std::process::id()));
        let dir = root.join("WebView2");
        std::fs::create_dir_all(&dir).unwrap();
        assert_eq!(hatch_dir(&root), None);
        std::fs::write(dir.join("msedgewebview2.exe"), b"stub").unwrap();
        assert_eq!(hatch_dir(&root), Some(dir.clone()));
        std::fs::remove_dir_all(&root).unwrap();
    }

    #[test]
    fn gate_actions_map_the_matrix() {
        // Meeting floor always proceeds, hatch or not.
        assert_eq!(
            gate_action(Some("145.0.3800.47"), false),
            GateAction::Proceed
        );
        assert_eq!(gate_action(Some("146.0.0.0"), true), GateAction::Proceed);
        // Absent runtime: install only, never a run-anyway.
        assert_eq!(gate_action(None, false), GateAction::OfferInstall);
        // Broken hatch (no version) behaves as absent.
        assert_eq!(gate_action(None, true), GateAction::OfferInstall);
        // Below floor on the machine: install with run-anyway escape.
        assert_eq!(
            gate_action(Some("131.0.2903.86"), false),
            GateAction::OfferInstallOrRun
        );
        // Below floor in the winning folder: run-anyway only, installing
        // cannot change folder precedence.
        assert_eq!(
            gate_action(Some("131.0.2903.86"), true),
            GateAction::OfferRunAnyway
        );
    }

    #[test]
    fn env_points_at_the_drive() {
        let pairs = env_pairs(&dir("one"), false);
        let get = |k: &str| {
            pairs
                .iter()
                .find(|(key, _)| *key == k)
                .map(|(_, v)| v.clone())
        };
        assert_eq!(get("BALUARD_PORTABLE").as_deref(), Some("1"));
        assert_eq!(
            get("BALUARD_DATA_DIR"),
            Some(dir("one").join("data").to_string_lossy().into_owned())
        );
        assert_eq!(get("BALUARD_DISABLE_KEYRING").as_deref(), Some("1"));
        assert_eq!(get("BALUARD_NO_UPDATE_CHECK").as_deref(), Some("1"));
        assert_eq!(get("WEBVIEW2_BROWSER_EXECUTABLE_FOLDER"), None);
        for key in [
            "BALUARD_LOG_DIR",
            "BALUARD_CACHE_DIR",
            "WEBVIEW2_USER_DATA_FOLDER",
        ] {
            let v = get(key).expect(key);
            assert!(v.contains("data"), "{key}={v} must live under data\\");
        }
    }

    #[test]
    fn webview_override_only_when_bundled() {
        let pairs = env_pairs(&dir("one"), true);
        let webview = pairs
            .iter()
            .find(|(k, _)| *k == "WEBVIEW2_BROWSER_EXECUTABLE_FOLDER")
            .map(|(_, v)| v.clone())
            .expect("webview override when bundled");
        assert!(webview.ends_with("WebView2"));
    }

    #[test]
    fn pipe_name_is_per_copy_and_stable() {
        let a = pipe_name(&dir("one"));
        let a_again = pipe_name(&dir("one"));
        let b = pipe_name(&dir("two"));
        assert_eq!(a, a_again, "same folder must derive the same pipe name");
        assert_ne!(a, b, "different folders must not share a pipe");
        assert!(a.starts_with(r"\\.\pipe\baluard-portable-"));
        assert!(
            a.chars()
                .skip(r"\\.\pipe\baluard-portable-".len())
                .all(|c| c.is_ascii_alphanumeric())
        );
    }
}

#[cfg(test)]
mod update_tests {
    use super::*;

    fn tempdir(name: &str) -> PathBuf {
        let dir = std::env::temp_dir().join(format!(
            "baluard-launcher-test-{}-{name}",
            std::process::id()
        ));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        dir
    }

    fn write_file(path: &Path, content: &str) {
        std::fs::create_dir_all(path.parent().unwrap()).unwrap();
        std::fs::write(path, content).unwrap();
    }

    #[test]
    fn apply_update_flag_routes_to_the_swap_mode() {
        assert_eq!(
            entry_mode(&["--apply-update".into(), "C:\\stage".into()]),
            EntryMode::ApplyUpdate(PathBuf::from("C:\\stage"))
        );
        assert_eq!(entry_mode(&["--apply-update".into()]), EntryMode::Cli);
    }

    #[test]
    fn apply_update_swaps_files_and_keeps_data() {
        let staging = tempdir("stage");
        let install = tempdir("install");
        write_file(&staging.join("baluard-desktop.exe"), "new-desktop");
        write_file(&staging.join("baluard.exe"), "new-cli");
        write_file(&staging.join("WebView2/msedgewebview2.exe"), "new-webview");
        write_file(&install.join("baluard-desktop.exe"), "old-desktop");
        write_file(&install.join("baluard.exe"), "old-cli");
        write_file(&install.join("WebView2/msedgewebview2.exe"), "old-webview");
        write_file(&install.join("data/vault.txt"), "keep-me");
        write_file(&install.join("DATA/other.txt"), "keep-me-too");

        update::apply_update(&staging, &install).expect("swap succeeds");

        assert_eq!(
            std::fs::read_to_string(install.join("baluard-desktop.exe")).unwrap(),
            "new-desktop"
        );
        assert_eq!(
            std::fs::read_to_string(install.join("baluard.exe")).unwrap(),
            "new-cli"
        );
        assert_eq!(
            std::fs::read_to_string(install.join("WebView2/msedgewebview2.exe")).unwrap(),
            "new-webview"
        );
        assert_eq!(
            std::fs::read_to_string(install.join("data/vault.txt")).unwrap(),
            "keep-me"
        );
        assert_eq!(
            std::fs::read_to_string(install.join("DATA/other.txt")).unwrap(),
            "keep-me-too",
            "the data skip is case-insensitive (NTFS/exFAT)"
        );
        assert!(
            !install.join("update-backup").exists(),
            "backup dir cleaned on success"
        );
        assert!(
            !install.join("update-staging").exists(),
            "staging removed on success"
        );
    }

    #[test]
    fn apply_update_rejects_incomplete_staging() {
        let staging = tempdir("stage-bad");
        let install = tempdir("install-bad");
        write_file(&staging.join("baluard.exe"), "cli-only");
        assert!(update::apply_update(&staging, &install).is_err());
        assert!(
            !install.join("baluard.exe").exists(),
            "rejected swap must not touch the install"
        );
    }

    #[test]
    fn apply_update_removes_stale_runtime_folder() {
        let staging = tempdir("stage-slim");
        let install = tempdir("install-slim");
        write_file(&staging.join("baluard-desktop.exe"), "new-desktop");
        write_file(&install.join("baluard-desktop.exe"), "old-desktop");
        write_file(&install.join("WebView2/msedgewebview2.exe"), "old-runtime");

        update::apply_update(&staging, &install).expect("swap succeeds");

        assert_eq!(
            std::fs::read_to_string(install.join("baluard-desktop.exe")).unwrap(),
            "new-desktop"
        );
        assert!(
            !install.join("WebView2").exists(),
            "a pre-gate zip's bundled runtime must not survive the swap"
        );
    }

    #[test]
    fn apply_update_keeps_a_zip_shipped_runtime_folder() {
        let staging = tempdir("stage-bundled");
        let install = tempdir("install-bundled");
        write_file(&staging.join("baluard-desktop.exe"), "new-desktop");
        write_file(&staging.join("WebView2/msedgewebview2.exe"), "new-runtime");
        write_file(&install.join("WebView2/msedgewebview2.exe"), "old-runtime");

        update::apply_update(&staging, &install).expect("swap succeeds");

        assert_eq!(
            std::fs::read_to_string(install.join("WebView2/msedgewebview2.exe")).unwrap(),
            "new-runtime",
            "an escape-hatch bundle build keeps its runtime folder"
        );
    }

    #[test]
    fn stale_runtime_removal_follows_the_copy_shape() {
        // Default shape (bootstrapper present): the folder is a leftover
        // bundle from a pre-gate in-app update and goes.
        let default_shape = tempdir("stale-default");
        write_file(&default_shape.join(BOOTSTRAP_EXE), "bootstrap");
        write_file(
            &default_shape.join("WebView2/msedgewebview2.exe"),
            "old-runtime",
        );
        remove_stale_runtime(&default_shape);
        assert!(!default_shape.join("WebView2").exists());

        // Escape-hatch shape (no bootstrapper): a user-supplied folder stays.
        let hatch = tempdir("stale-hatch");
        write_file(&hatch.join("WebView2/msedgewebview2.exe"), "user-runtime");
        remove_stale_runtime(&hatch);
        assert!(hatch.join("WebView2/msedgewebview2.exe").is_file());
    }

    #[test]
    fn apply_update_accepts_a_fresh_install_dir() {
        let staging = tempdir("stage-fresh");
        let install = tempdir("install-fresh");
        write_file(&staging.join("baluard-desktop.exe"), "desktop");
        update::apply_update(&staging, &install).expect("first-time swap succeeds");
        assert_eq!(
            std::fs::read_to_string(install.join("baluard-desktop.exe")).unwrap(),
            "desktop"
        );
    }

    #[test]
    fn cleanup_sweeps_only_launcher_owned_paths() {
        let install = tempdir("sweep");
        std::fs::create_dir_all(install.join("update-backup")).unwrap();
        write_file(&install.join("update-backup/baluard-desktop.exe"), "stale");
        std::fs::create_dir_all(install.join("update-staging")).unwrap();
        // User files that merely LOOK like leftovers must survive.
        write_file(&install.join("data.old/vault.txt"), "user-backup");
        write_file(&install.join("old-notes.txt"), "user-file");
        write_file(&install.join("baluard-desktop.exe"), "live");
        write_file(&install.join("data/vault.txt"), "keep");

        update::cleanup_previous(&install);

        assert!(install.join("baluard-desktop.exe").exists());
        assert!(install.join("data/vault.txt").exists());
        assert_eq!(
            std::fs::read_to_string(install.join("data.old/vault.txt")).unwrap(),
            "user-backup",
            "a user backup named data.old must never be swept (B1)"
        );
        assert!(install.join("old-notes.txt").exists());
        assert!(!install.join("update-backup").exists());
        assert!(!install.join("update-staging").exists());
    }

    #[test]
    fn journal_from_a_dead_swap_restores_the_old_tree() {
        let _staging = tempdir("journal-stage");
        let install = tempdir("journal-install");
        // Half-swapped state: desktop moved to backup + journal says so.
        std::fs::create_dir_all(install.join("update-backup")).unwrap();
        std::fs::create_dir_all(install.join("update-staging")).unwrap();
        std::fs::write(
            install.join("update-backup/baluard-desktop.exe"),
            "old-desktop",
        )
        .unwrap();
        std::fs::write(install.join("baluard.exe"), "new-cli").unwrap(); // pure-new copy in flight
        std::fs::write(
            install.join("update-staging/journal.txt"),
            "baluard-desktop.exe\t1\nbaluard.exe\t0\n",
        )
        .unwrap();

        update::cleanup_previous(&install);

        assert_eq!(
            std::fs::read_to_string(install.join("baluard-desktop.exe")).unwrap(),
            "old-desktop",
            "the journal restores the renamed-aside old file"
        );
        assert!(
            !install.join("baluard.exe").exists(),
            "a pure-new copy without a backup is removed by the journal"
        );
        assert!(!install.join("update-staging").exists());
        assert!(!install.join("update-backup").exists());
    }
}

#[cfg(test)]
mod rollback_tests {
    use super::*;

    fn tempdir(name: &str) -> PathBuf {
        let dir = std::env::temp_dir().join(format!(
            "baluard-launcher-rollback-{}-{name}",
            std::process::id()
        ));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        dir
    }

    /// A read-only staging dir fails the journal write right after the
    /// first entry was renamed aside: the swap must roll the whole install
    /// back to the exact old tree instead of leaving a mix (B2).
    /// Unix-only: the injection needs directory mode bits.
    #[cfg(unix)]
    #[test]
    fn failed_swap_rolls_back_to_the_exact_old_tree() {
        use std::os::unix::fs::PermissionsExt;
        let staging = tempdir("stage");
        let install = tempdir("install");
        std::fs::write(staging.join("baluard-desktop.exe"), "new-desktop").unwrap();
        std::fs::write(staging.join("baluard.exe"), "new-cli").unwrap();
        std::fs::write(install.join("baluard-desktop.exe"), "old-desktop").unwrap();
        std::fs::write(install.join("baluard.exe"), "old-cli").unwrap();
        let mut perms = std::fs::metadata(&staging).unwrap().permissions();
        perms.set_mode(0o555);
        std::fs::set_permissions(&staging, perms).unwrap();

        let result = update::apply_update(&staging, &install);
        let mut perms = std::fs::metadata(&staging).unwrap().permissions();
        perms.set_mode(0o755);
        std::fs::set_permissions(&staging, perms).unwrap();
        assert!(result.is_err(), "read-only staging must fail the swap");

        assert_eq!(
            std::fs::read_to_string(install.join("baluard-desktop.exe")).unwrap(),
            "old-desktop",
            "entry renamed aside must be rolled back"
        );
        assert_eq!(
            std::fs::read_to_string(install.join("baluard.exe")).unwrap(),
            "old-cli",
            "unprocessed entries stay untouched"
        );
        assert!(
            !install.join("update-backup").exists(),
            "rollback restores renamed-aside files and clears the backup dir"
        );
    }
}

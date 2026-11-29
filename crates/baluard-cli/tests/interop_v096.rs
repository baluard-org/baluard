// Vault-format interop fixture: a real 0.9.6 vault captured before the
// RustCrypto 2025 cycle migration (aes-gcm 0.11, argon2 0.6, hkdf 0.13,
// sha2 0.11, rand 0.10, hpke 0.15, dalek 3). The fixture exercises the
// whole on-disk stack on open: Argon2id KDF, root-key AES-GCM unwrap,
// HKDF item-key derivation, and cipher AEAD over a login (password +
// TOTP secret) and a secure note. Master password: interop-fixture-0.9.6.
// If this test fails after a crypto-crate bump, the migration broke
// on-disk compatibility with pre-migration vaults.

use assert_cmd::Command;
use std::path::Path;
use std::process::Command as StdCommand;

fn fixture_src() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("tests/fixtures/v096-vault")
}

use std::path::PathBuf;

fn daemon_bin() -> PathBuf {
    // The daemon lives in a sibling package, so CARGO_BIN_EXE never carries
    // it; resolve the shared build dir like the e2e suite does. Honor
    // CARGO_TARGET_DIR for hermetic runs and try release before debug since
    // the release scripts drive cargo test --release while just test-e2e
    // builds debug.
    let root = std::env::var("CARGO_TARGET_DIR")
        .map(PathBuf::from)
        .unwrap_or_else(|_| {
            let mut p = PathBuf::from(env!("CARGO_MANIFEST_DIR"));
            p.pop();
            p.pop();
            p.push("target");
            p
        });
    for profile in ["release", "debug"] {
        let bin = root.join(profile).join("baluard-daemon");
        if bin.exists() {
            return bin;
        }
    }
    root.join("release/baluard-daemon")
}

fn spawn_daemon_on(data_dir: &Path, socket: &Path, home: &Path) -> StdCommand {
    let mut cmd = StdCommand::new(daemon_bin());
    cmd.arg("--socket")
        .arg(socket)
        .env("BALUARD_DATA_DIR", data_dir)
        .env("BALUARD_DISABLE_KEYRING", "1")
        .env("BALUARD_AUTOSYNC", "0")
        .env("HOME", home);
    cmd
}

fn run_cli(socket: &Path, data_dir: &Path, home: &Path, args: &[&str]) -> std::process::Output {
    Command::cargo_bin("baluard")
        .expect("cli bin")
        .arg("--socket")
        .arg(socket)
        .args(args)
        .env("BALUARD_DATA_DIR", data_dir)
        .env("BALUARD_DISABLE_KEYRING", "1")
        .env("BALUARD_NO_PROMPT", "1")
        .env("BALUARD_PASSWORD", "interop-fixture-0.9.6")
        .env("BALUARD_AUTOSYNC", "0")
        .env("HOME", home)
        .output()
        .expect("run baluard")
}

#[test]
fn v096_fixture_unlocks_and_decrypts_after_migration() {
    let tmp = tempfile::tempdir().expect("tmp");
    let data_dir = tmp.path().join("data");
    let home = tempfile::tempdir().expect("home tmp");
    copy_dir(&fixture_src(), &data_dir);
    retarget_registry_paths(&data_dir);

    let socket = tmp.path().join("interop.sock");
    let mut daemon = spawn_daemon_on(&data_dir, &socket, home.path())
        .stdout(std::process::Stdio::null())
        .stderr(std::process::Stdio::null())
        .spawn()
        .unwrap_or_else(|e| panic!("spawn daemon {}: {e}", daemon_bin().display()));
    // The daemon answers the CLI's first ping; give it a moment.
    let mut up = false;
    for _ in 0..50 {
        if socket.exists() {
            up = true;
            break;
        }
        std::thread::sleep(std::time::Duration::from_millis(100));
    }
    assert!(up, "daemon socket never appeared");

    let switch = run_cli(
        &socket,
        &data_dir,
        home.path(),
        &["vaults", "switch", "baluard-fixture"],
    );
    assert!(
        switch.status.success(),
        "switch: {}",
        String::from_utf8_lossy(&switch.stderr)
    );

    let unlock = run_cli(&socket, &data_dir, home.path(), &["unlock"]);
    assert!(
        unlock.status.success(),
        "the pre-migration vault must unlock after the crypto migration: {}",
        String::from_utf8_lossy(&unlock.stderr)
    );

    let search = run_cli(&socket, &data_dir, home.path(), &["search", "InterOp"]);
    let stdout = String::from_utf8_lossy(&search.stdout).into_owned();
    assert!(search.status.success(), "search failed");
    assert!(stdout.contains("InterOp Site"), "login missing: {stdout}");
    assert!(
        stdout.contains("fixer"),
        "username (login AEAD) missing: {stdout}"
    );
    assert!(
        stdout.contains("Interop Note"),
        "note (secureNote AEAD) missing: {stdout}"
    );

    let totp = run_cli(&socket, &data_dir, home.path(), &["totp", "InterOp Site"]);
    assert!(
        totp.status.success(),
        "totp: {}",
        String::from_utf8_lossy(&totp.stderr)
    );
    let totp_code = String::from_utf8_lossy(&totp.stdout).into_owned();
    let digits = totp_code.chars().filter(|c| c.is_ascii_digit()).count();
    assert!(
        digits >= 6,
        "totp secret did not decrypt to a code: {totp_code}"
    );

    let _ = daemon.kill();
    let _ = daemon.wait();
}

fn copy_dir(src: &Path, dst: &Path) {
    std::fs::create_dir_all(dst).expect("create data dir");
    for entry in std::fs::read_dir(src).expect("read fixture") {
        let entry = entry.expect("fixture entry");
        let to = dst.join(entry.file_name());
        if entry.file_type().expect("type").is_dir() {
            copy_dir(&entry.path(), &to);
        } else {
            std::fs::copy(entry.path(), &to).expect("copy fixture file");
        }
    }
}

/// registry.json stores absolute vault paths captured at fixture creation
/// time; retarget them to the freshly copied data dir or the daemon
/// resolves a dead path and reports the vault as uninitialized.
fn retarget_registry_paths(data_dir: &Path) {
    let reg = data_dir.join("registry.json");
    let mut text = std::fs::read_to_string(&reg).expect("read registry.json");
    let stale = text
        .split("\"path\": \"")
        .nth(1)
        .and_then(|rest| rest.split('"').next())
        .map(PathBuf::from)
        .expect("registry.json carries a vault path");
    let fixed_name = stale
        .file_name()
        .expect("path ends in the vault slug")
        .to_string_lossy()
        .into_owned();
    let live = data_dir.join("vaults").join(&fixed_name);
    let stale_str = stale.to_string_lossy().into_owned();
    let live_str = live.to_string_lossy().into_owned();
    assert!(text.contains(&stale_str), "stale path found verbatim");
    text = text.replace(&stale_str, &live_str);
    std::fs::write(&reg, text).expect("rewrite registry.json");
}

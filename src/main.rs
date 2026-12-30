#![cfg_attr(all(windows, not(debug_assertions)), windows_subsystem = "windows")]
#[cfg(feature = "desktop")]
mod ui;
#[cfg(feature = "desktop")]
use shadow_notes::_rust_i18n_backend;

use anyhow::{Context, Result, bail, ensure};
use shadow_notes::{
    BackupState, Note, Tier, Vault, data_dir,
    i18n::{self, tr},
};
use std::{
    io::{self, Read},
    path::PathBuf,
    time::{Duration, Instant},
};
use zeroize::Zeroizing;

fn valid_new_password(password: &str) -> bool {
    (6..=256).contains(&password.chars().count())
}

fn secret(key: &str) -> Result<Zeroizing<String>> {
    let password = Zeroizing::new(rpassword::prompt_password(format!("{}  ", tr(key)))?);
    ensure!(!password.is_empty(), "password_required");
    Ok(password)
}
fn recovery_input() -> Result<Zeroizing<[u8; 32]>> {
    let raw = secret("recovery_key")?;
    let compact = Zeroizing::new(
        raw.chars()
            .filter(|c| !c.is_ascii_whitespace() && *c != '-')
            .collect::<String>(),
    );
    let mut key = Zeroizing::new([0; 32]);
    hex::decode_to_slice(compact.as_bytes(), &mut *key).context("recovery_mismatch")?;
    Ok(key)
}
fn run() -> Result<()> {
    // Other providers must pass a hardware check before their ports can ship.
    ensure!(cfg!(target_os = "macos"), "unsupported");
    #[cfg(target_os = "macos")]
    {
        unsafe extern "C" {
            fn shadow_check_bundle() -> i32;
            fn shadow_disable_core() -> i32;
            fn shadow_native_ready() -> i32;
        }
        // SAFETY: no arguments, callbacks or retained pointers.
        ensure!(unsafe { shadow_disable_core() } == 0, "storage_error");
        // SAFETY: Security.framework checks this process without retaining Rust pointers.
        ensure!(unsafe { shadow_check_bundle() } == 1, "invalid_data");
        // SAFETY: the synchronous probe owns its ephemeral test key.
        ensure!(unsafe { shadow_native_ready() } == 1, "unsupported");
    }
    let mut args = std::env::args_os().skip(1).peekable();
    #[cfg(unix)]
    if args.peek().is_some_and(|arg| arg == "--vault-worker") {
        std::process::exit(if shadow_notes::ipc::serve().is_ok() {
            0
        } else {
            1
        });
    }
    #[cfg(feature = "desktop")]
    if args.peek().is_none()
        || args
            .peek()
            .is_some_and(|arg| arg.to_string_lossy().starts_with("-psn_"))
    {
        return ui::run();
    }
    let dir = if args.peek().is_some_and(|s| s == "--vault") {
        args.next();
        Some(PathBuf::from(args.next().context("invalid_target")?))
    } else {
        None
    };
    let command = args.next().unwrap_or_default();
    let command = command.to_str().context("unsupported")?;
    if matches!(command, "help" | "--help" | "-h" | "") {
        println!("shadow-notes [--vault PATH] init|list|read ID|create|backup|restore PATH|check");
        return Ok(());
    }
    ensure!(
        matches!(
            command,
            "init" | "list" | "read" | "create" | "backup" | "restore" | "check"
        ),
        "unsupported"
    );
    let argument = if matches!(command, "read" | "restore") {
        Some(args.next().context("invalid_data")?)
    } else {
        None
    };
    ensure!(args.next().is_none(), "invalid_data");
    if dir.is_none() {
        i18n::set_language(&i18n::load_preference());
    } else {
        i18n::set_language("auto");
    }
    let vault = match dir {
        Some(path) => Vault::open(path)?,
        None => Vault::open_active(data_dir()?)?,
    };
    match command {
        "init" => {
            ensure!(!vault.exists(), "already_exists");
            let pw = secret("new_password")?;
            ensure!(pw == secret("confirm_password")?, "password_mismatch");
            ensure!(valid_new_password(&pw), "invalid_password");
            use std::io::Write;
            let (mut setup, key) = vault.generate_setup()?;
            let mut tty = std::fs::OpenOptions::new()
                .write(true)
                .open("/dev/tty")
                .context("unsupported")?;
            writeln!(tty, "{}", tr("recovery_once"))?;
            let digits = Zeroizing::new(hex::encode(key.as_slice()));
            writeln!(tty, "{}", digits.as_str())?;
            drop(digits);
            drop(key);
            setup.create(&vault, &pw, Tier::default(), &*recovery_input()?)?;
        }
        "restore" => {
            let missing = vault.restore_bound(
                &PathBuf::from(argument.context("invalid_target")?),
                &secret("app_password")?,
                &*recovery_input()?,
            )?;
            if missing > 0 {
                eprintln!("{} ({missing})", tr("import_missing_attachment"));
            }
        }
        _ => {
            ensure!(vault.exists(), "not_found");
            vault.unlock(&secret("app_password")?)?;
            match command {
                "list" => {
                    let entries = Zeroizing::new(vault.list()?);
                    let json = Zeroizing::new(serde_json::to_string(&*entries)?);
                    println!("{}", json.as_str());
                }
                "read" => {
                    let arg = argument.context("invalid_data")?;
                    let id = arg.to_str().context("invalid_data")?;
                    let protected = Zeroizing::new(vault.list()?)
                        .iter()
                        .any(|e| e.id == id && e.protected);
                    let note = Zeroizing::new(if protected {
                        vault.read(id, Some(&secret("note_password")?))?
                    } else {
                        vault.read(id, None)?
                    });
                    print!("{}", note.body);
                }
                "create" => {
                    // JSON stdin carries title, body and optional tags, never a passphrase.
                    let mut json = Zeroizing::new(String::new());
                    io::stdin().read_to_string(&mut json)?;
                    #[derive(serde::Deserialize)]
                    #[serde(deny_unknown_fields)]
                    struct Input {
                        title: String,
                        body: String,
                        #[serde(default)]
                        tags: Vec<String>,
                    }
                    let input: Input = serde_json::from_str(&json).context("invalid_data")?;
                    drop(json);
                    let mut note = Zeroizing::new(Note::default());
                    note.entry.title = input.title;
                    note.entry.tags = input.tags;
                    note.body = input.body;
                    let saved = Zeroizing::new(vault.save(&note)?);
                    println!("{}", saved.entry.id);
                }
                "backup" => vault.retry_backup()?,
                "check" => vault.verify()?,
                _ => bail!("unsupported"),
            }
        }
    }
    if matches!(command, "backup" | "create") {
        let start = Instant::now();
        loop {
            let status = vault.backup_status();
            if status.iter().all(|s| s.state == BackupState::Saved) {
                break;
            }
            ensure!(
                start.elapsed() < Duration::from_secs(300)
                    && !status.iter().any(|s| s.state == BackupState::Failed),
                "backup_failed"
            );
            std::thread::sleep(Duration::from_millis(100));
        }
    }
    Ok(())
}
fn main() {
    if let Err(error) = run() {
        // Do not print paths, note text, provider responses or credential values.
        let key = error.to_string();
        let key = match key.as_str() {
            "unsupported"
            | "legacy_vault"
            | "rollback_detected"
            | "recovery_mismatch"
            | "already_exists"
            | "invalid_data"
            | "invalid_target"
            | "invalid_password"
            | "locked"
            | "password_required"
            | "password_mismatch"
            | "authentication_failed"
            | "not_found"
            | "storage_error"
            | "busy"
            | "conflict"
            | "too_large"
            | "backup_failed"
            | "save_failed" => &key,
            _ => "error",
        };
        eprintln!("{}", tr(key));
        std::process::exit(1);
    }
}

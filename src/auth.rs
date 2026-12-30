//! A quick-unlock ticket belongs to this process and to one manual lock.
//! No password, ticket or OS authorization token is serialized. This is an
//! application lock; an attacker with arbitrary process memory access is outside
//! its protection. Closing the process always requires a fresh full unlock.
pub(crate) mod device;
use crate::crypto::{self, Key};
use anyhow::{Result, ensure};
#[cfg(windows)]
mod windows;
#[cfg(windows)]
use windows as platform;

pub(crate) struct Ticket {
    key: Key,
    sealed: Vec<u8>,
}
impl Ticket {
    pub fn new(root: &Key) -> Result<Self> {
        let key = crypto::new_key();
        let sealed = crypto::seal(&key, "shadow/1/session", root.as_slice())?;
        Ok(Self { key, sealed })
    }
    pub fn release(ticket: &std::sync::Weak<Self>) -> Result<Key> {
        ensure!(available() && platform::verify(), "authentication_failed");
        ticket
            .upgrade()
            .ok_or_else(|| anyhow::anyhow!("locked"))?
            .decrypted()
    }
    #[cfg(test)]
    pub(crate) fn simulated_success(&self) -> Result<Key> {
        self.decrypted()
    }
    fn decrypted(&self) -> Result<Key> {
        crypto::unkeyed_bytes(&crypto::open(&self.key, "shadow/1/session", &self.sealed)?)
    }
}
pub(crate) fn available() -> bool {
    platform::available()
}

#[cfg(target_os = "macos")]
mod platform {
    use block2::RcBlock;
    use objc2::runtime::Bool;
    use objc2_foundation::{NSError, NSString};
    use objc2_local_authentication::{LAContext, LAPolicy};
    use std::{sync::mpsc, time::Duration};
    const POLICY: LAPolicy = LAPolicy::DeviceOwnerAuthentication;

    pub fn available() -> bool {
        // SAFETY: LAContext is created and consumed synchronously on this thread.
        unsafe { LAContext::new().canEvaluatePolicy_error(POLICY).is_ok() }
    }
    pub fn verify() -> bool {
        let (tx, rx) = mpsc::sync_channel(1);
        let reply = RcBlock::new(move |success: Bool, _error: *mut NSError| {
            let _ = tx.try_send(success.as_bool());
        });
        let reason = NSString::from_str(&format!("Shadow Notes — {}", crate::i18n::tr("unlock")));
        // SAFETY: a new context prevents reusing an earlier app authorization.
        // The copied Objective-C callback owns only a Send channel sender.
        let context = unsafe { LAContext::new() };
        unsafe { context.evaluatePolicy_localizedReason_reply(POLICY, &reason, &reply) };
        let verified = rx.recv_timeout(Duration::from_secs(120)).unwrap_or(false);
        unsafe { context.invalidate() };
        verified
    }
}

#[cfg(target_os = "linux")]
mod platform {
    use std::{
        path::Path,
        process::{Command, Stdio},
    };
    const POLICY: &str = "/usr/share/polkit-1/actions/io.github.kaguramatsuri.shadownotes.policy";
    pub fn available() -> bool {
        Path::new(POLICY).is_file() && Path::new("/usr/bin/pkcheck").is_file()
    }
    pub fn verify() -> bool {
        // Include process start time and effective identity to disambiguate PID reuse.
        let Ok(stat) = std::fs::read_to_string("/proc/self/stat") else {
            return false;
        };
        let Some(start) = stat
            .rsplit_once(") ")
            .and_then(|(_, v)| v.split_whitespace().nth(19))
        else {
            return false;
        };
        let Ok(status) = std::fs::read_to_string("/proc/self/status") else {
            return false;
        };
        let Some(uid) = status
            .lines()
            .find(|l| l.starts_with("Uid:"))
            .and_then(|l| l.split_whitespace().nth(2))
        else {
            return false;
        };
        Command::new("/usr/bin/pkcheck")
            .args([
                "--action-id",
                "io.github.kaguramatsuri.shadownotes.unlock",
                "--process",
                &format!("{},{start},{uid}", std::process::id()),
                "--allow-user-interaction",
            ])
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .status()
            .is_ok_and(|s| s.success())
    }
}
#[cfg(not(any(target_os = "macos", windows, target_os = "linux")))]
mod platform {
    pub fn available() -> bool {
        false
    }
    pub fn verify() -> bool {
        false
    }
}

// Only the device-protected Keychain holds a PIN envelope. No copy of this
// record (including its salt) belongs in a vault, snapshot or portable note.
#[cfg(target_os = "macos")]
pub(crate) mod pin {
    use super::*;
    use crate::crypto::{Master, Tier};
    use security_framework::{
        access_control::{ProtectionMode, SecAccessControl},
        passwords::{self, AccessControlOptions, PasswordOptions},
    };
    use zeroize::Zeroizing;

    fn options(account: &str) -> PasswordOptions {
        let mut opts = PasswordOptions::new_generic_password(
            "io.github.kaguramatsuri.shadownotes.pin",
            account,
        );
        opts.use_protected_keychain();
        opts.set_access_synchronized(Some(false));
        opts
    }
    fn denied<T>(_: T) -> anyhow::Error {
        anyhow::anyhow!("authentication_failed")
    }

    fn record(account: &str, pin: &str, tier: Tier, root: &Key) -> Result<Zeroizing<Vec<u8>>> {
        let pin = crypto::normalize_pin(pin)?;
        let wrapped = Master::new(account, &pin, tier, root)?;
        Ok(Zeroizing::new(serde_json::to_vec(&wrapped)?))
    }

    pub fn enroll(account: &str, pin: &str, tier: Tier, root: &Key) -> Result<()> {
        let bytes = record(account, pin, tier, root)?;
        let mut opts = options(account);
        opts.set_access_control(
            SecAccessControl::create_with_protection(
                Some(ProtectionMode::AccessibleWhenUnlockedThisDeviceOnly),
                AccessControlOptions::USER_PRESENCE.bits(),
            )
            .map_err(denied)?,
        );
        passwords::set_generic_password_options(&bytes, opts).map_err(denied)
    }

    pub fn release(account: &str, pin: &str) -> Result<Key> {
        release_with(account, pin, || {
            passwords::generic_password(options(account))
                .map(Zeroizing::new)
                .map_err(denied)
        })
    }
    fn release_with(
        account: &str,
        pin: &str,
        prompt: impl FnOnce() -> Result<Zeroizing<Vec<u8>>>,
    ) -> Result<Key> {
        let pin = crypto::normalize_pin(pin)?;
        let raw = prompt()?;
        let wrapped: Master = serde_json::from_slice(&raw).map_err(denied)?;
        wrapped.unlock(account, &pin)
    }
    #[test]
    fn pin_needs_a_released_device_record_and_is_bound_to_the_master() -> Result<()> {
        let key = crypto::new_key();
        let bytes = record("fixture", "Abc 1é", Tier::Low, &key)?;
        assert!(release_with("fixture", "short", || panic!()).is_err());
        assert!(release_with("fixture", "Abc 1é", || Err(denied(()))).is_err());
        assert!(release_with("fixture", "abc 1é", || Ok(bytes.clone())).is_err());
        assert!(release_with("other", "Abc 1é", || Ok(bytes.clone())).is_err());
        assert_eq!(release_with("fixture", "Abc 1e\u{301}", || Ok(bytes))?, key);
        Ok(())
    }
}

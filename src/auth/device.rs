//! Only the device-bound handle and KEM ciphertext leave the platform.
//! The shared secret is used for a single envelope, never for file contents.
use super::*;
use anyhow::Context;
use std::path::Path;

#[cfg(any(target_os = "macos", test))]
mod compat;

const WRAPPED: usize = 60;
const MAX_HANDLE: usize = 8192;
// Disjoint sizes keep previous native records readable without a public
// format tag. Authenticate the padding and handle along with the envelope.
const COMPAT_RECORD: usize = 3 * 4096 - WRAPPED;
pub(crate) const COMPAT_FILE: u64 = (COMPAT_RECORD + WRAPPED) as u64;

fn context(id: &str, record: &[u8]) -> String {
    if record.len() == COMPAT_RECORD {
        format!("shadow/3/device/{id}/{}", crate::store::digest(record))
    } else {
        format!("shadow/3/device/{id}")
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DeviceSecurity {
    Native,
    Compatible,
    Unavailable,
}

impl DeviceSecurity {
    /// Capability detection is independent of enrollment and cannot prompt.
    pub fn current() -> Self {
        System.security()
    }

    pub fn supports_bound(self) -> bool {
        matches!(self, Self::Native | Self::Compatible)
    }
}

pub(crate) trait Device: Sync {
    fn security(&self) -> DeviceSecurity;
    fn enroll(&self) -> Result<(Vec<u8>, Key)>;
    fn open(&self, handle: &[u8]) -> Result<Key>;
}

pub(crate) enum Hardware {
    System,
    Silent,
}
pub(crate) use Hardware::{Silent, System};

#[cfg(target_os = "macos")]
unsafe extern "C" {
    fn shadow_folder_available() -> i32;
    fn shadow_folder_protect(seed: *const u8, record: *mut u8, capacity: usize) -> usize;
    fn shadow_folder_release(record: *const u8, length: usize, seed: *mut u8) -> i32;
    fn shadow_device_capability() -> i32;
    fn shadow_protect_seed(seed: *const u8, record: *mut u8, capacity: usize, silent: i32)
    -> usize;
    fn shadow_release_seed(record: *const u8, length: usize, seed: *mut u8, silent: i32) -> i32;
    fn shadow_mlkem1024_enroll(
        record: *mut u8,
        capacity: usize,
        secret: *mut u8,
        silent: i32,
    ) -> usize;
    fn shadow_mlkem1024_open(record: *const u8, length: usize, secret: *mut u8, silent: i32)
    -> i32;
}

#[cfg(target_os = "macos")]
impl Device for Hardware {
    fn security(&self) -> DeviceSecurity {
        // SAFETY: no arguments or callback; this only queries local capability.
        match unsafe { shadow_device_capability() } {
            1 => DeviceSecurity::Native,
            2 => DeviceSecurity::Compatible,
            _ => DeviceSecurity::Unavailable,
        }
    }
    fn enroll(&self) -> Result<(Vec<u8>, Key)> {
        let silent = matches!(self, Self::Silent);
        match self.security() {
            DeviceSecurity::Compatible => {
                return compat::enroll(|seed| compat::protect_seed(seed, silent));
            }
            DeviceSecurity::Unavailable => anyhow::bail!("unsupported"),
            DeviceSecurity::Native => (),
        }
        let mut record = vec![0; MAX_HANDLE];
        let mut secret = Key::default();
        // SAFETY: synchronous bridge checks the record's capacity and writes
        // exactly 32 secret bytes on success. Neither pointer is retained.
        let n = unsafe {
            shadow_mlkem1024_enroll(
                record.as_mut_ptr(),
                record.len(),
                secret.as_mut_ptr(),
                silent.into(),
            )
        };
        ensure!((1569..=record.len()).contains(&n), "authentication_failed");
        record.truncate(n);
        Ok((record, secret))
    }
    fn open(&self, record: &[u8]) -> Result<Key> {
        // Choose by the existing binding, even after an OS upgrade. Never
        // retry a failed native operation through the compatibility provider.
        let silent = matches!(self, Self::Silent);
        let capability = self.security();
        ensure!(capability != DeviceSecurity::Unavailable, "unsupported");
        if record.len() == COMPAT_RECORD {
            return compat::open(record, |handle| compat::release_seed(handle, silent));
        }
        ensure!(capability == DeviceSecurity::Native, "unsupported");
        ensure!((1569..=MAX_HANDLE).contains(&record.len()), "invalid_data");
        let mut secret = Key::default();
        // SAFETY: immutable slice remains alive for this synchronous call;
        // the output buffer holds a full 256-bit shared secret.
        let ok = unsafe {
            shadow_mlkem1024_open(
                record.as_ptr(),
                record.len(),
                secret.as_mut_ptr(),
                silent.into(),
            )
        };
        ensure!(ok != -1, "system_cancelled");
        ensure!(ok == 1, "authentication_failed");
        Ok(secret)
    }
}

#[cfg(not(target_os = "macos"))]
impl Device for Hardware {
    fn security(&self) -> DeviceSecurity {
        DeviceSecurity::Unavailable
    }
    fn enroll(&self) -> Result<(Vec<u8>, Key)> {
        anyhow::bail!("unsupported")
    }
    fn open(&self, _: &[u8]) -> Result<Key> {
        anyhow::bail!("unsupported")
    }
}

pub(crate) fn bind(dir: &Path, device: &dyn Device, id: &str, key: &Key) -> Result<()> {
    crate::store::atomic(&dir.join(id), &wrap(device, id, key)?)
}

pub(crate) fn wrap(device: &dyn Device, id: &str, key: &Key) -> Result<Vec<u8>> {
    let (mut record, secret) = device.enroll()?;
    ensure!(
        (1..=MAX_HANDLE).contains(&record.len()) || record.len() == COMPAT_RECORD,
        "invalid_data"
    );
    let mut bytes = crypto::seal(&secret, &context(id, &record), key.as_slice())?;
    bytes.append(&mut record);
    Ok(bytes)
}

pub(crate) fn release(dir: &Path, device: &dyn Device, id: &str) -> Result<Key> {
    Ok(release_record(dir, device, id)?.0)
}

pub(crate) fn release_record(dir: &Path, device: &dyn Device, id: &str) -> Result<(Key, Vec<u8>)> {
    let path = dir.join(id);
    let meta = path.symlink_metadata().context("authentication_failed")?;
    ensure!(
        meta.is_file()
            && ((61..=(MAX_HANDLE + WRAPPED) as u64).contains(&meta.len())
                || meta.len() == COMPAT_FILE),
        "invalid_data"
    );
    let record = crate::store::read_bounded(path, COMPAT_FILE.max((MAX_HANDLE + WRAPPED) as u64))?;
    Ok((unwrap_key(device, id, &record)?, record))
}

pub(crate) fn unwrap_key(device: &dyn Device, id: &str, record: &[u8]) -> Result<Key> {
    let (wrapped, handle) = record.split_at_checked(WRAPPED).context("invalid_data")?;
    let secret = device.open(handle)?;
    crypto::unkeyed_bytes(&crypto::open(&secret, &context(id, handle), wrapped)?)
}

#[cfg(all(test, target_os = "macos"))]
#[test]
fn system_uses_a_new_key_for_each_native_enrollment() -> Result<()> {
    if System.security() != DeviceSecurity::Native {
        return Ok(());
    }
    // Enrollment cannot trigger LA UI and does not persist either handle.
    let (first, a) = System.enroll()?;
    let (second, b) = System.enroll()?;
    assert!(first != second && a != b);
    assert!(a.as_slice() != [0; 32]);
    Ok(())
}

#[cfg(target_os = "macos")]
pub fn folder_available() -> bool {
    // SAFETY: no pointers, enrollment or authentication prompt.
    unsafe { shadow_folder_available() == 1 }
}
#[cfg(target_os = "macos")]
pub(crate) fn protect_folder(key: &Key) -> Result<Vec<u8>> {
    let mut seed = zeroize::Zeroizing::new(crypto::random::<64>());
    seed[..32].copy_from_slice(key.as_slice());
    let mut handle = vec![0; MAX_HANDLE];
    // SAFETY: synchronous bridge reads 64 bytes, limiting output to capacity.
    let n = unsafe { shadow_folder_protect(seed.as_ptr(), handle.as_mut_ptr(), handle.len()) };
    ensure!((146..=MAX_HANDLE).contains(&n), "touch_failed");
    handle.truncate(n);
    Ok(handle)
}

#[cfg(target_os = "macos")]
pub(crate) fn release_folder(handle: &[u8]) -> Result<Key> {
    ensure!((146..=MAX_HANDLE).contains(&handle.len()), "invalid_data");
    let mut seed = zeroize::Zeroizing::new([0u8; 64]);
    // SAFETY: authenticated release writes exactly 64 bytes on success.
    let ok = unsafe { shadow_folder_release(handle.as_ptr(), handle.len(), seed.as_mut_ptr()) };
    ensure!(ok == 1, "touch_failed");
    crypto::unkeyed_bytes(&seed[..32])
}

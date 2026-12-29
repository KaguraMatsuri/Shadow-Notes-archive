//! Version 1 uses one random content key per object. A passphrase never doubles as
//! a content key. Changing a passphrase changes the envelope, not the attachment.
use aes_gcm::{
    Aes256Gcm, Nonce,
    aead::{Aead, KeyInit, Payload},
};
use anyhow::{Result, anyhow, ensure};
use argon2::{Algorithm, Argon2, Params, Version};
use base64::{Engine, engine::general_purpose::STANDARD};
use rand::{RngCore, rngs::OsRng};
use serde::{Deserialize, Serialize};
use zeroize::{Zeroize, Zeroizing};

pub(crate) type Key = Zeroizing<[u8; 32]>;

// Only long-lived keys need a whole wired page. Short-lived crypto inputs
// continue to use Key. A failed allocation must never enable an inactive cache.
pub(crate) struct LockedKey(KeyStorage);

enum KeyStorage {
    #[cfg(target_os = "macos")]
    Wired(std::ptr::NonNull<Key>),
    Active(Key),
}

#[cfg(target_os = "macos")]
unsafe extern "C" {
    fn shadow_key_page() -> *mut std::ffi::c_void;
    fn shadow_free_key_page(page: *mut std::ffi::c_void);
}

// SAFETY: unique ownership of the mapping, immutable after initialization.
// No reference outlives the owning LockedKey.
unsafe impl Send for LockedKey {}
unsafe impl Sync for LockedKey {}

impl LockedKey {
    pub fn wired(&self) -> bool {
        !matches!(self.0, KeyStorage::Active(_))
    }
}

impl From<Key> for LockedKey {
    fn from(key: Key) -> Self {
        #[cfg(target_os = "macos")]
        // SAFETY: a successful allocation returns a distinct, page-aligned,
        // writable mapping larger than Key. Copy directly so the source still zeroizes.
        if let Some(page) = std::ptr::NonNull::new(unsafe { shadow_key_page() }.cast::<Key>()) {
            unsafe { std::ptr::copy_nonoverlapping(&key, page.as_ptr(), 1) };
            return Self(KeyStorage::Wired(page));
        }
        Self(KeyStorage::Active(key))
    }
}

impl std::ops::Deref for LockedKey {
    type Target = Key;
    fn deref(&self) -> &Key {
        match &self.0 {
            KeyStorage::Active(key) => key,
            #[cfg(target_os = "macos")]
            // SAFETY: initialized by From, mapping remains valid until Drop.
            KeyStorage::Wired(page) => unsafe { page.as_ref() },
        }
    }
}

impl Drop for LockedKey {
    fn drop(&mut self) {
        #[cfg(target_os = "macos")]
        if let KeyStorage::Wired(page) = &mut self.0 {
            // SAFETY: exclusive owner. Run Zeroizing::drop before unwiring.
            unsafe {
                page.as_ptr().drop_in_place();
                shadow_free_key_page(page.as_ptr().cast());
            }
        }
    }
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub enum Tier {
    Low,
    #[default]
    Medium,
    High,
}
impl Tier {
    pub fn mib(self) -> u32 {
        match self {
            Self::Low => 64,
            Self::Medium => 256,
            Self::High => 1024,
        }
    }
}

#[derive(Clone, Serialize, Deserialize)]
pub(crate) struct Stretch {
    salt: [u8; 16],
    pub tier: Tier,
}
impl Stretch {
    fn new(tier: Tier) -> Self {
        Self {
            salt: random(),
            tier,
        }
    }
    // Portable V3 only needs a salt and a bounded Argon2 profile before
    // authentication. The selector is random apart from its low two bits.
    pub(crate) fn portable(password: &str, params: &[u8; 17]) -> Result<Key> {
        let tier = match params[16] & 3 {
            0 => Tier::Low,
            1 => Tier::Medium,
            2 => Tier::High,
            _ => anyhow::bail!("invalid_data"),
        };
        Self {
            salt: params[..16].try_into()?,
            tier,
        }
        .derive(password)
    }
    fn derive(&self, password: &str) -> Result<Key> {
        ensure!(!password.is_empty(), "password_required");
        let params = Params::new(self.tier.mib() * 1024, 3, 4, Some(32))
            .map_err(|_| anyhow!("invalid_data"))?;
        let argon = Argon2::new(Algorithm::Argon2id, Version::V0x13, params);
        let mut output = Key::default();
        // A fallible allocation keeps the chosen tier fixed even on constrained machines.
        let mut workspace = Zeroizing::new(Vec::<argon2::Block>::new());
        let blocks = self.tier.mib() as usize * 1024;
        workspace
            .try_reserve_exact(blocks)
            .map_err(|_| anyhow!("too_large"))?;
        workspace.resize(blocks, argon2::Block::default());
        argon
            .hash_password_into_with_memory(
                password.as_bytes(),
                &self.salt,
                &mut output[..],
                &mut *workspace,
            )
            .map_err(|_| anyhow!("authentication_failed"))?;
        Ok(output)
    }
}

pub(crate) fn random<const N: usize>() -> [u8; N] {
    let mut bytes = [0; N];
    OsRng.fill_bytes(&mut bytes);
    bytes
}
pub(crate) fn new_key() -> Key {
    Zeroizing::new(random())
}

pub(crate) fn seal(key: &Key, context: &str, bytes: &[u8]) -> Result<Vec<u8>> {
    let nonce = random::<12>();
    let cipher = Aes256Gcm::new((&**key).into());
    let mut output = nonce.to_vec();
    output.extend(
        cipher
            .encrypt(
                Nonce::from_slice(&nonce),
                Payload {
                    msg: bytes,
                    aad: context.as_bytes(),
                },
            )
            .map_err(|_| anyhow!("save_failed"))?,
    );
    Ok(output)
}

pub(crate) fn open(key: &Key, context: &str, bytes: &[u8]) -> Result<Zeroizing<Vec<u8>>> {
    ensure!(bytes.len() >= 28, "invalid_data");
    let cipher = Aes256Gcm::new((&**key).into());
    cipher
        .decrypt(
            Nonce::from_slice(&bytes[..12]),
            Payload {
                msg: &bytes[12..],
                aad: context.as_bytes(),
            },
        )
        .map(Zeroizing::new)
        .map_err(|_| anyhow!("authentication_failed"))
}

pub(crate) fn unkeyed_bytes(bytes: &[u8]) -> Result<Key> {
    let mut key = Key::default();
    ensure!(bytes.len() == key.len(), "invalid_data");
    key.copy_from_slice(bytes);
    Ok(key)
}

#[derive(Clone, Serialize, Deserialize)]
pub(crate) struct Master {
    pub stretch: Stretch,
    wrapped: String,
}
#[cfg(any(target_os = "macos", test))]
pub(crate) fn normalize_pin(input: &str) -> Result<Zeroizing<String>> {
    let normalized = Zeroizing::new(
        icu_normalizer::ComposingNormalizer::new_nfc()
            .normalize(input)
            .into_owned(),
    );
    ensure!(
        (6..=256).contains(&normalized.chars().count()),
        "invalid_password"
    );
    Ok(normalized)
}
impl Drop for Master {
    fn drop(&mut self) {
        self.wrapped.zeroize();
    }
}
impl Master {
    pub fn new(id: &str, password: &str, tier: Tier, key: &Key) -> Result<Self> {
        let stretch = Stretch::new(tier);
        let kek = stretch.derive(password)?;
        let wrapped = STANDARD.encode(seal(
            &kek,
            &format!("shadow/1/master/{id}"),
            key.as_slice(),
        )?);
        Ok(Self { stretch, wrapped })
    }
    pub fn unlock(&self, id: &str, password: &str) -> Result<Key> {
        let kek = self.stretch.derive(password)?;
        let bytes = STANDARD.decode(&self.wrapped)?;
        let raw = open(&kek, &format!("shadow/1/master/{id}"), &bytes)
            .map_err(|_| anyhow!("invalid_password"))?;
        unkeyed_bytes(&raw)
    }
}

/// The outer wrap always requires the parent. The optional inner wrap requires
/// the independent password as well. Neither password can substitute for the other.
#[derive(Clone, Serialize, Deserialize)]
pub(crate) struct Envelope {
    stretch: Option<Stretch>,
    wrapped: String,
}
impl Envelope {
    // Preserve the optional inner password layer; replace only the note's outer wrap.
    pub(crate) fn reparent(&self, old: &Key, new: &Key, context: &str) -> Result<Self> {
        let inner = open(old, context, &STANDARD.decode(&self.wrapped)?)?;
        Ok(Self {
            stretch: self.stretch.clone(),
            wrapped: STANDARD.encode(seal(new, context, &inner)?),
        })
    }

    pub fn protected(&self) -> bool {
        self.stretch.is_some()
    }
    // New salts and keys for a migrated object, with the original password
    // and Argon2 profile. Never strip a factor when an input is missing.
    pub(crate) fn renew(
        &self,
        parent: &Key,
        context: &str,
        password: Option<&str>,
        key: &Key,
    ) -> Result<Self> {
        ensure!(self.protected() == password.is_some(), "password_required");
        let tier = self.stretch.as_ref().map_or(Tier::default(), |s| s.tier);
        Self::new(parent, context, password, tier, key)
    }
    pub fn new(
        parent: &Key,
        context: &str,
        password: Option<&str>,
        tier: Tier,
        key: &Key,
    ) -> Result<Self> {
        let stretch = password.map(|_| Stretch::new(tier));
        let inner = match (&stretch, password) {
            (Some(s), Some(p)) => Zeroizing::new(seal(
                &s.derive(p)?,
                &format!("{context}/factor"),
                key.as_slice(),
            )?),
            _ => Zeroizing::new(key.to_vec()),
        };
        Ok(Self {
            stretch,
            wrapped: STANDARD.encode(seal(parent, context, &inner)?),
        })
    }
    pub fn unlock(&self, parent: &Key, context: &str, password: Option<&str>) -> Result<Key> {
        let inner = open(parent, context, &STANDARD.decode(&self.wrapped)?)?;
        if let Some(s) = &self.stretch {
            let kek = s.derive(password.ok_or_else(|| anyhow!("password_required"))?)?;
            let raw = open(&kek, &format!("{context}/factor"), &inner)
                .map_err(|_| anyhow!("invalid_password"))?;
            unkeyed_bytes(&raw)
        } else {
            unkeyed_bytes(&inner)
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn contexts_and_mutations_are_authenticated() {
        for n in [0, 1, 15, 16, 17, 4096, 65537] {
            let key = new_key();
            let input = vec![0x98; n];
            let mut sealed = seal(&key, "record-a", &input).unwrap();
            assert_eq!(
                open(&key, "record-a", &sealed).unwrap().as_slice(),
                input.as_slice()
            );
            assert!(open(&key, "record-b", &sealed).is_err());
            for pos in [0, 12, sealed.len() - 1] {
                sealed[pos] ^= 1;
                assert!(open(&key, "record-a", &sealed).is_err());
                sealed[pos] ^= 1;
            }
        }
    }
}

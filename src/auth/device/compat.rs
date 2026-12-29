//! The hardware adapter protects a fresh FIPS 203 key generation seed. Only
//! ciphertext and the protected seed survive enrollment. This module never
//! accepts a password or persists the seed, private key or shared secret.
use super::*;
use libcrux_ml_kem::mlkem1024 as kem;
use rand::{RngCore, rngs::OsRng};
use zeroize::{Zeroize, Zeroizing};

const CT: usize = 1568;
type Seed = Zeroizing<[u8; 64]>;

pub(super) fn enroll(protect: impl FnOnce(&[u8; 64]) -> Result<Vec<u8>>) -> Result<(Vec<u8>, Key)> {
    let seed = Seed::new(crypto::random());
    let pair = kem::generate_key_pair(*seed);
    ensure!(kem::validate_public_key(pair.public_key()), "invalid_data");
    let protected = protect(&seed)?;
    drop(seed);
    ensure!(
        !protected.is_empty() && protected.len() <= MAX_HANDLE,
        "invalid_data"
    );
    let coins = Zeroizing::new(crypto::random());
    let (ct, mut secret) = kem::encapsulate(pair.public_key(), *coins);
    let key = Key::new(secret);
    secret.zeroize();
    drop(coins);
    drop(pair);
    let mut record = Vec::with_capacity(COMPAT_RECORD);
    record.extend_from_slice(ct.as_ref());
    record.extend_from_slice(&(protected.len() as u16).to_le_bytes());
    record.extend_from_slice(&protected);
    let used = record.len();
    record.resize(COMPAT_RECORD, 0);
    OsRng.fill_bytes(&mut record[used..]);
    Ok((record, key))
}

pub(super) fn open(record: &[u8], release: impl FnOnce(&[u8]) -> Result<Seed>) -> Result<Key> {
    ensure!(record.len() == COMPAT_RECORD, "invalid_data");
    let ct = kem::MlKem1024Ciphertext::try_from(&record[..CT])
        .map_err(|_| anyhow::anyhow!("invalid_data"))?;
    let len = u16::from_le_bytes(record[CT..CT + 2].try_into()?) as usize;
    ensure!((1..=MAX_HANDLE).contains(&len), "invalid_data");
    let seed = release(&record[CT + 2..CT + 2 + len])?;
    let pair = kem::generate_key_pair(*seed);
    drop(seed);
    ensure!(
        kem::validate_private_key(pair.private_key(), &ct),
        "invalid_data"
    );
    Ok(Zeroizing::new(kem::decapsulate(pair.private_key(), &ct)))
}

#[cfg(target_os = "macos")]
pub(super) fn protect_seed(seed: &[u8; 64], silent: bool) -> Result<Vec<u8>> {
    let mut handle = vec![0; MAX_HANDLE];
    // SAFETY: synchronous; the bridge reads 64 bytes and bounds all writes by capacity.
    let n = unsafe {
        shadow_protect_seed(
            seed.as_ptr(),
            handle.as_mut_ptr(),
            handle.len(),
            silent.into(),
        )
    };
    ensure!((146..=MAX_HANDLE).contains(&n), "authentication_failed");
    handle.truncate(n);
    Ok(handle)
}

#[cfg(target_os = "macos")]
pub(super) fn release_seed(handle: &[u8], silent: bool) -> Result<Seed> {
    ensure!((146..=MAX_HANDLE).contains(&handle.len()), "invalid_data");
    let mut seed = Seed::new([0; 64]);
    // SAFETY: bridge receives a bounded slice and a 64-byte output buffer.
    // It writes only on successful user authorization and authenticated open.
    let result = unsafe {
        shadow_release_seed(
            handle.as_ptr(),
            handle.len(),
            seed.as_mut_ptr(),
            silent.into(),
        )
    };
    ensure!(result != -1, "system_cancelled");
    ensure!(result == 1, "authentication_failed");
    Ok(seed)
}

#[cfg(test)]
mod tests {
    use super::*;

    struct Fixture(Key);

    // Replace only the user-authorized hardware operation. The KEM, object
    // wrapping and disk record use the production code.
    impl Device for Fixture {
        fn security(&self) -> DeviceSecurity {
            DeviceSecurity::Compatible
        }
        fn enroll(&self) -> Result<(Vec<u8>, Key)> {
            enroll(|seed| crypto::seal(&self.0, "fixture", seed))
        }
        fn open(&self, handle: &[u8]) -> Result<Key> {
            open(handle, |encrypted| {
                let seed = crypto::open(&self.0, "fixture", encrypted)?;
                Ok(Seed::new(seed.as_slice().try_into()?))
            })
        }
    }

    #[test]
    fn device_bound_kem_roundtrip_rejects_damage_and_cancellation() -> Result<()> {
        let dir = tempfile::tempdir()?;
        let device = Fixture(crypto::new_key());
        let id = crate::store::digest(b"test");
        let key = crypto::new_key();
        bind(dir.path(), &device, &id, &key)?;
        let path = dir.path().join(&id);
        let mut record = std::fs::read(&path)?;
        assert_eq!(record.len() as u64, COMPAT_FILE);
        assert!(release(dir.path(), &device, &id)? == key);
        assert!(release(dir.path(), &Fixture(crypto::new_key()), &id).is_err());
        assert!(
            open(&record[WRAPPED..], |_| anyhow::bail!(
                "authentication_failed"
            ))
            .is_err()
        );
        assert!(open(&record[WRAPPED + 1..], |_| unreachable!()).is_err());
        for index in [0, WRAPPED, WRAPPED + CT + 2, record.len() - 1] {
            record[index] ^= 1;
            std::fs::write(&path, &record)?;
            assert!(release(dir.path(), &device, &id).is_err());
            record[index] ^= 1;
        }
        let mut malformed = record[WRAPPED..].to_vec();
        malformed[CT..CT + 2].copy_from_slice(&u16::MAX.to_le_bytes());
        assert!(open(&malformed, |_| unreachable!()).is_err());
        Ok(())
    }

    #[cfg(target_os = "macos")]
    #[test]
    fn secure_enclave_can_protect_a_software_kem_seed_without_ui() -> Result<()> {
        if System.security() == DeviceSecurity::Unavailable {
            return Ok(());
        }
        let (record, secret) = enroll(|seed| protect_seed(seed, false))?;
        assert_eq!(record.len(), COMPAT_RECORD);
        assert!(secret.as_slice() != [0; 32]);
        let (record, secret) = enroll(|seed| protect_seed(seed, true))?;
        let opened = open(&record, |handle| release_seed(handle, true))?;
        assert!(opened == secret);
        Ok(())
    }
}

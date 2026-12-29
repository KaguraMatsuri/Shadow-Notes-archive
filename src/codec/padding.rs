//! V3 holds the length inside the authenticated payload. No public footer,
//! plaintext format tag or length field is needed to locate the directory.
use super::*;
use rand::{RngCore, rngs::OsRng};
use serde::{Serialize, de::DeserializeOwned};

pub(in crate::vault) fn padded(size: u64) -> Result<u64> {
    let step = bucket(size);
    align(size, step)
}

fn bucket(size: u64) -> u64 {
    if size <= 256 * 1024 {
        16 * 1024
    } else if size <= CHUNK as u64 {
        256 * 1024
    } else {
        CHUNK as u64
    }
}

pub(super) fn matches_size(size: u64, stored: u64) -> Result<bool> {
    // Older V3 small objects used 4 KiB buckets. Only accept exact lengths.
    Ok(stored == padded(size)? || (size < CHUNK as u64 && stored == align(size, 4096)?))
}

fn align(size: u64, step: u64) -> Result<u64> {
    size.max(1)
        .checked_next_multiple_of(step)
        .context("too_large")
}

pub(super) fn noise(n: usize) -> Vec<u8> {
    let mut data = vec![0; n];
    OsRng.fill_bytes(&mut data);
    data
}

pub(in crate::vault) fn seal<T: Serialize>(
    key: &Key,
    context: &str,
    value: &T,
    occupied: u64,
) -> Result<Vec<u8>> {
    seal_to(key, context, value, occupied, padded)
}

pub(super) fn seal_export_access<T: Serialize>(
    key: &Key,
    context: &str,
    value: &T,
    occupied: u64,
) -> Result<Vec<u8>> {
    // Readers locate this fixed trailer from EOF before they have a key.
    seal_to(key, context, value, occupied, |_| Ok(PORTABLE_V3))
}

fn seal_to<T: Serialize>(
    key: &Key,
    context: &str,
    value: &T,
    occupied: u64,
    target: impl FnOnce(u64) -> Result<u64>,
) -> Result<Vec<u8>> {
    let mut bytes = Zeroizing::new(vec![0u8; 8]);
    serde_json::to_writer(&mut *bytes, value)?;
    let n = bytes.len();
    ensure!(n as u64 <= MAX_INDEX, "too_large");
    bytes[..8].copy_from_slice(&(n as u64).to_le_bytes());
    let total = occupied
        .checked_add((n + OVERHEAD) as u64)
        .context("too_large")?;
    let extra = target(total)?.checked_sub(total).context("too_large")? as usize;
    bytes.resize(n + extra, 0);
    OsRng.fill_bytes(&mut bytes[n..]);
    crypto::seal(key, context, &bytes)
}

pub(in crate::vault) fn open<T: DeserializeOwned>(
    key: &Key,
    context: &str,
    ciphertext: &[u8],
    occupied: u64,
) -> Result<T> {
    ensure!(
        (8 + OVERHEAD..=MAX_INDEX as usize + OVERHEAD + CHUNK).contains(&ciphertext.len()),
        "invalid_data"
    );
    let bytes = crypto::open(key, context, ciphertext)?;
    let n = u64::from_le_bytes(bytes[..8].try_into()?);
    let size = occupied
        .checked_add(n)
        .and_then(|v| v.checked_add(OVERHEAD as u64))
        .context("invalid_data")?;
    ensure!(
        (8..=MAX_INDEX).contains(&n)
            && matches_size(
                size,
                occupied
                    .checked_add(ciphertext.len() as u64)
                    .context("invalid_data")?
            )?,
        "invalid_data"
    );
    serde_json::from_slice(bytes.get(8..n as usize).context("invalid_data")?)
        .context("invalid_data")
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn reads_authenticated_legacy_buckets() -> Result<()> {
        let key = crypto::new_key();
        let value = "legacy";
        let mut raw = vec![0; 8];
        serde_json::to_writer(&mut raw, value)?;
        let size = raw.len() as u64;
        raw[..8].copy_from_slice(&size.to_le_bytes());
        raw.resize(4096 - OVERHEAD, 0);
        let old = crypto::seal(&key, "legacy", &raw)?;
        assert_eq!(open::<String>(&key, "legacy", &old, 0)?, value);
        assert_eq!(seal(&key, "legacy", &value, 0)?.len(), 16384);
        raw.resize(12288 - OVERHEAD, 0);
        assert!(open::<String>(&key, "legacy", &crypto::seal(&key, "legacy", &raw)?, 0).is_err());
        Ok(())
    }

    #[test]
    fn buckets_are_bounded_and_roundtrip() -> Result<()> {
        use rand::{Rng, SeedableRng};
        let mut rng = rand::rngs::StdRng::seed_from_u64(3270);
        for n in [
            0, 1, 4095, 4096, 4097, 16383, 16384, 16385, 262143, 262144, 262145, 524288, 524289,
            1048575, 1048576, 1048577, 2097152,
        ]
        .into_iter()
        .chain((0..4096).map(|_| rng.gen_range(1..(1u64 << 42))))
        {
            let m = padded(n)?;
            let unit = match n {
                0..=262144 => 16384,
                262145..=1048576 => 262144,
                _ => 1048576,
            };
            assert!(m >= n && m.is_multiple_of(unit) && (n == 0 || m - n < unit));
        }
        assert!(padded(u64::MAX).is_err());
        assert!(matches_size(4097, 8192)?);
        assert!(!matches_size(4097, 12288)?);
        assert!(!matches_size(262145, 262144)?);
        assert!(matches_size(262145, 524288)?);
        let k = crypto::new_key();
        for occupied in [0, 4010, 4096, 1048476, 1048576, 2097151] {
            let data = "機密".repeat(8);
            let mut enc = seal(&k, "a", &data, occupied)?;
            assert_eq!(open::<String>(&k, "a", &enc, occupied)?, data);
            assert!(open::<String>(&k, "b", &enc, occupied).is_err());
            let i = enc.len() - 17;
            enc[i] ^= 1;
            assert!(open::<String>(&k, "a", &enc, occupied).is_err());
        }
        Ok(())
    }
}

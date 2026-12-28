use super::*;
use lz4_flex::block::{compress, decompress_into};

pub(super) fn pack(input: &[u8]) -> Option<Zeroizing<Vec<u8>>> {
    let bytes = Zeroizing::new(compress(input));
    (bytes.len() < input.len()).then_some(bytes)
}

// The output size comes from the validated directory, never the compressed input.
pub(super) fn unpack(
    value: Zeroizing<Vec<u8>>,
    lz4: bool,
    len: usize,
) -> Result<Zeroizing<Vec<u8>>> {
    ensure!(len <= CHUNK, "invalid_data");
    if !lz4 {
        ensure!(value.len() == len, "invalid_data");
        return Ok(value);
    }
    let mut out = Zeroizing::new(vec![0; len]);
    ensure!(
        decompress_into(&value, &mut out).ok() == Some(len),
        "invalid_data"
    );
    Ok(out)
}

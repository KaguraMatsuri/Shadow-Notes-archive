//! Only the existing, password-authenticated Standard Notes 004 import format.
//! New Shadow Notes records never use this protocol.
use super::{field, is_file};
use anyhow::{Context, Result, bail, ensure};
use argon2::{Algorithm, Argon2, Params, Version};
use base64::{Engine, engine::general_purpose::STANDARD};
use chacha20poly1305::{
    XChaCha20Poly1305, XNonce,
    aead::{Aead, KeyInit, Payload},
};
use serde_json::Value;
use sha2::{Digest, Sha256};
use std::collections::{BTreeSet, HashMap, HashSet};
use zeroize::{Zeroize, Zeroizing};

pub(super) type Secret = Zeroizing<[u8; 32]>;

pub(super) fn key(hex_key: &[u8]) -> Result<Secret> {
    let mut secret = Zeroizing::new([0; 32]);
    hex::decode_to_slice(hex_key, &mut *secret).context("import_invalid")?;
    Ok(secret)
}

fn master(params: &Value, password: &str) -> Result<Secret> {
    ensure!(params["version"] == "004", "import_unsupported_version");
    ensure!(!password.is_empty(), "import_password_required");
    let id = field(params, "identifier")?;
    let nonce = field(params, "pw_nonce")?;
    let salt = Sha256::new()
        .chain_update(id)
        .chain_update(b":")
        .chain_update(nonce)
        .finalize();
    // Fixed at the upstream V004Algorithm values. The second half is not needed.
    let params =
        Params::new(65536, 5, 1, Some(64)).map_err(|_| anyhow::anyhow!("import_invalid"))?;
    let mut material = Zeroizing::new([0u8; 64]);
    let mut workspace = Zeroizing::new(Vec::<argon2::Block>::new());
    workspace
        .try_reserve_exact(params.block_count())
        .context("import_limit")?;
    workspace.resize(params.block_count(), argon2::Block::default());
    Argon2::new(Algorithm::Argon2id, Version::V0x13, params)
        .hash_password_into_with_memory(
            password.as_bytes(),
            &salt[..16],
            &mut *material,
            &mut *workspace,
        )
        .map_err(|_| anyhow::anyhow!("import_invalid"))?;
    let mut key = Zeroizing::new([0u8; 32]);
    key.copy_from_slice(&material[..32]);
    Ok(key)
}

fn parse_ad(encoded: &str) -> Result<Value> {
    ensure!(encoded.len() <= 65536, "import_invalid");
    serde_json::from_slice(&STANDARD.decode(encoded).context("import_invalid")?)
        .map_err(|_| anyhow::anyhow!("import_invalid"))
}

fn open(encoded: &str, uuid: &str, key: &Secret) -> Result<Zeroizing<Vec<u8>>> {
    let mut parts = encoded.split(':');
    ensure!(parts.next() == Some("004"), "import_unsupported_version");
    let mut nonce = [0u8; 24];
    hex::decode_to_slice(parts.next().context("import_invalid")?, &mut nonce)
        .context("import_invalid")?;
    let ciphertext = STANDARD
        .decode(parts.next().context("import_invalid")?)
        .context("import_invalid")?;
    let aad = parts.next().context("import_invalid")?;
    // The optional fifth component holds extra signature data for shared vaults.
    // Never import shared-vault items as personal notes.
    let _ = parts.next();
    ensure!(parts.next().is_none(), "import_invalid");
    let binding = parse_ad(aad)?;
    ensure!(
        binding["v"] == "004" && field(&binding, "u")?.eq_ignore_ascii_case(uuid),
        "import_authentication_failed"
    );
    ensure!(
        binding["ksi"].is_null() && binding["svu"].is_null(),
        "import_unsupported_version"
    );
    let cipher = XChaCha20Poly1305::new((&**key).into());
    cipher
        .decrypt(
            &XNonce::from(nonce),
            Payload {
                msg: &ciphertext,
                aad: aad.as_bytes(),
            },
        )
        .map(Zeroizing::new)
        .map_err(|_| anyhow::anyhow!("import_authentication_failed"))
}

fn decrypt(item: &Value, wrapping: &Secret) -> Result<Value> {
    let uuid = field(item, "uuid")?;
    let raw = open(field(item, "enc_item_key")?, uuid, wrapping)?;
    let plain = open(field(item, "content")?, uuid, &key(&raw)?)?;
    serde_json::from_slice(&plain).map_err(|_| anyhow::anyhow!("import_invalid"))
}

fn take_items_key(content: &mut Value) -> Result<Secret> {
    let encoded = content["itemsKey"].as_str().context("import_invalid")?;
    let result = key(encoded.as_bytes());
    wipe(content, "itemsKey");
    result
}

fn wipe(content: &mut Value, name: &str) {
    if let Some(Value::String(s)) = content.get_mut(name) {
        s.zeroize();
    }
}

// Also clear the temporary decrypted copy if conversion fails partway through.
pub(super) struct Records(pub Vec<Value>);

impl Drop for Records {
    fn drop(&mut self) {
        for item in &mut self.0 {
            if let Some(content) = item.get_mut("content") {
                for name in ["key", "text", "title", "preview_plain", "preview_html"] {
                    wipe(content, name);
                }
            }
        }
    }
}

pub(super) fn read_items(
    backup: &mut Value,
    password: &str,
    warnings: &mut BTreeSet<&'static str>,
) -> Result<Records> {
    ensure!(backup.is_object(), "import_invalid");
    ensure!(
        backup["version"].is_null()
            || matches!(
                backup["version"].as_str(),
                Some("001" | "002" | "003" | "004")
            ),
        "import_unsupported_version"
    );
    let params = backup
        .get("keyParams")
        .filter(|p| !p.is_null())
        .or_else(|| backup.get("auth_params"))
        .filter(|p| !p.is_null());
    let root = params.map(|p| master(p, password)).transpose()?;
    let items = backup["items"].as_array_mut().context("import_invalid")?;
    let mut seen = HashSet::new();
    let mut keys = HashMap::new();
    let mut supported = Records(Vec::new());
    for mut item in items.drain(..) {
        if item["deleted"] == true {
            continue;
        }
        let id = field(&item, "uuid")?;
        ensure!(
            id.len() <= 128 && seen.insert(id.to_owned()),
            "import_invalid"
        );
        let kind = field(&item, "content_type")?;
        if !item["key_system_identifier"].is_null() || !item["shared_vault_uuid"].is_null() {
            warnings.insert("import_unsupported_item");
            continue;
        }
        if matches!(kind, "SN|ItemsKey" | "ItemsKey") {
            let id = id.to_owned();
            if let Some(master) = &root {
                item["content"] = decrypt(&item, master)?;
            }
            keys.insert(id, take_items_key(&mut item["content"])?);
        } else if matches!(kind, "Note" | "Tag") || is_file(kind) {
            supported.0.push(item);
        } else {
            warnings.insert("import_unsupported_item");
        }
    }
    for item in &mut supported.0 {
        if item["content"].is_string() {
            let id = field(item, "items_key_id")?;
            let Some(wrapping) = keys.get(id) else {
                bail!("import_unsupported_version")
            };
            item["content"] = decrypt(item, wrapping)?;
        } else {
            ensure!(
                root.is_none() && item["content"].is_object(),
                "import_invalid"
            );
        }
    }
    Ok(supported)
}

// Standalone attachment metadata includes a wrapped items key. Cache only one
// master for this import, independent of the number of attachments.
pub(super) fn file_content(
    metadata: &Value,
    password: &str,
    root: &mut Option<Secret>,
) -> Result<Value> {
    let file = &metadata["file"];
    let item = &metadata["itemsKey"];
    ensure!(
        metadata["version"] == "1.0.0" && is_file(field(file, "content_type")?),
        "import_attachment_invalid"
    );
    ensure!(
        field(file, "items_key_id")? == field(item, "uuid")?,
        "import_attachment_invalid"
    );
    if root.is_none() {
        let ad = field(item, "enc_item_key")?
            .split(':')
            .nth(3)
            .context("import_attachment_invalid")?;
        *root = Some(master(&parse_ad(ad)?["kp"], password)?);
    }
    let mut unlocked = decrypt(item, root.as_ref().context("import_attachment_invalid")?)?;
    let wrapping = take_items_key(&mut unlocked)?;
    decrypt(file, &wrapping)
}

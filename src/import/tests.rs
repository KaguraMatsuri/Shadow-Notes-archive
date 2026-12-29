use super::*;
use base64::{Engine, engine::general_purpose::STANDARD};
use serde_json::json;
use std::{fs, io::Write};
use tempfile::tempdir;
use zip::{ZipWriter, write::SimpleFileOptions};

const NOTE: &str = "4d63477a-53df-42f6-a70c-c6eed89fb190";
const FILE: &str = "ae20e8f8-3bf8-45db-9a5c-5e82aabd279c";

fn note(content: Value) -> Value {
    json!({"content_type":"Note","uuid":NOTE,"content":content,"created_at":"2024-01-01T12:00:00Z"})
}

fn backup(items: Vec<Value>) -> Value {
    json!({"version":"004","items":items})
}

#[test]
fn zip_rejects_ambiguous_root_manifests() -> Result<()> {
    let dir = tempdir()?;
    let path = dir.path().join("notes.zip");
    let mut archive = ZipWriter::new(File::create(&path)?);
    for name in ["export.json", "原始导出.txt"] {
        archive.start_file(name, SimpleFileOptions::default())?;
        serde_json::to_writer(&mut archive, &backup(vec![]))?;
    }
    archive.finish()?;
    assert_eq!(manifest(&path).unwrap_err().to_string(), "import_invalid");
    Ok(())
}

#[test]
fn zip_uses_only_the_localized_root_manifest() -> Result<()> {
    let root = tempdir()?;
    let path = root.path().join("notes.zip");
    let mut zip = ZipWriter::new(File::create(&path)?);
    zip.start_file("Items/Note/duplicate.txt", SimpleFileOptions::default())?;
    zip.write_all(b"duplicate")?;
    zip.start_file("原始导出.txt", SimpleFileOptions::default())?;
    serde_json::to_writer(
        &mut zip,
        &backup(vec![
            note(
                json!({"title":"日記","text":"Hej","pinned":true,"protected":true,"archived":true}),
            ),
            json!({"uuid":"tag","content_type":"Tag","content":{"title":"仕事","references":[{"uuid":NOTE,"content_type":"Note"}]}}),
            json!({"deleted":true,"content_type":"Note","uuid":"deleted"}),
        ]),
    )?;
    zip.finish()?;
    let result = preview(&path, "", None)?;
    assert!(result.warnings.is_empty());
    assert_eq!(result.notes.len(), 1);
    let n = &result.notes[0];
    assert_eq!(n.id, NOTE);
    assert_eq!(n.title, "日記");
    assert_eq!(n.format, "plain");
    assert_eq!(n.body, "Hej");
    assert_eq!(n.tags, ["仕事"]);
    assert_eq!(n.created_at.as_deref(), Some("2024-01-01T12:00:00Z"));
    assert!(n.archived && n.pinned && n.protected && !n.trashed);
    Ok(())
}

#[test]
fn super_markdown_preserves_the_complete_original_and_reports_gaps() -> Result<()> {
    let root = tempdir()?;
    let path = root.path().join("notes.json");
    let source = json!({"root":{"type":"root","children":[
        {"type":"heading","tag":"h3","children":[{"type":"text","text":"見出し"}]},
        {"type":"paragraph","children":[{"type":"text","text":"text","format":1}]},
        {"type":"snfile","fileUuid":FILE},
        {"type":"unknown","text":"future"}
    ]}})
    .to_string();
    let data = backup(vec![note(
        json!({"title":"test","noteType":"super","text":source}),
    )]);
    fs::write(&path, data.to_string())?;
    let result = preview(&path, "", None)?;
    let n = &result.notes[0];
    assert!(n.body.starts_with("### 見出し\n\n**text**"));
    assert!(n.body.contains(FILE));
    assert_eq!(crate::references(&n.body).next().unwrap().1, FILE);
    assert_eq!(n.format, "markdown");
    assert_eq!(n.original.as_deref(), Some(source.as_str()));
    assert_eq!(
        result.warnings,
        ["import_missing_attachment", "import_unsupported_node"]
    );
    assert_eq!(fs::read_to_string(path)?, data.to_string());
    Ok(())
}

// Independently produced by libsodium (PyNaCl) following Standard Notes V004Algorithm.
// All keys and plaintexts below are disposable test data.
const ENCRYPTED: &str = r#"{
  "version": "004",
  "keyParams": {
    "identifier": "test@example.invalid",
    "pw_nonce": "abababababababababababababababababababababababababababababababab",
    "version": "004"
  },
  "items": [
    {
      "uuid": "5f11258f-2fcc-4aa0-9678-78fb897f0e6b",
      "content_type": "SN|ItemsKey",
      "content": "004:010101010101010101010101010101010101010101010101:B/wrZWRsfiVU4r1cyhyHSUS74VoSmrpHsZ7YizaBu+CHSgWhqtz4CR0PNhjnoI+RKoPqRixN21pUodxxNORzN2KWrYtrwUWgI1pdXiiH5PTAC3HLsTlBzR/nf1z2F8s=:eyJrcCI6eyJpZGVudGlmaWVyIjoidGVzdEBleGFtcGxlLmludmFsaWQiLCJwd19ub25jZSI6ImFiYWJhYmFiYWJhYmFiYWJhYmFiYWJhYmFiYWJhYmFiYWJhYmFiYWJhYmFiYWJhYmFiYWJhYmFiYWJhYmFiYWIiLCJ2ZXJzaW9uIjoiMDA0In0sInUiOiI1ZjExMjU4Zi0yZmNjLTRhYTAtOTY3OC03OGZiODk3ZjBlNmIiLCJ2IjoiMDA0In0=:e30=",
      "enc_item_key": "004:020202020202020202020202020202020202020202020202:ij0dIy27r144sFW7jH0foE9wIb9sw6fL/ydK0RhOqUQD++giR22jUCEcKcH2Hn3T4Is0l7goYQuEJLLsO7pXVIAaBQbrDiOQhMXNey8h0NA=:eyJrcCI6eyJpZGVudGlmaWVyIjoidGVzdEBleGFtcGxlLmludmFsaWQiLCJwd19ub25jZSI6ImFiYWJhYmFiYWJhYmFiYWJhYmFiYWJhYmFiYWJhYmFiYWJhYmFiYWJhYmFiYWJhYmFiYWJhYmFiYWJhYmFiYWIiLCJ2ZXJzaW9uIjoiMDA0In0sInUiOiI1ZjExMjU4Zi0yZmNjLTRhYTAtOTY3OC03OGZiODk3ZjBlNmIiLCJ2IjoiMDA0In0=:e30="
    },
    {
      "uuid": "81e8fbbe-4125-4810-bda0-ab6cf6108297",
      "content_type": "Note",
      "content": "004:030303030303030303030303030303030303030303030303:mF8Fy/cIliOhCdTb10wgmJrlTpK41n+vGf3yrE0VGG2s3Md7H6bAYkvrKws9RRuelHSELmPLZWaFyMX1bKjabalURp/VINn2cnHFoA==:eyJ1IjoiODFlOGZiYmUtNDEyNS00ODEwLWJkYTAtYWI2Y2Y2MTA4Mjk3IiwidiI6IjAwNCJ9:e30=",
      "enc_item_key": "004:040404040404040404040404040404040404040404040404:DnCTApnjWk3ZhYiVCRqTRLu3QxAgUlILgH+EousViebrl4E0m6nHxAWJuLRasuc6T/CoUdiqaMueTSiKiQ5ZBCIFUpbMbymbRmcGr6DVr8g=:eyJ1IjoiODFlOGZiYmUtNDEyNS00ODEwLWJkYTAtYWI2Y2Y2MTA4Mjk3IiwidiI6IjAwNCJ9:e30=",
      "items_key_id": "5f11258f-2fcc-4aa0-9678-78fb897f0e6b"
    }
  ]
}"#;

#[test]
fn current_004_accepts_the_original_password_only() -> Result<()> {
    let root = tempdir()?;
    let path = root.path().join("notes.txt");
    fs::write(&path, ENCRYPTED)?;
    assert_eq!(
        preview(&path, "", None).err().unwrap().to_string(),
        "import_password_required"
    );
    assert_eq!(
        preview(&path, "wrong", None).err().unwrap().to_string(),
        "import_authentication_failed"
    );
    let result = preview(&path, "import-test", None)?;
    assert_eq!(result.notes.len(), 1);
    assert_eq!(result.notes[0].body, "é漢字");
    assert!(result.notes[0].protected);
    let mut tampered: Value = serde_json::from_str(ENCRYPTED)?;
    tampered["items"][1]["uuid"] = json!(NOTE);
    fs::write(&path, tampered.to_string())?;
    assert_eq!(
        preview(&path, "import-test", None)
            .err()
            .unwrap()
            .to_string(),
        "import_authentication_failed"
    );
    Ok(())
}

#[test]
fn file_stream_requires_its_real_identifier_and_complete_authenticated_chunks() -> Result<()> {
    let root = tempdir()?;
    let path = root.path().join("notes.txt");
    let file = json!({"uuid":FILE,"content_type":"File","content":{
        "key":"02".repeat(32), "encryptionHeader":"o68q0QaYk7F1eZ5hu19CeUl3bqAlpTh6", "remoteIdentifier":"remote",
        "encryptedChunkSizes":[20,22], "decryptedSize":8, "name":"demo.bin","mimeType":"application/octet-stream",
        "references":[{"content_type":"Note","uuid":NOTE}]
    }});
    let data = backup(vec![note(json!({"text":"linked"})), file]);
    fs::write(&path, data.to_string())?;
    let folder = root.path().join(FILE);
    fs::create_dir(&folder)?;
    let binary = folder.join("file.encrypted");
    let mut bytes = STANDARD.decode("nBK8D3aPn+2FXoYfTELDxAeW2d/N5sVf2y5ncCVWutz4qhUza1961COs")?;
    fs::write(&binary, &bytes)?;
    let result = preview(&path, "", Some(root.path()))?;
    let restored = &result.notes[0].attachments[0];
    assert_eq!(restored.id, FILE);
    assert_eq!(restored.bytes, b"abcdefgh");
    assert_eq!(restored.mime, "application/octet-stream");
    assert_eq!(restored.name, "demo.bin");
    bytes[1] ^= 1;
    fs::write(&binary, &bytes)?;
    assert!(preview(&path, "", Some(root.path())).is_err());
    fs::write(&binary, &bytes[..20])?;
    assert!(preview(&path, "", Some(root.path())).is_err());
    Ok(())
}

#[test]
fn links_resolve_once_in_every_manifest_order() -> Result<()> {
    let root = tempdir()?;
    let path = root.path().join("notes.json");
    let records = [
        note(json!({"text":"a","references":[{"content_type":"Tag","uuid":"tag"}]})),
        json!({"content_type":"Tag","uuid":"tag","content":{
            "title":"x","references":[{"content_type":"Note","uuid":NOTE}]
        }}),
        json!({"content_type":"File","uuid":FILE,"content":{
            "references":[{"content_type":"Note","uuid":NOTE}]
        }}),
    ];
    for order in [
        [0, 1, 2],
        [0, 2, 1],
        [1, 0, 2],
        [1, 2, 0],
        [2, 0, 1],
        [2, 1, 0],
    ] {
        let items = order
            .into_iter()
            .map(|i: usize| records[i].clone())
            .collect();
        fs::write(&path, backup(items).to_string())?;
        let result = preview(&path, "", None)?;
        assert_eq!(result.notes.len(), 1);
        assert_eq!(result.notes[0].tags, ["x"]);
        assert_eq!(result.warnings, ["import_missing_attachment"]);
    }
    Ok(())
}

#[test]
fn tag_paths_follow_parents_and_reject_cycles() -> Result<()> {
    let root = tempdir()?;
    let path = root.path().join("backup.json");
    let mut data = backup(vec![
        note(json!({"text":"tagged"})),
        json!({"content_type":"Tag","uuid":"child","content":{"title":"a","references":[
            {"content_type":"Tag","uuid":"parent","reference_type":"TagToParentTag"},
            {"content_type":"Note","uuid":NOTE}
        ]}}),
        json!({"content_type":"Tag","uuid":"parent","content":{"title":"b"}}),
    ]);
    fs::write(&path, data.to_string())?;
    assert_eq!(preview(&path, "", None)?.notes[0].tags, ["b/a"]);
    data["items"][2]["content"]["references"] = json!([
        {"content_type":"Tag","uuid":"child","reference_type":"TagToParentTag"}
    ]);
    fs::write(&path, data.to_string())?;
    assert!(preview(&path, "", None).is_err());
    data["version"] = json!("005");
    fs::write(&path, data.to_string())?;
    assert_eq!(
        preview(&path, "", None).err().unwrap().to_string(),
        "import_unsupported_version"
    );
    Ok(())
}

#[test]
fn recognizes_task_and_legacy_markdown_editor_formats() -> Result<()> {
    let root = tempdir()?;
    let path = root.path().join("notes.txt");
    for (content, expected) in [
        (json!({"noteType":"task","text":"[ ] next"}), "checklist"),
        (
            json!({"editorIdentifier":"org.standardnotes.simple-task-editor","text":"[ ] a"}),
            "checklist",
        ),
        (
            json!({"noteType":"markdown","text":"[x] finish"}),
            "markdown",
        ),
        (
            json!({"editorIdentifier":"org.standardnotes.fancy-markdown-editor","text":"# title"}),
            "markdown",
        ),
    ] {
        fs::write(&path, backup(vec![note(content.clone())]).to_string())?;
        let result = preview(&path, "", None)?;
        assert_eq!(result.notes[0].format, expected);
        assert_eq!(result.notes[0].body, content["text"]);
    }
    Ok(())
}

#[test]
fn standalone_attachment_pair_restores_a_reference_without_a_file_record() -> Result<()> {
    let root = tempdir()?;
    let path = root.path().join("input.json");
    fs::write(
        &path,
        backup(vec![note(json!({"text":"a","references":[
            {"uuid":FILE,"content_type":"File"}
        ]}))])
        .to_string(),
    )?;
    let backup: Value = serde_json::from_str(ENCRYPTED)?;
    let metadata = json!({
        "version":"1.0.0",
        "itemsKey":backup["items"][0],
        "file":{"uuid":"ae20e8f8-3bf8-45db-9a5c-5e82aabd279c","content_type":"File","content":"004:050505050505050505050505050505050505050505050505:CnSZaAfUqBIVkw9+viR7EX6tPOZUOZXKbBl82RCGZClfPTVGBl2o2A5bi2ZPK0PEOEGsQTrh3ZsHeRFURFL5EWlrhfcdrrte9dVGzvDqxHZJJIm7FqIlYiU6jB0EiJbK+wDSi51zGVdsxs7TftrHTKExcjPzSjNcoN4eMAF0CjygQyw39lm/swrr3slyW6ni+6fH0heMhf57Bf1Uv1sqOjKOInSLXxQqfCVTG54XHNWnIMXBAtMAVx/yHjlbdFc8Tv7QjxaNjtwHokd/qSN8yFcdWofcoD2fTpfDsnvy46fTe5GhXazU+BO8buceRIO/6zGg1T+oTxt8ebay0JQLOQfhM8obaxdeVvSzH3rN0x3pYwkC:eyJ1IjoiYWUyMGU4ZjgtM2JmOC00NWRiLTlhNWMtNWU4MmFhYmQyNzljIiwidiI6IjAwNCJ9:e30=","enc_item_key":"004:060606060606060606060606060606060606060606060606:HIK4rQRD3fXd5RDt9EDrG0AOBPJuaurw+U0aCQB1pSDj0FD2/1zMOM6nkUqCOVKQlVcgvrtBWx64toupVDPJuPu7IQ1a4TyB9PMvZ/gzUiY=:eyJ1IjoiYWUyMGU4ZjgtM2JmOC00NWRiLTlhNWMtNWU4MmFhYmQyNzljIiwidiI6IjAwNCJ9:e30=","items_key_id":"5f11258f-2fcc-4aa0-9678-78fb897f0e6b"}
    });
    let folder = root.path().join(FILE);
    fs::create_dir(&folder)?;
    fs::write(folder.join("metadata.sn.json"), metadata.to_string())?;
    fs::write(
        folder.join("file.encrypted"),
        STANDARD.decode("nBK8D3aPn+2FXoYfTELDxAeW2d/N5sVf2y5ncCVWutz4qhUza1961COs")?,
    )?;
    let result = preview(&path, "import-test", Some(root.path()))?;
    assert!(result.warnings.is_empty());
    assert_eq!(result.notes[0].attachments[0].bytes, b"abcdefgh");
    Ok(())
}

#[test]
fn invalid_metadata_cannot_request_files_outside_the_backup_root() -> Result<()> {
    let root = tempdir()?;
    let path = root.path().join("input.txt");
    fs::write(
        &path,
        backup(vec![note(
            json!({"text":"test","references":[{"uuid":"../file","content_type":"File"}]}),
        )])
        .to_string(),
    )?;
    assert_eq!(
        preview(&path, "", Some(root.path()))
            .err()
            .unwrap()
            .to_string(),
        "import_attachment_invalid"
    );
    fs::write(&path, b"{}")?;
    assert!(preview(&path, "", None).is_err());
    fs::write(&path, b"null")?;
    assert!(preview(&path, "", None).is_err());
    fs::write(
        &path,
        r#"{"items":[{"content_type":"Note","uuid":"1","content":{"text":"lost"}},{"uuid":"1","content_type":"Note","content":{"text":"other"}}]}"#,
    )?;
    assert!(preview(&path, "", None).is_err());
    Ok(())
}

#![cfg(all(target_os = "macos", feature = "desktop-tests"))]
use anyhow::Result;
use shadow_notes::{AttachmentTransfer, Note, PasteAt, PasteFile, Tier, ipc::Vault};
use std::{
    path::Path,
    time::{Duration, Instant},
};
use zeroize::Zeroizing;
fn open(dir: &Path) -> Result<Vault> {
    Vault::test_worker(
        Path::new(env!("CARGO_BIN_EXE_shadow-notes")),
        dir.to_owned(),
    )
}
#[test]
fn desktop_worker_roundtrip() -> Result<()> {
    let temp = tempfile::tempdir()?;
    let v = open(temp.path())?;
    assert!(!v.exists());
    v.create("fixture", Tier::Low)?;
    let mut note = Note::default();
    note.entry.title = "标题".into();
    note.body = "  \n正文 👋\t".into();
    note.remarks = "备注".into();
    let note = v.save_while(&note, &|| false)?;
    let id = &note.entry.id;
    let rows = v.list_for_display(true)?;
    assert_eq!(rows[0].created, note.entry.created);
    assert_eq!(rows[0].preview, "备注");
    let loaded = v.read_while(id, None, &|| false)?;
    assert_eq!(loaded.body, note.body);
    assert_eq!(loaded.remarks, note.remarks);
    assert!(v.read_while(id, None, &|| true).is_err());
    let mut draft = loaded.clone();
    draft.body.push('!');
    v.pause_editor(&draft, &("all", true))?;
    assert!(v.read(id, None).is_err());
    let (resumed, view) = v.resume_editor::<(String, bool)>("fixture")?;
    assert_eq!(view, ("all".into(), true));
    assert_eq!(resumed.body, draft.body);
    let note = v.read(id, None)?;
    let photo = vec![0, 1, 27, 255, 128];
    let note = v.paste_files_tracked(
        &note,
        PasteAt::End,
        vec![PasteFile::Image {
            extension: "png",
            bytes: Zeroizing::new(photo.clone()),
        }],
        &AttachmentTransfer::default(),
    )?;
    let file = &note.attachments[0];
    let media = v.open_media(id, &file.id, None)?;
    assert_eq!(*media.read(1..4)?, photo[1..4]);
    v.lock()?;
    assert!(media.read(0..1).is_err());
    assert!(v.read(id, None).is_err());
    v.cold_lock()?;
    assert!(!v.quick_available());
    assert!(v.unlock_desktop("fixture")?.is_none());
    assert!(media.read(0..1).is_err());
    assert_eq!(v.read(id, None)?.body, note.body);
    let dest = temp.path().join("export");
    v.export_attachment_tracked(id, &file.id, None, &dest, &AttachmentTransfer::default())?;
    assert_eq!(std::fs::read(dest)?, photo);
    v.test_terminate()?;
    let (tx, rx) = std::sync::mpsc::channel();
    v.watch(move || {
        let _ = tx.send(());
    })?;
    rx.recv_timeout(Duration::from_secs(5))?;
    assert!(v.read(id, None).is_err());
    let replacement = open(temp.path())?;
    assert!(!replacement.quick_available());
    assert!(!replacement.app_unlock_enabled());
    assert!(replacement.read(id, None).is_err());
    replacement.unlock_desktop("fixture")?;
    assert_eq!(replacement.read(id, None)?.body, note.body);
    Ok(())
}

#[test]
fn revoke_during_transfer() -> Result<()> {
    let temp = tempfile::tempdir()?;
    let v = open(temp.path())?;
    v.create("fixture", Tier::Low)?;
    let note = v.save(&Note::default())?;
    let id = &note.entry.id;
    let src = temp.path().join("large");
    std::fs::File::create(&src)?.set_len(256 * 1024 * 1024)?;
    let progress = AttachmentTransfer::default();
    std::thread::scope(|scope| -> Result<()> {
        let job = scope.spawn(|| v.add_attachment_tracked(id, &src, None, Tier::Low, &progress));
        let deadline = Instant::now() + Duration::from_secs(10);
        while progress.progress().0 == 0 && !job.is_finished() && Instant::now() < deadline {
            std::thread::sleep(Duration::from_millis(1));
        }
        assert!(progress.progress().0 > 0 && !job.is_finished());
        let start = Instant::now();
        v.interrupt_transfer(true)?;
        let elapsed = start.elapsed();
        eprintln!("lock {elapsed:?}, progress {:?}", progress.progress());
        assert!(elapsed < Duration::from_secs(2));
        assert!(job.join().unwrap().is_err());
        Ok(())
    })?;
    assert!(v.read(id, None).is_err());
    v.unlock_desktop("fixture")?;
    assert!(v.read(id, None)?.attachments.is_empty());
    Ok(())
}

#[test]
fn stale_permits_and_cancellation() -> Result<()> {
    let temp = tempfile::tempdir()?;
    let v = open(temp.path())?;
    v.create("fixture", Tier::Low)?;
    let note = v.save(&Note::default())?;
    let id = &note.entry.id;
    v.protect(id, None, None, Some("secret"), Tier::Low)?;
    let permit = v.prepare_copy(id, "secret")?;
    v.cold_lock()?;
    v.unlock_desktop("fixture")?;
    assert!(
        v.duplicate_with_permit(id, "new-secret", Tier::Low, Some(permit))
            .is_err()
    );
    let note = v.read(id, Some("secret"))?;
    let task = AttachmentTransfer::default();
    assert!(task.cancel());
    assert!(
        v.paste_files_tracked(
            &note,
            PasteAt::End,
            vec![PasteFile::Image {
                extension: "jpg",
                bytes: Zeroizing::new(vec![1, 2, 3])
            }],
            &task
        )
        .is_err()
    );
    assert!(v.read(id, Some("secret"))?.attachments.is_empty());
    let (setup, key) = v.generate_setup()?;
    setup.verify(&key)?;
    v.cold_lock()?;
    assert!(setup.verify(&key).is_err());
    Ok(())
}

#[test]
fn full_text_save_and_load() -> Result<()> {
    let temp = tempfile::tempdir()?;
    let v = open(temp.path())?;
    v.create("fixture", Tier::Low)?;
    let mut note = Note {
        body: "笔记\n".repeat(150000),
        ..Default::default()
    };
    let size = note.body.len();
    let mut samples = vec![];
    for _ in 0..7 {
        let start = Instant::now();
        note = v.save_while(&note, &|| false)?;
        let saved = start.elapsed();
        let start = Instant::now();
        let loaded = v.read_while(&note.entry.id, None, &|| false)?;
        samples.push((saved, start.elapsed()));
        assert_eq!(loaded.body, note.body);
    }
    samples.sort();
    eprintln!(
        "{size} bytes, median save {:?}, paired read {:?}",
        samples[3].0, samples[3].1
    );
    Ok(())
}

#[test]
fn preview_folder_search_and_trash() -> Result<()> {
    use shadow_notes::{NoteAction, TagChange};
    let temp = tempfile::tempdir()?;
    let v = open(temp.path())?;
    v.create("fixture", Tier::Low)?;
    let path = temp.path().join("fixture.json");
    let fixture = serde_json::json!({"version":"004","items":[{
        "content_type":"Note","uuid":"4d63477a-53df-42f6-a70c-c6eed89fb190",
        "content":{"title":"sample","text":"testing search"},"created_at":"2024-01-01T12:00:00Z"
    }]});
    std::fs::write(&path, serde_json::to_vec(&fixture)?)?;
    let preview = v.preview_import(&path, "", None)?;
    assert_eq!(preview.notes[0].title, "sample");
    assert_eq!(v.import_notes(&preview, None, Tier::Low)?, 1);
    let id = v.list_for_display(true)?[0].id.clone();
    v.change_folder(TagChange::Create {
        parent: None,
        name: "private".into(),
    })?;
    let folder = v.folders()?[0].id.clone();
    let batch = std::collections::BTreeSet::from([id.clone()]);
    v.change_notes(&batch, &NoteAction::Folder(Some(folder.clone())))?;
    v.protect_folder(&folder, None, Some("secret"), Tier::Low)?;
    assert!(v.list_for_display(true)?.is_empty());
    v.unlock_folder(&folder, "secret")?;
    let scope = std::collections::HashSet::from([id.clone()]);
    assert_eq!(
        v.search_ids_while("testing search", &scope, &|| false)?,
        scope
    );
    v.change_notes(&batch, &NoteAction::Trash(true))?;
    let plan = v.prepare_empty_trash()?;
    assert_eq!(plan.count(), 1);
    assert_eq!(v.empty_trash(plan)?, 1);
    assert!(v.list_for_display(true)?.is_empty());
    Ok(())
}

#[test]
fn old_plan_cannot_select_a_new_workers_first_lease() -> Result<()> {
    let temp = tempfile::tempdir()?;
    let v = open(temp.path())?;
    v.create("fixture", Tier::Low)?;
    let id = v.save(&Note::default())?.entry.id;
    v.change_notes(&[id].into(), &shadow_notes::NoteAction::Trash(true))?;
    let old = v.prepare_empty_trash()?;
    v.test_terminate()?;
    let (tx, rx) = std::sync::mpsc::channel();
    v.watch(move || {
        let _ = tx.send(());
    })?;
    rx.recv_timeout(Duration::from_secs(5))?;
    let next = open(temp.path())?;
    next.unlock_desktop("fixture")?;
    let current = next.prepare_empty_trash()?;
    assert!(next.empty_trash(old).is_err());
    assert_eq!(next.list_for_display(false)?.len(), 1);
    assert_eq!(next.empty_trash(current)?, 1);
    Ok(())
}

#[test]
fn editor_ack_keeps_local_text_and_matches_published_rows() -> Result<()> {
    let temp = tempfile::tempdir()?;
    let v = open(temp.path())?;
    v.create("fixture", Tier::Low)?;
    let mut note = v.save(&Note::default())?;
    for text in ["a\0\n📝", "文字\r\n", "", "тест"] {
        note.body = text.repeat(5000);
        note.remarks = if text.is_empty() {
            "备注".into()
        } else {
            String::new()
        };
        let ptr = note.body.as_ptr();
        v.save_editor(&mut note, &|| false)?;
        assert_eq!(note.body.as_ptr(), ptr);
        let loaded = v.read(&note.entry.id, None)?;
        assert_eq!(loaded.body, note.body);
        assert_eq!(loaded.remarks, note.remarks);
        for preview in [true, false] {
            assert!(note.display_entry(preview) == v.list_for_display(preview)?[0]);
        }
    }
    let old = note.body.clone();
    note.body.push('!');
    assert!(v.save_editor(&mut note, &|| true).is_err());
    assert_eq!(v.read(&note.entry.id, None)?.body, old);
    Ok(())
}

#[test]
fn bound_rotation_prompt_cancel_retry_and_recovery() -> Result<()> {
    use shadow_notes::{DeviceSecurity, Rotation, SystemItem, UpgradePassword};
    if !DeviceSecurity::current().supports_bound() {
        eprintln!("Device-bound worker unavailable");
        return Ok(());
    }
    let tmp = tempfile::tempdir()?;
    let v = open(tmp.path())?;
    let (mut setup, key) = v.generate_setup()?;
    setup.create(&v, "fixture", Tier::Low, &key)?;
    let mut note = Note {
        body: "rotated through worker".into(),
        ..Default::default()
    };
    note.entry.title = "private entry".into();
    let id = v.save_while(&note, &|| false)?.entry.id;
    v.rotate(
        &Rotation::new(
            Some(SystemItem::Note(id.clone())),
            None,
            Some("secret"),
            Tier::Low,
        ),
        None,
        |_| anyhow::bail!("unexpected"),
    )?;
    let edit = Rotation::new(None, Some("fixture"), Some("changed"), Tier::Low);
    let head = v.storage_path().join("current");
    let original = std::fs::read(&head)?;
    assert!(
        v.rotate(&edit, None, |_| anyhow::bail!("cancelled"))
            .is_err()
    );
    assert_eq!(std::fs::read(&head)?, original);
    let ask = |request: UpgradePassword<'_>| {
        assert!(matches!(request, UpgradePassword::Note("private entry")));
        Ok(Zeroizing::new("secret".to_owned()))
    };
    v.rotate(&edit, None, ask)?;
    assert_ne!(std::fs::read(&head)?, original);
    assert_eq!(v.read(&id, Some("secret"))?.body, note.body);
    let (mut replacement, next) = v.generate_setup()?;
    v.rotate(
        &Rotation::new(None, Some("changed"), None, Tier::Low),
        Some((&mut replacement, &next)),
        ask,
    )?;
    assert!(v.read(&id, None).is_err());
    assert_eq!(v.read(&id, Some("secret"))?.body, note.body);
    v.cold_lock()?;
    Ok(())
}

//! GPUI's test platform only. The vault and the language setting stay isolated
//! from the user's files and no system authentication dialog is requested.
use super::{Desktop, Page, init_ui};
use gpui_kit::{AppContext, TestAppContext, base::Root, px, size, test::TestWindowExt};
use shadow_notes::{Tier, Vault, i18n};
use std::{sync::Arc, time::Duration};

#[gpui_kit::test]
fn unlock_edit_search_and_lock(cx: &mut TestAppContext) {
    const BODY: &str = "中文 日本語 한글 Україна";
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("vault");
    Vault::open(&path)
        .unwrap()
        .create("fixture", Tier::Low)
        .unwrap();
    let vault = Arc::new(Vault::open(&path).unwrap());
    i18n::set_language("en_US");
    cx.update(init_ui);
    let mut desktop = None;
    let handle = cx.open_window(size(px(1180.), px(780.)), |window, cx| {
        let view = cx.new(|cx| Desktop::new(vault.clone(), "en_US".into(), window, cx));
        desktop = Some(view.clone());
        Root::new(view, window, cx)
    });
    let desktop = desktop.unwrap();
    cx.update_window(handle.into(), |_, window, cx| {
        assert!(window.try_find("new_note").is_none());
        let password = desktop.read(cx).fields.password.entity_id();
        window.click(("input", password), cx);
        window.input("fixture", cx);
        window.click("unlock", cx);
    })
    .unwrap();
    cx.run_until_parked();

    let id = cx
        .update_window(handle.into(), |_, window, cx| {
            window.render_frame(cx);
            assert!(matches!(desktop.read(cx).page, Page::Library));
            window.click("new_note", cx);
            let draft = desktop.read(cx).draft.as_ref().unwrap();
            let id = draft.note.entry.id.clone();
            let body = draft.body.entity_id();
            window.click(("input", body), cx);
            window.input(BODY, cx);
            id
        })
        .unwrap();
    cx.run_until_parked();
    let snapshot = cx
        .update_window(handle.into(), |_, _, cx| {
            let draft = desktop.read(cx).draft.as_ref().unwrap();
            let sealed = draft.snapshot.as_ref().unwrap();
            let mut note = zeroize::Zeroizing::new(shadow_notes::Note::default());
            sealed.restore(&mut note, &|| false).unwrap();
            assert_eq!(note.body, BODY);
            Arc::downgrade(sealed)
        })
        .unwrap();
    assert!(vault.read(&id, None).unwrap().body.is_empty());
    cx.executor().advance_clock(Duration::from_millis(705));
    cx.run_until_parked();
    assert_eq!(vault.read(&id, None).unwrap().body, BODY);
    // Saving keeps the current encrypted snapshot until another edit or lock.
    assert!(snapshot.upgrade().is_some());

    cx.update_window(handle.into(), |_, window, cx| {
        // Apply the same live language update as the picker without persisting a preference.
        desktop.update(cx, |this, cx| this.apply_language("ja_JP", window, cx));
        window.render_frame(cx);
        assert_eq!(
            window.find("new_note").label(),
            Some(i18n::tr("new_note").as_str())
        );
        window.click("pin", cx);
        let search = desktop.read(cx).search.entity_id();
        window.click(("input", search), cx);
        window.input("한글", cx);
    })
    .unwrap();
    cx.run_until_parked();
    cx.update_window(handle.into(), |_, window, cx| {
        let view = desktop.read(cx);
        assert_eq!(view.visible.len(), 1);
        assert_eq!(view.search.read(cx).value(), "한글");
        let title = view.draft.as_ref().unwrap().title.entity_id();
        window.click(("input", title), cx);
        window.input("Draft", cx);
    })
    .unwrap();
    cx.run_until_parked();
    assert!(vault.read(&id, None).unwrap().entry.title.is_empty());

    assert!(snapshot.upgrade().is_none());
    let latest = cx
        .update_window(handle.into(), |_, _, cx| {
            Arc::downgrade(
                desktop
                    .read(cx)
                    .draft
                    .as_ref()
                    .unwrap()
                    .snapshot
                    .as_ref()
                    .unwrap(),
            )
        })
        .unwrap();
    // Lock before the debounce deadline. The title must be durable on disk.
    cx.update_window(handle.into(), |_, window, cx| {
        window.click("lock", cx);
        let view = desktop.read(cx);
        assert!(matches!(view.page, Page::Auth));
        assert!(view.entries.is_empty() && view.visible.is_empty() && view.draft.is_none());
        assert!(view.search.read(cx).value().is_empty());
        assert!(window.try_find("new_note").is_none());
        assert!(window.find("unlock").visible());
    })
    .unwrap();
    assert!(latest.upgrade().is_none());
    assert!(vault.list().is_err());
    vault.unlock("fixture").unwrap();
    let note = vault.read(&id, None).unwrap();
    assert!(note.entry.pinned);
    assert_eq!(note.entry.title, "Draft");
    assert_eq!(note.body, BODY);
    vault.lock().unwrap();
}

#[gpui_kit::test]
fn app_password_does_not_open_a_protected_note(cx: &mut TestAppContext) {
    let dir = tempfile::tempdir().unwrap();
    let vault = Arc::new(Vault::open(dir.path()).unwrap());
    vault.create("app fixture", Tier::Low).unwrap();
    let mut note = shadow_notes::Note::default();
    note.entry.title = "Protected".into();
    note.body = "Separate fixture body".into();
    let id = vault.save(&note).unwrap().entry.id;
    vault.lock().unwrap();
    cx.update(init_ui);
    let mut desktop = None;
    let handle = cx.open_window(size(px(1180.), px(780.)), |window, cx| {
        let view = cx.new(|cx| Desktop::new(vault.clone(), "auto".into(), window, cx));
        desktop = Some(view.clone());
        Root::new(view, window, cx)
    });
    let desktop = desktop.unwrap();
    let login = |cx: &mut TestAppContext, pass: &str| {
        cx.update_window(handle.into(), |_, window, cx| {
            window.render_frame(cx);
            let field = desktop.read(cx).fields.password.entity_id();
            window.click(("input", field), cx);
            window.input(pass, cx);
            window.click("unlock", cx);
        })
        .unwrap();
        cx.run_until_parked();
    };
    login(cx, "app fixture");
    cx.update_window(handle.into(), |_, window, cx| {
        window.render_frame(cx);
        // Virtual list rows are divs without GPUI Kit component snapshots.
        // Invoke the same row handler on the actual visible note.
        let view = desktop.read(cx);
        assert_eq!(view.entries[view.visible[0]].id, id);
        desktop.update(cx, |view, cx| view.select_note(&id, window, cx));
    })
    .unwrap();
    cx.run_until_parked();
    cx.update_window(handle.into(), |_, window, cx| {
        window.render_frame(cx);
        window.click("note_password", cx);
        assert!(matches!(desktop.read(cx).page, Page::NotePassword));
        let pass = desktop.read(cx).fields.password.entity_id();
        let confirm = desktop.read(cx).fields.confirm.entity_id();
        for field in [pass, confirm] {
            window.click(("input", field), cx);
            window.input("note fixture", cx);
        }
        window.click("set_password", cx);
    })
    .unwrap();
    cx.run_until_parked();
    cx.update_window(handle.into(), |_, window, cx| {
        window.render_frame(cx);
        assert!(
            desktop
                .read(cx)
                .draft
                .as_ref()
                .unwrap()
                .note
                .entry
                .protected
        );
        window.click("lock", cx);
    })
    .unwrap();
    login(cx, "app fixture");
    assert!(vault.search("Separate fixture body").unwrap().is_empty());
    cx.update_window(handle.into(), |_, window, cx| {
        window.render_frame(cx);
        let view = desktop.read(cx);
        assert_eq!(view.entries[view.visible[0]].id, id);
        desktop.update(cx, |view, cx| view.select_note(&id, window, cx));
        assert!(matches!(desktop.read(cx).page, Page::UnlockNote(_)));
    })
    .unwrap();
    login(cx, "app fixture");
    cx.update_window(handle.into(), |_, window, cx| {
        let view = desktop.read(cx);
        assert!(matches!(view.page, Page::UnlockNote(_)));
        assert!(view.failure.is_some() && view.draft.is_none());
        let field = view.fields.password.clone();
        field.update(cx, |input, cx| input.set_value("", window, cx));
    })
    .unwrap();
    login(cx, "note fixture");
    cx.update_window(handle.into(), |_, _, cx| {
        let view = desktop.read(cx);
        assert!(matches!(view.page, Page::Library));
        assert_eq!(
            view.draft
                .as_ref()
                .unwrap()
                .body
                .read(cx)
                .text()
                .to_string(),
            note.body
        );
    })
    .unwrap();
}

#[gpui_kit::test]
fn empty_trash_includes_filtered_notes_and_can_be_cancelled(cx: &mut TestAppContext) {
    let dir = tempfile::tempdir().unwrap();
    let vault = Arc::new(Vault::open(dir.path()).unwrap());
    vault.create("fixture", Tier::Low).unwrap();
    let live = vault.save(&Default::default()).unwrap().entry.id;
    let plain = vault.save(&Default::default()).unwrap().entry.id;
    let locked = vault.save(&Default::default()).unwrap().entry.id;
    vault
        .protect(&locked, None, None, Some("separate"), Tier::Low)
        .unwrap();
    vault
        .change_notes(
            &[plain, locked.clone()].into_iter().collect(),
            &shadow_notes::NoteAction::Trash(true),
        )
        .unwrap();
    vault.lock().unwrap();
    vault.unlock("fixture").unwrap();
    cx.update(init_ui);
    let mut desktop = None;
    let handle = cx.open_window(size(px(1180.), px(780.)), |window, cx| {
        let view = cx.new(|cx| Desktop::new(vault.clone(), "auto".into(), window, cx));
        desktop = Some(view.clone());
        Root::new(view, window, cx)
    });
    let desktop = desktop.unwrap();
    cx.update_window(handle.into(), |_, window, cx| {
        desktop.update(cx, |v, cx| {
            v.unlocked = true;
            v.go(Page::Library, window, cx);
            v.refresh(cx);
        });
        window.render_frame(cx);
        assert!(window.try_find("empty_trash").is_none());
        let untagged = window.find(("folder", 4usize)).bounds();
        let archive = window.find(("folder", 2usize)).bounds();
        let trash = window.find(("folder", 3usize)).bounds();
        let settings = window.find("settings").bounds();
        assert!(untagged.bottom() <= archive.top());
        assert!(archive.bottom() <= trash.top());
        assert!(trash.bottom() <= settings.top());
        window.click(("folder", 2usize), cx);
        assert!(desktop.read(cx).folder == super::Folder::Archive);
        window.click(("folder", 3usize), cx);
        window.render_frame(cx);
        let field = desktop.read(cx).search.entity_id();
        window.click(("input", field), cx);
        window.input("hidden fixture", cx);
    })
    .unwrap();
    cx.run_until_parked();
    for attempt in 0..2 {
        cx.update_window(handle.into(), |_, window, cx| {
            window.render_frame(cx);
            assert!(desktop.read(cx).visible.is_empty());
            window.click("empty_trash", cx);
            window.render_frame(cx);
            assert!(matches!(desktop.read(cx).page, Page::EmptyTrash));
            assert_eq!(desktop.read(cx).trash_plan.as_ref().unwrap().count(), 2);
            window.click("delete_forever", cx);
            window.render_frame(cx);
            assert!(matches!(&desktop.read(cx).page, Page::UnlockTrash(id) if id == &locked));
            let field = desktop.read(cx).fields.password.entity_id();
            window.click(("input", field), cx);
            window.input(
                if attempt == 0 {
                    "incorrect"
                } else {
                    "separate"
                },
                cx,
            );
            window.click("unlock", cx);
        })
        .unwrap();
        cx.run_until_parked();
        if attempt == 0 {
            assert_eq!(vault.list().unwrap().len(), 3);
            cx.update_window(handle.into(), |_, window, cx| {
                window.render_frame(cx);
                assert!(desktop.read(cx).failure.is_some());
                window.click("back", cx);
                assert!(desktop.read(cx).trash_plan.is_none());
            })
            .unwrap();
            assert_eq!(vault.list().unwrap().len(), 3);
        }
    }
    assert_eq!(vault.list().unwrap().len(), 1);
    assert_eq!(vault.list().unwrap()[0].id, live);
    cx.update_window(handle.into(), |_, _, cx| {
        assert!(desktop.read(cx).page == Page::Library);
        assert!(desktop.read(cx).trash_plan.is_none());
    })
    .unwrap();
}

#[gpui_kit::test]
fn switching_and_lock_discard_pending_reads_and_preserve_the_latest_draft(cx: &mut TestAppContext) {
    let dir = tempfile::tempdir().unwrap();
    let v = Arc::new(Vault::open(dir.path().join("vault")).unwrap());
    v.create("session fixture", Tier::Low).unwrap();
    let first = v.save(&Default::default()).unwrap().entry.id;
    let second = v.save(&Default::default()).unwrap().entry.id;
    let path = dir.path().join("clip.mp4");
    let chunk = 1024 * 1024;
    let mut payload = vec![0x24; chunk + 5];
    payload[chunk..].fill(0x45);
    std::fs::write(&path, payload).unwrap();
    let file = v.add_attachment(&second, &path, None, Tier::Low).unwrap();
    v.lock().unwrap();
    cx.update(init_ui);
    let mut desktop = None;
    let handle = cx.open_window(size(px(1180.), px(780.)), |window, cx| {
        let view = cx.new(|cx| Desktop::new(v.clone(), "en_US".into(), window, cx));
        desktop = Some(view.clone());
        Root::new(view, window, cx)
    });
    let desktop = desktop.unwrap();
    cx.update_window(handle.into(), |_, window, cx| {
        window.render_frame(cx);
        let password = desktop.read(cx).fields.password.entity_id();
        window.click(("input", password), cx);
        window.input("session fixture", cx);
        window.click("unlock", cx);
    })
    .unwrap();
    cx.run_until_parked();
    let executor = cx.executor();
    let read = cx
        .foreground_executor()
        .block_test(v.attachment_range_async(&executor, &second, &file.id, None, 1048574..1048578))
        .unwrap();
    assert_eq!(read.as_slice(), [0x24, 0x24, 0x45, 0x45]);
    assert!(!v.cached(&second));
    cx.update_window(handle.into(), |_, window, cx| {
        desktop.update(cx, |view, cx| {
            view.select_note(&first, window, cx);
            view.select_note(&second, window, cx);
        });
    })
    .unwrap();
    cx.run_until_parked();
    cx.update_window(handle.into(), |_, window, cx| {
        window.render_frame(cx);
        let draft = desktop.read(cx).draft.as_ref().unwrap();
        assert_eq!(draft.note.entry.id, second);
        let body = draft.body.entity_id();
        window.click(("input", body), cx);
        window.input("saved alongside video", cx);
    })
    .unwrap();
    cx.run_until_parked();
    cx.executor().advance_clock(Duration::from_millis(710));
    cx.run_until_parked();
    assert_eq!(v.read(&second, None).unwrap().body, "saved alongside video");
    cx.update_window(handle.into(), |_, window, cx| {
        desktop.update(cx, |view, cx| {
            view.select_note(&first, window, cx);
            view.lock(window, cx);
        });
    })
    .unwrap();
    cx.run_until_parked();
    cx.update_window(handle.into(), |_, _, cx| {
        let view = desktop.read(cx);
        assert!(view.draft.is_none() && view.entries.is_empty() && view.page == Page::Auth);
    })
    .unwrap();
    assert!(v.attachment_range(&second, &file.id, None, 0..1).is_err());
    v.unlock("session fixture").unwrap();
    assert_eq!(
        v.attachment_range(&second, &file.id, None, 1048576..1048577)
            .unwrap()
            .as_slice(),
        [0x45]
    );
}

#[gpui_kit::test]
fn duplicate_with_password_and_manage_tags(cx: &mut TestAppContext) {
    let tmp = tempfile::tempdir().unwrap();
    let v = Arc::new(Vault::open(tmp.path()).unwrap());
    v.create("session", Tier::Low).unwrap();
    let n = v.save(&Default::default()).unwrap();
    v.protect(&n.entry.id, None, None, Some("original"), Tier::Low)
        .unwrap();
    v.lock().unwrap();
    cx.update(init_ui);
    let mut desktop = None;
    let handle = cx.open_window(size(px(1180.), px(780.)), |window, cx| {
        let view = cx.new(|cx| Desktop::new(v.clone(), "en_US".into(), window, cx));
        desktop = Some(view.clone());
        Root::new(view, window, cx)
    });
    let desktop = desktop.unwrap();
    for (i, secret) in ["session", "original"].iter().enumerate() {
        cx.update_window(handle.into(), |_, window, cx| {
            if i == 1 {
                desktop.update(cx, |view, cx| {
                    view.go(Page::UnlockCopy(n.entry.id.clone()), window, cx)
                });
            }
            window.render_frame(cx);
            let field = desktop.read(cx).fields.password.entity_id();
            window.click(("input", field), cx);
            window.input(secret, cx);
            window.click("unlock", cx);
        })
        .unwrap();
        cx.run_until_parked();
    }
    cx.update_window(handle.into(), |_, window, cx| {
        window.render_frame(cx);
        let d = desktop.read(cx);
        assert!(matches!(d.page, Page::Duplicate(_)));
        assert!(d.fields.password.read(cx).value().is_empty());
        let pw = d.fields.password.entity_id();
        let confirm = d.fields.confirm.entity_id();
        window.click(("input", pw), cx);
        window.input("copy-pass", cx);
        window.click("duplicate", cx);
        assert!(desktop.read(cx).failure.is_some());
        assert_eq!(v.list().unwrap().len(), 1);
        window.click(("input", confirm), cx);
        window.input("copy-pass", cx);
        window.click("duplicate", cx);
    })
    .unwrap();
    cx.run_until_parked();
    cx.update_window(handle.into(), |_, window, cx| {
        window.render_frame(cx);
        let d = desktop.read(cx);
        assert!(d.page == Page::Library);
        assert_ne!(d.draft.as_ref().unwrap().note.entry.id, n.entry.id);
        window.click("new_tag", cx);
        window.render_frame(cx);
        let name = desktop.read(cx).fields.name.entity_id();
        window.click(("input", name), cx);
        window.input("parent", cx);
        window.click("save", cx);
    })
    .unwrap();
    cx.run_until_parked();
    cx.update_window(handle.into(), |_, window, cx| {
        let parent = desktop.read(cx).tree[0].id.clone();
        desktop.update(cx, |view, cx| {
            view.go(Page::CreateTag(Some(parent)), window, cx)
        });
        window.render_frame(cx);
        let name = desktop.read(cx).fields.name.entity_id();
        window.click(("input", name), cx);
        window.input("child", cx);
        window.click("save", cx);
    })
    .unwrap();
    cx.run_until_parked();
    assert_eq!(v.tags().unwrap()[1].path, "parent/child");
}

#[gpui_kit::test]
fn appearance_and_palette(cx: &mut TestAppContext) {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("vault");
    Vault::open(&path)
        .unwrap()
        .create("fixture", Tier::Low)
        .unwrap();
    let vault = Arc::new(Vault::open(&path).unwrap());
    std::fs::write(path.join("list-preferences"), br#"{"reverse":true}"#).unwrap();
    i18n::set_language("en_US");
    cx.update(init_ui);
    let mut desktop = None;
    let handle = cx.open_window(size(px(1180.), px(780.)), |window, cx| {
        let view = cx.new(|cx| Desktop::new(vault.clone(), "en_US".into(), window, cx));
        desktop = Some(view.clone());
        Root::new(view, window, cx)
    });
    let desktop = desktop.unwrap();
    cx.update_window(handle.into(), |_, window, cx| {
        assert!(window.try_find("new_note").is_none());
        let password = desktop.read(cx).fields.password.entity_id();
        window.click(("input", password), cx);
        window.input("fixture", cx);
        window.click("unlock", cx);
    })
    .unwrap();
    cx.run_until_parked();

    cx.update_window(handle.into(), |_, window, cx| {
        window.render_frame(cx);
        cx.set_reduce_motion(false);
        window.click("display", cx);
        window.render_frame(cx);
        for key in ["down", "enter"] {
            window.dispatch_keystroke(gpui_kit::Keystroke::parse(key).unwrap(), cx);
            window.render_frame(cx);
        }
        assert!(!vault.list_preferences().reverse);
    })
    .unwrap();
    cx.executor().advance_clock(Duration::from_millis(160));
    cx.update_window(handle.into(), |_, window, cx| {
        window.render_frame(cx);
        window.click("display", cx);
        window.render_frame(cx);
        for key in ["down", "enter"] {
            window.dispatch_keystroke(gpui_kit::Keystroke::parse(key).unwrap(), cx);
            window.render_frame(cx);
        }
        assert!(vault.list_preferences().reverse);
    })
    .unwrap();
    cx.executor().advance_clock(Duration::from_millis(160));
    cx.update_window(handle.into(), |_, window, cx| {
        window.render_frame(cx);
        for (key, page) in [
            ("cmd-/", Page::Shortcuts),
            ("cmd-/", Page::Library),
            ("cmd-shift-;", Page::Library),
        ] {
            window.dispatch_keystroke(gpui_kit::Keystroke::parse(key).unwrap(), cx);
            window.render_frame(cx);
            assert!(desktop.read(cx).page == page);
        }
        assert!(desktop.read(cx).palette.is_some());
        window.render_frame(cx);
        window.input(&i18n::tr("settings"), cx);
    })
    .unwrap();
    cx.run_until_parked();
    cx.update_window(handle.into(), |_, window, cx| {
        window.render_frame(cx);
        let state = desktop.read(cx).palette.as_ref().unwrap().read(cx);
        assert_eq!(state.query(cx).as_ref(), i18n::tr("settings"));
        window.dispatch_keystroke(gpui_kit::Keystroke::parse("enter").unwrap(), cx);
    })
    .unwrap();
    cx.run_until_parked();
    cx.update_window(handle.into(), |_, window, cx| {
        window.render_frame(cx);
        assert!(desktop.read(cx).palette.is_none());
        assert!(matches!(desktop.read(cx).page, Page::Settings));
        desktop.update(cx, |_, cx| {
            let start = cx.background_executor().now();
            let duration = Duration::from_millis(200);
            cx.set_reduce_motion(false);
            assert_eq!(Desktop::progress(Some(start), duration, cx), 0.);
            let middle = Desktop::progress(Some(start - duration / 2), duration, cx);
            assert!(middle > 0. && middle < 1.);
            assert_eq!(Desktop::progress(Some(start - duration), duration, cx), 1.);
            cx.set_reduce_motion(true);
            assert_eq!(Desktop::progress(Some(start), duration, cx), 1.);
            cx.set_reduce_motion(false);
        });
        window.click("appearance", cx);
        window.render_frame(cx);
        for (mode, blue) in [(1, 0x1680FF), (2, 0x65B5FF)] {
            super::appearance::set_theme(mode, window, cx);
            window.render_frame(cx);
            use gpui_kit::component::ActiveTheme;
            assert_eq!(cx.theme().radius, px(6.));
            assert_eq!(cx.theme().input, cx.theme().border);
            assert_eq!(
                cx.theme().motion.duration_normal,
                Duration::from_millis(200)
            );
            assert_eq!(
                super::appearance::function_color(&super::Glyph::FileCode, cx),
                Some(gpui_kit::rgb(blue).into())
            );
            assert!(super::appearance::function_color(&super::Glyph::SquarePen, cx).is_none());
        }
        super::appearance::set_theme(vault.list_preferences().appearance.theme, window, cx);
        window.render_frame(cx);
        window.click("mono", cx);
        let prefs = vault.list_preferences();
        assert!(prefs.reverse && prefs.appearance.mono);
        desktop.update(cx, |v, cx| {
            v.back(window, cx);
            v.back(window, cx);
            v.toggle_palette(window, cx);
            assert!(v.palette.is_some());
            v.lock(window, cx);
            assert!(v.palette.is_none());
            v.toggle_palette(window, cx);
            assert!(v.palette.is_none());
        });
    })
    .unwrap();
}

#[gpui_kit::test]
fn preview_copies_follow_visibility_and_silent_edits(cx: &mut TestAppContext) {
    let (_dir, handle, view) = motion_window(cx);
    cx.update_window(handle.into(), |_, window, cx| {
        view.update(cx, |v, cx| {
            let draft = v.draft.as_ref().unwrap();
            let id = draft.note.entry.id.clone();
            draft
                .body
                .update(cx, |body, cx| body.set_value("正文", window, cx));
            draft
                .remarks
                .update(cx, |remarks, cx| remarks.set_value("备注", window, cx));
            assert!(v.flush(cx));
            let saved = v.vault.read(&id, None).unwrap();
            assert_eq!(saved.body, "正文");
            assert_eq!(saved.remarks, "备注");
            v.set_preview(true, cx);
            assert_eq!(v.draft.as_ref().unwrap().note.body, "正文");
            v.set_preview(false, cx);
            assert!(v.draft.as_ref().unwrap().note.body.is_empty());
            for hide_preview in [true, false] {
                let mut options = v.list_options;
                options.hide_preview = hide_preview;
                v.apply_list(options, cx);
                v.refresh(cx);
                let entry = v.entries.iter().find(|e| e.id == id).unwrap();
                assert_eq!(entry.preview, if hide_preview { "" } else { "备注" });
            }
            assert_eq!(
                v.draft.as_ref().unwrap().body.read(cx).text().to_string(),
                "正文"
            );
        });
    })
    .unwrap();
}

#[gpui_kit::test]
fn remarks_follow_the_note_and_save_independently(cx: &mut TestAppContext) {
    let tmp = tempfile::tempdir().unwrap();
    let vault = Arc::new(Vault::open(tmp.path()).unwrap());
    vault.create("session", Tier::Low).unwrap();
    let note = vault
        .save(&shadow_notes::Note {
            body: "body".into(),
            ..Default::default()
        })
        .unwrap();
    let id = note.entry.id.clone();
    let other = vault.save(&Default::default()).unwrap();
    cx.update(init_ui);
    let mut desktop = None;
    let handle = cx.open_window(size(px(1180.), px(780.)), |window, cx| {
        let view = cx.new(|cx| Desktop::new(vault.clone(), "zh_CN".into(), window, cx));
        desktop = Some(view.clone());
        Root::new(view, window, cx)
    });
    let desktop = desktop.unwrap();
    cx.update_window(handle.into(), |_, window, cx| {
        desktop.update(cx, |v, cx| {
            v.unlocked = true;
            v.go(Page::Library, window, cx);
            v.focus_note(note, window, cx);
        });
        window.render_frame(cx);
        let field = desktop.read(cx).draft.as_ref().unwrap().remarks.entity_id();
        assert!(window.try_find(("input", field)).is_some());
        window.click(("input", field), cx);
        window.input("first\nsecond", cx);
        window.render_frame(cx);
        assert!(window.try_find(("input", field)).is_some());
    })
    .unwrap();
    cx.run_until_parked();
    cx.executor().advance_clock(Duration::from_millis(710));
    cx.run_until_parked();
    let saved = vault.read(&id, None).unwrap();
    assert_eq!(saved.remarks, "first\nsecond");
    assert_eq!(saved.body, "body");
    assert_eq!(
        vault
            .list()
            .unwrap()
            .iter()
            .find(|e| e.id == id)
            .unwrap()
            .preview,
        "first second"
    );
    cx.update_window(handle.into(), |_, window, cx| {
        let draft = desktop.read(cx).draft.as_ref().unwrap();
        assert!(
            draft.note.remarks.is_empty()
                && draft.note.body.is_empty()
                && draft.note.entry.preview.is_empty()
        );
        assert_eq!(draft.remarks.read(cx).text().to_string(), "first\nsecond");
        assert!(
            vault
                .list_for_display(false)
                .unwrap()
                .iter()
                .all(|e| e.preview.is_empty())
        );
        desktop.update(cx, |v, cx| v.focus_note(saved.clone(), window, cx));
        window.render_frame(cx);
        let field = desktop.read(cx).draft.as_ref().unwrap().remarks.clone();
        window.click(("input", field.entity_id()), cx);
        for key in ["cmd-a", "backspace"] {
            window.dispatch_keystroke(gpui_kit::Keystroke::parse(key).unwrap(), cx);
        }
    })
    .unwrap();
    cx.run_until_parked();
    cx.update_window(handle.into(), |_, window, cx| {
        window.render_frame(cx);
        let field = desktop.read(cx).draft.as_ref().unwrap().remarks.clone();
        assert!(field.read(cx).value().is_empty());
        assert!(window.try_find(("input", field.entity_id())).is_some());
        desktop.update(cx, |v, cx| v.select_note(&other.entry.id, window, cx));
    })
    .unwrap();
    cx.run_until_parked();
    assert!(vault.read(&id, None).unwrap().remarks.is_empty());
    cx.update_window(handle.into(), |_, window, cx| {
        assert_eq!(
            desktop.read(cx).draft.as_ref().unwrap().note.entry.id,
            other.entry.id
        );
        for trashed in [false, true] {
            let mut locked = saved.clone();
            locked.entry.trashed = trashed;
            locked.entry.read_only = !trashed;
            desktop.update(cx, |v, cx| v.focus_note(locked, window, cx));
            window.render_frame(cx);
            let field = desktop.read(cx).draft.as_ref().unwrap().remarks.clone();
            window.click(("input", field.entity_id()), cx);
            window.input("ignored", cx);
            assert_eq!(field.read(cx).value(), "first\nsecond");
        }
    })
    .unwrap();
}

#[gpui_kit::test]
fn diary_dates_and_folder_navigation(cx: &mut TestAppContext) {
    let tmp = tempfile::tempdir().unwrap();
    let vault = Arc::new(Vault::open(tmp.path()).unwrap());
    vault.create("session", Tier::Low).unwrap();
    let note = vault
        .save(&shadow_notes::Note {
            body: "body".into(),
            ..Default::default()
        })
        .unwrap();
    let id = note.entry.id.clone();

    cx.update(init_ui);
    let mut desktop = None;
    let handle = cx.open_window(size(px(1180.), px(780.)), |window, cx| {
        let view = cx.new(|cx| Desktop::new(vault.clone(), "zh_CN".into(), window, cx));
        desktop = Some(view.clone());
        Root::new(view, window, cx)
    });
    let desktop = desktop.unwrap();
    cx.update_window(handle.into(), |_, window, cx| {
        desktop.update(cx, |v, cx| {
            v.unlocked = true;
            v.go(Page::Library, window, cx);
            v.focus_note(note, window, cx);
        });
        window.render_frame(cx);
        window.click("created", cx);
        window.render_frame(cx);
        assert!(desktop.read(cx).page == Page::Created);
        let picker = desktop.read(cx).fields.created.clone().unwrap();
        assert!(picker.read(cx).date_time().start().is_some());
        window.click("cancel", cx);
        window.render_frame(cx);
        window.click("created-footer", cx);
        window.render_frame(cx);
        let picker = desktop.read(cx).fields.created.clone().unwrap();
        picker.update(cx, |state, cx| {
            state.set_date_time(
                gpui_kit::component::date_picker::DateTime::Single(Some(
                    "2024-02-29T13:42:00".parse().unwrap(),
                )),
                window,
                cx,
            )
        });
        window.click("save", cx);
    })
    .unwrap();
    cx.run_until_parked();
    assert_eq!(
        jiff::tz::TimeZone::system().to_datetime(
            jiff::Timestamp::from_second(vault.read(&id, None).unwrap().entry.created).unwrap()
        ),
        jiff::civil::date(2024, 2, 29).at(13, 42, 0, 0)
    );
    cx.update_window(handle.into(), |_, window, cx| {
        window.render_frame(cx);
        window.click("add_folder", cx);
        window.render_frame(cx);
        let name = desktop.read(cx).fields.name.entity_id();
        window.click(("input", name), cx);
        window.input("diary", cx);
        window.click("save", cx);
    })
    .unwrap();
    cx.run_until_parked();
    cx.update_window(handle.into(), |_, window, cx| {
        window.render_frame(cx);
        window.click(("folder", 5usize), cx);
        window.render_frame(cx);
        assert!(desktop.read(cx).visible.is_empty());
        window.click("new_note", cx);
        window.render_frame(cx);
        let view = desktop.read(cx);
        assert_eq!(view.visible.len(), 1);
        assert_eq!(
            view.draft.as_ref().unwrap().note.entry.folder_id.as_ref(),
            Some(&view.folders[0].id)
        );
        window.click(("folder", 0usize), cx);
        let view = desktop.read(cx);
        assert_eq!(view.visible.len(), 1);
        assert_eq!(view.entries[view.visible[0]].id, id);
    })
    .unwrap();
    cx.update_window(handle.into(), |_, window, cx| {
        window.render_frame(cx);
        window.drag_to(
            gpui_kit::SharedString::from(id.clone()),
            ("folder", 5usize),
            cx,
        );
    })
    .unwrap();
    cx.run_until_parked();
    cx.update_window(handle.into(), |_, window, cx| {
        window.render_frame(cx);
        let v = desktop.read(cx);
        assert!(v.visible.is_empty());
        assert_eq!(
            vault.read(&id, None).unwrap().entry.folder_id.as_ref(),
            Some(&v.folders[0].id)
        );
        window.click(("folder", 5usize), cx);
        window.render_frame(cx);
        assert_eq!(desktop.read(cx).visible.len(), 2);
        window.drag_to(
            gpui_kit::SharedString::from(id.clone()),
            ("folder", 0usize),
            cx,
        );
    })
    .unwrap();
    cx.run_until_parked();
    assert!(vault.read(&id, None).unwrap().entry.folder_id.is_none());
}

#[gpui_kit::test]
fn desktop_upgrade_prompts_before_opening_library(cx: &mut TestAppContext) {
    let dir = tempfile::tempdir().unwrap();
    let v = Vault::open(dir.path()).unwrap();
    v.create_legacy_fixture("master").unwrap();
    let note = v.save(&Default::default()).unwrap();
    v.protect(&note.entry.id, None, None, Some("secret"), Tier::Low)
        .unwrap();
    drop(v);
    let vault = Arc::new(Vault::open(dir.path()).unwrap());
    cx.update(init_ui);
    let mut desktop = None;
    let handle = cx.open_window(size(px(1180.), px(780.)), |window, cx| {
        let view = cx.new(|cx| Desktop::new(vault.clone(), "auto".into(), window, cx));
        desktop = Some(view.clone());
        Root::new(view, window, cx)
    });
    let desktop = desktop.unwrap();
    let login = |cx: &mut TestAppContext, secret: &str| {
        cx.update_window(handle.into(), |_, window, cx| {
            window.render_frame(cx);
            let field = desktop.read(cx).fields.password.entity_id();
            window.click(("input", field), cx);
            window.dispatch_keystroke(gpui_kit::Keystroke::parse("cmd-a").unwrap(), cx);
            window.input(secret, cx);
            window.click("unlock", cx);
        })
        .unwrap();
        cx.run_until_parked();
    };
    login(cx, "master");
    login(cx, "invalid");
    cx.update_window(handle.into(), |_, window, cx| {
        window.render_frame(cx);
        let view = desktop.read(cx);
        assert!(
            matches!(view.page, Page::Migration(_)) && !view.unlocked && view.failure.is_some()
        );
        assert!(vault.list().is_err());
        window.click("back", cx);
        assert!(desktop.read(cx).page == Page::Auth);
    })
    .unwrap();
    assert!(dir.path().join("current.snh").exists() && !dir.path().join("current").exists());
    login(cx, "master");
    login(cx, "secret");
    cx.update_window(handle.into(), |_, window, cx| {
        window.render_frame(cx);
        let view = desktop.read(cx);
        assert!(view.page == Page::Library && view.unlocked);
        assert_eq!(view.entries.len(), 1);
        assert!(view.entries[0].protected && !vault.cached(&note.entry.id));
    })
    .unwrap();
    assert!(dir.path().join("current").is_file());
}

#[test]
fn recovery_key_only_accepts_exact_hex_bytes() {
    use super::recovery::decode;
    for len in 0..=130 {
        assert_eq!(decode(&"a".repeat(len)).is_some(), len == 64);
    }
    for invalid in ['g', '中', 'Ｘ', '\0'] {
        assert!(decode(&format!("{}{invalid}", "1".repeat(63))).is_none());
    }
    for c in 0..=255u8 {
        let key = [c; 32];
        for sep in [" ", "\n", "-", ""] {
            let grouped = key
                .as_chunks::<4>()
                .0
                .iter()
                .map(hex::encode_upper)
                .collect::<Vec<_>>()
                .join(sep);
            assert_eq!(decode(&grouped).as_deref(), Some(&key));
        }
    }
}

#[cfg(target_os = "macos")]
#[gpui_kit::test]
fn recovery_copy_export_and_escape(cx: &mut TestAppContext) {
    use super::gpui_component::WindowExt as _;
    use super::recovery::{clipboard, decode, export_key};
    use std::os::unix::fs::PermissionsExt;
    let dir = tempfile::tempdir().unwrap();
    let vault = Arc::new(Vault::open_active(dir.path()).unwrap());
    let (handle, view) = recovery_window(vault.clone(), cx);
    let path = dir.path().join("test.txt");
    cx.update_window(handle.into(), |_, window, cx| {
        view.update(cx, |v, cx| {
            v.start_recovery(zeroize::Zeroizing::new("fixture".to_owned()), window, cx)
        });
        window.render_frame(cx);
        window.click("copy-recovery", cx);
        let key = view.read(cx).recovery.display.clone().unwrap();
        let text = clipboard::text().unwrap();
        assert!(text.len() == 71 && decode(&text) == Some(key.clone()));
        export_key(&path, &key).unwrap();
        assert!(export_key(&path, &[0; 32]).is_err());
        assert!(std::fs::read_to_string(&path).unwrap() == text);
        assert_eq!(path.metadata().unwrap().permissions().mode() & 0o777, 0o600);
    })
    .unwrap();
    cx.run_until_parked();
    cx.executor().advance_clock(Duration::from_secs(31));
    cx.run_until_parked();
    assert!(clipboard::text().is_none());
    cx.update_window(handle.into(), |_, window, cx| {
        window.click("copy-recovery", cx);
        clipboard::write("other").unwrap();
        window.click("export_file", cx);
    })
    .unwrap();
    cx.run_until_parked();
    cx.executor().advance_clock(Duration::from_secs(31));
    cx.run_until_parked();
    assert!(clipboard::text().as_deref() == Some("other"));
    cx.update_window(handle.into(), |_, window, cx| {
        window.render_frame(cx);
        assert!(window.has_active_dialog(cx));
        window.press("escape", cx);
    })
    .unwrap();
    cx.run_until_parked();
    cx.executor().advance_clock(Duration::from_millis(400));
    cx.update_window(handle.into(), |_, window, cx| {
        window.render_frame(cx);
        assert!(!window.has_active_dialog(cx));
        assert!(view.read(cx).page == Page::SaveRecovery);
        window.press("escape", cx);
        assert!(view.read(cx).page == Page::Auth);
        assert!(view.read(cx).recovery.display.is_none());
        view.update(cx, |v, cx| {
            v.start_recovery(zeroize::Zeroizing::new("fixture".to_owned()), window, cx)
        });
        window.render_frame(cx);
        window.click("recovery_saved", cx);
        window.press("escape", cx);
        assert!(view.read(cx).page == Page::Auth);
        assert!(!vault.exists());
    })
    .unwrap();
}

fn recovery_window(
    vault: Arc<Vault>,
    cx: &mut TestAppContext,
) -> (gpui_kit::WindowHandle<Root>, gpui_kit::Entity<Desktop>) {
    i18n::set_language("zh_CN");
    cx.update(init_ui);
    let mut view = None;
    let handle = cx.open_window(size(px(1180.), px(900.)), |window, cx| {
        let desktop = cx.new(|cx| Desktop::new(vault, "zh_CN".into(), window, cx));
        view = Some(desktop.clone());
        Root::new(desktop, window, cx)
    });
    (handle, view.unwrap())
}

fn recovery_password(
    view: &gpui_kit::Entity<Desktop>,
    window: &mut gpui_kit::Window,
    cx: &mut gpui_kit::App,
    value: &str,
) {
    let password = view.read(cx).fields.password.clone();
    password.update(cx, |input, cx| {
        input.set_value(value.to_owned(), window, cx)
    });
    window.render_frame(cx);
}

#[gpui_kit::test]
fn recovery_actions_remain_reachable_at_minimum_size_in_every_locale(cx: &mut TestAppContext) {
    use gpui_kit::{ScrollDelta, point};
    let dir = tempfile::tempdir().unwrap();
    let vault = Arc::new(Vault::open_active(dir.path()).unwrap());
    cx.update(init_ui);
    let mut view = None;
    let handle = cx.open_window(size(px(900.), px(580.)), |window, cx| {
        let desktop = cx.new(|cx| Desktop::new(vault, "auto".into(), window, cx));
        view = Some(desktop.clone());
        Root::new(desktop, window, cx)
    });
    let view = view.unwrap();
    for &(code, _) in &i18n::languages()[1..] {
        cx.update_window(handle.into(), |_, window, cx| {
            view.update(cx, |v, cx| {
                v.apply_language(code, window, cx);
                v.go(Page::Auth, window, cx);
            });
            window.render_frame(cx);
            let scroll = |window: &mut gpui_kit::Window, cx: &mut gpui_kit::App, amount| {
                let target = ["device_bound", "low", "create_vault", "restore_backup"]
                    .into_iter()
                    .find(|id| {
                        let y = window.find(*id).bounds().center().y;
                        y > px(20.) && y < px(560.)
                    })
                    .unwrap();
                window.scroll(target, ScrollDelta::Pixels(point(px(0.), px(amount))), cx);
            };
            scroll(window, cx, 1200.);
            assert!(
                window.find("device_bound").bounds().origin.y >= px(0.),
                "{code}"
            );
            scroll(window, cx, -1200.);
            assert!(
                window.find("restore_backup").bounds().bottom() <= px(580.),
                "{code}"
            );
            window.click("restore_backup", cx);
            assert!(window.try_find("restore_bound").is_none());
            assert!(view.read(cx).page == Page::RestoreBound, "{code}");
            assert_eq!(
                window.find("restore_and_bind").label(),
                Some(i18n::tr("restore_and_bind").as_str())
            );
            assert_eq!(window.find("restore_and_bind").disabled(), Some(true));
        })
        .unwrap();
    }
}

#[gpui_kit::test]
fn recovery_create_requires_matching_key_and_drops_the_display(cx: &mut TestAppContext) {
    use shadow_notes::DeviceSecurity;
    if DeviceSecurity::current() != DeviceSecurity::Native {
        return;
    }
    let dir = tempfile::tempdir().unwrap();
    let vault = Arc::new(Vault::open_active(dir.path()).unwrap());
    let (handle, view) = recovery_window(vault.clone(), cx);
    cx.update_window(handle.into(), |_, window, cx| {
        assert!(view.read(cx).recovery.bound);
        window.click("low", cx);
        for field in [
            &view.read(cx).fields.password,
            &view.read(cx).fields.confirm,
        ]
        .map(|f| f.entity_id())
        {
            window.click(("input", field), cx);
            window.input("fixture", cx);
        }
        window.click("create_vault", cx);
        assert!(view.read(cx).page == Page::SaveRecovery);
        let key = view.read(cx).recovery.display.clone().unwrap();
        assert!(!vault.exists());
        window.click("recovery_saved", cx);
        assert!(view.read(cx).recovery.display.is_none());
        assert!(view.read(cx).page == Page::ConfirmRecovery);
        let mut wrong = key.clone();
        wrong[0] ^= 1;
        recovery_password(&view, window, cx, &hex::encode(wrong.as_slice()));
        window.click("confirm_create", cx);
        assert_eq!(view.read(cx).failure, Some(i18n::tr("recovery_mismatch")));
        assert!(!vault.exists());
        let text = key
            .as_chunks::<4>()
            .0
            .iter()
            .map(hex::encode_upper)
            .collect::<Vec<_>>()
            .join(" ");
        recovery_password(&view, window, cx, &text);
        window.click("confirm_create", cx);
    })
    .unwrap();
    cx.run_until_parked();
    assert!(vault.is_bound().unwrap());
    assert_eq!(vault.tier().unwrap().mib(), Tier::Low.mib());
    cx.update_window(handle.into(), |_, window, cx| {
        assert!(view.read(cx).page == Page::Library);
        window.render_frame(cx);
        window.click("settings", cx);
        window.render_frame(cx);
        assert!(window.try_find("upgrade_vault").is_none());
    })
    .unwrap();
}

#[gpui_kit::test]
fn recovery_compatibility_consent_and_no_password_only(cx: &mut TestAppContext) {
    use super::gpui_component::WindowExt as _;
    use shadow_notes::DeviceSecurity;
    let dir = tempfile::tempdir().unwrap();
    let vault = Arc::new(Vault::open_active(dir.path()).unwrap());
    let (handle, view) = recovery_window(vault.clone(), cx);
    let fill = |window: &mut gpui_kit::Window, cx: &mut gpui_kit::App| {
        window.render_frame(cx);
        window.click("low", cx);
        recovery_password(&view, window, cx, "fixture");
        view.read(cx)
            .fields
            .confirm
            .clone()
            .update(cx, |f, cx| f.set_value("fixture", window, cx));
        window.render_frame(cx);
        window.click("create_vault", cx);
    };
    for action in ["cancel", "ok"] {
        cx.update_window(handle.into(), |_, window, cx| {
            view.update(cx, |v, _| {
                v.recovery.device = DeviceSecurity::Compatible;
                v.recovery.bound = true;
            });
            fill(window, cx);
        })
        .unwrap();
        cx.run_until_parked();
        cx.executor().advance_clock(Duration::from_millis(400));
        cx.update_window(handle.into(), |_, window, cx| {
            window.render_frame(cx);
            assert!(window.has_active_dialog(cx));
            window.click(action, cx);
        })
        .unwrap();
        cx.run_until_parked();
        cx.executor().advance_clock(Duration::from_millis(400));
        assert!(!vault.exists());
        cx.update_window(handle.into(), |_, window, cx| {
            window.render_frame(cx);
            if action == "ok" {
                assert!(view.read(cx).page == Page::SaveRecovery);
                window.click("back", cx);
            }
            assert!(view.read(cx).page == Page::Auth && view.read(cx).recovery.display.is_none());
        })
        .unwrap();
    }
    cx.update_window(handle.into(), |_, window, cx| {
        window.render_frame(cx);
        assert!(window.try_find("password_only").is_none());
        view.update(cx, |v, _| v.recovery.device = DeviceSecurity::Unavailable);
        fill(window, cx);
    })
    .unwrap();
    cx.run_until_parked();
    assert!(!vault.exists());
}

fn recovery_wait(view: &gpui_kit::Entity<Desktop>, cx: &mut TestAppContext) {
    let start = std::time::Instant::now();
    loop {
        cx.run_until_parked();
        if !cx.update(|cx| view.read(cx).busy) {
            break;
        }
        assert!(start.elapsed() < Duration::from_secs(20));
        std::thread::sleep(Duration::from_millis(10));
    }
}

#[gpui_kit::test]
fn recovery_upgrade_can_cancel_retry_and_switch_with_protected_notes(cx: &mut TestAppContext) {
    use shadow_notes::{DeviceSecurity, Note};
    if DeviceSecurity::current() != DeviceSecurity::Native {
        return;
    }
    // This test waits for actual I/O and messages from the conversion thread.
    cx.executor().allow_parking();
    let dir = tempfile::tempdir().unwrap();
    let vault = Arc::new(Vault::open_active(dir.path()).unwrap());
    vault.create("fixture", Tier::Low).unwrap();
    let note = vault
        .save(&Note {
            body: "note body\n  副本".into(),
            ..Default::default()
        })
        .unwrap();
    vault
        .protect(&note.entry.id, None, None, Some("private"), Tier::Low)
        .unwrap();
    let original = std::fs::read(vault.storage_path().join("current")).unwrap();
    let (handle, view) = recovery_window(vault.clone(), cx);
    cx.update_window(handle.into(), |_, window, cx| {
        cx.set_reduce_motion(true);
        view.update(cx, |v, cx| v.enter(window, cx));
        window.render_frame(cx);
        window.click("settings", cx);
    })
    .unwrap();
    for action in ["cancel", "incorrect", "private"] {
        cx.update_window(handle.into(), |_, window, cx| {
            assert!(!dir.path().join("vault-active").exists());
            window.render_frame(cx);
            if view.read(cx).page == Page::Settings {
                window.click("upgrade_vault", cx);
            }
            assert!(view.read(cx).page == Page::Upgrade);
            recovery_password(&view, window, cx, "fixture");
            window.click("upgrade_vault", cx);
            let key = view.read(cx).recovery.display.clone().unwrap();
            window.click("recovery_saved", cx);
            recovery_password(&view, window, cx, &hex::encode(key.as_slice()));
            window.click("upgrade_vault", cx);
            assert!(view.read(cx).busy);
        })
        .unwrap();
        recovery_wait(&view, cx);
        cx.update_window(handle.into(), |_, window, cx| {
            window.render_frame(cx);
            assert!(view.read(cx).page == Page::UpgradePassword);
            assert_eq!(
                view.read(cx).recovery.prompt.as_ref().unwrap().label,
                "note_password"
            );
            if action == "cancel" {
                window.click("back", cx);
                assert!(view.read(cx).recovery.prompt.is_none());
                assert!(view.read(cx).page == Page::Settings);
            } else {
                recovery_password(&view, window, cx, action);
                window.click("unlock", cx);
            }
        })
        .unwrap();
        recovery_wait(&view, cx);
        assert_eq!(
            std::fs::read(vault.storage_path().join("current")).unwrap(),
            original
        );
        cx.update(|cx| {
            let v = view.read(cx);
            if action == "incorrect" {
                assert!(v.page == Page::Upgrade && Arc::ptr_eq(&v.vault, &vault));
                assert_eq!(v.failure, Some(i18n::tr("upgrade_failed")));
            } else if action == "private" {
                assert!(v.page == Page::Library && v.vault.is_bound().unwrap());
                assert_eq!(v.notice, Some(i18n::tr("upgrade_success")));
                assert!(v.vault.read(&note.entry.id, None).is_err());
                assert_eq!(
                    v.vault.read(&note.entry.id, Some(action)).unwrap().body,
                    note.body
                );
                assert!(dir.path().join("vault-active").is_file());
            }
        });
    }
}

#[gpui_kit::test]
fn recovery_restore_requires_both_factors_and_binds_a_new_copy(cx: &mut TestAppContext) {
    use shadow_notes::{BackupState, DeviceSecurity, Targets};
    if DeviceSecurity::current() != DeviceSecurity::Native {
        return;
    }
    let dir = tempfile::tempdir().unwrap();
    let backup = tempfile::tempdir().unwrap();
    let source = Vault::open(dir.path().join("old")).unwrap();
    let key = source.create_bound("master", Tier::Low).unwrap();
    let note = source
        .save(&shadow_notes::Note {
            body: "中文\n  restored ".into(),
            ..Default::default()
        })
        .unwrap();
    source
        .set_targets(Targets {
            folders: vec![backup.path().to_owned()],
            webdav: None,
        })
        .unwrap();
    let start = std::time::Instant::now();
    while source.backup_status()[0].state != BackupState::Saved {
        assert_ne!(source.backup_status()[0].state, BackupState::Failed);
        assert!(start.elapsed() < Duration::from_secs(20));
        std::thread::sleep(Duration::from_millis(10));
    }
    let target = Arc::new(Vault::open_active(dir.path()).unwrap());
    let (handle, view) = recovery_window(target.clone(), cx);
    cx.update_window(handle.into(), |_, window, cx| {
        window.click("restore_backup", cx);
        assert!(window.try_find("restore_bound").is_none());
        window.click("webdav", cx);
        assert!(view.read(cx).page == Page::RestoreBoundWebDav);
        assert!(window.try_find("restore_and_bind").is_some());
        window.click("back", cx);
        assert!(view.read(cx).page == Page::RestoreBound);
        view.update(cx, |v, _| {
            v.transfer.source = Some(backup.path().to_owned())
        });
    })
    .unwrap();
    for secret in ["bad", "master"] {
        cx.update_window(handle.into(), |_, window, cx| {
            recovery_password(&view, window, cx, secret);
            view.read(cx).fields.confirm.clone().update(cx, |f, cx| {
                f.set_value(hex::encode(key.as_slice()), window, cx)
            });
            window.render_frame(cx);
            window.click("restore_and_bind", cx);
        })
        .unwrap();
        cx.run_until_parked();
        if secret == "bad" {
            assert!(!target.exists());
            cx.update(|cx| {
                assert_eq!(
                    view.read(cx).failure,
                    Some(i18n::tr("bound_restore_failed"))
                )
            });
        }
    }
    assert!(target.is_bound().unwrap());
    assert_eq!(target.read(&note.entry.id, None).unwrap().body, note.body);
    cx.update(|cx| assert!(view.read(cx).page == Page::Library));
}

fn motion_window(
    cx: &mut TestAppContext,
) -> (
    tempfile::TempDir,
    gpui_kit::WindowHandle<Root>,
    gpui_kit::Entity<Desktop>,
) {
    let dir = tempfile::tempdir().unwrap();
    let vault = Arc::new(Vault::open(dir.path()).unwrap());
    vault.create("fixture", Tier::Low).unwrap();
    for _ in 0..3 {
        vault.save(&Default::default()).unwrap();
    }
    cx.update(init_ui);
    let mut view = None;
    let handle = cx.open_window(size(px(1180.), px(780.)), |window, cx| {
        let desktop = cx.new(|cx| Desktop::new(vault, "auto".into(), window, cx));
        view = Some(desktop.clone());
        Root::new(desktop, window, cx)
    });
    let view = view.unwrap();
    cx.update_window(handle.into(), |_, window, cx| {
        cx.set_reduce_motion(false);
        view.update(cx, |v, cx| {
            v.unlocked = true;
            v.go(Page::Library, window, cx);
            v.refresh(cx);
            let last = v.entries.last().unwrap();
            v.focus_note(v.vault.read(&last.id, None).unwrap(), window, cx);
        });
        window.render_frame(cx);
    })
    .unwrap();
    (dir, handle, view)
}

#[gpui_kit::test]
fn escape_follows_back_without_leaving_the_editor_or_interrupting_work(cx: &mut TestAppContext) {
    let (_dir, handle, view) = motion_window(cx);
    cx.update_window(handle.into(), |_, window, cx| {
        cx.set_reduce_motion(true);
        let id = view.read(cx).active_id().unwrap();
        window.click("settings", cx);
        window.click("app_password", cx);
        let field = view.read(cx).fields.password.entity_id();
        window.click(("input", field), cx);
        window.input("unsaved", cx);
        window.press("escape", cx);
        assert!(view.read(cx).page == Page::Settings);
        assert!(view.read(cx).fields.password.read(cx).value().is_empty());
        view.update(cx, |v, _| v.busy = true);
        window.press("escape", cx);
        assert!(view.read(cx).page == Page::Settings);
        view.update(cx, |v, _| v.busy = false);
        window.press("escape", cx);
        window.press("escape", cx);
        assert!(view.read(cx).page == Page::Library && view.read(cx).unlocked);
        assert_eq!(view.read(cx).active_id(), Some(id));
        window.click("lock", cx);
        window.press("escape", cx);
        assert!(view.read(cx).page == Page::Auth && !view.read(cx).unlocked);
    })
    .unwrap();
}

#[gpui_kit::test]
fn motion_tree_reverses_independently_and_respects_reduced_motion(cx: &mut TestAppContext) {
    let (_dir, handle, view) = motion_window(cx);
    let initial = cx
        .update_window(handle.into(), |_, window, cx| {
            view.update(cx, |v, cx| {
                for name in ["A", "B"] {
                    v.vault
                        .change_tag(shadow_notes::TagChange::Create {
                            parent: None,
                            name: name.into(),
                        })
                        .unwrap();
                    let id = v.vault.tags().unwrap().last().unwrap().id.clone();
                    v.vault
                        .change_tag(shadow_notes::TagChange::Create {
                            parent: Some(id),
                            name: "child".into(),
                        })
                        .unwrap();
                }
                v.refresh(cx);
            });
            window.render_frame(cx);
            let y = window.find(("fold", 2usize)).bounds().origin.y;
            window.click(("fold", 0usize), cx);
            window.render_frame(cx);
            y
        })
        .unwrap();
    cx.executor().advance_clock(Duration::from_millis(55));
    cx.update_window(handle.into(), |_, window, cx| {
        window.render_frame(cx);
        let y = window.find(("fold", 2usize)).bounds().origin.y;
        assert!(y < initial && y > initial - px(38.));
        window.click(("fold", 2usize), cx);
        window.click(("fold", 0usize), cx);
        window.render_frame(cx);
        assert_eq!(window.find(("fold", 2usize)).bounds().origin.y, y);
    })
    .unwrap();
    cx.executor().advance_clock(Duration::from_millis(550));
    cx.update_window(handle.into(), |_, window, cx| {
        window.render_frame(cx);
        assert_eq!(window.find(("fold", 2usize)).bounds().origin.y, initial);
        assert!(window.find(("tree-tag", 1usize)).visible());
        assert!(window.try_find(("tree-tag", 3usize)).is_none());
        cx.set_reduce_motion(true);
        window.click(("fold", 0usize), cx);
        window.render_frame(cx);
        assert!(window.try_find(("tree-tag", 1usize)).is_none());
        window.click(("fold", 2usize), cx);
        window.render_frame(cx);
        assert!(window.find(("tree-tag", 3usize)).visible());
    })
    .unwrap();
}

#[gpui_kit::test]
fn motion_list_reorders_clips_and_drops_exiting_rows_on_lock(cx: &mut TestAppContext) {
    let (_dir, handle, view) = motion_window(cx);
    let (key, start) = cx
        .update_window(handle.into(), |_, window, cx| {
            let key = gpui_kit::SharedString::from(view.read(cx).active_id().unwrap());
            let start = window.find(key.clone()).bounds().origin.y;
            window.click("pin", cx);
            window.render_frame(cx);
            assert_eq!(window.find(key.clone()).bounds().origin.y, start);
            (key, start)
        })
        .unwrap();
    cx.executor().advance_clock(Duration::from_millis(75));
    let middle = cx
        .update_window(handle.into(), |_, window, cx| {
            window.render_frame(cx);
            window.find(key.clone()).bounds().origin.y
        })
        .unwrap();
    cx.executor().advance_clock(Duration::from_millis(185));
    cx.update_window(handle.into(), |_, window, cx| {
        window.render_frame(cx);
        let end = window.find(key.clone()).bounds().origin.y;
        assert!(start > middle && middle > end);
        assert!(view.read(cx).list_motion.is_none());
        window.click("move_to_trash", cx);
        window.render_frame(cx);
        assert!(window.try_find(key.clone()).is_none());
        let desktop = view.read(cx);
        assert_eq!(desktop.visible.len(), 2);
        assert_eq!(desktop.list_motion.as_ref().unwrap().exiting.len(), 1);
        window.click("lock", cx);
        window.render_frame(cx);
        let desktop = view.read(cx);
        assert!(desktop.list_motion.is_none() && desktop.entries.is_empty());
        assert!(window.find("unlock").visible());
    })
    .unwrap();
}

#[gpui_kit::test]
fn motion_format_and_palette_keep_their_layout_on_reversal(cx: &mut TestAppContext) {
    let (_dir, handle, view) = motion_window(cx);
    let (first, last) = cx
        .update_window(handle.into(), |_, window, cx| {
            let first = window.find("plain_text").bounds();
            let last = window.find("checklist").bounds();
            assert_eq!(first, window.find("format-highlight").bounds());
            window.click("checklist", cx);
            window.render_frame(cx);
            (first, last)
        })
        .unwrap();
    cx.executor().advance_clock(Duration::from_millis(60));
    let start = cx
        .update_window(handle.into(), |_, window, cx| {
            window.render_frame(cx);
            let x = window.find("format-highlight").bounds().origin.x;
            assert!(x > first.origin.x && x < last.origin.x);
            window.press("cmd-shift-;", cx);
            window.render_frame(cx);
            window.find("palette-surface").bounds()
        })
        .unwrap();
    cx.executor().advance_clock(Duration::from_millis(140));
    cx.update_window(handle.into(), |_, window, cx| {
        window.render_frame(cx);
        assert_eq!(last, window.find("format-highlight").bounds());
        let middle = window.find("palette-surface").bounds();
        assert_eq!(start.size, middle.size);
        assert!(start.origin.y > middle.origin.y);
        window.press("escape", cx);
        window.render_frame(cx);
        assert!(view.read(cx).palette_closing);
        assert_eq!(window.find("palette-surface").bounds(), middle);
        window.press("cmd-shift-;", cx);
        window.render_frame(cx);
        assert_eq!(window.find("palette-surface").bounds(), middle);
        cx.set_reduce_motion(true);
        window.press("escape", cx);
        window.render_frame(cx);
        assert!(view.read(cx).palette.is_none());
        window.click("new_note", cx);
        assert!(view.read(cx).list_motion.is_none());
    })
    .unwrap();
}

#[gpui_kit::test]
fn motion_creation_and_menu_can_be_interrupted(cx: &mut TestAppContext) {
    let (_dir, handle, view) = motion_window(cx);
    cx.update_window(handle.into(), |_, window, cx| {
        window.click("new_note", cx);
        window.render_frame(cx);
        let v = view.read(cx);
        let motion = v.list_motion.as_ref().unwrap();
        assert_eq!(motion.origins.iter().filter(|row| row.is_none()).count(), 1);
        assert_eq!(v.visible.len(), 4);
        window.click("display", cx);
        window.render_frame(cx);
        assert!(window.try_find("menu-surface").is_some());
    })
    .unwrap();
    cx.executor().advance_clock(Duration::from_millis(95));
    let middle = cx
        .update_window(handle.into(), |_, window, cx| {
            window.render_frame(cx);
            let middle = window.find("menu-surface").bounds();
            window.press("escape", cx);
            window.render_frame(cx);
            assert_eq!(window.find("menu-surface").bounds(), middle);
            middle
        })
        .unwrap();
    cx.executor().advance_clock(Duration::from_millis(30));
    cx.update_window(handle.into(), |_, window, cx| {
        window.render_frame(cx);
        let closing = window.find("menu-surface").bounds();
        assert!(closing.origin.y < middle.origin.y);
        window.click("display", cx);
        window.render_frame(cx);
        assert_eq!(window.find("menu-surface").bounds(), closing);
    })
    .unwrap();
    cx.executor().advance_clock(Duration::from_millis(250));
    cx.update_window(handle.into(), |_, window, cx| {
        window.render_frame(cx);
        assert!(window.find("menu-surface").visible());
        assert!(view.read(cx).list_motion.is_none());
        cx.set_reduce_motion(true);
        window.press("escape", cx);
        window.render_frame(cx);
        assert!(window.try_find("menu-surface").is_none());
    })
    .unwrap();
}

#[gpui_kit::test]
fn motion_settings_enters_and_returns_from_opposite_sides(cx: &mut TestAppContext) {
    let (_dir, handle, view) = motion_window(cx);
    let entering = cx
        .update_window(handle.into(), |_, window, cx| {
            window.click("settings", cx);
            window.render_frame(cx);
            window.find("appearance").bounds()
        })
        .unwrap();
    cx.executor().advance_clock(Duration::from_millis(260));
    let settled = cx
        .update_window(handle.into(), |_, window, cx| {
            window.render_frame(cx);
            let settled = window.find("appearance").bounds();
            assert_eq!(entering.origin.x - settled.origin.x, px(20.));
            window.click("appearance", cx);
            window.render_frame(cx);
            assert!(view.read(cx).leaving_settings);
            settled
        })
        .unwrap();
    cx.executor().advance_clock(Duration::from_millis(260));
    cx.update_window(handle.into(), |_, window, cx| {
        window.render_frame(cx);
        assert!(!view.read(cx).leaving_settings);
        window.click("back", cx);
        window.render_frame(cx);
        let back = window.find("appearance").bounds();
        assert_eq!(settled.origin.x - back.origin.x, px(20.));
    })
    .unwrap();
    cx.executor().advance_clock(Duration::from_millis(90));
    cx.update_window(handle.into(), |_, window, cx| {
        window.render_frame(cx);
        let remaining = settled.origin.x - window.find("appearance").bounds().origin.x;
        assert!(remaining > px(0.) && remaining < px(10.));
    })
    .unwrap();
    cx.executor().advance_clock(Duration::from_millis(90));
    cx.update_window(handle.into(), |_, window, cx| {
        window.render_frame(cx);
        assert_eq!(window.find("appearance").bounds(), settled);
        window.click("appearance", cx);
        window.render_frame(cx);
        window.click("back", cx);
        window.render_frame(cx);
        cx.set_reduce_motion(true);
        window.render_frame(cx);
        assert_eq!(window.find("appearance").bounds(), settled);
        window.click("appearance", cx);
        assert!(!view.read(cx).leaving_settings);
    })
    .unwrap();
}

#[gpui_kit::test]
fn motion_virtual_search_and_batch_trash(cx: &mut TestAppContext) {
    let (_dir, handle, view) = motion_window(cx);
    cx.update_window(handle.into(), |_, window, cx| {
        view.update(cx, |v, cx| {
            for _ in 0..30 {
                v.vault
                    .save(&shadow_notes::Note {
                        body: "needle".into(),
                        ..Default::default()
                    })
                    .unwrap();
            }
            v.refresh(cx);
        });
        window.render_frame(cx);
        let search = view.read(cx).search.entity_id();
        window.click(("input", search), cx);
        window.input("needle", cx);
    })
    .unwrap();
    cx.run_until_parked();
    let pinned = cx
        .update_window(handle.into(), |_, window, cx| {
            window.render_frame(cx);
            let v = view.read(cx);
            assert_eq!(v.visible.len(), 30);
            let pinned = v.entries[v.visible[3]].id.clone();
            let far = gpui_kit::SharedString::from(v.entries[v.visible[29]].id.clone());
            assert!(window.try_find(far).is_none());
            window.click(gpui_kit::SharedString::from(pinned.clone()), cx);
            pinned
        })
        .unwrap();
    cx.run_until_parked();
    cx.update_window(handle.into(), |_, window, cx| {
        window.render_frame(cx);
        assert_eq!(view.read(cx).active_id().as_ref(), Some(&pinned));
        window.click("pin", cx);
    })
    .unwrap();
    cx.run_until_parked();
    cx.update_window(handle.into(), |_, window, cx| {
        window.render_frame(cx);
        let v = view.read(cx);
        assert_eq!(v.entries[v.visible[0]].id, pinned);
        assert_eq!(v.list_motion.as_ref().unwrap().origins[0], Some(3.));
    })
    .unwrap();
    cx.executor().advance_clock(super::motion::REORDER);
    cx.update_window(handle.into(), |_, window, cx| {
        window.render_frame(cx);
        assert!(view.read(cx).list_motion.is_none());
        view.update(cx, |v, cx| {
            v.selected = v.visible[..2]
                .iter()
                .map(|i| v.entries[*i].id.clone())
                .collect();
            cx.notify();
        });
        window.render_frame(cx);
        window.right_click(gpui_kit::SharedString::from(pinned.clone()), cx);
    })
    .unwrap();
    // ContextMenu defers construction until the original pointer event has finished.
    cx.run_until_parked();
    cx.update_window(handle.into(), |_, window, cx| {
        window.render_frame(cx);
        assert!(window.find("popup-menu").visible());
        window.press("up", cx);
        window.press("enter", cx);
    })
    .unwrap();
    cx.run_until_parked();
    cx.update_window(handle.into(), |_, window, cx| {
        window.render_frame(cx);
        let v = view.read(cx);
        assert_eq!(v.visible.len(), 28);
        assert_eq!(v.entries.iter().filter(|item| item.trashed).count(), 2);
        let list = v.list_motion.as_ref().unwrap();
        assert_eq!(list.exiting.len(), 2);
        assert_eq!(list.exit_at(1, 0.5).unwrap().1, 0.5);
        assert!(
            window
                .try_find(gpui_kit::SharedString::from(pinned))
                .is_none()
        );
    })
    .unwrap();
    cx.executor().advance_clock(Duration::from_millis(185));
    cx.update_window(handle.into(), |_, window, cx| {
        window.render_frame(cx);
        assert!(view.read(cx).list_motion.is_none());
    })
    .unwrap();
}

#[gpui_kit::test]
fn inline_cancel_preserves_the_current_draft(cx: &mut TestAppContext) {
    let (dir, handle, view) = motion_window(cx);
    let path = dir.path().join("large.mp4");
    std::fs::write(&path, vec![1; 1024 * 1024 + 8]).unwrap();
    cx.update_window(handle.into(), |_, window, cx| {
        let body = view.read(cx).draft.as_ref().unwrap().body.clone();
        window.click(("input", body.entity_id()), cx);
        window.input("原文", cx);
        view.update(cx, |d, cx| {
            d.paste_files(vec![shadow_notes::PasteFile::Path(path)], None, window, cx)
        });
        assert!(view.read(cx).attachment_job.as_ref().unwrap().cancel());
        window.render_frame(cx);
        window.input("late", cx);
    })
    .unwrap();
    cx.run_until_parked();
    cx.update_window(handle.into(), |_, window, cx| {
        window.render_frame(cx);
        let d = view.read(cx);
        assert!(!d.busy && d.failure.is_none() && d.attachment_job.is_none());
        let draft = d.draft.as_ref().unwrap();
        assert_eq!(draft.body.read(cx).value(), "原文");
        let note = d.vault.read(&draft.note.entry.id, None).unwrap();
        assert_eq!(note.body, "原文");
        assert!(note.attachments.is_empty());
    })
    .unwrap();
}

#[gpui_kit::test]
fn inline_paste_keeps_selection_history_and_files(cx: &mut TestAppContext) {
    use gpui_kit::{ClipboardEntry, ClipboardItem, ExternalPaths, SharedString};
    let (dir, handle, view) = motion_window(cx);
    let a = dir.path().join("a.txt");
    let b = dir.path().join("b.mp4");
    std::fs::write(&a, b"abc").unwrap();
    std::fs::write(&b, b"movie").unwrap();
    cx.update_window(handle.into(), |_, window, cx| {
        let body = view.read(cx).draft.as_ref().unwrap().body.clone();
        window.click(("input", body.entity_id()), cx);
        window.input("前后", cx);
        body.update(cx, |input, cx| input.set_selected_range(3..3, cx));
        cx.write_to_clipboard(ClipboardItem {
            entries: vec![
                ClipboardEntry::ExternalPaths(ExternalPaths(vec![a, b].into())),
                ClipboardEntry::String(gpui_kit::ClipboardString::new("fallback".into())),
            ],
        });
        window.press("cmd-v", cx);
    })
    .unwrap();
    cx.run_until_parked();
    let id = cx
        .update_window(handle.into(), |_, window, cx| {
            window.render_frame(cx);
            let v = view.read(cx);
            let draft = v.draft.as_ref().unwrap();
            assert_eq!(draft.note.attachments.len(), 2);
            assert_eq!(draft.body.read(cx).tokens().len(), 2);
            assert!(
                draft
                    .body
                    .read(cx)
                    .sealed_history_count()
                    .is_some_and(|n| n > 0)
            );
            assert!(draft.note.body.starts_with("前") && draft.note.body.ends_with("后"));
            assert!(!draft.note.body.contains("fallback"));
            let id = draft.note.entry.id.clone();
            assert_eq!(v.vault.read(&id, None).unwrap().body, draft.note.body);
            let resource = &draft.note.attachments[1].id;
            assert_eq!(
                &*v.vault.attachment_range(&id, resource, None, 1..4).unwrap(),
                b"ovi"
            );
            window.press("cmd-z", cx);
            assert_eq!(
                view.read(cx).draft.as_ref().unwrap().body.read(cx).value(),
                "前后"
            );
            window.press("cmd-shift-z", cx);
            assert_eq!(
                view.read(cx).draft.as_ref().unwrap().body.read(cx).value(),
                view.read(cx).draft.as_ref().unwrap().note.body
            );
            id
        })
        .unwrap();
    cx.run_until_parked();
    cx.update_window(handle.into(), |_, window, cx| {
        window.render_frame(cx);
        assert_eq!(
            view.read(cx)
                .draft
                .as_ref()
                .unwrap()
                .body
                .read(cx)
                .tokens()
                .len(),
            2
        );
        window.click("markdown", cx);
        window.click("preview", cx);
        window.render_frame(cx);
        assert!(window.find(("inline", 3usize)).visible());
        window.click("edit", cx);
        window.render_frame(cx);
        let body = view.read(cx).draft.as_ref().unwrap().body.clone();
        window.click(("input", body.entity_id()), cx);
        cx.write_to_clipboard(ClipboardItem::new_string("text".into()));
        window.press("cmd-v", cx);
        assert!(body.read(cx).value().contains("text"));
        assert_eq!(
            view.read(cx).draft.as_ref().unwrap().note.attachments.len(),
            2
        );
        assert!(window.try_find(SharedString::from(id)).is_some());
    })
    .unwrap();
}

#[gpui_kit::test]
fn checklist_input_adds_tasks_by_click_and_enter(cx: &mut TestAppContext) {
    let (_dir, handle, view) = motion_window(cx);
    cx.update_window(handle.into(), |_, window, cx| {
        window.click("checklist", cx);
        window.render_frame(cx);
        let field = view.read(cx).fields.name.entity_id();
        window.click(("input", field), cx);
        window.input("第一项", cx);
        assert_eq!(
            view.read(cx).fields.name.read(cx).value().as_str(),
            "第一项"
        );
        window.click("add_task", cx);
        window.render_frame(cx);
        assert!(window.try_find(("task", 0usize)).is_some());
        assert!(view.read(cx).fields.name.read(cx).value().is_empty());

        window.click(("input", field), cx);
        window.input("第二项", cx);
        assert_eq!(
            view.read(cx).fields.name.read(cx).value().as_str(),
            "第二项"
        );
        window.press("enter", cx);
    })
    .unwrap();
    // PressEnter is delivered through the field subscription after dispatch.
    cx.run_until_parked();
    cx.update_window(handle.into(), |_, window, cx| {
        window.render_frame(cx);
        assert!(window.try_find(("task", 1usize)).is_some());
        assert!(view.read(cx).fields.name.read(cx).value().is_empty());
        window.click("add_task", cx);
        window.render_frame(cx);
        assert!(window.try_find(("task", 2usize)).is_none());
    })
    .unwrap();
    cx.run_until_parked();
    cx.executor().advance_clock(Duration::from_millis(710));
    cx.run_until_parked();
    cx.update_window(handle.into(), |_, _, cx| {
        let desktop = view.read(cx);
        let id = &desktop.draft.as_ref().unwrap().note.entry.id;
        let saved = desktop.vault.read(id, None).unwrap();
        assert_eq!(saved.body, "- [ ] 第一项\n- [ ] 第二项");
    })
    .unwrap();
}

#[gpui_kit::test]
fn inline_checklist_paste_and_drag(cx: &mut TestAppContext) {
    let (dir, handle, view) = motion_window(cx);
    let path = dir.path().join("doc.txt");
    std::fs::write(&path, b"document").unwrap();
    cx.update_window(handle.into(), |_, window, cx| {
        view.update(cx, |v, cx| {
            v.change_tasks("- [ ] one\n- [x] two".into(), window, cx)
        });
        window.click("checklist", cx);
        window.render_frame(cx);
        window.click(("task", 0usize), cx);
        cx.write_to_clipboard(gpui_kit::ClipboardItem {
            entries: vec![gpui_kit::ClipboardEntry::ExternalPaths(
                gpui_kit::ExternalPaths(vec![path].into()),
            )],
        });
        window.press("cmd-v", cx);
    })
    .unwrap();
    cx.run_until_parked();
    cx.update_window(handle.into(), |_, window, cx| {
        window.render_frame(cx);
        let draft = view.read(cx).draft.as_ref().unwrap();
        assert_eq!(draft.note.attachments.len(), 1);
        let marker = shadow_notes::reference(&draft.note.attachments[0].id);
        assert!(draft.note.body.lines().next().unwrap().ends_with(&marker));
        let start = draft.note.body.find(&marker).unwrap();
        window.drag_to(("inline", start), ("task-row", 1usize), cx);
        window.render_frame(cx);
        let draft = view.read(cx).draft.as_ref().unwrap();
        assert!(draft.note.body.lines().nth(1).unwrap().ends_with(&marker));
        window.drag_to(("task-row", 1usize), ("task-row", 0usize), cx);
        window.render_frame(cx);
        let draft = view.read(cx).draft.as_ref().unwrap();
        assert!(draft.note.body.lines().next().unwrap().ends_with(&marker));
        assert_eq!(draft.note.attachments.len(), 1);
        window.click("lock", cx);
        assert!(view.read(cx).draft.is_none());
    })
    .unwrap();
}

#[gpui_kit::test]
fn inline_screenshot_preview_and_lock(cx: &mut TestAppContext) {
    use base64::Engine;
    let (_dir, handle, view) = motion_window(cx);
    let bytes = base64::engine::general_purpose::STANDARD.decode(
        "iVBORw0KGgoAAAANSUhEUgAAAAEAAAABCAQAAAC1HAwCAAAAC0lEQVR42mNk+A8AAQUBAScY42YAAAAASUVORK5CYII="
    ).unwrap();
    cx.update_window(handle.into(), |_, window, cx| {
        let body = view.read(cx).draft.as_ref().unwrap().body.clone();
        window.click(("input", body.entity_id()), cx);
        cx.write_to_clipboard(gpui_kit::ClipboardItem::new_image(
            &gpui_kit::Image::from_bytes(gpui_kit::ImageFormat::Png, bytes),
        ));
        window.dispatch_action(Box::new(super::input::Paste), cx);
    })
    .unwrap();
    cx.run_until_parked();
    cx.update_window(handle.into(), |_, window, cx| window.render_frame(cx))
        .unwrap();
    cx.run_until_parked();
    cx.update_window(handle.into(), |_, window, cx| {
        window.render_frame(cx);
        let v = view.read(cx);
        let file = &v.draft.as_ref().unwrap().note.attachments[0];
        assert!(v.media.thumbnails[&file.id].is_some());
        window.click(("inline", 0usize), cx);
        window.render_frame(cx);
        assert!(matches!(view.read(cx).page, Page::Media(_)));
    })
    .unwrap();
    cx.run_until_parked();
    cx.update_window(handle.into(), |_, window, cx| {
        window.render_frame(cx);
        assert!(matches!(
            view.read(cx).media.current,
            Some(super::media::Preview::Image(_))
        ));
        window.click("lock", cx);
        window.render_frame(cx);
        let v = view.read(cx);
        assert!(v.media.current.is_none() && v.media.thumbnails.is_empty() && v.draft.is_none());
    })
    .unwrap();
}

#[gpui_kit::test]
fn inline_reinsert_and_remove_are_distinct(cx: &mut TestAppContext) {
    let (dir, handle, view) = motion_window(cx);
    let path = dir.path().join("test.txt");
    std::fs::write(&path, b"document").unwrap();
    cx.update_window(handle.into(), |_, window, cx| {
        let body = view.read(cx).draft.as_ref().unwrap().body.clone();
        window.click(("input", body.entity_id()), cx);
        cx.write_to_clipboard(gpui_kit::ClipboardItem {
            entries: vec![gpui_kit::ClipboardEntry::ExternalPaths(
                gpui_kit::ExternalPaths(vec![path].into()),
            )],
        });
        window.press("cmd-v", cx);
    })
    .unwrap();
    cx.run_until_parked();
    cx.update_window(handle.into(), |_, window, cx| {
        window.render_frame(cx);
        window.press("cmd-z", cx);
        window.click("attachments", cx);
        window.render_frame(cx);
        assert!(view.read(cx).draft.as_ref().unwrap().note.body.is_empty());
        window.click(("reinsert", 0usize), cx);
        window.render_frame(cx);
        let draft = view.read(cx).draft.as_ref().unwrap();
        assert_eq!(draft.note.attachments.len(), 1);
        assert_eq!(draft.body.read(cx).tokens().len(), 1);
        window.click("attachments", cx);
        window.render_frame(cx);
        window.click("remove_attachment", cx);
        window.render_frame(cx);
        window.click("remove_attachment", cx);
    })
    .unwrap();
    cx.run_until_parked();
    cx.update_window(handle.into(), |_, window, cx| {
        window.render_frame(cx);
        let v = view.read(cx);
        let draft = v.draft.as_ref().unwrap();
        assert!(draft.note.attachments.is_empty() && draft.note.body.is_empty());
        assert!(draft.body.read(cx).value().is_empty());
        assert!(
            v.vault
                .read(&draft.note.entry.id, None)
                .unwrap()
                .body
                .is_empty()
        );
    })
    .unwrap();
}

#[gpui_kit::test]
fn folder_lock_context_menu_unlock_and_leave(cx: &mut TestAppContext) {
    let (_dir, handle, view) = motion_window(cx);
    let id = cx
        .update_window(handle.into(), |_, window, cx| {
            let id = view.update(cx, |v, cx| {
                v.vault
                    .change_folder(shadow_notes::TagChange::Create {
                        name: "private".into(),
                        parent: None,
                    })
                    .unwrap();
                v.refresh(cx);
                v.folders[0].id.clone()
            });
            window.render_frame(cx);
            window.click(("folder", 5usize), cx);
            window.click("new_note", cx);
            window.render_frame(cx);
            let body = view.read(cx).draft.as_ref().unwrap().body.entity_id();
            window.click(("input", body), cx);
            window.input("secret", cx);
            window.right_click(("folder", 5usize), cx);
            id
        })
        .unwrap();
    cx.run_until_parked();
    cx.update_window(handle.into(), |_, window, cx| {
        window.render_frame(cx);
        assert!(window.find("popup-menu").visible());
        window.press("up", cx);
        window.press("enter", cx);
        window.render_frame(cx);
        assert!(view.read(cx).page == Page::FolderPassword(id.clone()));
        for field in [
            view.read(cx).fields.password.entity_id(),
            view.read(cx).fields.confirm.entity_id(),
        ] {
            window.click(("input", field), cx);
            window.input("folder", cx);
        }
        window.click("set_password", cx);
    })
    .unwrap();
    cx.run_until_parked();
    cx.update_window(handle.into(), |_, window, cx| {
        window.render_frame(cx);
        assert!(view.read(cx).folders[0].locked);
        assert!(view.read(cx).draft.is_none());
        assert!(view.read(cx).vault.search("secret").unwrap().is_empty());
        window.click(("folder", 5usize), cx);
        window.render_frame(cx);
        assert!(view.read(cx).page == Page::UnlockFolder(id.clone()));
        let password = view.read(cx).fields.password.entity_id();
        window.click(("input", password), cx);
        window.input("folder", cx);
        window.click("unlock", cx);
    })
    .unwrap();
    cx.run_until_parked();
    cx.update_window(handle.into(), |_, window, cx| {
        window.render_frame(cx);
        let v = view.read(cx);
        assert!(v.folder == super::Folder::Directory(id));
        assert!(!v.folders[0].locked);
        assert_eq!(v.visible.len(), 1);
        let note = v.entries[v.visible[0]].id.clone();
        window.click(gpui_kit::SharedString::from(note), cx);
    })
    .unwrap();
    cx.run_until_parked();
    cx.update_window(handle.into(), |_, window, cx| {
        window.render_frame(cx);
        let v = view.read(cx);
        assert_eq!(
            v.draft.as_ref().unwrap().body.read(cx).text().to_string(),
            "secret"
        );
        let search = v.search.entity_id();
        window.click(("input", search), cx);
        window.input("secret", cx);
        window.click(("folder", 0usize), cx);
        window.render_frame(cx);
        let v = view.read(cx);
        assert!(v.folders[0].locked && v.draft.is_none());
        assert!(v.search.read(cx).value().is_empty());
        assert!(v.vault.search("secret").unwrap().is_empty());
        assert!(v.entries.iter().all(|entry| entry.folder_id.is_none()));
    })
    .unwrap();
    cx.update_window(handle.into(), |_, window, cx| {
        window.click(("folder", 5usize), cx);
        window.render_frame(cx);
        let password = view.read(cx).fields.password.entity_id();
        window.click(("input", password), cx);
        window.input("folder", cx);
        window.click("unlock", cx);
    })
    .unwrap();
    cx.run_until_parked();
    cx.update_window(handle.into(), |_, window, cx| {
        window.render_frame(cx);
        assert!(!view.read(cx).folders[0].locked);
        window.click("settings", cx);
        window.render_frame(cx);
        assert!(view.read(cx).folders[0].locked);
        assert!(view.read(cx).vault.search("secret").unwrap().is_empty());
        window.click("back", cx);
        assert!(view.read(cx).folder == super::Folder::All);
    })
    .unwrap();
}

#[gpui_kit::test]
fn compatibility_warning_is_modal_and_requires_explicit_ok(cx: &mut TestAppContext) {
    use super::gpui_component::WindowExt as _;
    use std::{cell::Cell, rc::Rc};
    let dir = tempfile::tempdir().unwrap();
    let vault = Arc::new(Vault::open(dir.path()).unwrap());
    i18n::set_language("zh_CN");
    cx.update(init_ui);
    let handle = cx.open_window(size(px(1180.), px(780.)), |window, cx| {
        let view = cx.new(|cx| Desktop::new(vault.clone(), "zh_CN".into(), window, cx));
        Root::new(view, window, cx)
    });
    let count = Rc::new(Cell::new(0u8));
    for (button, want) in [("cancel", 0), ("ok", 1)] {
        cx.update_window(handle.into(), |_, window, cx| {
            let count = count.clone();
            super::workflows::warn_compatible(window, cx, move |_, _| count.set(count.get() + 1));
        })
        .unwrap();
        cx.run_until_parked();
        cx.executor().advance_clock(Duration::from_millis(400));
        cx.update_window(handle.into(), |_, window, cx| {
            window.render_frame(cx);
            assert!(window.has_active_dialog(cx));
            assert_eq!(window.find("cancel").label(), Some("取消"));
            assert_eq!(window.find("ok").label(), Some("确定"));
            window.click(button, cx);
        })
        .unwrap();
        cx.run_until_parked();
        assert_eq!(count.get(), want);
        cx.executor().advance_clock(Duration::from_millis(400));
        cx.update_window(handle.into(), |_, window, cx| {
            window.render_frame(cx);
            assert!(!window.has_active_dialog(cx));
        })
        .unwrap();
    }
}

#[gpui_kit::test]
fn storage_move_requires_confirmation(cx: &mut TestAppContext) {
    let (local, handle, view) = motion_window(cx);
    let dest = tempfile::tempdir().unwrap();
    for button in ["cancel", "ok"] {
        cx.update_window(handle.into(), |_, window, cx| {
            view.update(cx, |v, cx| {
                v.go(Page::Backups, window, cx);
                v.confirm_storage(dest.path().to_owned(), window, cx);
            });
        })
        .unwrap();
        cx.run_until_parked();
        cx.executor().advance_clock(Duration::from_millis(400));
        cx.update_window(handle.into(), |_, window, cx| {
            window.render_frame(cx);
            assert!(local.path().join("current").exists());
            window.click(button, cx);
        })
        .unwrap();
        cx.run_until_parked();
        cx.executor().advance_clock(Duration::from_millis(400));
        cx.update_window(handle.into(), |_, window, cx| {
            window.render_frame(cx);
            let v = view.read(cx);
            assert!(v.failure.is_none() && !v.busy);
            assert_eq!(local.path().join("current").exists(), button == "cancel");
            assert_eq!(
                v.vault
                    .storage_path()
                    .starts_with(dest.path().canonicalize().unwrap()),
                button == "ok"
            );
            v.vault.verify().unwrap();
        })
        .unwrap();
    }
}

#[gpui_kit::test]
fn offline_lock_and_retry_keep_the_current_draft(cx: &mut TestAppContext) {
    let local = tempfile::tempdir().unwrap();
    let disk = tempfile::tempdir().unwrap();
    let vault = Arc::new(Vault::open(local.path()).unwrap());
    vault.create("fixture", Tier::Low).unwrap();
    let note = vault.save(&Default::default()).unwrap();
    let id = note.entry.id.clone();
    vault.relocate(disk.path()).unwrap();
    let root = vault.storage_path();
    let hidden = disk.path().join("offline");
    cx.update(init_ui);
    let mut view = None;
    let handle = cx.open_window(size(px(1180.), px(780.)), |w, cx| {
        let d = cx.new(|cx| Desktop::new(vault.clone(), "en_US".into(), w, cx));
        view = Some(d.clone());
        Root::new(d, w, cx)
    });
    let d = view.unwrap();
    cx.update_window(handle.into(), |_, w, cx| {
        cx.set_reduce_motion(true);
        d.update(cx, |v, cx| {
            v.unlocked = true;
            v.go(Page::Library, w, cx);
            v.refresh(cx);
            v.focus_note(note, w, cx);
        });
        w.render_frame(cx);
        let field = d.read(cx).draft.as_ref().unwrap().body.entity_id();
        w.click(("input", field), cx);
        w.input("unsaved", cx);
    })
    .unwrap();
    cx.run_until_parked();
    std::fs::rename(&root, &hidden).unwrap();
    cx.update_window(handle.into(), |_, w, cx| {
        w.render_frame(cx);
        w.click("lock", cx);
        w.render_frame(cx);
        assert!(!d.read(cx).unlocked && d.read(cx).draft.is_none());
        assert!(d.read(cx).entries.is_empty() && w.try_find("new_note").is_none());
        assert!(vault.list().is_err());
        assert!(!d.update(cx, |v, cx| v.prepare_exit(cx)));
    })
    .unwrap();
    for password in ["wrong", "fixture"] {
        cx.update_window(handle.into(), |_, w, cx| {
            w.render_frame(cx);
            let pw = d.read(cx).fields.password.clone();
            pw.update(cx, |p, cx| p.set_value(password, w, cx));
            w.click("unlock", cx);
        })
        .unwrap();
        cx.run_until_parked();
        assert_eq!(vault.list().is_ok(), password == "fixture");
    }
    std::fs::rename(&hidden, &root).unwrap();
    cx.update_window(handle.into(), |_, w, cx| {
        w.render_frame(cx);
        w.click("retry-save", cx);
        assert!(d.read(cx).failure.is_none());
        w.click("lock", cx);
        assert!(d.read(cx).paused.is_none() && !d.read(cx).unlocked);
    })
    .unwrap();
    vault.unlock("fixture").unwrap();
    std::fs::rename(&root, &hidden).unwrap();
    cx.update_window(handle.into(), |_, w, cx| {
        d.update(cx, |v, cx| {
            v.unlocked = true;
            v.go(Page::Library, w, cx);
            v.refresh(cx);
            v.select_note(&id, w, cx);
        })
    })
    .unwrap();
    cx.run_until_parked();
    std::fs::rename(&hidden, &root).unwrap();
    cx.update_window(handle.into(), |_, w, cx| {
        w.render_frame(cx);
        assert!(d.read(cx).failure.is_some());
        w.click("retry-save", cx);
    })
    .unwrap();
    cx.run_until_parked();
    cx.update_window(handle.into(), |_, _, cx| {
        assert_eq!(
            d.read(cx)
                .draft
                .as_ref()
                .unwrap()
                .body
                .read(cx)
                .text()
                .to_string(),
            "unsaved"
        );
        assert!(d.read(cx).failure.is_none());
    })
    .unwrap();
}

#[gpui_kit::test]
fn narrow_toolbar_and_batch_edits(cx: &mut TestAppContext) {
    use shadow_notes::{NoteAction, TagChange};
    cx.update(init_ui);
    let dir = tempfile::tempdir().unwrap();
    let vault = Arc::new(Vault::open(dir.path()).unwrap());
    vault.create("fixture", Tier::Low).unwrap();
    vault
        .change_folder(TagChange::Create {
            name: "A".into(),
            parent: None,
        })
        .unwrap();
    let folder = vault.folders().unwrap()[0].id.clone();
    for (width, action) in [
        (280, NoteAction::Archive(true)),
        (240, NoteAction::Trash(true)),
        (200, NoteAction::Folder(Some(folder))),
    ] {
        let note = vault.save(&Default::default()).unwrap();
        let id = note.entry.id.clone();
        let mut view = None;
        let handle = cx.open_window(size(px(900.), px(580.)), |w, cx| {
            let d = cx.new(|cx| Desktop::new(vault.clone(), "de_DE".into(), w, cx));
            view = Some(d.clone());
            Root::new(d, w, cx)
        });
        let d = view.unwrap();
        cx.update_window(handle.into(), |_, w, cx| {
            cx.set_reduce_motion(true);
            d.update(cx, |v, cx| {
                v.unlocked = true;
                v.list_options.appearance.sidebar = width;
                v.list_options.appearance.list = 320;
                v.go(Page::Library, w, cx);
                v.refresh(cx);
                v.focus_note(note, w, cx);
            });
            w.render_frame(cx);
            let button = w.find(if width == 280 {
                "more"
            } else {
                "move_to_trash"
            });
            assert!(button.visible() && button.bounds().right() <= px(900.));
            let field = d.read(cx).draft.as_ref().unwrap().body.entity_id();
            w.click(("input", field), cx);
            w.input("before", cx);
            d.update(cx, |v, cx| {
                v.batch([id.clone()].into(), action.clone(), w, cx)
            });
            w.render_frame(cx);
            assert!(d.read(cx).busy);
            w.input("late", cx);
            assert_eq!(
                d.read(cx)
                    .draft
                    .as_ref()
                    .unwrap()
                    .body
                    .read(cx)
                    .value()
                    .as_ref(),
                "before"
            );
        })
        .unwrap();
        cx.run_until_parked();
        vault.lock().unwrap();
        vault.unlock("fixture").unwrap();
        let persisted = vault.read(&id, None).unwrap();
        assert_eq!(persisted.body, "before");
        assert!(match action {
            NoteAction::Archive(a) => persisted.entry.archived == a,
            NoteAction::Trash(t) => persisted.entry.trashed == t,
            NoteAction::Folder(f) => persisted.entry.folder_id == f,
            _ => false,
        });
    }
}

#[gpui_kit::test]
fn drag_folder_sidebar(cx: &mut TestAppContext) {
    let (_dir, handle, view) = motion_window(cx);
    let vault = cx.update(|cx| view.read(cx).vault.clone());
    for name in ["A", "B"] {
        vault
            .change_folder(shadow_notes::TagChange::Create {
                name: name.into(),
                parent: None,
            })
            .unwrap();
    }
    use gpui_kit::{MouseButton::Left, test::TestEventExt};
    // A stationary pointer just inside the bottom insertion zone must never
    // turn into a request to nest B inside A as the indicator animates.
    cx.update_window(handle.into(), |_, w, cx| {
        view.update(cx, |v, cx| v.refresh(cx));
        w.render_frame(cx);
        let target = w.find(("folder-node", 0usize)).bounds();
        let source = w.find(("folder-node", 1usize)).bounds();
        let from = source.center();
        let mut to = target.center();
        to.y = target.origin.y + px(25.);
        w.pointer_move(from, None, cx);
        w.pointer_down(from, Left, cx);
        w.pointer_move(target.center(), Some(Left), cx);
        for _ in 0..4 {
            w.pointer_move(to, Some(Left), cx);
            assert_eq!(
                view.read(cx).folder_hover.as_ref().map(|(_, z)| *z),
                Some(1)
            );
            assert_eq!(w.find(("folder-node", 0usize)).bounds(), target);
            assert_eq!(w.find(("folder-node", 1usize)).bounds(), source);
        }
        w.pointer_up(to, Left, cx);
    })
    .unwrap();
    cx.run_until_parked();
    assert!(
        vault
            .folders()
            .unwrap()
            .iter()
            .all(|node| node.parent.is_none())
    );
    for offset in [13., 0., -78.] {
        cx.update_window(handle.into(), |_, window, cx| {
            view.update(cx, |v, cx| v.refresh(cx));
            window.render_frame(cx);
            let from = window.find(("folder-node", 1usize)).bounds().center();
            let mut to = window.find(("folder-node", 0usize)).bounds().center();
            to.y -= px(offset);
            window.drag(from, to, cx);
        })
        .unwrap();
        cx.run_until_parked();
        let nodes = vault.folders().unwrap();
        assert_eq!(nodes[0].name, "B");
        assert_eq!(nodes[1].parent.is_some(), offset == 0.);
    }
}

#[gpui_kit::test]
fn folder_unlock_enrollment(cx: &mut TestAppContext) {
    use gpui_kit::{EntityInputHandler, Focusable, component::WindowExt as _};
    let (_dir, handle, view) = motion_window(cx);
    let vault = cx.update(|cx| view.read(cx).vault.clone());
    vault
        .change_folder(shadow_notes::TagChange::Create {
            name: "Diary".into(),
            parent: None,
        })
        .unwrap();
    let id = vault.folders().unwrap()[0].id.clone();
    vault
        .protect_folder(&id, None, Some("private"), Tier::Low)
        .unwrap();
    cx.update_window(handle.into(), |_, window, cx| {
        view.update(cx, |v, cx| {
            v.refresh(cx);
            v.recovery.device = shadow_notes::DeviceSecurity::Compatible;
            v.go(Page::UnlockFolder(id.clone()), window, cx);
            v.fields
                .password
                .update(cx, |f, cx| f.set_value("incorrect", window, cx));
        });
        window.render_frame(cx);
        assert!(window.find("system-enable").visible());
        window.click("system-enable", cx);
        window.render_frame(cx);
        assert!(window.has_active_dialog(cx));
        let v = view.read(cx);
        assert!(v.fields.system.read(cx).text().len() == 0);
        assert!(v.fields.system.read(cx).focus_handle(cx).is_focused(window));
        window.click("system-save", cx);
        assert_eq!(
            view.read(cx).system_prompt.as_ref().unwrap().error,
            Some(i18n::tr("password_required"))
        );
        window.input("wrong!", cx);
        let field = view.read(cx).fields.system.clone();
        field.update(cx, |f, cx| {
            assert_eq!(
                f.text_for_range(0..6, &mut None, window, cx),
                Some("••••••".into())
            )
        });
        window.press("enter", cx);
    })
    .unwrap();
    cx.run_until_parked();
    cx.update_window(handle.into(), |_, window, cx| {
        window.render_frame(cx);
        let v = view.read(cx);
        assert!(!v.busy && !v.system_enabled && v.failure.is_none());
        assert_eq!(
            v.system_prompt.as_ref().unwrap().error,
            Some(i18n::tr("invalid_password"))
        );
        assert!(v.fields.system.read(cx).text().len() == 0);
        assert_eq!(v.fields.password.read(cx).value().as_str(), "incorrect");
        assert!(window.has_active_dialog(cx));
        window.input("retry", cx);
        window.press("escape", cx);
        assert!(!window.has_active_dialog(cx));
        let v = view.read(cx);
        assert!(v.system_prompt.is_none());
        assert_eq!(v.fields.system.read(cx).text().len(), 0);
        assert_eq!(v.fields.password.read(cx).value().as_str(), "incorrect");
        assert!(v.page == Page::UnlockFolder(id.clone()));
    })
    .unwrap();
    assert!(vault.folders().unwrap()[0].locked);
    assert!(!vault.system_enabled(&shadow_notes::SystemItem::Folder(id)));
}

#[gpui_kit::test]
fn system_prompt_preserves_password_forms(cx: &mut TestAppContext) {
    use gpui_kit::component::WindowExt as _;
    let (_dir, handle, view) = motion_window(cx);
    for page in [
        Page::NotePassword,
        Page::AttachmentPassword(super::AttachmentRef {
            id: "fixture".into(),
            name: "file".into(),
            protected: true,
        }),
    ] {
        cx.update_window(handle.into(), |_, window, cx| {
            cx.set_reduce_motion(true);
            view.update(cx, |v, cx| {
                v.draft.as_mut().unwrap().note.entry.protected = true;
                v.go(page.clone(), window, cx);
                v.system_enabled = true;
                v.fields
                    .old
                    .update(cx, |f, cx| f.set_value("existing", window, cx));
                v.fields
                    .password
                    .update(cx, |f, cx| f.set_value("pending", window, cx));
                v.fields
                    .confirm
                    .update(cx, |f, cx| f.set_value("confirm", window, cx));
            });
            window.render_frame(cx);
            window.click("system-enable", cx);
            window.render_frame(cx);
            assert!(window.has_active_dialog(cx));
            window.input("secret", cx);
            window.click("system-cancel", cx);
            window.render_frame(cx);
            assert!(!window.has_active_dialog(cx));
            let v = view.read(cx);
            assert!(v.system_enabled && v.system_prompt.is_none() && v.page == page);
            assert_eq!(v.fields.system.read(cx).text().len(), 0);
            assert_eq!(v.fields.old.read(cx).value().as_str(), "existing");
            assert_eq!(v.fields.password.read(cx).value().as_str(), "pending");
            assert_eq!(v.fields.confirm.read(cx).value().as_str(), "confirm");
        })
        .unwrap();
        cx.run_until_parked();
    }
}

#[gpui_kit::test]
fn system_prompt_cancel_returns_to_password(cx: &mut TestAppContext) {
    use gpui_kit::Focusable;
    let (_dir, handle, view) = motion_window(cx);
    cx.update_window(handle.into(), |_, window, cx| {
        view.update(cx, |v, cx| {
            v.go(Page::UnlockFolder("fixture".into()), window, cx);
            v.system_enabled = true;
            v.system_pending = true;
            v.work(
                window,
                cx,
                "system_failed",
                |_| anyhow::bail!("system_cancelled"),
                |_, (), _, _| unreachable!(),
            );
        });
        window.render_frame(cx);
    })
    .unwrap();
    cx.run_until_parked();
    cx.update_window(handle.into(), |_, window, cx| {
        window.render_frame(cx);
        window.render_frame(cx);
        let v = view.read(cx);
        assert!(!v.busy && !v.system_pending && v.failure.is_none());
        assert!(window.find("system-open").visible());
        assert!(window.find("unlock").visible());
        assert!(
            v.fields
                .password
                .read(cx)
                .focus_handle(cx)
                .is_focused(window)
        );
    })
    .unwrap();
}

#[gpui_kit::test]
fn system_prompt_on_entry(cx: &mut TestAppContext) {
    let (_dir, handle, view) = motion_window(cx);
    let file = super::AttachmentRef {
        id: "absent".into(),
        name: "test.png".into(),
        protected: true,
    };
    cx.update(|cx| {
        view.update(cx, |v, _| {
            v.draft
                .as_mut()
                .unwrap()
                .note
                .attachments
                .push(super::Attachment {
                    id: file.id.clone(),
                    name: file.name.clone(),
                    size: 1,
                    protected: true,
                })
        })
    });
    for page in [
        Page::UnlockFolder("absent".into()),
        Page::UnlockNote("absent".into()),
        Page::Media(file.clone()),
        Page::Export(file),
    ] {
        cx.update_window(handle.into(), |_, window, cx| {
            view.update(cx, |v, cx| {
                v.go(page.clone(), window, cx);
                assert!(!v.system_pending);
                // Simulate an enrollment disappearing between navigation and authentication.
                v.system_enabled = true;
                v.enter_page(window, cx);
                assert!(v.system_pending && v.busy);
            });
        })
        .unwrap();
        cx.run_until_parked();
        cx.update_window(handle.into(), |_, window, cx| {
            window.render_frame(cx);
            let v = view.read(cx);
            assert!(v.page == page && !v.busy && !v.system_pending && v.failure.is_some());
            assert!(window.find("system-open").visible());
        })
        .unwrap();
    }
}

#[cfg(target_os = "macos")]
#[gpui_kit::test]
fn app_system_switch_and_password_fallback(cx: &mut TestAppContext) {
    use gpui_kit::Focusable;
    if !shadow_notes::DeviceSecurity::current().supports_bound() {
        return;
    }
    let dir = tempfile::tempdir().unwrap();
    let vault = Arc::new(Vault::open(dir.path()).unwrap());
    let _key = vault.create_bound("fixture", Tier::Low).unwrap();
    if let Some(warning) = vault.compatibility_warning().unwrap() {
        warning.acknowledge().unwrap();
    }
    vault.set_app_unlock(false).unwrap();
    let files = || {
        std::fs::read_dir(dir.path())
            .unwrap()
            .map(|e| e.unwrap().path())
            .collect::<std::collections::BTreeSet<_>>()
    };
    let before = files();
    vault.set_app_unlock(true).unwrap();
    let added = files();
    let paths = added.difference(&before).collect::<Vec<_>>();
    assert_eq!(paths.len(), 1);
    assert_eq!(std::fs::metadata(paths[0]).unwrap().len(), 28);
    vault.lock().unwrap();
    drop(vault);
    let vault = Arc::new(Vault::open(dir.path()).unwrap());
    assert!(!vault.app_unlock_enabled());
    assert_eq!(vault.unlock_app_system().unwrap_err().to_string(), "locked");
    cx.update(init_ui);
    let mut desktop = None;
    let handle = cx.open_window(size(px(900.), px(580.)), |window, cx| {
        let view = cx.new(|cx| Desktop::new(vault.clone(), "auto".into(), window, cx));
        desktop = Some(view.clone());
        Root::new(view, window, cx)
    });
    let view = desktop.unwrap();
    cx.run_until_parked();
    cx.update_window(handle.into(), |_, window, cx| {
        window.render_frame(cx);
        let v = view.read(cx);
        assert!(v.failure.is_none() && !v.busy && !v.unlocked && !v.system_pending);
        assert!(
            v.fields
                .password
                .read(cx)
                .focus_handle(cx)
                .is_focused(window)
        );
        assert!(window.try_find("app-system-open").is_none());
        assert!(window.try_find("quick").is_none());
        window.input("fixture", cx);
        window.click("unlock", cx);
    })
    .unwrap();
    cx.run_until_parked();
    cx.update_window(handle.into(), |_, window, cx| {
        assert!(view.read(cx).unlocked && view.read(cx).app_system);
        window.click("lock", cx);
        window.render_frame(cx);
        let v = view.read(cx);
        assert!(v.page == Page::Auth && !v.unlocked);
        assert!(!v.busy && !v.system_pending);
        assert!(window.find("app-system-open").visible());
        assert!(
            v.fields
                .password
                .read(cx)
                .focus_handle(cx)
                .is_focused(window)
        );
        window.input("fixture", cx);
        window.click("unlock", cx);
    })
    .unwrap();
    cx.run_until_parked();
    cx.update_window(handle.into(), |_, window, cx| {
        assert!(view.read(cx).unlocked && view.read(cx).app_system);
        window.click("settings", cx);
        assert!(window.find("app-system-enable").visible());
        window.click("app-system-enable", cx);
    })
    .unwrap();
    cx.run_until_parked();
    assert!(!vault.app_unlock_enabled());
    cx.update_window(handle.into(), |_, window, cx| {
        view.update(cx, |v, cx| v.lock(window, cx));
        window.render_frame(cx);
        assert!(window.find("unlock").visible());
        assert!(window.try_find("app-system-open").is_none());
    })
    .unwrap();
}

#[gpui_kit::test]
fn switching_between_notes_relocks_nested_folders_and_replays_the_target(cx: &mut TestAppContext) {
    let (_dir, handle, view) = motion_window(cx);
    let vault = cx.update(|cx| view.read(cx).vault.clone());
    vault
        .change_folder(shadow_notes::TagChange::Create {
            name: "outer".into(),
            parent: None,
        })
        .unwrap();
    let outer = vault.folders().unwrap()[0].id.clone();
    vault
        .change_folder(shadow_notes::TagChange::Create {
            name: "inner".into(),
            parent: Some(outer.clone()),
        })
        .unwrap();
    let inner = vault.folders().unwrap()[1].id.clone();
    let mut note = shadow_notes::Note::default();
    note.entry.folder_id = Some(inner.clone());
    note.body = "protected body".into();
    let first = vault.save(&note).unwrap().entry.id;
    note.body = "next body".into();
    let second = vault.save(&note).unwrap().entry.id;
    vault
        .protect(&first, None, None, Some("first"), Tier::Low)
        .unwrap();
    vault
        .protect(&second, None, None, Some("second"), Tier::Low)
        .unwrap();
    vault
        .protect_folder(&inner, None, Some("inner"), Tier::Low)
        .unwrap();
    vault
        .protect_folder(&outer, None, Some("outer"), Tier::Low)
        .unwrap();
    vault.unlock_folder(&outer, "outer").unwrap();
    vault.unlock_folder(&inner, "inner").unwrap();
    let select = |cx: &mut TestAppContext, id: &str| {
        cx.update_window(handle.into(), |_, w, cx| {
            view.update(cx, |v, cx| v.select_note(id, w, cx))
        })
        .unwrap();
        cx.run_until_parked();
    };
    let submit = |cx: &mut TestAppContext, password: &str| {
        cx.update_window(handle.into(), |_, w, cx| {
            w.render_frame(cx);
            let field = view.read(cx).fields.password.entity_id();
            w.click(("input", field), cx);
            w.input(password, cx);
            w.click("unlock", cx);
        })
        .unwrap();
        cx.run_until_parked();
    };
    cx.update_window(handle.into(), |_, w, cx| {
        view.update(cx, |v, cx| {
            v.folder = super::Folder::Directory(inner.clone());
            v.refresh(cx);
            v.focus_note(vault.read(&first, Some("first")).unwrap(), w, cx);
        })
    })
    .unwrap();
    select(cx, &first);
    assert!(vault.cached(&first));
    select(cx, &second);
    assert!(!vault.cached(&first));
    assert!(vault.search("protected body").unwrap().is_empty());
    cx.update(|cx| {
        assert!(view.read(cx).page == Page::UnlockFolder(outer.clone()));
        assert!(view.read(cx).draft.is_none());
    });
    submit(cx, "bad");
    cx.update(|cx| assert!(view.read(cx).fields.password.read(cx).value().is_empty()));
    submit(cx, "outer");
    cx.update(|cx| assert!(view.read(cx).page == Page::UnlockFolder(inner.clone())));
    submit(cx, "inner");
    cx.update(|cx| assert!(view.read(cx).page == Page::UnlockNote(second.clone())));
    assert!(vault.read(&first, None).is_err());
    submit(cx, "second");
    cx.update(|cx| assert_eq!(view.read(cx).active_id(), Some(second.clone())));
    select(cx, &first);
    submit(cx, "outer");
    cx.update_window(handle.into(), |_, w, cx| {
        view.update(cx, |v, cx| v.back(w, cx))
    })
    .unwrap();
    assert!(vault.folders().unwrap()[0].locked);
    cx.update(|cx| {
        assert!(view.read(cx).route.is_none());
        assert!(view.read(cx).draft.is_none());
    });
}

#[gpui_kit::test]
fn lock_while_busy_finishes_after_work(cx: &mut TestAppContext) {
    let (_dir, handle, view) = motion_window(cx);
    cx.update_window(handle.into(), |_, window, cx| {
        view.update(cx, |v, cx| {
            v.work(window, cx, "storage_error", |_| Ok(()), |_, (), _, _| {});
            v.lock(window, cx);
            assert!(v.lock_pending);
        });
        window.render_frame(cx);
    })
    .unwrap();
    recovery_wait(&view, cx);
    cx.update(|cx| {
        let v = view.read(cx);
        assert!(!v.lock_pending && !v.unlocked && v.draft.is_none());
        assert!(v.vault.list().is_err());
    });
}

#[test]
fn new_password_character_limits() {
    for n in [0, 5, 6, 256, 257] {
        assert_eq!(
            crate::valid_new_password(&"語".repeat(n)),
            (6..=256).contains(&n)
        );
    }
    assert!(crate::valid_new_password("aB1%字🙂"));
}

#[cfg(target_os = "macos")]
#[gpui_kit::test]
fn note_copy_timeout_respects_newer_contents(cx: &mut TestAppContext) {
    use super::recovery::clipboard;
    let (_dir, handle, view) = motion_window(cx);
    for replace in [false, true] {
        cx.update_window(handle.into(), |_, window, cx| {
            view.update(cx, |v, cx| v.watch_copy(window, cx));
            clipboard::write("sample").unwrap();
        })
        .unwrap();
        cx.run_until_parked();
        assert_eq!(clipboard::text().as_deref(), Some("sample"));
        if replace {
            clipboard::write("later").unwrap();
        }
        cx.executor().advance_clock(Duration::from_secs(31));
        cx.run_until_parked();
        assert_eq!(clipboard::text().as_deref(), replace.then_some("later"));
    }
}

#[gpui_kit::test]
fn protected_history_includes_preedit_and_both_stacks(cx: &mut TestAppContext) {
    use gpui_kit::EntityInputHandler as _;
    let (_dir, handle, view) = motion_window(cx);
    cx.update_window(handle.into(), |_, window, cx| {
        let draft = view.read(cx).draft.as_ref().unwrap();
        let title = draft.title.clone();
        let body = draft.body.clone();
        let remarks = draft.remarks.clone();
        window.click(("input", title.entity_id()), cx);
        window.input("abc", cx);
        assert_eq!(title.read(cx).sealed_history_count(), Some(1));
        window.press("cmd-z", cx);
        assert!(title.read(cx).value().is_empty());
        assert_eq!(title.read(cx).sealed_history_count(), Some(1));
        window.press("cmd-shift-z", cx);
        assert_eq!(title.read(cx).value(), "abc");
        window.click(("input", remarks.entity_id()), cx);
        window.input("メモ", cx);
        assert!(
            remarks
                .read(cx)
                .sealed_history_count()
                .is_some_and(|n| n > 0)
        );
        window.click(("input", body.entity_id()), cx);
        body.update(cx, |s, cx| {
            s.replace_and_mark_text_in_range(None, "n", Some(1..1), window, cx);
            s.replace_and_mark_text_in_range(None, "ni", Some(2..2), window, cx);
            assert!(s.is_composing());
            assert!(s.sealed_history_count().is_some_and(|n| n > 0));
            s.replace_text_in_range(None, "你", window, cx);
        });
        assert_eq!(body.read(cx).value(), "你");
        window.press("cmd-z", cx);
        assert!(body.read(cx).value().is_empty());
        assert!(body.read(cx).sealed_history_count().is_some_and(|n| n > 0));
        window.press("cmd-shift-z", cx);
        assert_eq!(body.read(cx).value(), "你");
        window.press("cmd-z", cx);
        window.input("好", cx);
        window.press("cmd-shift-z", cx);
        assert_eq!(body.read(cx).value(), "好");
        assert_eq!(title.read(cx).value(), "abc");
        assert_eq!(remarks.read(cx).value(), "メモ");
    })
    .unwrap();
}

#[gpui_kit::test]
fn protected_history_surviving_widget_cannot_replay_after_note_switch(cx: &mut TestAppContext) {
    let (_dir, handle, view) = motion_window(cx);
    cx.update_window(handle.into(), |_, window, cx| {
        let old = view.read(cx).draft.as_ref().unwrap().body.clone();
        window.click(("input", old.entity_id()), cx);
        window.input("秘密", cx);
        window.press("cmd-z", cx);
        assert!(old.read(cx).value().is_empty());
        assert!(old.read(cx).sealed_history_count().unwrap() > 0);
        view.update(cx, |v, cx| {
            v.new_note(window, cx);
            let current = v.draft.as_mut().unwrap();
            assert_ne!(old.entity_id(), current.body.entity_id());
            // Deliberately reattach a stale widget after its owning draft was dropped.
            current.body = old.clone();
        });
        window.render_frame(cx);
        window.click(("input", old.entity_id()), cx);
        window.press("cmd-shift-z", cx);
        assert!(old.read(cx).value().is_empty());
    })
    .unwrap();
}

#[gpui_kit::test]
fn protected_history_failed_read_does_not_partially_replay(cx: &mut TestAppContext) {
    use gpui_kit::EntityInputHandler as _;
    use std::{cell::Cell, rc::Rc};
    let (_dir, handle, view) = motion_window(cx);
    cx.update_window(handle.into(), |_, window, cx| {
        let fail = Rc::new(Cell::new(false));
        let history = shadow_notes::BlockHistory::new([]).unwrap();
        let flag = fail.clone();
        let body = cx.new(|cx| {
            super::TextareaState::new(window, cx).protected_history(Rc::new(
                move |old, new, tokens| {
                    let read = history.seal_edit(old, new, tokens).unwrap();
                    let first = new == "a";
                    let flag = flag.clone();
                    Some(Rc::new(move |a, b, c| {
                        !(first && flag.get()) && read(a, b, c)
                    }))
                },
            ))
        });
        view.update(cx, |v, _| v.draft.as_mut().unwrap().body = body.clone());
        window.render_frame(cx);
        window.click(("input", body.entity_id()), cx);
        body.update(cx, |s, cx| {
            s.begin_undo_group();
            s.replace_text_in_range(None, "a", window, cx);
            s.replace_text_in_range(None, "b", window, cx);
            s.end_undo_group();
        });
        assert_eq!(body.read(cx).sealed_history_count(), Some(2));
        fail.set(true);
        window.press("cmd-z", cx);
        assert_eq!(body.read(cx).value(), "ab");
        fail.set(false);
        window.press("cmd-z", cx);
        assert!(body.read(cx).value().is_empty());
        window.press("cmd-shift-z", cx);
        assert_eq!(body.read(cx).value(), "ab");
    })
    .unwrap();
}

#[gpui_kit::test]
fn protected_history_seals_each_keystroke_once(cx: &mut TestAppContext) {
    use std::{cell::Cell, rc::Rc};
    let (_dir, handle, view) = motion_window(cx);
    cx.update_window(handle.into(), |_, window, cx| {
        let writes = Rc::new(Cell::new(0));
        let count = writes.clone();
        let history = shadow_notes::BlockHistory::new([]).unwrap();
        let body = cx.new(|cx| {
            super::TextareaState::new(window, cx).protected_history(Rc::new(
                move |old, new, tokens| {
                    count.set(count.get() + 1);
                    Some(Rc::new(history.seal_edit(old, new, tokens).ok()?))
                },
            ))
        });
        view.update(cx, |v, _| v.draft.as_mut().unwrap().body = body.clone());
        window.render_frame(cx);
        window.click(("input", body.entity_id()), cx);
        for (index, key) in ["a", "b", "c"].into_iter().enumerate() {
            window.input(key, cx);
            assert_eq!(writes.get(), index + 1);
            assert_eq!(body.read(cx).sealed_history_count(), Some(1));
        }
        window.press("cmd-z", cx);
        assert!(body.read(cx).value().is_empty());
        window.press("cmd-shift-z", cx);
        assert_eq!(body.read(cx).value(), "abc");
    })
    .unwrap();
}

#[gpui_kit::test]
fn incremental_snapshots_follow_silent_replacements_and_undo(cx: &mut TestAppContext) {
    use gpui_kit::EntityInputHandler;
    let (_dir, handle, view) = motion_window(cx);
    for step in 0..6 {
        cx.update_window(handle.into(), |_, window, cx| {
            let body = view.read(cx).draft.as_ref().unwrap().body.clone();
            match step {
                0 | 1 => {
                    let value = if step == 0 { "甲" } else { "乙" }.repeat(2048);
                    body.update(cx, |s, cx| {
                        s.set_value(value.clone(), window, cx);
                        s.set_selected_range(value.len()..value.len(), cx);
                        s.focus(window, cx);
                    });
                    window.render_frame(cx);
                    window.input("a", cx);
                }
                2 => window.input("b", cx),
                3 => window.press("cmd-z", cx),
                4 => window.press("cmd-shift-z", cx),
                _ => body.update(cx, |s, cx| {
                    s.replace_and_mark_text_in_range(None, "ni", Some(2..2), window, cx);
                    s.replace_text_in_range(None, "你", window, cx);
                }),
            }
        })
        .unwrap();
        cx.run_until_parked();
        cx.update_window(handle.into(), |_, _, cx| {
            let draft = view.read(cx).draft.as_ref().unwrap();
            let mut note = shadow_notes::Note::default();
            draft
                .snapshot
                .as_ref()
                .unwrap()
                .restore(&mut note, &|| false)
                .unwrap();
            assert_eq!(note.body, draft.body.read(cx).text().to_string());
            if step > 0 {
                assert!(note.body.starts_with('乙'));
            }
            if step == 5 {
                assert!(note.body.contains('你'));
            }
        })
        .unwrap();
    }
}

#[gpui_kit::test]
fn body_wraps_at_margin_after_leading_spaces(cx: &mut TestAppContext) {
    let (_dir, handle, view) = motion_window(cx);
    cx.update_window(handle.into(), |_, window, cx| {
        let body = view.read(cx).draft.as_ref().unwrap().body.clone();
        window.click(("input", body.entity_id()), cx);
        let text = format!("    {}\n    文", "自然段".repeat(42));
        window.input(&text, cx);
        window.render_frame(cx);
        let state = body.read(cx);
        assert_eq!(state.value().as_str(), text);
        let pos = |i| state.range_to_bounds(&(i..i)).unwrap().origin;
        let margin = pos(0);
        assert!(pos(4).x > margin.x);
        let continuation = text
            .char_indices()
            .take_while(|(_, c)| *c != '\n')
            .map(|(i, _)| pos(i))
            .find(|p| p.y > margin.y)
            .unwrap();
        assert_eq!(continuation.x, margin.x);
        assert_eq!(pos(text.rfind('文').unwrap()).x, pos(4).x);
    })
    .unwrap();
}

#[gpui_kit::test]
fn caret_draws_between_positions_without_delaying_text(cx: &mut TestAppContext) {
    let (_dir, handle, view) = motion_window(cx);
    cx.update_window(handle.into(), |_, window, _| window.activate_window())
        .unwrap();
    cx.run_until_parked();
    cx.update(|cx| cx.set_reduce_motion(false));
    let sample = |cx: &mut TestAppContext, action: &str| {
        cx.update_window(handle.into(), |_, window, cx| {
            let body = view.read(cx).draft.as_ref().unwrap().body.clone();
            match action {
                "focus" => window.click(("input", body.entity_id()), cx),
                "type" => window.input("W", cx),
                "left" | "right" | "backspace" => window.press(action, cx),
                "down" | "repeat" => {
                    window.dispatch_event(
                        gpui_kit::PlatformInput::KeyDown(gpui_kit::KeyDownEvent {
                            keystroke: gpui_kit::Keystroke::parse("backspace").unwrap(),
                            is_held: action == "repeat",
                            prefer_character_input: false,
                        }),
                        cx,
                    );
                }
                "release" => {
                    window.dispatch_event(
                        gpui_kit::PlatformInput::KeyUp(gpui_kit::KeyUpEvent {
                            keystroke: gpui_kit::Keystroke::parse("backspace").unwrap(),
                        }),
                        cx,
                    );
                }
                "seed" => window.input("中文测试文字", cx),
                "reduce" => {
                    cx.set_reduce_motion(true);
                    window.input("W", cx);
                }
                _ => {}
            }
            window.render_frame(cx);
            let state = body.read(cx);
            let target = state
                .prepaint_caret_geometry()
                .unwrap()
                .cursor_bounds()
                .scale(window.scale_factor());
            let drawn = window
                .painted_quads()
                .into_iter()
                .find(|q| {
                    (q.bounds.origin.y.0 - target.origin.y.0).abs() <= 1.0
                        && (q.bounds.size.width.0 - target.size.width.0).abs() <= 1.0
                        && (q.bounds.size.height.0 - target.size.height.0).abs() <= 1.0
                })
                .unwrap_or_else(|| {
                    panic!(
                        "missing caret at {action}, target={target:?}, active={}",
                        window.is_window_active()
                    )
                })
                .bounds;
            (state.value(), target.origin.x.0, drawn.origin.x.0)
        })
        .unwrap()
    };
    cx.executor().advance_clock(Duration::from_millis(200));
    let (_, start, _) = sample(cx, "focus");
    let (text, end, initial) = sample(cx, "type");
    assert_eq!(text, "W");
    assert!(
        end > start && (initial - start).abs() <= 1.0,
        "{start} {end} {initial}"
    );
    cx.executor().advance_clock(Duration::from_millis(16));
    let (_, _, middle) = sample(cx, "frame");
    assert!(middle > initial && middle < end, "{initial} {middle} {end}");
    cx.executor().advance_clock(Duration::from_millis(60));
    let (_, _, settled) = sample(cx, "frame");
    assert!((settled - end).abs() <= 1.0);
    for (action, from, to, ms) in [
        ("left", end, start, 75),
        ("right", start, end, 75),
        ("backspace", end, start, 50),
    ] {
        let (_, target, initial) = sample(cx, action);
        assert!(
            (initial - from).abs() <= 1.0 && (target - to).abs() <= 1.0,
            "{action}: {initial} -> {target}"
        );
        cx.executor().advance_clock(Duration::from_millis(ms + 1));
        let (_, _, settled) = sample(cx, "frame");
        assert!((settled - to).abs() <= 1.0);
    }
    sample(cx, "seed");
    cx.executor().advance_clock(Duration::from_millis(100));
    sample(cx, "frame");
    sample(cx, "down");
    cx.executor().advance_clock(Duration::from_millis(70));
    sample(cx, "frame");
    for expected in ["中文测试", "中文测", "中文"] {
        let (text, target, drawn) = sample(cx, "repeat");
        assert_eq!(text.as_str(), expected);
        assert!((target - drawn).abs() <= 1.0, "{target} != {drawn}");
        cx.executor().advance_clock(Duration::from_millis(20));
    }
    sample(cx, "release");
    cx.run_until_parked();
    cx.update_window(handle.into(), |_, window, cx| {
        let body = view.read(cx).draft.as_ref().unwrap().body.clone();
        let mut note = shadow_notes::Note::default();
        view.read(cx)
            .draft
            .as_ref()
            .unwrap()
            .snapshot
            .as_ref()
            .unwrap()
            .restore(&mut note, &|| false)
            .unwrap();
        assert_eq!(note.body, "中文");
        window.press("cmd-z", cx);
        assert_eq!(body.read(cx).value().as_str(), "中文测试文字");
        window.press("cmd-shift-z", cx);
        assert_eq!(body.read(cx).value().as_str(), "中文");
    })
    .unwrap();
    let (text, target, drawn) = sample(cx, "backspace");
    assert_eq!(text.as_str(), "中");
    assert!(drawn > target + 1.);
    sample(cx, "backspace");
    let (text, target, immediate) = sample(cx, "reduce");
    assert_eq!(text, "W");
    assert!((target - immediate).abs() <= 1.0);
}

#[cfg(target_os = "macos")]
#[gpui_kit::test]
fn suspend_flushes_edits_and_revokes_manual_unlock(cx: &mut TestAppContext) {
    let (_dir, handle, view) = motion_window(cx);
    cx.update_window(handle.into(), |_, window, cx| {
        view.update(cx, |v, cx| {
            let draft = v.draft.as_ref().unwrap();
            let id = draft.note.entry.id.clone();
            draft
                .body
                .update(cx, |s, cx| s.set_value("最后一行", window, cx));
            v.suspend_session(window, cx);
            assert!(v.page == Page::Auth && v.draft.is_none() && !v.unlocked);
            assert!(!v.app_system && !v.quick && !v.cold_pending);
            assert!(v.vault.list().is_err() && v.vault.quick_unlock().is_err());
            v.vault.unlock("fixture").unwrap();
            assert_eq!(v.vault.read(&id, None).unwrap().body, "最后一行");
            v.enter(window, cx);
            v.lock(window, cx);
            v.fields
                .password
                .update(cx, |s, cx| s.set_value("partial", window, cx));
            v.suspend_session(window, cx);
            assert!(v.fields.value(cx).is_empty());
            assert!(v.vault.quick_unlock().is_err() && v.vault.unlock_app_system().is_err());
        });
    })
    .unwrap();
}

#[cfg(target_os = "macos")]
#[gpui_kit::test]
fn suspend_during_work_finishes_cold(cx: &mut TestAppContext) {
    let (_dir, handle, view) = motion_window(cx);
    cx.update_window(handle.into(), |_, window, cx| {
        view.update(cx, |v, cx| {
            v.work(window, cx, "storage_error", |_| Ok(()), |_, (), _, _| {});
            v.suspend_session(window, cx);
            assert!(v.cold_pending && v.lock_pending);
        });
    })
    .unwrap();
    recovery_wait(&view, cx);
    cx.update(|cx| {
        let v = view.read(cx);
        assert!(!v.unlocked && !v.quick && !v.app_system && !v.cold_pending);
        assert!(v.vault.quick_unlock().is_err() && v.vault.list().is_err());
    });
}

#[cfg(target_os = "macos")]
#[gpui_kit::test]
fn suspend_discards_pending_picker_and_late_system_authorization(cx: &mut TestAppContext) {
    let (_dir, handle, view) = motion_window(cx);
    cx.update_window(handle.into(), |_, window, cx| {
        view.update(cx, |v, cx| {
            v.busy = true;
            v.picker_task = Some(cx.spawn(async |_, _| std::future::pending().await));
            v.suspend_session(window, cx);
            assert!(v.picker_task.is_none() && !v.busy && !v.unlocked);
            v.system_pending = true;
            v.work(
                window,
                cx,
                "unlock_failed",
                |vault| vault.unlock("fixture"),
                |_, (), _, _| panic!("stale system authorization"),
            );
            v.suspend_session(window, cx);
        });
    })
    .unwrap();
    recovery_wait(&view, cx);
    cx.update(|cx| {
        let v = view.read(cx);
        assert!(!v.cold_pending && !v.unlocked && !v.system_pending);
        assert!(v.vault.list().is_err());
    });
}

#[cfg(target_os = "macos")]
#[gpui_kit::test]
fn note_copy_is_local_and_lock_only_clears_our_copy(cx: &mut TestAppContext) {
    use super::recovery::clipboard;
    for replace in [false, true] {
        let (_dir, handle, view) = motion_window(cx);
        cx.update_window(handle.into(), |_, window, cx| {
            let body = view.read(cx).draft.as_ref().unwrap().body.clone();
            window.click(("input", body.entity_id()), cx);
            window.input("sample", cx);
            window.press("cmd-a", cx);
            window.press("cmd-c", cx);
        })
        .unwrap();
        cx.run_until_parked();
        assert_eq!(clipboard::text().as_deref(), Some("sample"));
        if replace {
            clipboard::write("later").unwrap();
        }
        cx.update_window(handle.into(), |_, window, cx| {
            view.update(cx, |v, cx| v.lock(window, cx));
        })
        .unwrap();
        assert_eq!(clipboard::text().as_deref(), replace.then_some("later"));
    }
}

#[gpui_kit::test]
fn inline_image_layout_properties_and_removal(cx: &mut TestAppContext) {
    use base64::Engine;
    let (_dir, handle, view) = motion_window(cx);
    let bytes = base64::engine::general_purpose::STANDARD.decode("iVBORw0KGgoAAAANSUhEUgAABAAAAAEAAQAAAAAFXjmJAAAANklEQVR42u3BAQEAAACCIP+vbkhAAQAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAADvBoEAAAFyQsiUAAAAAElFTkSuQmCC").unwrap();
    cx.update_window(handle.into(), |_, w, cx| {
        let body = view.read(cx).draft.as_ref().unwrap().body.clone();
        w.click(("input", body.entity_id()), cx);
        cx.write_to_clipboard(gpui_kit::ClipboardItem::new_image(
            &gpui_kit::Image::from_bytes(gpui_kit::ImageFormat::Png, bytes),
        ));
        w.dispatch_action(Box::new(super::input::Paste), cx);
    })
    .unwrap();
    for _ in 0..3 {
        cx.run_until_parked();
        cx.update_window(handle.into(), |_, w, cx| w.render_frame(cx))
            .unwrap();
    }
    cx.update_window(handle.into(), |_, w, cx| {
        w.press("enter", cx);
        w.input("after", cx);
        w.render_frame(cx);
        let b = w.find(("inline", 0usize)).bounds();
        assert!(
            b.size.width > px(100.) && b.size.width <= px(1024.),
            "{b:?}"
        );
        assert!((b.size.height * 4. - b.size.width).abs() < px(4.), "{b:?}");
        let body = view.read(cx).draft.as_ref().unwrap().body.read(cx);
        let i = body.value().len();
        let end = body.range_to_bounds(&(i..i)).unwrap();
        assert!(end.origin.y >= b.bottom(), "{end:?} {b:?}");
        w.click("markdown", cx);
        w.render_frame(cx);
        assert!(w.find(("inline", 0usize)).bounds().size.width > px(100.));
        w.click("preview", cx);
        w.render_frame(cx);
        let preview = w.find(("inline", 0usize)).bounds();
        assert!(
            preview.size.width > px(100.)
                && (preview.size.height * 4. - preview.size.width).abs() < px(4.),
            "{preview:?}"
        );
        w.click("edit", cx);
        w.render_frame(cx);
        w.right_click(("inline", 0usize), cx);
    })
    .unwrap();
    cx.run_until_parked();
    cx.update_window(handle.into(), |_, w, cx| {
        w.render_frame(cx);
        assert!(w.find("popup-menu").visible());
        w.press("down", cx);
        w.press("enter", cx);
        w.render_frame(cx);
        assert!(matches!(
            view.read(cx).page,
            Page::AttachmentProperties(_, Some((1024, 256)))
        ));
        w.press("escape", cx);
        w.render_frame(cx);
    })
    .unwrap();
    cx.run_until_parked();
    cx.update_window(handle.into(), |_, w, cx| {
        w.render_frame(cx);
        // Opening properties before the first thumbnail finishes must still
        // recover the original dimensions from the smaller properties preview.
        view.update(cx, |v, cx| {
            let file = super::AttachmentRef::from(&v.draft.as_ref().unwrap().note.attachments[0]);
            v.go(Page::AttachmentProperties(file, None), w, cx);
        });
        w.render_frame(cx);
    })
    .unwrap();
    cx.run_until_parked();
    cx.update_window(handle.into(), |_, w, cx| {
        w.render_frame(cx);
        let pic = view
            .read(cx)
            .media
            .thumbnails
            .values()
            .next()
            .unwrap()
            .as_ref()
            .unwrap();
        assert_eq!(pic.original, Some((1024, 256)));
        assert!(pic.image.size(0).width.0 <= 96);
        w.press("escape", cx);
        w.render_frame(cx);
    })
    .unwrap();
    cx.run_until_parked();
    cx.update_window(handle.into(), |_, w, cx| {
        w.render_frame(cx);
        view.update(cx, |v, cx| {
            let marker = shadow_notes::reference(&v.draft.as_ref().unwrap().note.attachments[0].id);
            v.change_tasks(format!("{marker}after{marker}\nend"), w, cx);
        });
        w.render_frame(cx);
        let state = view.read(cx).draft.as_ref().unwrap().body.read(cx);
        let second = state.tokens()[1].range().start;
        let first = w.find(("inline", 0usize)).bounds();
        let next = w.find(("inline", second)).bounds();
        assert!(next.origin.y >= first.bottom(), "{first:?} {next:?}");
        w.right_click(("inline", 0usize), cx);
    })
    .unwrap();
    cx.run_until_parked();
    cx.update_window(handle.into(), |_, w, cx| {
        w.render_frame(cx);
        w.press("up", cx);
        w.press("enter", cx);
        w.render_frame(cx);
        assert!(matches!(view.read(cx).page, Page::RemoveInline(_)));
        w.click("remove_attachment", cx);
    })
    .unwrap();
    cx.run_until_parked();
    cx.update_window(handle.into(), |_, w, cx| {
        w.render_frame(cx);
        let v = view.read(cx);
        let draft = v.draft.as_ref().unwrap();
        let saved = v.vault.read(&draft.note.entry.id, None).unwrap();
        assert!(saved.attachments.is_empty());
        assert_eq!(saved.body.trim(), "after\nend");
    })
    .unwrap();
}

#[gpui_kit::test]
fn sidebar_collapse_keeps_list_and_breadcrumb_navigation(cx: &mut TestAppContext) {
    use gpui_kit::{MouseButton::Left, test::TestEventExt};
    let (_dir, handle, view) = motion_window(cx);
    let vault = cx.update(|cx| view.read(cx).vault.clone());
    vault
        .change_folder(shadow_notes::TagChange::Create {
            name: "Parent".into(),
            parent: None,
        })
        .unwrap();
    let parent = vault.folders().unwrap()[0].id.clone();
    vault
        .change_folder(shadow_notes::TagChange::Create {
            name: "Child".into(),
            parent: Some(parent),
        })
        .unwrap();
    cx.update_window(handle.into(), |_, w, cx| {
        view.update(cx, |v, cx| v.refresh(cx));
        w.render_frame(cx);
        let before = w.find(("folder-node", 0usize)).bounds();
        w.click(("folder", 6usize), cx);
        w.render_frame(cx);
        w.click("new_note", cx);
        w.render_frame(cx);
        let id = view.read(cx).active_id().unwrap();
        let new_note = w.find("new_note").bounds();
        let toggle = w.find("collapse").bounds();
        assert!(toggle.right() < new_note.origin.x);
        assert_eq!(toggle.center().y, new_note.center().y);
        let left = new_note.origin.x;
        w.click("collapse", cx);
        w.render_frame(cx);
        w.render_frame(cx);
        assert!(w.try_find(("folder-node", 0usize)).is_none());
        assert!(w.find("new_note").bounds().origin.x < left);
        assert_eq!(view.read(cx).active_id(), Some(id));
        let button = w.find("collapse").bounds();
        let at = gpui_kit::point(button.right() + px(14.), button.center().y);
        w.pointer_move(at, None, cx);
        w.pointer_down(at, Left, cx);
        w.pointer_up(at, Left, cx);
        w.render_frame(cx);
        assert!(matches!(view.read(cx).folder, super::library::Folder::All));
        w.click("collapse", cx);
        w.render_frame(cx);
        w.render_frame(cx);
        assert_eq!(before, w.find(("folder-node", 0usize)).bounds());
        assert_eq!(w.find("new_note").bounds().origin.x, left);
    })
    .unwrap();
}

#[gpui_kit::test]
fn markdown_toolbar_and_shortcuts_keep_utf8_and_history(cx: &mut TestAppContext) {
    let (_dir, handle, view) = motion_window(cx);
    cx.update_window(handle.into(), |_, w, cx| {
        let body = view.read(cx).draft.as_ref().unwrap().body.clone();
        w.click(("input", body.entity_id()), cx);
        w.input("中文🙂", cx);
        w.press("cmd-a", cx);
        w.press("cmd-b", cx);
        assert_eq!(body.read(cx).value(), "中文🙂");
        w.click("markdown", cx);
        w.render_frame(cx);
        w.click(("input", body.entity_id()), cx);
        w.press("cmd-a", cx);
        w.render_frame(cx);
        assert!(w.find("format-bar").visible());
        w.click("fmt-bold", cx);
        w.render_frame(cx);
        assert_eq!(body.read(cx).value(), "**中文🙂**");
        w.press("cmd-z", cx);
        w.render_frame(cx);
        assert_eq!(body.read(cx).value(), "中文🙂");
        w.press("cmd-a", cx);
        w.press("cmd-i", cx);
        w.render_frame(cx);
        assert_eq!(body.read(cx).value(), "*中文🙂*");
        w.press("cmd-i", cx);
        assert_eq!(body.read(cx).value(), "中文🙂");
        w.press("cmd-alt-2", cx);
        w.render_frame(cx);
        assert_eq!(body.read(cx).value(), "## 中文🙂");
        w.press("cmd-s", cx);
        let app = view.read(cx);
        let note = app.vault.read(&app.active_id().unwrap(), None).unwrap();
        assert_eq!(note.body, "## 中文🙂");
        w.click("preview", cx);
        w.render_frame(cx);
        assert!(w.try_find("format-bar").is_none());
    })
    .unwrap();
}

#[gpui_kit::test]
fn markdown_dropdown_follows_selection_and_shortcuts_respect_focus(cx: &mut TestAppContext) {
    let (_dir, handle, view) = motion_window(cx);
    cx.update_window(handle.into(), |_, w, cx| {
        w.click("markdown", cx);
        w.render_frame(cx);
        let draft = view.read(cx).draft.as_ref().unwrap();
        let body = draft.body.clone();
        let title = draft.title.entity_id();
        w.click(("input", body.entity_id()), cx);
        w.input("段落", cx);
        w.press("cmd-a", cx);
        w.render_frame(cx);
        w.click("title", cx);
        w.render_frame(cx);
        w.render_frame(cx);
        assert!(w.find("popup-menu").visible());
        w.press("down", cx);
        w.press("down", cx);
        w.press("enter", cx);
        w.render_frame(cx);
        assert_eq!(body.read(cx).value(), "# 段落");
        w.click(("input", title), cx);
        w.press("cmd-b", cx);
        w.render_frame(cx);
        assert_eq!(body.read(cx).value(), "# 段落");
    })
    .unwrap();
}

#[gpui_kit::test]
fn markdown_preedit_and_readonly_keep_source(cx: &mut TestAppContext) {
    use gpui_kit::EntityInputHandler as _;
    let (_dir, handle, view) = motion_window(cx);
    cx.update_window(handle.into(), |_, w, cx| {
        w.click("markdown", cx);
        w.render_frame(cx);
        let body = view.read(cx).draft.as_ref().unwrap().body.clone();
        w.click(("input", body.entity_id()), cx);
        body.update(cx, |s, cx| {
            s.replace_and_mark_text_in_range(None, "ni", Some(2..2), w, cx)
        });
        view.update(cx, |v, cx| {
            v.format_body(super::format::Format::Bold, w, cx)
        });
        assert!(body.read(cx).is_composing());
        assert_eq!(body.read(cx).value(), "ni");
        body.update(cx, |s, cx| s.replace_text_in_range(None, "你", w, cx));
        w.render_frame(cx);
        w.press("cmd-a", cx);
        view.update(cx, |v, cx| {
            let ids = std::collections::BTreeSet::from([v.active_id().unwrap()]);
            v.batch(ids, shadow_notes::NoteAction::ReadOnly(true), w, cx);
        });
    })
    .unwrap();
    cx.run_until_parked();
    cx.update_window(handle.into(), |_, w, cx| {
        w.render_frame(cx);
        let d = view.read(cx).draft.as_ref().unwrap();
        assert!(d.note.entry.read_only);
        let body = d.body.clone();
        w.click(("input", body.entity_id()), cx);
        w.press("cmd-a", cx);
        w.render_frame(cx);
        assert!(w.try_find("format-bar").is_none());
        w.press("cmd-b", cx);
        assert_eq!(body.read(cx).value(), "你");
    })
    .unwrap();
}

#[gpui_kit::test]
fn markdown_font_preferences_roundtrip_and_palette(cx: &mut TestAppContext) {
    let (_dir, handle, view) = motion_window(cx);
    cx.update_window(handle.into(), |_, w, cx| {
        w.click("markdown", cx);
        w.render_frame(cx);
        let body = view.read(cx).draft.as_ref().unwrap().body.clone();
        w.click(("input", body.entity_id()), cx);
        w.input("abc", cx);
        w.press("cmd-a", cx);
        w.press("cmd-shift-;", cx);
        w.render_frame(cx);
        assert!(view.read(cx).palette.is_some());
        w.input(&i18n::tr("bold"), cx);
    })
    .unwrap();
    cx.run_until_parked();
    cx.update_window(handle.into(), |_, w, cx| {
        w.render_frame(cx);
        let palette = view.read(cx).palette.as_ref().unwrap().read(cx);
        assert_eq!(palette.query(cx).as_ref(), i18n::tr("bold"));
        assert!(palette.selected_index().is_some());
        w.press("enter", cx);
    })
    .unwrap();
    cx.run_until_parked();
    cx.update_window(handle.into(), |_, w, cx| {
        let body = view.read(cx).draft.as_ref().unwrap().body.clone();
        assert!(view.read(cx).palette.is_none());
        w.render_frame(cx);
        assert_eq!(body.read(cx).value(), "**abc**");
        w.press("cmd-s", cx);
        w.press("cmd-,", cx);
        w.render_frame(cx);
        w.click("appearance", cx);
        w.render_frame(cx);
        w.click("font_weight", cx);
        w.render_frame(cx);
        w.press("up", cx);
        w.press("enter", cx);
        w.render_frame(cx);
        let v = view.read(cx);
        let a = v.vault.list_preferences().appearance;
        assert_eq!(a.weight, 3);
        assert_eq!(
            v.vault.read(&v.active_id().unwrap(), None).unwrap().body,
            "**abc**"
        );
    })
    .unwrap();
}

#[gpui_kit::test]
fn markdown_source_offsets_follow_caret_and_edits(cx: &mut TestAppContext) {
    let (_dir, handle, view) = motion_window(cx);
    cx.update_window(handle.into(), |_, w, cx| {
        w.click("markdown", cx);
        w.render_frame(cx);
        let body = view.read(cx).draft.as_ref().unwrap().body.clone();
        w.click(("input", body.entity_id()), cx);
        w.input("**text** tail", cx);
        w.render_frame(cx);
        let width = |cx: &gpui_kit::App| body.read(cx).range_to_bounds(&(0..8)).unwrap().size.width;
        assert_eq!(body.read(cx).value(), "**text** tail");
        let hidden = width(cx);
        for _ in 0..10 {
            w.press("left", cx);
        }
        w.render_frame(cx);
        assert!(
            width(cx) > hidden,
            "hidden {hidden:?} visible {:?} caret {:?}",
            width(cx),
            body.read(cx).cursor()
        );
        w.press("cmd-a", cx);
        w.input("text text abc", cx);
        w.render_frame(cx);
        assert!(width(cx) > hidden);
        w.dispatch_action(Box::new(super::NoteFiles), cx);
    })
    .unwrap();
    cx.run_until_parked();
    cx.update_window(handle.into(), |_, w, cx| {
        w.render_frame(cx);
        assert!(view.read(cx).page == Page::Attachments);
    })
    .unwrap();
}

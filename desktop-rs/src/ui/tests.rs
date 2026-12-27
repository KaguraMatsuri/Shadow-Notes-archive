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
    assert!(vault.read(&id, None).unwrap().body.is_empty());
    cx.executor().advance_clock(Duration::from_millis(705));
    cx.run_until_parked();
    assert_eq!(vault.read(&id, None).unwrap().body, BODY);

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
    assert!(vault.list().is_err());
    vault.unlock("fixture").unwrap();
    let note = vault.read(&id, None).unwrap();
    assert!(note.entry.pinned);
    assert_eq!(note.entry.title, "Draft");
    assert_eq!(note.body, BODY);
    vault.lock().unwrap();
}

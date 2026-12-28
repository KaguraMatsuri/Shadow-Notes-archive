//! Shared business logic for the native desktop client, CLI and isolated tests.
rust_i18n::i18n!("locales", fallback = "en_US");
mod auth;
mod backup;
mod crypto;
pub mod i18n;
pub mod import;
mod store;
mod vault;
pub use backup::{BackupState, BackupStatus, Targets, WebDav};
pub use crypto::Tier;
pub use vault::{
    Appearance, Attachment, CompatibilityWarning, Entry, ExportedNote, ListPreferences, Media,
    MigrationPrompt, Note, NoteAction, NoteOrder, PasteAt, PasteFile, TagChange, TagInfo,
    TrashPlan, Vault, reference, references,
};

pub fn data_dir() -> anyhow::Result<std::path::PathBuf> {
    let dirs = directories::ProjectDirs::from("io.github", "kaguramatsuri", "shadownotes")
        .ok_or_else(|| anyhow::anyhow!("storage_error"))?;
    let path = dirs.data_local_dir().to_owned();
    store::private_directory(&path)?;
    Ok(path)
}

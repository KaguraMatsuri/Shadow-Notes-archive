//! Shared business logic for the native desktop client, CLI and isolated tests.
rust_i18n::i18n!("locales", fallback = "en_US");
mod auth;
mod backup;
mod crypto;
mod draft;
pub use draft::{BlockHistory, SealedDraft};
pub mod i18n;
pub mod import;
#[cfg(unix)]
pub mod ipc;
mod store;
mod vault;
pub use auth::device::DeviceSecurity;
#[cfg(target_os = "macos")]
pub use auth::device::folder_available;
pub use backup::{BackupState, BackupStatus, Targets, WebDav, local_candidates};
pub use crypto::Tier;
pub use store::AttachmentTransfer;
pub use vault::{
    Appearance, Attachment, CompatibilityWarning, CopyPermit, Entry, ExportedNote, ListPreferences,
    Media, MigrationPrompt, Note, NoteAction, NoteOrder, PasteAt, PasteFile, RecoverySetup,
    Rotation, SystemItem, TagChange, TagInfo, TrashPlan, UpgradePassword, Vault, reference,
    references,
};

pub fn data_dir() -> anyhow::Result<std::path::PathBuf> {
    let dirs = directories::ProjectDirs::from("io.github", "kaguramatsuri", "shadownotes")
        .ok_or_else(|| anyhow::anyhow!("storage_error"))?;
    let path = dirs.data_local_dir().to_owned();
    store::private_directory(&path)?;
    Ok(path)
}

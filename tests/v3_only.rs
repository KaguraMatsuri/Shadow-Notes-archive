// Run with the shipping feature set, independently of legacy test fixtures.
#![cfg(not(feature = "desktop-tests"))]
use shadow_notes::{Tier, Vault};

#[test]
fn shipping_library_rejects_legacy_creation_and_open() -> anyhow::Result<()> {
    let dir = tempfile::tempdir()?;
    let vault = Vault::open(dir.path().join("vault"))?;
    for result in [
        vault.create("fixture", Tier::Low),
        vault.create_with_recovery("fixture", Tier::Low).map(drop),
    ] {
        assert_eq!(result.unwrap_err().to_string(), "legacy_vault");
        assert!(!vault.exists());
    }
    let head = vault.storage_path().join("current");
    let data = format!(
        r#"{{"header":{{"version":2}},"index":"{}"}}"#,
        "a".repeat(80)
    );
    std::fs::write(&head, &data)?;
    assert_eq!(
        vault.unlock_desktop("fixture").err().unwrap().to_string(),
        "legacy_vault"
    );
    assert_eq!(std::fs::read_to_string(&head)?, data);
    assert!(vault.list().is_err());
    Ok(())
}

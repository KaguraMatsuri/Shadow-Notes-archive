//! The saved preference is a choice, not the last language detected on this device.
use anyhow::{Result, ensure};
use chrono::{DateTime, Local};
use icu_locale_core::Locale;
use icu_plurals::{PluralCategory, PluralRules};
use rust_i18n::t;
use std::{fs, path::Path, sync::LazyLock};

const DEFAULT: &str = "en_US";
const AUTO: &str = "auto";
const SUPPORTED: [(&str, &str); 12] = [
    ("zh_CN", "简体中文"),
    ("en_US", "English"),
    ("ja_JP", "日本語"),
    ("de_DE", "Deutsch"),
    ("sv_SE", "Svenska"),
    ("ru_RU", "Русский"),
    ("uk_UA", "Українська"),
    ("ko_KR", "한국어"),
    ("fr_FR", "Français"),
    ("pt_BR", "Português (Brasil)"),
    ("es_LA", "Español (Latinoamérica)"),
    ("tr_TR", "Türkçe"),
];

fn supported(code: &str) -> Option<&'static str> {
    SUPPORTED
        .iter()
        .find(|(id, _)| *id == code)
        .map(|&(id, _)| id)
}

fn matching_language(tag: &str) -> Option<&'static str> {
    let language = tag.trim().split(['-', '_', '.', '@']).next()?;
    SUPPORTED.iter().map(|&(code, _)| code).find(|code| {
        code.split_once('_')
            .is_some_and(|(base, _)| base.eq_ignore_ascii_case(language))
    })
}

pub fn resolve_language(
    preference: &str,
    system: impl IntoIterator<Item = impl AsRef<str>>,
) -> &'static str {
    supported(preference)
        .or_else(|| {
            system
                .into_iter()
                .find_map(|tag| matching_language(tag.as_ref()))
        })
        .unwrap_or(DEFAULT)
}

pub fn set_language(preference: &str) -> &'static str {
    let locale = resolve_language(preference, sys_locale::get_locales());
    rust_i18n::set_locale(locale);
    locale
}

pub fn active_locale() -> &'static str {
    supported(&rust_i18n::locale()).unwrap_or(DEFAULT)
}

/// Language names stay in their own language. Only the automatic option changes.
pub fn languages() -> &'static [(&'static str, &'static str)] {
    static AUTO_LABELS: LazyLock<[String; SUPPORTED.len()]> =
        LazyLock::new(|| SUPPORTED.map(|(code, _)| t!("auto", locale = code).into_owned()));
    static OPTIONS: LazyLock<Vec<Vec<(&str, &str)>>> = LazyLock::new(|| {
        AUTO_LABELS
            .iter()
            .map(|label| {
                std::iter::once((AUTO, label.as_str()))
                    .chain(SUPPORTED)
                    .collect()
            })
            .collect()
    });
    let current = active_locale();
    let index = SUPPORTED
        .iter()
        .position(|&(code, _)| code == current)
        .expect("active locale is supported");
    &OPTIONS[index]
}

fn read_preference(path: &Path) -> String {
    path.symlink_metadata()
        .ok()
        .filter(|meta| meta.is_file() && meta.len() <= 16)
        .and_then(|_| fs::read_to_string(path).ok())
        .and_then(|value| supported(value.trim()))
        .unwrap_or(AUTO)
        .to_owned()
}

fn write_preference(path: &Path, preference: &str) -> Result<()> {
    ensure!(
        preference == AUTO || supported(preference).is_some(),
        "invalid_data"
    );
    crate::store::atomic(path, preference.as_bytes())
}

pub fn load_preference() -> String {
    crate::data_dir()
        .map(|dir| read_preference(&dir.join("language")))
        .unwrap_or_else(|_| AUTO.to_owned())
}

pub fn save_preference(preference: &str) -> Result<()> {
    write_preference(&crate::data_dir()?.join("language"), preference)
}

pub fn tr(key: &str) -> String {
    t!(key, locale = active_locale()).into_owned()
}

fn plural_form(locale: &str, count: usize) -> &'static str {
    // ICU data can be thread-local. Parse each of our locale identifiers at most once.
    thread_local! {
        static PLURALS: [std::cell::OnceCell<PluralRules>; SUPPORTED.len()] =
            const { [const { std::cell::OnceCell::new() }; SUPPORTED.len()] };
    }
    let index = SUPPORTED
        .iter()
        .position(|&(code, _)| code == locale)
        .expect("supported locale");
    let category = PLURALS.with(|rules| {
        rules[index]
            .get_or_init(|| {
                let tag = if locale == "es_LA" {
                    "es-419".to_owned()
                } else {
                    locale.replace('_', "-")
                };
                let id: Locale = tag.parse().expect("valid bundled locale");
                PluralRules::try_new_cardinal(id.into()).expect("bundled cardinal rules")
            })
            .category_for(count)
    });
    match category {
        PluralCategory::One => "one",
        PluralCategory::Few => "few",
        // In the Romance translations, exact millions use the same noun form as other plurals.
        PluralCategory::Many if matches!(locale, "ru_RU" | "uk_UA") => "many",
        _ => "other",
    }
}

fn translated_count(locale: &str, key: &str, count: usize) -> String {
    let key = format!("{key}.{}", plural_form(locale, count));
    t!(key.as_str(), locale = locale, count = count).into_owned()
}

pub fn tr_count(key: &str, count: usize) -> String {
    translated_count(active_locale(), key, count)
}

pub fn format_date(unix_seconds: i64) -> String {
    let Some(date) = DateTime::from_timestamp(unix_seconds, 0) else {
        return String::new();
    };
    date.with_timezone(&Local)
        .format(&tr("date_format"))
        .to_string()
}

#[cfg(test)]
mod tests {
    use super::*;
    use chrono::NaiveDate;
    use std::collections::BTreeSet;

    const COUNTS: [&str; 4] = [
        "notes_count",
        "attachments_count",
        "tags_count",
        "warning_count",
    ];

    #[test]
    fn automatic_language_follows_system_order_but_manual_wins() {
        let system = ["nl-BE", "uk-UA", "de-AT"];
        assert_eq!(resolve_language(AUTO, system), "uk_UA");
        assert_eq!(resolve_language("ja_JP", system), "ja_JP");
        assert_eq!(resolve_language(AUTO, ["ZH-Hans-CN"]), "zh_CN");
        assert_eq!(resolve_language(AUTO, ["sv_SE.UTF-8"]), "sv_SE");
        assert_eq!(resolve_language(AUTO, ["ko"]), "ko_KR");
        assert_eq!(resolve_language(AUTO, ["nn-NO", "C"]), DEFAULT);
        assert_eq!(resolve_language(AUTO, std::iter::empty::<&str>()), DEFAULT);
    }

    #[test]
    fn saves_the_choice_not_the_detected_language() -> Result<()> {
        let dir = tempfile::tempdir()?;
        let path = dir.path().join("language");
        assert_eq!(read_preference(&path), AUTO);
        write_preference(&path, "sv_SE")?;
        assert_eq!(
            resolve_language(&read_preference(&path), ["en-US"]),
            "sv_SE"
        );
        assert!(write_preference(&path, "../de_DE").is_err());
        assert_eq!(read_preference(&path), "sv_SE");
        write_preference(&path, AUTO)?;
        assert_eq!(
            resolve_language(&read_preference(&path), ["ja-JP"]),
            "ja_JP"
        );
        assert_eq!(
            resolve_language(&read_preference(&path), ["ru-RU"]),
            "ru_RU"
        );
        fs::write(&path, [0xff])?;
        assert_eq!(read_preference(&path), AUTO);
        Ok(())
    }

    #[test]
    fn each_catalog_has_its_own_complete_menu_dates_and_counts() {
        let backend = crate::_rust_i18n_backend();
        assert_eq!(languages().len(), 13);
        assert_eq!(languages()[0], (AUTO, tr("auto").as_str()));
        assert_eq!(backend.available_locales().len(), SUPPORTED.len());
        let common_keys = |code: &str| {
            backend
                .messages_for_locale(code)
                .unwrap()
                .into_iter()
                .filter(|(k, _)| !COUNTS.contains(&k.split('.').next().unwrap()))
                .map(|(k, v)| {
                    assert!(!v.trim().is_empty(), "{code}/{k}");
                    k.into_owned()
                })
                .collect::<BTreeSet<_>>()
        };
        let expected = common_keys(DEFAULT);
        assert!(expected.contains("gpui_component.Input.Cut"));
        assert!(expected.contains("gpui_component.Input.Show Password"));
        let initial = rust_i18n::locale().to_string();
        for (code, _) in SUPPORTED {
            assert_eq!(set_language(code), code);
            assert_eq!(active_locale(), code);
            assert_eq!(languages()[0].1, backend.translate(code, "auto").unwrap());
            assert_eq!(tr("unlock"), backend.translate(code, "unlock").unwrap());
            assert_eq!(common_keys(code), expected, "{code}");
            let style = backend.translate(code, "date_format").unwrap();
            let date = NaiveDate::from_ymd_opt(2024, 2, 29)
                .unwrap()
                .format(&style)
                .to_string();
            assert!(
                date.contains("2024") && date.contains("29"),
                "{code}/{date}"
            );
            for key in COUNTS {
                for count in [0, 1, 2, 5, 11, 21, 22, 25, 1_000_000] {
                    let id = format!("{key}.{}", plural_form(code, count));
                    let message = backend
                        .translate(code, &id)
                        .unwrap_or_else(|| panic!("{code}/{id} missing"));
                    assert_eq!(message.matches("%{count}").count(), 1, "{code}/{id}");
                    assert_eq!(
                        tr_count(key, count),
                        message.replace("%{count}", &count.to_string())
                    );
                }
            }
        }
        rust_i18n::set_locale(&initial);
    }

    #[test]
    fn quantity_changes_the_ending_and_can_follow_the_noun() {
        for code in ["ru_RU", "uk_UA"] {
            assert_eq!(
                [1, 2, 5, 11, 21, 22].map(|n| plural_form(code, n)),
                ["one", "few", "many", "many", "one", "few"]
            );
        }
        assert_eq!(translated_count("ru_RU", "notes_count", 22), "22 заметки");
        assert_eq!(translated_count("uk_UA", "notes_count", 11), "11 нотаток");
        assert_eq!(translated_count("ko_KR", "notes_count", 3), "노트 3개");
        assert_eq!(translated_count("sv_SE", "notes_count", 1), "1 anteckning");
        assert_eq!(
            translated_count("sv_SE", "notes_count", 2),
            "2 anteckningar"
        );
    }
}

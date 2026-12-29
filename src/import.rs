//! Read-only Standard Notes backup preview. No extraction, network access or vault writes.
mod files;
mod protocol;
mod super_note;
#[cfg(test)]
mod tests;

use anyhow::{Context, Result, ensure};
use serde_json::Value;
use std::{
    collections::{BTreeSet, HashMap, HashSet},
    fs::File,
    io::{Read, Seek},
    path::Path,
};
use zeroize::{Zeroize, ZeroizeOnDrop, Zeroizing};
use zip::ZipArchive;

pub struct Preview {
    pub notes: Vec<ImportedNote>,
    pub warnings: Vec<String>,
}

#[derive(ZeroizeOnDrop)]
pub struct ImportedNote {
    pub id: String,
    pub title: String,
    pub body: String,
    pub format: String,
    pub tags: Vec<String>,
    pub original: Option<String>,
    pub attachments: Vec<ImportedAttachment>,
    pub created_at: Option<String>,
    pub updated_at: Option<String>,
    pub archived: bool,
    pub pinned: bool,
    pub trashed: bool,
    pub protected: bool,
}

#[derive(Zeroize, ZeroizeOnDrop)]
pub struct ImportedAttachment {
    pub id: String,
    pub name: String,
    pub mime: String,
    pub bytes: Vec<u8>,
}

// The preview is held in memory. Bound both compressed inputs and decoded output.
const MANIFEST_LIMIT: u64 = 128 * 1024 * 1024;
const PREVIEW_LIMIT: usize = 512 * 1024 * 1024;

fn read_bounded(reader: impl Read, limit: u64) -> Result<Zeroizing<Vec<u8>>> {
    let mut bytes = Zeroizing::new(Vec::new());
    reader
        .take(limit + 1)
        .read_to_end(&mut bytes)
        .context("import_invalid")?;
    ensure!(bytes.len() as u64 <= limit, "import_limit");
    Ok(bytes)
}

fn manifest(path: &Path) -> Result<Value> {
    let mut file = File::open(path).context("import_invalid")?;
    let meta = file.metadata().context("import_invalid")?;
    ensure!(meta.is_file(), "import_invalid");
    ensure!(meta.len() <= PREVIEW_LIMIT as u64, "import_limit");
    let mut magic = [0; 4];
    file.read_exact(&mut magic).context("import_invalid")?;
    file.rewind().context("import_invalid")?;
    let bytes = if &magic == b"PK\x03\x04" {
        // ArchiveManager localizes the manifest's name. Items/ holds duplicate exports.
        let mut zip = ZipArchive::new(file).context("import_invalid")?;
        let mut root = None;
        for (index, name) in zip.file_names().enumerate() {
            let name = name.context("import_invalid")?;
            if !name.contains(['/', '\\']) && (name.ends_with(".txt") || name.ends_with(".json")) {
                ensure!(root.replace(index).is_none(), "import_invalid");
            }
        }
        let entry = zip
            .by_index(root.context("import_invalid")?)
            .context("import_invalid")?;
        ensure!(entry.size() <= MANIFEST_LIMIT, "import_limit");
        read_bounded(entry, MANIFEST_LIMIT)?
    } else {
        ensure!(meta.len() <= MANIFEST_LIMIT, "import_limit");
        read_bounded(file, MANIFEST_LIMIT)?
    };
    serde_json::from_slice(bytes.strip_prefix(b"\xef\xbb\xbf").unwrap_or(&bytes))
        .map_err(|_| anyhow::anyhow!("import_invalid"))
}

fn references(content: &Value) -> impl Iterator<Item = (&str, &str)> {
    content["references"]
        .as_array()
        .into_iter()
        .flatten()
        .filter_map(|r| Some((r["uuid"].as_str()?, r["content_type"].as_str()?)))
}

fn is_file(kind: &str) -> bool {
    matches!(kind, "File" | "SN|File")
}

fn field<'a>(object: &'a Value, name: &str) -> Result<&'a str> {
    object[name]
        .as_str()
        .filter(|s| !s.is_empty())
        .context("import_invalid")
}

fn consume(budget: &mut usize, amount: usize) -> Result<()> {
    *budget = budget.checked_sub(amount).context("import_limit")?;
    Ok(())
}

struct Tag<'a> {
    title: &'a str,
    parent: Option<&'a str>,
}

// Standard Notes ItemManager.getTagLongTitle renders the parent chain with '/'.
fn tag_title(tags: &HashMap<&str, Tag<'_>>, id: &str) -> Result<String> {
    let mut path = Vec::new();
    let mut visited = HashSet::new();
    let mut current = Some(id);
    while let Some(id) = current {
        let Some(tag) = tags.get(id) else { break };
        ensure!(visited.insert(id), "import_invalid");
        path.push(tag.title);
        current = tag.parent;
    }
    path.reverse();
    Ok(path.join("/"))
}

pub fn preview(path: &Path, password: &str, attachments: Option<&Path>) -> Result<Preview> {
    let mut backup = manifest(path)?;
    let mut warnings = BTreeSet::new();
    let mut budget = PREVIEW_LIMIT;
    let items = protocol::read_items(&mut backup, password, &mut warnings)?;
    let mut tags = HashMap::new();
    let mut files = HashMap::new();
    let mut links: HashMap<&str, Vec<&str>> = HashMap::new();

    // Both Tag → Note and File → Note are stored on the linked item, not the note.
    for item in &items.0 {
        let id = field(item, "uuid")?;
        let kind = field(item, "content_type")?;
        let content = &item["content"];
        match kind {
            "Tag" => {
                let parent = content["references"]
                    .as_array()
                    .into_iter()
                    .flatten()
                    .find(|r| r["reference_type"] == "TagToParentTag")
                    .and_then(|r| r["uuid"].as_str());
                tags.insert(
                    id,
                    Tag {
                        title: field(content, "title")?,
                        parent,
                    },
                );
            }
            t if is_file(t) => {
                files.insert(id, content);
            }
            _ => continue,
        }
        for (note, _) in references(content).filter(|(_, t)| *t == "Note") {
            links.entry(note).or_default().push(id);
        }
    }

    let mut notes = Vec::new();
    let mut linked_files = HashSet::new();
    let mut attachments = files::Attachments::new(attachments, password);
    for item in items.0.iter().filter(|i| i["content_type"] == "Note") {
        let id = field(item, "uuid")?;
        let content = &item["content"];
        let mut tag_ids = BTreeSet::new();
        let mut file_ids = BTreeSet::new();
        for (target, kind) in
            references(content).chain(links.get(id).into_iter().flatten().map(|&k| (k, "")))
        {
            if tags.contains_key(target) {
                tag_ids.insert(target);
            } else if is_file(kind) || files.contains_key(target) {
                file_ids.insert(target.to_owned());
            }
        }
        let mut tag_names = BTreeSet::new();
        for tag in tag_ids {
            let name = tag_title(&tags, tag)?;
            consume(&mut budget, name.len())?;
            tag_names.insert(name);
        }
        let title = content["title"].as_str().unwrap_or_default().to_owned();
        let text = content["text"].as_str().context("import_invalid")?;
        let editor = content["editorIdentifier"].as_str().unwrap_or_default();
        let kind = content["noteType"].as_str().unwrap_or_default();
        let (format, body, original) = match kind {
            _ if kind == "super" || editor == "com.standardnotes.super-editor" => (
                "markdown",
                super_note::markdown(text, &mut file_ids, &mut warnings),
                Some(text.to_owned()),
            ),
            _ if kind == "markdown" || editor.contains("markdown") => {
                ("markdown", text.to_owned(), None)
            }
            _ if matches!(kind, "task" | "checklist")
                || editor == "org.standardnotes.simple-task-editor" =>
            {
                ("checklist", text.to_owned(), None)
            }
            "" | "plain-text" | "code" => ("plain", text.to_owned(), None),
            _ => {
                warnings.insert("import_unsupported_item");
                ("plain", text.to_owned(), Some(text.to_owned()))
            }
        };
        consume(
            &mut budget,
            body.len() + title.len() + original.as_ref().map_or(0, String::len),
        )?;
        let mut restored = Vec::new();
        for uuid in file_ids {
            let file = attachments.read(&uuid, files.get(uuid.as_str()).copied(), &mut budget)?;
            if let Some(file) = file {
                restored.push(file);
            } else {
                warnings.insert("import_missing_attachment");
            }
            linked_files.insert(uuid);
        }
        notes.push(ImportedNote {
            id: id.to_owned(),
            title,
            body,
            format: format.to_owned(),
            original,
            tags: tag_names.into_iter().collect(),
            attachments: restored,
            created_at: item["created_at"].as_str().map(str::to_owned),
            updated_at: item["updated_at"].as_str().map(str::to_owned),
            archived: content["archived"] == true,
            pinned: content["pinned"] == true,
            trashed: content["trashed"] == true,
            protected: content["protected"] == true,
        });
    }
    if files.keys().any(|&id| !linked_files.contains(id)) {
        warnings.insert("import_unlinked_attachment");
    }
    Ok(Preview {
        notes,
        warnings: warnings.into_iter().map(str::to_owned).collect(),
    })
}

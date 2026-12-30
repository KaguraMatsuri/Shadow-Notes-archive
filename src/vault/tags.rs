use super::*;

#[derive(Clone, Serialize, Deserialize, Zeroize)]
pub(super) struct Tag {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    position: Option<usize>,
    name: String,
    pub(super) parent: Option<String>,
}
impl Drop for Tag {
    fn drop(&mut self) {
        self.zeroize();
    }
}

#[derive(Clone, Zeroize, serde::Serialize, serde::Deserialize)]
pub struct TagInfo {
    pub id: String,
    pub name: String,
    pub parent: Option<String>,
    pub path: String,
    pub protected: bool,
    pub locked: bool,
}

#[derive(serde::Serialize, serde::Deserialize)]
pub enum TagChange {
    Create {
        parent: Option<String>,
        name: String,
    },
    Rename {
        id: String,
        name: String,
    },
    Move {
        id: String,
        parent: Option<String>,
    },
    Delete(String),
}

impl Catalog {
    // Follow parent IDs iteratively so even corrupt cycles never recurse.
    pub(super) fn paths(nodes: &BTreeMap<String, Tag>) -> Result<BTreeMap<String, String>> {
        let mut paths = BTreeMap::<String, String>::new();
        let mut unique = BTreeSet::new();
        for id in nodes.keys() {
            let mut chain = Vec::new();
            let mut cursor = Some(id);
            while let Some(at) = cursor {
                if paths.contains_key(at) {
                    break;
                }
                ensure!(chain.len() < nodes.len(), "invalid_data");
                let tag = nodes.get(at).context("not_found")?;
                chain.push((at, tag));
                cursor = tag.parent.as_ref();
            }
            let mut path = cursor.map(|k| paths[k].clone()).unwrap_or_default();
            for (key, tag) in chain.into_iter().rev() {
                if !path.is_empty() {
                    path.push('/');
                }
                path.push_str(&tag.name);
                ensure!(unique.insert(path.clone()), "already_exists");
                paths.insert(key.clone(), path.clone());
            }
        }
        Ok(paths)
    }
    pub(super) fn validate_folders(&self) -> Result<()> {
        Self::paths(&self.folders)?;
        ensure!(
            self.rows.values().all(|row| row
                .entry
                .folder_id
                .as_ref()
                .is_none_or(|id| self.folders.contains_key(id))),
            "invalid_data"
        );
        Ok(())
    }
    // Legacy imports use slash-separated long titles. Preserve ambiguous old
    // strings verbatim instead of silently coalescing unrelated tags.
    pub(super) fn index_tags(&mut self) -> Result<()> {
        let paths = Self::paths(&self.tags)?;
        let mut reverse: BTreeMap<_, _> = paths.into_iter().map(|(id, path)| (path, id)).collect();
        for row in self.rows.values_mut() {
            row.tag_ids.clear();
            for path in &row.entry.tags {
                if !reverse.contains_key(path) {
                    let mut parent = None;
                    let mut full = String::new();
                    let segments = if path.split('/').any(str::is_empty) {
                        vec![path.as_str()]
                    } else {
                        path.split('/').collect()
                    };
                    for name in segments {
                        if !full.is_empty() {
                            full.push('/');
                        }
                        full.push_str(name);
                        let id = reverse.entry(full.clone()).or_insert_with(|| {
                            let id = fresh_id();
                            self.tags.insert(
                                id.clone(),
                                Tag {
                                    position: None,
                                    name: name.into(),
                                    parent: parent.clone(),
                                },
                            );
                            id
                        });
                        parent = Some(id.clone());
                    }
                }
                row.tag_ids
                    .push(reverse.get(path).context("invalid_data")?.clone());
            }
        }
        Ok(())
    }
}
impl Vault {
    pub fn tags(&self) -> Result<Vec<TagInfo>> {
        let mut guard = self.state()?;
        let catalog = &guard.room()?.catalog;
        Self::list_nodes(&catalog.tags)
    }
    pub fn folders(&self) -> Result<Vec<TagInfo>> {
        let mut guard = self.state()?;
        let catalog = &guard.room()?.catalog;
        let mut list = Self::list_nodes(&catalog.folders)?;
        for folder in &mut list {
            if let Some(lock) = catalog.locks.get(&folder.id) {
                folder.protected = true;
                folder.locked = lock.locked();
            }
        }
        Ok(list)
    }
    fn list_nodes(nodes: &BTreeMap<String, Tag>) -> Result<Vec<TagInfo>> {
        let mut list = Vec::new();
        for (id, path) in Catalog::paths(nodes)? {
            let t = &nodes[&id];
            list.push(TagInfo {
                id,
                name: t.name.clone(),
                parent: t.parent.clone(),
                path,
                protected: false,
                locked: false,
            });
        }
        // Keep each branch contiguous, even when its parent moves.
        let mut children = BTreeMap::new();
        for node in list.drain(..) {
            children
                .entry(node.parent.clone())
                .or_insert_with(Vec::new)
                .push(node);
        }
        for siblings in children.values_mut() {
            siblings.sort_by(|a, b| {
                let rank = |t: &TagInfo| nodes[&t.id].position.unwrap_or(usize::MAX);
                rank(b).cmp(&rank(a)).then_with(|| b.name.cmp(&a.name))
            });
        }
        let mut stack = children.remove(&None).unwrap_or_default();
        while let Some(node) = stack.pop() {
            if let Some(mut kids) = children.remove(&Some(node.id.clone())) {
                stack.append(&mut kids);
            }
            list.push(node);
        }
        Ok(list)
    }
    /// None appends to the chosen parent. An anchor is a sibling, never a path.
    pub fn place_folder(
        &self,
        id: &str,
        parent: Option<String>,
        anchor: Option<(&str, bool)>,
    ) -> Result<()> {
        let mut guard = self.state()?;
        let room = guard.room()?;
        let mut next = room.catalog.clone();
        let moved = next.folders.get(id).context("not_found")?.parent != parent;
        if moved {
            next.parent_key(&room.root, Some(id))?;
            next.parent_key(&room.root, parent.as_deref())?;
            Self::edit_nodes(
                &mut next.folders,
                TagChange::Move {
                    id: id.to_owned(),
                    parent: parent.clone(),
                },
                None,
            )?;
            next.validate_folders()?;
        }
        let mut siblings: Vec<_> = Self::list_nodes(&next.folders)?
            .into_iter()
            .filter(|n| n.parent == parent && n.id != id)
            .map(|n| n.id)
            .collect();
        let at = match anchor {
            Some((other, after)) => {
                siblings
                    .iter()
                    .position(|v| v == other)
                    .context("invalid_target")?
                    + usize::from(after)
            }
            None => siblings.len(),
        };
        siblings.insert(at, id.to_owned());
        for (i, sibling) in siblings.iter().enumerate() {
            next.folders.get_mut(sibling).context("not_found")?.position = Some(i);
        }
        self.commit_folders(room, next, moved)
    }
    pub fn change_folder(&self, change: TagChange) -> Result<()> {
        let mut guard = self.state()?;
        let room = guard.room()?;
        let mut next = room.catalog.clone();
        let mut child_parent = None;
        match &change {
            TagChange::Create { parent, .. } => {
                next.parent_key(&room.root, parent.as_deref())?;
            }
            TagChange::Move { id, parent } => {
                next.parent_key(&room.root, Some(id))?;
                next.parent_key(&room.root, parent.as_deref())?;
            }
            TagChange::Delete(id) => {
                ensure!(!next.locks.contains_key(id), "locked");
            }
            TagChange::Rename { id, .. } => {
                next.parent_key(&room.root, Some(id))?;
            }
        }
        if let TagChange::Delete(id) = &change {
            child_parent = next.folders.get(id).context("not_found")?.parent.clone();
            // Keep the original General behavior outside protected subtrees.
            let protected = next.parent_key(&room.root, child_parent.as_deref())? != &*room.root;
            for row in next.rows.values_mut() {
                if row.entry.folder_id.as_ref() == Some(id) {
                    row.entry.folder_id = if protected {
                        child_parent.clone()
                    } else {
                        None
                    };
                }
            }
        }
        Self::edit_nodes(&mut next.folders, change, child_parent)?;
        next.validate_folders()?;
        self.commit_folders(room, next, true)
    }
    fn commit_folders(&self, room: &mut Room, mut next: Catalog, rebind: bool) -> Result<()> {
        let mut obsolete = vec![];
        if rebind && !next.locks.is_empty() {
            for id in next.rebind(&room.catalog, &room.root)? {
                obsolete.push(self.touch_record_in(room, &room.catalog, &id)?.0);
            }
        }
        room.commit(self, next, None)?;
        for path in obsolete {
            let _ = fs::remove_file(path);
        }
        Ok(())
    }
    fn edit_nodes(
        nodes: &mut BTreeMap<String, Tag>,
        change: TagChange,
        child_parent: Option<String>,
    ) -> Result<()> {
        let clean = |name: String| -> Result<String> {
            let name = name.trim();
            ensure!(!name.is_empty() && !name.contains('/'), "invalid_data");
            Ok(name.to_owned())
        };
        let mut touched = Vec::new();
        match change {
            TagChange::Create { parent, name } => {
                let id = fresh_id();
                nodes.insert(
                    id.clone(),
                    Tag {
                        position: None,
                        parent,
                        name: clean(name)?,
                    },
                );
                touched.push(id);
            }
            TagChange::Rename { id, name } => {
                nodes.get_mut(&id).context("not_found")?.name = clean(name)?;
                touched.push(id);
            }
            TagChange::Move { id, parent } => {
                nodes.get_mut(&id).context("not_found")?.parent = parent;
                touched.push(id);
            }
            TagChange::Delete(id) => {
                nodes.remove(&id).context("not_found")?;
                for (child, t) in nodes.iter_mut() {
                    if t.parent.as_ref() == Some(&id) {
                        t.parent.clone_from(&child_parent);
                        touched.push(child.clone());
                    }
                }
            }
        }
        for id in touched {
            let tag = &nodes[&id];
            let name = tag.name.to_lowercase();
            ensure!(
                !nodes.iter().any(|(other, t)| other != &id
                    && tag.parent == t.parent
                    && t.name.to_lowercase() == name),
                "already_exists"
            );
        }
        Ok(())
    }
    pub fn change_tag(&self, change: TagChange) -> Result<()> {
        let mut guard = self.state()?;
        let room = guard.room()?;
        let mut next = room.catalog.clone();
        if let TagChange::Delete(id) = &change {
            for row in next.rows.values_mut() {
                row.tag_ids.retain(|v| v != id);
            }
        }
        Self::edit_nodes(&mut next.tags, change, None)?;
        let paths = Catalog::paths(&next.tags)?;
        for row in next.rows.values_mut() {
            row.entry.tags = row
                .tag_ids
                .iter()
                .map(|id| paths.get(id).cloned().context("invalid_data"))
                .collect::<Result<_>>()?;
        }
        room.commit(self, next, None)
    }
}
#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn hierarchy_survives_reopen_and_rejects_cycles() -> Result<()> {
        let dir = tempfile::tempdir()?;
        let v = Vault::open(dir.path())?;
        v.create("fixture", Tier::Low)?;
        let mut note = Note::default();
        note.entry.tags = vec!["A/B/C".into()];
        let id = v.save(&note)?.entry.id;
        let tags = v.tags()?;
        assert_eq!(tags.len(), 3);
        let a = tags[0].id.clone();
        let b = tags[1].id.clone();
        let c = tags[2].id.clone();
        assert!(
            v.change_tag(TagChange::Move {
                id: a.clone(),
                parent: Some(c.clone())
            })
            .is_err()
        );
        assert!(
            v.change_tag(TagChange::Create {
                parent: None,
                name: "a".into()
            })
            .is_err()
        );
        v.change_tag(TagChange::Rename {
            id: b.clone(),
            name: "東京".into(),
        })?;
        assert_eq!(v.list()?[0].tags, ["A/東京/C"]);
        v.change_tag(TagChange::Move {
            id: c.clone(),
            parent: Some(a.clone()),
        })?;
        assert_eq!(v.list()?[0].tags, ["A/C"]);
        v.change_tag(TagChange::Delete(a))?;
        v.change_tag(TagChange::Create {
            parent: Some(b),
            name: "empty".into(),
        })?;
        drop(v);
        let v = Vault::open(dir.path())?;
        v.unlock("fixture")?;
        assert_eq!(v.read(&id, None)?.entry.tags, ["C"]);
        assert!(v.tags()?.iter().any(|t| t.id == c && t.parent.is_none()));
        assert!(v.tags()?.iter().any(|t| t.path == "東京/empty"));
        v.verify()
    }
    #[test]
    fn independent_copy_preserves_nested_passwords_and_latest_tags() -> Result<()> {
        let tmp = tempfile::tempdir()?;
        let dir = tmp.path().join("vault");
        let v = Vault::open(&dir)?;
        v.create("fixture", Tier::Low)?;
        let n = Note {
            body: "  original\t\n".into(),
            remarks: "private".into(),
            entry: Entry {
                tags: vec!["A".into()],
                ..Default::default()
            },
            ..Default::default()
        };
        let id = v.save(&n)?.entry.id;
        let asset = tmp.path().join("picture.jpg");
        fs::write(&asset, vec![9; store::CHUNK + 8])?;
        let file = v.add_attachment(&id, &asset, Some("file"), Tier::Low)?;
        v.protect(&id, None, None, Some("source"), Tier::Low)?;
        v.lock()?;
        v.unlock("fixture")?;
        assert!(v.duplicate_note(&id, "copy", Tier::Low).is_err());
        v.read(&id, Some("source"))?;
        assert!(v.duplicate_note(&id, "", Tier::Low).is_err());
        let copy = v.duplicate_note(&id, "copy", Tier::Low)?;
        assert_ne!(copy.entry.id, id);
        let cid = copy.entry.id;
        v.change_notes(&BTreeSet::from([id.clone()]), &NoteAction::Trash(true))?;
        v.purge(&id)?;
        v.lock()?;
        v.unlock("fixture")?;
        assert!(v.read(&cid, Some("source")).is_err());
        assert!(v.read(&cid, None).is_err());
        let mut opened = v.read(&cid, Some("copy"))?;
        assert_eq!(opened.body, n.body);
        assert_eq!(opened.remarks, n.remarks);
        opened.body.push('!');
        v.save(&opened)?;
        assert!(v.attachment_range(&cid, &file.id, None, 0..1).is_err());
        let end = store::CHUNK as u64;
        assert_eq!(
            v.attachment_range(&cid, &file.id, Some("file"), end - 1..end + 2)?
                .as_slice(),
            [9, 9, 9]
        );
        v.protect(&cid, Some(&file.id), Some("file"), Some("new"), Tier::Low)?;
        v.change_tag(TagChange::Rename {
            id: v.tags()?[0].id.clone(),
            name: "B".into(),
        })?;
        let path = tmp.path().join("portable");
        v.export_note(&cid, Some("copy"), "export", Tier::Low, &path)?;
        let exported = ExportedNote::open(&path, "export", Some("copy"))?;
        assert_eq!(exported.note()?.entry.tags, ["B"]);
        assert_eq!(
            exported
                .attachment_range(&file.id, Some("new"), 0..1)?
                .as_slice(),
            [9]
        );
        v.verify()
    }

    #[test]
    fn legacy_copy_survives_deleting_source() -> Result<()> {
        let tmp = tempfile::tempdir()?;
        let v = Vault::open(tmp.path().join("vault"))?;
        v.create_version("app", Tier::Low, 1)?;
        let source = v.save(&Note::default())?.entry.id;
        let file = tmp.path().join("legacy");
        fs::write(&file, b"private")?;
        let part = v.add_attachment(&source, &file, Some("resource"), Tier::Low)?;
        let copy = v.duplicate_note(&source, "copy", Tier::Low)?.entry.id;
        v.change_notes(&BTreeSet::from([source.clone()]), &NoteAction::Trash(true))?;
        v.purge(&source)?;
        v.lock()?;
        v.unlock("app")?;
        v.read(&copy, Some("copy"))?;
        let out = tmp.path().join("out");
        assert!(v.export_attachment(&copy, &part.id, None, &out).is_err());
        v.export_attachment(&copy, &part.id, Some("resource"), &out)?;
        assert_eq!(fs::read(out)?, b"private");
        v.verify()
    }
}

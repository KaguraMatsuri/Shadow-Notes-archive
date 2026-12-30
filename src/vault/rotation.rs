// Stage immutable objects without holding the session mutex across prompts.
// The original revision, location and cancellation token guard final publication.
use super::*;
use folders::FolderLock;

#[derive(Serialize, Deserialize, zeroize::ZeroizeOnDrop)]
pub struct Rotation {
    #[zeroize(skip)]
    pub item: Option<SystemItem>,
    pub old: Option<String>,
    pub new: Option<String>,
    #[zeroize(skip)]
    pub tier: Tier,
}

impl Rotation {
    pub fn new(item: Option<SystemItem>, old: Option<&str>, new: Option<&str>, tier: Tier) -> Self {
        Self {
            item,
            old: old.map(str::to_owned),
            new: new.map(str::to_owned),
            tier,
        }
    }
}

impl Vault {
    pub fn rotate(
        &self,
        edit: &Rotation,
        recovery: Option<(&mut RecoverySetup, &[u8; 32])>,
        ask: impl FnMut(UpgradePassword<'_>) -> Result<Zeroizing<String>>,
    ) -> Result<()> {
        self.rotate_on(edit, recovery, ask, &device::System)
    }
    pub(super) fn rotate_on(
        &self,
        edit: &Rotation,
        recovery: Option<(&mut RecoverySetup, &[u8; 32])>,
        mut ask: impl FnMut(UpgradePassword<'_>) -> Result<Zeroizing<String>>,
        device: &dyn device::Device,
    ) -> Result<()> {
        let old = edit.old.as_deref();
        let new = edit.new.as_deref();
        let tier = edit.tier;
        if let Some(password) = new {
            super::check_new_password(password)?;
        }
        ensure!(
            edit.item.is_some() || recovery.is_some() || new.is_some(),
            "password_required"
        );
        ensure!(recovery.is_none() || edit.item.is_none(), "invalid_target");
        let (mut before, root, revision, dir, cancel, loaded, master) = {
            let mut guard = self.state()?;
            let room = guard.room()?;
            ensure!(room.binding.is_some(), "unsupported");
            let loaded = match &edit.item {
                Some(SystemItem::Attachment(id, _)) => {
                    Some(room.cache.get(id).context("locked")?.key.clone())
                }
                _ => None,
            };
            (
                room.catalog.clone(),
                LockedKey::from(room.root.clone()),
                room.header.revision,
                self.storage_path(),
                room.cancelled.clone(),
                loaded,
                room.header.clone(),
            )
        };
        let stopped = || cancel.load(Ordering::Acquire);
        let mut prompt = |request: UpgradePassword<'_>| {
            ensure!(!stopped(), "locked");
            let answer = ask(request)?;
            ensure!(!stopped(), "locked");
            Ok(answer)
        };
        let mut staged = codec::Unpublished::default();
        let mut edited = None;
        let mut next_root = None;
        let mut next;
        let mut updated = Vec::new();
        match &edit.item {
            Some(SystemItem::Note(id)) | Some(SystemItem::Attachment(id, _)) => {
                next = before.clone();
                let row = next.rows.get_mut(id).context("not_found")?;
                let parent = before.parent_key(&root, row.entry.folder_id.as_deref())?;
                let ctx = note_context(id);
                let (k, fresh, change) = if let Some(SystemItem::Attachment(_, file)) = &edit.item {
                    ensure!(!row.entry.read_only && !row.entry.trashed, "locked");
                    let k = loaded.context("locked")?;
                    let key = (**k).clone();
                    (
                        key.clone(),
                        key,
                        Some(codec::Change {
                            id: file,
                            old,
                            new,
                            tier,
                        }),
                    )
                } else {
                    let key = row.key.unlock(parent, &ctx, old)?;
                    let fresh = crypto::new_key();
                    row.key = Envelope::new(parent, &ctx, new, tier, &fresh)?;
                    row.entry.protected = new.is_some();
                    if new.is_some() {
                        row.snippet.zeroize();
                    }
                    (key, fresh, None)
                };
                let reader = codec::Reader::open(&dir, &before.rows[id], &k)?;
                codec::Rewrite {
                    reader: &reader,
                    old: &k,
                    new: &fresh,
                    dir: &dir,
                    stopped: &stopped,
                }
                .store(row, change, &mut staged, &mut prompt)?;
                let text = codec::Reader::open(&dir, row, &fresh)?.text(&fresh, &stopped)?;
                if !row.entry.protected {
                    row.snippet = snippet(&text);
                }
                edited = Some((id.clone(), Loaded::new(fresh, text)));
            }
            scope => {
                let target = if let Some(SystemItem::Folder(id)) = scope {
                    let parent = before.folders.get(id).context("not_found")?.parent.clone();
                    before.seal_except(parent.as_deref())?;
                    next = before.clone();
                    if let Some(lock) = before.locks.get(id) {
                        let key = lock.envelope.unlock(
                            before.outer_key(&root, id)?,
                            &folders::context(id),
                            old,
                        )?;
                        before.expand(id, key.clone())?;
                        next.expand(id, key)?;
                    } else {
                        ensure!(old.is_none() && new.is_some(), "invalid_target");
                    }
                    if let Some(pw) = new {
                        let fresh = crypto::new_key();
                        let envelope = Envelope::new(
                            next.outer_key(&root, id)?,
                            &folders::context(id),
                            Some(pw),
                            tier,
                            &fresh,
                        )?;
                        next.locks.insert(
                            id.clone(),
                            FolderLock {
                                key: Some(Arc::new(fresh.into())),
                                envelope,
                                contents: vec![],
                                objects: BTreeSet::new(),
                            },
                        );
                    } else {
                        next.locks.remove(id);
                    }
                    Some(id)
                } else {
                    let verified = master
                        .master
                        .unlock(&master.id.to_string(), old.context("password_required")?)?;
                    ensure!(verified == *root, "invalid_password");
                    before.seal_except(None)?;
                    next = before.clone();
                    next_root = Some(LockedKey::from(crypto::new_key()));
                    None
                };
                let dest = next_root.as_ref().unwrap_or(&root);
                let affected = |cat: &Catalog, folder: Option<&str>| -> Result<bool> {
                    Ok(match target {
                        Some(id) => cat.ancestors(folder)?.contains(id),
                        None => true,
                    })
                };
                loop {
                    let mut found = None;
                    for (id, lock) in &before.locks {
                        if lock.locked() && affected(&before, Some(id))? {
                            found = Some(id.clone());
                            break;
                        }
                    }
                    let Some(id) = found else { break };
                    let paths = Catalog::paths(&before.folders)?;
                    let secret = prompt(UpgradePassword::Folder(
                        paths.get(&id).context("invalid_data")?,
                    ))?;
                    let ctx = folders::context(&id);
                    let envelope = &before.locks[&id].envelope;
                    let k = envelope.unlock(before.outer_key(&root, &id)?, &ctx, Some(&secret))?;
                    let fresh = crypto::new_key();
                    let renewed =
                        envelope.renew(next.outer_key(dest, &id)?, &ctx, Some(&secret), &fresh)?;
                    before.expand(&id, k.clone())?;
                    next.expand(&id, k)?;
                    let lock = next.locks.get_mut(&id).context("invalid_data")?;
                    lock.key = Some(Arc::new(fresh.into()));
                    lock.envelope = renewed;
                }
                for (id, row) in &before.rows {
                    ensure!(!stopped(), "locked");
                    let folder = row.entry.folder_id.as_deref();
                    if !affected(&before, folder)? {
                        continue;
                    }
                    let pw = row
                        .key
                        .protected()
                        .then(|| prompt(UpgradePassword::Note(&row.entry.title)))
                        .transpose()?;
                    let pw = pw.as_ref().map(|s| s.as_str());
                    let ctx = note_context(id);
                    let k = row
                        .key
                        .unlock(before.parent_key(&root, folder)?, &ctx, pw)?;
                    let fresh = crypto::new_key();
                    let mut changed = row.clone();
                    changed.key =
                        row.key
                            .renew(next.parent_key(dest, folder)?, &ctx, pw, &fresh)?;
                    let reader = codec::Reader::open(&dir, row, &k)?;
                    codec::Rewrite {
                        reader: &reader,
                        old: &k,
                        new: &fresh,
                        dir: &dir,
                        stopped: &stopped,
                    }
                    .store(&mut changed, None, &mut staged, &mut prompt)?;
                    next.rows.insert(id.clone(), changed);
                    updated.push(id.clone());
                }
                let parent = target.and_then(|id| before.folders[id].parent.as_deref());
                next.seal_except(parent)?;
            }
        }
        // Finish expensive derivation outside the state mutex so lock/suspend
        // can invalidate the session even during a high-memory password change.
        ensure!(!stopped(), "locked");
        let rotated = if let Some(fresh) = next_root {
            let (pw, t) = if recovery.is_some() {
                (
                    old.context("password_required")?,
                    master.master.stretch.tier,
                )
            } else {
                (new.context("password_required")?, tier)
            };
            let updated = Master::new(&master.id.to_string(), pw, t, &fresh)?;
            Some((fresh, updated))
        } else {
            None
        };
        ensure!(!stopped(), "locked");
        let replacement = if let Some((setup, entered)) = recovery {
            let binding = setup.take_confirmed(entered)?;
            binding.bind(&self.dir, device)?;
            Some(binding)
        } else {
            None
        };
        let mut state = self.state()?;
        let room = state.room()?;
        ensure!(
            !stopped()
                && Arc::ptr_eq(&cancel, &room.cancelled)
                && room.header.revision == revision
                && self.storage_path() == dir,
            "conflict"
        );
        if let Some((fresh, new_master)) = rotated {
            let prior = replacement.and_then(|b| room.binding.replace(b));
            if let Err(e) = self.publish_rotation(room, new_master, fresh, next, staged, device) {
                if let Some(prior) = prior {
                    room.binding = Some(prior);
                }
                return Err(e);
            }
            if prior.is_some() {
                room.sealed.device = None;
                room.sealed.password_login = true;
            }
        } else {
            room.commit_staged(self, next, None, staged)?;
            room.discard_closed();
        }
        for id in updated {
            room.sealed.remove(&id);
            room.cache.remove(&id);
        }
        room.recent.retain(|id| room.cache.contains_key(id));
        if let Some((id, item)) = edited {
            room.remember(id, item);
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use bound::tests::Fixture;
    #[test]
    fn recovery_replacement_and_revocation_are_atomic() -> Result<()> {
        let dir = tempfile::tempdir()?;
        let v = Vault::open(dir.path().join("vault"))?;
        let device = Fixture(crypto::new_key());
        let original = crypto::new_key();
        v.initialize(
            "master",
            Tier::Low,
            3,
            None,
            Some((Binding::new(&original)?, &device)),
        )?;
        let id = v
            .save(&Note {
                body: "fixture 内容".into(),
                ..Default::default()
            })?
            .entry
            .id;
        v.protect(&id, None, None, Some("private"), Tier::Low)?;
        let head = v.active_head()?;
        let (mut pending, key) = RecoverySetup::generate()?;
        let edit = Rotation::new(None, Some("master"), None, Tier::Low);
        assert!(
            v.rotate_on(
                &edit,
                Some((&mut pending, &key)),
                |_| anyhow::bail!("cancelled"),
                &device
            )
            .is_err()
        );
        assert_eq!(v.active_head()?, head);
        v.rotate_on(
            &edit,
            Some((&mut pending, &key)),
            |_| Ok(Zeroizing::new("private".into())),
            &device,
        )?;
        let next = v.active_head()?;
        assert!(Binding::recover(&next, "master", &original).is_err());
        Binding::recover(&head, "master", &original)?;
        Binding::recover(&next, "master", &key)?;
        Binding::unlock(&v.dir, &device, &next, "master")?;
        assert!(v.read(&id, None).is_err());
        assert_eq!(v.read(&id, Some("private"))?.body, "fixture 内容");
        Ok(())
    }

    #[test]
    fn attachment_and_note_changes_publish_only_complete_objects() -> Result<()> {
        let tmp = tempfile::tempdir()?;
        let v = Vault::open(tmp.path().join("vault"))?;
        let device = Fixture(crypto::new_key());
        v.initialize(
            "master",
            Tier::Low,
            3,
            None,
            Some((Binding::new(&crypto::new_key())?, &device)),
        )?;
        let id = v.save(&Note::default())?.entry.id;
        let source = tmp.path().join("large");
        fs::write(&source, vec![7u8; store::CHUNK + 13])?;
        let att = v.add_attachment(&id, &source, None, Tier::Low)?;
        let row = || -> Result<Row> { Ok(v.state()?.room()?.catalog.rows[&id].clone()) };
        for (old, new) in [
            (None, Some("secret")),
            (Some("secret"), Some("second")),
            (Some("second"), None),
        ] {
            let prior = row()?;
            v.protect(&id, Some(&att.id), old, new, Tier::Low)?;
            assert_ne!(prior.files, row()?.files);
            assert_eq!(
                v.open_media(&id, &att.id, new)?.read(0..8)?.as_slice(),
                [7; 8]
            );
        }
        let before = row()?;
        let path = v.dir.join(&before.files[0]);
        let bytes = fs::read(&path)?;
        let mut corrupt = bytes.clone();
        corrupt[0] ^= 1;
        fs::write(&path, corrupt)?;
        assert!(
            v.protect(&id, None, None, Some("secret"), Tier::Low)
                .is_err()
        );
        assert_eq!(row()?.body, before.body);
        fs::write(path, bytes)?;
        for (old, new) in [
            (None, Some("secret")),
            (Some("secret"), Some("second")),
            (Some("second"), None),
        ] {
            let prior = row()?;
            v.protect(&id, None, old, new, Tier::Low)?;
            assert_ne!(prior.files, row()?.files);
            assert_eq!(row()?.entry.protected, new.is_some());
        }
        Ok(())
    }
}

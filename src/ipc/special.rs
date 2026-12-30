use super::*;
use std::{
    any::Any,
    time::{Duration, Instant},
};
pub(super) type Handles = HashMap<u64, Box<dyn Any + Send>>;
// Dropping a preview or permission releases it without waiting behind a
// video read. The last client reference owns the lease.
struct Lease {
    owner: Vault,
    id: u64,
}
impl Lease {
    fn for_worker(&self, v: &Vault) -> Result<u64> {
        ensure!(self.owner.same_worker(v), "locked");
        Ok(self.id)
    }
}
impl Drop for Lease {
    fn drop(&mut self) {
        if let Ok(mut control) = self.owner.0.control.lock() {
            let mut msg = [3; 9];
            msg[1..].copy_from_slice(&self.id.to_le_bytes());
            let _ = control.write_all(&msg);
        }
    }
}
#[derive(Clone)]
pub struct CopyPermit(Arc<Lease>);
pub struct Media(Lease);
pub struct RecoverySetup(Lease);
pub struct CompatibilityWarning(Lease);
#[derive(Clone)]
pub struct TrashPlan {
    lease: Arc<Lease>,
    count: usize,
    next: Option<String>,
}
impl TrashPlan {
    pub fn count(&self) -> usize {
        self.count
    }
    pub fn next_locked(&self) -> Option<&str> {
        self.next.as_deref()
    }
}
pub mod import {
    use super::*;
    #[derive(Serialize, Deserialize)]
    pub struct Item {
        pub attachments: Range<usize>,
        pub title: String,
        pub protected: bool,
    }
    pub struct Preview {
        pub(super) lease: Lease,
        pub notes: Vec<Item>,
        pub warnings: Vec<String>,
    }
}
#[derive(Serialize, Deserialize)]
enum Prompt {
    Folder(String),
    Note(String),
    Attachment(String, String),
}
#[derive(Serialize, Deserialize)]
enum File {
    Path(PathBuf),
    Image(String),
}
fn event(s: &UnixStream, kind: u8, arg: impl Serialize) -> Result<Bytes> {
    send(s, kind, &encode(arg)?)?;
    let (code, b) = recv(s)?;
    ensure!(code == 0, "cancelled");
    Ok(b)
}
impl Vault {
    pub fn rotate(
        &self,
        edit: &crate::Rotation,
        recovery: Option<(&mut RecoverySetup, &[u8; 32])>,
        mut ask: impl FnMut(UpgradePassword<'_>) -> Result<Zeroizing<String>>,
    ) -> Result<()> {
        let pending = match recovery {
            Some((setup, key)) => Some((setup.0.for_worker(self)?, key)),
            None => None,
        };
        self.request("rotate", (edit, pending), |kind, b| {
            ensure!(kind == 6, "invalid_data");
            let reply = match decode(b)? {
                Prompt::Note(n) => ask(UpgradePassword::Note(&n)),
                Prompt::Folder(n) => ask(UpgradePassword::Folder(&n)),
                Prompt::Attachment(n, a) => ask(UpgradePassword::Attachment { note: &n, name: &a }),
            }?;
            encode(&*reply)
        })?;
        Ok(())
    }
    fn lease(&self, id: u64) -> Lease {
        Lease {
            owner: self.clone(),
            id,
        }
    }
    pub fn list_for_display(&self, preview: bool) -> Result<Vec<Entry>> {
        Ok(self
            .call::<Vec<Row>>("list", preview)?
            .into_iter()
            .map(|r| r.0)
            .collect())
    }
    fn cancellable<T: DeserializeOwned>(
        &self,
        name: &str,
        args: impl Serialize,
        stop: &impl Fn() -> bool,
    ) -> Result<T> {
        ensure!(!stop(), "cancelled");
        decode(&self.request(name, args, |_, _| {
            ensure!(!stop(), "cancelled");
            Ok(Bytes::default())
        })?)
    }
    pub fn search_ids_while(
        &self,
        q: &str,
        scope: &HashSet<String>,
        stop: &impl Fn() -> bool,
    ) -> Result<HashSet<String>> {
        self.cancellable("search", (q, scope), stop)
    }
    pub fn pause_editor(&self, note: &Note, view: &impl Serialize) -> Result<()> {
        self.call("pause", (note, view))
    }
    pub fn resume_editor<T: DeserializeOwned>(&self, password: &str) -> Result<(Note, T)> {
        self.call("resume", password)
    }
    pub fn prepare_copy(&self, id: &str, password: &str) -> Result<CopyPermit> {
        Ok(CopyPermit(Arc::new(
            self.lease(self.call("permit", (id, password))?),
        )))
    }
    pub fn duplicate_with_permit(
        &self,
        id: &str,
        password: &str,
        tier: Tier,
        permit: Option<CopyPermit>,
    ) -> Result<Note> {
        self.call(
            "copy",
            (
                id,
                password,
                tier,
                permit.as_ref().map(|p| p.0.for_worker(self)).transpose()?,
            ),
        )
    }
    pub fn prepare_empty_trash(&self) -> Result<TrashPlan> {
        let (id, count, next) = self.call("trash", ())?;
        Ok(TrashPlan {
            lease: Arc::new(self.lease(id)),
            count,
            next,
        })
    }
    pub fn unlock_trash_note(&self, plan: &mut TrashPlan, password: &str) -> Result<()> {
        plan.next = self.call("authorize", (plan.lease.for_worker(self)?, password))?;
        Ok(())
    }
    pub fn empty_trash(&self, plan: TrashPlan) -> Result<usize> {
        self.call("empty", plan.lease.for_worker(self)?)
    }
    pub fn compatibility_warning(&self) -> Result<Option<CompatibilityWarning>> {
        Ok(self
            .call::<Option<u64>>("warning", ())?
            .map(|id| CompatibilityWarning(self.lease(id))))
    }
    pub fn generate_setup(&self) -> Result<(RecoverySetup, Zeroizing<[u8; 32]>)> {
        let (id, key) = self.call("setup", ())?;
        Ok((RecoverySetup(self.lease(id)), Zeroizing::new(key)))
    }
    pub fn preview_import(
        &self,
        path: &Path,
        pw: &str,
        dir: Option<&Path>,
    ) -> Result<import::Preview> {
        let (id, notes, warnings) = self.call("preview", (path, pw, dir))?;
        Ok(import::Preview {
            lease: self.lease(id),
            notes,
            warnings,
        })
    }
    pub fn import_notes(
        &self,
        preview: &import::Preview,
        password: Option<&str>,
        tier: Tier,
    ) -> Result<usize> {
        self.call("import", (preview.lease.for_worker(self)?, password, tier))
    }
    pub fn open_media(&self, id: &str, file: &str, password: Option<&str>) -> Result<Media> {
        Ok(Media(
            self.lease(self.call("media", (id, file, password, false))?),
        ))
    }
    pub fn open_media_system(&self, id: &str, file: &str) -> Result<Media> {
        Ok(Media(self.lease(
            self.call("media", (id, file, None::<String>, true))?,
        )))
    }
    fn transfer<T: DeserializeOwned>(
        &self,
        op: &str,
        args: impl Serialize,
        task: &AttachmentTransfer,
        files: Vec<PasteFile>,
    ) -> Result<T> {
        let mut files = files.into_iter().filter_map(|f| match f {
            PasteFile::Image { bytes, .. } => Some(bytes),
            _ => None,
        });
        decode(&self.request(op, args, |kind, b| {
            ensure!(task.cancellable(), "cancelled");
            if kind == 3 {
                return files.next().context("invalid_data");
            }
            task.report(decode(b)?, kind == 5)?;
            Ok(Bytes::default())
        })?)
    }
    pub fn paste_files_tracked(
        &self,
        note: &Note,
        at: PasteAt,
        files: Vec<PasteFile>,
        task: &AttachmentTransfer,
    ) -> Result<Note> {
        let meta = files
            .iter()
            .map(|f| match f {
                PasteFile::Path(p) => File::Path(p.clone()),
                PasteFile::Image { extension, .. } => File::Image(extension.to_string()),
            })
            .collect::<Vec<_>>();
        self.transfer("paste", (note, at, meta), task, files)
    }
    pub fn add_attachment_tracked(
        &self,
        id: &str,
        path: &Path,
        password: Option<&str>,
        tier: Tier,
        task: &AttachmentTransfer,
    ) -> Result<Attachment> {
        self.transfer("add", (id, path, password, tier), task, vec![])
    }
    pub fn export_attachment_tracked(
        &self,
        id: &str,
        file: &str,
        password: Option<&str>,
        dest: &Path,
        task: &AttachmentTransfer,
    ) -> Result<()> {
        self.transfer("export", (id, file, password, dest), task, vec![])
    }
    pub fn export_open_media(
        &self,
        m: Media,
        dest: &Path,
        task: &AttachmentTransfer,
    ) -> Result<()> {
        self.transfer("export_open", (m.0.for_worker(self)?, dest), task, vec![])
    }
}
impl Media {
    pub fn read(&self, range: Range<u64>) -> Result<Bytes> {
        self.0
            .owner
            .request("range", (self.0.id, range), |_, _| bail!("invalid_data"))
    }
}
impl CompatibilityWarning {
    pub fn acknowledge(self) -> Result<()> {
        self.0.owner.call("ack", self.0.id)
    }
}
impl RecoverySetup {
    pub fn verify(&self, key: &[u8; 32]) -> Result<()> {
        self.0.owner.call("verify", (self.0.id, key))
    }
    pub fn create(&mut self, v: &Vault, p: &str, t: Tier, k: &[u8; 32]) -> Result<()> {
        v.call("bind", (self.0.for_worker(v)?, p, t, k))
    }
    pub fn upgrade_active(
        &mut self,
        v: &Vault,
        p: &str,
        k: &[u8; 32],
        mut ask: impl FnMut(UpgradePassword<'_>) -> Result<Zeroizing<String>>,
        verify: impl FnOnce(),
    ) -> Result<Vault> {
        let mut verify = Some(verify);
        v.request("upgrade", (self.0.for_worker(v)?, p, k), |kind, b| {
            if kind == 7 {
                verify.take().context("conflict")?();
                return Ok(Bytes::default());
            }
            let reply = match decode(b)? {
                Prompt::Note(n) => ask(UpgradePassword::Note(&n)),
                Prompt::Folder(n) => ask(UpgradePassword::Folder(&n)),
                Prompt::Attachment(n, a) => ask(UpgradePassword::Attachment { note: &n, name: &a }),
            }?;
            encode(&*reply)
        })?;
        Ok(v.clone())
    }
}
impl Worker {
    // A lease identifies an object only within this child. IDs are never
    // recycled, even after a lock or a change of active vault.
    fn put<T: Any + Send>(&self, value: T) -> u64 {
        static NEXT: AtomicU64 = AtomicU64::new(1);
        let id = NEXT.fetch_add(1, Ordering::Relaxed);
        self.handles.lock().unwrap().insert(id, Box::new(value));
        id
    }
    fn take<T: Any + Send>(&self, id: u64) -> Result<Box<T>> {
        self.handles
            .lock()
            .unwrap()
            .remove(&id)
            .and_then(|v| v.downcast().ok())
            .context("locked")
    }
    fn transfer(&self, s: &UnixStream, epoch: u64) -> Result<AttachmentTransfer> {
        let socket = s.try_clone()?;
        let generation = self.epoch.clone();
        let last = Mutex::new(None::<Instant>);
        Ok(AttachmentTransfer::observed(Box::new(
            move |progress, publish| {
                if generation.load(Ordering::SeqCst) != epoch {
                    return false;
                }
                let mut last = last.lock().unwrap();
                if !publish
                    && (progress.0 == 0
                        || last.is_some_and(|t| t.elapsed() < Duration::from_millis(50)))
                {
                    return true;
                }
                *last = Some(Instant::now());
                event(&socket, if publish { 5 } else { 4 }, progress).is_ok()
            },
        )))
    }
    pub(super) fn special(
        &mut self,
        s: &UnixStream,
        name: &str,
        b: &[u8],
        epoch: u64,
        reply_body: &mut Option<Zeroizing<String>>,
    ) -> Result<Bytes> {
        let v = self.vault.clone();
        let last = std::cell::Cell::new(None::<Instant>);
        let stop = || {
            if self.epoch.load(Ordering::SeqCst) != epoch {
                return true;
            }
            if last
                .get()
                .is_some_and(|t| t.elapsed() < Duration::from_millis(8))
            {
                return false;
            }
            last.set(Some(Instant::now()));
            event(s, 2, ()).is_err()
        };
        match name {
            "list" => encode(
                v.list_for_display(decode(b)?)?
                    .into_iter()
                    .map(Row)
                    .collect::<Vec<_>>(),
            ),
            "load" => {
                let (id, p): (String, Option<Secret>) = decode(b)?;
                text::pack(v.read_while(&id, p.as_deref(), &stop)?, reply_body)
            }
            "load_system" => text::pack(v.read_system(&decode::<String>(b)?)?, reply_body),
            "commit" => {
                let note = Zeroizing::new(text::unpack(b)?);
                let mut saved = Zeroizing::new(v.save_while(&note, &stop)?);
                let entry = Row(std::mem::take(&mut saved.entry));
                encode((entry, &saved.attachments))
            }
            "search" => {
                let (q, scope): (Secret, HashSet<String>) = decode(b)?;
                encode(v.search_ids_while(&q, &scope, &stop)?)
            }
            "pause" => {
                let (note, view): (Note, serde_json::Value) = decode(b)?;
                v.pause_editor(&note, &view)?;
                self.handles.lock().unwrap().clear();
                encode(())
            }
            "resume" => encode(v.resume_editor::<serde_json::Value>(&decode::<Secret>(b)?)?),
            "permit" => {
                let (id, p): (String, Secret) = decode(b)?;
                encode(self.put(v.prepare_copy(&id, &p)?))
            }
            "copy" => {
                let (id, p, t, permit): (String, Secret, Tier, Option<u64>) = decode(b)?;
                encode(
                    v.duplicate_with_permit(
                        &id,
                        &p,
                        t,
                        permit
                            .map(|k| {
                                self.handles
                                    .lock()
                                    .unwrap()
                                    .get(&k)
                                    .and_then(|x| x.downcast_ref::<crate::CopyPermit>())
                                    .cloned()
                                    .context("locked")
                            })
                            .transpose()?,
                    )?,
                )
            }
            "trash" => {
                let plan = v.prepare_empty_trash()?;
                let n = plan.count();
                let next = plan.next_locked().map(str::to_owned);
                encode((self.put(plan), n, next))
            }
            "authorize" => {
                let (id, p): (u64, Secret) = decode(b)?;
                let mut plan = self.take::<crate::TrashPlan>(id)?;
                let r = v.unlock_trash_note(&mut plan, &p);
                let next = encode(plan.next_locked());
                self.handles.lock().unwrap().insert(id, plan);
                r?;
                next
            }
            "empty" => encode(v.empty_trash(*self.take(decode(b)?)?)?),
            "warning" => encode(v.compatibility_warning()?.map(|x| self.put(x))),
            "ack" => {
                self.take::<crate::CompatibilityWarning>(decode(b)?)?
                    .acknowledge()?;
                encode(())
            }
            "setup" => {
                let (setup, key) = v.generate_setup()?;
                encode((self.put(setup), &*key))
            }
            "verify" => {
                let (id, k): (u64, Recovery) = decode(b)?;
                let handles = self.handles.lock().unwrap();
                handles
                    .get(&id)
                    .and_then(|a| a.downcast_ref::<crate::RecoverySetup>())
                    .context("locked")?
                    .verify(&k)?;
                encode(())
            }
            "bind" => {
                let (id, p, t, k): (u64, Secret, Tier, Recovery) = decode(b)?;
                self.take::<crate::RecoverySetup>(id)?
                    .create(&v, &p, t, &k)?;
                encode(())
            }
            "rotate" => {
                let (edit, pending): (crate::Rotation, Option<(u64, Recovery)>) = decode(b)?;
                let mut setup = match pending {
                    Some((id, k)) => Some((self.take::<crate::RecoverySetup>(id)?, k)),
                    None => None,
                };
                v.rotate(
                    &edit,
                    setup.as_mut().map(|(s, k)| (&mut **s, &**k)),
                    |req| {
                        let prompt = match req {
                            UpgradePassword::Note(n) => Prompt::Note(n.into()),
                            UpgradePassword::Folder(n) => Prompt::Folder(n.into()),
                            UpgradePassword::Attachment { note, name } => {
                                Prompt::Attachment(note.into(), name.into())
                            }
                        };
                        Ok(Zeroizing::new(decode(&event(s, 6, prompt)?)?))
                    },
                )?;
                self.handles.lock().unwrap().clear();
                encode(())
            }
            "upgrade" => {
                let (id, p, k): (u64, Secret, Recovery) = decode(b)?;
                self.vault = Arc::new(self.take::<crate::RecoverySetup>(id)?.upgrade_active(
                    &v,
                    &p,
                    &k,
                    |req| {
                        let prompt = match req {
                            UpgradePassword::Note(n) => Prompt::Note(n.into()),
                            UpgradePassword::Folder(n) => Prompt::Folder(n.into()),
                            UpgradePassword::Attachment { note, name } => {
                                Prompt::Attachment(note.into(), name.into())
                            }
                        };
                        Ok(Zeroizing::new(decode(&event(s, 6, prompt)?)?))
                    },
                    || {
                        let _ = event(s, 7, ());
                    },
                )?);
                v.cold_lock()?;
                self.handles.lock().unwrap().clear();
                encode(())
            }
            "preview" => {
                let (path, p, dir): (PathBuf, Secret, Option<PathBuf>) = decode(b)?;
                let preview = v.preview_import(&path, &p, dir.as_deref())?;
                let notes = preview
                    .notes
                    .iter()
                    .map(|n| import::Item {
                        attachments: 0..n.attachments.len(),
                        title: n.title.clone(),
                        protected: n.protected,
                    })
                    .collect::<Vec<_>>();
                let warnings = preview.warnings.clone();
                encode((self.put(preview), notes, warnings))
            }
            "import" => {
                let (id, p, t): (u64, Option<Secret>, Tier) = decode(b)?;
                let preview = self.take::<crate::import::Preview>(id)?;
                let result = v.import_notes(&preview, p.as_deref(), t);
                self.handles.lock().unwrap().insert(id, preview);
                encode(result?)
            }
            "media" => {
                let (id, file, p, system): (String, String, Option<Secret>, bool) = decode(b)?;
                encode(self.put(if system {
                    v.open_media_system(&id, &file)?
                } else {
                    v.open_media(&id, &file, p.as_deref())?
                }))
            }
            "range" => {
                let (id, range): (u64, Range<u64>) = decode(b)?;
                let media = self.take::<crate::Media>(id)?;
                let result = media.read(range);
                self.handles.lock().unwrap().insert(id, media);
                result
            }
            "paste" => {
                let (note, at, meta): (Note, PasteAt, Vec<File>) = decode(b)?;
                let mut files = Vec::new();
                for item in meta {
                    files.push(match item {
                        File::Path(p) => PasteFile::Path(p),
                        File::Image(ext) => {
                            let extension = [
                                "png", "jpg", "webp", "gif", "svg", "bmp", "tiff", "ico", "pnm",
                            ]
                            .into_iter()
                            .find(|x| *x == ext)
                            .context("invalid_data")?;
                            PasteFile::Image {
                                extension,
                                bytes: event(s, 3, ())?,
                            }
                        }
                    })
                }
                encode(v.paste_files_tracked(&note, at, files, &self.transfer(s, epoch)?)?)
            }
            "add" => {
                let (id, path, p, t): (String, PathBuf, Option<Secret>, Tier) = decode(b)?;
                encode(v.add_attachment_tracked(
                    &id,
                    &path,
                    p.as_deref(),
                    t,
                    &self.transfer(s, epoch)?,
                )?)
            }
            "export" => {
                let (id, file, p, dest): (String, String, Option<Secret>, PathBuf) = decode(b)?;
                v.export_attachment_tracked(
                    &id,
                    &file,
                    p.as_deref(),
                    &dest,
                    &self.transfer(s, epoch)?,
                )?;
                encode(())
            }
            "export_open" => {
                let (id, dest): (u64, PathBuf) = decode(b)?;
                v.export_open_media(*self.take(id)?, &dest, &self.transfer(s, epoch)?)?;
                encode(())
            }
            _ => bail!("invalid_data"),
        }
    }
}

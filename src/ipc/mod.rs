//! Desktop-only adapter. Neither inherited socket has a name or a listener.
//! One serialized request stream, plus an independent revocation stream.
use crate::{
    Attachment, AttachmentTransfer, BackupStatus, Entry, ListPreferences, MigrationPrompt, Note,
    NoteAction, PasteAt, PasteFile, SystemItem, TagChange, TagInfo, Targets, Tier, UpgradePassword,
    WebDav,
};
use anyhow::{Context, Result, anyhow, bail, ensure};
use serde::{Deserialize, Serialize, de::DeserializeOwned};
use std::{
    collections::{BTreeSet, HashMap, HashSet},
    io::{Read, Write},
    ops::Range,
    os::{
        fd::{AsFd, OwnedFd},
        unix::net::UnixStream,
    },
    path::{Path, PathBuf},
    process::{Command, Stdio},
    sync::{
        Arc, Mutex,
        atomic::{AtomicU64, Ordering},
    },
};
use zeroize::Zeroizing;
mod special;
mod text;
pub use special::*;
// Temporary decoded credentials must not be retained by the allocator.
#[derive(Deserialize, zeroize::ZeroizeOnDrop)]
#[serde(transparent)]
struct Secret(String);
impl std::ops::Deref for Secret {
    type Target = str;
    fn deref(&self) -> &str {
        &self.0
    }
}
#[derive(Deserialize, zeroize::ZeroizeOnDrop)]
#[serde(transparent)]
struct Recovery([u8; 32]);
impl std::ops::Deref for Recovery {
    type Target = [u8; 32];
    fn deref(&self) -> &Self::Target {
        &self.0
    }
}
type Bytes = Zeroizing<Vec<u8>>;
const NOTE_METADATA: u8 = 8;
const LIMIT: usize = 512 * 1024 * 1024;
fn encode(value: impl Serialize) -> Result<Bytes> {
    let mut bytes = Zeroizing::new(Vec::new());
    serde_json::to_writer(&mut *bytes, &value)?;
    ensure!(bytes.len() <= LIMIT, "invalid_data");
    Ok(bytes)
}
fn decode<T: DeserializeOwned>(b: &[u8]) -> Result<T> {
    serde_json::from_slice(b).context("invalid_data")
}
fn send(s: &UnixStream, kind: u8, b: &[u8]) -> Result<()> {
    send_parts(s, kind, b, &[])
}
fn send_parts(mut s: &UnixStream, kind: u8, b: &[u8], body: &[u8]) -> Result<()> {
    let length = b.len().checked_add(body.len()).context("invalid_data")?;
    ensure!(length <= LIMIT, "invalid_data");
    let mut header = [kind; 5];
    header[1..].copy_from_slice(&(length as u32).to_le_bytes());
    s.write_all(&header)?;
    s.write_all(b)?;
    s.write_all(body)?;
    Ok(())
}
fn recv(s: &UnixStream) -> Result<(u8, Bytes)> {
    let mut b = Bytes::default();
    let kind = recv_into(s, &mut b)?;
    Ok((kind, b))
}
fn recv_into(mut s: &UnixStream, b: &mut Bytes) -> Result<u8> {
    let mut h = [0; 5];
    s.read_exact(&mut h)?;
    let len = u32::from_le_bytes(h[1..].try_into()?) as usize;
    ensure!(len <= LIMIT, "invalid_data");
    b.resize(len, 0);
    s.read_exact(b)?;
    Ok(h[0])
}
pub(crate) mod entry {
    use super::*;
    pub fn serialize<S: serde::Serializer>(e: &Entry, s: S) -> Result<S::Ok, S::Error> {
        (e, e.created, &e.preview).serialize(s)
    }
    pub fn deserialize<'de, D: serde::Deserializer<'de>>(d: D) -> Result<Entry, D::Error> {
        let (mut e, c, p) = <(Entry, i64, String)>::deserialize(d)?;
        e.created = c;
        e.preview = p;
        Ok(e)
    }
}
#[derive(Serialize, Deserialize)]
struct Row(#[serde(with = "entry")] Entry);

struct Link {
    data: Mutex<UnixStream>,
    control: Mutex<UnixStream>,
    epoch: AtomicU64,
    exit: Mutex<Option<std::process::Child>>,
}
#[derive(Clone)]
pub struct Vault(Arc<Link>);
impl Vault {
    pub fn open_active(parent: PathBuf) -> Result<Self> {
        Self::spawn(&std::env::current_exe()?, parent)
    }
    fn spawn(exe: &Path, parent: PathBuf) -> Result<Self> {
        let (data, input) = UnixStream::pair()?;
        let (control, output) = UnixStream::pair()?;
        let child = Command::new(exe)
            .arg("--vault-worker")
            .stdin(Stdio::from(OwnedFd::from(input)))
            .stdout(Stdio::from(OwnedFd::from(output)))
            .stderr(Stdio::null())
            .spawn()?;
        let client = Self(Arc::new(Link {
            data: Mutex::new(data),
            control: Mutex::new(control),
            epoch: AtomicU64::new(0),
            exit: Mutex::new(Some(child)),
        }));
        client.call::<()>("open", parent)?;
        Ok(client)
    }
    pub fn watch(&self, notify: impl FnOnce() + Send + 'static) -> Result<()> {
        let mut child = self.0.exit.lock().unwrap().take().context("conflict")?;
        let weak = Arc::downgrade(&self.0);
        std::thread::Builder::new().spawn(move || {
            let _ = child.wait();
            if let Some(link) = weak.upgrade() {
                link.epoch.fetch_add(1, Ordering::SeqCst);
                notify();
            }
        })?;
        Ok(())
    }
    pub fn same_worker(&self, other: &Self) -> bool {
        Arc::ptr_eq(&self.0, &other.0)
    }
    fn control(&self, c: u8) -> Result<(bool, bool)> {
        let mut s = self.0.control.lock().unwrap();
        self.0.epoch.fetch_add(1, Ordering::SeqCst);
        s.write_all(&[c])?;
        let mut ok = [0; 3];
        s.read_exact(&mut ok)?;
        ensure!(ok[0] == 1, "locked");
        Ok((ok[1] != 0, ok[2] != 0))
    }
    pub fn lock(&self) -> Result<()> {
        self.control(1).map(drop)
    }
    pub fn cold_lock(&self) -> Result<()> {
        self.control(2).map(drop)
    }
    pub fn interrupt_transfer(&self, cold: bool) -> Result<(bool, bool)> {
        self.control(if cold { 2 } else { 1 })
    }
    fn call<T: DeserializeOwned>(&self, name: &str, args: impl Serialize) -> Result<T> {
        decode(&self.request(name, args, |_, _| bail!("invalid_data"))?)
    }
    fn request(
        &self,
        name: &str,
        args: impl Serialize,
        event: impl FnMut(u8, &[u8]) -> Result<Bytes>,
    ) -> Result<Bytes> {
        self.request_parts(name, args, None, None, event)
    }
    fn request_parts(
        &self,
        name: &str,
        args: impl Serialize,
        body: Option<&str>,
        mut metadata: Option<&mut Bytes>,
        mut event: impl FnMut(u8, &[u8]) -> Result<Bytes>,
    ) -> Result<Bytes> {
        // A request starting during revocation must wait for its acknowledgement.
        let epoch = {
            let _barrier = self.0.control.lock().unwrap();
            self.0.epoch.load(Ordering::SeqCst)
        };
        let s = self.0.data.lock().unwrap();
        ensure!(epoch == self.0.epoch.load(Ordering::SeqCst), "locked");
        let mut buf = Zeroizing::new(Vec::new());
        buf.extend(epoch.to_le_bytes());
        buf.extend(name.as_bytes());
        buf.push(0);
        serde_json::to_writer(&mut *buf, &args)?;
        // JSON metadata cannot contain a literal NUL. The rest of this
        // bounded frame is verbatim UTF-8, including any embedded NULs.
        if body.is_some() {
            buf.push(0);
        }
        send_parts(&s, 0, &buf, body.unwrap_or_default().as_bytes())?;
        drop(buf);
        loop {
            let (kind, b) = recv(&s).context("locked")?;
            match kind {
                0 => {
                    ensure!(epoch == self.0.epoch.load(Ordering::SeqCst), "locked");
                    return Ok(b);
                }
                1 => bail!("{}", std::str::from_utf8(&b)?),
                NOTE_METADATA => {
                    // Both parts belong to this request. The final frame is
                    // still checked against the lock epoch before returning.
                    *metadata.take().context("invalid_data")? = b;
                }
                _ => match event(kind, &b) {
                    Ok(reply) => send(&s, 0, &reply)?,
                    Err(_) => send(&s, 1, &[])?,
                },
            }
        }
    }
}
impl Drop for Link {
    fn drop(&mut self) {
        let _ = self
            .data
            .get_mut()
            .unwrap()
            .shutdown(std::net::Shutdown::Both);
        let _ = self
            .control
            .get_mut()
            .unwrap()
            .shutdown(std::net::Shutdown::Both);
        if let Some(mut child) = self.exit.get_mut().unwrap().take() {
            let _ = child.wait();
        }
    }
}

macro_rules! wrap {
    (plain,$call:expr) => {
        $call.unwrap_or_default()
    };
    (checked,$call:expr) => {
        $call
    };
}
// Keep both endpoints in one allowlist. Client argument types borrow from
// the editor. Wire types own temporary values until the operation returns.
macro_rules! methods {
    ($($kind:ident $name:ident($($arg:ident:$ty:ty),*) -> $out:ty
       [$($wire:ty),*] => |$v:ident| $body:expr;)*) => {
        impl Vault {
            $(pub fn $name(&self, $($arg:$ty),*) -> $out {
                wrap!($kind, self.call(stringify!($name), ($($arg,)*)))
            })*
        }
        fn dispatch(w:&mut Worker, s:&UnixStream, name:&str, b:&[u8], epoch:u64, reply_body:&mut Option<Zeroizing<String>>) -> Result<Bytes> {
            match name {
                $(stringify!($name) => {
                    let ($($arg,)*):($($wire,)*) = decode(b)?;
                    let $v = &w.vault;
                    let result:Result<_> = $body;
                    encode(result?)
                },)*
                _ => w.special(s, name, b, epoch,reply_body)
            }
        }
    };
}
include!("methods.rs");

struct Worker {
    vault: Arc<crate::Vault>,
    epoch: Arc<AtomicU64>,
    handles: Arc<Mutex<Handles>>,
}
pub fn serve() -> Result<()> {
    let data = UnixStream::from(std::io::stdin().as_fd().try_clone_to_owned()?);
    let mut control = UnixStream::from(std::io::stdout().as_fd().try_clone_to_owned()?);
    data.peer_addr()?;
    control.peer_addr()?;
    let (_, init) = recv(&data)?;
    let parent = init
        .strip_prefix(b"\0\0\0\0\0\0\0\0open\0")
        .context("invalid_data")?;
    let vault = Arc::new(crate::Vault::open_active(decode::<PathBuf>(parent)?)?);
    let active = Arc::new(Mutex::new(vault.clone()));
    let epoch = Arc::new(AtomicU64::new(0));
    let handles = Arc::new(Mutex::new(Handles::default()));
    let mut w = Worker {
        vault,
        epoch: epoch.clone(),
        handles: handles.clone(),
    };
    let current = active.clone();
    std::thread::Builder::new().spawn(move || {
        let mut cmd = [0];
        while control.read_exact(&mut cmd).is_ok() {
            if cmd[0] == 3 {
                let mut id = [0; 8];
                if control.read_exact(&mut id).is_err() {
                    break;
                }
                handles.lock().unwrap().remove(&u64::from_le_bytes(id));
                continue;
            }
            // Serialize a vault swap with revocation, never with bulk I/O.
            let v = current.lock().unwrap();
            epoch.fetch_add(1, Ordering::SeqCst);
            let ok = match cmd[0] {
                1 => v.lock(),
                2 => v.cold_lock(),
                _ => break,
            };
            *handles.lock().unwrap() = Handles::default();
            if control
                .write_all(&[
                    ok.is_ok() as u8,
                    v.quick_available() as u8,
                    v.app_unlock_enabled() as u8,
                ])
                .is_err()
            {
                break;
            }
        }
        std::process::exit(0);
    })?;
    send(&data, 0, b"null")?;
    let mut frame = Bytes::default();
    loop {
        let kind = recv_into(&data, &mut frame)?;
        ensure!(kind == 0, "invalid_data");
        ensure!(frame.len() > 8, "invalid_data");
        let id = u64::from_le_bytes(frame[..8].try_into()?);
        let end = frame[8..]
            .iter()
            .position(|n| *n == 0)
            .context("invalid_data")?
            + 8;
        let name = std::str::from_utf8(&frame[8..end])?;
        let mut reply_body = None;
        let result = if w.epoch.load(Ordering::SeqCst) == id {
            dispatch(&mut w, &data, name, &frame[end + 1..], id, &mut reply_body)
        } else {
            Err(anyhow!("locked"))
        };
        // Keep only a wiped, bounded allocation across requests.
        if frame.capacity() > 2 * 1024 * 1024 {
            frame = Bytes::default();
        } else {
            zeroize::Zeroize::zeroize(frame.as_mut_slice());
            frame.clear();
        }
        let mut live = active.lock().unwrap();
        let stale = w.epoch.load(Ordering::SeqCst) != id;
        if stale {
            // A late unlock must not recreate a session. Ordinary stale transfers
            // leave the manual-lock ticket intact.
            if !Arc::ptr_eq(&live, &w.vault) || w.vault.tier().is_ok() {
                w.vault.cold_lock()?;
            }
            *w.handles.lock().unwrap() = Handles::default();
        }
        *live = w.vault.clone();
        drop(live);
        match result {
            _ if stale => send(&data, 1, b"locked")?,
            Ok(bytes) => {
                if let Some(body) = reply_body {
                    send(&data, NOTE_METADATA, &bytes)?;
                    send(&data, 0, body.as_bytes())?;
                } else {
                    send(&data, 0, &bytes)?
                }
            }
            Err(err) => {
                let code = err.to_string();
                let safe = if code.len() < 80
                    && code.bytes().all(|c| c.is_ascii_lowercase() || c == b'_')
                {
                    &code
                } else {
                    "storage_error"
                };
                send(&data, 1, safe.as_bytes())?
            }
        }
    }
}

#[cfg(feature = "desktop-tests")]
impl Vault {
    pub fn test_worker(exe: &Path, parent: PathBuf) -> Result<Self> {
        Self::spawn(exe, parent)
    }
    pub fn test_terminate(&self) -> Result<()> {
        self.0
            .exit
            .lock()
            .unwrap()
            .as_mut()
            .context("conflict")?
            .kill()?;
        Ok(())
    }
}

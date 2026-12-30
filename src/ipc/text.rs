//! Only the metadata is JSON. Save acknowledgements never echo the body.
use super::*;
use zeroize::Zeroize;

fn metadata(note: &Note) -> impl Serialize + '_ {
    (
        (&note.entry, note.entry.created, &note.entry.preview),
        &note.remarks,
        &note.attachments,
    )
}

pub(super) fn pack(note: Note, body: &mut Option<Zeroizing<String>>) -> Result<Bytes> {
    let mut note = Zeroizing::new(note);
    let bytes = encode(metadata(&note))?;
    ensure!(bytes.len() + note.body.len() <= LIMIT, "invalid_data");
    *body = Some(Zeroizing::new(std::mem::take(&mut note.body)));
    Ok(bytes)
}

pub(super) fn unpack(bytes: &[u8]) -> Result<Note> {
    let end = bytes.iter().position(|b| *b == 0).context("invalid_data")?;
    let body = std::str::from_utf8(&bytes[end + 1..]).context("invalid_data")?;
    let (Row(entry), remarks, attachments) = decode(&bytes[..end])?;
    Ok(Note {
        entry,
        remarks,
        attachments,
        body: body.to_owned(),
    })
}

impl Vault {
    fn load(&self, name: &str, args: impl Serialize, stop: &impl Fn() -> bool) -> Result<Note> {
        ensure!(!stop(), "cancelled");
        let mut meta = Bytes::default();
        let mut bytes = self.request_parts(name, args, None, Some(&mut meta), |kind, _| {
            ensure!(kind == 2 && !stop(), "cancelled");
            Ok(Bytes::default())
        })?;
        ensure!(meta.len() + bytes.len() <= LIMIT, "invalid_data");
        let (Row(entry), remarks, attachments) = decode(&meta)?;
        // Transfer ownership directly to the editor. Wipe malformed replies.
        let body = String::from_utf8(std::mem::take(&mut *bytes)).map_err(|err| {
            err.into_bytes().zeroize();
            anyhow!("invalid_data")
        })?;
        Ok(Note {
            entry,
            remarks,
            attachments,
            body,
        })
    }
    pub fn read(&self, id: &str, password: Option<&str>) -> Result<Note> {
        self.read_while(id, password, &|| false)
    }
    pub fn read_system(&self, id: &str) -> Result<Note> {
        self.load("load_system", id, &|| false)
    }
    pub fn read_while(
        &self,
        id: &str,
        password: Option<&str>,
        stop: &impl Fn() -> bool,
    ) -> Result<Note> {
        self.load("load", (id, password), stop)
    }
    fn commit(&self, note: &Note, stop: &impl Fn() -> bool) -> Result<(Row, Vec<Attachment>)> {
        ensure!(!stop(), "cancelled");
        decode(
            &self.request_parts("commit", metadata(note), Some(&note.body), None, |_, _| {
                ensure!(!stop(), "cancelled");
                Ok(Bytes::default())
            })?,
        )
    }
    pub fn save(&self, note: &Note) -> Result<Note> {
        self.save_while(note, &|| false)
    }
    pub fn save_while(&self, note: &Note, stop: &impl Fn() -> bool) -> Result<Note> {
        let (Row(entry), attachments) = self.commit(note, stop)?;
        Ok(Note {
            entry,
            attachments,
            body: note.body.clone(),
            remarks: note.remarks.clone(),
        })
    }
    // The editor already owns the submitted plaintext, including preview text.
    pub fn save_editor(&self, note: &mut Note, stop: &impl Fn() -> bool) -> Result<()> {
        let (Row(entry), attachments) = self.commit(note, stop)?;
        note.entry.zeroize();
        note.entry = entry;
        note.attachments.zeroize();
        note.attachments = attachments;
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn text_frames_keep_boundaries() -> Result<()> {
        for n in [0, 1, 15, 1024, 65537] {
            let mut note = Note {
                body: "中\0\r\n\\\"📝".repeat(n),
                remarks: "\0\n".into(),
                ..Default::default()
            };
            note.entry.created = 42;
            note.entry.preview = "abc".into();
            let mut body = None;
            let mut bytes = pack(note.clone(), &mut body)?;
            bytes.push(0);
            bytes.extend_from_slice(body.unwrap().as_bytes());
            let out = unpack(&bytes)?;
            assert_eq!(out.body, note.body);
            assert_eq!(out.remarks, note.remarks);
            assert!(out.entry == note.entry);
            let mut invalid = bytes;
            invalid.push(255);
            assert!(unpack(&invalid).is_err());
        }
        assert!(unpack(b"{}").is_err());
        Ok(())
    }
}

use super::*;
use anyhow::ensure;
use shadow_notes::Media;
use std::collections::HashMap;

#[derive(Default)]
pub(super) struct Previews {
    pub current: Option<Preview>,
    pub thumbnails: HashMap<String, Option<Arc<RenderImage>>>,
    loading: Option<Task<()>>,
}

impl Previews {
    pub fn clear(&mut self, window: &mut Window) {
        self.loading = None;
        if let Some(Preview::Image(image)) = self.current.take() {
            let _ = window.drop_image(image);
        }
        for image in self.thumbnails.drain().filter_map(|(_, data)| data) {
            let _ = window.drop_image(image);
        }
    }
}

pub(super) enum Preview {
    Image(Arc<RenderImage>),
    #[cfg(target_os = "macos")]
    Video(video::Player),
}

impl Preview {
    pub fn element(&self) -> AnyElement {
        let view = div().w_full().h(px(400.)).overflow_hidden();
        match self {
            Self::Image(image) => view
                .child(img(image.clone()).size_full())
                .into_any_element(),
            #[cfg(target_os = "macos")]
            Self::Video(player) => view.child(player.view.clone()).into_any_element(),
        }
    }
}

fn mime(name: &str) -> String {
    mime_guess::from_path(name)
        .first_or_octet_stream()
        .to_string()
}

fn image(name: &str) -> bool {
    let ty = mime(name);
    ty.starts_with("image/") && ty != "image/svg+xml"
}

pub(super) fn can_preview(name: &str) -> bool {
    image(name) || (cfg!(target_os = "macos") && mime(name).starts_with("video/"))
}

pub(super) fn icon(
    id: &str,
    thumbnails: &HashMap<String, Option<Arc<RenderImage>>>,
    size: Pixels,
) -> AnyElement {
    match thumbnails.get(id) {
        Some(Some(image)) => img(image.clone()).size(size).into_any_element(),
        _ => Icon::new(Glyph::Paperclip).small().into_any_element(),
    }
}

fn render_image(file: Media, size: u64, limit: u32, svg: SvgRenderer) -> Result<Arc<RenderImage>> {
    ensure!(size <= 128 * 1024 * 1024, "too_large");
    let bytes = file.read(0..size)?;
    #[cfg(target_os = "macos")]
    let png = thumbnail(&bytes, limit)?;
    #[cfg(not(target_os = "macos"))]
    let png = bytes.to_vec();
    drop(bytes);
    drop(file);
    let mut image = Image::from_bytes(ImageFormat::Png, png);
    let result = image.to_image_data(svg);
    zeroize::Zeroize::zeroize(&mut image.bytes);
    result
}

#[cfg(target_os = "macos")]
fn thumbnail(bytes: &[u8], limit: u32) -> Result<Vec<u8>> {
    use objc2::rc::Retained;
    use objc2_foundation::{NSData, NSDictionary, NSMutableData, NSNumber, NSString};
    use std::ffi::c_void;
    #[link(name = "ImageIO", kind = "framework")]
    unsafe extern "C" {
        static kCGImageSourceCreateThumbnailFromImageAlways: &'static NSString;
        static kCGImageSourceCreateThumbnailWithTransform: &'static NSString;
        static kCGImageSourceThumbnailMaxPixelSize: &'static NSString;
        fn CGImageSourceCreateWithData(data: &NSData, options: *const c_void) -> *mut c_void;
        fn CGImageSourceCreateThumbnailAtIndex(
            source: *mut c_void,
            index: usize,
            options: *const c_void,
        ) -> *mut c_void;
        fn CGImageDestinationCreateWithData(
            data: &NSMutableData,
            ty: &NSString,
            count: usize,
            options: *const c_void,
        ) -> *mut c_void;
        fn CGImageDestinationAddImage(
            dest: *mut c_void,
            image: *mut c_void,
            options: *const c_void,
        );
        fn CGImageDestinationFinalize(dest: *mut c_void) -> bool;
        fn CFRelease(value: *mut c_void);
    }
    // SAFETY: ImageIO creates independent CF objects, released after conversion.
    // The dictionary and data outlive the synchronous ImageIO calls.
    unsafe {
        let data = NSData::with_bytes(bytes);
        let options = NSDictionary::from_retained_objects(
            &[
                kCGImageSourceCreateThumbnailFromImageAlways,
                kCGImageSourceCreateThumbnailWithTransform,
                kCGImageSourceThumbnailMaxPixelSize,
            ],
            &[
                NSNumber::numberWithBool(true),
                NSNumber::numberWithBool(true),
                NSNumber::numberWithUnsignedInt(limit),
            ],
        );
        let source = CGImageSourceCreateWithData(&data, std::ptr::null());
        ensure!(!source.is_null(), "invalid_data");
        let image =
            CGImageSourceCreateThumbnailAtIndex(source, 0, Retained::as_ptr(&options).cast());
        CFRelease(source);
        ensure!(!image.is_null(), "invalid_data");
        let bytes = NSMutableData::new();
        let output = CGImageDestinationCreateWithData(
            &bytes,
            &NSString::from_str("public.png"),
            1,
            std::ptr::null(),
        );
        if output.is_null() {
            CFRelease(image);
            anyhow::bail!("invalid_data");
        }
        CGImageDestinationAddImage(output, image, std::ptr::null());
        CFRelease(image);
        let ok = CGImageDestinationFinalize(output);
        CFRelease(output);
        ensure!(ok, "invalid_data");
        Ok(bytes.to_vec())
    }
}

enum Loaded {
    Image(Arc<RenderImage>),
    #[cfg(target_os = "macos")]
    Video(Box<Media>, u64, String),
}

impl Desktop {
    pub(super) fn load_thumbnails(&mut self, window: &mut Window, cx: &mut Context<Self>) {
        if self.busy || self.media.loading.is_some() {
            return;
        }
        let Some(draft) = &self.draft else {
            return;
        };
        if draft.note.attachments.is_empty() {
            return;
        }
        let text = draft.body.read(cx).value();
        let file = shadow_notes::references(&text).find_map(|(_, id)| {
            if self.media.thumbnails.contains_key(id) {
                return None;
            }
            draft
                .note
                .attachments
                .iter()
                .find(|f| f.id == id && !f.protected && image(&f.name))
        });
        let Some(file) = file else {
            return;
        };
        let id = file.id.clone();
        let size = file.size;
        let note = draft.note.entry.id.clone();
        let vault = self.vault.clone();
        let svg = cx.svg_renderer();
        let task = cx.background_executor().spawn(async move {
            let result = vault
                .open_media(&note, &id, None)
                .and_then(|media| render_image(media, size, 96, svg));
            (note, id, result.ok())
        });
        self.media.loading = Some(cx.spawn_in(window, async move |weak, cx| {
            let (note, id, image) = task.await;
            let _ = weak.update_in(cx, |this, window, cx| {
                this.media.loading = None;
                if !this.unlocked
                    || this.lock_pending
                    || this.cold_pending
                    || this.active_id().as_ref() != Some(&note)
                {
                    if let Some(image) = image {
                        let _ = window.drop_image(image);
                    }
                    return;
                }
                this.media.thumbnails.insert(id, image);
                cx.notify();
            });
        }));
    }

    pub(super) fn preview_file(
        &mut self,
        file: AttachmentRef,
        window: &mut Window,
        cx: &mut Context<Self>,
    ) {
        self.preview_file_with(file, false, window, cx);
    }
    pub(super) fn preview_file_with(
        &mut self,
        file: AttachmentRef,
        system: bool,
        window: &mut Window,
        cx: &mut Context<Self>,
    ) {
        let Some(draft) = &self.draft else {
            return;
        };
        let Some(item) = draft.note.attachments.iter().find(|f| f.id == file.id) else {
            return;
        };
        let size = item.size;
        let note = draft.note.entry.id.clone();
        let password = self.fields.value(cx);
        if !system && file.protected && password.is_empty() {
            self.problem("password_required", cx);
            return;
        }
        self.fields
            .password
            .update(cx, |field, cx| field.set_value("", window, cx));
        let svg = cx.svg_renderer();
        self.work(
            window,
            cx,
            "error_attachment",
            move |vault| {
                let media = if system {
                    vault.open_media_system(&note, &file.id)?
                } else {
                    vault.open_media(
                        &note,
                        &file.id,
                        file.protected.then_some(password.as_str()),
                    )?
                };
                if image(&file.name) {
                    return Ok(Loaded::Image(render_image(media, size, 2048, svg)?));
                }
                #[cfg(target_os = "macos")]
                return Ok(Loaded::Video(Box::new(media), size, mime(&file.name)));
                #[cfg(not(target_os = "macos"))]
                anyhow::bail!("unsupported")
            },
            |this, loaded, window, cx| match loaded {
                _ if this.cold_pending || this.lock_pending => (),
                Loaded::Image(image) => this.media.current = Some(Preview::Image(image)),
                #[cfg(target_os = "macos")]
                Loaded::Video(media, size, ty) => {
                    match video::Player::new(*media, size, ty, window, cx) {
                        Ok(player) => this.media.current = Some(Preview::Video(player)),
                        Err(err) => this.fail(err, "error_attachment", cx),
                    }
                }
            },
        );
    }
}

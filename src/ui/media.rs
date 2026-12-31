use super::Media;
use super::*;
use anyhow::ensure;
use std::collections::HashMap;

#[derive(Default)]
pub(super) struct Previews {
    pub current: Option<Preview>,
    pub thumbnails: HashMap<String, Option<Picture>>,
    loading: Option<Task<()>>,
}

impl Previews {
    pub fn clear(&mut self, window: &mut Window) {
        self.loading = None;
        if let Some(Preview::Image(image)) = self.current.take() {
            let _ = window.drop_image(image.image);
        }
        for image in self.thumbnails.drain().filter_map(|(_, data)| data) {
            let _ = window.drop_image(image.image);
        }
    }
}

pub(super) enum Preview {
    Image(Picture),
    #[cfg(target_os = "macos")]
    Video(video::Player),
}

impl Preview {
    pub fn element(&self) -> AnyElement {
        let view = div().w_full().h(px(400.)).overflow_hidden();
        match self {
            Self::Image(image) => view
                .child(
                    img(image.image.clone())
                        .size_full()
                        .object_fit(ObjectFit::Contain),
                )
                .into_any_element(),
            #[cfg(target_os = "macos")]
            Self::Video(player) => view.child(player.view.clone()).into_any_element(),
        }
    }
}

pub(super) fn mime(name: &str) -> String {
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

#[derive(Clone)]
pub(super) struct Picture {
    pub image: Arc<RenderImage>,
    pub original: Option<(u32, u32)>,
    limit: u32,
}

impl Picture {
    pub fn pixels(&self) -> (u32, u32) {
        self.original.unwrap_or_else(|| {
            let size = self.image.size(0);
            (size.width.0 as u32, size.height.0 as u32)
        })
    }

    pub fn display_size(&self, available: Pixels) -> Size<Pixels> {
        let (width, height) = self.pixels();
        let w = px(width as f32).min(available).max(px(1.));
        size(w, (w * (height as f32 / width.max(1) as f32)).max(px(1.)))
    }
}

pub(super) fn icon(protected: bool, picture: Option<&Picture>, edge: Pixels) -> AnyElement {
    if protected {
        return Icon::new(Glyph::Lock).small().into_any_element();
    }
    match picture {
        Some(pic) => img(pic.image.clone())
            .size(edge)
            .object_fit(ObjectFit::Contain)
            .into_any_element(),
        None => Icon::new(Glyph::Paperclip).small().into_any_element(),
    }
}

fn render_image(file: Media, size: u64, limit: u32, svg: SvgRenderer) -> Result<Picture> {
    ensure!(size <= 128 * 1024 * 1024, "too_large");
    let bytes = file.read(0..size)?;
    #[cfg(target_os = "macos")]
    let (png, original) = thumbnail(&bytes, limit)?;
    #[cfg(not(target_os = "macos"))]
    let (png, original) = (bytes.to_vec(), None);
    drop(bytes);
    drop(file);
    let mut image = Image::from_bytes(ImageFormat::Png, png);
    let result = image.to_image_data(svg);
    zeroize::Zeroize::zeroize(&mut image.bytes);
    let image = result?;
    Ok(Picture {
        image,
        original,
        limit,
    })
}

#[cfg(target_os = "macos")]
type Thumbnail = (Vec<u8>, Option<(u32, u32)>);

#[cfg(target_os = "macos")]
fn thumbnail(bytes: &[u8], limit: u32) -> Result<Thumbnail> {
    use objc2::rc::Retained;
    use objc2_foundation::{NSData, NSDictionary, NSMutableData, NSNumber, NSString};
    use std::ffi::c_void;
    #[link(name = "ImageIO", kind = "framework")]
    unsafe extern "C" {
        static kCGImagePropertyPixelWidth: &'static NSString;
        static kCGImagePropertyPixelHeight: &'static NSString;
        static kCGImagePropertyOrientation: &'static NSString;
        fn CGImageSourceCopyPropertiesAtIndex(
            source: *mut c_void,
            index: usize,
            options: *const c_void,
        ) -> *mut NSDictionary<NSString, objc2::runtime::AnyObject>;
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
        // Read only dimensions from the same ImageIO source before downsampling.
        let original = Retained::from_raw(CGImageSourceCopyPropertiesAtIndex(
            source,
            0,
            std::ptr::null(),
        ))
        .and_then(|props| {
            let number = |key: &NSString| {
                props
                    .objectForKey(key)?
                    .downcast_ref::<NSNumber>()
                    .map(|n| n.unsignedIntValue())
            };
            let w = number(kCGImagePropertyPixelWidth)?;
            let h = number(kCGImagePropertyPixelHeight)?;
            if w == 0 || h == 0 {
                return None;
            }
            Some(
                if matches!(number(kCGImagePropertyOrientation), Some(5..=8)) {
                    (h, w)
                } else {
                    (w, h)
                },
            )
        });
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
        Ok((bytes.to_vec(), original))
    }
}

enum Loaded {
    Image(Picture),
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
        let (side, list) = self.pane_widths();
        let width = (window.viewport_size().width - px(side + list)).as_f32();
        // Quantize resize requests and bound decoded storage for image-heavy notes.
        let limit = if self.page != Page::Library || draft.note.entry.format == "checklist" {
            96
        } else {
            let count = draft
                .note
                .attachments
                .iter()
                .filter(|f| !f.protected && image(&f.name))
                .count()
                .max(1);
            let cap = (4096. / (count as f32).sqrt()).clamp(256., 2048.) as u32;
            ((width * window.scale_factor()).max(256.) as u32)
                .next_multiple_of(256)
                .min(cap)
        };
        let files = &draft.note.attachments;
        let file = files.iter().find(|file| {
            if file.protected || !image(&file.name) {
                return false;
            }
            let id = &file.id;
            if let Some(pic) = self.media.thumbnails.get(id)
                && pic.as_ref().is_none_or(|pic| {
                    pic.limit >= limit || pic.original.is_some_and(|(w, h)| w.max(h) <= pic.limit)
                })
            {
                return false;
            }
            if let Page::AttachmentProperties(target, _) = &self.page {
                return target.id == *id;
            }
            self.page == Page::Attachments
                || draft
                    .body
                    .read(cx)
                    .tokens()
                    .iter()
                    .any(|t| t.token().id().as_str() == id)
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
                .and_then(|media| render_image(media, size, limit, svg));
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
                        let _ = window.drop_image(image.image);
                    }
                    return;
                }
                if let Some(Some(old)) = this.media.thumbnails.insert(id, image) {
                    let _ = window.drop_image(old.image);
                }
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

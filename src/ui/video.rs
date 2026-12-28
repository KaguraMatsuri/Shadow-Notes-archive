//! Native macOS playback. AVFoundation receives only the requested byte ranges
//! from the authenticated resource. No file URL or plaintext temporary file.
use super::*;
use anyhow::{Context as _, ensure};
use objc2::{
    AnyThread, DefinedClass, class, define_class, msg_send,
    rc::Retained,
    runtime::{AnyClass, AnyObject, Bool},
};
use objc2_foundation::{NSData, NSError, NSObject, NSString, NSURL};
use shadow_notes::Media;
use std::{
    ffi::c_void,
    ptr::NonNull,
    sync::atomic::{AtomicBool, Ordering},
};

#[link(name = "AVFoundation", kind = "framework")]
unsafe extern "C" {}
#[link(name = "AVKit", kind = "framework")]
unsafe extern "C" {}
#[link(name = "UniformTypeIdentifiers", kind = "framework")]
unsafe extern "C" {}

unsafe extern "C" {
    fn dispatch_queue_create(label: *const std::ffi::c_char, attr: *const c_void)
    -> *mut AnyObject;
    fn dispatch_release(queue: *mut AnyObject);
}

struct Source {
    file: Media,
    size: u64,
    mime: String,
    stopped: AtomicBool,
}

define_class!(
    // SAFETY: NSObject has no subclass invariants. The delegate owns a
    // thread-safe reader and AVFoundation invokes it on a private serial queue.
    #[unsafe(super(NSObject))]
    #[ivars = Source]
    struct Loader;

    impl Loader {
        #[unsafe(method(resourceLoader:shouldWaitForLoadingOfRequestedResource:))]
        fn load(&self, _loader: &AnyObject, request: &AnyObject) -> Bool {
            if self.ivars().serve(request).is_err() {
                // SAFETY: AVAssetResourceLoadingRequest accepts an NSError for a failed read.
                unsafe {
                    let error = NSError::errorWithDomain_code_userInfo(&NSString::from_str(super::NAME), 1, None);
                    let _: () = msg_send![request, finishLoadingWithError: &*error];
                }
            }
            Bool::YES
        }
    }
);

impl Source {
    fn serve(&self, request: &AnyObject) -> Result<()> {
        // SAFETY: request, its optional information/data requests and their
        // selectors are AVFoundation objects for the lifetime of this callback.
        unsafe {
            ensure!(!self.stopped.load(Ordering::Acquire), "locked");
            let info: *mut AnyObject = msg_send![request, contentInformationRequest];
            if let Some(info) = info.as_ref() {
                let mime = NSString::from_str(&self.mime);
                let ty: Option<Retained<AnyObject>> =
                    msg_send![class!(UTType), typeWithMIMEType: &*mime];
                let ty = ty.context("unsupported")?;
                let name: Retained<NSString> = msg_send![&*ty, identifier];
                let _: () = msg_send![info, setContentType: &*name];
                let _: () = msg_send![info, setContentLength: i64::try_from(self.size)?];
                let _: () = msg_send![info, setByteRangeAccessSupported: Bool::YES];
            }
            let data: *mut AnyObject = msg_send![request, dataRequest];
            if let Some(data) = data.as_ref() {
                let start: i64 = msg_send![data, requestedOffset];
                let current: i64 = msg_send![data, currentOffset];
                let count: isize = msg_send![data, requestedLength];
                let all: Bool = msg_send![data, requestsAllDataToEndOfResource];
                let mut pos = u64::try_from(start.max(current))?;
                let end = if all.as_bool() {
                    self.size
                } else {
                    u64::try_from(start)?
                        .saturating_add(u64::try_from(count)?)
                        .min(self.size)
                };
                while pos < end {
                    let cancelled: Bool = msg_send![request, isCancelled];
                    if cancelled.as_bool() {
                        return Ok(());
                    }
                    ensure!(!self.stopped.load(Ordering::Acquire), "locked");
                    let next = (pos + 1024 * 1024).min(end);
                    let bytes = self.file.read(pos..next)?;
                    ensure!(!self.stopped.load(Ordering::Acquire), "locked");
                    let payload = NSData::with_bytes(&bytes);
                    let _: () = msg_send![data, respondWithData: &*payload];
                    pos = next;
                }
            }
            let _: () = msg_send![request, finishLoading];
        }
        Ok(())
    }
}

pub(super) struct Player {
    pub view: NativeView,
    loader: Retained<Loader>,
    player: Retained<AnyObject>,
}

impl Player {
    fn stream(
        file: Media,
        size: u64,
        mime: String,
    ) -> Result<(Retained<Loader>, Retained<AnyObject>)> {
        // SAFETY: the asset owns the delegate queue and the caller retains the
        // weak delegate for the lifetime of this player.
        unsafe {
            let loader = Loader::alloc().set_ivars(Source {
                file,
                size,
                mime,
                stopped: AtomicBool::new(false),
            });
            let loader: Retained<Loader> = msg_send![super(loader), init];
            let url = NSURL::URLWithString(&NSString::from_str("shadow-media://attachment/video"))
                .context("invalid_data")?;
            let asset: Retained<AnyObject> = msg_send![class!(AVURLAsset), URLAssetWithURL: &*url, options: std::ptr::null::<AnyObject>()];
            let resource: Retained<AnyObject> = msg_send![&*asset, resourceLoader];
            let queue = dispatch_queue_create(c"shadow-notes.media".as_ptr(), std::ptr::null());
            ensure!(!queue.is_null(), "storage_error");
            let _: () = msg_send![&*resource, setDelegate: &*loader, queue: queue];
            dispatch_release(queue);
            let item: Retained<AnyObject> =
                msg_send![class!(AVPlayerItem), playerItemWithAsset: &*asset];
            let player: Retained<AnyObject> =
                msg_send![class!(AVPlayer), playerWithPlayerItem: &*item];
            Ok((loader, player))
        }
    }

    pub fn new(
        file: Media,
        size: u64,
        mime: String,
        window: &mut Window,
        cx: &mut App,
    ) -> Result<Self> {
        // SAFETY: called on the GPUI main thread. AVPlayerView is an unattached
        // NSView retained by NativeView. The loader remains alive with the player.
        unsafe {
            let (loader, player) = Self::stream(file, size, mime)?;
            let class = AnyClass::get(c"AVPlayerView").context("unsupported")?;
            let native: Retained<AnyObject> = msg_send![class, new];
            let _: () = msg_send![&*native, setPlayer: &*player];
            let _: () = msg_send![&*native, setAllowsPictureInPicturePlayback: Bool::NO];
            let _: () = msg_send![&*native, setAllowsVideoFrameAnalysis: Bool::NO];
            let view = NativeView::new(NonNull::from(&*native).cast(), window, cx)?;
            view.reserve_action::<Lock>();
            let _: () = msg_send![&*player, play];
            Ok(Self {
                view,
                loader,
                player,
            })
        }
    }
}

impl Drop for Player {
    fn drop(&mut self) {
        self.loader.ivars().stopped.store(true, Ordering::Release);
        // SAFETY: the player is retained on the main thread until this point.
        unsafe {
            let _: () = msg_send![&*self.player, pause];
            let _: () = msg_send![&*self.player, replaceCurrentItemWithPlayerItem: std::ptr::null::<AnyObject>()];
        }
    }
}

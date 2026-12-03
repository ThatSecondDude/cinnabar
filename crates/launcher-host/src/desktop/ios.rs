//! Native iOS in-app Safari (`SFSafariViewController`) and Apple Files (`UIDocumentPickerViewController`) bridge.

use block2::RcBlock;
use dispatch2::DispatchQueue;
use objc2::{
    DefinedClass, MainThreadMarker, MainThreadOnly, define_class, msg_send,
    rc::{Allocated, Retained},
    runtime::{AnyClass, AnyObject, Bool, NSObjectProtocol, ProtocolObject},
};
use objc2_foundation::{NSArray, NSDictionary, NSObject, NSString, NSURL};
use objc2_ui_kit::{
    UIApplication, UIDocumentPickerDelegate, UIDocumentPickerViewController, UIViewController,
    UIWindow, UIWindowScene,
};
use std::{
    cell::RefCell,
    ffi::c_void,
    path::{Path, PathBuf},
    sync::mpsc,
};

#[link(name = "SafariServices", kind = "framework")]
unsafe extern "C" {
    fn dlopen(filename: *const libc::c_char, flag: libc::c_int) -> *mut c_void;
}

struct PickerIvars {
    sender: RefCell<Option<mpsc::Sender<Vec<PathBuf>>>>,
    max_bytes: Option<u64>,
}

define_class!(
    #[unsafe(super = NSObject)]
    #[thread_kind = MainThreadOnly]
    #[name = "CinnabarDocumentPickerDelegate"]
    #[ivars = PickerIvars]
    struct DocumentPickerDelegate;

    unsafe impl NSObjectProtocol for DocumentPickerDelegate {}

    unsafe impl UIDocumentPickerDelegate for DocumentPickerDelegate {
        #[unsafe(method(documentPicker:didPickDocumentsAtURLs:))]
        fn did_pick(&self, _controller: &UIDocumentPickerViewController, urls: &NSArray<NSURL>) {
            let mut copied_paths = Vec::new();
            let temp_root = std::env::temp_dir().join(format!(
                "cinnabar-picked-{}",
                std::time::SystemTime::now()
                    .duration_since(std::time::UNIX_EPOCH)
                    .map(|d| d.as_nanos())
                    .unwrap_or(0)
            ));
            let _ = std::fs::create_dir_all(&temp_root);

            for (idx, url) in urls.iter().enumerate() {
                let accessed = unsafe { url.startAccessingSecurityScopedResource() };
                if let Some(src_path) = url.to_file_path() {
                    if let Some(copied) =
                        copy_picked_file(&src_path, &temp_root, idx, self.ivars().max_bytes)
                    {
                        copied_paths.push(copied);
                    }
                }
                if accessed {
                    unsafe { url.stopAccessingSecurityScopedResource() };
                }
            }

            if let Some(tx) = self.ivars().sender.borrow_mut().take() {
                let _ = tx.send(copied_paths);
            }
        }

        #[unsafe(method(documentPickerWasCancelled:))]
        fn was_cancelled(&self, _controller: &UIDocumentPickerViewController) {
            if let Some(tx) = self.ivars().sender.borrow_mut().take() {
                let _ = tx.send(Vec::new());
            }
        }
    }
);

impl DocumentPickerDelegate {
    fn new(
        mtm: MainThreadMarker,
        sender: mpsc::Sender<Vec<PathBuf>>,
        max_bytes: Option<u64>,
    ) -> Retained<Self> {
        let this = mtm.alloc().set_ivars(PickerIvars {
            sender: RefCell::new(Some(sender)),
            max_bytes,
        });
        unsafe { msg_send![super(this), init] }
    }
}

fn copy_picked_file(
    src: &Path,
    temp_root: &Path,
    idx: usize,
    max_bytes: Option<u64>,
) -> Option<PathBuf> {
    let meta = std::fs::metadata(src).ok()?;
    if let Some(limit) = max_bytes {
        if meta.len() > limit {
            tracing::warn!(
                "picked file {} exceeds size limit ({} > {limit})",
                src.display(),
                meta.len()
            );
            return None;
        }
    }
    let file_name = src.file_name()?;
    let slot = temp_root.join(idx.to_string());
    std::fs::create_dir_all(&slot).ok()?;
    let dest = slot.join(file_name);
    std::fs::copy(src, &dest).ok()?;
    Some(dest)
}

fn top_view_controller(mtm: MainThreadMarker) -> Option<Retained<UIViewController>> {
    let app = UIApplication::sharedApplication(mtm);
    let mut active_window: Option<Retained<UIWindow>> = None;
    for scene in app.connectedScenes().iter() {
        if let Some(win_scene) = scene.downcast_ref::<UIWindowScene>() {
            for window in win_scene.windows().iter() {
                if window.isKeyWindow() {
                    active_window = Some(window);
                    break;
                }
                if active_window.is_none() {
                    active_window = Some(window);
                }
            }
        }
    }
    let mut vc = active_window?.rootViewController()?;
    while let Some(presented) = vc.presentedViewController() {
        vc = presented;
    }
    Some(vc)
}

fn present_in_app_safari(presenter: &UIViewController, ns_url: &NSURL) -> bool {
    unsafe {
        let _ = dlopen(
            c"/System/Library/Frameworks/SafariServices.framework/SafariServices".as_ptr(),
            libc::RTLD_NOW,
        );
    }
    let Some(cls) = AnyClass::get(c"SFSafariViewController") else {
        return false;
    };
    let safari: Option<Retained<AnyObject>> = unsafe {
        let alloc: Allocated<AnyObject> = msg_send![cls, alloc];
        msg_send![alloc, initWithURL: ns_url]
    };
    let Some(safari) = safari else {
        return false;
    };
    let safari_vc: Retained<UIViewController> = unsafe { Retained::cast_unchecked(safari) };
    presenter.presentViewController_animated_completion(&safari_vc, true, None);
    true
}

/// Presents `url` inside an in-app `SFSafariViewController` sheet on the UIKit main thread so
/// Cinnabar stays active in the foreground and iOS never suspends background OAuth polling.
pub(super) fn open_url(url: &str) -> bool {
    let (tx, rx) = mpsc::channel();
    let url = url.to_owned();
    DispatchQueue::main().exec_async(move || {
        let Some(mtm) = MainThreadMarker::new() else {
            let _ = tx.send(false);
            return;
        };
        let ns_str = NSString::from_str(&url);
        let Some(ns_url) = NSURL::URLWithString(&ns_str) else {
            let _ = tx.send(false);
            return;
        };
        let scheme = ns_url
            .scheme()
            .map(|s| s.to_string().to_ascii_lowercase())
            .unwrap_or_default();
        if (scheme == "http" || scheme == "https")
            && let Some(presenter) = top_view_controller(mtm)
            && present_in_app_safari(&presenter, &ns_url)
        {
            let _ = tx.send(true);
            return;
        }
        let app = UIApplication::sharedApplication(mtm);
        let options: Retained<NSDictionary<NSString, AnyObject>> = NSDictionary::new();
        let handler: RcBlock<dyn Fn(Bool)> = RcBlock::new(move |success: Bool| {
            let _ = tx.send(success.as_bool());
        });
        unsafe {
            app.openURL_options_completionHandler(&ns_url, &options, Some(&handler));
        }
    });
    rx.recv().unwrap_or(false)
}

/// Presents Apple's native Files picker and copies chosen documents into app temp storage.
pub(super) fn pick_documents(multiple: bool, max_bytes: Option<u64>) -> Result<Vec<PathBuf>, String> {
    let (tx, rx) = mpsc::channel();
    DispatchQueue::main().exec_async(move || {
        let Some(mtm) = MainThreadMarker::new() else {
            let _ = tx.send(Vec::new());
            return;
        };
        let Some(presenter) = top_view_controller(mtm) else {
            tracing::warn!("no active UIViewController to present document picker");
            let _ = tx.send(Vec::new());
            return;
        };
        let types = NSArray::from_slice(&[&*NSString::from_str("public.data")]);
        #[allow(deprecated)]
        let picker = UIDocumentPickerViewController::initWithDocumentTypes_inMode(
            mtm.alloc(),
            &types,
            objc2_ui_kit::UIDocumentPickerMode::Import,
        );
        picker.setAllowsMultipleSelection(multiple);
        let delegate = DocumentPickerDelegate::new(mtm, tx, max_bytes);
        picker.setDelegate(Some(ProtocolObject::from_ref(&*delegate)));
        std::mem::forget(delegate);
        presenter.presentViewController_animated_completion(&picker, true, None);
    });
    Ok(rx.recv().unwrap_or_default())
}

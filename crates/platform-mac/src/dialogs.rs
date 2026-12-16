//! The open and save panels (`NSOpenPanel` / `NSSavePanel`), presented as a sheet on an app window. They replace
//! SwiftUI's `fileImporter` and `NSSavePanel.runModal`: the chosen paths stay in the app's Rust side and are
//! never handed to the web view.
//!
//! Audit notes: two unsafe steps. One turns the window pointer Tauri gives (`ns_window`) into a reference; the
//! caller guarantees it is a live `NSWindow` (we are on the main thread, where windows are only closed by the event
//! loop we are running in). The other makes the panel with a plain `msg_send!` whose answer may be nil (see
//! [`did_not_open`]). The panels are configured and presented with safe `objc2` bindings, and the completion handler
//! only reads the chosen URLs. Never called from tests.
#![allow(unsafe_code)]

use block2::RcBlock;
use macvpn_core::l10n;
use objc2::rc::Retained;
use objc2::{ClassType, MainThreadMarker, msg_send};
use objc2_app_kit::{NSModalResponse, NSModalResponseOK, NSOpenPanel, NSSavePanel, NSWindow};
use objc2_foundation::NSString;
use std::cell::RefCell;
use std::ffi::c_void;
use std::path::PathBuf;
use std::sync::{Mutex, PoisonError};

/// Why the last panel handed over nothing although it was not cancelled ([`take_refusal`]); one panel at a time.
static REFUSAL: Mutex<Option<String>> = Mutex::new(None);

fn set_refusal(why: Option<String>) {
    *REFUSAL.lock().unwrap_or_else(PoisonError::into_inner) = why;
}

/// The reason the last panel did not open, said once (`None`: it opened, and nothing chosen was a cancel).
pub fn take_refusal() -> Option<String> {
    REFUSAL.lock().unwrap_or_else(PoisonError::into_inner).take()
}

/// AppKit could not make a panel. The panel lives in a system service; when that service does not answer for a
/// minute (seen while a mounted SMB share hung), `+savePanel` / `+openPanel` log "Exception raised while trying to
/// init the bridge" and return nil. The generated bindings panic on that nil, and the panic stopped the event loop:
/// the app quit.
fn did_not_open() {
    set_refusal(Some(l10n::tr(
        "The file panel did not open: macOS did not answer in time. A network share that does not respond can cause this. Check it in Finder, then try again.",
        &[],
    )));
}

fn new_open_panel(_mtm: MainThreadMarker) -> Option<Retained<NSOpenPanel>> {
    // SAFETY: `+[NSOpenPanel openPanel]` takes no arguments and returns an autoreleased `NSOpenPanel` or nil; the
    // marker proves we are on the main thread, where AppKit panels must be made.
    unsafe { msg_send![NSOpenPanel::class(), openPanel] }
}

fn new_save_panel(_mtm: MainThreadMarker) -> Option<Retained<NSSavePanel>> {
    // SAFETY: as `new_open_panel`, for `+[NSSavePanel savePanel]`.
    unsafe { msg_send![NSSavePanel::class(), savePanel] }
}

/// Shows an open panel for files as a sheet on `window` (an `NSWindow *`). `done` gets the chosen file paths
/// (empty on cancel, or if this is not the main thread or there is no window; empty with a [`take_refusal`] when the
/// panel could not be made). Returns at once.
pub fn choose_files(window: *mut c_void, multiple: bool, done: impl FnOnce(Vec<PathBuf>) + 'static) {
    set_refusal(None);
    let (Some(mtm), Some(window)) = (MainThreadMarker::new(), window_ref(window)) else {
        done(Vec::new());
        return;
    };
    let Some(panel) = new_open_panel(mtm) else {
        did_not_open();
        done(Vec::new());
        return;
    };
    panel.setCanChooseFiles(true);
    panel.setCanChooseDirectories(false);
    panel.setAllowsMultipleSelection(multiple);
    panel.setResolvesAliases(true);
    let done = RefCell::new(Some(done));
    let chosen = panel.clone();
    let handler = RcBlock::new(move |response: NSModalResponse| {
        let Some(done) = done.borrow_mut().take() else { return };
        let paths = if response == NSModalResponseOK {
            chosen.URLs().iter().filter_map(|url| url.to_file_path()).collect()
        } else {
            Vec::new()
        };
        done(paths);
    });
    panel.beginSheetModalForWindow_completionHandler(window, &handler);
}

/// Shows a save panel as a sheet on `window` with the proposed file name and the message line. `done` gets the
/// chosen path (`None` on cancel, or if this is not the main thread or there is no window; `None` with a
/// [`take_refusal`] when the panel could not be made). Returns at once.
pub fn choose_save_path(
    window: *mut c_void,
    file_name: &str,
    message: Option<&str>,
    done: impl FnOnce(Option<PathBuf>) + 'static,
) {
    set_refusal(None);
    let (Some(mtm), Some(window)) = (MainThreadMarker::new(), window_ref(window)) else {
        done(None);
        return;
    };
    let Some(panel) = new_save_panel(mtm) else {
        did_not_open();
        done(None);
        return;
    };
    panel.setNameFieldStringValue(&NSString::from_str(file_name));
    panel.setCanCreateDirectories(true);
    if let Some(message) = message {
        panel.setMessage(Some(&NSString::from_str(message)));
    }
    let done = RefCell::new(Some(done));
    let chosen = panel.clone();
    let handler = RcBlock::new(move |response: NSModalResponse| {
        let Some(done) = done.borrow_mut().take() else { return };
        let path = if response == NSModalResponseOK { chosen.URL().and_then(|url| url.to_file_path()) } else { None };
        done(path);
    });
    panel.beginSheetModalForWindow_completionHandler(window, &handler);
}

fn window_ref<'a>(window: *mut c_void) -> Option<&'a NSWindow> {
    // SAFETY: the pointer comes from Tauri's `ns_window()` for a window that is open; we are on the main thread
    // (checked by the caller through `MainThreadMarker`), so it cannot be released while the panel is set up.
    // A null pointer gives `None`.
    unsafe { window.cast::<NSWindow>().as_ref() }
}

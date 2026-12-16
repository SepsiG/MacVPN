//! The open / save panels as sheets on an app window (the platform's
//! [`FilePanels`](macvpn_platform_api::FilePanels)), awaited from a command.
//! The chosen paths stay here: no command takes or returns a file path, so the web view can neither name a file
//! to read or write nor learn where the user's files are.

use std::path::PathBuf;
use std::sync::atomic::Ordering;
use std::sync::mpsc;
use tauri::{AppHandle, Manager};

use crate::platform;
use crate::state::AppState;

/// One panel at a time; released when the panel's answer arrives.
struct Busy<'a>(&'a AppState);

impl<'a> Busy<'a> {
    fn take(state: &'a AppState) -> Result<Self, String> {
        if state.dialog_open.swap(true, Ordering::SeqCst) {
            return Err("a panel is already open".into());
        }
        Ok(Busy(state))
    }
}

impl Drop for Busy<'_> {
    fn drop(&mut self) {
        self.0.dialog_open.store(false, Ordering::SeqCst);
    }
}

async fn receive<T: Send + 'static>(rx: mpsc::Receiver<T>) -> Result<T, String> {
    tauri::async_runtime::spawn_blocking(move || rx.recv().map_err(|_| "the panel closed".to_string()))
        .await
        .map_err(|e| e.to_string())?
}

/// The files chosen in an open panel on `window` (empty: cancelled). An error when the user chose something the app
/// cannot read, or the panel could not open (the platform's
/// [`take_refusal`](macvpn_platform_api::FilePanels::take_refusal)).
pub async fn choose_files(
    app: &AppHandle,
    state: &AppState,
    window: &str,
    multiple: bool,
) -> Result<Vec<PathBuf>, String> {
    let _busy = Busy::take(state)?;
    let window = app.get_webview_window(window).ok_or("no window")?;
    let (tx, rx) = mpsc::channel();
    let target = window.clone();
    window
        .run_on_main_thread(move || {
            let done: Box<dyn FnOnce(Vec<PathBuf>)> = Box::new(move |paths| {
                let _ = tx.send(paths);
            });
            match platform::native_window(&target) {
                Some(native) => platform::get().file_panels().choose_files(native, multiple, done),
                // No window: as a cancelled panel.
                None => done(Vec::new()),
            }
        })
        .map_err(|e| e.to_string())?;
    settle(receive(rx).await?, || platform::get().file_panels().take_refusal())
}

/// The path chosen in a save panel on `window` (`None`: cancelled). An error when the panel could not open (macOS:
/// the system's panel service did not answer, e.g. while a network share hangs).
pub async fn choose_save_path(
    app: &AppHandle,
    state: &AppState,
    window: &str,
    file_name: String,
    message: Option<String>,
) -> Result<Option<PathBuf>, String> {
    let _busy = Busy::take(state)?;
    let window = app.get_webview_window(window).ok_or("no window")?;
    let (tx, rx) = mpsc::channel();
    let target = window.clone();
    window
        .run_on_main_thread(move || {
            let done: Box<dyn FnOnce(Option<PathBuf>)> = Box::new(move |path| {
                let _ = tx.send(path);
            });
            match platform::native_window(&target) {
                Some(native) => {
                    platform::get().file_panels().choose_save_path(native, &file_name, message.as_deref(), done);
                }
                // No window: as a cancelled panel.
                None => done(None),
            }
        })
        .map_err(|e| e.to_string())?;
    settle(receive(rx).await?, || platform::get().file_panels().take_refusal())
}

/// A panel's answer: the chosen path(s), or nothing.
trait Answer {
    fn is_nothing(&self) -> bool;
}

impl Answer for Option<PathBuf> {
    fn is_nothing(&self) -> bool {
        self.is_none()
    }
}

impl Answer for Vec<PathBuf> {
    fn is_nothing(&self) -> bool {
        self.is_empty()
    }
}

/// An answer with nothing in it is the platform's refusal when it has one, else a cancel. `refusal` is asked only
/// for an empty answer, so a choice never turns into an error.
fn settle<T: Answer>(answer: T, refusal: impl FnOnce() -> Option<String>) -> Result<T, String> {
    if answer.is_nothing()
        && let Some(why) = refusal()
    {
        return Err(why);
    }
    Ok(answer)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_cancelled_panel_is_nothing() {
        assert_eq!(settle(None::<PathBuf>, || None), Ok(None));
        assert_eq!(settle(Vec::<PathBuf>::new(), || None), Ok(Vec::new()));
    }

    #[test]
    fn a_panel_that_could_not_open_is_an_error_not_a_cancel() {
        let why = || Some("the file panel did not open".to_string());
        assert_eq!(settle(None::<PathBuf>, why), Err("the file panel did not open".to_string()));
        assert_eq!(settle(Vec::<PathBuf>::new(), why), Err("the file panel did not open".to_string()));
    }

    #[test]
    fn a_chosen_path_wins_and_the_refusal_is_not_asked() {
        let path = PathBuf::from("/tmp/team.macvpncatalog");
        let asked = || -> Option<String> { panic!("a chosen path needs no refusal") };
        assert_eq!(settle(Some(path.clone()), asked), Ok(Some(path)));
    }
}

//! Watches the managed folders for changes over the system's file system events (FSEvents on macOS, inotify on
//! Linux, `ReadDirectoryChangesW` on Windows; never a polling backend).
//!
//! Nothing above the managed root is ever watched. If the root does not exist, nothing is watched at all (an
//! inactive [`FolderWatch`]: no thread, no system watch); the app's syncs at launch, wake and vault unlock pick it
//! up later. Inside the root, every folder is watched non-recursively: its own changes and those of its direct
//! entries. A sub-folder that does not exist is watched through its nearest existing ancestor (at most the root),
//! and watched itself once it appears; one that is deleted falls back to that ancestor again. If the root itself is
//! deleted (or can no longer be watched), the watch reports the change once and stops. Only events about a folder, its direct entries, or the path
//! towards a missing sub-folder call `on_change`. The watcher's thread sleeps until the system reports an event (no
//! timer); debouncing is left to the caller (`ManagedService`).

use notify::{Config, Event, EventKind, EventKindMask, RecursiveMode, Watcher};
use std::collections::BTreeSet;
use std::io;
use std::path::{Component, Path, PathBuf};
use std::sync::mpsc::{self, Receiver, Sender};
use std::thread::{self, JoinHandle};
use std::time::Duration;

/// The event-driven backend of this OS (FSEvents, inotify, `ReadDirectoryChangesW`); a test checks that it is never
/// `notify::PollWatcher`.
type Backend = notify::RecommendedWatcher;

/// FSEvents coalesces the events of this window into one wakeup (the first is delivered at once): small against
/// the caller's debounce, and a burst of copies wakes the app about once a second.
const FSEVENTS_LATENCY: Duration = Duration::from_secs(1);

/// A watch; dropping it stops the watch (and waits for the watcher's thread, unless dropped on it). Inactive when
/// the root did not exist, or after the root was deleted.
#[derive(Debug)]
pub struct FolderWatch {
    messages: Option<Sender<Message>>,
    worker: Option<JoinHandle<()>>,
}

impl FolderWatch {
    /// Whether the watcher's thread still runs (false: the root was missing at the start, or has been deleted).
    pub fn is_active(&self) -> bool {
        self.worker.as_ref().is_some_and(|w| !w.is_finished())
    }
}

impl Drop for FolderWatch {
    fn drop(&mut self) {
        if let Some(messages) = &self.messages {
            let _ = messages.send(Message::Stop);
        }
        if let Some(worker) = self.worker.take()
            && worker.thread().id() != thread::current().id()
        {
            let _ = worker.join();
        }
    }
}

enum Message {
    Event(notify::Result<Event>),
    Stop,
}

/// Watches `root` and its `sub_folders` (relative paths below `root`, e.g. the login name; any other path is
/// ignored), non-recursively. A missing `root`: an inactive watch, not an error. A sub-folder that does not exist is
/// watched through its nearest existing ancestor inside `root`, and taken over when it appears. `on_change` runs on
/// the watcher's thread; it should only call `ManagedService::request` (which debounces). Dropping the handle stops
/// the watch.
///
/// `Err`: the system watcher could not be created, or the existing `root` cannot be watched.
pub fn watch_folders(
    root: PathBuf,
    sub_folders: Vec<PathBuf>,
    on_change: Box<dyn Fn() + Send + Sync>,
) -> io::Result<FolderWatch> {
    let Some(root) = root.is_dir().then(|| root.canonicalize()).transpose()? else {
        return Ok(FolderWatch { messages: None, worker: None });
    };
    let below =
        |sub: &PathBuf| !sub.as_os_str().is_empty() && sub.components().all(|c| matches!(c, Component::Normal(_)));
    let folders =
        std::iter::once(root.clone()).chain(sub_folders.iter().filter(|s| below(s)).map(|s| root.join(s))).collect();
    let (messages, inbox) = mpsc::channel();
    let events = messages.clone();
    let config = Config::default().with_event_kinds(EventKindMask::CORE).with_fsevent_latency(FSEVENTS_LATENCY);
    let handler = move |event| {
        let _ = events.send(Message::Event(event));
    };
    let watcher = Backend::new(handler, config).map_err(io_error)?;
    let mut state = State { watcher, root, folders, watched: BTreeSet::new() };
    state.watcher.watch(&state.root, RecursiveMode::NonRecursive).map_err(io_error)?;
    state.watched.insert(state.root.clone());
    state.rearm(&state.resolve_all().0, &BTreeSet::new());
    let worker = thread::Builder::new().name("folder-watch".into()).spawn(move || state.run(&inbox, &*on_change))?;
    Ok(FolderWatch { messages: Some(messages), worker: Some(worker) })
}

struct State {
    watcher: Backend,
    /// The managed root, canonical (FSEvents reports `/private/var` for `/var`).
    root: PathBuf,
    /// The root and its sub-folders below it.
    folders: Vec<PathBuf>,
    /// The paths watched now: the existing folders and the nearest existing ancestors (inside the root) of the
    /// missing ones.
    watched: BTreeSet<PathBuf>,
}

impl State {
    /// Handles the events until [`Message::Stop`] or the root's deletion: one `on_change` and one re-arm per batch
    /// of queued events. The root's deletion is reported once; then the watch ends (never its parent).
    ///
    /// The root counts as deleted when it is no directory any more, or when it cannot be watched after the re-arm.
    /// The second catches Windows: a deleted folder stays delete-pending while any handle on it is open (the
    /// deleting program's, a scanner's), and `Path::is_dir` still finds it in its parent's listing; its watch has
    /// ended with the deletion (notify reports the root's removal and unwatches it), and opening it again fails.
    fn run(mut self, inbox: &Receiver<Message>, on_change: &(dyn Fn() + Send + Sync)) {
        while let Ok(first) = inbox.recv() {
            let (wanted, targets) = self.resolve_all();
            let mut relevant = false;
            let mut refresh = BTreeSet::new();
            for message in std::iter::once(first).chain(inbox.try_iter()) {
                match message {
                    Message::Stop => return,
                    Message::Event(event) => relevant |= self.note(event, &targets, &mut refresh),
                }
            }
            if !self.root.is_dir() {
                return self.end(on_change);
            }
            self.rearm(&wanted, &refresh);
            if !self.watched.contains(&self.root) {
                return self.end(on_change);
            }
            if relevant {
                on_change();
            }
        }
    }

    /// Stops the system watch, then reports the root's deletion.
    fn end(self, on_change: &(dyn Fn() + Send + Sync)) {
        drop(self);
        on_change();
    }

    /// `(the paths to watch, the folders as the events name them, as [`key`]s)`: [`resolve`] of every folder, once
    /// per batch of events.
    fn resolve_all(&self) -> (BTreeSet<PathBuf>, Vec<PathBuf>) {
        self.folders.iter().filter_map(|f| resolve(&self.root, f)).map(|(watch, target)| (watch, key(&target))).unzip()
    }

    /// Whether `event` concerns one of the `targets` (the folders as [`resolve`] names them, as [`key`]s): the
    /// folder, a direct entry (not a sub-folder's content changing), or a path inside the root towards it. The watched paths it reports on (their watch may have ended) go
    /// to `refresh`. An error or a lost-events notice counts as a change; the watched paths an error names go to
    /// `refresh` too (notify ends the watch it fails on).
    fn note(&self, event: notify::Result<Event>, targets: &[PathBuf], refresh: &mut BTreeSet<PathBuf>) -> bool {
        let event = match event {
            Ok(event) => event,
            Err(error) => {
                for raw in &error.paths {
                    self.refresh_named(&key(raw), refresh);
                }
                return true;
            }
        };
        let root = key(&self.root);
        let mut relevant = event.need_rescan();
        // Windows reports a change inside a sub-folder as a change of the sub-folder's entry: another user's folder
        // (or a deeper one) changing is no change of a watched folder.
        let modified = matches!(event.kind, EventKind::Modify(_));
        for raw in &event.paths {
            let path = key(raw);
            self.refresh_named(&path, refresh);
            relevant |= targets.iter().any(|t| *t == path || (t.starts_with(&path) && path.starts_with(&root)));
            relevant |= targets.iter().any(|t| path.parent() == Some(t.as_path())) && !(modified && raw.is_dir());
        }
        relevant
    }

    /// Adds the watched path that `path` (a [`key`]) names, if any, to `refresh`.
    fn refresh_named(&self, path: &Path, refresh: &mut BTreeSet<PathBuf>) {
        refresh.extend(self.watched.iter().filter(|w| key(w) == path).cloned());
    }

    /// Watches the `wanted` paths (each folder, or its nearest existing ancestor) and nothing else. The paths in
    /// `refresh` are watched anew (a deleted and recreated folder's old watch is gone). A path that cannot be watched
    /// is skipped (tried again at the next event).
    fn rearm(&mut self, wanted: &BTreeSet<PathBuf>, refresh: &BTreeSet<PathBuf>) {
        let stale: Vec<PathBuf> =
            self.watched.iter().filter(|w| !wanted.contains(*w) || refresh.contains(*w)).cloned().collect();
        for path in stale {
            // The watch may have ended with its folder already.
            let _ = self.watcher.unwatch(&path);
            self.watched.remove(&path);
        }
        for path in wanted {
            if !self.watched.contains(path) && self.watcher.watch(path, RecursiveMode::NonRecursive).is_ok() {
                self.watched.insert(path.clone());
            }
        }
    }
}

/// `(the path to watch, the folder's path as the events name it)`: the nearest existing directory of `folder`
/// (itself first, the canonical `root` at most), canonical, and the folder below it. `None`: the root is gone.
fn resolve(root: &Path, folder: &Path) -> Option<(PathBuf, PathBuf)> {
    folder.ancestors().take_while(|a| a.starts_with(root)).filter(|a| a.is_dir()).find_map(|existing| {
        let canonical = existing.canonicalize().ok()?;
        let rest = folder.strip_prefix(existing).ok()?;
        Some((canonical.clone(), if rest.as_os_str().is_empty() { canonical } else { canonical.join(rest) }))
    })
}

/// A path as compared: case-insensitive where the file system usually is (macOS, Windows), as is elsewhere.
fn key(path: &Path) -> PathBuf {
    if macvpn_core::fsx::NAMES_CASE_INSENSITIVE {
        PathBuf::from(path.to_string_lossy().to_lowercase())
    } else {
        path.to_path_buf()
    }
}

fn io_error(e: notify::Error) -> io::Error {
    match e.kind {
        notify::ErrorKind::Io(e) => e,
        _ => io::Error::other(e.to_string()),
    }
}

#[cfg(test)]
mod tests {
    #[test]
    fn the_backend_is_event_driven_not_polling() {
        let backend = std::any::type_name::<super::Backend>();
        assert!(!backend.contains("Poll"), "{backend}");
        assert!(
            ["FsEventWatcher", "INotifyWatcher", "ReadDirectoryChangesWatcher"].iter().any(|b| backend.ends_with(b)),
            "{backend}"
        );
    }
}

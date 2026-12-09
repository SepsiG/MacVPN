//! The managed folder service (spec `2026-12-09-managed-folder-design.md`, section 4): a sync scans the managed
//! folder ([`macvpn_core::managed::scan`]) and applies it through the [`CatalogService`]. Syncs run on request
//! (file system events, app start, "Sync now"), debounced so a copy of several files is one sync, and again after
//! an unlock when the vault was locked. No polling: the service's thread sleeps on a condvar until it is asked.

use crate::catalog::{CatalogService, RefreshResult};
use crate::deps::{Clock, SystemClock};
use macvpn_core::date::Date;
use macvpn_core::managed::payload::{ManagedProblem, build_payload};
use macvpn_core::managed::scan::{FolderState, scan};
use macvpn_core::managed::trust;
use serde::Serialize;
use std::io;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Condvar, Mutex, MutexGuard, PoisonError, RwLock};
use std::thread::JoinHandle;
use std::time::{Duration, Instant};

/// How long the folder must be quiet after a [`ManagedService::request`] before the sync runs: a GPO or Intune
/// copy of several files is one sync.
pub const DEBOUNCE: Duration = Duration::from_secs(2);

/// The longest a requested sync waits: a steady stream of changes moves it by [`DEBOUNCE`] each time, but never
/// beyond this long after the first request of the burst.
pub const MAX_DELAY: Duration = Duration::from_secs(30);

/// The trust check of a folder or file below the managed root: `(root, path)`; `Err` and `Ok(false)` both mean
/// untrusted ([`trust::is_trusted`] in production).
pub type TrustFn = Arc<dyn Fn(&Path, &Path) -> io::Result<bool> + Send + Sync>;

/// The check of an opened file's metadata ([`trust::opened_file_is_trusted`] in production).
pub type OpenedFn = Arc<dyn Fn(&std::fs::Metadata) -> bool + Send + Sync>;

type Logger = Arc<dyn Fn(&str) + Send + Sync>;

/// What the service works with.
pub struct ManagedDeps {
    /// The platform's managed root (`managed_root()` on the platform trait).
    pub root: PathBuf,
    /// The user's login name: the name of the user's own sub-folder.
    pub login: String,
    /// The trust check of the folders, the config files and the files they reference.
    pub trusted: TrustFn,
    /// The check of an opened config file.
    pub opened: OpenedFn,
    /// The catalog service that stores the managed connections under `MANAGED_CATALOG_ID`: a sync applies the
    /// folder through it, and the status card counts the managed connections through its badges.
    pub catalogs: Arc<CatalogService>,
    /// The time of the last completed sync.
    pub clock: Arc<dyn Clock>,
}

impl ManagedDeps {
    /// The production wiring: the OS trust checks and the system clock.
    pub fn production(root: PathBuf, login: String, catalogs: Arc<CatalogService>) -> Self {
        ManagedDeps {
            root,
            login,
            trusted: Arc::new(trust::is_trusted),
            opened: Arc::new(trust::opened_file_is_trusted),
            catalogs,
            clock: Arc::new(SystemClock),
        }
    }
}

/// A file or folder that was left out, as the Settings section lists it. Never contains file contents.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct ManagedProblemView {
    /// The file or folder name.
    pub file: String,
    /// Why it was left out, in the user's language.
    pub reason: String,
}

/// The status the Settings section shows.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct ManagedView {
    /// The managed root.
    pub folder: String,
    /// The user's own sub-folder.
    pub user_folder: String,
    /// The last scan's result: `"absent"` (also before the first scan), `"untrusted"`, `"unreadable"` or
    /// `"present"`.
    pub state: &'static str,
    /// When the last sync completed (ISO 8601); an untrusted or unreadable folder or a locked vault is not one.
    pub last_sync: Option<String>,
    /// What the last scan left out, and why.
    pub problems: Vec<ManagedProblemView>,
    /// The managed connections in the vault (none while it is locked).
    pub connections: usize,
}

/// The last sync's outcome.
struct Status {
    state: FolderState,
    problems: Vec<ManagedProblem>,
    last_sync: Option<Date>,
    /// The last sync found the vault locked: [`ManagedService::unlocked`] runs it again.
    waiting_for_unlock: bool,
    /// How many unlocks were reported: a sync that finds the vault locked while one lands during it runs again at
    /// once instead of waiting for the next unlock.
    unlocks: u64,
}

/// The debounce loop's state.
#[derive(Default)]
struct Pending {
    /// When the requested sync runs.
    due: Option<Instant>,
    /// The first request of the current burst: the sync is due [`MAX_DELAY`] after it at the latest.
    first: Option<Instant>,
    stopped: bool,
}

/// Keeps the managed connections in step with the managed folder.
pub struct ManagedService {
    deps: ManagedDeps,
    debounce: Duration,
    max_delay: Duration,
    /// One sync at a time, so an older scan is never applied after a newer one. Never taken by [`Self::view`] nor
    /// by anything the catalog service's hooks call.
    syncing: Mutex<()>,
    status: Mutex<Status>,
    pending: Mutex<Pending>,
    signal: Condvar,
    log: RwLock<Option<Logger>>,
    on_status_change: RwLock<Option<Arc<dyn Fn() + Send + Sync>>>,
}

fn guard<T>(m: &Mutex<T>) -> MutexGuard<'_, T> {
    m.lock().unwrap_or_else(PoisonError::into_inner)
}

fn state_text(state: FolderState) -> &'static str {
    match state {
        FolderState::Absent => "absent",
        FolderState::Untrusted => "untrusted",
        FolderState::Unreadable => "unreadable",
        FolderState::Present => "present",
    }
}

/// A sync's result for the log: no names, counts only.
fn result_text(result: &RefreshResult) -> String {
    match result {
        RefreshResult::Applied(s) => {
            format!(
                "applied ({} added, {} changed, {} removed, {} deferred)",
                s.added, s.changed, s.removed, s.deferred
            )
        }
        RefreshResult::Unchanged | RefreshResult::NotModified => "unchanged".into(),
        RefreshResult::Locked => "vault locked, waiting for the unlock".into(),
        RefreshResult::Refused(e) => format!("refused ({e:?})"),
        RefreshResult::SourceNotUsable => "source not usable".into(),
    }
}

impl ManagedService {
    /// The service with the production debounce ([`DEBOUNCE`]). Call [`Self::start`] to run requested syncs.
    pub fn new(deps: ManagedDeps) -> Arc<Self> {
        Self::build(deps, DEBOUNCE, MAX_DELAY)
    }

    /// The service with a shorter debounce and maximum delay (tests).
    #[cfg(feature = "test-support")]
    pub fn with_timing(deps: ManagedDeps, debounce: Duration, max_delay: Duration) -> Arc<Self> {
        Self::build(deps, debounce, max_delay)
    }

    fn build(deps: ManagedDeps, debounce: Duration, max_delay: Duration) -> Arc<Self> {
        Arc::new(ManagedService {
            deps,
            debounce,
            max_delay,
            syncing: Mutex::new(()),
            status: Mutex::new(Status {
                state: FolderState::Absent,
                problems: Vec::new(),
                last_sync: None,
                waiting_for_unlock: false,
                unlocks: 0,
            }),
            pending: Mutex::new(Pending::default()),
            signal: Condvar::new(),
            log: RwLock::new(None),
            on_status_change: RwLock::new(None),
        })
    }

    /// The log: one line per sync (state, counts, the number of problems; never a file name or content).
    pub fn set_logger(&self, f: impl Fn(&str) + Send + Sync + 'static) {
        *self.log.write().unwrap_or_else(PoisonError::into_inner) = Some(Arc::new(f));
    }

    /// Called after a sync that changed what [`Self::view`] shows (the state, the problems or the last sync time),
    /// also when it changed no connection, on the syncing thread, with no lock of this service or the catalog
    /// service held. The app tells the open status card to read the view again.
    pub fn set_on_status_change(&self, f: impl Fn() + Send + Sync + 'static) {
        *self.on_status_change.write().unwrap_or_else(PoisonError::into_inner) = Some(Arc::new(f));
    }

    fn log(&self, line: &str) {
        let log = self.log.read().unwrap_or_else(PoisonError::into_inner).clone();
        if let Some(log) = log {
            log(&format!("managed folder: {line}"));
        }
    }

    /// Scans the folder and applies it now, on the caller's thread:
    /// - absent: the managed connections are removed;
    /// - untrusted or unreadable: no connection changes ([`RefreshResult::Unchanged`]), the problems are kept for
    ///   [`Self::view`]; only an empty managed subscription (left by a restore) is dropped;
    /// - present: the trusted files are applied, the connections of files that could not be used are kept.
    ///
    /// A locked vault ([`RefreshResult::Locked`]) is remembered: [`Self::unlocked`] runs the sync again.
    ///
    /// Never call this from a [`CatalogService`] hook (notifier, logger, after-apply, state listener): a sync holds
    /// its own lock while it waits for the catalog service's, and the hooks run under the catalog service's lock,
    /// so the call would deadlock. Use [`Self::request`] there.
    pub fn sync(&self) -> RefreshResult {
        let one = guard(&self.syncing);
        let unlocks_before = guard(&self.status).unlocks;
        let root = &self.deps.root;
        let trusted = &self.deps.trusted;
        let check = |p: &Path| trusted(root, p);
        let found = scan(root, &self.deps.login, &check, &*self.deps.opened);
        let (result, problems) = match found.state {
            FolderState::Absent => (self.deps.catalogs.remove_managed(), Vec::new()),
            FolderState::Untrusted | FolderState::Unreadable => {
                // No connection changes, but an empty subscription (a restore brings one back) still goes.
                self.deps.catalogs.drop_empty_managed();
                (RefreshResult::Unchanged, found.problems)
            }
            FolderState::Present => {
                let built = build_payload(&found.files, &found.kept_items, &|p| trusted(root, p).unwrap_or(false));
                let result = self.deps.catalogs.apply_managed(root, &built);
                let mut problems = found.problems;
                problems.extend(built.problems);
                (result, problems)
            }
        };
        let completed = matches!(found.state, FolderState::Absent | FolderState::Present)
            && matches!(result, RefreshResult::Applied(_) | RefreshResult::Unchanged);
        self.log(&format!(
            "sync {}, {} files, {} problems: {}",
            state_text(found.state),
            found.files.len(),
            problems.len(),
            result_text(&result)
        ));
        let (changed, missed_unlock) = {
            let mut status = guard(&self.status);
            let last_sync = if completed { Some(self.deps.clock.now()) } else { status.last_sync };
            let changed = status.state != found.state || status.problems != problems || status.last_sync != last_sync;
            status.state = found.state;
            status.problems = problems;
            status.waiting_for_unlock = result == RefreshResult::Locked;
            status.last_sync = last_sync;
            (changed, status.waiting_for_unlock && status.unlocks != unlocks_before)
        };
        drop(one);
        if missed_unlock {
            self.schedule_now();
        }
        if changed {
            let listener = self.on_status_change.read().unwrap_or_else(PoisonError::into_inner).clone();
            if let Some(listener) = listener {
                listener();
            }
        }
        result
    }

    /// Asks for a sync once the folder has been quiet for the debounce time: requests inside the window merge into
    /// one sync. A steady stream of requests still syncs [`MAX_DELAY`] after its first request at the latest.
    /// Runs on the thread of [`Self::start`].
    pub fn request(&self) {
        let now = Instant::now();
        let mut pending = guard(&self.pending);
        let first = *pending.first.get_or_insert(now);
        pending.due = Some((now + self.debounce).min(first + self.max_delay));
        drop(pending);
        self.signal.notify_all();
    }

    /// The vault was unlocked: a sync that found it locked runs now (on the thread of [`Self::start`]). Nothing
    /// happens when no sync is waiting for the unlock.
    pub fn unlocked(&self) {
        let waiting = {
            let mut status = guard(&self.status);
            status.unlocks += 1;
            status.waiting_for_unlock
        };
        if waiting {
            self.schedule_now();
        }
    }

    fn schedule_now(&self) {
        guard(&self.pending).due = Some(Instant::now());
        self.signal.notify_all();
    }

    /// The status for the "Managed configs" card.
    pub fn view(&self) -> ManagedView {
        let (state, last_sync, problems) = {
            let status = guard(&self.status);
            let problems = status
                .problems
                .iter()
                .map(|p| ManagedProblemView { file: p.file.clone(), reason: p.reason.clone() })
                .collect();
            (status.state, status.last_sync, problems)
        };
        let connections = self.deps.catalogs.badges().values().filter(|b| b.managed).count();
        ManagedView {
            folder: self.deps.root.display().to_string(),
            user_folder: self.deps.root.join(&self.deps.login).display().to_string(),
            state: state_text(state),
            last_sync: last_sync.map(Date::iso8601),
            problems,
            connections,
        }
    }

    /// Runs the requested syncs on a thread of their own until [`Self::stop`]. The thread blocks until a request
    /// is due; it never wakes while nothing is asked.
    ///
    /// # Panics
    /// The thread cannot be spawned.
    pub fn start(self: &Arc<Self>) -> JoinHandle<()> {
        let this = self.clone();
        std::thread::Builder::new()
            .name("macvpn-managed-folder".into())
            .spawn(move || this.run())
            .expect("managed folder thread")
    }

    /// Ends the thread of [`Self::start`]: a waiting thread wakes at once, a running sync finishes first, and a
    /// pending request is dropped.
    pub fn stop(&self) {
        guard(&self.pending).stopped = true;
        self.signal.notify_all();
    }

    fn run(&self) {
        while self.wait_until_due() {
            self.sync();
        }
    }

    /// Blocks until a requested sync is due (`true`) or the service is stopped (`false`).
    fn wait_until_due(&self) -> bool {
        let mut pending = guard(&self.pending);
        loop {
            if pending.stopped {
                return false;
            }
            pending = match pending.due {
                None => self.signal.wait(pending).unwrap_or_else(PoisonError::into_inner),
                Some(due) => {
                    let now = Instant::now();
                    if now >= due {
                        pending.due = None;
                        pending.first = None;
                        return true;
                    }
                    self.signal.wait_timeout(pending, due - now).unwrap_or_else(PoisonError::into_inner).0
                }
            };
        }
    }
}

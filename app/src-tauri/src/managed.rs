//! The managed folder (spec `2026-12-09-managed-folder-design.md`, sections 4 and 6): the wiring of
//! `macvpn_app_core::managed::ManagedService`, its folder watch, and the "Managed configs" section's commands.
//!
//! - **When it syncs:** once at launch, on the folder's file system events (`folder_watch::watch_folders`, the root
//!   and the user's own sub-folder), on wake from sleep, after a vault unlock and after a backup restore, and on
//!   "Sync now". Every trigger but "Sync now" only asks the service (`request`, debounced on its own thread); no
//!   timer and no polling.
//! - **Off:** a platform without a managed root, an unknown login name, or the sandbox (smoke runs never read the
//!   system's managed folder): no thread, no watch, and the "Managed configs" card (in the Team catalogs pane of
//!   the Connections window) is not shown (`managed_view` answers `None`).
//! - **The UI** learns of a sync's changes to the connections through the catalog service's usual path (the
//!   manager's reload marks the view model). The card reads [`ManagedView`] when it opens, after "Sync now" and on
//!   [`STATUS_EVENT`], sent after every sync that changed the status (state, problems, last sync time).
//! - **Language:** the problems' reasons are texts in the language of their sync; a language switch asks for a sync
//!   (`crate::language`), which writes them again in the new one.
//! - **The connection list** shows the managed root folder under its localized label ([`label_managed`]), not the
//!   stored name "Managed".

use macvpn_app_core::ViewModel;
use macvpn_app_core::catalog::CatalogService;
use macvpn_app_core::folder_watch::{FolderWatch, watch_folders};
use macvpn_app_core::managed::{ManagedDeps, ManagedService, ManagedView};
use macvpn_app_core::view_model::TreeRowView;
use macvpn_core::l10n;
use macvpn_core::managed::MANAGED_CATALOG_ID;
use macvpn_core::models::uuid_string;
use std::path::PathBuf;
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};
use std::thread::JoinHandle;
use std::time::Duration;
use tauri::{AppHandle, Emitter, State, Window};

use crate::manage::MANAGE_WINDOW;
use crate::state::AppState;

type Shared<'a> = State<'a, Arc<AppState>>;

/// The event to the Connections window after a sync changed the status: the card reads the view again.
pub const STATUS_EVENT: &str = "managed-status";

/// How long the quit waits for the sync thread (a running sync finishes first; it is not waited for beyond this).
pub const STOP_WAIT: Duration = Duration::from_secs(3);

fn guard<T>(m: &Mutex<T>) -> MutexGuard<'_, T> {
    m.lock().unwrap_or_else(PoisonError::into_inner)
}

/// The sync thread and the folder watch, while they run.
#[derive(Default)]
struct Running {
    thread: Option<JoinHandle<()>>,
    /// Dropping it stops the watch.
    watch: Option<FolderWatch>,
    /// Quit has stopped the service: a late [`ManagedApp::start`] does nothing.
    stopped: bool,
}

/// The managed folder service of this app (none where the platform has no managed folder).
pub struct ManagedApp {
    service: Option<Arc<ManagedService>>,
    /// The user's own sub-folder, relative to the root (the login name).
    login: String,
    root: PathBuf,
    running: Mutex<Running>,
}

impl ManagedApp {
    /// The service for `root` and `login`, or an inactive one when either is unknown or in the sandbox. Nothing
    /// runs before [`Self::start`].
    pub fn new(root: Option<PathBuf>, login: Option<String>, catalogs: Arc<CatalogService>, sandbox: bool) -> Self {
        let (Some(root), Some(login), false) = (root, login.filter(|l| !l.is_empty()), sandbox) else {
            return Self::off();
        };
        let service = ManagedService::new(ManagedDeps::production(root.clone(), login.clone(), catalogs));
        service.set_logger(|line| eprintln!("MacVPN: {line}"));
        ManagedApp { service: Some(service), login, root, running: Mutex::default() }
    }

    /// No managed folder on this platform.
    fn off() -> Self {
        ManagedApp { service: None, login: String::new(), root: PathBuf::new(), running: Mutex::default() }
    }

    /// The service, if this platform has a managed folder.
    pub fn service(&self) -> Option<&Arc<ManagedService>> {
        self.service.as_ref()
    }

    /// Launch: the sync thread, the folder watch (the root and the user's sub-folder; inactive while the root does
    /// not exist) and the first sync. Once; nothing after [`Self::stop`].
    pub fn start(&self) {
        let Some(service) = &self.service else { return };
        {
            let mut running = guard(&self.running);
            if running.stopped || running.thread.is_some() {
                return;
            }
            running.thread = Some(service.start());
        }
        self.watch();
        service.request();
    }

    /// (Re)starts the folder watch when there is none running: at launch, and at the later triggers (wake, unlock,
    /// restore, "Sync now"), so a folder created (or deleted and created again) after launch is watched from then
    /// on. Nothing before [`Self::start`] or after [`Self::stop`]; a missing root leaves an inactive watch.
    ///
    /// `true`: a watch is active now that was not before (the folder has appeared since the last trigger), so the
    /// caller syncs it even when the trigger itself would not.
    fn watch(&self) -> bool {
        let Some(service) = &self.service else { return false };
        let mut running = guard(&self.running);
        if running.stopped || running.thread.is_none() || running.watch.as_ref().is_some_and(FolderWatch::is_active) {
            return false;
        }
        // The old, finished watch goes first (its thread has ended).
        drop(running.watch.take());
        let watched = service.clone();
        match watch_folders(self.root.clone(), vec![PathBuf::from(&self.login)], Box::new(move || watched.request())) {
            Ok(watch) => {
                let active = watch.is_active();
                running.watch = Some(watch);
                active
            }
            Err(e) => {
                eprintln!("MacVPN: managed folder: the folder watch did not start ({e})");
                false
            }
        }
    }

    /// Asks for a sync (debounced): wake from sleep, a backup restore. The folder watch starts if the folder has
    /// appeared since.
    pub fn request(&self) {
        if let Some(service) = &self.service {
            self.watch();
            service.request();
        }
    }

    /// The vault was unlocked: a sync that found it locked runs now (a change of the folder while it was locked
    /// was such a sync). The folder watch starts if the folder has appeared since, and then the folder is synced
    /// too (debounced). Otherwise nothing is synced.
    pub fn unlocked(&self) {
        if let Some(service) = &self.service {
            // Before `unlocked`: its sync that is due now is never moved back by the debounce.
            if self.watch() {
                service.request();
            }
            service.unlocked();
        }
    }

    /// Quitting: the watch stops, the sync thread stops (a running sync finishes first) and is joined, waiting at
    /// most [`STOP_WAIT`]. `true`: joined (or never started).
    pub fn stop(&self) -> bool {
        let Some(service) = &self.service else { return true };
        service.stop();
        let (thread, watch) = {
            let mut running = guard(&self.running);
            running.stopped = true;
            (running.thread.take(), running.watch.take())
        };
        drop(watch);
        let Some(thread) = thread else { return true };
        let joined = crate::join::join_within(thread, STOP_WAIT);
        if !joined {
            eprintln!("MacVPN: managed folder: the sync did not end before the quit");
        }
        joined
    }

    /// The "Managed configs" card's status; `None` where the platform has no managed folder (the card is hidden).
    pub fn view(&self) -> Option<ManagedView> {
        self.service.as_ref().map(|s| s.view())
    }

    #[cfg(test)]
    fn is_running(&self) -> bool {
        guard(&self.running).thread.as_ref().is_some_and(|t| !t.is_finished())
    }
}

/// The managed folder's names in the view model in the user's language: its root folder in the tree (stored as
/// "Managed") and the catalog name of its connections' badges (the search matches it). Needs `team_folders`.
pub fn label_managed(vm: &mut ViewModel) {
    let managed = uuid_string(&MANAGED_CATALOG_ID);
    let label = l10n::tr("Managed", &[]);
    let in_managed = |id: &str| vm.team_folders.get(id) == Some(&managed);
    let roots: Vec<String> = vm
        .tree
        .iter()
        .filter_map(|row| match row {
            TreeRowView::Folder { id, parent, .. }
                if in_managed(id) && !parent.as_deref().is_some_and(|p| vm.team_folders.contains_key(p)) =>
            {
                Some(id.clone())
            }
            _ => None,
        })
        .collect();
    for row in &mut vm.tree {
        if let TreeRowView::Folder { id, name, .. } = row
            && roots.contains(id)
        {
            *name = label.clone();
        }
    }
    for badge in vm.rows.iter_mut().filter_map(|r| r.catalog.as_mut()).filter(|b| b.managed) {
        badge.name = label.clone();
    }
}

/// The status listener (once, at launch): after a sync that changed the status, the Connections window's card reads
/// the view again (it is not sent anywhere else).
pub fn connect_hooks(app: &AppHandle, state: &AppState) {
    if let Some(service) = state.managed.service() {
        let app = app.clone();
        service.set_on_status_change(move || {
            let _ = app.emit_to(MANAGE_WINDOW, STATUS_EVENT, ());
        });
    }
}

/// Only the Connections window shows the card.
fn allow(label: &str) -> Result<(), String> {
    if label == MANAGE_WINDOW { Ok(()) } else { Err("not allowed".into()) }
}

/// The "Managed configs" card's status (read off the UI thread: it counts the managed connections in the vault);
/// `None`: no managed folder on this platform (the card is hidden).
#[tauri::command]
pub async fn managed_view(window: Window, state: Shared<'_>) -> Result<Option<ManagedView>, String> {
    allow(window.label())?;
    let shared = state.inner().clone();
    tauri::async_runtime::spawn_blocking(move || shared.managed.view()).await.map_err(|e| e.to_string())
}

/// "Sync now": scans the folder and applies it at once (off the UI thread), then the new status.
#[tauri::command]
pub async fn managed_sync_now(window: Window, state: Shared<'_>) -> Result<Option<ManagedView>, String> {
    allow(window.label())?;
    let Some(service) = state.managed.service().cloned() else { return Ok(None) };
    let shared = state.inner().clone();
    let view = tauri::async_runtime::spawn_blocking(move || {
        shared.managed.watch();
        service.sync();
        service.view()
    })
    .await
    .map_err(|e| e.to_string())?;
    state.publisher.mark();
    Ok(Some(view))
}

#[cfg(test)]
mod tests {
    use super::*;
    use macvpn_app_core::catalog::CatalogBadge;
    use macvpn_app_core::managed::ManagedProblemView;
    use std::time::Instant;
    use uuid::Uuid;

    fn catalogs() -> Arc<CatalogService> {
        crate::catalog::test_service()
    }

    fn missing_root() -> PathBuf {
        std::env::temp_dir().join(format!("macvpn-managed-{}", Uuid::new_v4()))
    }

    #[test]
    fn the_view_serialises_in_camel_case() {
        let view = ManagedView {
            folder: "/Library/Application Support/MacVPN/Managed".into(),
            user_folder: "/Library/Application Support/MacVPN/Managed/anna".into(),
            state: "present",
            last_sync: Some("2026-12-09T10:00:00Z".into()),
            problems: vec![ManagedProblemView { file: "Office.ovpn".into(), reason: "forbidden directive".into() }],
            connections: 2,
        };
        let json = serde_json::to_value(Some(&view)).unwrap();
        assert_eq!(
            json,
            serde_json::json!({
                "folder": "/Library/Application Support/MacVPN/Managed",
                "userFolder": "/Library/Application Support/MacVPN/Managed/anna",
                "state": "present",
                "lastSync": "2026-12-09T10:00:00Z",
                "problems": [{ "file": "Office.ovpn", "reason": "forbidden directive" }],
                "connections": 2,
            })
        );
        assert_eq!(serde_json::to_value(None::<ManagedView>).unwrap(), serde_json::Value::Null);
    }

    #[test]
    fn no_root_no_login_or_the_sandbox_means_no_section() {
        for (root, login, sandbox) in [
            (None, Some("anna".to_string()), false),
            (Some(missing_root()), None, false),
            (Some(missing_root()), Some(String::new()), false),
            (Some(missing_root()), Some("anna".to_string()), true),
        ] {
            let app = ManagedApp::new(root, login, catalogs(), sandbox);
            assert!(app.view().is_none());
            app.start();
            app.request();
            app.unlocked();
            assert!(!app.is_running());
            assert!(app.stop());
        }
    }

    /// Before the first sync the section shows the folders and "absent"; a missing root starts the thread but no
    /// watch, and quit joins the thread at once. A start after the quit does nothing.
    #[test]
    fn it_starts_once_and_stops_at_quit() {
        let root = missing_root();
        let app = ManagedApp::new(Some(root.clone()), Some("anna".into()), catalogs(), false);
        let view = app.view().unwrap();
        assert_eq!(view.folder, root.display().to_string());
        assert_eq!(view.user_folder, root.join("anna").display().to_string());
        assert_eq!((view.state, view.last_sync, view.connections), ("absent", None, 0));
        assert!(app.stop(), "never started");
        let app = ManagedApp::new(Some(root), Some("anna".into()), catalogs(), false);
        app.start();
        app.start();
        assert!(app.is_running());
        assert!(guard(&app.running).watch.as_ref().is_some_and(|w| !w.is_active()), "no watch without the folder");
        app.request();
        app.unlocked();
        let started = Instant::now();
        assert!(app.stop());
        assert!(started.elapsed() < STOP_WAIT);
        assert!(!app.is_running());
        app.start();
        assert!(!app.is_running(), "no start after the quit");
    }

    /// A folder created after launch is watched from the next trigger on (here a wake's request).
    #[test]
    fn a_folder_that_appears_later_is_watched_from_the_next_trigger() {
        let root = missing_root();
        let app = ManagedApp::new(Some(root.clone()), Some("anna".into()), catalogs(), false);
        app.request();
        assert!(guard(&app.running).watch.is_none(), "nothing before the start");
        app.start();
        assert!(guard(&app.running).watch.as_ref().is_some_and(|w| !w.is_active()));
        assert!(!app.watch(), "still no folder: nothing new");
        std::fs::create_dir_all(&root).unwrap();
        assert!(app.watch(), "the folder appeared: the watch is new");
        assert!(guard(&app.running).watch.as_ref().is_some_and(FolderWatch::is_active));
        assert!(!app.watch(), "already watched: nothing new");
        app.request();
        assert!(app.stop());
        assert!(guard(&app.running).watch.is_none(), "the quit drops the watch");
        app.request();
        assert!(guard(&app.running).watch.is_none(), "no watch after the quit");
        std::fs::remove_dir_all(&root).unwrap();
    }

    /// A folder created after launch is synced at the next vault unlock, also when no sync waits for the unlock: the
    /// watch that became active asks for one.
    #[test]
    fn a_folder_that_appears_later_is_synced_at_the_next_unlock() {
        let root = missing_root();
        let app = ManagedApp::new(Some(root.clone()), Some("anna".into()), catalogs(), false);
        let service = app.service().unwrap().clone();
        let (tx, syncs) = std::sync::mpsc::channel();
        service.set_logger(move |line| {
            let _ = tx.send(line.to_string());
        });
        let wait = Duration::from_secs(15);
        app.start();
        // Created after the launch, before its (debounced) sync, which then waits for no unlock: the temporary
        // folder is not an administrator's. Nothing starts the watch.
        std::fs::create_dir_all(&root).unwrap();
        assert!(syncs.recv_timeout(wait).unwrap().contains("untrusted"), "the launch sync");
        assert!(guard(&app.running).watch.as_ref().is_some_and(|w| !w.is_active()));

        app.unlocked();
        assert!(guard(&app.running).watch.as_ref().is_some_and(FolderWatch::is_active));
        assert!(syncs.recv_timeout(wait).is_ok(), "the unlock syncs the folder that appeared");
        assert!(app.stop());
        std::fs::remove_dir_all(&root).unwrap();
    }

    fn folder(id: &str, name: &str, parent: Option<&str>) -> TreeRowView {
        TreeRowView::Folder {
            id: id.into(),
            name: name.into(),
            parent: parent.map(Into::into),
            depth: usize::from(parent.is_some()),
            color: None,
            color_source: "none",
            own_color: None,
            collapsed: false,
            active_count: 0,
            has_connected: false,
            connection_count: 0,
            item_count: 0,
            folder_count: 0,
        }
    }

    fn name_of(vm: &ViewModel, folder_id: &str) -> String {
        vm.tree
            .iter()
            .find_map(|r| match r {
                TreeRowView::Folder { id, name, .. } if id == folder_id => Some(name.clone()),
                _ => None,
            })
            .unwrap()
    }

    /// Only the managed root gets the label: a team catalog's root named "Managed" and the user's own folder of
    /// that name keep their names; a managed badge gets the label, a team badge keeps the catalog's name.
    #[test]
    fn the_managed_root_and_badges_get_the_label() {
        let managed = uuid_string(&MANAGED_CATALOG_ID);
        let team = "38B51E6D-5D77-4ABE-BFDF-B0E5DE45B1C4".to_string();
        let snapshot = macvpn_app_core::ManagerSnapshot::default();
        let mut vm = ViewModel::build(&snapshot, "en", |_| true, Vec::new(), true);
        vm.tree = vec![
            folder("M", "Managed", None),
            folder("T", "Managed", None),
            folder("TS", "Sub", Some("T")),
            folder("O", "Managed", None),
        ];
        vm.team_folders.insert("M".into(), managed.clone());
        vm.team_folders.insert("T".into(), team.clone());
        vm.team_folders.insert("TS".into(), team.clone());
        let badge = |catalog_id: &str, managed: bool| CatalogBadge {
            catalog_id: catalog_id.into(),
            name: "Managed".into(),
            pending_removal: false,
            profile_outdated: false,
            managed,
            shared_account: false,
        };
        let connection = |name: &str| {
            let c = macvpn_core::models::Connection::new(name, macvpn_core::models::VPNKind::Openvpn);
            (macvpn_app_core::ConnectionItem::Managed(c), macvpn_core::models::ConnectionState::Disconnected, false)
        };
        let rows = ViewModel::build(
            &macvpn_app_core::ManagerSnapshot { items: vec![connection("A"), connection("B")], ..Default::default() },
            "en",
            |_| true,
            Vec::new(),
            true,
        )
        .rows;
        vm.rows = rows;
        vm.rows[0].catalog = Some(badge(&managed, true));
        vm.rows[1].catalog = Some(badge(&team, false));
        l10n::with_language(l10n::AppLanguage::Hu, || label_managed(&mut vm));
        assert_eq!(name_of(&vm, "M"), "Felügyelt");
        assert_eq!(name_of(&vm, "T"), "Managed");
        assert_eq!(name_of(&vm, "TS"), "Sub");
        assert_eq!(name_of(&vm, "O"), "Managed");
        assert_eq!(vm.rows[0].catalog.as_ref().unwrap().name, "Felügyelt");
        assert_eq!(vm.rows[1].catalog.as_ref().unwrap().name, "Managed");
    }

    /// The card listens to the event the status listener sends (app/ui/src/lib/catalog/catalogApi.ts).
    #[test]
    fn the_ui_listens_to_the_status_event() {
        let api = include_str!("../../ui/src/lib/catalog/catalogApi.ts");
        assert!(api.contains(&format!("listen<null>('{STATUS_EVENT}'")), "{STATUS_EVENT}");
        let card = include_str!("../../ui/src/lib/manage/ManagedSection.svelte");
        assert!(card.contains("onManagedStatus("));
    }

    /// The UI recognises the managed root folder by this id (app/ui/src/lib/catalog/status.ts).
    #[test]
    fn the_ui_knows_the_managed_catalog_id() {
        let status = include_str!("../../ui/src/lib/catalog/status.ts");
        let id = uuid_string(&MANAGED_CATALOG_ID);
        assert!(status.contains(&format!("export const MANAGED_CATALOG_ID = '{id}';")), "{id}");
    }

    #[test]
    fn only_the_connections_window_calls_them() {
        assert!(allow("manage").is_ok());
        for label in ["menu", "setup", "backup", "restore", "cred-1", ""] {
            assert!(allow(label).is_err(), "{label}");
        }
    }
}

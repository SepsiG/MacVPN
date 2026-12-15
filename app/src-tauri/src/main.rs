//! MacVPN: the menu bar app (Tauri 2 shell). The logic lives in `macvpn-app-core` (connection manager, view
//! model, orchestration) over the platform layer (`macvpn-platform-api`, implemented on macOS by
//! `macvpn-platform-mac`, reached through the `platform` module); this crate wires them to the tray icon, the menu
//! popover and the windows.
//!
//! Threads: the main thread runs the event loop only. The launch steps after the first three, the status poller,
//! the view-model publisher and every connect / disconnect run on their own threads or the blocking pool,
//! because the platform calls are synchronous.

// A release WinVPN.exe is a GUI program: no console window opens with it (no effect on macOS; debug builds keep
// the console for their logs). `scripts/build-msi.sh` checks the binary's PE subsystem.
#![cfg_attr(not(debug_assertions), windows_subsystem = "windows")]

mod appearance;
mod backup;
mod catalog;
mod clipboard;
mod commands;
mod control;
mod corners;
mod credentials;
mod dialogs;
mod dock;
mod fit;
mod folders;
mod guard;
mod join;
mod language;
mod manage;
mod managed;
mod navigation;
mod notifications;
mod open_files;
mod openvpn_routing;
mod pairing;
mod platform;
mod prompts;
mod ras;
mod reconnect;
mod shared_credentials;
mod state;
mod system;
mod traffic;
mod tray;
mod update_window;
mod vault;

use macvpn_app_core::app::{LAUNCH_SEQUENCE, LaunchStep, Poller, PreferenceStore};
use macvpn_app_core::backup::BackupService;
use macvpn_app_core::catalog::{CatalogDeps, CatalogService};
use macvpn_app_core::catalog_file::FileCatalogFetcher;
use macvpn_app_core::catalog_publish::{Publisher as CatalogPublisher, PublisherDeps};
use macvpn_app_core::connections::ConnectionsModel;
use macvpn_app_core::control::FileRegistryStore;
use macvpn_app_core::credential_prompt::CredentialBroker;
use macvpn_app_core::deps::{LegacySecretReader, SecretReader, SystemClock};
use macvpn_app_core::editor::EditorDeps;
use macvpn_app_core::folders::VaultFolders;
use macvpn_app_core::live::{LiveReload, WATCHER_TRUSTED};
use macvpn_app_core::logs::{NativeLogCollector, NativeLogs};
use macvpn_app_core::migration::LegacySources;
use macvpn_app_core::package_index::PackageIndexSchedule;
use macvpn_app_core::prompt::PromptBroker;
use macvpn_app_core::quit::{QuitAction, QuitGuard, QuitOrigin};
use macvpn_app_core::shared_credentials::SharedCredentials;
use macvpn_app_core::updates::UpdateController;
use macvpn_app_core::vault::VaultLifecycle;
use macvpn_app_core::vault_stores::{
    ReadOnly, VaultConnections, VaultRanking, VaultRegistry, VaultSecrets, VaultSystemOtp,
};
use macvpn_app_core::{ConnectionManager, Dependencies};
use macvpn_core::date::Date;
use macvpn_core::l10n;
use macvpn_core::ranking::ConnectionRankingStore;
use macvpn_core::store::ConnectionStore;
use macvpn_core::system_otp::SystemOTPStore;
use macvpn_core::vault::{Entropy, KdfParams, VAULT_FILE};
use macvpn_platform_api::{NativeProfiles, PackageIndexUpdate, Platform, SetupReport, TerminateReply};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex, PoisonError, RwLock};
use tauri::menu::{MenuBuilder, MenuItemBuilder, SubmenuBuilder};
use tauri::{AppHandle, Emitter, Manager, RunEvent, WindowEvent};

use platform::Environment;
use state::{AppState, Publisher};

/// Every store the app uses, backed by the vault; the 1.1 storage is the migration's source and, in the legacy
/// read-only mode, the stores' fallback.
struct Storage {
    vault: Arc<VaultLifecycle>,
    legacy: Arc<LegacySources>,
    entropy: Arc<dyn Entropy>,
    connections: Arc<VaultConnections>,
    secrets: Arc<VaultSecrets>,
    ranking: Arc<VaultRanking>,
    system_otp: Arc<VaultSystemOtp>,
    registry: Arc<VaultRegistry>,
}

/// The storage, before anything is read. The platform hands out the auto-unlock key store, the entropy and the old
/// Keychain items (as the migration and as the read-only mode read them); the sandbox's are in memory (never the
/// real Keychain).
fn storage(env: &Environment, platform: &dyn Platform, legacy_store: Arc<ConnectionStore>) -> Storage {
    let support = env.application_support();
    let entropy = platform.entropy();
    let keystore = platform.key_store();
    let keychain = platform.legacy_keychain();
    let legacy_secrets: Arc<dyn SecretReader> = Arc::new(LegacySecretReader(platform.legacy_secrets()));
    // A smoke run seeds the sandbox's old Keychain items (debug builds only).
    #[cfg(debug_assertions)]
    if env.sandbox {
        platform::smoke_seed_legacy_keychain(env);
    }
    let vault = Arc::new(VaultLifecycle::new(support.clone(), keystore, entropy.clone(), KdfParams::DEFAULT));
    let legacy = Arc::new(LegacySources::new(support.clone(), keychain));
    Storage {
        connections: Arc::new(VaultConnections::new(vault.clone()).with_legacy(Arc::new(ReadOnly(legacy_store)))),
        secrets: Arc::new(VaultSecrets::new(vault.clone()).with_legacy(Arc::new(ReadOnly(legacy_secrets)))),
        ranking: Arc::new(VaultRanking::new(vault.clone()).with_legacy(Arc::new(ReadOnly(Arc::new(
            ConnectionRankingStore::new(ConnectionRankingStore::default_path(&support)),
        ))))),
        system_otp: Arc::new(
            VaultSystemOtp::new(vault.clone())
                .with_legacy(Arc::new(ReadOnly(Arc::new(SystemOTPStore::new(SystemOTPStore::default_path(&support)))))),
        ),
        registry: Arc::new(
            VaultRegistry::new(vault.clone())
                .with_legacy(Arc::new(ReadOnly(Arc::new(FileRegistryStore { dir: support.clone() })))),
        ),
        vault,
        legacy,
        entropy,
    }
}

fn build_state(
    env: Environment,
    platform: &'static dyn Platform,
    storage: Storage,
    profiles: Arc<dyn NativeProfiles>,
) -> Arc<AppState> {
    let support = env.application_support();
    let helper = platform.helper_client();
    // The smoke run never reaches the root helper: its connects go to a stand-in (debug builds only).
    #[cfg(debug_assertions)]
    let helper = platform::smoke_fake_helper(&env).unwrap_or(helper);
    let native = platform.native_controller();
    // The smoke run's system VPN list is a stand-in the driver changes (debug builds only).
    #[cfg(debug_assertions)]
    let native = platform::smoke_fake_native(&env).unwrap_or(native);
    let mut deps = Dependencies::new(storage.connections.clone(), storage.secrets.clone(), helper.clone(), native);
    deps.ranking_store = Some(storage.ranking.clone());
    deps.system_otp_store = Some(storage.system_otp.clone());
    deps.auth_state = platform.auth_state();
    // "Save in vault" of the credential prompt writes to the same store as the editors.
    deps.secret_writer = Some(storage.secrets.clone());
    // Folders and colours live in the vault (dropped while it is locked).
    deps.folders = Some(Arc::new(VaultFolders::new(storage.vault.clone())));
    // The Swift app's UserDefaults domain; the sandbox keeps them in memory.
    let prefs: Arc<dyn PreferenceStore> = platform.preferences();
    let updates = Arc::new(UpdateController::new(
        env.update_source(),
        env!("CARGO_PKG_VERSION"),
        prefs.clone(),
        platform.release_source(),
        Arc::new(SystemClock),
    ));
    let manager = ConnectionManager::new(deps);
    // The connections the platform cannot connect with their settings (WinVPN 2c; none on macOS), read at reload.
    manager.set_native_support(platform.native_support());
    let connections = Arc::new(ConnectionsModel::new(EditorDeps {
        manager: manager.clone(),
        store: storage.connections.clone(),
        secrets: storage.secrets.clone(),
        secret_writer: storage.secrets.clone(),
        profiles: profiles.clone(),
        clock: Arc::new(SystemClock),
    }));
    // The editors' notes on how the platform runs the settings, and its administrator steps (WinVPN 2c; none on
    // macOS).
    connections.set_native_platform(platform.native_support(), platform.admin_steps());
    // IKEv2 client certificates imported in the app (G4): macOS' root layer 12 stages them, LinVPN writes them as
    // runtime files for NetworkManager (PEM only); Windows signs with a computer certificate from its own store.
    connections.set_client_cert_import(platform::imports_client_certificates());
    if let Some(converter) = platform::pkcs12_converter() {
        connections.set_pkcs12_converter(converter);
    }
    // The IKEv2 editor's certificates from the swanctl folder (macOS: Homebrew's; LinVPN's own; none on Windows).
    if let Some(folder) = platform::swanctl_folder() {
        connections.set_swanctl_folder(folder);
    }
    // The shared credentials live in the vault (the section answers "locked" while it is locked).
    connections.set_shared_credentials(SharedCredentials::new(storage.vault.clone()));
    let native_logs = Arc::new(NativeLogs::new(Box::new(move || {
        NativeLogCollector::new(
            platform.log_streams(),
            Arc::new(move |date: Date| {
                platform.system().local_date_time(date.time_interval_since_1970(), l10n::AppLanguage::current())
            }),
            Arc::new(SystemClock),
            std::time::Duration::from_secs_f64(macvpn_app_core::logs::NATIVE_LOG_MAX_SECONDS),
        )
    })));
    // The full backup and restore work on the vault (the service answers "locked" while it is not open).
    let backup = backup::BackupApp::default();
    backup.attach(Arc::new(BackupService::new(
        storage.vault.clone(),
        storage.entropy.clone(),
        KdfParams::DEFAULT,
        macvpn_core::VERSION,
    )));
    // Team catalogs (spec 5–7): the platform's HTTPS source (curl; refused in the sandbox), the file source with
    // its read timeout, the publishing side on the same vault.
    let https = platform.https_catalog_fetcher();
    let catalog_service = CatalogService::new(CatalogDeps {
        vault: storage.vault.clone(),
        https,
        file: Arc::new(FileCatalogFetcher::new()),
        manager: manager.clone(),
        clock: Arc::new(SystemClock),
    });
    // A connection the catalog removes loses its profile too (WinVPN 2c; nothing on macOS).
    catalog_service.set_native_profiles(profiles.clone());
    let catalog_publisher = Arc::new(CatalogPublisher::new(PublisherDeps {
        vault: storage.vault.clone(),
        entropy: storage.entropy.clone(),
        kdf: KdfParams::DEFAULT,
        clock: Arc::new(SystemClock),
    }));
    // The managed folder (none in the sandbox): syncs through the catalog service; started after the launch steps.
    let managed = managed::ManagedApp::new(
        platform.managed_root(),
        platform.system().login_name(),
        catalog_service.clone(),
        env.sandbox,
    );
    let catalog = catalog::CatalogApp::new(catalog_service, catalog_publisher, storage.vault.clone(), env.sandbox);
    Arc::new(AppState {
        catalog,
        managed,
        updates,
        login_item: RwLock::new(None),
        connections,
        native_logs,
        native_profiles: profiles,
        log_feed: Mutex::new(None),
        log_generation: AtomicU64::new(0),
        log_poller: AtomicBool::new(false),
        dialog_open: AtomicBool::new(false),
        manager,
        helper,
        broker: Arc::new(PromptBroker::new()),
        credential_broker: Arc::new(CredentialBroker::new()),
        poller: Arc::new(Poller::new()),
        live: Arc::new(LiveReload::new()),
        watcher: Mutex::new(None),
        live_trusted: AtomicBool::new(false),
        publisher: Arc::new(Publisher::default()),
        setup: RwLock::new(SetupReport::unknown()),
        setup_checked: AtomicBool::new(false),
        setup_rechecked: Mutex::new(None),
        brew: Mutex::default(),
        setup_ops: Mutex::default(),
        uninstalled: AtomicBool::new(false),
        prefs,
        env,
        quit: Arc::new(QuitGuard::new()),
        prompt_tracker: Mutex::default(),
        credential_tracker: Mutex::default(),
        tray_anchor: Mutex::new(None),
        hidden_on_blur: Mutex::new(None),
        failures_shown: Mutex::new(Vec::new()),
        control: control::ControlApp::new(&support, storage.registry.clone(), support.join(VAULT_FILE)),
        vault: vault::VaultApp::new(storage.vault, storage.legacy, storage.entropy),
        pairing_windows: pairing::PairingWindows::default(),
        backup,
        open_files: open_files::OpenFilesApp::default(),
        notices: Default::default(),
        dns_schedule: Default::default(),
        reconnect: reconnect::Reconnect::new(storage.connections.clone()),
        traffic: traffic::TrafficApp::default(),
    })
}

/// Hooks the manager and the prompt broker to the UI.
fn connect_hooks(app: &AppHandle, state: &Arc<AppState>) {
    // After every manager change (a refresh among them): the Connections window learns which system VPNs are
    // gone (a removed one's editor turns read-only).
    let publisher = state.publisher.clone();
    let connections = state.connections.clone();
    state.manager.set_on_change(move || {
        connections.system_services_changed();
        publisher.mark();
    });
    let publisher = state.publisher.clone();
    state.broker.set_on_change(move || publisher.mark());
    let publisher = state.publisher.clone();
    state.updates.set_on_change(move || publisher.mark());
    let publisher = state.publisher.clone();
    state.connections.set_on_change(move || publisher.mark());
    // A kind whose engine is missing cannot be created or imported (only once the check ran: unknown is not
    // missing). The gate reads the current report, so it follows every check (an install among them).
    let gating = Arc::downgrade(state);
    state.connections.set_kind_gate(Box::new(move |kind| {
        let state = gating.upgrade()?;
        if !state.setup_checked.load(Ordering::SeqCst) {
            return None;
        }
        let setup = state.setup.read().unwrap_or_else(PoisonError::into_inner);
        if setup.is_available(kind) {
            return None;
        }
        Some(match setup.missing_engine(kind) {
            Some(m) => l10n::tr("%@ is not installed. Install it in System Status first.", &[l10n::Arg::Str(&m.name)]),
            None => setup.unavailable_text(kind).unwrap_or_default(),
        })
    }));
    let publisher = state.publisher.clone();
    state.quit.set_on_change(move || publisher.mark());
    let publisher = state.publisher.clone();
    state.control.pairing.set_on_change(move || publisher.mark());
    // The control API's manager listeners, once (a started server plugs its notifier into the relay).
    state.control.attach(&state.manager);
    // The team catalogs: notifications, the log, the allowlist pruning, the pending removals' listener.
    catalog::connect_hooks(state);
    // The managed folder: its card in the Connections window reads the status again after a sync changed it.
    managed::connect_hooks(app, state);
    // A staged native profile is deleted once its service is listed (the Swift `stagedProfiles.servicesSeen`).
    let profiles = state.native_profiles.clone();
    state.manager.set_on_native_services_seen(move |ids| profiles.services_seen(ids));
    let broker = state.broker.clone();
    state.manager.set_prompt_handler(move |prompt| broker.present(prompt, Date::now()));
    let broker = state.broker.clone();
    state.manager.set_dismiss_prompt(move |key| broker.dismiss(key));
    let publisher = state.publisher.clone();
    state.credential_broker.set_on_change(move || publisher.mark());
    let broker = state.credential_broker.clone();
    state.manager.set_credential_handler(move |prompt| broker.present(prompt, Date::now()));
    let broker = state.credential_broker.clone();
    state.manager.set_dismiss_credentials(move |key| broker.dismiss(key));
    // Failures and drops: a notification (bundle only; the reason from the log, read off the manager's thread) and
    // the UI event.
    let handle = app.clone();
    let notifying = state.clone();
    state.manager.set_on_event(move |event| {
        let state = notifying.clone();
        let for_ui = event.clone();
        // A failed attempt of auto-reconnect posts nothing: the planner posts one "could not reconnect" at the end.
        // Asked here, before the driver sees the failure (it ends the attempt).
        let ours = matches!(&event, macvpn_app_core::ConnectionEvent::Failed { connection_id, .. }
            if state.reconnect.is_attempting(connection_id));
        reconnect::event(&state.reconnect, &event);
        if !ours {
            std::thread::spawn(move || notifications::event(&state, &event));
        }
        let _ = handle.emit("connection-event", for_ui);
    });
    // "Connected" / "reconnected" notices.
    let noticing = state.clone();
    state.manager.add_state_listener(move |key, s| notifications::state_changed(&noticing, key, s));
    // Auto-reconnect: its driver thread, the manager's hooks and the network watcher.
    reconnect::start(state);
}

/// The steps after the Swift `AppModel.init` part (reload, setup check, …, polling), off the main thread.
fn run_late_launch_step(app: &AppHandle, state: &Arc<AppState>, step: LaunchStep) {
    match step {
        LaunchStep::OpenVault => vault::launch(app, state),
        LaunchStep::ReloadConnections => {
            state.manager.reload();
            start_live_list(state);
        }
        LaunchStep::CheckSetup => {
            state.refresh_login_item();
            let complete = system::check(state).is_complete();
            // Not in a process started again after a crash (Linux' supervisor): no window opens by itself.
            if !complete && platform::restart_reason().is_none() {
                // As the Swift app: the System Status window opens at launch when something is missing.
                let _ = commands::open(app, "setup");
            }
        }
        // Bundle only (UNUserNotificationCenter needs a bundle identifier).
        LaunchStep::RequestNotificationAuthorization => notifications::start(app, state),
        // Bundle only (the Swift `launchHousekeeping`): the leftovers of an interrupted update, the previous
        // update's notice.
        LaunchStep::UpdateHousekeeping => update_window::launch_housekeeping(app, state),
        // Only from a bundle with the update source in Info.plist (otherwise `run_scheduler` returns at once).
        LaunchStep::StartUpdateScheduler => {
            if state.updates.enabled() {
                let updates = state.updates.clone();
                std::thread::Builder::new()
                    .name("macvpn-updates".into())
                    .spawn(move || {
                        updates.run_scheduler(|wake| {
                            std::thread::sleep(wake);
                            true
                        })
                    })
                    .expect("update scheduler thread");
            }
            start_package_index_updates(state);
        }
        LaunchStep::StartPolling => {
            let state = state.clone();
            // A connection becoming active (a connect started, a system VPN came up) moves the poller to the fast
            // pace at once: it waits out its interval otherwise. The listener only signals (it runs under the
            // manager's lock). Only the step from inactive: a change within the active states (a refresh's own) must
            // not wake the poller again.
            let woken = state.clone();
            let active: std::sync::Mutex<std::collections::HashSet<String>> = Default::default();
            state.manager.add_state_listener(move |key, new| {
                let mut active = active.lock().unwrap_or_else(std::sync::PoisonError::into_inner);
                if !new.is_active() {
                    active.remove(key);
                } else if active.insert(key.to_string()) {
                    woken.poller.wake();
                }
            });
            std::thread::Builder::new()
                .name("macvpn-poll".into())
                .spawn(move || {
                    let manager = state.manager.clone();
                    // A network interface coming or going (a tunnel's `utun` among them) wakes the poller: a drop is
                    // seen at once, so the poller may slow down while everything is connected and no window is
                    // shown (`CONNECTED_POLL_INTERVAL`). Kept for the thread's life; none in the sandbox or where
                    // the platform has no such watcher (the fast pace stays).
                    let interfaces = if state.env.sandbox {
                        None
                    } else {
                        let woken = state.clone();
                        platform::get()
                            .network()
                            .watch_interfaces(Box::new(move || woken.poller.wake()))
                            .unwrap_or_else(|e| {
                                eprintln!(
                                    "MacVPN: the interface watcher did not start ({e}); polling at the fast pace"
                                );
                                None
                            })
                    };
                    let watched = interfaces.is_some();
                    state.poller.run(
                        || {
                            manager.refresh();
                            // The background reading of the live traffic (nothing without a connected tunnel).
                            traffic::sample(&state);
                        },
                        || manager.has_active(),
                        window_open,
                        || state.live_trusted.load(Ordering::SeqCst),
                        || watched && manager.active_settled(),
                        &SystemClock,
                        |wait| state.poller.wait(wait),
                    );
                })
                .expect("poller thread");
        }
        // The team catalog scheduler: a launch round, then it sleeps until the next refresh is due (without a timer
        // when none is); the wake hook, `vault::after_unlock` and a restore ask it for a round, and it skips its
        // rounds while the vault is locked. The handle is
        // kept and joined at quit (`AppState::stop_polling`).
        LaunchStep::StartCatalogRefresh => state.catalog.start_scheduler(),
        LaunchStep::MigrateKeychain | LaunchStep::SweepStagedProfiles | LaunchStep::RemoveLegacyProfiles => {}
    }
}

/// The daily package-index refresh (macOS: `brew update` as the user, `macvpn_app_core::package_index`): a minute
/// after launch when the last successful run is over 24 hours old, then once a day; never in the sandbox (smoke
/// runs). A failure is only logged (retried at the next hourly wake); after a success the system is checked again,
/// so System Status (and its "Update" offer) shows the fresh `brew outdated` answer. The platform does nothing
/// without Homebrew and while an install / upgrade runs (retried later); on Windows the "refresh" is that check
/// itself (winget and the WinVPN Service asked again), with a usable service only.
fn start_package_index_updates(state: &Arc<AppState>) {
    if state.env.sandbox {
        return;
    }
    let state = state.clone();
    std::thread::Builder::new()
        .name("macvpn-package-index".into())
        .spawn(move || {
            let schedule = PackageIndexSchedule::new(state.prefs.clone(), Arc::new(SystemClock));
            schedule.run(
                || platform::get().setup().update_package_index(),
                |outcome| match outcome {
                    PackageIndexUpdate::Updated => {
                        system::check(&state);
                    }
                    PackageIndexUpdate::Failed(e) => {
                        let task = platform::get().setup().package_index_task();
                        eprintln!("MacVPN: {task} failed ({e}); retrying later");
                    }
                    PackageIndexUpdate::Busy | PackageIndexUpdate::Unavailable => {}
                },
                |wake| {
                    std::thread::sleep(wake);
                    true
                },
            )
        })
        .expect("package index thread");
}

/// The live system VPN list: the debounced reload thread (it wakes the poller) and, outside the sandbox, the
/// SystemConfiguration watcher feeding it. Without a watcher (it failed, or the sandbox) the poll fallback's
/// faster pace with a window open keeps the list current; the smoke run triggers the reload itself.
fn start_live_list(state: &Arc<AppState>) {
    let live = state.live.clone();
    let poller = state.poller.clone();
    std::thread::Builder::new()
        .name("macvpn-live".into())
        .spawn(move || live.run(|| poller.wake()))
        .expect("live reload thread");
    if state.env.sandbox {
        return;
    }
    let live = state.live.clone();
    match platform::get().system_vpn_watch().start(Box::new(move || live.trigger())) {
        Ok(watcher) => {
            *state.watcher.lock().unwrap_or_else(PoisonError::into_inner) = Some(watcher);
            state.live_trusted.store(WATCHER_TRUSTED, Ordering::SeqCst);
        }
        Err(e) => eprintln!("MacVPN: the system VPN watcher did not start ({e}); polling instead"),
    }
}

/// A MacVPN window is shown (Connections, System Status, Update – visible and not minimized – or the menu
/// popover): the poll fallback's faster pace. Read from flags kept on the main thread, no round trip to it.
fn window_open() -> bool {
    dock::windows_shown() || tray::menu_shown()
}

/// `applicationShouldTerminate:` (logout, restart, shutdown, a quit Apple Event): the same quit questions. With
/// nothing to ask the app terminates at once; otherwise AppKit waits ("later") until the questions are answered
/// (the reply comes from `commands::handle_quit` / `commands::terminate`); macOS cancels a logout that waits too
/// long, as with the Swift app.
fn system_terminate_request(app: &AppHandle) -> TerminateReply {
    let Some(state) = app.try_state::<Arc<AppState>>() else { return TerminateReply::Now };
    let state = state.inner().clone();
    let unsaved = state.connections.has_unsaved_changes();
    match state.quit.request(QuitOrigin::System, unsaved, state.manager.has_active()).0 {
        QuitAction::Finished { proceed: true, .. } => {
            if state.control.is_running() {
                // The control server stops first (its clients get `app_quitting`), off the main thread; then the
                // waiting system gets its yes (`commands::terminate`).
                state.quit.set_system_waiting();
                let app = app.clone();
                std::thread::spawn(move || commands::terminate(&app, &state));
                return TerminateReply::Later;
            }
            state.quit.confirm();
            state.stop_polling();
            TerminateReply::Now
        }
        QuitAction::Finished { proceed: false, .. } => TerminateReply::Cancel,
        action @ (QuitAction::Ask(_) | QuitAction::Joined(_)) => {
            state.quit.set_system_waiting();
            let app = app.clone();
            std::thread::spawn(move || commands::handle_quit(&app, &state, action));
            TerminateReply::Later
        }
    }
}

/// Cmd+Q goes through the quit question; the Edit items keep text editing shortcuts working in the windows.
fn install_menu(app: &AppHandle) -> tauri::Result<()> {
    let quit = MenuItemBuilder::with_id("quit", l10n::tr("Quit MacVPN", &[])).accelerator("CmdOrCtrl+Q").build(app)?;
    let app_menu = SubmenuBuilder::new(app, "MacVPN").item(&quit).build()?;
    // Re-labelled when the Language setting changes.
    language::remember_quit_item(quit.clone());
    let edit = SubmenuBuilder::new(app, "Edit")
        .undo()
        .redo()
        .separator()
        .cut()
        .copy()
        .paste()
        .select_all()
        .separator()
        .close_window()
        .build()?;
    app.set_menu(MenuBuilder::new(app).items(&[&app_menu, &edit]).build()?)?;
    app.on_menu_event(|app, event| {
        if event.id() == "quit"
            && let Some(state) = app.try_state::<Arc<AppState>>()
        {
            commands::request_quit(app, &state, QuitOrigin::Menu);
        }
    });
    Ok(())
}

fn main() {
    // Windows: before any DLL loads, the process' DLL search is System32 only (no app folder, current directory or
    // PATH), for every mode below, the elevated steps included (L-5 of the 2.0.0 security review). macOS: nothing.
    platform::harden_dll_search();
    // The updater's relauncher (Windows): a copy of WinVPN.exe that holds the MSI and msiexec's log until msiexec has
    // exited, records the outcome and starts the new WinVPN. Before anything else: no Tauri, no window, no
    // single-instance claim. macOS: never.
    if platform::relaunch() {
        return;
    }
    // The elevated steps (Windows: System Status' OpenVPN install, `--winvpn-openvpn-step …`; Trust This CA in
    // Windows…, `--winvpn-trust-ca-step <file>`). macOS: never.
    if let Some(code) = platform::helper_mode() {
        std::process::exit(code);
    }
    #[cfg(debug_assertions)]
    if let Some(code) = platform::test_install_mode() {
        std::process::exit(code);
    }
    // Linux: the installed LinVPN's supervisor, which starts the app as its own child process and starts it again
    // after an abnormal end (a lost Wayland connection ends a GTK app with exit code 1).
    if let Some(code) = platform::supervise() {
        std::process::exit(code);
    }
    if let Err(e) = platform::supported() {
        eprintln!("{e}");
        std::process::exit(1);
    }
    let sandbox_home = Environment::sandbox_home().unwrap_or_else(|e| {
        eprintln!("MacVPN: {e}");
        std::process::exit(1);
    });
    let platform = platform::init(sandbox_home.is_some());
    platform.install_core_hooks();
    // The Language setting (System / English / Magyar), before any text is built: the instance claim's message, the
    // state, the windows, the tray and the app menu.
    macvpn_app_core::language::LanguageSetting::restore(platform.preferences().as_ref());
    // Another instance of this product runs for this user: it got this launch's files.
    if !platform::claim_instance() {
        std::process::exit(0);
    }
    let env = match Environment::detect(platform, sandbox_home) {
        Ok(env) => env,
        Err(e) => {
            eprintln!("MacVPN: {e}");
            std::process::exit(1);
        }
    };
    // The 1.1 connection store: only the migration's source and the legacy read-only mode's fallback.
    let store = Arc::new(ConnectionStore::new(env.connections_dir()));
    let storage = storage(&env, platform, store.clone());
    // The native profiles, staged in the user's private temp directory (the sandbox's `<sandbox>/tmp`; staged
    // there, never opened).
    let staging = env.staging_parent();
    let profiles = platform.native_profiles(&staging.clone().unwrap_or_else(std::env::temp_dir), !env.sandbox);
    // The Swift `AppModel.init` part, before anything else (and before any secret is read): the Keychain
    // migration (the older service's items; not in the sandbox), the sweep of the native profiles staged by the
    // previous run, and the legacy profile removal.
    for step in &LAUNCH_SEQUENCE[..3] {
        match step {
            LaunchStep::MigrateKeychain => platform.migrate_legacy_service(),
            LaunchStep::SweepStagedProfiles => {
                if staging.is_some() {
                    profiles.sweep_leftovers();
                }
            }
            LaunchStep::RemoveLegacyProfiles => {
                store.remove_legacy_profiles();
            }
            _ => unreachable!("the first three launch steps"),
        }
    }
    let state = build_state(env, platform, storage, profiles);

    let app = tauri::Builder::default()
        .manage(state.clone())
        // Every window's corners (Windows 11: round), once it exists.
        .plugin(corners::plugin())
        // Every window gets the Appearance setting's theme, once it exists.
        .plugin(appearance::plugin())
        .invoke_handler(tauri::generate_handler![
            commands::get_view_model,
            commands::get_platform,
            traffic::get_traffic,
            commands::connect,
            commands::disconnect,
            commands::pin,
            commands::unpin,
            commands::move_pinned,
            commands::open_window,
            commands::close_window,
            commands::set_menu_height,
            commands::set_menu_card,
            commands::quit,
            commands::check_for_updates,
            commands::set_update_option,
            commands::set_launch_at_login,
            commands::set_appearance,
            commands::set_language,
            commands::set_connection_notifications,
            commands::set_auto_reconnect,
            commands::open_login_items_settings,
            commands::open_user_guide,
            manage::select_connection,
            manage::resolve_unsaved,
            manage::take_tab_request,
            manage::editor_open,
            manage::editor_update,
            manage::editor_save,
            manage::editor_forget,
            manage::editor_choose_ca,
            manage::editor_wireguard_generate,
            manage::editor_wireguard_copy,
            openvpn_routing::openvpn_routing_read,
            openvpn_routing::openvpn_routing_write,
            manage::editor_import_client_cert,
            manage::editor_remove_client_cert,
            manage::editor_convert_client_cert,
            manage::create_connection,
            manage::softether_inspect,
            manage::softether_create,
            manage::import_files,
            manage::answer_question,
            manage::export_check,
            manage::export_connection,
            manage::delete_connection,
            ras::ras_ca_summary,
            ras::ras_trust_ca,
            ras::ras_allow_l2tp_nat,
            ras::make_l2tp_copy,
            manage::log_subscribe,
            manage::log_copy,
            manage::log_save,
            manage::log_clear,
            system::setup_check,
            system::setup_install_homebrew,
            system::setup_install_tools,
            system::setup_install_root,
            system::setup_uninstall,
            system::setup_open_system_uninstall,
            system::quit_after_uninstall,
            update_window::update_install,
            update_window::update_open_page,
            update_window::update_dismiss_notice,
            prompts::answer_prompt,
            prompts::prompt_ready,
            prompts::prompt_focus,
            credentials::answer_credentials,
            credentials::credentials_ready,
            credentials::credentials_focus,
            pairing::pairing_answer,
            pairing::pairing_ready,
            fit::fit_window,
            control::control_set_enabled,
            control::control_set_allowed,
            control::control_revoke,
            control::control_audit_save,
            vault::vault_ready,
            vault::vault_setup_step,
            vault::vault_create,
            vault::vault_confirm_recovery,
            vault::vault_open_restore,
            vault::vault_unlock,
            vault::vault_recover,
            vault::vault_close,
            vault::vault_change_password,
            vault::vault_enable_auto_unlock,
            vault::vault_new_recovery_key,
            vault::vault_confirm_new_key,
            vault::vault_show,
            vault::vault_lock_now,
            vault::vault_auto_unlock_off,
            vault::vault_set_show_lock_now,
            vault::vault_copy_recovery_key,
            folders::folder_create,
            folders::folder_rename,
            folders::folder_set_color,
            folders::folder_set_collapsed,
            folders::folder_move,
            folders::folder_delete,
            folders::item_move,
            folders::item_set_color,
            shared_credentials::credential_create,
            shared_credentials::credential_update,
            shared_credentials::credential_delete,
            shared_credentials::credential_link,
            shared_credentials::credential_matches,
            shared_credentials::credential_from_connection,
            shared_credentials::answer_question_choice,
            backup::backup_show_window,
            backup::backup_close_window,
            backup::backup_choose_destination,
            backup::backup_save,
            backup::restore_choose_file,
            backup::restore_open,
            backup::restore_apply,
            backup::restore_fresh_apply,
            backup::restore_apply_preferences,
            backup::restore_reinstall_profile,
            backup::restore_discard,
            catalog::catalog_parse_subscription,
            catalog::catalog_choose_file_source,
            catalog::catalog_preview,
            catalog::catalog_confirm,
            catalog::catalog_discard,
            catalog::catalog_refresh,
            catalog::catalog_refresh_all,
            catalog::catalog_update_source,
            catalog::catalog_update_team_key,
            catalog::catalog_update_bearer,
            catalog::catalog_unsubscribe,
            catalog::catalog_duplicate,
            catalog::catalog_install_profile,
            catalog::catalog_profile_installed,
            catalog::admin_key_generate,
            catalog::admin_key_export,
            catalog::admin_key_choose_file,
            catalog::admin_key_import,
            catalog::admin_key_promote,
            catalog::publish_preview,
            catalog::publish_catalog,
            catalog::publication_rotate_team_key,
            catalog::publication_copy_subscription,
            catalog::publication_forget,
            catalog::catalog_copy_team_key,
            managed::managed_view,
            managed::managed_sync_now,
            open_files::open_files_take,
        ])
        .on_window_event(|window, event| {
            if let WindowEvent::Destroyed = event {
                fit::forget(window.label());
            }
            // The last real window gone: the Dock icon goes too.
            if let WindowEvent::Destroyed = event
                && dock::counts(window.label())
            {
                dock::sync(window.app_handle());
            }
            // Shown, hidden, minimized or restored: the poll fallback's "a window is open" (main thread here).
            if dock::counts(window.label()) {
                dock::track_shown(window.app_handle());
            }
            if window.label() == manage::MANAGE_WINDOW {
                manage::on_window_event(window, event);
                return;
            }
            if prompts::is_prompt_window(window.label()) {
                prompts::on_window_event(window, event);
                return;
            }
            if credentials::is_credential_window(window.label()) {
                credentials::on_window_event(window, event);
                return;
            }
            if vault::is_vault_window(window.label()) {
                vault::on_window_event(window, event);
                return;
            }
            if backup::is_backup_window(window.label()) {
                backup::on_window_event(window, event);
                return;
            }
            if pairing::is_pairing_window(window.label()) {
                pairing::on_window_event(window, event);
                return;
            }
            if window.label() == update_window::UPDATE_WINDOW {
                if let WindowEvent::Destroyed = event
                    && let Some(state) = window.app_handle().try_state::<Arc<AppState>>()
                {
                    update_window::window_destroyed(window.app_handle(), &state);
                }
                return;
            }
            if window.label() != tray::MENU_WINDOW {
                return;
            }
            match event {
                WindowEvent::Focused(false) => tray::hide_on_blur(window.app_handle()),
                // The popover is never closed (Cmd+W), only hidden.
                WindowEvent::CloseRequested { api, .. } => {
                    api.prevent_close();
                    tray::hide_menu(window.app_handle());
                }
                _ => {}
            }
        })
        .setup(move |app| {
            platform::configure_app(app);
            // The Appearance setting, before any window is shown.
            appearance::apply(app.handle(), macvpn_app_core::appearance::Appearance::load(state.prefs.as_ref()));
            let handle = app.handle().clone();
            // A system quit goes through the quit questions too (tao does not implement this delegate method).
            let terminating = handle.clone();
            let lifecycle = platform.lifecycle();
            if !lifecycle.install_terminate_handler(Box::new(move || system_terminate_request(&terminating))) {
                eprintln!("MacVPN: applicationShouldTerminate could not be installed");
            }
            // A woken Mac refreshes at once (the Swift `didWakeNotification`), the team catalogs and the managed folder too.
            // Auto-reconnect first learns which connections were up (the states before the poller's refresh).
            let poller = state.poller.clone();
            let catalogs = state.catalog.service.clone();
            let waking = state.clone();
            lifecycle.observe_wake(Box::new(move || {
                waking.reconnect.send(reconnect::Event::Wake(reconnect::connected_keys(&waking)));
                poller.wake();
                catalogs.wake();
                waking.managed.request();
            }));
            let sleeping = state.clone();
            lifecycle.observe_sleep(Box::new(move || {
                sleeping.reconnect.send(reconnect::Event::Sleep(reconnect::connected_keys(&sleeping)));
            }));
            if platform::uses_app_menu() {
                install_menu(&handle)?;
            }
            tray::create_menu_window(&handle)?;
            tray::create(&handle)?;
            // A taskbar theme switch (Windows) redraws the tray icon in the new tint, off the window procedure;
            // macOS's template image needs nothing (never called there). Linux: the system's light/dark choice
            // changed (the portal), applied again while the setting is System (`set_theme` goes to the main thread).
            let redraw = handle.clone();
            lifecycle.observe_appearance(Box::new(move || {
                let app = redraw.clone();
                std::thread::spawn(move || {
                    appearance::system_changed(&app);
                    tray::redraw_icon(&app);
                });
            }));
            connect_hooks(&handle, &state);
            // Files opened from Finder (`RunEvent::Opened`) wait for the launch's vault decision.
            state.open_files.attach(handle.clone());
            Publisher::spawn(handle.clone(), state.clone());
            #[cfg(debug_assertions)]
            platform::smoke_start(&handle, &state);
            std::thread::Builder::new().name("macvpn-launch".into()).spawn(move || {
                for step in &LAUNCH_SEQUENCE[3..] {
                    run_late_launch_step(&handle, &state, *step);
                }
                // The managed folder: its watch and the first sync (a locked vault waits for the unlock).
                state.managed.start();
                // Files opened from Finder before or during the launch: imported now if the vault is open (else
                // after the unlock or the vault's creation).
                open_files::launched(&state);
                // The control API, once the connections and the system status are known.
                control::launch(&state);
            })?;
            Ok(())
        })
        .build(tauri::generate_context!())
        .unwrap_or_else(|e| {
            eprintln!("MacVPN: {e}");
            std::process::exit(1);
        });

    app.run(|app, event| match event {
        // Closing the last window does not quit a menu bar app; only `app.exit` (the quit flow) does.
        RunEvent::ExitRequested { code: None, api, .. } => api.prevent_exit(),
        // The platform's own events (macOS: a click on the Dock icon, files opened from Finder).
        event => platform::on_run_event(app, &event),
    });
}

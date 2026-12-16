//! The managed folder service (plan Task 6): a sync scans the folder and applies it through the catalog service,
//! keeps everything as it is for an untrusted or unreadable folder, removes the connections when the folder goes,
//! waits for an unlock when the vault is locked, and merges a burst of requests into one debounced sync.

mod catalog_support;
mod common;

use catalog_support::*;
use macvpn_app_core::catalog::RefreshResult;
use macvpn_app_core::managed::{ManagedDeps, ManagedService};
use macvpn_core::catalog::ids::{CatalogItemKind, local_id, root_folder_id};
use macvpn_core::managed::MANAGED_CATALOG_ID;
use macvpn_core::managed::scope::{Scope, item_id};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::mpsc::{Receiver, RecvTimeoutError, channel};
use std::sync::{Arc, Mutex};
use std::time::Duration;
use uuid::Uuid;
use zeroize::Zeroizing;

const A: &str = "client\nremote a.example.com 1194\nauth-user-pass\n";
const B: &str = "client\nremote b.example.com 1194\nauth-user-pass\n";
const LOGIN: &str = "alice";
const WAIT: Duration = Duration::from_secs(5);

/// A managed service over the catalog fixture, a temporary managed root and injected trust checks.
struct Setup {
    f: CatalogFixture,
    root: PathBuf,
    service: Arc<ManagedService>,
    /// Whether the injected trust check passes.
    trusted: Arc<AtomicBool>,
    /// How many times the root itself was checked: once per scan.
    scans: Arc<AtomicUsize>,
    /// The service's log lines, one per sync.
    log: Receiver<String>,
    lines: Arc<Mutex<Vec<String>>>,
}

fn setup() -> Setup {
    setup_with(None)
}

fn setup_with(debounce: Option<Duration>) -> Setup {
    setup_timed(debounce.map(|d| (d, Duration::from_secs(30))))
}

/// `timing`: the debounce and the maximum delay; `None`: the production values.
fn setup_timed(timing: Option<(Duration, Duration)>) -> Setup {
    let f = CatalogFixture::new();
    let root = f.tmp_dir();
    let trusted = Arc::new(AtomicBool::new(true));
    let scans = Arc::new(AtomicUsize::new(0));
    let (check, count, scan_root) = (trusted.clone(), scans.clone(), root.clone());
    let deps = ManagedDeps {
        root: root.clone(),
        login: LOGIN.into(),
        trusted: Arc::new(move |_root: &Path, path: &Path| {
            if path == scan_root {
                count.fetch_add(1, Ordering::SeqCst);
            }
            Ok(check.load(Ordering::SeqCst))
        }),
        opened: Arc::new(|_| true),
        catalogs: f.service.clone(),
        clock: f.clock.clone(),
    };
    let service = match timing {
        Some((d, max)) => ManagedService::with_timing(deps, d, max),
        None => ManagedService::new(deps),
    };
    let (tx, log) = channel();
    let lines = Arc::new(Mutex::new(Vec::new()));
    let sink = lines.clone();
    service.set_logger(move |line| {
        sink.lock().unwrap().push(line.to_string());
        let _ = tx.send(line.to_string());
    });
    Setup { f, root, service, trusted, scans, log, lines }
}

fn write(dir: &Path, name: &str, content: &str) {
    std::fs::write(dir.join(name), content).unwrap();
}

fn office() -> Uuid {
    local_id(MANAGED_CATALOG_ID, CatalogItemKind::Connection, item_id(&Scope::Common, "Office.ovpn"))
}

impl Setup {
    /// Waits for the next sync's log line.
    fn next_sync(&self) -> String {
        self.log.recv_timeout(WAIT).expect("a sync")
    }

    fn no_more_syncs(&self, within: Duration) {
        assert_eq!(self.log.recv_timeout(within), Err(RecvTimeoutError::Timeout), "no further sync");
    }
}

#[test]
fn a_present_folder_is_applied() {
    let s = setup();
    write(&s.root, "Office.ovpn", A);

    let r = s.service.sync();
    assert!(matches!(r, RefreshResult::Applied(ref sum) if sum.added == 1), "{r:?}");
    assert!(s.f.config_of(office()).contains("a.example.com"));

    let v = s.service.view();
    assert_eq!(v.state, "present");
    assert_eq!(v.connections, 1);
    assert!(v.problems.is_empty());
    assert_eq!(v.folder, s.root.display().to_string());
    assert_eq!(v.user_folder, s.root.join(LOGIN).display().to_string());
    assert_eq!(v.last_sync.as_deref(), Some("2026-10-19T09:00:00Z"));
}

#[test]
fn the_log_has_one_line_per_sync_without_file_names() {
    let s = setup();
    write(&s.root, "Office.ovpn", A);
    s.service.sync();
    let lines = s.lines.lock().unwrap().clone();
    assert_eq!(lines.len(), 1, "{lines:?}");
    assert!(lines[0].starts_with("managed folder: "), "{lines:?}");
    assert!(lines[0].contains("present"), "{lines:?}");
    assert!(!lines[0].contains("Office"), "never a file name: {lines:?}");
}

#[test]
fn an_empty_folder_is_a_completed_sync_that_creates_nothing() {
    let s = setup();
    assert_eq!(s.service.sync(), RefreshResult::Unchanged);
    let v = s.service.view();
    assert_eq!(v.state, "present");
    assert_eq!(v.connections, 0);
    assert!(v.last_sync.is_some(), "an unchanged folder counts as synced");
    assert!(s.f.connection_names().is_empty());
}

#[test]
fn an_untrusted_folder_changes_nothing_and_is_reported() {
    let s = setup();
    write(&s.root, "Office.ovpn", A);
    s.service.sync();
    let synced = s.service.view().last_sync;

    s.f.clock.advance(60.0);
    write(&s.root, "Office.ovpn", B);
    s.trusted.store(false, Ordering::SeqCst);
    s.service.sync();

    assert!(s.f.config_of(office()).contains("a.example.com"), "the connection stays as it was");
    let v = s.service.view();
    assert_eq!(v.state, "untrusted");
    assert_eq!(v.connections, 1);
    assert_eq!(v.problems.len(), 1, "{:?}", v.problems);
    assert!(!v.problems[0].reason.is_empty());
    assert_eq!(v.last_sync, synced, "not a completed sync");
}

#[cfg(unix)]
#[test]
fn an_unreadable_folder_keeps_the_connections() {
    let s = setup();
    write(&s.root, "Office.ovpn", A);
    s.service.sync();

    // A link named like the user is never followed: the user's folder is unknown, so nothing changes.
    let elsewhere = s.f.tmp_dir();
    std::os::unix::fs::symlink(&elsewhere, s.root.join(LOGIN)).unwrap();
    std::fs::remove_file(s.root.join("Office.ovpn")).unwrap();
    s.service.sync();

    assert!(s.f.config_of(office()).contains("a.example.com"));
    let v = s.service.view();
    assert_eq!(v.state, "unreadable");
    assert_eq!(v.connections, 1);
    assert!(!v.problems.is_empty());
}

/// A restore brings the managed subscription back without its items: `s`'s vault after one, with a managed folder
/// that has a file.
fn restored() -> Setup {
    let a = setup();
    write(&a.root, "Office.ovpn", A);
    a.service.sync();
    let s = setup();
    a.f.restore_into(&s.f);
    assert!(managed_record(&s).is_some(), "the restore brings the subscription back");
    write(&s.root, "Office.ovpn", A);
    s
}

/// The empty subscription and its "Managed" folder are gone.
fn no_empty_managed_folder(s: &Setup) {
    assert!(managed_record(s).is_none(), "the empty subscription is dropped");
    let folders = s.f.vault.with_read(|v| v.folders()).unwrap();
    assert!(folders.iter().all(|f| f.id != root_folder_id(MANAGED_CATALOG_ID)), "no empty Managed folder");
}

/// A sync that finds the folder untrusted changes no connection, but an empty restored subscription still goes.
#[test]
fn an_untrusted_sync_drops_an_empty_restored_subscription() {
    let s = restored();
    s.trusted.store(false, Ordering::SeqCst);
    assert_eq!(s.service.sync(), RefreshResult::Unchanged);
    assert_eq!(s.service.view().state, "untrusted");
    no_empty_managed_folder(&s);
}

/// The same for a folder that cannot be read (a link named like the user is never followed).
#[cfg(unix)]
#[test]
fn an_unreadable_sync_drops_an_empty_restored_subscription() {
    let s = restored();
    std::os::unix::fs::symlink(s.f.tmp_dir(), s.root.join(LOGIN)).unwrap();
    assert_eq!(s.service.sync(), RefreshResult::Unchanged);
    assert_eq!(s.service.view().state, "unreadable");
    no_empty_managed_folder(&s);
}

/// An untrusted sync never drops a subscription that still has connections.
#[test]
fn an_untrusted_sync_keeps_a_subscription_with_connections() {
    let s = setup();
    write(&s.root, "Office.ovpn", A);
    s.service.sync();
    s.trusted.store(false, Ordering::SeqCst);
    assert_eq!(s.service.sync(), RefreshResult::Unchanged);
    assert!(managed_record(&s).is_some());
    assert_eq!(s.service.view().connections, 1);
}

fn managed_record(s: &Setup) -> Option<macvpn_core::vault::SubscriptionRecord> {
    s.f.vault.with_read(|v| v.subscription(MANAGED_CATALOG_ID)).unwrap()
}

#[test]
fn an_absent_folder_removes_the_connections() {
    let s = setup();
    write(&s.root, "Office.ovpn", A);
    s.service.sync();
    assert_eq!(s.service.view().connections, 1);

    std::fs::remove_dir_all(&s.root).unwrap();
    let r = s.service.sync();
    assert!(matches!(r, RefreshResult::Applied(ref sum) if sum.removed == 1), "{r:?}");
    assert!(s.f.connection_names().is_empty());
    let v = s.service.view();
    assert_eq!(v.state, "absent");
    assert_eq!(v.connections, 0);
    assert!(v.problems.is_empty());
}

#[test]
fn a_burst_of_requests_is_one_sync_after_the_debounce() {
    let s = setup_with(Some(Duration::from_millis(200)));
    write(&s.root, "Office.ovpn", A);
    let thread = s.service.start();

    s.service.request();
    s.service.request();
    s.service.request();
    s.next_sync();
    s.no_more_syncs(Duration::from_millis(600));
    assert_eq!(s.scans.load(Ordering::SeqCst), 1);
    assert!(s.f.config_of(office()).contains("a.example.com"));

    s.service.stop();
    thread.join().unwrap();
}

#[test]
fn a_locked_vault_waits_for_the_unlock() {
    let s = setup_with(Some(Duration::from_millis(50)));
    write(&s.root, "Office.ovpn", A);
    let thread = s.service.start();

    s.f.vault.lock();
    assert_eq!(s.service.sync(), RefreshResult::Locked);
    s.next_sync();
    assert_eq!(s.service.view().last_sync, None);

    s.f.vault.unlock_with_password(Zeroizing::new(MASTER.into()), std::time::Instant::now()).unwrap();
    s.service.unlocked();
    s.next_sync();
    assert!(s.f.config_of(office()).contains("a.example.com"));
    assert!(s.service.view().last_sync.is_some());

    // Nothing is waiting any more: another unlock does not sync again.
    s.service.unlocked();
    s.no_more_syncs(Duration::from_millis(300));

    s.service.stop();
    thread.join().unwrap();
}

#[test]
fn an_unlock_during_a_locked_sync_is_not_lost() {
    let s = setup_with(Some(Duration::from_millis(50)));
    write(&s.root, "Office.ovpn", A);
    let thread = s.service.start();
    s.f.vault.lock();

    // The unlock lands after the sync found the vault locked and before it records that it waits for one: the
    // log line is written in between.
    let (service, vault, unlocked) = (Arc::downgrade(&s.service), s.f.vault.clone(), AtomicBool::new(false));
    let (tx, syncs) = channel();
    let tx = Mutex::new(tx);
    s.service.set_logger(move |line| {
        if line.contains("vault locked") && !unlocked.swap(true, Ordering::SeqCst) {
            vault.unlock_with_password(Zeroizing::new(MASTER.into()), std::time::Instant::now()).unwrap();
            if let Some(service) = service.upgrade() {
                service.unlocked();
            }
        }
        let _ = tx.lock().unwrap().send(line.to_string());
    });

    assert_eq!(s.service.sync(), RefreshResult::Locked);
    assert!(syncs.recv_timeout(WAIT).unwrap().contains("vault locked"));
    let next = syncs.recv_timeout(WAIT).expect("the sync after the unlock");
    assert!(!next.contains("vault locked"), "{next}");
    assert!(s.f.config_of(office()).contains("a.example.com"));

    s.service.stop();
    thread.join().unwrap();
}

#[test]
fn stop_ends_the_thread_promptly() {
    let s = setup();
    let thread = s.service.start();
    s.service.request();
    s.service.stop();
    let (tx, rx) = channel();
    std::thread::spawn(move || {
        thread.join().unwrap();
        let _ = tx.send(());
    });
    rx.recv_timeout(WAIT).expect("the thread ended");
    assert_eq!(s.scans.load(Ordering::SeqCst), 0, "a pending request does not run after stop");
}

#[test]
fn a_steady_stream_of_requests_still_syncs_within_the_maximum_delay() {
    let s = setup_timed(Some((Duration::from_millis(200), Duration::from_millis(600))));
    write(&s.root, "Office.ovpn", A);
    let thread = s.service.start();

    // A request every 100 ms, never pausing for the 200 ms debounce: only the 600 ms maximum delay can let a sync
    // run. Requests keep coming until two syncs ran (or a deadline that slow CI runners never reach).
    let deadline = std::time::Instant::now() + Duration::from_secs(10);
    while s.scans.load(Ordering::SeqCst) < 2 && std::time::Instant::now() < deadline {
        s.service.request();
        std::thread::sleep(Duration::from_millis(100));
    }
    assert!(s.scans.load(Ordering::SeqCst) >= 2, "{} syncs", s.scans.load(Ordering::SeqCst));

    s.service.stop();
    thread.join().unwrap();
}

/// The status listener (the Settings card refetches on it) hears every sync that changed what `view` shows (the
/// state, the problems, the last sync), also one that changed no connection, and nothing for a repeat.
#[test]
fn the_status_listener_hears_every_changed_status() {
    let s = setup();
    let heard = Arc::new(AtomicUsize::new(0));
    let count = heard.clone();
    s.service.set_on_status_change(move || {
        count.fetch_add(1, Ordering::SeqCst);
    });
    s.trusted.store(false, Ordering::SeqCst);
    s.service.sync();
    assert_eq!(heard.load(Ordering::SeqCst), 1, "absent → untrusted, no connection changed");
    s.service.sync();
    assert_eq!(heard.load(Ordering::SeqCst), 1, "the same status again");
    s.trusted.store(true, Ordering::SeqCst);
    write(&s.root, "Office.ovpn", A);
    s.service.sync();
    assert_eq!(heard.load(Ordering::SeqCst), 2, "present, first sync time");
    write(&s.root, "Broken.ovpn", "client\nremote a 1194\nplugin x.so\n");
    s.service.sync();
    assert_eq!(heard.load(Ordering::SeqCst), 3, "a new problem, the same sync time");
    s.service.sync();
    assert_eq!(heard.load(Ordering::SeqCst), 3);
}

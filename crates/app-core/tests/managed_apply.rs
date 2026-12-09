//! The managed payload through the catalog service (plan Task 5): applied under the well-known catalog id, never
//! listed, refreshed, unsubscribed or changed as a team catalog, kept connections for broken files, backup and
//! restore.

mod catalog_support;
mod common;

use catalog_support::*;
use macvpn_app_core::catalog::{CatalogServiceError, RefreshResult, SubscriptionChange};
use macvpn_app_core::catalog_schedule::RefreshTrigger;
use macvpn_core::catalog::format::CatalogErrorKind;
use macvpn_core::catalog::ids::{CatalogItemKind, local_id, root_folder_id};
use macvpn_core::catalog::keys::Fingerprint;
use macvpn_core::catalog::source::CatalogSource;
use macvpn_core::managed::payload::{BuiltPayload, KeptFile, ManagedFile, build_payload};
use macvpn_core::managed::scope::{Scope, item_id};
use macvpn_core::managed::{MANAGED_CATALOG_ID, MANAGED_ROOT_NAME};
use macvpn_core::models::uuid_string;
use macvpn_core::vault::{SubscriptionRecord, SubscriptionStatus};
use std::path::Path;
use std::time::Instant;
use uuid::Uuid;
use zeroize::Zeroizing;

const A: &str = "client\nremote a.example.com 1194\nauth-user-pass\n";
const B: &str = "client\nremote b.example.com 1194\nauth-user-pass\n";
const BROKEN: &str = "client\nremote a 1194\nplugin x.so\n";

fn files(dir: &Path, list: &[(&str, &str)]) -> Vec<ManagedFile> {
    list.iter()
        .map(|(n, c)| ManagedFile {
            scope: Scope::User,
            name: (*n).into(),
            folder: dir.into(),
            content: Zeroizing::new((*c).into()),
        })
        .collect()
}

fn built(dir: &Path, list: &[(&str, &str)]) -> BuiltPayload {
    build_payload(&files(dir, list), &[], &|_| true)
}

fn office() -> Uuid {
    local_id(MANAGED_CATALOG_ID, CatalogItemKind::Connection, item_id(&Scope::User, "Office.ovpn"))
}

fn managed_record(f: &CatalogFixture) -> SubscriptionRecord {
    f.vault.with_read(|v| v.subscription(MANAGED_CATALOG_ID)).unwrap().expect("the managed subscription")
}

fn subscribe_team(f: &CatalogFixture) {
    let p = Publisher::new();
    f.fetcher.serve(p.seal(1, &payload(&[(1, "One")])));
    let input = macvpn_app_core::catalog::SubscribeInput {
        source: CatalogSource::File(share_file("acme.macvpncatalog")),
        team_key: macvpn_core::catalog::keys::TeamKey::from_bytes(p.team.as_bytes()).unwrap(),
        fingerprint: p.admin.public().fingerprint(),
        bearer: None,
        catalog_id: None,
        min_version: None,
    };
    let (_, pending) = f.service.preview(input).unwrap();
    f.service.confirm(pending).unwrap();
}

#[test]
fn add_change_and_remove_follow_the_folder() {
    let f = CatalogFixture::new();
    let dir = f.tmp_dir();

    let r = f.service.apply_managed(&dir, &built(&dir, &[("Office.ovpn", A)]));
    assert!(matches!(r, RefreshResult::Applied(s) if s.added == 1), "{r:?}");
    assert!(f.config_of(office()).contains("a.example.com"));
    assert_eq!(f.connection_names(), ["Office"]);
    assert!(f.service.view().is_empty(), "never listed as a team catalog");
    let badge = &f.service.badges()[&uuid_string(&office())];
    assert!(badge.managed);
    assert_eq!(badge.name, MANAGED_ROOT_NAME);
    assert_eq!(f.notices(), ["Managed configs updated: 1 added"]);

    let record = managed_record(&f);
    assert_eq!(record.name, MANAGED_ROOT_NAME);
    assert_eq!(record.source, CatalogSource::File(dir.clone()));
    assert_eq!(record.pinned, Fingerprint::from_bytes(&[0; 16]).unwrap());
    assert_eq!(record.applied_version, Some(1));

    let r = f.service.apply_managed(&dir, &built(&dir, &[("Office.ovpn", B)]));
    assert!(matches!(r, RefreshResult::Applied(s) if s.changed == 1), "{r:?}");
    assert!(f.config_of(office()).contains("b.example.com"));
    assert_eq!(managed_record(&f).applied_version, Some(2));

    let r = f.service.apply_managed(&dir, &built(&dir, &[]));
    assert!(matches!(r, RefreshResult::Applied(s) if s.removed == 1), "{r:?}");
    assert!(f.connection_names().is_empty());
}

#[test]
fn a_broken_file_keeps_its_working_connection() {
    let f = CatalogFixture::new();
    let dir = f.tmp_dir();
    f.service.apply_managed(&dir, &built(&dir, &[("Office.ovpn", A), ("Home.ovpn", B)]));
    let broken = built(&dir, &[("Office.ovpn", BROKEN), ("Home.ovpn", B)]);
    assert_eq!(broken.failed_items, [item_id(&Scope::User, "Office.ovpn")], "the importer refuses the plugin");

    let r = f.service.apply_managed(&dir, &broken);
    assert_eq!(r, RefreshResult::Unchanged, "the kept connection is exactly what is stored");
    assert!(f.config_of(office()).contains("a.example.com"), "kept exactly as stored");
    assert_eq!(f.connection_names(), ["Home", "Office"]);
}

#[test]
fn an_unreadable_file_listed_as_kept_keeps_its_connection_and_an_unknown_kept_id_adds_nothing() {
    let f = CatalogFixture::new();
    let dir = f.tmp_dir();
    f.service.apply_managed(&dir, &built(&dir, &[("Office.ovpn", A)]));
    let kept = [
        KeptFile { scope: Scope::User, name: "Office.ovpn".into() },
        KeptFile { scope: Scope::User, name: "Never.ovpn".into() },
    ];
    let r = f.service.apply_managed(&dir, &build_payload(&[], &kept, &|_| true));
    assert_eq!(r, RefreshResult::Unchanged);
    assert_eq!(f.connection_names(), ["Office"]);
}

#[test]
fn the_managed_subscription_cannot_be_unsubscribed_changed_or_refreshed() {
    let f = CatalogFixture::new();
    let dir = f.tmp_dir();
    f.service.apply_managed(&dir, &built(&dir, &[("Office.ovpn", A)]));

    assert_eq!(f.service.unsubscribe(MANAGED_CATALOG_ID).unwrap_err(), CatalogServiceError::Managed);
    let other = CatalogSource::File(share_file("x.macvpncatalog"));
    assert_eq!(
        f.service.update_subscription(MANAGED_CATALOG_ID, SubscriptionChange::Source(other)).unwrap_err(),
        CatalogServiceError::Managed
    );
    assert_eq!(CatalogServiceError::Managed.to_string(), "Managed by your organisation");
    assert!(f.service.refresh_all(RefreshTrigger::Manual).is_empty());
    assert!(f.service.tick(RefreshTrigger::Launch, Instant::now()).is_empty());
    assert_eq!(f.fetcher.calls(), 0, "the managed folder is never fetched");
    assert_eq!(managed_record(&f).source, CatalogSource::File(dir));
    assert_eq!(f.connection_names(), ["Office"]);
}

#[test]
fn team_catalogs_next_to_the_managed_one_work_as_before() {
    let f = CatalogFixture::new();
    subscribe_team(&f);
    let dir = f.tmp_dir();
    f.service.apply_managed(&dir, &built(&dir, &[("Office.ovpn", A)]));

    let view = f.service.view();
    assert_eq!(view.len(), 1);
    assert_eq!(view[0].id, uuid_string(&catalog_id()));
    let refreshed = f.service.refresh_all(RefreshTrigger::Manual);
    assert_eq!(refreshed.iter().map(|(id, _)| *id).collect::<Vec<_>>(), [catalog_id()]);
    let badges = f.service.badges();
    assert!(!badges[&key(1)].managed);
    assert!(badges[&uuid_string(&office())].managed);
}

#[test]
fn the_read_only_reason_names_the_organisation() {
    let f = CatalogFixture::new();
    let dir = f.tmp_dir();
    f.service.apply_managed(&dir, &built(&dir, &[("Office.ovpn", A)]));
    assert_eq!(f.service.read_only_reason(&uuid_string(&office())).as_deref(), Some("Managed by your organisation"));
}

#[test]
fn a_managed_connection_can_be_duplicated_as_a_personal_one() {
    let f = CatalogFixture::new();
    let dir = f.tmp_dir();
    f.service.apply_managed(&dir, &built(&dir, &[("Office.ovpn", A)]));
    let copy = f.service.duplicate(office(), "Office (mine)").unwrap();
    assert!(f.config_of(copy).contains("a.example.com"));
    assert_eq!(f.service.read_only_reason(&uuid_string(&copy)), None);

    // The folder going away removes the managed one only.
    f.service.remove_managed();
    assert_eq!(f.connection_names(), ["Office (mine)"]);
}

#[test]
fn removing_with_no_subscription_does_nothing() {
    let f = CatalogFixture::new();
    assert!(matches!(f.service.remove_managed(), RefreshResult::Unchanged));
    assert!(f.vault.with_read(|v| v.subscriptions()).unwrap().is_empty());
}

#[test]
fn removing_takes_every_managed_connection_back() {
    let f = CatalogFixture::new();
    let dir = f.tmp_dir();
    f.service.apply_managed(&dir, &built(&dir, &[("Office.ovpn", A), ("Home.ovpn", B)]));
    let r = f.service.remove_managed();
    assert!(matches!(r, RefreshResult::Applied(s) if s.removed == 2), "{r:?}");
    assert!(f.connection_names().is_empty());
}

#[test]
fn a_locked_vault_applies_nothing() {
    let f = CatalogFixture::new();
    let dir = f.tmp_dir();
    f.vault.lock();
    assert_eq!(f.service.apply_managed(&dir, &built(&dir, &[("Office.ovpn", A)])), RefreshResult::Locked);
    assert_eq!(f.service.remove_managed(), RefreshResult::Locked);
}

#[test]
fn the_managed_subscription_survives_a_backup_and_the_next_sync_brings_the_items_back() {
    let a = CatalogFixture::new();
    let dir = a.tmp_dir();
    a.service.apply_managed(&dir, &built(&dir, &[("Office.ovpn", A)]));
    let b = CatalogFixture::new();
    a.restore_into(&b);
    let restored = managed_record(&b);
    assert!(restored.reapply);
    assert_eq!(restored.pinned, Fingerprint::from_bytes(&[0; 16]).unwrap());
    let (team_key, bearer) = b.vault.with_read(|v| v.subscription_secrets(MANAGED_CATALOG_ID)).unwrap();
    assert_eq!(team_key.as_bytes(), &[0; 32]);
    assert!(bearer.is_none());
    assert!(b.connection_names().is_empty(), "the managed items are not in the backup");
    assert!(b.service.view().is_empty());

    let r = b.service.apply_managed(&dir, &built(&dir, &[("Office.ovpn", A)]));
    assert!(matches!(r, RefreshResult::Applied(s) if s.added == 1), "{r:?}");
    assert_eq!(b.connection_names(), ["Office"]);
    assert!(!managed_record(&b).reapply);
}

#[test]
fn only_a_managed_badge_carries_the_managed_flag_in_json() {
    let f = CatalogFixture::new();
    subscribe_team(&f);
    let dir = f.tmp_dir();
    f.service.apply_managed(&dir, &built(&dir, &[("Office.ovpn", A)]));
    let badges = f.service.badges();
    let team = serde_json::to_value(&badges[&key(1)]).unwrap();
    assert!(team.get("managed").is_none(), "a team badge serializes as before: {team}");
    let managed = serde_json::to_value(&badges[&uuid_string(&office())]).unwrap();
    assert_eq!(managed["managed"], serde_json::Value::Bool(true));
}

#[test]
fn a_sync_without_changes_writes_nothing() {
    let f = CatalogFixture::new();
    let dir = f.tmp_dir();
    f.service.apply_managed(&dir, &built(&dir, &[("Office.ovpn", A)]));
    let before = managed_record(&f);
    f.clock.advance(60.0);
    assert_eq!(f.service.apply_managed(&dir, &built(&dir, &[("Office.ovpn", A)])), RefreshResult::Unchanged);
    assert_eq!(managed_record(&f), before, "no version bump, no new times");

    assert!(matches!(f.service.remove_managed(), RefreshResult::Applied(s) if s.removed == 1));
    assert!(no_managed_record(&f));
    f.clock.advance(60.0);
    assert_eq!(f.service.remove_managed(), RefreshResult::Unchanged, "nothing stored any more");
    assert_eq!(f.service.apply_managed(&dir, &built(&dir, &[])), RefreshResult::Unchanged);
    assert!(no_managed_record(&f));
    assert_eq!(f.notices().len(), 2, "one notice per change only");
}

fn no_managed_record(f: &CatalogFixture) -> bool {
    let record = f.vault.with_read(|v| v.subscription(MANAGED_CATALOG_ID)).unwrap();
    let root = root_folder_id(MANAGED_CATALOG_ID);
    let folders = f.vault.with_read(|v| v.folders()).unwrap();
    record.is_none() && folders.iter().all(|folder| folder.id != root && folder.name != MANAGED_ROOT_NAME)
}

fn set_status(f: &CatalogFixture, json: &str) {
    f.helper.respond("status", Ok(json));
    f.manager.refresh();
}

fn office_up() -> String {
    format!(
        r#"[{{"id":"{}","kind":"openvpn","state":"connected","iface":null,"ip":null,"since":null}}]"#,
        uuid_string(&office())
    )
}

#[test]
fn a_present_but_empty_folder_creates_nothing() {
    let f = CatalogFixture::new();
    let dir = f.tmp_dir();
    assert_eq!(f.service.apply_managed(&dir, &built(&dir, &[])), RefreshResult::Unchanged);
    assert!(no_managed_record(&f));
    // Only a broken file, and nothing stored to keep: nothing either.
    assert_eq!(f.service.apply_managed(&dir, &built(&dir, &[("Office.ovpn", BROKEN)])), RefreshResult::Unchanged);
    assert!(no_managed_record(&f));
    assert!(f.notices().is_empty());
}

#[test]
fn the_last_managed_connection_going_drops_the_record_and_the_managed_folder() {
    let f = CatalogFixture::new();
    let dir = f.tmp_dir();
    f.service.apply_managed(&dir, &built(&dir, &[("Office.ovpn", A)]));
    assert!(!no_managed_record(&f));
    let r = f.service.apply_managed(&dir, &built(&dir, &[]));
    assert!(matches!(r, RefreshResult::Applied(s) if s.removed == 1), "{r:?}");
    assert!(no_managed_record(&f));
    assert!(f.service.badges().is_empty());
}

#[test]
fn a_managed_connection_that_is_up_keeps_the_record_until_it_disconnects() {
    let f = CatalogFixture::new();
    let dir = f.tmp_dir();
    f.service.apply_managed(&dir, &built(&dir, &[("Office.ovpn", A)]));
    set_status(&f, &office_up());
    let r = f.service.remove_managed();
    assert!(matches!(r, RefreshResult::Applied(s) if s.deferred == 1), "{r:?}");
    assert!(!no_managed_record(&f), "pending removal: the record stays");
    assert_eq!(f.connection_names(), ["Office"]);

    set_status(&f, "[]");
    f.service.process_pending_removals();
    assert!(f.connection_names().is_empty());
    assert!(no_managed_record(&f));
}

#[test]
fn an_identical_sync_clears_a_stale_failure() {
    let f = CatalogFixture::new();
    let dir = f.tmp_dir();
    f.service.apply_managed(&dir, &built(&dir, &[("Office.ovpn", A)]));
    f.vault
        .with(|v| {
            v.update_subscription_state(MANAGED_CATALOG_ID, |r| {
                r.status = SubscriptionStatus::Failed(CatalogErrorKind::Io);
                r.failures = 2;
            })
        })
        .unwrap();
    f.service.apply_managed(&dir, &built(&dir, &[("Office.ovpn", A)]));
    let record = managed_record(&f);
    assert_eq!((record.status, record.failures), (SubscriptionStatus::Ok, 0));
}

#[test]
fn refreshing_the_managed_id_does_nothing() {
    let f = CatalogFixture::new();
    let dir = f.tmp_dir();
    f.service.apply_managed(&dir, &built(&dir, &[("Office.ovpn", A)]));
    assert_eq!(f.service.refresh(MANAGED_CATALOG_ID, RefreshTrigger::Manual), RefreshResult::Unchanged);
    assert_eq!(f.fetcher.calls(), 0);
}

#[test]
fn the_notices_name_the_managed_configs_not_a_team_catalog() {
    let f = CatalogFixture::new();
    let dir = f.tmp_dir();
    f.service.apply_managed(&dir, &built(&dir, &[("Office.ovpn", A), ("Home.ovpn", A)]));
    f.service.apply_managed(&dir, &built(&dir, &[("Office.ovpn", B)]));
    assert_eq!(
        f.notices(),
        ["Managed configs updated: 2 added", "Managed configs updated: 1 changed, 1 removed. Server changed: Office"]
    );

    // The connections keep changing under every attempt: the apply is refused and says so once.
    let helper = f.helper.clone();
    let manager = f.manager.clone();
    let office = uuid_string(&office());
    let flip = std::sync::atomic::AtomicBool::new(false);
    f.service.set_before_apply(move || {
        let up = !flip.fetch_xor(true, std::sync::atomic::Ordering::SeqCst);
        let rows = if up {
            format!(r#"[{{"id":"{office}","kind":"openvpn","state":"connected","iface":null,"ip":null,"since":null}}]"#)
        } else {
            "[]".to_string()
        };
        helper.respond("status", Ok(&rows));
        manager.refresh();
    });
    let r = f.service.apply_managed(&dir, &built(&dir, &[("Office.ovpn", A)]));
    assert!(matches!(r, RefreshResult::Refused(_)), "{r:?}");
    let notices = f.notices();
    let last = notices.last().unwrap();
    assert_eq!(last, "Managed configs could not be updated: The managed folder could not be applied.");
    assert!(notices.iter().all(|n| !n.contains("Team catalog")), "{notices:?}");
}

/// The waits `run_scheduler` asks for: a launch round, then stop.
fn scheduler_waits(f: &CatalogFixture) -> Vec<Option<std::time::Duration>> {
    let t = Instant::now();
    let mut waits = Vec::new();
    f.service.run_scheduler(
        || t,
        |d| {
            waits.push(d);
            None
        },
    );
    waits
}

#[test]
fn a_managed_subscription_alone_gives_the_scheduler_no_timer() {
    let f = CatalogFixture::new();
    let dir = f.tmp_dir();
    f.service.apply_managed(&dir, &built(&dir, &[("Office.ovpn", A)]));
    assert_eq!(scheduler_waits(&f), [None], "never due: the scheduler sleeps until a request");
    assert_eq!(f.fetcher.calls(), 0);
}

#[test]
fn next_to_a_team_catalog_the_due_time_is_the_team_catalogs() {
    let f = CatalogFixture::new();
    subscribe_team(&f);
    let dir = f.tmp_dir();
    f.service.apply_managed(&dir, &built(&dir, &[("Office.ovpn", A)]));
    let calls = f.fetcher.calls();
    let waits = scheduler_waits(&f);
    assert_eq!(f.fetcher.calls(), calls + 1, "the launch round fetched the team catalog only");
    assert_eq!(waits.len(), 1);
    let wait = waits[0].expect("a timer for the team catalog");
    assert!(wait >= macvpn_app_core::catalog_schedule::REFRESH_INTERVAL.mul_f64(0.9), "{wait:?}");
}

#[test]
fn a_team_catalog_cannot_take_the_managed_id() {
    let f = CatalogFixture::new();
    let p = Publisher::new();
    f.fetcher.serve(p.seal(1, &payload(&[(1, "One")])));
    let input = macvpn_app_core::catalog::SubscribeInput {
        source: CatalogSource::File(share_file("acme.macvpncatalog")),
        team_key: macvpn_core::catalog::keys::TeamKey::from_bytes(p.team.as_bytes()).unwrap(),
        fingerprint: p.admin.public().fingerprint(),
        bearer: None,
        catalog_id: Some(MANAGED_CATALOG_ID),
        min_version: None,
    };
    assert_eq!(f.service.preview(input).unwrap_err(), CatalogServiceError::Managed);
}

#[test]
fn a_catalog_sealed_under_the_managed_id_is_refused() {
    use macvpn_core::catalog::format::{CatalogHeaderInput, seal_catalog};
    let f = CatalogFixture::new();
    let p = Publisher::new();
    let sealed = seal_catalog(
        CatalogHeaderInput {
            catalog_id: MANAGED_CATALOG_ID,
            name: "Sneaky".into(),
            version: 1,
            created: macvpn_core::date::Date::parse_iso8601("2026-10-19T08:00:00Z").unwrap(),
            successor_key: None,
        },
        &payload(&[(1, "One")]),
        &p.team,
        &p.admin,
        &macvpn_core::vault::FixedEntropy::new(1),
    )
    .unwrap();
    f.fetcher.serve(sealed);
    let input = macvpn_app_core::catalog::SubscribeInput {
        source: CatalogSource::File(share_file("acme.macvpncatalog")),
        team_key: macvpn_core::catalog::keys::TeamKey::from_bytes(p.team.as_bytes()).unwrap(),
        fingerprint: p.admin.public().fingerprint(),
        bearer: None,
        catalog_id: None,
        min_version: None,
    };
    assert_eq!(f.service.preview(input).unwrap_err(), CatalogServiceError::Managed);
}

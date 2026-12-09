//! The pre-logon connection (a connection started on the Windows sign-in screen, then handed to this user) as its
//! own row (spec 3.4, plan R15).

mod common;

use common::{Fixture, clock_at, events_of, record_events, respond_line};
use macvpn_app_core::deps::AuthStateReader;
use macvpn_app_core::manager::{PrelogonEntry, prelogon_entry};
use macvpn_app_core::vault::VaultState;
use macvpn_app_core::view_model::VaultView;
use macvpn_app_core::view_model::ViewModel;
use macvpn_app_core::{ConnectionEvent, ConnectionManager};
use macvpn_core::date::Date;
use macvpn_core::l10n::AppLanguage;
use macvpn_core::mfa::{AuthPrompt, AuthPromptKind, AuthPromptResult, AuthUIMethod, AuthUIState, AuthUIStateKind};
use macvpn_core::models::{AuthWaitKind, ConnectionState};
use macvpn_core::status::parse_status;
use std::collections::HashSet;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};
use uuid::Uuid;

const ID: &str = "0F1E2D3C-4B5A-8978-8796-A5B4C3D2E1F0";

fn status(name: &str) -> String {
    format!(
        r#"[{{"id":"{ID}","kind":"openvpn","state":"connected","iface":"WinVPN0f1e2d3c","ip":"10.8.0.2","since":1765000000,"prelogon":"{name}"}}]"#
    )
}

/// Handed over while the sign-in screen still waited for the server's code: the service reports it connecting.
fn connecting_status(name: &str) -> String {
    format!(r#"[{{"id":"{ID}","kind":"openvpn","state":"connecting","prelogon":"{name}"}}]"#)
}

fn id() -> Uuid {
    Uuid::parse_str(ID).unwrap()
}

#[test]
fn the_entry_is_the_marked_connection_the_app_does_not_store() {
    let root = parse_status(&status("Office")).unwrap();
    let entry: PrelogonEntry = prelogon_entry(&root, &HashSet::new()).unwrap();
    assert_eq!(entry.name, "Office");
    assert!(matches!(entry.state, ConnectionState::Connected { .. }));
    assert_eq!(entry.iface.as_deref(), Some("WinVPN0f1e2d3c"));
    let known: HashSet<Uuid> = [root[0].id].into_iter().collect();
    assert_eq!(prelogon_entry(&root, &known), None);
    let plain = parse_status(&status("x").replace(r#","prelogon":"x""#, "")).unwrap();
    assert_eq!(prelogon_entry(&plain, &HashSet::new()), None);
}

#[test]
fn the_manager_asks_for_the_status_for_two_minutes_after_start_without_connections() {
    let f = Fixture::new(AppLanguage::En);
    f.helper.report_prelogon(true);
    f.helper.respond("status", Ok(&status("Office")));
    let clock = clock_at(1_765_000_000.0);
    let m = f.manager_with_clock(clock.clone());
    m.refresh();
    let row = m.snapshot().prelogon.expect("the pre-logon row");
    assert_eq!(row.name, "Office");
    // While the row is shown the status is asked at every refresh, also after the start window.
    clock.advance(600.0);
    f.helper.respond("status", Ok("[]"));
    m.refresh();
    assert_eq!(m.snapshot().prelogon, None);
    let before = f.helper.lines().iter().filter(|l| *l == "status").count();
    m.refresh();
    assert_eq!(f.helper.lines().iter().filter(|l| *l == "status").count(), before, "no query after the window");
}

#[test]
fn the_window_ends_without_a_row_and_nothing_is_asked_after_it() {
    let f = Fixture::new(AppLanguage::En);
    f.helper.report_prelogon(true);
    f.helper.respond("status", Ok("[]"));
    let clock = clock_at(1_765_000_000.0);
    let m = f.manager_with_clock(clock.clone());
    m.refresh();
    clock.advance(119.0);
    m.refresh();
    let asked = f.helper.lines().iter().filter(|l| *l == "status").count();
    assert!(asked >= 2, "asked within the window ({asked})");
    clock.advance(2.0);
    m.refresh();
    m.refresh();
    assert_eq!(f.helper.lines().iter().filter(|l| *l == "status").count(), asked);
}

#[test]
fn a_helper_that_never_reports_prelogon_is_not_asked() {
    let f = Fixture::new(AppLanguage::En);
    f.helper.respond("status", Ok(&status("Office")));
    let m = f.manager();
    m.refresh();
    assert_eq!(m.snapshot().prelogon, None);
    assert!(!f.helper.lines().iter().any(|l| l == "status"));
}

#[test]
fn a_failed_status_query_keeps_the_row_and_shows_no_error() {
    let f = Fixture::new(AppLanguage::En);
    f.helper.report_prelogon(true);
    f.helper.respond("status", Ok(&status("Office")));
    let m = f.manager();
    m.refresh();
    f.helper.respond("status", Err("pipe busy"));
    for _ in 0..5 {
        m.refresh();
    }
    let snap = m.snapshot();
    assert!(snap.prelogon.is_some());
    assert_eq!(snap.status_error, None);
}

#[test]
fn disconnect_goes_to_the_helper_and_the_row_goes() {
    let f = Fixture::new(AppLanguage::En);
    f.helper.report_prelogon(true);
    f.helper.respond("status", Ok(&status("Office")));
    f.helper.respond(&format!("down openvpn {ID}"), Ok(""));
    let m = f.manager();
    m.refresh();
    f.helper.respond("status", Ok("[]"));
    m.disconnect_prelogon().unwrap();
    assert!(f.helper.lines().contains(&format!("down openvpn {ID}")));
    assert_eq!(m.snapshot().prelogon, None);
}

#[test]
fn disconnect_without_a_row_is_an_error() {
    let f = Fixture::new(AppLanguage::En);
    f.helper.report_prelogon(true);
    f.helper.respond("status", Ok("[]"));
    let m = f.manager();
    m.refresh();
    assert!(m.disconnect_prelogon().is_err());
    assert!(!f.helper.lines().iter().any(|l| l.starts_with("down ")));
}

#[test]
fn the_view_model_shows_it_apart_from_the_rows() {
    let f = Fixture::new(AppLanguage::Hu);
    f.helper.report_prelogon(true);
    f.helper.respond("status", Ok(&status("Office")));
    let m = f.manager();
    m.refresh();
    let snap = m.snapshot();
    assert!(snap.has_active, "the tray shows the connection");
    assert!(m.has_active(), "the poller keeps its active pace");
    let vm = ViewModel::build(&snap, "hu", |_| true, Vec::new(), true);
    let json = serde_json::to_value(&vm).unwrap();
    assert_eq!(json["prelogon"]["prelogon"], true);
    assert!(vm.rows.is_empty() && vm.tree.is_empty());
    let row = vm.prelogon.expect("row");
    assert!(row.prelogon);
    assert_eq!((row.id.as_str(), row.name.as_str(), row.type_label.as_str()), (ID, "Office", "Bejelentkezés előtti"));
    assert!(row.switch_on && row.switch_enabled);
}

#[test]
fn the_view_model_has_no_prelogon_key_without_one() {
    let f = Fixture::new(AppLanguage::En);
    let m = f.manager();
    m.refresh();
    let vm = ViewModel::build(&m.snapshot(), "en", |_| true, Vec::new(), true);
    let json = serde_json::to_value(&vm).unwrap();
    assert!(json.get("prelogon").is_none());
}

#[test]
fn the_tunnel_list_has_it_for_traffic() {
    let f = Fixture::new(AppLanguage::En);
    f.helper.report_prelogon(true);
    f.helper.respond("status", Ok(&status("Office")));
    let m = f.manager();
    m.refresh();
    let tunnels = m.tunnels();
    assert_eq!(tunnels.len(), 1);
    assert_eq!(tunnels[0].key, ID);
}

// MARK: - An open challenge handed over at sign-in (review note of Task 14)

type ReadFn = Box<dyn Fn(&Uuid) -> Option<AuthUIState> + Send + Sync>;

struct FnReader(ReadFn);

impl AuthStateReader for FnReader {
    fn read(&self, id: &Uuid) -> Option<AuthUIState> {
        (self.0)(id)
    }
}

/// A manager whose bridge shows the server's code request for the pre-logon connection.
fn with_challenge(f: &Fixture) -> Arc<ConnectionManager> {
    let deadline = Date::now().adding(60.0).time_interval_since_1970();
    let mut deps = f.deps();
    deps.auth_state = Arc::new(FnReader(Box::new(move |read| {
        (*read == id()).then(|| AuthUIState {
            method: Some(AuthUIMethod::Crv1),
            text: Some("Enter PIN".into()),
            echo: Some(false),
            deadline: Some(deadline),
            ..AuthUIState::new(1, AuthUIStateKind::Challenge)
        })
    })));
    let m = f.manager_with(deps);
    m.set_auth_poll_interval(Duration::from_millis(20));
    m
}

/// Records each prompt with the row's state while it is shown, and answers with `answer`.
fn answer_with(m: &Arc<ConnectionManager>, answer: AuthPromptResult) -> Arc<Mutex<Vec<(AuthPrompt, ConnectionState)>>> {
    let seen = Arc::new(Mutex::new(Vec::new()));
    let (sink, weak) = (seen.clone(), Arc::downgrade(m));
    m.set_prompt_handler(move |prompt| {
        let state = weak.upgrade().and_then(|m| m.prelogon()).map_or(ConnectionState::Disconnected, |p| p.state);
        sink.lock().unwrap().push((prompt, state));
        answer.clone()
    });
    seen
}

fn respond_stdin(f: &Fixture) -> Vec<String> {
    f.helper.calls().into_iter().filter(|c| c.line == respond_line(&id())).filter_map(|c| c.stdin).collect()
}

fn wait_until(what: &str, done: impl Fn() -> bool) {
    let start = Instant::now();
    while !done() {
        assert!(start.elapsed() < Duration::from_secs(5), "{what}");
        std::thread::sleep(Duration::from_millis(5));
    }
}

#[test]
fn an_open_challenge_of_the_handed_over_connection_gets_the_code_prompt() {
    let f = Fixture::new(AppLanguage::En);
    f.helper.report_prelogon(true);
    f.helper.respond("status", Ok(&connecting_status("Office")));
    let m = with_challenge(&f);
    let seen = answer_with(&m, AuthPromptResult::Code("4242".into()));
    m.refresh();
    f.helper.wait_for_call(&respond_line(&id()), 1);
    let seen = seen.lock().unwrap().clone();
    assert_eq!(seen.len(), 1, "asked once");
    let (prompt, state) = &seen[0];
    assert_eq!((prompt.connection_id.as_str(), prompt.connection_name.as_str()), (ID, "Office"));
    assert_eq!(prompt.kind, AuthPromptKind::Code { text: "Enter PIN".into(), echo: false, from_server: true });
    assert!(
        matches!(state, ConnectionState::AwaitingAuth(w) if w.kind == AuthWaitKind::Code),
        "the row waits for the code: {state:?}"
    );
    assert_eq!(respond_stdin(&f), ["kind=crv1\nresponse=4242\n"]);
    // The prompt was answered: the row is connecting again, and none of the app's own keys got a state.
    assert_eq!(m.prelogon().map(|p| p.state), Some(ConnectionState::Connecting));
    assert!(m.states().is_empty());

    // Connected: the watch ends, no second prompt.
    f.helper.respond("status", Ok(&status("Office")));
    m.refresh();
    assert!(matches!(m.prelogon().map(|p| p.state), Some(ConnectionState::Connected { .. })));
    std::thread::sleep(Duration::from_millis(100));
    assert_eq!(respond_stdin(&f).len(), 1);
}

#[test]
fn a_cancelled_prompt_cancels_the_challenge_and_disconnect_closes_an_open_one() {
    let f = Fixture::new(AppLanguage::En);
    f.helper.report_prelogon(true);
    f.helper.respond("status", Ok(&connecting_status("Office")));
    let m = with_challenge(&f);
    answer_with(&m, AuthPromptResult::Cancelled);
    m.refresh();
    f.helper.wait_for_call(&respond_line(&id()), 1);
    assert_eq!(respond_stdin(&f), ["kind=cancel\nresponse=\n"]);

    // A prompt still open when the user disconnects the row: it is closed, and no answer is sent.
    let g = Fixture::new(AppLanguage::En);
    g.helper.report_prelogon(true);
    g.helper.respond("status", Ok(&connecting_status("Office")));
    let m = with_challenge(&g);
    let dismissed = Arc::new(Mutex::new(Vec::<String>::new()));
    let sink = dismissed.clone();
    m.set_dismiss_prompt(move |key| sink.lock().unwrap().push(key.to_string()));
    let open = Arc::new(Mutex::new(false));
    let (flag, waiter) = (open.clone(), Arc::downgrade(&m));
    m.set_prompt_handler(move |_| {
        *flag.lock().unwrap() = true;
        // Waits until the prompt is closed (the row is gone or disconnecting).
        let start = Instant::now();
        while waiter
            .upgrade()
            .and_then(|m| m.prelogon())
            .is_some_and(|p| matches!(p.state, ConnectionState::AwaitingAuth(_)))
            && start.elapsed() < Duration::from_secs(5)
        {
            std::thread::sleep(Duration::from_millis(5));
        }
        AuthPromptResult::Cancelled
    });
    m.refresh();
    wait_until("the prompt opens", || *open.lock().unwrap());
    g.helper.respond("status", Ok("[]"));
    m.disconnect_prelogon().unwrap();
    assert!(g.helper.lines().contains(&format!("down openvpn {ID}")));
    assert!(dismissed.lock().unwrap().contains(&ID.to_string()), "the open prompt is closed");
    assert_eq!(m.prelogon(), None);
    std::thread::sleep(Duration::from_millis(100));
    assert!(respond_stdin(&g).is_empty(), "no answer after a disconnect");
}

// MARK: - Review findings of the app side

/// The service reports the handed-over connection failed (its tunnel ended; it stays listed until taken down).
fn failed_status(name: &str) -> String {
    format!(r#"[{{"id":"{ID}","kind":"openvpn","state":"failed","prelogon":"{name}"}}]"#)
}

fn status_queries(f: &Fixture) -> usize {
    f.helper.lines().iter().filter(|l| *l == "status").count()
}

#[test]
fn a_failed_row_can_be_removed_and_is_no_longer_asked_for() {
    let f = Fixture::new(AppLanguage::En);
    f.helper.report_prelogon(true);
    f.helper.respond("status", Ok(&failed_status("Office")));
    f.helper.respond(&format!("down openvpn {ID}"), Ok(""));
    let clock = clock_at(1_765_000_000.0);
    let m = f.manager_with_clock(clock.clone());
    m.refresh();
    let vm = ViewModel::build(&m.snapshot(), "en", |_| true, Vec::new(), true);
    let row = vm.prelogon.expect("the failed row");
    assert!(matches!(m.prelogon().map(|p| p.state), Some(ConnectionState::Failed(_))));
    // Off, but its switch (and the detail's button) can act: it takes the row down.
    assert!(!row.switch_on && row.switch_enabled);

    clock.advance(600.0);
    f.helper.respond("status", Ok("[]"));
    m.disconnect_prelogon().unwrap();
    assert!(f.helper.lines().contains(&format!("down openvpn {ID}")), "`down` makes the service forget it");
    assert_eq!(m.prelogon(), None);
    let asked = status_queries(&f);
    m.refresh();
    assert_eq!(status_queries(&f), asked, "nothing is asked once the row is gone");
}

#[test]
fn a_successful_down_removes_the_row_even_when_the_next_status_query_fails() {
    let f = Fixture::new(AppLanguage::En);
    f.helper.report_prelogon(true);
    f.helper.respond("status", Ok(&status("Office")));
    f.helper.respond(&format!("down openvpn {ID}"), Ok(""));
    let m = f.manager();
    m.refresh();
    f.helper.respond("status", Err("pipe busy"));
    m.disconnect_prelogon().unwrap();
    assert_eq!(m.prelogon(), None, "not stuck in disconnecting");
    assert!(!m.snapshot().has_active);
}

#[test]
fn a_failed_down_is_reported_as_a_failure_of_the_row() {
    let f = Fixture::new(AppLanguage::En);
    f.helper.report_prelogon(true);
    f.helper.respond("status", Ok(&status("Office")));
    f.helper.respond(&format!("down openvpn {ID}"), Err("Access is denied"));
    let m = f.manager();
    let events = record_events(&m);
    m.refresh();
    assert!(m.disconnect_prelogon().is_err());
    assert_eq!(
        events_of(&events),
        [ConnectionEvent::Failed {
            connection_id: ID.to_string(),
            name: "Office".to_string(),
            reason: "Access is denied".to_string()
        }]
    );
    // Still reported up: the row stays, active again.
    assert!(m.prelogon().is_some_and(|p| p.state.is_active()));
}

#[test]
fn the_locked_menu_counts_the_active_prelogon_row() {
    let f = Fixture::new(AppLanguage::En);
    f.helper.report_prelogon(true);
    f.helper.respond("status", Ok(&status("Office")));
    let m = f.manager();
    m.refresh();
    let mut vm = ViewModel::build(&m.snapshot(), "en", |_| true, Vec::new(), true);
    vm.apply_vault(VaultView::build(&VaultState::Locked, false, false, 0));
    assert_eq!(vm.vault.active_count, 1, "as the tray: one connection is up");

    // A failed one is not active.
    f.helper.respond("status", Ok(&failed_status("Office")));
    m.refresh();
    let mut vm = ViewModel::build(&m.snapshot(), "en", |_| true, Vec::new(), true);
    vm.apply_vault(VaultView::build(&VaultState::Locked, false, false, 0));
    assert_eq!(vm.vault.active_count, 0);
}

#[test]
fn a_late_bridge_state_of_a_gone_row_never_lands_in_the_states() {
    let f = Fixture::new(AppLanguage::En);
    f.helper.report_prelogon(true);
    f.helper.respond("status", Ok(&connecting_status("Office")));
    let m = f.manager();
    m.refresh();
    let entry = m.prelogon().expect("the row");
    f.helper.respond("status", Ok("[]"));
    m.refresh();
    assert_eq!(m.prelogon(), None);
    // A watcher that read the bridge just before the row went reports it now.
    let pending = AuthUIState { deadline: None, ..AuthUIState::new(7, AuthUIStateKind::Pending) };
    m.handle_auth_state(&pending, &entry.connection());
    assert!(m.states().is_empty(), "{:?}", m.states());
    let snap = m.snapshot();
    assert!(!snap.awaiting_auth && !snap.has_active);
}

#[test]
fn the_start_window_is_not_stretched_by_a_clock_set_back() {
    let f = Fixture::new(AppLanguage::En);
    f.helper.report_prelogon(true);
    f.helper.respond("status", Ok("[]"));
    let clock = clock_at(1_765_000_000.0);
    let m = f.manager_with_clock(clock.clone());
    m.refresh();
    assert_eq!(status_queries(&f), 1);
    // The wall clock goes back an hour (a time sync at sign-in), then two minutes pass.
    clock.set(Date::from_time_interval_since_1970(1_765_000_000.0 - 3600.0));
    clock.advance(121.0);
    m.refresh();
    assert_eq!(status_queries(&f), 1, "the window ended after two minutes");
}

#[test]
fn a_handed_over_connection_that_drops_or_fails_raises_the_usual_events() {
    let f = Fixture::new(AppLanguage::En);
    f.helper.report_prelogon(true);
    f.helper.respond("status", Ok(&status("Office")));
    let m = f.manager();
    let events = record_events(&m);
    m.refresh();
    f.helper.respond("status", Ok(&failed_status("Office")));
    m.refresh();
    m.refresh();
    assert_eq!(
        events_of(&events),
        [ConnectionEvent::Dropped { connection_id: ID.to_string(), name: "Office".to_string() }],
        "once, as a drop"
    );

    // Still coming up when it fails: a failure.
    let g = Fixture::new(AppLanguage::En);
    g.helper.report_prelogon(true);
    g.helper.respond("status", Ok(&connecting_status("Office")));
    let m = g.manager();
    let events = record_events(&m);
    m.refresh();
    g.helper.respond("status", Ok(&failed_status("Office")));
    m.refresh();
    assert!(
        matches!(events_of(&events).as_slice(), [ConnectionEvent::Failed { connection_id, name, .. }]
            if connection_id == ID && name == "Office"),
        "{:?}",
        events_of(&events)
    );

    // Seen failed at the first look (nothing changed under the app's eyes): nothing.
    let h = Fixture::new(AppLanguage::En);
    h.helper.report_prelogon(true);
    h.helper.respond("status", Ok(&failed_status("Office")));
    let m = h.manager();
    let events = record_events(&m);
    m.refresh();
    m.refresh();
    assert!(events_of(&events).is_empty());
}

#[test]
fn taking_the_row_down_raises_no_event() {
    let f = Fixture::new(AppLanguage::En);
    f.helper.report_prelogon(true);
    f.helper.respond("status", Ok(&status("Office")));
    f.helper.respond(&format!("down openvpn {ID}"), Ok(""));
    let m = f.manager();
    let events = record_events(&m);
    m.refresh();
    f.helper.respond("status", Ok("[]"));
    m.disconnect_prelogon().unwrap();
    m.refresh();
    assert!(events_of(&events).is_empty(), "{:?}", events_of(&events));
}

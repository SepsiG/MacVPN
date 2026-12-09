//! The pre-logon requests over a fake OpenVPN engine (plan R2, R3, R8, R11; spec 3.2 and 5).

use macvpn_core::managed::files::ManagedFile;
use macvpn_core::managed::scan::{FolderState, ManagedScan};
use macvpn_core::managed::scope::Scope;
use macvpn_core::models::VPNKind;
use macvpn_core::service_proto::{EngineFacts, OpenVpnFacts, Request, Response, SERVICE_VERSION, WireGuardFacts};
use macvpn_helper::windows::logs::FileLogStore;
use macvpn_helper::windows::prelogon::{self, PrelogonList, connection_id, file_id};
use macvpn_helper::windows::service::{
    Caller, Engine, EngineState, Host, LogStore, PrelogonSource, Service, UpRequest,
};
use std::collections::HashSet;
use std::path::PathBuf;
use std::sync::{Arc, Condvar, Mutex};
use std::time::{Duration, Instant};
use zeroize::Zeroizing;

const SYSTEM: &str = "S-1-5-18";
const USERPASS: &str = "client\ndev tun\nproto udp\nremote vpn.example.com 1194\nauth-user-pass\nnobind\n";
const CHALLENGE: &[u8] = br#"{"v":1,"seq":1,"state":"challenge","method":"crv1","text":"Enter the code","echo":false}"#;

/// The OpenVPN engine: `up` connects at once, or (`ask`) shows a challenge and waits for `respond` or `down`.
#[derive(Default)]
struct Ovpn {
    ask: bool,
    fail_up: Option<String>,
    up: Mutex<Vec<(String, String, String)>>,
    running: Mutex<Vec<String>>,
    down: Mutex<Vec<String>>,
    answered: Mutex<Vec<String>>,
    auth: Mutex<Option<Vec<u8>>>,
    wake: Condvar,
}

impl Engine for Ovpn {
    fn up(&self, req: &UpRequest<'_>) -> Result<(), String> {
        let text = |v: &[u8]| String::from_utf8_lossy(v).into_owned();
        self.up.lock().unwrap().push((req.id.to_string(), text(&req.secrets.user), text(&req.secrets.pass)));
        if let Some(m) = &self.fail_up {
            return Err(m.clone());
        }
        if self.ask {
            *self.auth.lock().unwrap() = Some(CHALLENGE.to_vec());
            let mut auth = self.auth.lock().unwrap();
            let until = Instant::now() + Duration::from_secs(10);
            while auth.is_some() && Instant::now() < until {
                auth = self.wake.wait_timeout(auth, Duration::from_millis(100)).unwrap().0;
            }
            if self.down.lock().unwrap().iter().any(|d| d == req.id) {
                return Err("cancelled".into());
            }
        }
        self.running.lock().unwrap().push(req.id.to_string());
        Ok(())
    }
    fn down(&self, id: &str) -> Result<(), String> {
        self.down.lock().unwrap().push(id.to_string());
        self.running.lock().unwrap().retain(|r| r != id);
        *self.auth.lock().unwrap() = None;
        self.wake.notify_all();
        Ok(())
    }
    fn state(&self, id: &str) -> Option<EngineState> {
        self.running.lock().unwrap().iter().any(|r| r == id).then(|| EngineState {
            state: "connected",
            iface: "WinVPN0f1e2d3c".into(),
            ip: "10.8.0.2".into(),
            since: Some(1_765_000_000),
        })
    }
    fn respond(&self, _id: &str, body: &[u8]) -> Result<(), String> {
        self.answered.lock().unwrap().push(String::from_utf8_lossy(body).into_owned());
        *self.auth.lock().unwrap() = None;
        self.wake.notify_all();
        Ok(())
    }
    fn auth_state(&self, _id: &str) -> Option<Vec<u8>> {
        self.auth.lock().unwrap().clone()
    }
}

/// Stops the first `prelogon-up` at its "up" log line (after the record, before the connection is recorded) until released.
#[derive(Default)]
struct Gate {
    /// (reached, released)
    state: Mutex<(bool, bool)>,
    wake: Condvar,
}

impl Gate {
    /// Only the first attempt is held.
    fn pass(&self) {
        let mut s = self.state.lock().unwrap();
        if std::mem::replace(&mut s.0, true) {
            return;
        }
        self.wake.notify_all();
        while !s.1 {
            s = self.wake.wait(s).unwrap();
        }
    }
    fn wait_reached(&self) {
        let mut s = self.state.lock().unwrap();
        while !s.0 {
            s = self.wake.wait_timeout(s, Duration::from_secs(10)).unwrap().0;
        }
    }
    fn release(&self) {
        self.state.lock().unwrap().1 = true;
        self.wake.notify_all();
    }
}

struct Source {
    files: Vec<(&'static str, String)>,
    state: FolderState,
    logged: Mutex<Vec<String>>,
    /// The users without a session (every other user has one).
    absent: Mutex<HashSet<String>>,
    gate: Option<Arc<Gate>>,
}

impl PrelogonSource for Source {
    fn is_prelogon_caller(&self, caller: &Caller) -> bool {
        caller.sid == SYSTEM
    }
    fn list(&self) -> PrelogonList {
        let files = self
            .files
            .iter()
            .map(|(name, text)| ManagedFile {
                scope: Scope::Common,
                name: name.to_string(),
                folder: std::env::temp_dir(),
                content: Zeroizing::new(text.clone()),
            })
            .collect();
        let scan = ManagedScan { state: self.state, files, problems: Vec::new(), kept_items: Vec::new() };
        prelogon::prepare(scan, &|_| false)
    }
    fn log(&self, line: &str) {
        self.logged.lock().unwrap().push(line.to_string());
        if let Some(g) = self.gate.as_ref().filter(|_| line.ends_with(" up")) {
            g.pass();
        }
    }
    fn has_session(&self, sid: &str) -> bool {
        !self.absent.lock().unwrap().contains(sid)
    }
}

struct TestHost {
    ovpn: Ovpn,
    logs: FileLogStore,
    problem: Option<String>,
    source: Option<Source>,
}

impl Host for TestHost {
    fn engine(&self, kind: VPNKind) -> Option<&dyn Engine> {
        (kind == VPNKind::Openvpn).then_some(&self.ovpn as &dyn Engine)
    }
    fn facts(&self) -> EngineFacts {
        EngineFacts {
            service_version: SERVICE_VERSION,
            problem: None,
            openvpn: OpenVpnFacts { version: None, path: None, dco: None, tap_windows6: None, problem: None },
            wireguard: WireGuardFacts { dll_version: None, problem: None },
        }
    }
    fn logs(&self) -> &dyn LogStore {
        &self.logs
    }
    fn problem(&self) -> Option<String> {
        self.problem.clone()
    }
    fn prelogon(&self) -> Option<&dyn PrelogonSource> {
        self.source.as_ref().map(|s| s as &dyn PrelogonSource)
    }
}

struct Fixture {
    service: Arc<Service<TestHost>>,
    dir: PathBuf,
}

impl Drop for Fixture {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.dir);
    }
}

fn fixture_with(ovpn: Ovpn, problem: Option<String>) -> Fixture {
    // In name order, as the real scan lists them.
    fixture_of(ovpn, problem, vec![("Home.ovpn", USERPASS.to_string()), ("Office.ovpn", USERPASS.to_string())])
}

fn fixture_of(ovpn: Ovpn, problem: Option<String>, files: Vec<(&'static str, String)>) -> Fixture {
    fixture_gated(ovpn, problem, files, None)
}

fn fixture_gated(
    ovpn: Ovpn,
    problem: Option<String>,
    files: Vec<(&'static str, String)>,
    gate: Option<Arc<Gate>>,
) -> Fixture {
    let dir = std::env::temp_dir().join(format!("winvpn-prelogon-{}", uuid::Uuid::new_v4()));
    std::fs::create_dir(&dir).unwrap();
    let source =
        Source { files, state: FolderState::Present, logged: Mutex::default(), absent: Mutex::default(), gate };
    let host = TestHost { ovpn, logs: FileLogStore::new(dir.clone()), problem, source: Some(source) };
    Fixture { service: Arc::new(Service::new(host)), dir }
}

fn fixture() -> Fixture {
    fixture_with(Ovpn::default(), None)
}

fn system() -> Caller {
    Caller { sid: SYSTEM.into(), session: Some(1) }
}

fn alice() -> Caller {
    Caller { sid: "S-1-5-21-1-2-3-1001".into(), session: Some(2) }
}

fn call(f: &Fixture, who: &Caller, args: &[&str], body: &[u8]) -> Response {
    let req = Request { args: args.iter().map(|s| s.to_string()).collect(), body: Zeroizing::new(body.to_vec()) };
    f.service.handle(who, &req)
}

fn out(r: &Response) -> String {
    String::from_utf8_lossy(&r.stdout).into_owned()
}

fn err(r: &Response) -> String {
    String::from_utf8_lossy(&r.stderr).trim_end().to_string()
}

const UP_BODY: &[u8] = b"username=alice\npassword=pw\n";

#[test]
fn only_the_prelogon_caller_may_send_the_requests() {
    let f = fixture();
    for args in [
        &["prelogon-list"][..],
        &["prelogon-up", &file_id("Office.ovpn")],
        &["prelogon-status"],
        &["prelogon-respond"],
        &["prelogon-down"],
    ] {
        let r = call(&f, &alice(), args, UP_BODY);
        assert_eq!(r.code, 2, "{args:?}");
        assert!(err(&r).starts_with("Usage:"), "{args:?}");
    }
    assert!(f.service.host().ovpn.up.lock().unwrap().is_empty());
}

#[test]
fn a_host_without_a_prelogon_source_refuses_them() {
    let dir = std::env::temp_dir().join(format!("winvpn-prelogon-{}", uuid::Uuid::new_v4()));
    std::fs::create_dir(&dir).unwrap();
    let host = TestHost { ovpn: Ovpn::default(), logs: FileLogStore::new(dir.clone()), problem: None, source: None };
    let bare = Fixture { service: Arc::new(Service::new(host)), dir };
    assert_eq!(call(&bare, &system(), &["prelogon-list"], b"").code, 2);
}

#[test]
fn the_list_shows_the_configs_and_the_running_one() {
    let f = fixture();
    let (home, office) = (file_id("Home.ovpn"), file_id("Office.ovpn"));
    let r = call(&f, &system(), &["prelogon-list"], b"");
    assert_eq!(r.code, 0, "{}", err(&r));
    assert_eq!(
        out(&r),
        format!("prelogon 1\nconfig {home} user,password Home\nconfig {office} user,password Office\n")
    );
    assert_eq!(call(&f, &system(), &["prelogon-up", &office], UP_BODY).code, 0);
    assert!(out(&call(&f, &system(), &["prelogon-list"], b"")).contains(&format!("active {office} connected\n")));
}

#[test]
fn a_degraded_service_lists_its_problem() {
    let f = fixture_with(Ovpn::default(), Some("The data directory is unsafe".into()));
    assert_eq!(
        out(&call(&f, &system(), &["prelogon-list"], b"")),
        "prelogon 1\nproblem The data directory is unsafe\n"
    );
    let r = call(&f, &system(), &["prelogon-up", &file_id("Office.ovpn")], UP_BODY);
    assert_eq!((r.code, err(&r)), (1, "The data directory is unsafe".to_string()));
}

#[test]
fn up_runs_the_config_under_the_prelogon_owner() {
    let f = fixture();
    let office = file_id("Office.ovpn");
    let r = call(&f, &system(), &["prelogon-up", &office], UP_BODY);
    assert_eq!(r.code, 0, "{}", err(&r));
    let up = f.service.host().ovpn.up.lock().unwrap().clone();
    assert_eq!(up, [(connection_id(&office), "alice".to_string(), "pw".to_string())]);
    assert_eq!(out(&call(&f, &system(), &["prelogon-status"], b"")), "connected\n");
    // Nobody's status shows it before the handover, and a logoff never drops it.
    assert_eq!(out(&call(&f, &alice(), &["status"], b"")), "[]\n");
    assert_eq!(out(&call(&f, &system(), &["status"], b"")), "[]\n");
    assert!(f.service.owners().is_empty());
}

#[test]
fn only_one_prelogon_connection_runs() {
    let f = fixture();
    let (home, office) = (file_id("Home.ovpn"), file_id("Office.ovpn"));
    assert_eq!(call(&f, &system(), &["prelogon-up", &office], UP_BODY).code, 0);
    let r = call(&f, &system(), &["prelogon-up", &home], UP_BODY);
    assert_eq!((r.code, err(&r)), (1, "A pre-logon connection is already running".to_string()));
    assert_eq!(call(&f, &system(), &["prelogon-down"], b"").code, 0);
    assert_eq!(out(&call(&f, &system(), &["prelogon-status"], b"")), "idle\n");
    assert_eq!(f.service.host().ovpn.down.lock().unwrap().clone(), [connection_id(&office)]);
    assert_eq!(call(&f, &system(), &["prelogon-up", &home], UP_BODY).code, 0);
}

#[test]
fn bad_input_unknown_files_and_missing_fields_are_refused() {
    let f = fixture();
    let office = file_id("Office.ovpn");
    assert_eq!(call(&f, &system(), &["prelogon-up", &office], b"psk=x\n").code, 2);
    let r = call(&f, &system(), &["prelogon-up", "0123456789abcdef"], UP_BODY);
    assert_eq!((r.code, err(&r)), (1, "This pre-logon config is no longer available".to_string()));
    let r = call(&f, &system(), &["prelogon-up", &office], b"username=alice\n");
    assert_eq!((r.code, err(&r)), (1, "Fill in every field".to_string()));
    assert!(f.service.host().ovpn.up.lock().unwrap().is_empty());
}

#[test]
fn a_failed_attempt_is_reported_until_the_next_one() {
    let f = fixture_with(Ovpn { fail_up: Some("AUTH_FAILED".into()), ..Ovpn::default() }, None);
    let office = file_id("Office.ovpn");
    let r = call(&f, &system(), &["prelogon-up", &office], UP_BODY);
    assert_eq!((r.code, err(&r)), (1, "AUTH_FAILED".to_string()));
    assert_eq!(out(&call(&f, &system(), &["prelogon-status"], b"")), "failed AUTH_FAILED\n");
    assert!(out(&call(&f, &system(), &["prelogon-list"], b"")).contains(&format!("active {office} failed\n")));
    assert_eq!(call(&f, &system(), &["prelogon-down"], b"").code, 0);
    assert_eq!(out(&call(&f, &system(), &["prelogon-status"], b"")), "idle\n");
}

#[test]
fn a_challenge_is_answered_through_respond() {
    let f = fixture_with(Ovpn { ask: true, ..Ovpn::default() }, None);
    let office = file_id("Office.ovpn");
    let service = f.service.clone();
    let up = std::thread::spawn(move || {
        let req = Request {
            args: vec!["prelogon-up".into(), file_id("Office.ovpn")],
            body: Zeroizing::new(UP_BODY.to_vec()),
        };
        service.handle(&Caller { sid: SYSTEM.into(), session: Some(1) }, &req)
    });
    let until = Instant::now() + Duration::from_secs(10);
    loop {
        let s = out(&call(&f, &system(), &["prelogon-status"], b""));
        if s == "needs-response 0 Enter the code\n" {
            break;
        }
        assert!(s == "connecting\n" || s == "idle\n", "{s}");
        assert!(Instant::now() < until, "no challenge");
        std::thread::sleep(Duration::from_millis(20));
    }
    assert_eq!(call(&f, &system(), &["prelogon-respond"], b"response=123456\n").code, 0);
    assert_eq!(up.join().unwrap().code, 0);
    assert_eq!(f.service.host().ovpn.answered.lock().unwrap().clone(), ["kind=crv1\nresponse=123456\n"]);
    assert_eq!(out(&call(&f, &system(), &["prelogon-status"], b"")), "connected\n");
    assert!(out(&call(&f, &system(), &["prelogon-list"], b"")).contains(&format!("active {office} connected\n")));
}

#[test]
fn down_cancels_a_waiting_attempt() {
    let f = fixture_with(Ovpn { ask: true, ..Ovpn::default() }, None);
    let service = f.service.clone();
    let up = std::thread::spawn(move || {
        let req = Request {
            args: vec!["prelogon-up".into(), file_id("Office.ovpn")],
            body: Zeroizing::new(UP_BODY.to_vec()),
        };
        service.handle(&Caller { sid: SYSTEM.into(), session: Some(1) }, &req)
    });
    let until = Instant::now() + Duration::from_secs(10);
    while !out(&call(&f, &system(), &["prelogon-status"], b"")).starts_with("needs-response") {
        assert!(Instant::now() < until, "no challenge");
        std::thread::sleep(Duration::from_millis(20));
    }
    assert_eq!(call(&f, &system(), &["prelogon-down"], b"").code, 0);
    assert_eq!(up.join().unwrap().code, 1);
    assert_eq!(out(&call(&f, &system(), &["prelogon-status"], b"")), "idle\n");
}

#[test]
fn shutdown_takes_the_prelogon_connection_down() {
    let f = fixture();
    let office = file_id("Office.ovpn");
    assert_eq!(call(&f, &system(), &["prelogon-up", &office], UP_BODY).code, 0);
    f.service.shutdown();
    assert_eq!(f.service.host().ovpn.down.lock().unwrap().clone(), [connection_id(&office)]);
}

#[test]
fn respond_without_a_connection_says_so() {
    let f = fixture();
    let r = call(&f, &system(), &["prelogon-respond"], b"response=123456\n");
    assert_eq!((r.code, err(&r)), (1, "No pre-logon connection is running".to_string()));
    assert_eq!(call(&f, &system(), &["prelogon-respond"], b"bogus\n").code, 2);
}

#[test]
fn the_user_who_signs_in_on_that_session_takes_the_connection_over() {
    let f = fixture();
    let office = file_id("Office.ovpn");
    let id = connection_id(&office);
    assert_eq!(call(&f, &system(), &["prelogon-up", &office], UP_BODY).code, 0);
    // Another session's logon (a second user over RDP) does not take it.
    assert!(!f.service.hand_over_prelogon(7, "S-1-5-21-1-2-3-1009"));
    assert!(f.service.hand_over_prelogon(1, &alice().sid));
    let status = out(&call(&f, &alice(), &["status"], b""));
    assert!(status.contains(&format!("\"id\":\"{id}\"")), "{status}");
    assert!(status.ends_with(",\"prelogon\":\"Office\"}]\n"), "{status}");
    let parsed = macvpn_core::status::parse_status(&status).unwrap();
    assert_eq!(parsed[0].prelogon.as_deref(), Some("Office"));
    // The sign-in screen no longer sees it; the user's logoff check does; the user's log request works.
    assert_eq!(out(&call(&f, &system(), &["prelogon-status"], b"")), "idle\n");
    assert_eq!(f.service.owners(), [alice().sid].into_iter().collect());
    assert_eq!(call(&f, &alice(), &["log", &id, "0"], b"").code, 0);
    // A second handover changes nothing.
    assert!(!f.service.hand_over_prelogon(1, "S-1-5-21-1-2-3-1009"));
    // The user takes it down like any connection; the marker goes with it.
    assert_eq!(call(&f, &alice(), &["down", "openvpn", &id], b"").code, 0);
    assert_eq!(out(&call(&f, &alice(), &["status"], b"")), "[]\n");
}

#[test]
fn up_from_an_unknown_session_is_refused() {
    let f = fixture();
    let nobody = Caller { sid: SYSTEM.into(), session: None };
    let r = call(&f, &nobody, &["prelogon-up", &file_id("Office.ovpn")], UP_BODY);
    assert_eq!((r.code, err(&r)), (1, "The sign-in screen's session cannot be read".to_string()));
    assert!(f.service.host().ovpn.up.lock().unwrap().is_empty());
    assert!(!f.service.hand_over_prelogon(3, &alice().sid));
}

#[test]
fn nothing_to_hand_over_after_a_failed_attempt() {
    let f = fixture_with(Ovpn { fail_up: Some("AUTH_FAILED".into()), ..Ovpn::default() }, None);
    assert_eq!(call(&f, &system(), &["prelogon-up", &file_id("Office.ovpn")], UP_BODY).code, 1);
    assert!(!f.service.hand_over_prelogon(1, &alice().sid));
}

#[test]
fn the_user_loses_it_at_logoff_like_their_own() {
    let f = fixture();
    let office = file_id("Office.ovpn");
    assert_eq!(call(&f, &system(), &["prelogon-up", &office], UP_BODY).code, 0);
    assert!(f.service.hand_over_prelogon(1, &alice().sid));
    f.service.drop_user(&alice().sid);
    assert_eq!(f.service.host().ovpn.down.lock().unwrap().clone(), [connection_id(&office)]);
    assert!(f.service.owners().is_empty());
}

#[test]
fn a_logon_looks_for_the_user_only_while_a_connection_waits() {
    let f = fixture();
    assert!(!f.service.prelogon_waiting());
    assert_eq!(call(&f, &system(), &["prelogon-up", &file_id("Office.ovpn")], UP_BODY).code, 0);
    assert!(f.service.prelogon_waiting());
    assert!(f.service.hand_over_prelogon(1, &alice().sid));
    assert!(!f.service.prelogon_waiting());
}

#[test]
fn what_the_list_leaves_out_goes_to_the_service_log() {
    let risky = "client\nremote vpn.example.com 1194\nup /bin/evil\n".to_string();
    let f = fixture_of(Ovpn::default(), None, vec![("Office.ovpn", USERPASS.to_string()), ("Risky.ovpn", risky)]);
    let out = out(&call(&f, &system(), &["prelogon-list"], b""));
    assert!(!out.contains("Risky"), "{out}");
    let logged = f.service.host().source.as_ref().unwrap().logged.lock().unwrap().clone();
    assert_eq!(logged.len(), 1, "{logged:?}");
    assert!(logged[0].starts_with("pre-logon: Risky.ovpn: "), "{logged:?}");
}

#[test]
fn debug_and_accept_risky_are_refused() {
    let f = fixture();
    let office = file_id("Office.ovpn");
    for extra in [&["--debug"][..], &["--accept-risky", "up"]] {
        let mut args = vec!["prelogon-up", office.as_str()];
        args.extend_from_slice(extra);
        let r = call(&f, &system(), &args, UP_BODY);
        assert_eq!(r.code, 2, "{args:?}");
        assert!(err(&r).starts_with("Usage:"), "{args:?}");
    }
    assert!(f.service.host().ovpn.up.lock().unwrap().is_empty());
}

#[test]
fn a_handed_over_connection_whose_user_is_present_blocks_a_new_one() {
    let f = fixture();
    let (home, office) = (file_id("Home.ovpn"), file_id("Office.ovpn"));
    assert_eq!(call(&f, &system(), &["prelogon-up", &office], UP_BODY).code, 0);
    assert!(f.service.hand_over_prelogon(1, &alice().sid));
    for config in [&home, &office] {
        let r = call(&f, &system(), &["prelogon-up", config], UP_BODY);
        assert_eq!((r.code, err(&r)), (1, "A pre-logon connection is already running".to_string()));
    }
    // It is the user's: the sign-in screen neither lists nor takes it.
    assert!(!out(&call(&f, &system(), &["prelogon-list"], b"")).contains("active"));
    assert_eq!(call(&f, &system(), &["prelogon-down"], b"").code, 0);
    assert!(f.service.host().ovpn.down.lock().unwrap().is_empty());
    assert_eq!(f.service.host().ovpn.up.lock().unwrap().len(), 1);
}

#[test]
fn a_handed_over_connection_whose_user_left_can_be_taken_down() {
    let f = fixture();
    let (home, office) = (file_id("Home.ovpn"), file_id("Office.ovpn"));
    assert_eq!(call(&f, &system(), &["prelogon-up", &office], UP_BODY).code, 0);
    assert!(f.service.hand_over_prelogon(1, &alice().sid));
    f.service.host().source.as_ref().unwrap().absent.lock().unwrap().insert(alice().sid);
    // Stale: the sign-in screen sees it as its own running connection and may take it down.
    assert!(out(&call(&f, &system(), &["prelogon-list"], b"")).contains(&format!("active {office} connected\n")));
    assert_eq!(out(&call(&f, &system(), &["prelogon-status"], b"")), "connected\n");
    let r = call(&f, &system(), &["prelogon-up", &home], UP_BODY);
    assert_eq!((r.code, err(&r)), (1, "A pre-logon connection is already running".to_string()));
    assert_eq!(call(&f, &system(), &["prelogon-down"], b"").code, 0);
    assert_eq!(f.service.host().ovpn.down.lock().unwrap().clone(), [connection_id(&office)]);
    assert!(f.service.owners().is_empty());
    assert_eq!(out(&call(&f, &system(), &["prelogon-status"], b"")), "idle\n");
    assert_eq!(call(&f, &system(), &["prelogon-up", &home], UP_BODY).code, 0);
}

fn up_in_background(f: &Fixture, config: &str) -> std::thread::JoinHandle<Response> {
    let service = f.service.clone();
    let req = Request { args: vec!["prelogon-up".into(), file_id(config)], body: Zeroizing::new(UP_BODY.to_vec()) };
    std::thread::spawn(move || service.handle(&system(), &req))
}

#[test]
fn down_before_the_connection_is_recorded_cancels_the_attempt() {
    let gate = Arc::new(Gate::default());
    let files = vec![("Home.ovpn", USERPASS.to_string()), ("Office.ovpn", USERPASS.to_string())];
    let f = fixture_gated(Ovpn::default(), None, files, Some(gate.clone()));
    let office = file_id("Office.ovpn");
    let up = up_in_background(&f, "Office.ovpn");
    gate.wait_reached();
    // The attempt has its record but no connection yet: the down must not lose it.
    assert_eq!(call(&f, &system(), &["prelogon-down"], b"").code, 0);
    let r = call(&f, &system(), &["prelogon-up", &file_id("Home.ovpn")], UP_BODY);
    assert_eq!((r.code, err(&r)), (1, "A pre-logon connection is already running".to_string()));
    gate.release();
    let r = up.join().unwrap();
    assert_eq!((r.code, err(&r)), (1, "The connection was taken down while connecting".to_string()));
    let ovpn = &f.service.host().ovpn;
    assert!(ovpn.running.lock().unwrap().is_empty());
    assert_eq!(ovpn.down.lock().unwrap().clone(), [connection_id(&office)]);
    assert_eq!(out(&call(&f, &system(), &["prelogon-status"], b"")), "idle\n");
    assert!(!f.service.prelogon_waiting());
    assert_eq!(call(&f, &system(), &["prelogon-up", &file_id("Home.ovpn")], UP_BODY).code, 0);
    assert_eq!(ovpn.running.lock().unwrap().clone(), [connection_id(&file_id("Home.ovpn"))]);
}

#[test]
fn a_second_up_of_the_same_config_while_one_connects_is_refused() {
    let f = fixture_with(Ovpn { ask: true, ..Ovpn::default() }, None);
    let office = file_id("Office.ovpn");
    let up = up_in_background(&f, "Office.ovpn");
    let until = Instant::now() + Duration::from_secs(10);
    while !out(&call(&f, &system(), &["prelogon-status"], b"")).starts_with("needs-response") {
        assert!(Instant::now() < until, "no challenge");
        std::thread::sleep(Duration::from_millis(20));
    }
    let r = call(&f, &system(), &["prelogon-up", &office], UP_BODY);
    assert_eq!((r.code, err(&r)), (1, "A pre-logon connection is already running".to_string()));
    assert!(out(&call(&f, &system(), &["prelogon-status"], b"")).starts_with("needs-response"));
    assert_eq!(call(&f, &system(), &["prelogon-respond"], b"response=123456\n").code, 0);
    assert_eq!(up.join().unwrap().code, 0);
    assert_eq!(out(&call(&f, &system(), &["prelogon-status"], b"")), "connected\n");
    assert!(f.service.hand_over_prelogon(1, &alice().sid));
}

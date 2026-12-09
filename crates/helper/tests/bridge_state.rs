//! The management bridge running inside the service: its state in memory instead of files (every OS).

use macvpn_helper::shared::bridge::{Bridge, BridgeArgs, BridgeFiles};
use macvpn_helper::windows::bridge_state::{BridgeState, ByteCounter, InProcessFiles, OneCommandAtATime, StateWatch};
use std::collections::VecDeque;
use std::io::{self, Read, Write};
use std::sync::atomic::{AtomicU32, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

const ID: &str = "0f1e2d3c-4b5a-6978-8796-a5b4c3d2e1f0";

/// One step of a scripted management stream.
enum Step {
    /// OpenVPN sends these bytes.
    Data(&'static [u8]),
    /// A read timeout (the bridge's poll).
    Timeout,
    /// The app answers through `respond` (the service calls `set_response`), then a read timeout.
    Respond(&'static [u8]),
}

/// A management stream: the scripted steps, the bridge's writes recorded; the end of the script is EOF.
struct Script {
    steps: VecDeque<Step>,
    state: Arc<BridgeState>,
    written: Arc<Mutex<Vec<u8>>>,
}

impl Read for Script {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        match self.steps.pop_front() {
            Some(Step::Data(chunk)) => {
                buf[..chunk.len()].copy_from_slice(chunk);
                Ok(chunk.len())
            }
            Some(Step::Timeout) => Err(io::ErrorKind::WouldBlock.into()),
            Some(Step::Respond(body)) => {
                self.state.set_response(body);
                Err(io::ErrorKind::WouldBlock.into())
            }
            None => Ok(0),
        }
    }
}

impl Write for Script {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        self.written.lock().unwrap().extend_from_slice(buf);
        Ok(buf.len())
    }
    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}

struct Run {
    state: Arc<BridgeState>,
    sent: String,
    log: Vec<String>,
    stops: u32,
    /// Every `AuthUIState` the app could have read, in order.
    seen: Vec<Vec<u8>>,
}

fn run(steps: Vec<Step>, creds: Option<(&str, &str)>) -> Run {
    let log = Arc::new(Mutex::new(Vec::new()));
    let stops = Arc::new(AtomicU32::new(0));
    let (l, s) = (log.clone(), stops.clone());
    let state = Arc::new(BridgeState::new(
        Box::new(move |line| l.lock().unwrap().push(line.to_string())),
        Box::new(move || {
            s.fetch_add(1, Ordering::SeqCst);
        }),
    ));
    let written = Arc::new(Mutex::new(Vec::new()));
    let stream = Script { steps: steps.into(), state: state.clone(), written: written.clone() };
    let creds = creds.map(|(u, p)| macvpn_core::management::ManagementCredentials {
        username: u.into(),
        password: p.into(),
        packed: false,
    });
    let args = BridgeArgs::in_process(ID, 420.0).unwrap();
    let seen = Arc::new(Mutex::new(Vec::new()));
    let files = Recorder { inner: InProcessFiles::new(state.clone()), seen: seen.clone() };
    Bridge::new(args, stream, files, creds).run();
    let sent = String::from_utf8(written.lock().unwrap().clone()).unwrap();
    let log = log.lock().unwrap().clone();
    let seen = seen.lock().unwrap().clone();
    Run { state, sent, log, stops: stops.load(Ordering::SeqCst), seen }
}

/// Records every state the app could read (the in-process files keep only the latest).
struct Recorder {
    inner: InProcessFiles,
    seen: Arc<Mutex<Vec<Vec<u8>>>>,
}

impl BridgeFiles for Recorder {
    fn log(&mut self, line: &str) {
        self.inner.log(line)
    }
    fn run_trusted(&self) -> bool {
        self.inner.run_trusted()
    }
    fn ui_trusted(&self) -> bool {
        self.inner.ui_trusted()
    }
    fn write_ui(&mut self, name: &str, data: &[u8]) -> bool {
        let ok = self.inner.write_ui(name, data);
        if ok {
            self.seen.lock().unwrap().push(self.inner.state().ui().unwrap());
        }
        ok
    }
    fn write_run(&mut self, name: &str, data: &[u8]) -> bool {
        self.inner.write_run(name, data)
    }
    fn remove_ui(&mut self, name: &str) {
        self.inner.remove_ui(name)
    }
    fn take_response(&mut self) -> Option<zeroize::Zeroizing<Vec<u8>>> {
        self.inner.take_response()
    }
    fn stop_openvpn(&mut self) {
        self.inner.stop_openvpn()
    }
    fn tunnel(&mut self, reconnecting_since: Option<u64>) {
        self.inner.tunnel(reconnecting_since)
    }
}

const CRV1: &[u8] =
    b">PASSWORD:Verification Failed: 'Auth' ['CRV1:R,E:Om01u7Fh4LrGBS7uh0SWmzwabUiGiW6l:Ym9i:Enter the code']\r\n";
const NEED_AUTH: &[u8] = b">PASSWORD:Need 'Auth' username/password\r\n";
const CONNECTED: &[u8] = b">STATE:1700000000,CONNECTED,SUCCESS,10.8.0.2,192.0.2.1,1194,,\r\n";

#[test]
fn a_crv1_challenge_reaches_the_app_and_the_answer_reaches_openvpn() {
    let r = run(
        vec![
            Step::Data(CRV1),
            Step::Data(NEED_AUTH),
            Step::Timeout,
            Step::Respond(b"kind=crv1\nresponse=123456\n"),
            Step::Data(CONNECTED),
        ],
        None,
    );
    // The challenge the app read is a valid AuthUIState with the server's text (and never the answer).
    let first = macvpn_core::mfa::AuthUIState::parse(&r.seen[0]).expect("a valid AuthUIState");
    assert_eq!(first.text.as_deref(), Some("Enter the code"));
    assert!(r.seen.iter().all(|s| !String::from_utf8_lossy(s).contains("123456")));
    // The bridge's exact command (`CRV1Challenge::password`: CRV1::<state>::<response>, user from the challenge).
    assert_eq!(
        r.sent,
        "state on\nusername \"Auth\" \"bob\"\npassword \"Auth\" \"CRV1::Om01u7Fh4LrGBS7uh0SWmzwabUiGiW6l::123456\"\n"
    );
    // Connected: the state for the app is cleared, the status for the engine says so.
    assert_eq!(r.state.ui(), None);
    assert_eq!(r.state.mgmt_status().as_deref(), Some("ok"));
    assert!(r.log.contains(&"authenticated".to_string()), "{:?}", r.log);
    assert_eq!(r.stops, 0);
}

#[test]
fn a_cancel_stops_openvpn_and_says_so() {
    let r = run(
        vec![
            Step::Data(b">INFOMSG:WEB_AUTH::https://login.example.com/x\r\n"),
            Step::Respond(b"kind=cancel\nresponse=\n"),
        ],
        Some(("alice", "pw")),
    );
    assert_eq!(r.state.mgmt_status().as_deref(), Some("cancelled"));
    assert_eq!(r.stops, 1);
    let last = macvpn_core::mfa::AuthUIState::parse(&r.state.ui().unwrap()).unwrap();
    assert_eq!(last.state, macvpn_core::mfa::AuthUIStateKind::Cancelled);
}

#[test]
fn stored_credentials_go_to_openvpn_and_never_to_the_log() {
    let r = run(vec![Step::Data(NEED_AUTH), Step::Data(CONNECTED)], Some(("alice", "s3cret-pw")));
    assert!(r.sent.ends_with("username \"Auth\" \"alice\"\npassword \"Auth\" \"s3cret-pw\"\n"), "{}", r.sent);
    assert!(r.log.iter().all(|l| !l.contains("s3cret-pw")), "{:?}", r.log);
}

/// The server ends a running session with `AUTH_FAILED,<reason>` (a sign-in that expired after hours): the log
/// gets the server's reason and the line the app offers a new sign-in for.
#[test]
fn a_session_the_server_ends_asks_for_a_new_sign_in() {
    let r = run(
        vec![
            Step::Data(NEED_AUTH),
            Step::Data(CONNECTED),
            Step::Data(b">PASSWORD:Verification Failed: 'Auth' ['A VPN kapcsolat ideje lej\xc3\xa1rt']\r\n"),
        ],
        Some(("alice", "pw")),
    );
    let log = r.log.join("\n");
    // The app's failure reasons match this exact line (`failure_reason::SIGN_IN_AGAIN`).
    assert_eq!(
        macvpn_helper::shared::bridge::SIGN_IN_AGAIN_LINE,
        "the server ended the session: a new sign-in is needed"
    );
    assert!(log.contains("the server says: A VPN kapcsolat ideje lejárt"), "{log}");
    assert!(log.contains(macvpn_helper::shared::bridge::SIGN_IN_AGAIN_LINE), "{log}");
}

/// A refused first sign-in is a plain failure: no "new sign-in" line.
#[test]
fn a_refused_first_sign_in_is_not_a_session_end() {
    let r = run(
        vec![Step::Data(NEED_AUTH), Step::Data(b">PASSWORD:Verification Failed: 'Auth' ['denied']\r\n")],
        Some(("alice", "pw")),
    );
    let log = r.log.join("\n");
    assert!(log.contains("the server says: denied"), "{log}");
    assert!(!log.contains(macvpn_helper::shared::bridge::SIGN_IN_AGAIN_LINE), "{log}");
}

/// OpenVPN 2.7's `--mute` can swallow its "Initialization Sequence Completed" line (the same mute category as the
/// route and netsh lines before it), so the engine learns of every completed connect from the management
/// interface: each `>STATE:…,CONNECTED,…` counts once (a restart inside the process too) and reaches the hook.
#[test]
fn every_connected_state_is_counted_and_reported() {
    let seen = Arc::new(Mutex::new(Vec::new()));
    let s = seen.clone();
    let state = Arc::new(
        BridgeState::new(Box::new(|_| {}), Box::new(|| {})).on_connected(Box::new(move |n| s.lock().unwrap().push(n))),
    );
    assert_eq!(state.connects(), 0);
    let stream = Script {
        steps: vec![
            Step::Data(NEED_AUTH),
            Step::Data(CONNECTED),
            Step::Data(b">STATE:1700000100,RECONNECTING,ping-restart,,,,,\r\n"),
            Step::Data(b">STATE:1700000101,WAIT,,,,,,\r\n"),
            Step::Data(CONNECTED),
        ]
        .into(),
        state: state.clone(),
        written: Arc::default(),
    };
    let creds = Some(macvpn_core::management::ManagementCredentials {
        username: "alice".into(),
        password: "pw".into(),
        packed: false,
    });
    let seen_ui = Arc::new(Mutex::new(Vec::new()));
    let files = Recorder { inner: InProcessFiles::new(state.clone()), seen: seen_ui };
    Bridge::new(BridgeArgs::in_process(ID, 420.0).unwrap(), stream, files, creds).run();
    assert_eq!(state.connects(), 2);
    assert_eq!(*seen.lock().unwrap(), [1, 2]);
}

#[test]
fn the_bridge_status_is_strict() {
    let state = BridgeState::new(Box::new(|_| {}), Box::new(|| {}));
    let mut files = InProcessFiles::new(Arc::new(state));
    assert!(files.write_run("mgmt-status", b"wait 1700000000\n"));
    assert_eq!(files.state().mgmt_status().as_deref(), Some("wait 1700000000"));
    assert!(files.write_run("mgmt-status", b"rm -rf\n"));
    assert_eq!(files.state().mgmt_status(), None);
    assert!(!files.write_run("../x", b"ok"), "only the bridge's own names");
    assert!(!files.write_run("mgmt-resp", b"ok"));
    // The user's state: only `<ID>.json` of this connection, at most 8 KiB.
    let name = format!("{}.json", ID.to_ascii_uppercase());
    assert!(files.write_ui(&name, b"{}"));
    assert_eq!(files.state().ui().as_deref(), Some(&b"{}"[..]));
    assert!(!files.write_ui("other.json", b"{}"));
    assert!(!files.write_ui(r"..\x.json", b"{}"));
    assert!(!files.write_ui(&name, &vec![b' '; 8193]));
    files.remove_ui(&name);
    assert_eq!(files.state().ui(), None);
    // An answer is read once; a newer one replaces an unread one.
    files.state().set_response(b"kind=crv1\nresponse=1\n");
    files.state().set_response(b"kind=crv1\nresponse=2\n");
    assert_eq!(files.take_response().as_deref().map(Vec::as_slice), Some(&b"kind=crv1\nresponse=2\n"[..]));
    assert_eq!(files.take_response(), None);
}

/// Hands out fixed chunks; records nothing.
struct Chunks(VecDeque<&'static [u8]>);

impl Read for Chunks {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        let Some(c) = self.0.pop_front() else { return Ok(0) };
        let n = c.len().min(buf.len());
        buf[..n].copy_from_slice(&c[..n]);
        if n < c.len() {
            self.0.push_front(&c[n..]);
        }
        Ok(n)
    }
}

impl Write for Chunks {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        Ok(buf.len())
    }
    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}

#[test]
fn the_tunnel_address_comes_from_the_connected_state_line() {
    let read_all = |chunks: &[&'static [u8]]| {
        let ip = Arc::new(Mutex::new(None));
        let mut w = StateWatch::new(Chunks(chunks.iter().copied().collect()), ip.clone());
        let mut out = Vec::new();
        w.read_to_end(&mut out).unwrap();
        (out, ip.lock().unwrap().clone())
    };
    // Passed through unchanged; the line may arrive in pieces.
    let (out, ip) = read_all(&[b">STATE:1700000000,CONNEC", b"TED,SUCCESS,10.8.0.2,192.0.2.1,1194,,\r\n"]);
    assert_eq!(out, CONNECTED);
    assert_eq!(ip.as_deref(), Some("10.8.0.2"));
    // IPv6 only: the ninth field.
    let (_, ip) = read_all(&[b">STATE:1,CONNECTED,SUCCESS,,192.0.2.1,1194,,,fd00::2\r\n"]);
    assert_eq!(ip.as_deref(), Some("fd00::2"));
    // A later state other than CONNECTED forgets it; anything that is not an address is never taken.
    let (_, ip) = read_all(&[CONNECTED, b">STATE:1700000001,RECONNECTING,ping-restart,,,,,\r\n"]);
    assert_eq!(ip, None);
    for bad in [
        &b">STATE:1,CONNECTED,SUCCESS,10.8.0.2;rm,192.0.2.1,1194,,\r\n"[..],
        b">STATE:1,CONNECTED,SUCCESS,not-an-ip,192.0.2.1\r\n",
        b">LOG:1,I,>STATE:1,CONNECTED,SUCCESS,10.8.0.2,x\r\n",
    ] {
        let (_, ip) = read_all(&[bad]);
        assert_eq!(ip, None, "{}", String::from_utf8_lossy(bad));
    }
}

/// What happened on a management stream, in order.
#[derive(Debug, Clone, PartialEq)]
enum Event {
    /// OpenVPN's bytes were read (by the bridge or ahead).
    Read(String),
    /// Bytes were written to OpenVPN.
    Write(String),
    /// A read timed out.
    Timeout,
}

/// A scripted management stream (`None`: a read timeout; the end of the script is EOF) that records reads and
/// writes in one timeline; a write takes at most `max_write` bytes.
struct Timeline {
    steps: VecDeque<Option<&'static str>>,
    events: Arc<Mutex<Vec<Event>>>,
    max_write: usize,
    /// How long a read timeout (`None`) takes: zero, unless a test needs time to pass.
    timeout: Duration,
    /// When each event of `events` happened (same order).
    times: Arc<Mutex<Vec<Instant>>>,
}

impl Timeline {
    fn record(&self, event: Event) {
        self.events.lock().unwrap().push(event);
        self.times.lock().unwrap().push(Instant::now());
    }
}

impl Timeline {
    fn new(steps: &[Option<&'static str>]) -> (Timeline, Arc<Mutex<Vec<Event>>>) {
        let events = Arc::new(Mutex::new(Vec::new()));
        let t = Timeline {
            steps: steps.iter().copied().collect(),
            events: events.clone(),
            max_write: usize::MAX,
            timeout: Duration::ZERO,
            times: Arc::new(Mutex::new(Vec::new())),
        };
        (t, events)
    }
}

impl Read for Timeline {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        match self.steps.pop_front() {
            Some(Some(chunk)) => {
                buf[..chunk.len()].copy_from_slice(chunk.as_bytes());
                self.record(Event::Read(chunk.into()));
                Ok(chunk.len())
            }
            Some(None) => {
                self.record(Event::Timeout);
                std::thread::sleep(self.timeout);
                Err(io::ErrorKind::WouldBlock.into())
            }
            None => Ok(0),
        }
    }
}

impl Write for Timeline {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        let n = buf.len().min(self.max_write);
        self.record(Event::Write(String::from_utf8_lossy(&buf[..n]).into_owned()));
        Ok(n)
    }
    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}

/// The writes of a timeline joined per command line (a command written in pieces is one entry).
fn writes(events: &[Event]) -> Vec<String> {
    let all: String =
        events.iter().filter_map(|e| if let Event::Write(w) = e { Some(w.as_str()) } else { None }).collect();
    all.split_inclusive('\n').map(String::from).collect()
}

/// The position of the first event that is `event`.
fn at(events: &[Event], event: &Event) -> usize {
    events.iter().position(|e| e == event).unwrap_or_else(|| panic!("no {event:?} in {events:?}"))
}

const STATE_ON_OK: &str = "SUCCESS: real-time state notification set to ON\r\n";

/// The bridge over the Windows engine's stream (StateWatch over OneCommandAtATime) on a scripted OpenVPN.
fn bridge_over(steps: &[Option<&'static str>], creds: Option<(&str, &str)>) -> (Vec<Event>, Arc<BridgeState>) {
    let (events, _, state) = bridge_over_timed(steps, creds, Duration::ZERO);
    (events, state)
}

/// [`bridge_over`] whose read timeouts take `timeout` each; also when each event happened.
fn bridge_over_timed(
    steps: &[Option<&'static str>],
    creds: Option<(&str, &str)>,
    timeout: Duration,
) -> (Vec<Event>, Vec<Instant>, Arc<BridgeState>) {
    let (mut stream, events) = Timeline::new(steps);
    stream.timeout = timeout;
    let times = stream.times.clone();
    let state = Arc::new(BridgeState::new(Box::new(|_| {}), Box::new(|| {})));
    let creds = creds.map(|(u, p)| macvpn_core::management::ManagementCredentials {
        username: u.into(),
        password: p.into(),
        packed: false,
    });
    let stream =
        StateWatch::new(OneCommandAtATime::with_wait(stream, Duration::from_secs(5)), Arc::new(Mutex::new(None)));
    let args = BridgeArgs::in_process(ID, 420.0).unwrap();
    Bridge::new(args, stream, InProcessFiles::new(state.clone()), creds).run();
    let events = events.lock().unwrap().clone();
    let times = times.lock().unwrap().clone();
    (events, times, state)
}

/// CI's OpenVPN 2.7.8 (Windows Server 2025): the HOLD notice comes with the login, before `state on` is answered;
/// `hold release` sent at once was lost (OpenVPN ran `state on` twice and held forever). It now waits for the
/// answer.
#[test]
fn hold_release_waits_for_the_answer_to_state_on() {
    let (events, state) = bridge_over(
        &[
            Some(
                ">INFO:OpenVPN Management Interface Version 5 -- type 'help' for more info\r\n>HOLD:Waiting for hold release:0\r\n",
            ),
            None,
            Some(STATE_ON_OK),
            Some("SUCCESS: hold release succeeded\r\n"),
            Some(">STATE:1700000000,CONNECTED,SUCCESS,10.8.0.2,192.0.2.1,1194,,\r\n"),
        ],
        None,
    );
    assert_eq!(writes(&events), ["state on\n", "hold release\n"]);
    let answered = at(&events, &Event::Read(STATE_ON_OK.into()));
    assert!(at(&events, &Event::Write("hold release\n".into())) > answered, "{events:?}");
    // Everything read ahead reached the bridge: it saw CONNECTED.
    assert_eq!(state.mgmt_status().as_deref(), Some("ok"));
}

/// A restart hold (`>HOLD:…:N`, N > 0) is OpenVPN's restart pause left to the bridge: it is released after N
/// seconds, not at once (released at once, an unreachable network restarted OpenVPN hundreds of times a second).
#[test]
fn a_restart_hold_is_released_after_its_wait() {
    const RELEASED: &str = "SUCCESS: hold release succeeded\r\n";
    let mut steps = vec![
        Some(">HOLD:Waiting for hold release:0\r\n"),
        Some(STATE_ON_OK),
        Some(RELEASED),
        Some(">STATE:1700000000,RECONNECTING,network-unreachable,,,,,\r\n>HOLD:Waiting for hold release:1\r\n"),
    ];
    // 2 s of read timeouts, then the answer to the second release.
    steps.extend([None; 20]);
    steps.push(Some(RELEASED));
    let (events, times, _) = bridge_over_timed(&steps, None, Duration::from_millis(100));
    assert_eq!(writes(&events), ["state on\n", "hold release\n", "hold release\n"]);
    // The second release went about 1 s after the hold (a read timeout late at most), not at once.
    let hold = events.iter().position(|e| matches!(e, Event::Read(r) if r.contains("release:1"))).unwrap();
    let second = events.iter().rposition(|e| *e == Event::Write("hold release\n".into())).unwrap();
    let waited = times[second] - times[hold];
    assert!(waited >= Duration::from_millis(950), "released after {waited:?}: {events:?}");
    assert!(events[second..].contains(&Event::Timeout), "released before the timeouts ran out: {events:?}");
}

#[test]
fn the_password_waits_for_the_answer_to_the_user_name() {
    const USER_OK: &str = "SUCCESS: 'Auth' username entered, but not yet verified\r\n";
    let (events, state) = bridge_over(
        &[
            Some(">PASSWORD:Need 'Auth' username/password\r\n"),
            Some(STATE_ON_OK),
            None,
            Some(USER_OK),
            Some("SUCCESS: 'Auth' password entered, but not yet verified\r\n"),
            Some(">STATE:1700000000,CONNECTED,SUCCESS,10.8.0.2,192.0.2.1,1194,,\r\n"),
        ],
        Some(("alice", "pw")),
    );
    assert_eq!(writes(&events), ["state on\n", "username \"Auth\" \"alice\"\n", "password \"Auth\" \"pw\"\n"]);
    let user = at(&events, &Event::Write("username \"Auth\" \"alice\"\n".into()));
    assert!(user > at(&events, &Event::Read(STATE_ON_OK.into())), "{events:?}");
    assert!(
        at(&events, &Event::Write("password \"Auth\" \"pw\"\n".into())) > at(&events, &Event::Read(USER_OK.into()))
    );
    assert_eq!(state.mgmt_status().as_deref(), Some("ok"));
}

#[test]
fn one_command_at_a_time_on_its_own() {
    let wait = Duration::from_millis(300);
    // A command written in pieces is one command: no wait inside it.
    let (mut stream, events) = Timeline::new(&[]);
    stream.max_write = 3;
    let mut p = OneCommandAtATime::with_wait(stream, wait);
    let started = Instant::now();
    p.write_all(b"state on\n").unwrap();
    assert!(started.elapsed() < wait);
    assert_eq!(writes(&events.lock().unwrap()), ["state on\n"]);
    // No answer at all (read timeouts only): the next command goes after the wait.
    let (stream, events) = Timeline::new(&[None; 200]);
    let mut p = OneCommandAtATime::with_wait(stream, wait);
    p.write_all(b"state on\n").unwrap();
    let started = Instant::now();
    p.write_all(b"hold release\n").unwrap();
    assert!(started.elapsed() >= wait, "{:?}", started.elapsed());
    assert_eq!(writes(&events.lock().unwrap()), ["state on\n", "hold release\n"]);
    // An answer split over reads counts, ERROR counts too, and everything read ahead is handed out once, in order.
    let (stream, events) = Timeline::new(&[
        Some(">HOLD:Waiting for hold release:0\r\nSUCC"),
        Some("ESS: real-time state notification set to ON\r\n>LOG:x\r\n"),
        Some("ERROR: unknown command\r\n"),
        Some(">STATE:1,CONNECTING,,,,,,\r\n"),
    ]);
    let mut p = OneCommandAtATime::with_wait(stream, Duration::from_secs(5));
    p.write_all(b"state on\n").unwrap();
    p.write_all(b"hold release\n").unwrap();
    p.write_all(b"bytecount 0\n").unwrap();
    let mut out = Vec::new();
    p.read_to_end(&mut out).unwrap();
    assert_eq!(
        String::from_utf8(out).unwrap(),
        ">HOLD:Waiting for hold release:0\r\nSUCCESS: real-time state notification set to ON\r\n>LOG:x\r\n\
         ERROR: unknown command\r\n>STATE:1,CONNECTING,,,,,,\r\n"
    );
    let events = events.lock().unwrap().clone();
    assert!(
        at(&events, &Event::Write("hold release\n".into()))
            > at(&events, &Event::Read("ESS: real-time state notification set to ON\r\n>LOG:x\r\n".into()))
    );
    assert!(
        at(&events, &Event::Write("bytecount 0\n".into()))
            > at(&events, &Event::Read("ERROR: unknown command\r\n".into()))
    );
    // A notification is no answer: `>HOLD`, `>LOG`, `>STATE` lines never let the next command through.
}

/// Live traffic: the engine's stream (StateWatch over ByteCounter over OneCommandAtATime) asks for the byte counters
/// once, at the first `>STATE:` line, only after the bridge's last command was answered; keeps the latest
/// `>BYTECOUNT:`; and the bridge still connects (it ignores the answer and the counter lines).
#[test]
fn the_byte_counters_are_asked_once_and_kept() {
    let (stream, events) = Timeline::new(&[
        Some(
            ">INFO:OpenVPN Management Interface Version 5 -- type 'help' for more info\r\n>HOLD:Waiting for hold release:0\r\n",
        ),
        Some(STATE_ON_OK),
        Some("SUCCESS: hold release succeeded\r\n"),
        Some(">STATE:1700000000,WAIT,,,,,,\r\n"),
        Some("SUCCESS: bytecount interval changed\r\n"),
        Some(">BYTECOUNT:1000,200\r\n>STATE:1700000001,CONNECTED,SUCCESS,10.8.0.2,192.0.2.1,1194,,\r\n"),
        Some(">BYTECOUNT:5000,900\r\n"),
    ]);
    let state = Arc::new(BridgeState::new(Box::new(|_| {}), Box::new(|| {})));
    let bytes = Arc::new(Mutex::new(None));
    let ip = Arc::new(Mutex::new(None));
    let stream = StateWatch::new(
        ByteCounter::new(OneCommandAtATime::with_wait(stream, Duration::from_secs(5)), bytes.clone()),
        ip.clone(),
    );
    let args = BridgeArgs::in_process(ID, 420.0).unwrap();
    Bridge::new(args, stream, InProcessFiles::new(state.clone()), None).run();
    let events = events.lock().unwrap().clone();
    assert_eq!(writes(&events), ["state on\n", "hold release\n", "bytecount 1\n"]);
    assert!(
        at(&events, &Event::Write("bytecount 1\n".into()))
            > at(&events, &Event::Read("SUCCESS: hold release succeeded\r\n".into()))
    );
    assert_eq!(*bytes.lock().unwrap(), Some((5000, 900)));
    assert_eq!(ip.lock().unwrap().as_deref(), Some("10.8.0.2"));
    assert_eq!(state.mgmt_status().as_deref(), Some("ok"));
}

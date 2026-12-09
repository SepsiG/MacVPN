//! The WinVPN Service client of the DLL: one request per pipe connection, on a worker thread with a deadline, so
//! LogonUI's thread never waits longer than the deadline. The pipe must be owned by SYSTEM (a squatter's pipe is
//! refused by winsys). Errors are never shown as such: the tile says "The WinVPN Service is not available".

use crate::texts::Lang;
use crate::wire::{self, Answer, Listing, Status};
use macvpn_winsys::pipe::{self, ServerTrust};
use std::io::{ErrorKind, Read, Write};
use std::panic::{AssertUnwindSafe, catch_unwind};
use std::sync::mpsc::{self, Receiver};
use std::time::Duration;
use zeroize::Zeroizing;

/// `prelogon-list`'s deadline.
pub const LIST_TIMEOUT: Duration = Duration::from_secs(3);
/// `prelogon-status` and `prelogon-respond`.
pub const STATUS_TIMEOUT: Duration = Duration::from_secs(5);
/// `prelogon-down` (the engine stops OpenVPN).
pub const DOWN_TIMEOUT: Duration = Duration::from_secs(30);
/// `prelogon-up` blocks until connected or failed; `Connect` takes it down after 60 s, which makes it return.
pub const UP_TIMEOUT: Duration = Duration::from_secs(480);
/// How long opening the pipe may wait for a free instance.
const OPEN_TIMEOUT: Duration = Duration::from_secs(3);

#[cfg(debug_assertions)]
static TEST_PIPE: std::sync::Mutex<Option<String>> = std::sync::Mutex::new(None);

/// Debug builds only: the tests' console pipe (`\\.\pipe\WinVPN-test-…`, served as the test user). `false` for
/// any other name. Release builds have no such switch (the MSI gate checks the DLL has no `WinVPN-test-`).
#[cfg(debug_assertions)]
pub fn use_test_pipe(name: &str) -> bool {
    if !name.starts_with(r"\\.\pipe\WinVPN-test-") {
        return false;
    }
    match TEST_PIPE.lock() {
        Ok(mut p) => {
            *p = Some(name.to_string());
            true
        }
        Err(_) => false,
    }
}

fn endpoint() -> (String, ServerTrust) {
    #[cfg(debug_assertions)]
    if let Some(p) = TEST_PIPE.lock().ok().and_then(|p| p.clone()) {
        return (p, ServerTrust::SameUser);
    }
    (wire::PIPE_NAME.to_string(), ServerTrust::LocalSystem)
}

fn with_lang(cmd: &str, arg: Option<&str>, lang: Lang) -> Vec<String> {
    let mut args = vec![cmd.to_string()];
    args.extend(arg.map(str::to_string));
    args.extend(["--lang".to_string(), lang.arg().to_string()]);
    args
}

/// Starts one request on a worker thread; the receiver gets its answer (`Err`: no answer). The worker's own pipe
/// I/O ends after `timeout` too, so a late worker never lingers.
fn start(args: Vec<String>, body: Zeroizing<Vec<u8>>, timeout: Duration) -> Receiver<Result<Answer, ()>> {
    let (tx, rx) = mpsc::channel();
    let spawned = std::thread::Builder::new().name("winvpn-plap".into()).spawn(move || {
        let answer = catch_unwind(AssertUnwindSafe(move || ask(&args, body, timeout))).unwrap_or(Err(()));
        let _ = tx.send(answer);
    });
    if spawned.is_err() {
        let (tx, rx2) = mpsc::channel();
        let _ = tx.send(Err(()));
        return rx2;
    }
    rx
}

/// One request, waiting at most `timeout` for the answer (a late worker is left to finish on its own).
fn call(args: Vec<String>, body: Zeroizing<Vec<u8>>, timeout: Duration) -> Result<Answer, ()> {
    start(args, body, timeout).recv_timeout(timeout).unwrap_or(Err(()))
}

/// One request on this thread. `body` is taken by value: it (and the request holding a copy) is wiped as soon as
/// it is written, not when the answer comes (`prelogon-up`'s may take minutes).
fn ask(args: &[String], body: Zeroizing<Vec<u8>>, timeout: Duration) -> Result<Answer, ()> {
    let (name, trust) = endpoint();
    let mut stream = pipe::connect_with(&name, OPEN_TIMEOUT, trust).map_err(drop)?;
    stream.set_read_timeout(Some(timeout)).map_err(drop)?;
    stream.set_write_timeout(Some(timeout)).map_err(drop)?;
    let args: Vec<&str> = args.iter().map(String::as_str).collect();
    let request = wire::encode_request(&args, &body);
    drop(body);
    let written = stream.write_all(&request);
    drop(request);
    written.map_err(drop)?;
    let mut answer = Vec::new();
    let mut chunk = [0u8; 4096];
    loop {
        match stream.read(&mut chunk) {
            Ok(0) => break,
            Ok(n) => answer.extend_from_slice(&chunk[..n]),
            Err(e) if e.kind() == ErrorKind::BrokenPipe => break,
            Err(_) => return Err(()),
        }
        if answer.len() > wire::ANSWER_MAX || wire::parse_response(&answer).is_some() {
            break;
        }
    }
    wire::parse_response(&answer).ok_or(())
}

/// `prelogon-list`; `None`: the service could not be asked or answered something else.
pub fn list(lang: Lang) -> Option<Listing> {
    let a = call(with_lang("prelogon-list", None, lang), Zeroizing::default(), LIST_TIMEOUT).ok()?;
    if a.code != 0 {
        return None;
    }
    wire::parse_list(&a.stdout)
}

/// `prelogon-status`; `None`: no answer.
pub fn status(lang: Lang) -> Option<Status> {
    let a = call(with_lang("prelogon-status", None, lang), Zeroizing::default(), STATUS_TIMEOUT).ok()?;
    (a.code == 0).then(|| wire::parse_status(&a.stdout)).flatten()
}

/// `prelogon-up <file-id>` on its worker; `Connect` polls the status meanwhile.
pub fn start_up(file_id: &str, body: Zeroizing<Vec<u8>>, lang: Lang) -> Receiver<Result<Answer, ()>> {
    start(with_lang("prelogon-up", Some(file_id), lang), body, UP_TIMEOUT)
}

/// `prelogon-respond`: `Ok` or the service's message (`Err(None)`: no answer).
pub fn respond(code: &str, lang: Lang) -> Result<(), Option<String>> {
    match call(with_lang("prelogon-respond", None, lang), wire::respond_body(code), STATUS_TIMEOUT) {
        Ok(a) if a.code == 0 => Ok(()),
        Ok(a) => Err(Some(a.stderr.trim().to_string())),
        Err(()) => Err(None),
    }
}

/// `prelogon-down`: whether the service took it down.
pub fn down(lang: Lang) -> bool {
    call(with_lang("prelogon-down", None, lang), Zeroizing::default(), DOWN_TIMEOUT).is_ok_and(|a| a.code == 0)
}

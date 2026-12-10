//! The updater's retry of transient failures ([`RetryPolicy`]): HTTP 429/502/503/504 and curl's connection
//! failures are tried again after a short pause (at most [`TRANSIENT_RETRY_DELAYS`]` + 1` attempts); anything else
//! (404, 403, a resolve failure) is answered at once. Portable: a scripted runner plays curl, nothing sleeps.

use macvpn_platform_api::curl::http::{CurlHttpClient, HttpClient, HttpError, RetryPolicy, TRANSIENT_RETRY_DELAYS};
use macvpn_platform_api::curl::{CommandError, CommandResult, CommandRunner, Curl};
use std::cell::RefCell;
use std::path::PathBuf;
use std::sync::{Arc, Mutex};
use std::time::Duration;

const API: &str = "https://api.github.com/repositories/1/releases/latest";
const SUM: &str = "https://github.com/acme/macvpn/releases/download/v2/MacVPN-2.dmg.sha256";
const DMG: &str = "https://github.com/acme/macvpn/releases/download/v2/MacVPN-2.dmg";

thread_local! {
    /// The pauses [`no_sleep`] was asked for on this test's thread.
    static SLEPT: RefCell<Vec<Duration>> = const { RefCell::new(Vec::new()) };
}

fn no_sleep(pause: Duration) {
    SLEPT.with(|s| s.borrow_mut().push(pause));
}

fn slept() -> Vec<Duration> {
    SLEPT.with(|s| s.borrow().clone())
}

fn policy() -> RetryPolicy {
    RetryPolicy { sleep: no_sleep, ..RetryPolicy::default() }
}

/// One scripted curl answer: `Ok((status, body))` or `Err(exit code)` (no response).
type Answer = Result<(i64, &'static str), i32>;

/// Answers each request with the next scripted answer (the last one repeats), writing the body to `--output`.
struct Server {
    answers: Vec<Answer>,
    calls: Mutex<usize>,
}

struct Runner(Arc<Server>);

impl CommandRunner for Runner {
    fn run(&self, _exe: &str, args: &[String], _stdin: Option<&str>) -> Result<CommandResult, CommandError> {
        let mut calls = self.0.calls.lock().unwrap();
        let answer = self.0.answers[(*calls).min(self.0.answers.len() - 1)];
        *calls += 1;
        let out = args.iter().position(|a| a == "--output").map(|i| args[i + 1].clone()).unwrap();
        match answer {
            Ok((status, body)) => {
                std::fs::write(out, body).unwrap();
                Ok(CommandResult::stdout(&format!("{status} ")))
            }
            Err(code) => Ok(CommandResult::new(code, "000 ", &format!("curl: ({code}) failed"))),
        }
    }
}

fn private_dir(prefix: &str) -> Result<PathBuf, String> {
    let dir = std::env::temp_dir().join(format!("{prefix}.{}", uuid::Uuid::new_v4().simple()));
    std::fs::create_dir(&dir).map_err(|e| e.to_string())?;
    Ok(dir)
}

fn client(answers: Vec<Answer>) -> (CurlHttpClient, Arc<Server>) {
    let server = Arc::new(Server { answers, calls: Mutex::new(0) });
    let curl = Curl {
        executable: "/usr/bin/curl".into(),
        extra_args: vec![],
        private_dir,
        temp_base: || Ok(std::env::temp_dir()),
    };
    let client = CurlHttpClient::with_curl(Box::new(Runner(server.clone())), curl).with_retry(policy());
    (client, server)
}

fn calls(server: &Server) -> usize {
    *server.calls.lock().unwrap()
}

#[test]
fn the_production_policy_pauses_one_then_three_seconds() {
    assert_eq!(TRANSIENT_RETRY_DELAYS, [Duration::from_secs(1), Duration::from_secs(3)]);
    assert_eq!(RetryPolicy::default().delays, TRANSIENT_RETRY_DELAYS);
}

#[test]
fn the_policy_retries_a_transient_status_until_it_succeeds() {
    let mut answers = vec![Ok(503), Ok(503), Ok(200)].into_iter();
    let mut attempts = 0;
    let result = policy().run(|| {
        attempts += 1;
        answers.next().unwrap()
    });
    assert_eq!(result.unwrap(), 200);
    assert_eq!(attempts, 3);
    assert_eq!(slept(), TRANSIENT_RETRY_DELAYS);
}

#[test]
fn the_policy_answers_a_permanent_status_at_once() {
    for status in [404, 403, 500] {
        let mut attempts = 0;
        let result = policy().run(|| {
            attempts += 1;
            Ok(status)
        });
        assert_eq!(result.unwrap(), status);
        assert_eq!(attempts, 1, "HTTP {status}");
    }
    assert!(slept().is_empty());
}

#[test]
fn the_policy_gives_up_with_the_last_transient_answer() {
    for status in [429, 502, 503, 504] {
        let mut attempts = 0;
        let result = policy().run(|| {
            attempts += 1;
            Ok(status)
        });
        assert_eq!(result.unwrap(), status);
        assert_eq!(attempts, 3, "HTTP {status}");
    }
}

#[test]
fn the_policy_retries_connection_failures_but_not_others() {
    for code in [7, 18, 28, 35, 52, 55, 56] {
        let mut attempts = 0;
        let result = policy().run(|| {
            attempts += 1;
            if attempts < 3 { Err(HttpError::Transport(code, "reset".into())) } else { Ok(200) }
        });
        assert_eq!(result.unwrap(), 200, "curl exit {code}");
        assert_eq!(attempts, 3, "curl exit {code}");
    }
    for error in [
        HttpError::Transport(6, "Could not resolve host".into()),
        HttpError::Transport(47, "too many redirects".into()),
        HttpError::Command(CommandError::Cancelled),
        HttpError::Command(CommandError::TimedOut("curl".into())),
    ] {
        let mut attempts = 0;
        let mut error = Some(error);
        let result = policy().run(|| {
            attempts += 1;
            Err(error.take().unwrap())
        });
        assert!(result.is_err());
        assert_eq!(attempts, 1);
    }
}

#[test]
fn a_get_rides_out_a_few_503s() {
    let (client, server) = client(vec![Ok((503, "busy")), Ok((503, "busy")), Ok((200, "abc  MacVPN-2.dmg"))]);
    let response = client.get(SUM).unwrap();
    assert_eq!((response.status, response.data.as_slice()), (200, b"abc  MacVPN-2.dmg".as_slice()));
    assert_eq!(calls(&server), 3);
}

#[test]
fn a_get_reports_a_404_without_retrying() {
    let (client, server) = client(vec![Ok((404, "Not Found"))]);
    assert_eq!(client.get(API).unwrap().status, 404);
    assert_eq!(calls(&server), 1);
}

#[test]
fn a_get_reports_the_503_when_it_persists() {
    let (client, server) = client(vec![Ok((503, "busy"))]);
    assert_eq!(client.get(SUM).unwrap().status, 503);
    assert_eq!(calls(&server), 3);
}

#[test]
fn a_download_restarts_cleanly_after_a_dropped_connection() {
    let (client, server) = client(vec![Err(56), Ok((504, "gateway")), Ok((200, "dmg bytes"))]);
    let (file, status) = client.download(DMG).unwrap();
    assert_eq!(status, 200);
    assert_eq!(std::fs::read(&file).unwrap(), b"dmg bytes", "nothing of an earlier attempt is kept");
    std::fs::remove_file(&file).unwrap();
    assert_eq!(calls(&server), 3);
}

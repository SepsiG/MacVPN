//! What the WinVPN Service decides for one request (see the module docs of `macvpn_core::service_proto` for the
//! wire format). The caller's SID comes from the pipe (the host reads it from the client's token); everything else
//! from the request is untrusted. The rules of the macOS root layer apply: the shared CLI and framing, the shared
//! validators, masked logs, the status JSON; plus ownership: a connection belongs to the SID that brought it up.
//!
//! Ownership is fail-closed: another SID's connection answers exactly like an unknown ID ("Invalid ID"), and a
//! connection whose `down` failed stays owned (it may still run; only its owner can retry). The state is bounded:
//! [`MAX_PER_USER`] / [`MAX_TOTAL`] connections, [`MAX_LOGS_PER_USER`] / [`MAX_LOGS_TOTAL`] past logs (the oldest
//! of a connection that is not running is deleted first).
//!
//! DNS (service version 2): with a DNS manager ([`Host::dns`]) a connection's DNS settings (the `dns-*` lines of
//! `up`) are applied after connect and released at `down`; `dns-check` probes again; SSTP, dialled by the app, gets
//! its DNS through `dns-apply` and `dns-release`, owned by the SID that applied it (see `windows::dns`).
//!
//! Pre-logon (service version 3): with a [`PrelogonSource`] ([`Host::prelogon`]) the sign-in screen's credential
//! provider (SYSTEM) lists the admin-only pre-logon folder and runs one of its configs through the same `up`,
//! `respond` and `down` paths under the reserved owner [`PRELOGON_OWNER`]; at the Windows sign-in
//! ([`Service::hand_over_prelogon`]) the connection and its log become the signed-in user's, and that user's
//! `status` marks it (`"prelogon":"<name>"`). See `windows::prelogon`.

use crate::shared::framing::{self, Secrets};
use crate::shared::l10n::tr;
use crate::shared::mask::Masker;
use crate::shared::status_json::StatusLine;
use crate::shared::{cli, respond, validate};
use crate::windows::diagnostics::{self, PeerStatus, Snapshot};
use crate::windows::dns::{self, Connect, Lines, Manager, VpnDns};
use crate::windows::prelogon::{self, PRELOGON_OWNER, Phase, UpSecrets};
use macvpn_core::l10n::with_language;
use macvpn_core::liveness::{LIVENESS, Liveness};
use macvpn_core::mfa::AuthUIState;
use macvpn_core::models::VPNKind;
use macvpn_core::service_proto::{
    CLEAR_LOG, DNS_APPLY, DNS_CHECK, DNS_RELEASE, DnsApply, EngineFacts, EngineUpdate, LogSlice, PRELOGON_DOWN,
    PRELOGON_LIST, PRELOGON_RESPOND, PRELOGON_STATUS, PRELOGON_UP, Request, Response, SERVICE_VERSION, UPDATE_BUSY,
    WIREGUARD_CHECK, WIREGUARD_UPDATE,
};
use macvpn_core::status::DnsState;
use macvpn_core::traffic::{ByteCount, TRAFFIC};
use std::collections::{HashMap, HashSet};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex, PoisonError};
use zeroize::Zeroizing;

/// Connections one user may have at a time.
pub const MAX_PER_USER: usize = 8;
/// Connections the service runs at a time.
pub const MAX_TOTAL: usize = 32;
/// Logs one user keeps (running connections included; the oldest of a stopped one is deleted first).
pub const MAX_LOGS_PER_USER: usize = 32;
/// Logs the service keeps.
pub const MAX_LOGS_TOTAL: usize = 256;
/// The longest log slice one `log` request returns.
pub const LOG_SLICE_MAX: usize = 1024 * 1024;
/// The longest `auth-state` answer (`AuthUIState::parse` refuses anything longer).
const AUTH_STATE_MAX: usize = 8192;

// Every limit of the past logs leaves room for the running connections (which are never evicted).
const _: () = assert!(MAX_LOGS_PER_USER >= MAX_PER_USER && MAX_LOGS_TOTAL >= MAX_TOTAL);

/// Who sent the request: the SID from the client's token (string form) and the client process' session.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Caller {
    /// The SID of the client's token (string form).
    pub sid: String,
    /// The Windows session of the client process (`None`: unknown). The pre-logon handover targets it.
    pub session: Option<u32>,
}

/// One line sink of a connection's log; every line is masked by the sink.
pub trait LogSink: Send + Sync {
    fn line(&self, text: &str);
}

/// The connection logs (`C:\ProgramData\WinVPN\logs`).
pub trait LogStore: Send + Sync {
    /// Starts a new log for `id` (a new generation), masking with `masker`.
    fn open(&self, id: &str, masker: Masker) -> Box<dyn LogSink>;
    /// The bytes from `offset` (at most `max`) of the current log; `None`: no log.
    fn read(&self, id: &str, offset: u64, max: usize) -> Option<LogSlice>;
    /// "Clear Log…": empties the log of `id` (its rotated part too) in place, `note` as its first line, as a new
    /// generation; its sink keeps writing after the note. `false`: no log of `id` (nothing changed).
    fn clear(&self, _id: &str, _note: &str) -> bool {
        false
    }
    /// Deletes the log of `id` (the service no longer keeps it).
    fn remove(&self, id: &str);
}

/// What an engine gets for an `up`: the validated config and the secrets (both zeroed on drop by their owner).
pub struct UpRequest<'a> {
    /// The canonical (upper-case) UUID.
    pub id: &'a str,
    pub config: &'a [u8],
    pub secrets: &'a Secrets,
    pub debug: bool,
    /// The connection's log; an engine may keep it beyond `up` (OpenVPN logs while the connection runs).
    pub log: &'a Arc<dyn LogSink>,
}

/// A connection's state as `status` reports it. The engine passes checked values (`iface` letters, digits and
/// `-`, `ip` hex digits, `:` and `.`); the service checks them again and reports anything else as unknown.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct EngineState {
    pub state: &'static str,
    pub iface: String,
    pub ip: String,
    pub since: Option<u64>,
}

/// Why an engine update did not run (2b plan, "As built (fix4)").
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum UpdateRefusal {
    /// Not now: a connection of the engine is up, or another update runs (the localized reason; exit
    /// [`UPDATE_BUSY`]).
    Busy(String),
    /// The update failed; what was loaded before stays loaded (the localized reason).
    Failed(String),
}

/// One VPN engine of the service (OpenVPN, WireGuard).
pub trait Engine: Send + Sync {
    /// Blocks until the connection is up or has failed (the localized message; then nothing of it runs). A `down`
    /// of the same id may come while it blocks (the user cancels a connect): it must make this `up` return.
    fn up(&self, req: &UpRequest<'_>) -> Result<(), String>;
    /// `Ok` also when nothing of `id` runs; `Err`: it may still run.
    fn down(&self, id: &str) -> Result<(), String>;
    /// `None`: not running.
    fn state(&self, id: &str) -> Option<EngineState>;
    /// The MFA answer (`respond`'s body, already checked by `respond::parse`).
    fn respond(&self, _id: &str, _body: &[u8]) -> Result<(), String> {
        Err(tr("Not available on this system yet", &[]))
    }
    /// The bridge's `AuthUIState` JSON for the app.
    fn auth_state(&self, _id: &str) -> Option<Vec<u8>> {
        None
    }
    /// Whether a newer version of the engine than the loaded one is available (the service asks upstream itself).
    fn update_check(&self) -> Result<EngineUpdate, String> {
        Err(tr("Not available on this system yet", &[]))
    }
    /// Downloads, verifies and loads the newest version (only while none of the engine's connections is up).
    fn update(&self) -> Result<EngineUpdate, UpdateRefusal> {
        Err(UpdateRefusal::Failed(tr("Not available on this system yet", &[])))
    }
    /// Dead-tunnel detection: the running connection's liveness facts (`liveness <id>`). `None`: not running, or
    /// nothing to report.
    fn liveness(&self, _id: &str) -> Option<Liveness> {
        None
    }
    /// Live traffic: the running connection's byte counters of its engine run (`traffic <id>`; OpenVPN's
    /// `>BYTECOUNT`). `None`: not running, not connected yet, or an engine without them.
    fn traffic(&self, _id: &str) -> Option<ByteCount> {
        None
    }
    /// Debug mode, after a successful `up` (G-6): the adapter's name and its peers' status (WireGuard; `wg show`
    /// on macOS). `None`: the engine has none.
    fn peer_status(&self, _id: &str) -> Option<(String, Vec<PeerStatus>)> {
        None
    }
    /// The running connection's DNS as the engine knows it after connect (the DNS manager's input). `None`: not
    /// running, or an engine without DNS.
    fn dns_facts(&self, _id: &str) -> Option<VpnDns> {
        None
    }
}

/// The service's environment: the engines, the facts, the logs, and whether it may connect at all.
pub trait Host: Send + Sync {
    fn engine(&self, kind: VPNKind) -> Option<&dyn Engine>;
    fn facts(&self) -> EngineFacts;
    fn logs(&self) -> &dyn LogStore;
    /// Degraded (the data directory is unsafe): the localized reason; `up` is refused with it.
    fn problem(&self) -> Option<String>;
    /// Debug mode (G-6): the system's routes, DNS and interfaces and `server`'s addresses, read-only. `None`: the
    /// host cannot read them (the default).
    fn snapshot(&self, _server: Option<&str>) -> Option<Snapshot> {
        None
    }
    /// The local date and time as the logs write it (`YYYY-MM-DD HH:MM:SS`; the "Log cleared at" note). Default:
    /// the UTC time of [`Self::now`] (the real host reads the local time).
    fn local_timestamp(&self) -> String {
        let iso = macvpn_core::date::Date::from_time_interval_since_1970(self.now() as f64).iso8601();
        iso.trim_end_matches('Z').replacen('T', " ", 1)
    }
    /// The DNS manager (the connections' DNS modes as NRPT rules). `None` (the default): the service leaves DNS to
    /// the engines, and the DNS requests change nothing.
    fn dns(&self) -> Option<&Manager> {
        None
    }
    /// Unix seconds (the peer status' "latest handshake … ago", the DNS probe's time).
    fn now(&self) -> u64 {
        std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).map_or(0, |d| d.as_secs())
    }
    /// The pre-logon folder (plan R2). `None` (the default): every pre-logon request gets the usage error.
    fn prelogon(&self) -> Option<&dyn PrelogonSource> {
        None
    }
}

/// The pre-logon folder and the rule for who may use it (spec 3.2).
pub trait PrelogonSource: Send + Sync {
    /// Whether `caller` is the sign-in screen's credential provider (production: SYSTEM, `S-1-5-18`).
    fn is_prelogon_caller(&self, caller: &Caller) -> bool;
    /// The folder's configs now (scanned, trust-checked and prepared), in the request's language.
    fn list(&self) -> prelogon::PrelogonList;
    /// One `service.log` line.
    fn log(&self, line: &str);
    /// Whether user `sid` still has a Windows session. A handed-over pre-logon connection whose user has none is
    /// stale: the sign-in screen sees it and may take it down. `true` when the sessions cannot be read.
    fn has_session(&self, sid: &str) -> bool;
}

/// The pre-logon connection (plan R3, R13): at most one.
struct PrelogonRecord {
    /// The connection id ([`prelogon::connection_id`]).
    id: String,
    file_id: String,
    /// The name `status` marks it with.
    name: String,
    /// The sign-in screen's session: the handover goes to the user who signs in there.
    session: u32,
    /// [`PRELOGON_OWNER`] until the handover, then the user's SID.
    owner: String,
    /// Which `prelogon-up` made it (only that one's `up` may change its attempt).
    seq: u64,
    attempt: Attempt,
}

/// Where the record's `prelogon-up` is.
#[derive(Debug, Clone, PartialEq, Eq)]
enum Attempt {
    /// Its `up` runs. `cancelled`: a `prelogon-down` came meanwhile; the attempt ends with nothing running.
    Connecting { cancelled: bool },
    /// Its `up` succeeded: the connection runs while `owned` has it.
    Up,
    /// Its `up` failed (the reason; nothing of it runs). Kept until the next `prelogon-up` or `prelogon-down`.
    Failed(String),
}

struct Owned {
    sid: String,
    kind: VPNKind,
    /// Which `up` recorded it (an `up` that returns finds out whether a `down` took it meanwhile).
    epoch: u64,
}

struct LogOwner {
    sid: String,
    /// The `up` that started the log (older logs are deleted first).
    seq: u64,
}

/// The request handling of the WinVPN Service over a [`Host`].
pub struct Service<H: Host> {
    host: H,
    /// The sign-in screen's connection (plan R3). Lock order: `prelogon`, `owned`, `busy`, `log_owner`.
    prelogon: Mutex<Option<PrelogonRecord>>,
    /// The connections: running, connecting, or whose `down` failed. Lock order: `prelogon`, `owned`, `busy`,
    /// `log_owner`.
    owned: Mutex<HashMap<String, Owned>>,
    /// The IDs whose `up` is in progress, and whose it is.
    busy: Mutex<HashMap<String, String>>,
    /// The last owner of each log (logs stay readable by their owner after `down`).
    log_owner: Mutex<HashMap<String, LogOwner>>,
    seq: AtomicU64,
}

fn lock<T>(m: &Mutex<T>) -> std::sync::MutexGuard<'_, T> {
    m.lock().unwrap_or_else(PoisonError::into_inner)
}

fn invalid_id() -> Response {
    Response::fail(1, &tr("Invalid ID", &[]))
}

fn usage() -> Response {
    Response::fail(
        2,
        &tr(
            "Usage: up|down <openvpn|wireguard> <id> [--debug] [--accept-risky a,b] [--lang en|hu] | respond openvpn <id> | status | version | engine | auth-state <id> | log <id> <offset> | clear-log <id> | liveness <id> | traffic <id> | prelogon-list | prelogon-up <file-id> | prelogon-status | prelogon-respond | prelogon-down",
            &[],
        ),
    )
}

/// A WireGuard connection is up (any user's): wireguard-nt cannot be replaced while its driver is in use.
pub fn wireguard_busy() -> String {
    tr(
        "wireguard-nt can be updated only while no WireGuard connection is up on this computer. Disconnect WireGuard, then try again.",
        &[],
    )
}

fn not_available() -> Response {
    Response::fail(1, &tr("Not available on this system yet", &[]))
}

/// What `status` reports of a connection: the engine's `connected` / `connecting`; `connecting` while its `up`
/// runs; otherwise `failed`.
fn run_state(st: Option<&EngineState>, up_running: bool) -> &'static str {
    match st.map(|s| s.state) {
        Some(s @ ("connected" | "connecting")) => s,
        None if up_running => "connecting",
        _ => "failed",
    }
}

/// A DNS request's answer: the state (or exit 1 with no output); on stderr the log lines of a connection whose log
/// the service does not keep (SSTP: the app writes them into its own log).
fn dns_answer(state: Option<DnsState>, lines: &Lines) -> Response {
    let stderr = lines.text().into_bytes();
    match state {
        Some(st) => Response { code: 0, stdout: format!("{}\n", st.raw()).into_bytes(), stderr },
        None => Response { code: 1, stdout: Vec::new(), stderr },
    }
}

/// The kind of a request (`openvpn|wireguard|strongswan|sstp`), or the usage error.
fn kind_of(raw: &str) -> Result<VPNKind, Response> {
    VPNKind::from_raw_value(raw).filter(|_| cli::is_kind(raw)).ok_or_else(usage)
}

fn is_iface(s: &str) -> bool {
    s.len() <= 64 && s.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-')
}

fn is_ip(s: &str) -> bool {
    s.len() <= 64 && s.bytes().all(|b| b.is_ascii_hexdigit() || b == b':' || b == b'.')
}

impl<H: Host> Service<H> {
    pub fn new(host: H) -> Service<H> {
        Service {
            host,
            prelogon: Mutex::default(),
            owned: Mutex::default(),
            busy: Mutex::default(),
            log_owner: Mutex::default(),
            seq: AtomicU64::new(1),
        }
    }

    pub fn host(&self) -> &H {
        &self.host
    }

    /// One request, answered in the language it asks for (`--lang hu`), on this thread only.
    pub fn handle(&self, caller: &Caller, req: &Request) -> Response {
        let args = cli::Args::parse(&req.args);
        with_language(args.language(), || self.dispatch(caller, &args, &req.body))
    }

    fn dispatch(&self, caller: &Caller, a: &cli::Args, body: &[u8]) -> Response {
        // The service has no dry run: a request that asks for one must not connect anything.
        if a.dry_run {
            return usage();
        }
        match a.cmd.as_str() {
            "version" => Response::ok(format!("{SERVICE_VERSION}\n")),
            "engine" => {
                let mut facts = self.host.facts();
                if let Some(p) = self.host.problem() {
                    facts.problem = Some(p);
                }
                Response::ok(facts.to_json())
            }
            "status" => Response::ok(self.status(caller)),
            "up" => self.up(caller, a, body),
            "down" => self.down(caller, a),
            "respond" => self.respond(caller, a, body),
            // `auth-state <id>` and `log <id> <offset>`: the id is the CLI's second positional ("kind").
            "auth-state" => self.auth_state(caller, &a.kind),
            "log" => self.log(caller, &a.kind, &a.id),
            CLEAR_LOG => self.clear_log(caller, &a.kind),
            LIVENESS => self.liveness(caller, &a.kind),
            // `dns-check <id>`, `dns-apply <id>`, `dns-release <id>`: the id is the CLI's second positional.
            DNS_CHECK => self.dns_check(caller, &a.kind),
            DNS_APPLY => self.dns_apply(caller, &a.kind, body),
            DNS_RELEASE => self.dns_release(caller, &a.kind),
            TRAFFIC => self.traffic(caller, &a.kind),
            // Engine updates: nothing of the request but the command is used (the service decides what to fetch).
            WIREGUARD_CHECK if a.kind.is_empty() => self.wireguard_check(),
            WIREGUARD_UPDATE if a.kind.is_empty() => self.wireguard_update(),
            PRELOGON_LIST | PRELOGON_UP | PRELOGON_STATUS | PRELOGON_RESPOND | PRELOGON_DOWN => {
                self.prelogon_request(caller, a, body)
            }
            _ => usage(),
        }
    }

    /// The canonical ID and kind if `raw` is a UUID of a connection `caller` owns.
    fn owned_kind(&self, caller: &Caller, raw: &str) -> Option<(String, VPNKind)> {
        if !cli::is_uuid(raw) {
            return None;
        }
        let id = raw.to_ascii_uppercase();
        let kind = lock(&self.owned).get(&id).filter(|o| o.sid == caller.sid).map(|o| o.kind)?;
        Some((id, kind))
    }

    /// `liveness <id>`: the caller's own running connection's liveness facts (dead-tunnel detection); only times
    /// and counters. Another user's or an unknown ID: "Invalid ID"; nothing to report: exit 1 with no output.
    fn liveness(&self, caller: &Caller, raw: &str) -> Response {
        let Some((id, kind)) = self.owned_kind(caller, raw) else { return invalid_id() };
        // The engine is asked without the service's locks held.
        match self.host.engine(kind).and_then(|e| e.liveness(&id)) {
            Some(l) => Response::ok(l.encode()),
            None => Response { code: 1, stdout: Vec::new(), stderr: Vec::new() },
        }
    }

    /// `traffic <id>`: the caller's own running connection's byte counters (live traffic); only numbers. Another
    /// user's or an unknown ID: "Invalid ID"; nothing to report: exit 1 with no output.
    fn traffic(&self, caller: &Caller, raw: &str) -> Response {
        let Some((id, kind)) = self.owned_kind(caller, raw) else { return invalid_id() };
        // The engine is asked without the service's locks held.
        match self.host.engine(kind).and_then(|e| e.traffic(&id)) {
            Some(b) => Response::ok(b.encode()),
            None => Response { code: 1, stdout: Vec::new(), stderr: Vec::new() },
        }
    }

    fn status(&self, caller: &Caller) -> String {
        // An SSTP connection's DNS ends with its RAS adapter, also when the app did not see it go; a release that
        // failed is tried again (the status poll).
        if let Some(m) = self.host.dns() {
            m.release_gone(&caller.sid, self.host.now(), &Lines::default());
            m.retry(&Lines::default());
        }
        // Before the `owned` lock (lock order).
        let mark = self.prelogon_mark(&caller.sid);
        let mut mine: Vec<(String, VPNKind)> =
            lock(&self.owned).iter().filter(|(_, o)| o.sid == caller.sid).map(|(id, o)| (id.clone(), o.kind)).collect();
        mine.sort_by(|a, b| a.0.cmp(&b.0));
        let connecting: HashSet<String> = lock(&self.busy).keys().cloned().collect();
        // The engines are asked without the service's locks held.
        let lines: Vec<StatusLine> = mine
            .into_iter()
            .map(|(id, kind)| {
                let st = self.host.engine(kind).and_then(|e| e.state(&id));
                let state = run_state(st.as_ref(), connecting.contains(&id));
                if state == "failed" {
                    // Ended on its own (the server ended it, a crash): its DNS must not outlive it.
                    self.release_dns(&id);
                }
                let iface = st.as_ref().map(|s| s.iface.clone()).filter(|v| is_iface(v)).unwrap_or_default();
                let ip = st.as_ref().map(|s| s.ip.clone()).filter(|v| is_ip(v)).unwrap_or_default();
                let dns = (state == "connected").then(|| self.host.dns().and_then(|m| m.state(&id))).flatten();
                StatusLine {
                    kind: kind.raw_value().to_string(),
                    state,
                    iface,
                    ip,
                    since: st.and_then(|s| s.since).map(|n| n.to_string()),
                    dns: dns.map(DnsState::raw),
                    id,
                }
            })
            .collect();
        prelogon::render_status(&lines, mark.as_ref().map(|(id, name)| (id.as_str(), name.as_str())))
    }

    fn up(&self, caller: &Caller, a: &cli::Args, body: &[u8]) -> Response {
        if let Some(problem) = self.host.problem() {
            return Response::fail(1, &problem);
        }
        let kind = match kind_of(&a.kind) {
            Ok(k) => k,
            Err(r) => return r,
        };
        let Some(engine) = self.host.engine(kind) else { return not_available() };
        if !cli::is_uuid(&a.id) {
            return invalid_id();
        }
        if !a.accept_risky_valid() {
            return Response::fail(2, &tr("Invalid --accept-risky value", &[]));
        }
        let id = a.id.to_ascii_uppercase();
        // An ID whose DNS another SID applied (`dns-apply`) is never taken over.
        if self.host.dns().and_then(|m| m.owner(&id)).flatten().is_some() {
            return invalid_id();
        }
        let (config, secrets) = match framing::parse_framed(body, true) {
            Ok(x) => x,
            Err(e) => return Response::fail(1, &e.message()),
        };
        // The framing checked UTF-8; anything else is refused, never validated as empty.
        let Ok(text) = std::str::from_utf8(&config) else {
            return Response::fail(1, &framing::FrameError::Invalid.message());
        };
        let Some(issues) = validate::issues(kind, text, &validate::risky_set(&a.accept_risky)) else {
            return not_available();
        };
        if !issues.is_empty() {
            return Response::fail(1, &format!("{}\n{}", tr("Invalid config:", &[]), issues.join("\n")));
        }
        let epoch = self.seq.fetch_add(1, Ordering::SeqCst);
        let previous = {
            let mut owned = lock(&self.owned);
            let mut busy = lock(&self.busy);
            if let Some(sid) = busy.get(&id) {
                return if *sid == caller.sid {
                    Response::fail(1, &tr("Another operation on this connection is in progress", &[]))
                } else {
                    invalid_id()
                };
            }
            let previous = match owned.get(&id) {
                Some(o) if o.sid != caller.sid => return invalid_id(),
                Some(o) => Some(o.kind),
                None => {
                    let mine = owned.values().filter(|o| o.sid == caller.sid).count();
                    if mine >= MAX_PER_USER || owned.len() >= MAX_TOTAL {
                        return Response::fail(1, &tr("Too many connections", &[]));
                    }
                    None
                }
            };
            busy.insert(id.clone(), caller.sid.clone());
            owned.insert(id.clone(), Owned { sid: caller.sid.clone(), kind, epoch });
            drop(busy);
            self.record_log_owner(&owned, &id, &caller.sid, epoch);
            previous
        };
        let response = self.up_owned(caller, &id, kind, epoch, previous, engine, a.debug, &config, &secrets);
        lock(&self.busy).remove(&id);
        response
    }

    /// The part of `up` while `id` is marked busy (no other `up` of it runs).
    #[allow(clippy::too_many_arguments)]
    fn up_owned(
        &self,
        caller: &Caller,
        id: &str,
        kind: VPNKind,
        epoch: u64,
        previous: Option<VPNKind>,
        engine: &dyn Engine,
        debug: bool,
        config: &[u8],
        secrets: &Secrets,
    ) -> Response {
        // A connection of this id still recorded is closed first (by the engine that brought it up), so it is never
        // orphaned; if that fails it stays recorded as it was.
        if let Some(prev) = previous {
            let closed = self.host.engine(prev).is_some_and(|e| e.down(id).is_ok());
            if !closed {
                if let Some(o) = lock(&self.owned).get_mut(id).filter(|o| o.epoch == epoch) {
                    o.kind = prev;
                }
                return Response::fail(1, &tr("Cannot close the previous connection", &[]));
            }
            self.release_dns(id);
        }
        let sink: Arc<dyn LogSink> = Arc::from(self.host.logs().open(id, secrets.masker()));
        // Debug mode: the diagnostics before and after, as macOS' `snapshot` (G-6); never without `--debug`.
        let server = if debug { diagnostics::server_of(kind, config) } else { None };
        if debug {
            self.write_snapshot(&*sink, &tr("before", &[]), server.as_deref());
        }
        let result = engine.up(&UpRequest { id, config, secrets, debug, log: &sink });
        if result.is_ok() && self.is_current(id, epoch) {
            self.dns_after_connect(id, kind, engine, config, secrets, &sink);
        }
        if debug && result.is_ok() {
            if let Some((adapter, peers)) = engine.peer_status(id) {
                for line in diagnostics::peer_lines(&adapter, &peers, self.host.now()) {
                    sink.line(&line);
                }
            }
            self.write_snapshot(&*sink, &tr("after", &[]), server.as_deref());
        }
        let mut owned = lock(&self.owned);
        let ours = owned.get(id).is_some_and(|o| o.epoch == epoch);
        match result {
            Ok(()) if ours => Response::ok(Vec::new()),
            Ok(()) => {
                // A `down` (or the owner's logoff) took it while it was connecting: it must not run unowned.
                drop(owned);
                self.release_dns(id);
                if let Err(m) = engine.down(id) {
                    lock(&self.owned).entry(id.to_string()).or_insert(Owned { sid: caller.sid.clone(), kind, epoch });
                    return Response::fail(1, &m);
                }
                Response::fail(1, &tr("The connection was taken down while connecting", &[]))
            }
            Err(message) => {
                if ours {
                    owned.remove(id);
                }
                Response::fail(1, &message)
            }
        }
    }

    /// `up`'s epoch still owns `id` (no `down` took it meanwhile).
    fn is_current(&self, id: &str, epoch: u64) -> bool {
        lock(&self.owned).get(id).is_some_and(|o| o.epoch == epoch)
    }

    /// After connect (OpenVPN, WireGuard): the connection's DNS request applied by the DNS manager, logged into its
    /// log. Never fails `up`: a broken VPN DNS only changes the layout.
    fn dns_after_connect(
        &self,
        id: &str,
        kind: VPNKind,
        engine: &dyn Engine,
        config: &[u8],
        secrets: &Secrets,
        sink: &Arc<dyn LogSink>,
    ) {
        let Some(m) = self.host.dns() else { return };
        if !matches!(kind, VPNKind::Openvpn | VPNKind::Wireguard) {
            return;
        }
        let vpn = engine.dns_facts(id).unwrap_or_default();
        let tunnel = dns::tunnel_of(kind, std::str::from_utf8(config).unwrap_or_default(), vpn.pushed_full_tunnel);
        let c = Connect {
            id,
            request: &secrets.dns,
            vpn,
            tunnel,
            owner: None,
            log: Some(sink.clone()),
            admit: &|| true,
            language: None,
        };
        m.after_connect(c, self.host.now(), &Lines::default());
    }

    /// The DNS rules of `id`, a connection of the service's engines, go (it is down, replaced or ended).
    fn release_dns(&self, id: &str) {
        if let Some(m) = self.host.dns() {
            m.release(id, None, &Lines::default());
        }
    }

    /// The canonical ID if `raw` is a UUID whose DNS `caller` may check or release, with what holds it: a
    /// connection of theirs (`Ok(kind)`), or one whose DNS they applied (`Err(())`, `dns-apply`). Anyone else's
    /// answers as an unknown ID.
    fn own_dns(&self, caller: &Caller, raw: &str) -> Option<(String, Result<VPNKind, ()>)> {
        if !cli::is_uuid(raw) {
            return None;
        }
        let id = raw.to_ascii_uppercase();
        let owned = lock(&self.owned).get(&id).map(|o| (o.sid == caller.sid, o.kind));
        match owned {
            Some((true, kind)) => Some((id, Ok(kind))),
            Some((false, _)) => None,
            None => {
                let applied = self.host.dns().and_then(|m| m.owner(&id)).flatten().is_some_and(|o| o == caller.sid);
                applied.then_some((id, Err(())))
            }
        }
    }

    /// `dns-check <id>`: the probe again (`dns::Manager::check`). A connection of the engines that no longer runs
    /// has its DNS released instead (no state).
    fn dns_check(&self, caller: &Caller, raw: &str) -> Response {
        let Some((id, holder)) = self.own_dns(caller, raw) else { return invalid_id() };
        let Some(m) = self.host.dns() else { return dns_answer(None, &Lines::default()) };
        let lines = Lines::default();
        if let Ok(kind) = holder {
            let st = self.host.engine(kind).and_then(|e| e.state(&id));
            if run_state(st.as_ref(), lock(&self.busy).contains_key(&id)) == "failed" {
                self.release_dns(&id);
                return dns_answer(None, &lines);
            }
        }
        dns_answer(m.check(&id, self.host.now(), &lines), &lines)
    }

    /// `dns-apply <id>` (SSTP, dialled by the app): the request in the body applied to the named RAS adapter. The
    /// ID must not be a connection of the service's engines (checked again under the DNS manager's lock, right
    /// before the session is recorded), nor a DNS session another SID applied; the caller's sessions count against
    /// the connection limits.
    ///
    /// Residual risk: the adapter must be a RAS (PPP) adapter that is up, but Windows names no per-user owner for a
    /// RAS adapter the service could check, so a user could name another user's RAS adapter. Its effect is limited
    /// to rules under the caller's own ID (released at the caller's logoff, or when that adapter goes) and to
    /// clearing that adapter's own DNS in the Split and Fallback layouts.
    fn dns_apply(&self, caller: &Caller, raw: &str, body: &[u8]) -> Response {
        let Some(m) = self.host.dns() else { return not_available() };
        if !cli::is_uuid(raw) {
            return invalid_id();
        }
        let id = raw.to_ascii_uppercase();
        let mine = match m.owner(&id) {
            Some(Some(o)) if o == caller.sid => true,
            Some(_) => return invalid_id(),
            None => false,
        };
        if lock(&self.owned).contains_key(&id) {
            return invalid_id();
        }
        let (of_caller, all) = m.counts(&caller.sid);
        if !mine && (of_caller >= MAX_PER_USER || all >= MAX_TOTAL) {
            return Response::fail(1, &tr("Too many connections", &[]));
        }
        let Some(apply) = DnsApply::parse(body).filter(|a| m.is_ras_adapter(a.luid)) else {
            return Response::fail(1, &framing::FrameError::Invalid.message());
        };
        let vpn = VpnDns { pushed: None, pushed_full_tunnel: false, luid: Some(apply.luid), run: None };
        let c = Connect {
            id: &id,
            request: &apply.request,
            vpn,
            tunnel: apply.tunnel,
            owner: Some(&caller.sid),
            log: None,
            admit: &|| !lock(&self.owned).contains_key(&id),
            language: None,
        };
        let lines = Lines::default();
        match m.after_connect(c, self.host.now(), &lines) {
            Some(state) => dns_answer(Some(state), &lines),
            None => invalid_id(),
        }
    }

    /// `dns-release <id>`: the connection's DNS rules go (SSTP after its hang-up). Exit 0 also when it had none.
    fn dns_release(&self, caller: &Caller, raw: &str) -> Response {
        let Some((id, holder)) = self.own_dns(caller, raw) else { return invalid_id() };
        let lines = Lines::default();
        if let Some(m) = self.host.dns() {
            m.release(&id, holder.err().map(|()| caller.sid.as_str()), &lines);
        }
        Response { code: 0, stdout: Vec::new(), stderr: lines.text().into_bytes() }
    }

    /// Service start: the DNS rules of connections that no longer run (a crash, a reboot) go. How many went.
    pub fn reconcile_dns(&self) -> Result<usize, String> {
        let Some(m) = self.host.dns() else { return Ok(0) };
        let running: HashSet<String> = lock(&self.owned).keys().cloned().collect();
        m.reconcile(&|id| running.contains(id), &Lines::default())
    }

    /// The diagnostics block (debug mode only: the caller checks).
    fn write_snapshot(&self, sink: &dyn LogSink, label: &str, server: Option<&str>) {
        if let Some(snapshot) = self.host.snapshot(server) {
            for line in diagnostics::snapshot_lines(label, &snapshot) {
                sink.line(&line);
            }
        }
    }

    /// Records `sid` as the owner of `id`'s log and deletes the oldest logs over the limits (never one of a
    /// connection in `owned`).
    fn record_log_owner(&self, owned: &HashMap<String, Owned>, id: &str, sid: &str, seq: u64) {
        let mut logs = lock(&self.log_owner);
        logs.insert(id.to_string(), LogOwner { sid: sid.to_string(), seq });
        loop {
            let mine = logs.values().filter(|l| l.sid == sid).count();
            let only_mine = mine > MAX_LOGS_PER_USER;
            if !only_mine && logs.len() <= MAX_LOGS_TOTAL {
                return;
            }
            let victim = logs
                .iter()
                .filter(|(i, l)| !owned.contains_key(*i) && (!only_mine || l.sid == sid))
                .min_by_key(|(_, l)| l.seq)
                .map(|(i, _)| i.clone());
            let Some(victim) = victim else { return };
            logs.remove(&victim);
            self.host.logs().remove(&victim);
        }
    }

    fn down(&self, caller: &Caller, a: &cli::Args) -> Response {
        // The kind is checked for its form only: the engine that brought the connection up takes it down.
        if let Err(r) = kind_of(&a.kind) {
            return r;
        }
        let Some((id, kind)) = self.owned_kind(caller, &a.id) else { return invalid_id() };
        let Some(engine) = self.host.engine(kind) else { return not_available() };
        match engine.down(&id) {
            Ok(()) => {
                self.forget(&id, &caller.sid);
                self.release_dns(&id);
                Response::ok(Vec::new())
            }
            Err(m) => Response::fail(1, &m),
        }
    }

    /// `id` no longer runs: it is no longer `sid`'s connection (its log stays).
    fn forget(&self, id: &str, sid: &str) {
        let mut owned = lock(&self.owned);
        if owned.get(id).is_some_and(|o| o.sid == sid) {
            owned.remove(id);
        }
    }

    fn respond(&self, caller: &Caller, a: &cli::Args, body: &[u8]) -> Response {
        if a.kind != "openvpn" {
            return usage();
        }
        let Some((id, VPNKind::Openvpn)) = self.owned_kind(caller, &a.id) else { return invalid_id() };
        if let Err(key) = respond::parse(body) {
            return Response::fail(1, &respond::message(key));
        }
        match self.host.engine(VPNKind::Openvpn).map(|e| e.respond(&id, body)) {
            Some(Ok(())) => Response::ok(Vec::new()),
            Some(Err(m)) => Response::fail(1, &m),
            None => not_available(),
        }
    }

    fn auth_state(&self, caller: &Caller, raw: &str) -> Response {
        let Some((id, kind)) = self.owned_kind(caller, raw) else { return invalid_id() };
        let state = self.host.engine(kind).and_then(|e| e.auth_state(&id)).filter(|s| s.len() <= AUTH_STATE_MAX);
        Response::ok(state.unwrap_or_default())
    }

    /// The canonical ID if `raw` is a UUID whose log `caller` may read: the connection is theirs now, or its log is
    /// (after `down`). Anyone else's log answers as an unknown ID.
    fn own_log(&self, caller: &Caller, raw: &str) -> Option<String> {
        if !cli::is_uuid(raw) {
            return None;
        }
        let id = raw.to_ascii_uppercase();
        let now = lock(&self.owned).get(&id).is_some_and(|o| o.sid == caller.sid);
        let past = lock(&self.log_owner).get(&id).is_some_and(|l| l.sid == caller.sid);
        (now || past).then_some(id)
    }

    /// `clear-log <id>`: the owner's "Clear Log…" (the note in the request's language, the service's local time).
    /// Never the usage error (exit 2): the app reads that as a service too old to know the request.
    fn clear_log(&self, caller: &Caller, raw: &str) -> Response {
        let Some(id) = self.own_log(caller, raw) else { return invalid_id() };
        let note = macvpn_core::log::cleared_note(&self.host.local_timestamp());
        self.host.logs().clear(&id, &note);
        Response::ok(Vec::new())
    }

    fn log(&self, caller: &Caller, raw: &str, offset: &str) -> Response {
        let Some(id) = self.own_log(caller, raw) else { return invalid_id() };
        let Some(offset) = offset.parse::<u64>().ok().filter(|_| offset.bytes().all(|b| b.is_ascii_digit())) else {
            return usage();
        };
        match self.host.logs().read(&id, offset, LOG_SLICE_MAX) {
            Some(slice) => Response::ok(slice.encode()),
            None => Response::ok(LogSlice { generation: 0, size: 0, start: 0, data: Vec::new() }.encode()),
        }
    }

    fn wireguard_check(&self) -> Response {
        match self.host.engine(VPNKind::Wireguard).map(|e| e.update_check()) {
            Some(Ok(u)) => Response::ok(u.to_json()),
            Some(Err(m)) => Response::fail(1, &m),
            None => not_available(),
        }
    }

    /// Refused while any WireGuard connection is recorded (up, connecting, or one whose `down` failed): the engine
    /// checks again under its own lock (an `up` may start meanwhile).
    fn wireguard_update(&self) -> Response {
        if let Some(problem) = self.host.problem() {
            return Response::fail(1, &problem);
        }
        let Some(engine) = self.host.engine(VPNKind::Wireguard) else { return not_available() };
        if lock(&self.owned).values().any(|o| o.kind == VPNKind::Wireguard) {
            return Response::fail(UPDATE_BUSY, &wireguard_busy());
        }
        match engine.update() {
            Ok(u) => Response::ok(u.to_json()),
            Err(UpdateRefusal::Busy(m)) => Response::fail(UPDATE_BUSY, &m),
            Err(UpdateRefusal::Failed(m)) => Response::fail(1, &m),
        }
    }

    /// The user's session ended (logoff, decision 2): every connection of `sid` goes down (one whose `down`
    /// fails stays owned).
    pub fn drop_user(&self, sid: &str) {
        let ids: Vec<(String, VPNKind)> =
            lock(&self.owned).iter().filter(|(_, o)| o.sid == sid).map(|(id, o)| (id.clone(), o.kind)).collect();
        for (id, kind) in ids {
            if self.host.engine(kind).is_some_and(|e| e.down(&id).is_ok()) {
                self.forget(&id, sid);
                self.release_dns(&id);
            }
        }
        if let Some(m) = self.host.dns() {
            m.release_owned_by(sid, &Lines::default());
        }
    }

    /// The service stops: every connection goes down, and every DNS rule of the service goes.
    pub fn shutdown(&self) {
        for sid in self.owners() {
            self.drop_user(&sid);
        }
        self.drop_user(PRELOGON_OWNER);
        if let Some(m) = self.host.dns() {
            m.release_all(&Lines::default());
        }
    }

    /// The SIDs that own a connection (the host's logoff check); the sign-in screen's [`PRELOGON_OWNER`] is none.
    pub fn owners(&self) -> HashSet<String> {
        lock(&self.owned).values().map(|o| o.sid.clone()).filter(|s| s != PRELOGON_OWNER).collect()
    }
}

/// The pre-logon requests (spec 3.2; plan R1–R3, R8).
impl<H: Host> Service<H> {
    fn prelogon_owner() -> Caller {
        Caller { sid: PRELOGON_OWNER.to_string(), session: None }
    }

    fn request(cmd: &str, id: &str) -> cli::Args {
        cli::Args { cmd: cmd.to_string(), kind: "openvpn".to_string(), id: id.to_string(), ..cli::Args::default() }
    }

    fn prelogon_request(&self, caller: &Caller, a: &cli::Args, body: &[u8]) -> Response {
        let Some(source) = self.host.prelogon().filter(|s| s.is_prelogon_caller(caller)) else { return usage() };
        let plain = a.kind.is_empty() && a.id.is_empty() && !a.debug && !a.accept_risky_set;
        let up = !a.kind.is_empty() && a.id.is_empty() && !a.debug && !a.accept_risky_set;
        match a.cmd.as_str() {
            PRELOGON_LIST if plain => self.prelogon_list(source),
            PRELOGON_UP if up => self.prelogon_up(source, caller, &a.kind, body),
            PRELOGON_STATUS if plain => {
                Response::ok(self.prelogon_phase(source).map_or(Phase::Idle, |(_, p)| p).line())
            }
            PRELOGON_RESPOND if plain => self.prelogon_respond(body),
            PRELOGON_DOWN if plain => self.prelogon_down(source),
            _ => usage(),
        }
    }

    fn prelogon_list(&self, source: &dyn PrelogonSource) -> Response {
        let mut list = source.list();
        for line in &list.skipped {
            source.log(&format!("pre-logon: {line}"));
        }
        if let Some(problem) = self.host.problem() {
            list.folder_problem = Some(problem);
            list.configs.clear();
        }
        let active = self.prelogon_phase(source);
        Response::ok(prelogon::render_list(&list, active.as_ref().map(|(f, p)| (f.as_str(), p))))
    }

    fn prelogon_up(&self, source: &dyn PrelogonSource, caller: &Caller, file_id: &str, body: &[u8]) -> Response {
        let Some(secrets) = UpSecrets::parse(body) else { return Response::fail(2, &tr("Invalid input", &[])) };
        // The handover needs the sign-in screen's session: without it any session's logon would take the tunnel.
        let Some(session) = caller.session else {
            return Response::fail(1, &tr("The sign-in screen's session cannot be read", &[]));
        };
        if let Some(problem) = self.host.problem() {
            return Response::fail(1, &problem);
        }
        let list = source.list();
        if let Some(problem) = list.folder_problem {
            return Response::fail(1, &problem);
        }
        let Some(config) = list.find(file_id) else {
            return Response::fail(1, &tr("This pre-logon config is no longer available", &[]));
        };
        let frame = match prelogon::up_frame(config, &secrets) {
            Ok(f) => f,
            Err(m) => return Response::fail(1, &m),
        };
        let id = prelogon::connection_id(file_id);
        let seq = self.seq.fetch_add(1, Ordering::SeqCst);
        {
            // The slot is taken under the record's lock: a racing `prelogon-up` sees it, a `prelogon-down` cancels it.
            let mut record = lock(&self.prelogon);
            if record.as_ref().is_some_and(|r| self.prelogon_blocks(r)) || self.is_recorded(&id) {
                return Response::fail(1, &tr("A pre-logon connection is already running", &[]));
            }
            *record = Some(PrelogonRecord {
                id: id.clone(),
                file_id: file_id.to_string(),
                name: config.name.clone(),
                session,
                owner: PRELOGON_OWNER.to_string(),
                seq,
                attempt: Attempt::Connecting { cancelled: false },
            });
        }
        source.log(&format!("pre-logon: {} up", config.name));
        let response = self.up(&Self::prelogon_owner(), &Self::request("up", &id), &frame);
        let cancelled = {
            let mut record = lock(&self.prelogon);
            let Some(r) = record.as_mut().filter(|r| r.seq == seq) else { return response };
            let cancelled = r.attempt == Attempt::Connecting { cancelled: true };
            if response.code != 0 {
                let reason = String::from_utf8_lossy(&response.stderr).trim().to_string();
                // Cancelled and nothing runs: the attempt is over. Otherwise its failure is shown (a connection
                // whose `down` failed stays recorded, and so visible to `prelogon-down`).
                if cancelled && !lock(&self.owned).contains_key(&id) {
                    *record = None;
                } else {
                    r.attempt = Attempt::Failed(reason);
                }
            } else if !cancelled {
                r.attempt = Attempt::Up;
            }
            cancelled
        };
        if response.code != 0 {
            source.log(&format!("pre-logon: {} failed", config.name));
            return response;
        }
        if cancelled {
            // A `prelogon-down` came before the connection was recorded: it must not run on. The record stays
            // "cancelled" meanwhile, so no logon takes it over.
            source.log(&format!("pre-logon: {} cancelled", config.name));
            return self.cancel_up(&id, seq);
        }
        response
    }

    /// The cancelled attempt `seq` connected anyway: its connection goes down and its record goes. If the `down`
    /// fails, the connection stays the sign-in screen's (a later `prelogon-down` tries again).
    fn cancel_up(&self, id: &str, seq: u64) -> Response {
        let down = if lock(&self.owned).contains_key(id) {
            self.down(&Self::prelogon_owner(), &Self::request("down", id))
        } else {
            Response::ok(Vec::new())
        };
        let mut record = lock(&self.prelogon);
        if let Some(r) = record.as_mut().filter(|r| r.seq == seq) {
            if down.code == 0 {
                *record = None;
            } else {
                r.attempt = Attempt::Up;
            }
        }
        if down.code != 0 {
            return down;
        }
        Response::fail(1, &tr("The connection was taken down while connecting", &[]))
    }

    /// `id` is recorded (running, connecting, or its `down` failed) or its `up` runs.
    fn is_recorded(&self, id: &str) -> bool {
        lock(&self.owned).contains_key(id) || lock(&self.busy).contains_key(id)
    }

    /// Whether `r` keeps a new `prelogon-up` out: its attempt runs, or its connection is still recorded (the sign-in
    /// screen's, a handed-over one, or a stale one). Only a failed attempt with nothing left does not.
    fn prelogon_blocks(&self, r: &PrelogonRecord) -> bool {
        matches!(r.attempt, Attempt::Connecting { .. }) || self.is_recorded(&r.id)
    }

    /// Whether the sign-in screen sees `r` as its own: not handed over, or handed over to a user who has no
    /// session left (stale: it may be listed and taken down there).
    fn is_screens(source: &dyn PrelogonSource, r: &PrelogonRecord) -> bool {
        r.owner == PRELOGON_OWNER || !source.has_session(&r.owner)
    }

    /// The record's file id and phase while the sign-in screen sees it; `None` after the handover or without one.
    fn prelogon_phase(&self, source: &dyn PrelogonSource) -> Option<(String, Phase)> {
        let (id, file_id, attempt) = {
            let record = lock(&self.prelogon);
            let r = record.as_ref().filter(|r| Self::is_screens(source, r))?;
            (r.id.clone(), r.file_id.clone(), r.attempt.clone())
        };
        let (failed, run) = match &attempt {
            Attempt::Failed(reason) => (Some(reason.as_str()), None),
            // Before `up` records it, the attempt is still connecting.
            Attempt::Connecting { .. } => (None, Some(self.run_state_of(&id).unwrap_or("connecting"))),
            Attempt::Up => (None, self.run_state_of(&id)),
        };
        let auth = match run {
            Some("connecting") => self.prelogon_auth(&id),
            _ => None,
        };
        let phase = prelogon::phase(failed, run, auth.as_ref());
        (phase != Phase::Idle).then_some((file_id, phase))
    }

    /// The bridge's state of the pre-logon connection `id` (the engine is asked without the service's locks held).
    fn prelogon_auth(&self, id: &str) -> Option<AuthUIState> {
        self.host
            .engine(VPNKind::Openvpn)
            .and_then(|e| e.auth_state(id))
            .filter(|j| j.len() <= AUTH_STATE_MAX)
            .and_then(|j| AuthUIState::parse(&j))
    }

    /// `status`'s state of a recorded connection (`None`: not recorded), as [`run_state`] computes it.
    fn run_state_of(&self, id: &str) -> Option<&'static str> {
        let kind = lock(&self.owned).get(id).map(|o| o.kind)?;
        let up_running = lock(&self.busy).contains_key(id);
        let st = self.host.engine(kind).and_then(|e| e.state(id));
        Some(run_state(st.as_ref(), up_running))
    }

    /// The live record's connection id (owned by the sign-in screen).
    fn prelogon_id(&self) -> Option<String> {
        lock(&self.prelogon).as_ref().filter(|r| r.owner == PRELOGON_OWNER).map(|r| r.id.clone())
    }

    fn prelogon_respond(&self, body: &[u8]) -> Response {
        let Some(code) = prelogon::parse_respond(body) else { return Response::fail(2, &tr("Invalid input", &[])) };
        let Some(id) = self.prelogon_id().filter(|id| lock(&self.owned).contains_key(id)) else {
            return Response::fail(1, &tr("No pre-logon connection is running", &[]));
        };
        let auth = self.prelogon_auth(&id);
        let Some(payload) = prelogon::respond_kind(auth.as_ref()).stdin_payload(&code).map(Zeroizing::new) else {
            return Response::fail(1, &tr("Invalid response", &[]));
        };
        self.respond(&Self::prelogon_owner(), &Self::request("respond", &id), payload.as_bytes())
    }

    /// `WTS_SESSION_LOGON` (plan R13): the user `sid` signed in on `session`. The sign-in screen's running
    /// connection of that session becomes `sid`'s, with its log (not one being cancelled). `true` when it did.
    pub fn hand_over_prelogon(&self, session: u32, sid: &str) -> bool {
        let mut record = lock(&self.prelogon);
        let Some(r) = record.as_mut().filter(|r| r.owner == PRELOGON_OWNER && Self::live(&r.attempt)) else {
            return false;
        };
        if r.session != session {
            return false;
        }
        let mut owned = lock(&self.owned);
        let Some(o) = owned.get_mut(&r.id).filter(|o| o.sid == PRELOGON_OWNER) else { return false };
        o.sid = sid.to_string();
        drop(owned);
        if let Some(l) = lock(&self.log_owner).get_mut(&r.id) {
            l.sid = sid.to_string();
        }
        r.owner = sid.to_string();
        true
    }

    /// A sign-in screen connection runs and nobody took it over yet (the logon event reads the user only then).
    pub fn prelogon_waiting(&self) -> bool {
        lock(&self.prelogon).as_ref().is_some_and(|r| r.owner == PRELOGON_OWNER && Self::live(&r.attempt))
    }

    /// The attempt runs or ran and is neither failed nor cancelled.
    fn live(attempt: &Attempt) -> bool {
        matches!(attempt, Attempt::Up | Attempt::Connecting { cancelled: false })
    }

    /// The handed-over connection `status` marks for `sid`: its id and name. A record whose connection is gone
    /// is dropped here.
    fn prelogon_mark(&self, sid: &str) -> Option<(String, String)> {
        let mut record = lock(&self.prelogon);
        let r = record.as_ref().filter(|r| r.owner != PRELOGON_OWNER)?;
        let owned = lock(&self.owned).get(&r.id).is_some_and(|o| o.sid == r.owner);
        if !owned {
            *record = None;
            return None;
        }
        (r.owner == sid).then(|| (r.id.clone(), r.name.clone()))
    }

    /// `prelogon-down`: the sign-in screen's connection (or a stale handed-over one) goes down. An attempt still
    /// connecting is cancelled: its `prelogon-up` takes down whatever its `up` brings up.
    fn prelogon_down(&self, source: &dyn PrelogonSource) -> Response {
        let (id, owner, connecting) = {
            let mut record = lock(&self.prelogon);
            let Some(r) = record.as_mut().filter(|r| Self::is_screens(source, r)) else {
                return Response::ok(Vec::new());
            };
            let connecting = matches!(r.attempt, Attempt::Connecting { .. });
            if connecting {
                r.attempt = Attempt::Connecting { cancelled: true };
            }
            (r.id.clone(), r.owner.clone(), connecting)
        };
        let response = if lock(&self.owned).contains_key(&id) {
            self.down(&Caller { sid: owner.clone(), session: None }, &Self::request("down", &id))
        } else {
            Response::ok(Vec::new())
        };
        if response.code == 0 && !connecting {
            let mut record = lock(&self.prelogon);
            if record.as_ref().is_some_and(|r| r.id == id && r.owner == owner) {
                *record = None;
            }
        }
        response
    }
}

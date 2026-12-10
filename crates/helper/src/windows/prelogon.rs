//! The WinVPN pre-logon VPN's pure parts (spec `2026-12-09-win-prelogon-design.md` 3.2, plan R1, R6–R8, R14): the
//! sign-in screen's credential provider (SYSTEM) asks the service for the configs of the admin-only pre-logon
//! folder, starts one with the user's VPN credentials and follows it. Ids, the up body, the config preparation,
//! the answers' lines and the status marker live here; the service ([`super::service`]) holds the state.

use crate::shared::l10n::tr;
use crate::shared::status_json::{self, StatusLine};
use macvpn_core::credentials::{CredentialField, required_fields};
use macvpn_core::importer::{self, AcceptReference};
use macvpn_core::managed::files::{ManagedFile, strip_credential_files};
use macvpn_core::managed::scan::{FolderState, ManagedScan};
use macvpn_core::mfa::{self, AuthResponseKind, AuthUIMethod, AuthUIState, AuthUIStateKind, StaticChallenge};
use macvpn_core::models::VPNKind;
use sha2::{Digest, Sha256};
use std::fmt::Write as _;
use zeroize::Zeroizing;

/// The owner of the pre-logon connection until a user signs in (never a SID: SIDs start with `S-`).
pub const PRELOGON_OWNER: &str = "prelogon";
/// The first line of `prelogon-list`'s answer (the format's version).
pub const LIST_HEADER: &str = "prelogon 1";
/// The longest secret value the up body takes (bytes).
const SECRET_MAX: usize = 1024;

const FILE_ID_DOMAIN: &[u8] = b"winvpn-prelogon-file-v1\n";
const CONNECTION_ID_DOMAIN: &[u8] = b"winvpn-prelogon-connection-v1\n";

/// A file's stable id: 16 lower-case hex digits of SHA-256 over the case-folded file name.
pub fn file_id(file_name: &str) -> String {
    let digest = Sha256::new().chain_update(FILE_ID_DOMAIN).chain_update(file_name.to_lowercase()).finalize();
    hex(&digest[..8])
}

/// The connection id of a pre-logon config: a version 8 UUID from its file id, upper-case like every id the
/// service writes.
pub fn connection_id(file_id: &str) -> String {
    let digest = Sha256::new().chain_update(CONNECTION_ID_DOMAIN).chain_update(file_id).finalize();
    let mut b = [0u8; 16];
    b.copy_from_slice(&digest[..16]);
    b[6] = (b[6] & 0x0f) | 0x80;
    b[8] = (b[8] & 0x3f) | 0x80;
    let h = hex(&b).to_ascii_uppercase();
    format!("{}-{}-{}-{}-{}", &h[..8], &h[8..12], &h[12..16], &h[16..20], &h[20..])
}

fn hex(bytes: &[u8]) -> String {
    bytes.iter().fold(String::with_capacity(bytes.len() * 2), |mut s, b| {
        let _ = write!(s, "{b:02x}");
        s
    })
}

/// A field the sign-in screen tile shows.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Field {
    /// The VPN user name.
    User,
    /// The VPN password.
    Password,
    /// The private key's password.
    KeyPass,
    /// The static challenge's code (the server's dynamic challenge is asked later, by `prelogon-status`).
    Code,
}

impl Field {
    /// The word in `prelogon-list`'s `config` line.
    pub fn raw(self) -> &'static str {
        match self {
            Field::User => "user",
            Field::Password => "password",
            Field::KeyPass => "keypass",
            Field::Code => "code",
        }
    }
}

/// One config the sign-in screen may start.
pub struct PrelogonConfig {
    /// The config file's stable id ([`file_id`]).
    pub file_id: String,
    /// The file name without its extension, on one line.
    pub name: String,
    /// The prepared config (references inlined, credential files stripped, `management` lines disabled).
    pub config: Zeroizing<String>,
    /// The fields the tile asks for, in display order.
    pub fields: Vec<Field>,
    /// The config's static challenge (its code is packed into the password).
    pub challenge: Option<StaticChallenge>,
}

/// The pre-logon folder as the service lists it.
pub struct PrelogonList {
    /// Why nothing can be listed (the folder is unsafe or unreadable), in the request's language.
    pub folder_problem: Option<String>,
    /// `<file>: <reason>` for every file left out, or why the folder itself was refused (for `service.log`, never
    /// for the sign-in screen).
    pub skipped: Vec<String>,
    /// The configs the sign-in screen may start, in file name order.
    pub configs: Vec<PrelogonConfig>,
}

impl PrelogonList {
    /// The config of `file_id`.
    pub fn find(&self, file_id: &str) -> Option<&PrelogonConfig> {
        self.configs.iter().find(|c| c.file_id == file_id)
    }
}

/// The pre-logon list from a scan of the folder (`scan(dir, "", …)`: no user sub-folder). `accept` is the
/// importer's reference check (production: the trust rule, which refuses anything outside the folder).
pub fn prepare(scan: ManagedScan, accept: AcceptReference<'_>) -> PrelogonList {
    let folder_problem = match scan.state {
        FolderState::Present | FolderState::Absent => None,
        FolderState::Untrusted => Some(tr("The pre-logon folder has unsafe permissions", &[])),
        FolderState::Unreadable => Some(tr("The pre-logon folder cannot be read", &[])),
    };
    let mut skipped: Vec<String> = scan.problems.iter().map(|p| format!("{}: {}", p.file, p.reason)).collect();
    let mut configs = Vec::new();
    if folder_problem.is_none() {
        for f in &scan.files {
            match prepare_one(f, accept) {
                Ok(c) => configs.push(c),
                Err(reason) => skipped.push(format!("{}: {}", f.name, one_line(&reason))),
            }
        }
    }
    PrelogonList { folder_problem, skipped, configs }
}

fn prepare_one(f: &ManagedFile, accept: AcceptReference<'_>) -> Result<PrelogonConfig, String> {
    let text = strip_credential_files(&f.content);
    let p = importer::prepare_with(&f.name, &text, &f.folder, accept).map_err(|e| e.message())?;
    if p.kind != VPNKind::Openvpn {
        return Err(tr("Only OpenVPN configs can be used on the sign-in screen", &[]));
    }
    if let Some(issue) = p.issues.first() {
        return Err(issue.display());
    }
    if let Some(r) = p.risky.first() {
        return Err(tr("Not allowed on the sign-in screen: %@", &[&r.directive]));
    }
    let required = required_fields(VPNKind::Openvpn, Some(&p.config));
    let mut fields = Vec::new();
    if required.contains(CredentialField::Username) {
        fields.push(Field::User);
    }
    if required.contains(CredentialField::Password) {
        fields.push(Field::Password);
    }
    if required.contains(CredentialField::KeyPassword) || p.has_encrypted_key {
        fields.push(Field::KeyPass);
    }
    let challenge = mfa::static_challenge(&p.config);
    if challenge.is_some() {
        fields.push(Field::Code);
    }
    let name = std::path::Path::new(&f.name).file_stem().and_then(|s| s.to_str()).unwrap_or(&f.name);
    Ok(PrelogonConfig {
        file_id: file_id(&f.name),
        name: one_line(name),
        config: Zeroizing::new(p.config),
        fields,
        challenge,
    })
}

/// `text` on one line: line ends and other control characters become spaces.
pub fn one_line(text: &str) -> String {
    text.chars().map(|c| if c.is_control() { ' ' } else { c }).collect()
}

/// `prelogon-list`'s answer (plan R1). `active`: the running pre-logon connection's file id and phase.
pub fn render_list(list: &PrelogonList, active: Option<(&str, &Phase)>) -> String {
    let mut out = format!("{LIST_HEADER}\n");
    if let Some(p) = &list.folder_problem {
        let _ = writeln!(out, "problem {}", one_line(p));
    }
    if let Some((id, phase)) = active {
        let _ = writeln!(out, "active {id} {}", phase.word());
    }
    for c in &list.configs {
        let fields = if c.fields.is_empty() {
            "-".to_string()
        } else {
            c.fields.iter().map(|f| f.raw()).collect::<Vec<_>>().join(",")
        };
        let _ = writeln!(out, "config {} {fields} {}", c.file_id, c.name);
        if let Some(ch) = &c.challenge {
            let _ = writeln!(out, "challenge {} {} {}", c.file_id, u8::from(ch.echo), one_line(&ch.text));
        }
    }
    out
}

/// The secret lines of a `prelogon-up` body (zeroed on drop). Empty values stand for fields the config does not
/// need.
#[derive(Default)]
pub struct UpSecrets {
    /// `username=`.
    pub user: Zeroizing<Vec<u8>>,
    /// `password=`.
    pub pass: Zeroizing<Vec<u8>>,
    /// `keypass=` (the private key's password).
    pub keypass: Zeroizing<Vec<u8>>,
    /// `otp=` (the static challenge's code).
    pub otp: Zeroizing<Vec<u8>>,
}

impl UpSecrets {
    /// Complete `key=value` lines of `username`, `password`, `keypass`, `otp`, each at most once, at most
    /// 1024 bytes, UTF-8, no NUL; `None` for anything else.
    pub fn parse(body: &[u8]) -> Option<UpSecrets> {
        let mut s = UpSecrets::default();
        if body.is_empty() {
            return Some(s);
        }
        let body = body.strip_suffix(b"\n")?;
        let mut seen = [false; 4];
        for line in body.split(|&b| b == b'\n') {
            let (slot, key) = [&b"username="[..], b"password=", b"keypass=", b"otp="]
                .iter()
                .enumerate()
                .find_map(|(i, k)| line.strip_prefix(*k).map(|v| (i, v)))?;
            if key.len() > SECRET_MAX || key.contains(&0) || std::str::from_utf8(key).is_err() {
                return None;
            }
            if std::mem::replace(&mut seen[slot], true) {
                return None;
            }
            let value = Zeroizing::new(key.to_vec());
            match slot {
                0 => s.user = value,
                1 => s.pass = value,
                2 => s.keypass = value,
                _ => s.otp = value,
            }
        }
        Some(s)
    }
}

/// The framed `up` body for `config` (`config <len>` + secret lines, as the app sends it): a static challenge's
/// code is packed into the password (`challenge=packed`). A field the config needs but the body left empty is
/// refused ("Fill in every field").
pub fn up_frame(config: &PrelogonConfig, s: &UpSecrets) -> Result<Zeroizing<Vec<u8>>, String> {
    let empty = |f: Field| match f {
        Field::User => s.user.is_empty(),
        Field::Password => s.pass.is_empty(),
        Field::KeyPass => s.keypass.is_empty(),
        Field::Code => s.otp.is_empty(),
    };
    if config.fields.iter().any(|f| empty(*f)) {
        return Err(tr("Fill in every field", &[]));
    }
    let text = |v: &[u8]| String::from_utf8_lossy(v).into_owned();
    // The password line's value: the packed one for a static challenge.
    let packed = match &config.challenge {
        Some(ch) => {
            let pass = Zeroizing::new(text(&s.pass));
            let code = Zeroizing::new(text(&s.otp));
            Some(Zeroizing::new(mfa::static_challenge_password(&pass, &code, ch.format)))
        }
        None => None,
    };
    let mut lines: Vec<(&str, &[u8])> = Vec::with_capacity(4);
    if config.fields.contains(&Field::User) {
        lines.push(("username=", &s.user));
    }
    match &packed {
        Some(p) => {
            lines.push(("password=", p.as_bytes()));
            lines.push(("challenge=packed", b""));
        }
        None if config.fields.contains(&Field::Password) => lines.push(("password=", &s.pass)),
        None => {}
    }
    if config.fields.contains(&Field::KeyPass) {
        lines.push(("keypass=", &s.keypass));
    }
    let header = format!("config {}\n", config.config.len());
    let size = header.len() + config.config.len() + lines.iter().map(|(k, v)| k.len() + v.len() + 1).sum::<usize>();
    // One allocation of the final size: a growing buffer would free unwiped copies of the config and the secrets.
    let mut out = Zeroizing::new(Vec::with_capacity(size));
    out.extend_from_slice(header.as_bytes());
    out.extend_from_slice(config.config.as_bytes());
    for (key, value) in lines {
        out.extend_from_slice(key.as_bytes());
        out.extend_from_slice(value);
        out.push(b'\n');
    }
    Ok(out)
}

/// The pre-logon connection's phase as `prelogon-status` reports it (plan R1, R8).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Phase {
    /// No pre-logon connection (or it was handed over).
    Idle,
    /// Starting, or waiting for the server.
    Connecting,
    /// The tunnel is up.
    Connected,
    /// The server asks for a code: `echo` whether it may be shown, `text` the server's prompt.
    NeedsResponse {
        /// Whether the code may be shown while typed.
        echo: bool,
        /// The prompt, in the request's language when the server gave none.
        text: String,
    },
    /// The attempt failed (the reason, in the request's language).
    Failed(String),
}

impl Phase {
    /// The word of the list's `active` line.
    pub fn word(&self) -> &'static str {
        match self {
            Phase::Idle => "idle",
            Phase::Connecting => "connecting",
            Phase::Connected => "connected",
            Phase::NeedsResponse { .. } => "needs-response",
            Phase::Failed(_) => "failed",
        }
    }

    /// `prelogon-status`'s answer line.
    pub fn line(&self) -> String {
        match self {
            Phase::NeedsResponse { echo, text } => format!("needs-response {} {}\n", u8::from(*echo), one_line(text)),
            Phase::Failed(text) => format!("failed {}\n", one_line(text)),
            other => format!("{}\n", other.word()),
        }
    }
}

/// The phase from what the service knows: `failed` the reason of the last attempt that failed (no connection
/// left); `run_state` the connection's `status` state (`None`: no connection); `auth` the bridge's state.
pub fn phase(failed: Option<&str>, run_state: Option<&str>, auth: Option<&AuthUIState>) -> Phase {
    if let Some(reason) = failed {
        return Phase::Failed(reason.to_string());
    }
    match run_state {
        None => Phase::Idle,
        Some("connected") => Phase::Connected,
        Some("connecting") => match auth {
            Some(a) if a.state == AuthUIStateKind::Challenge => Phase::NeedsResponse {
                echo: a.echo.unwrap_or(false),
                text: a
                    .text
                    .clone()
                    .filter(|t| !t.trim().is_empty())
                    .unwrap_or_else(|| tr("The server asks for a code.", &[])),
            },
            Some(a) if a.state == AuthUIStateKind::Webauth => {
                Phase::Failed(tr("Web sign-in is not available on the sign-in screen", &[]))
            }
            _ => Phase::Connecting,
        },
        Some(_) => Phase::Failed(tr("The connection dropped", &[])),
    }
}

/// The `respond` kind for the bridge's current challenge: `static` for a static challenge, otherwise `crv1`.
pub fn respond_kind(auth: Option<&AuthUIState>) -> AuthResponseKind {
    match auth.and_then(|a| a.method) {
        Some(AuthUIMethod::Static) => AuthResponseKind::Static,
        _ => AuthResponseKind::Crv1,
    }
}

/// `status`'s JSON with `"prelogon":"<name>"` as the last key of the connection `marked.0` (plan R14). Without a
/// marked line it is byte for byte [`status_json::render`].
pub fn render_status(lines: &[StatusLine], marked: Option<(&str, &str)>) -> String {
    let Some((id, name)) = marked.filter(|(id, _)| lines.iter().any(|l| l.id == *id)) else {
        return status_json::render(lines);
    };
    let objects: Vec<String> = lines
        .iter()
        .map(|l| {
            let one = status_json::render(std::slice::from_ref(l));
            let mut object = one.trim_end_matches('\n').trim_start_matches('[').trim_end_matches(']').to_string();
            if l.id == id {
                object.truncate(object.len() - 1);
                let _ = write!(object, ",\"prelogon\":\"{}\"}}", json_escape(name));
            }
            object
        })
        .collect();
    format!("[{}]\n", objects.join(","))
}

fn json_escape(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    for c in s.chars() {
        match c {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            c if (c as u32) < 0x20 => {
                let _ = write!(out, "\\u{:04x}", c as u32);
            }
            c => out.push(c),
        }
    }
    out
}

/// The code of a `prelogon-respond` body (`response=<code>\n`, 1–256 bytes of UTF-8 without NUL).
pub fn parse_respond(body: &[u8]) -> Option<Zeroizing<String>> {
    let code = body.strip_prefix(b"response=")?.strip_suffix(b"\n")?;
    if code.is_empty() || code.len() > 256 || code.contains(&0) || code.contains(&b'\n') {
        return None;
    }
    std::str::from_utf8(code).ok().map(|s| Zeroizing::new(s.to_string()))
}

//! The SoftEther wizard (spec `docs/superpowers/specs/2026-12-15-softether-wizard-design.md`): what a SoftEther
//! administrator hands out (host, port, virtual hub, user name, password) and the server certificate the user
//! approved become an ordinary OpenVPN connection for the server's OpenVPN-compatible TCP listener. Pure: no I/O,
//! no clock (the caller passes the time).
//!
//! ```
//! use macvpn_core::softether::{url_host, vpn_user_name};
//! assert_eq!(vpn_user_name("alice", "SALES"), "alice@SALES");
//! assert_eq!(url_host("2001:db8::1"), "[2001:db8::1]");
//! ```

use crate::l10n::{self, Arg};
use crate::management::MAX_VALUE_BYTES;
use crate::mfa;
use crate::x509::{self, Certificate, Validity};
use serde::{Deserialize, Serialize};
use std::fmt;
use std::net::{Ipv4Addr, Ipv6Addr};

/// SoftEther's default listener port.
pub const DEFAULT_PORT: u16 = 5555;
/// The longest connection name, HUB name and user name accepted, in characters.
pub const MAX_TEXT_CHARS: usize = 255;
/// The longest host name (RFC 1035).
const MAX_HOST_BYTES: usize = 253;
/// The longest DNS label.
const MAX_LABEL_BYTES: usize = 63;
/// Every config the wizard writes starts with this line prefix (informational; the failure reason uses it to tell a
/// wizard connection from others).
pub const CONFIG_MARKER: &str = "# SoftEther:";
/// AES-GCM for servers that negotiate, CBC for older SoftEther servers that do not.
const DATA_CIPHERS: &str = "AES-256-GCM:AES-128-GCM:AES-256-CBC:AES-128-CBC";
/// What an older SoftEther server without cipher negotiation runs.
const DATA_CIPHERS_FALLBACK: &str = "AES-128-CBC";

/// The wizard's form as the UI sends it (JSON, camelCase; an unknown field is refused).
#[derive(Clone, PartialEq, Eq, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct SoftEtherInput {
    /// The connection's name; empty: the host.
    pub name: String,
    /// A DNS name or an IPv4 / IPv6 literal (no brackets); spaces at its ends are dropped.
    pub host: String,
    /// 1–65535 (wider here so an out-of-range number reaches [`SoftEtherInput::validate`]).
    pub port: u32,
    /// The virtual hub.
    pub hub: String,
    /// The user name without `@HUB`.
    pub user: String,
    /// May be empty: the connection then asks when connecting.
    pub password: String,
}

impl fmt::Debug for SoftEtherInput {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("SoftEtherInput")
            .field("name", &self.name)
            .field("host", &self.host)
            .field("port", &self.port)
            .field("hub", &self.hub)
            .field("user", &self.user)
            .field("password", &"<redacted>")
            .finish()
    }
}

/// A form that passed [`SoftEtherInput::validate`]. Build it only through `validate()`: its fields go into an
/// OpenVPN config, so they must not contain newlines or control characters.
#[derive(Clone, PartialEq, Eq)]
pub struct ValidInput {
    /// The trimmed name, or the host when it was empty.
    pub name: String,
    /// The checked host (DNS name or IP literal, no brackets).
    pub host: String,
    /// The checked port, 1–65535.
    pub port: u16,
    /// The checked virtual hub.
    pub hub: String,
    /// The checked user name without `@HUB`.
    pub user: String,
    /// The password; may be empty.
    pub password: String,
}

impl fmt::Debug for ValidInput {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ValidInput")
            .field("name", &self.name)
            .field("host", &self.host)
            .field("port", &self.port)
            .field("hub", &self.hub)
            .field("user", &self.user)
            .field("password", &"<redacted>")
            .finish()
    }
}

/// A field of the form.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
pub enum Field {
    /// The connection's name.
    Name,
    /// The server's host.
    Host,
    /// The server's port.
    Port,
    /// The virtual hub.
    Hub,
    /// The user name.
    User,
    /// The password.
    Password,
}

impl Field {
    /// What the field needs, in plain words (a literal key per arm).
    pub fn message(self) -> String {
        match self {
            Field::Name => l10n::tr("The name is too long or contains a control character.", &[]),
            Field::Host => {
                l10n::tr("Enter the host name or IP address of the server (no https://, path or spaces).", &[])
            }
            Field::Port => l10n::tr("The port must be a number from 1 to 65535.", &[]),
            Field::Hub => l10n::tr("Enter the HUB name: no @ and no spaces, at most 255 characters.", &[]),
            Field::User => l10n::tr("Enter the user name without @HUB and without spaces at the start or end.", &[]),
            Field::Password => l10n::tr("The password is too long or contains a control character.", &[]),
        }
    }
}

/// A field that is not right and why (shown under the field).
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct FieldError {
    /// The field that is not right.
    pub field: Field,
    /// What the field needs, translated.
    pub message: String,
}

impl FieldError {
    fn of(field: Field) -> FieldError {
        FieldError { field, message: field.message() }
    }

    /// `user@HUB` would not fit in one OpenVPN management value (shown under the user name).
    fn user_at_hub_too_long() -> FieldError {
        FieldError {
            field: Field::User,
            message: l10n::tr(
                "The user name and the HUB name together are too long (user@HUB: at most 255 bytes).",
                &[],
            ),
        }
    }
}

impl SoftEtherInput {
    /// The checked form, or every field that is not right, in form order. Runs before any network access.
    pub fn validate(&self) -> Result<ValidInput, Vec<FieldError>> {
        let mut errors = Vec::new();
        let name = self.name.trim();
        if too_long(name) || has_control(name) {
            errors.push(FieldError::of(Field::Name));
        }
        let host = self.host.trim();
        if !valid_host(host) {
            errors.push(FieldError::of(Field::Host));
        }
        let port = u16::try_from(self.port).ok().filter(|p| *p != 0);
        if port.is_none() {
            errors.push(FieldError::of(Field::Port));
        }
        let hub_ok = valid_hub(&self.hub);
        if !hub_ok {
            errors.push(FieldError::of(Field::Hub));
        }
        if !valid_user(&self.user) {
            errors.push(FieldError::of(Field::User));
        } else if hub_ok && vpn_user_name(&self.user, &self.hub).len() > MAX_VALUE_BYTES {
            errors.push(FieldError::user_at_hub_too_long());
        }
        if !valid_password(&self.password) {
            errors.push(FieldError::of(Field::Password));
        }
        match port {
            Some(port) if errors.is_empty() => Ok(ValidInput {
                name: if name.is_empty() { host } else { name }.to_string(),
                host: host.to_string(),
                port,
                hub: self.hub.clone(),
                user: self.user.clone(),
                password: self.password.clone(),
            }),
            _ => Err(errors),
        }
    }
}

fn too_long(text: &str) -> bool {
    text.chars().count() > MAX_TEXT_CHARS
}

/// C0 and C1 controls and U+2028 / U+2029: what the management interface refuses (`mfa::has_control`).
fn has_control(text: &str) -> bool {
    mfa::has_control(text)
}

/// A DNS name (ASCII letters, digits and `-` per label, 1–63 bytes, not starting or ending with `-`; at most 253
/// bytes) or an IPv4 / IPv6 literal. No scheme, port, path, brackets, zone or spaces. A name whose every label is
/// a number (decimal, or `0x` and hex digits) but that is not a dotted IPv4 literal is refused: resolvers
/// (`inet_aton`) read it as an address (`127.1`, `0x7f.0.0.1`). An internationalized name must be given in its
/// `xn--` form.
pub fn valid_host(host: &str) -> bool {
    if host.is_empty() || host.len() > MAX_HOST_BYTES {
        return false;
    }
    if host.parse::<Ipv4Addr>().is_ok() {
        return true;
    }
    if host.contains(':') {
        return host.parse::<Ipv6Addr>().is_ok();
    }
    let labels: Vec<&str> = host.split('.').collect();
    let all_numeric = labels.iter().all(|l| is_number(l));
    !all_numeric && labels.iter().all(|l| valid_label(l))
}

fn valid_label(label: &str) -> bool {
    !label.is_empty()
        && label.len() <= MAX_LABEL_BYTES
        && !label.starts_with('-')
        && !label.ends_with('-')
        && label.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-')
}

/// A label `inet_aton` reads as a number: decimal digits, or `0x` / `0X` followed only by hex digits.
fn is_number(label: &str) -> bool {
    let decimal = !label.is_empty() && label.bytes().all(|b| b.is_ascii_digit());
    let hex = label
        .strip_prefix("0x")
        .or_else(|| label.strip_prefix("0X"))
        .is_some_and(|digits| digits.bytes().all(|b| b.is_ascii_hexdigit()));
    decimal || hex
}

/// A HUB name: not empty, no `@`, no whitespace or control character, at most [`MAX_TEXT_CHARS`].
pub fn valid_hub(hub: &str) -> bool {
    !hub.is_empty()
        && !too_long(hub)
        && !hub.contains('@')
        && !hub.chars().any(char::is_whitespace)
        && !has_control(hub)
}

/// A user name: not empty, no `@` (the wizard adds `@HUB`), no whitespace at its ends, no control character, at
/// most [`MAX_TEXT_CHARS`].
pub fn valid_user(user: &str) -> bool {
    !user.is_empty() && !too_long(user) && !user.contains('@') && user.trim() == user && !has_control(user)
}

/// A password OpenVPN's management interface can send: at most [`MAX_VALUE_BYTES`] bytes and no control
/// character (the rules of `management::ManagementCommand::quote`). May be empty.
pub fn valid_password(password: &str) -> bool {
    password.len() <= MAX_VALUE_BYTES && !has_control(password)
}

/// The user name SoftEther expects over OpenVPN: `<user>@<hub>` (stored in the vault).
pub fn vpn_user_name(user: &str, hub: &str) -> String {
    format!("{user}@{hub}")
}

/// The host as it goes into a URL or a `host:port` text: an IPv6 literal in brackets.
pub fn url_host(host: &str) -> String {
    if host.contains(':') { format!("[{host}]") } else { host.to_string() }
}

/// Why a chain cannot be pinned.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ChainError {
    /// The server sent no certificate.
    NoCertificate,
    /// A single certificate that is not self-signed: the server did not send its CA.
    MissingCa,
    /// A CA-issued leaf whose common name is not the host. OpenVPN's `verify-x509-name … name` checks only the CN,
    /// so without it the `<ca>` pin would accept any certificate of that CA; `peer-fingerprint` would pin the leaf,
    /// but LinVPN's NetworkManager plugin refuses it, so such a server is not set up automatically.
    NameNotInCommonName,
}

impl ChainError {
    /// The plain-words text (a literal key per arm).
    pub fn message(self) -> String {
        match self {
            ChainError::NoCertificate => l10n::tr("The server sent no certificate.", &[]),
            ChainError::MissingCa => l10n::tr(
                "The server did not send its CA certificate, so the connection cannot be set up automatically. Write an OpenVPN config by hand instead.",
                &[],
            ),
            ChainError::NameNotInCommonName => l10n::tr(
                "The server's certificate is issued by a CA but does not carry this server name as its common name (CN), so the connection cannot be pinned to this server on every system. Write an OpenVPN config by hand instead.",
                &[],
            ),
        }
    }
}

/// The certificate pinned as the inline `<ca>`: the leaf itself when it is self-signed (the user approves its exact
/// fingerprint, so no signature check is needed here), else the last certificate the server sent (the top of its
/// chain). `chain` is in the server's order, the leaf first.
pub fn ca_choice(chain: &[Certificate]) -> Result<&Certificate, ChainError> {
    let leaf = chain.first().ok_or(ChainError::NoCertificate)?;
    if leaf.self_issued {
        return Ok(leaf);
    }
    match chain.last() {
        Some(top) if chain.len() > 1 => Ok(top),
        _ => Err(ChainError::MissingCa),
    }
}

/// The server certificate the user approves (`leaf`, its fingerprint is what is shown) and the one pinned (`ca`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ApprovedChain {
    /// The server's own certificate (the first one it sent).
    pub leaf: Certificate,
    /// The certificate pinned as the inline `<ca>` ([`ca_choice`]).
    pub ca: Certificate,
}

impl ApprovedChain {
    /// The leaf and [`ca_choice`] of a chain in the server's order, for `host`. A CA-issued leaf must carry `host`
    /// as its CN ([`ChainError::NameNotInCommonName`]), so the config's `verify-x509-name` ties the connection to
    /// this server and not to every certificate of the CA; a self-signed leaf is pinned exactly by `<ca>` itself.
    pub fn from_chain(chain: &[Certificate], host: &str) -> Result<ApprovedChain, ChainError> {
        let leaf = chain.first().ok_or(ChainError::NoCertificate)?;
        let ca = ca_choice(chain)?;
        if !leaf.self_issued && cn_of(leaf, host).is_none() {
            return Err(ChainError::NameNotInCommonName);
        }
        Ok(ApprovedChain { leaf: leaf.clone(), ca: ca.clone() })
    }
}

/// Whether the certificate is issued to `host`: its CN, or a subjectAltName DNS name (a leftmost `*.` wildcard
/// covers exactly one label, never an IP literal), compared case-insensitively.
pub fn host_matches(certificate: &Certificate, host: &str) -> bool {
    cn_of(certificate, host).is_some() || certificate.dns_names.iter().any(|name| dns_name_matches(name, host))
}

/// The leaf's CN when it equals `host` (case-insensitive), in the certificate's own spelling.
fn cn_of<'a>(certificate: &'a Certificate, host: &str) -> Option<&'a str> {
    certificate.common_name.as_deref().filter(|cn| cn.eq_ignore_ascii_case(host))
}

fn dns_name_matches(pattern: &str, host: &str) -> bool {
    if let Some(suffix) = pattern.strip_prefix("*.") {
        if host.parse::<Ipv4Addr>().is_ok() || host.contains(':') {
            return false;
        }
        return host
            .split_once('.')
            .is_some_and(|(first, rest)| !first.is_empty() && rest.eq_ignore_ascii_case(suffix));
    }
    pattern.eq_ignore_ascii_case(host)
}

/// The OpenVPN config of the spec's "Generated configuration": TCP to the listener, `auth-user-pass`,
/// `verify-x509-name <name> name` (see `verify_name`), the cipher lines for servers with and without negotiation, and
/// the approved CA inline. No `persist-key` (deprecated in OpenVPN 2.7) and no `persist-tun` (the app reconnects).
///
/// Injection-safe: the host and HUB come from [`ValidInput`] (no control characters, so no new line), a CN is
/// written only when it is a plain host name, and the `<ca>` block is rebuilt from the parsed DER with
/// [`x509::to_pem`] (base64 only, so it can never close the block early); the server's raw text is never pasted.
pub fn openvpn_config(input: &ValidInput, chain: &ApprovedChain) -> String {
    let host = &input.host;
    let mut lines = vec![
        format!("{CONFIG_MARKER} {}:{} HUB {}", url_host(host), input.port, input.hub),
        "client".to_string(),
        "dev tun".to_string(),
        "proto tcp-client".to_string(),
        format!("remote {host} {}", input.port),
        "nobind".to_string(),
        "auth-user-pass".to_string(),
    ];
    if let Some(name) = verify_name(&chain.leaf, host) {
        lines.push(format!("verify-x509-name {name} name"));
    }
    lines.push(format!("data-ciphers {DATA_CIPHERS}"));
    lines.push(format!("data-ciphers-fallback {DATA_CIPHERS_FALLBACK}"));
    lines.push("auth SHA1".to_string());
    lines.push("<ca>".to_string());
    let mut config = lines.join("\n");
    config.push('\n');
    config.push_str(&x509::to_pem(&chain.ca.der));
    config.push_str("</ca>\n");
    config
}

/// The name for `verify-x509-name … name` (OpenVPN compares it with the leaf's CN exactly), or `None` for none.
/// A self-signed leaf is pinned exactly by `<ca>`, so it gets one only when its CN is the host (the CN's own
/// spelling). A CA-issued leaf always gets one, fail-closed: its own CN when that is a plain host name
/// ([`valid_host`]; [`ApprovedChain::from_chain`] guarantees it is the host), else the host itself, which then can
/// never match, so OpenVPN refuses the server rather than accept any certificate of the CA.
fn verify_name<'a>(leaf: &'a Certificate, host: &'a str) -> Option<&'a str> {
    if leaf.self_issued {
        return cn_of(leaf, host);
    }
    Some(leaf.common_name.as_deref().filter(|cn| valid_host(cn)).unwrap_or(host))
}

/// The approval's warnings, in this order: self-signed; not issued to `host`; expired or not valid yet at `now`
/// (Unix seconds; shown, not blocking).
pub fn approval_warnings(chain: &ApprovedChain, host: &str, now: i64) -> Vec<String> {
    let leaf = &chain.leaf;
    let mut warnings = Vec::new();
    if leaf.self_issued {
        warnings.push(l10n::tr(
            "Self-signed: only you can check that this is the right server. Compare the fingerprint with the server's administrator.",
            &[],
        ));
    }
    if !host_matches(leaf, host) {
        warnings.push(l10n::tr("The certificate is not issued to %@.", &[Arg::Str(host)]));
    }
    match x509::validity(leaf.not_before, leaf.not_after, now) {
        Validity::Expired => warnings.push(l10n::tr("The certificate has expired.", &[])),
        Validity::NotYetValid => warnings.push(l10n::tr("The certificate is not valid yet.", &[])),
        Validity::Valid | Validity::ExpiresSoon { .. } => {}
    }
    warnings
}

/// Whether `config` was written by the wizard: its first line starts with [`CONFIG_MARKER`] (a BOM ignored).
pub fn is_softether_config(config: &str) -> bool {
    config.trim_start_matches('\u{feff}').starts_with(CONFIG_MARKER)
}

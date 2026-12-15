//! The certificate chain of a TLS server, read with the system's curl (the SoftEther wizard, spec
//! `2026-12-15-softether-wizard-design.md`). One run, no retry (the user waits for it), no shell: a fixed argument
//! list after the shared base arguments (`-q`, `--proto =https`, no redirects, `--max-time`), then `--insecure`
//! (the certificate is only read here; the trust comes from the user's approval of its fingerprint),
//! `--output <null device>` (the platform's, given to [`CurlPeerCertificates::new`]) and `--write-out %{certs}`, whose PEM blocks are the chain. No credential is sent. The
//! host was checked by [`softether::valid_host`] and an IPv6 literal goes in brackets.
//!
//! The certificates count whenever curl printed them, even if the HTTP part failed afterwards: only the handshake
//! matters. Nothing here logs.

use super::http::CurlHttpClient;
use super::{CommandError, CommandRunner, Curl};
use macvpn_core::l10n::{self, Arg};
use macvpn_core::softether::{self, Field};
use macvpn_core::x509::{self, Certificate};

/// curl's `--max-time` for one read, in seconds.
pub const PEER_CERT_MAX_TIME: f64 = 15.0;

/// Why the chain could not be read.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum PeerCertError {
    /// The host or port did not pass the wizard's rules (curl was not run).
    InvalidHost,
    /// curl 6.
    HostNotFound,
    /// curl 7.
    Refused,
    /// curl 28, or the runner's own time limit.
    TimedOut,
    /// curl 35: the TLS handshake failed.
    NotTls,
    /// curl printed as much as the runner keeps (or more): the chain may be cut off, so none is returned.
    TooLarge,
    /// curl succeeded but printed no readable certificate (an older curl without `%{certs}`, or garbage).
    NoCertificate,
    /// Anything else: curl's exit code or the runner's error, for the message.
    Failed(String),
}

impl PeerCertError {
    /// The plain-words text shown above the wizard's buttons (a literal key per arm).
    pub fn message(&self) -> String {
        match self {
            PeerCertError::InvalidHost => Field::Host.message(),
            PeerCertError::HostNotFound => l10n::tr("The host name was not found. Check the spelling.", &[]),
            PeerCertError::Refused => {
                l10n::tr("Nothing answers on this port (connection refused). Check the port.", &[])
            }
            PeerCertError::TimedOut => l10n::tr("The server did not answer in time.", &[]),
            PeerCertError::NotTls => l10n::tr("The server on this port is not a TLS server. Check the port.", &[]),
            PeerCertError::NoCertificate => l10n::tr("The server sent no certificate.", &[]),
            PeerCertError::TooLarge => l10n::tr("The server sent too much certificate data.", &[]),
            PeerCertError::Failed(detail) => l10n::tr("The certificate could not be read (%@).", &[Arg::Str(detail)]),
        }
    }
}

impl std::fmt::Display for PeerCertError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(&self.message())
    }
}

impl std::error::Error for PeerCertError {}

/// Reads the certificate chain a TLS server presents (the leaf first). Behind a trait so app-core's tests can play
/// the server.
pub trait PeerCertificates: Send + Sync {
    /// The chain `host:port` presents, the leaf first. `host` must pass [`softether::valid_host`] and `port` must
    /// not be 0, otherwise [`PeerCertError::InvalidHost`] comes back without a connection.
    fn peer_certificates(&self, host: &str, port: u16) -> Result<Vec<Certificate>, PeerCertError>;
}

/// [`PeerCertificates`] over this OS' curl (see the module docs).
pub struct CurlPeerCertificates {
    runner: Box<dyn CommandRunner>,
    curl: Curl,
    user_agent: String,
    null_device: &'static str,
}

impl CurlPeerCertificates {
    /// The reader over `runner` (which brings the environment and the time limit) and the curl flavour. The
    /// response body (not needed) goes to `null_device`: `/dev/null` on macOS and Linux, `NUL` on Windows.
    pub fn new(runner: Box<dyn CommandRunner>, curl: Curl, user_agent: String, null_device: &'static str) -> Self {
        CurlPeerCertificates { runner, curl, user_agent, null_device }
    }

    fn arguments(&self, host: &str, port: u16) -> Vec<String> {
        let mut args =
            CurlHttpClient::base_arguments(None, PEER_CERT_MAX_TIME, &self.user_agent, &self.curl.extra_args);
        args.extend(["--insecure", "--output", self.null_device, "--write-out", "%{certs}", "--"].map(String::from));
        args.push(format!("https://{}:{port}/", softether::url_host(host)));
        args
    }
}

/// curl's exit code (no certificate printed) as an error.
fn exit_error(code: i32) -> PeerCertError {
    match code {
        6 => PeerCertError::HostNotFound,
        7 => PeerCertError::Refused,
        28 => PeerCertError::TimedOut,
        35 => PeerCertError::NotTls,
        code => PeerCertError::Failed(format!("curl {code}")),
    }
}

impl PeerCertificates for CurlPeerCertificates {
    fn peer_certificates(&self, host: &str, port: u16) -> Result<Vec<Certificate>, PeerCertError> {
        if !softether::valid_host(host) || port == 0 {
            return Err(PeerCertError::InvalidHost);
        }
        let result =
            self.runner.run(&self.curl.executable, &self.arguments(host, port), None).map_err(|e| match e {
                CommandError::TimedOut(_) => PeerCertError::TimedOut,
                other => PeerCertError::Failed(other.to_string()),
            })?;
        // The runners keep at most `MAX_PEM_BYTES` of output: at the limit the chain may be cut off.
        if result.stdout.len() >= x509::MAX_PEM_BYTES {
            return Err(PeerCertError::TooLarge);
        }
        let chain = x509::pem_certificates(&result.stdout);
        if !chain.is_empty() {
            return Ok(chain);
        }
        if result.exit_code != 0 {
            return Err(exit_error(result.exit_code));
        }
        Err(PeerCertError::NoCertificate)
    }
}

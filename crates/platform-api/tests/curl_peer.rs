//! Reading a TLS server's certificate chain with the system's curl (the SoftEther wizard): the fixed argument list
//! (no shell, `-k`, `--proto =https`, bracketed IPv6), the `%{certs}` parsing and curl's exit codes. Portable: a
//! scripted runner plays curl, nothing is started.

use macvpn_core::l10n::AppLanguage;
use macvpn_core::x509;
use macvpn_platform_api::curl::peer::{CurlPeerCertificates, PEER_CERT_MAX_TIME, PeerCertError, PeerCertificates};
use macvpn_platform_api::curl::{CommandError, CommandResult, CommandRunner, Curl};
use std::sync::{Arc, Mutex};

const SELF_SIGNED: &str = include_str!("../../core/tests/fixtures/certs/softether-self-signed.pem");
const CHAIN: &str = include_str!("../../core/tests/fixtures/certs/softether-chain.pem");

type Call = (String, Vec<String>, Option<String>);

#[derive(Default)]
struct Script {
    answer: Mutex<Option<Result<CommandResult, CommandError>>>,
    calls: Mutex<Vec<Call>>,
}

struct Runner(Arc<Script>);

impl CommandRunner for Runner {
    fn run(&self, exe: &str, args: &[String], stdin: Option<&str>) -> Result<CommandResult, CommandError> {
        self.0.calls.lock().unwrap().push((exe.to_string(), args.to_vec(), stdin.map(String::from)));
        self.0.answer.lock().unwrap().take().unwrap_or_else(|| Ok(CommandResult::exit(0)))
    }
}

fn reader(answer: Result<CommandResult, CommandError>) -> (CurlPeerCertificates, Arc<Script>) {
    reader_with_null_device(answer, "/dev/null")
}

fn reader_with_null_device(
    answer: Result<CommandResult, CommandError>,
    null_device: &'static str,
) -> (CurlPeerCertificates, Arc<Script>) {
    let script = Arc::new(Script { answer: Mutex::new(Some(answer)), calls: Mutex::default() });
    let curl = Curl {
        executable: "/usr/bin/curl".into(),
        extra_args: vec!["--ssl-revoke-best-effort"],
        private_dir: |_| Err("not used".into()),
        temp_base: || Err("not used".into()),
    };
    (CurlPeerCertificates::new(Box::new(Runner(script.clone())), curl, "MacVPN/test".into(), null_device), script)
}

/// curl's `%{certs}`: per certificate some `Name:value` lines, then `Cert:` directly followed by the PEM block.
fn certs_output(pem: &str) -> String {
    pem.split_inclusive("-----END CERTIFICATE-----\n")
        .map(|block| format!("Subject:CN = vpn.example.com\nIssuer:CN = x\nVersion:2\nCert:{block}"))
        .collect()
}

#[test]
fn one_fixed_curl_run_reads_the_chain_without_verification_or_credentials() {
    let (r, script) = reader(Ok(CommandResult::stdout(&certs_output(SELF_SIGNED))));
    assert_eq!(r.peer_certificates("vpn.example.com", 5555), Ok(x509::pem_certificates(SELF_SIGNED)));
    let calls = script.calls.lock().unwrap();
    assert_eq!(calls.len(), 1, "no retry");
    let (exe, args, stdin) = &calls[0];
    assert_eq!(exe, "/usr/bin/curl");
    assert_eq!(*stdin, None);
    assert_eq!(args[0], "-q", "no .curlrc");
    assert!(args.windows(2).any(|w| w == ["--proto", "=https"]));
    let i = args.iter().position(|a| a == "--max-time").unwrap();
    assert_eq!(args[i + 1], (PEER_CERT_MAX_TIME as i64).to_string());
    assert_eq!(args[i + 2], "--ssl-revoke-best-effort", "the flavour's extra arguments");
    let tail: Vec<&str> = args[args.len() - 7..].iter().map(String::as_str).collect();
    assert_eq!(
        tail,
        ["--insecure", "--output", "/dev/null", "--write-out", "%{certs}", "--", "https://vpn.example.com:5555/"]
    );
    assert!(!args.iter().any(|a| a == "--config" || a.contains("Authorization") || a == "--user"));
}

#[test]
fn the_body_goes_to_the_null_device_the_platform_names() {
    // Windows' reader passes `NUL`; platform-api itself has no OS cfg.
    let (r, script) = reader_with_null_device(Ok(CommandResult::stdout(&certs_output(SELF_SIGNED))), "NUL");
    r.peer_certificates("vpn.example.com", 5555).unwrap();
    let args = &script.calls.lock().unwrap()[0].1;
    assert!(args.windows(2).any(|w| w == ["--output", "NUL"]));
}

#[test]
fn an_ipv6_host_is_bracketed_in_the_url() {
    let (r, script) = reader(Ok(CommandResult::stdout(&certs_output(SELF_SIGNED))));
    r.peer_certificates("2001:db8::1", 443).unwrap();
    assert_eq!(script.calls.lock().unwrap()[0].1.last().unwrap(), "https://[2001:db8::1]:443/");
}

#[test]
fn a_chain_comes_back_in_the_servers_order() {
    let (r, _) = reader(Ok(CommandResult::stdout(&certs_output(CHAIN))));
    let chain = r.peer_certificates("vpn.example.com", 443).unwrap();
    assert_eq!(chain, x509::pem_certificates(CHAIN));
    assert_eq!(chain.len(), 2);
}

#[test]
fn certificates_read_before_a_later_failure_still_count() {
    // The handshake worked, then the HTTP part failed (curl 56): the chain is what was asked for.
    let (r, _) = reader(Ok(CommandResult { exit_code: 56, stdout: certs_output(SELF_SIGNED), stderr: String::new() }));
    assert_eq!(r.peer_certificates("vpn.example.com", 5555), Ok(x509::pem_certificates(SELF_SIGNED)));
}

#[test]
fn curl_failures_become_plain_errors() {
    for (code, expected) in [
        (6, PeerCertError::HostNotFound),
        (7, PeerCertError::Refused),
        (28, PeerCertError::TimedOut),
        (35, PeerCertError::NotTls),
        (47, PeerCertError::Failed("curl 47".into())),
    ] {
        let (r, _) = reader(Ok(CommandResult::exit(code)));
        assert_eq!(r.peer_certificates("vpn.example.com", 5555), Err(expected), "curl {code}");
    }
    let (r, _) = reader(Ok(CommandResult::stdout("Subject:garbage\nCert:-----BEGIN CERTIFICATE-----\n!!\n")));
    assert_eq!(r.peer_certificates("vpn.example.com", 5555), Err(PeerCertError::NoCertificate));
    let (r, _) = reader(Err(CommandError::TimedOut("/usr/bin/curl".into())));
    assert_eq!(r.peer_certificates("vpn.example.com", 5555), Err(PeerCertError::TimedOut));
}

#[test]
fn an_output_at_the_size_limit_is_refused_rather_than_a_cut_off_chain() {
    // The runners keep at most this much of curl's output: a chain that reaches the limit may have been cut off.
    let mut output = certs_output(CHAIN);
    output.push_str(&"x".repeat(x509::MAX_PEM_BYTES - output.len()));
    let (r, _) = reader(Ok(CommandResult::stdout(&output)));
    assert_eq!(r.peer_certificates("vpn.example.com", 5555), Err(PeerCertError::TooLarge));
    output.push('x');
    let (r, _) = reader(Ok(CommandResult { exit_code: 23, stdout: output, stderr: String::new() }));
    assert_eq!(r.peer_certificates("vpn.example.com", 5555), Err(PeerCertError::TooLarge));
}

#[test]
fn an_invalid_host_or_port_never_reaches_curl() {
    for (host, port) in [("vpn.example.com/x", 5555), ("-o /tmp/x", 5555), ("vpn.example.com", 0)] {
        let (r, script) = reader(Ok(CommandResult::exit(0)));
        assert_eq!(r.peer_certificates(host, port), Err(PeerCertError::InvalidHost), "{host}");
        assert!(script.calls.lock().unwrap().is_empty());
    }
}

#[test]
fn the_errors_say_what_to_check() {
    AppLanguage::set_thread_override(Some(AppLanguage::En));
    assert_eq!(PeerCertError::HostNotFound.message(), "The host name was not found. Check the spelling.");
    assert_eq!(PeerCertError::Refused.message(), "Nothing answers on this port (connection refused). Check the port.");
    assert_eq!(PeerCertError::TimedOut.message(), "The server did not answer in time.");
    assert_eq!(PeerCertError::NotTls.message(), "The server on this port is not a TLS server. Check the port.");
    assert_eq!(PeerCertError::NoCertificate.message(), "The server sent no certificate.");
    assert_eq!(PeerCertError::TooLarge.message(), "The server sent too much certificate data.");
    assert_eq!(PeerCertError::Failed("curl 47".into()).message(), "The certificate could not be read (curl 47).");
    assert_eq!(
        PeerCertError::InvalidHost.message(),
        "Enter the host name or IP address of the server (no https://, path or spaces)."
    );
    assert_eq!(PeerCertError::TimedOut.to_string(), PeerCertError::TimedOut.message());
    AppLanguage::set_thread_override(None);
}

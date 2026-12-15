//! A certificate failure of a connection the SoftEther wizard made (its config's first line is `# SoftEther:`)
//! says the approved certificate changed; every other connection keeps today's reason. The config is read only for
//! a certificate failure (the check is lazy).

use macvpn_app_core::failure_reason::{FailureKind, classify_with, plain};
use macvpn_core::l10n::AppLanguage;
use macvpn_core::softether::is_softether_config;
use std::cell::Cell;

const WIZARD: &str = "# SoftEther: vpn.example.com:5555 HUB SALES\nclient\n";
const OTHER: &str = "client\ndev tun\nremote vpn.example.com 1194\n";

fn lines(text: &[&str]) -> Vec<String> {
    text.iter().map(|s| s.to_string()).collect()
}

#[test]
fn a_wizard_connection_with_a_verify_error_gets_the_softether_reason() {
    AppLanguage::set_thread_override(Some(AppLanguage::En));
    let verify =
        lines(&["TLS: Initial packet", "VERIFY ERROR: depth=0, error=self-signed certificate: CN=vpn.example.com"]);
    let failed = lines(&["OpenSSL: error:0A000086:SSL routines::certificate verify failed"]);
    let mismatch = lines(&[
        "VERIFY X509NAME ERROR: CN=other.example.com, must be vpn.example.com",
        "OpenSSL: error:0A000086:SSL routines::certificate verify failed",
    ]);
    for log in [&verify, &failed, &mismatch] {
        assert_eq!(classify_with(log, || is_softether_config(WIZARD)), FailureKind::ApprovedCertificateChanged);
        assert_eq!(classify_with(log, || is_softether_config(OTHER)), FailureKind::CertificateProblem);
        // The config cannot be read.
        assert_eq!(classify_with(log, || false), FailureKind::CertificateProblem);
    }
    assert_eq!(
        plain(FailureKind::ApprovedCertificateChanged).as_deref(),
        Some(
            "The server's certificate changed or is not the approved one. Check with the server's administrator, then create the connection again."
        )
    );
    assert!(!FailureKind::ApprovedCertificateChanged.worth_retrying());
    AppLanguage::set_thread_override(None);
}

#[test]
fn the_softether_reason_in_hungarian() {
    AppLanguage::set_thread_override(Some(AppLanguage::Hu));
    assert_eq!(
        plain(FailureKind::ApprovedCertificateChanged).as_deref(),
        Some(
            "A szerver tanúsítványa megváltozott, vagy nem a jóváhagyott. Egyeztess a szerver rendszergazdájával, majd hozd létre újra a kapcsolatot."
        )
    );
    AppLanguage::set_thread_override(None);
}

#[test]
fn other_failures_never_read_the_config() {
    let read = Cell::new(false);
    let auth = lines(&["AUTH: Received control message: AUTH_FAILED"]);
    let kind = classify_with(&auth, || {
        read.set(true);
        is_softether_config(WIZARD)
    });
    assert_eq!(kind, FailureKind::AuthFailed);
    assert!(!read.get());
}

//! The SoftEther wizard's pure part (spec `2026-12-15-softether-wizard-design.md`): the form's rules, the VPN user
//! name, the generated OpenVPN config, the CA it pins and the approval warnings. The certificates are the
//! `fixtures/certs/softether-*.pem` test certificates (host `vpn.example.com`).

use macvpn_core::TargetOs;
use macvpn_core::l10n::AppLanguage;
use macvpn_core::models::{Connection, VPNKind};
use macvpn_core::nm_plan::{self, Caps, Input, NmValue};
use macvpn_core::softether::{
    ApprovedChain, CONFIG_MARKER, ChainError, DEFAULT_PORT, Field, FieldError, SoftEtherInput, approval_warnings,
    ca_choice, host_matches, is_softether_config, openvpn_config, url_host, valid_host, valid_hub, valid_user,
    vpn_user_name,
};
use macvpn_core::validators::OpenVPNValidator;
use macvpn_core::x509::{self, Certificate};
use std::collections::HashSet;
use std::path::Path;

const SELF_SIGNED: &str = include_str!("fixtures/certs/softether-self-signed.pem");
const SAN_ONLY: &str = include_str!("fixtures/certs/softether-san-only.pem");
const CHAIN: &str = include_str!("fixtures/certs/softether-chain.pem");
/// CA-issued, CN "SoftEther VPN Server", the host only in the SAN.
const CHAIN_SAN_ONLY: &str = include_str!("fixtures/certs/softether-chain-san-only.pem");
const DAY: i64 = 86_400;

fn english() {
    AppLanguage::set_thread_override(Some(AppLanguage::En));
}

fn input() -> SoftEtherInput {
    SoftEtherInput {
        name: "Office".into(),
        host: "vpn.example.com".into(),
        port: u32::from(DEFAULT_PORT),
        hub: "SALES".into(),
        user: "alice".into(),
        password: "pw".into(),
    }
}

fn fields(result: Result<macvpn_core::softether::ValidInput, Vec<FieldError>>) -> Vec<Field> {
    result.err().unwrap_or_default().into_iter().map(|e| e.field).collect()
}

// MARK: - Validation

#[test]
fn hosts_are_dns_names_or_ip_literals_without_scheme_path_or_spaces() {
    let longest = vec!["a"; 127].join("."); // 253 bytes
    for good in [
        "vpn.example.com",
        "VPN.Example.COM",
        "localhost",
        "a-b.example",
        "xn--bcher-kva.example",
        "192.0.2.10",
        "2001:db8::1",
        "::1",
        longest.as_str(),
    ] {
        assert!(valid_host(good), "{good}");
    }
    let too_long = vec!["a"; 128].join(".");
    let long_label = "a".repeat(64);
    for bad in [
        "",
        "https://vpn.example.com",
        "vpn.example.com/path",
        "vpn example.com",
        " vpn.example.com",
        "vpn.example.com:5555",
        "-vpn.example.com",
        "vpn-.example.com",
        "vpn..example.com",
        "vpn.example.com.",
        "user@vpn.example.com",
        "1.2.3",
        "192.0.2.256",
        "[2001:db8::1]",
        "fe80::1%en0",
        "bücher.example",
        too_long.as_str(),
        long_label.as_str(),
    ] {
        assert!(!valid_host(bad), "{bad}");
    }
}

#[test]
fn a_good_form_is_accepted_and_an_empty_name_becomes_the_host() {
    let ok = input().validate().unwrap();
    assert_eq!((ok.name.as_str(), ok.host.as_str(), ok.port), ("Office", "vpn.example.com", 5555));
    assert_eq!((ok.hub.as_str(), ok.user.as_str(), ok.password.as_str()), ("SALES", "alice", "pw"));
    let unnamed = SoftEtherInput { name: "   ".into(), password: String::new(), ..input() }.validate().unwrap();
    assert_eq!(unnamed.name, "vpn.example.com");
    assert_eq!(unnamed.password, "");
    let trimmed = SoftEtherInput { name: "  Office  ".into(), ..input() }.validate().unwrap();
    assert_eq!(trimmed.name, "Office");
}

#[test]
fn ports_are_1_to_65535() {
    for good in [1, 443, 5555, 65535] {
        assert!(SoftEtherInput { port: good, ..input() }.validate().is_ok(), "{good}");
    }
    for bad in [0, 65536, 70000] {
        assert_eq!(fields(SoftEtherInput { port: bad, ..input() }.validate()), [Field::Port], "{bad}");
    }
}

#[test]
fn the_hub_has_no_at_sign_no_whitespace_and_at_most_255_characters() {
    for good in ["SALES", "hub-1_2", "Értékesítés"] {
        assert!(SoftEtherInput { hub: good.into(), ..input() }.validate().is_ok(), "{good}");
    }
    assert!(valid_hub(&"h".repeat(255)));
    for bad in ["", "SA LES", "SALES@x", "\tSALES", "SALES\u{1}", "h".repeat(256).as_str()] {
        assert_eq!(fields(SoftEtherInput { hub: bad.into(), ..input() }.validate()), [Field::Hub], "{bad:?}");
    }
}

#[test]
fn the_user_name_has_no_at_sign_and_no_spaces_at_its_ends() {
    for good in ["alice", "Alice Smith", "a.b-c"] {
        assert!(SoftEtherInput { user: good.into(), ..input() }.validate().is_ok(), "{good}");
    }
    assert!(valid_user(&"u".repeat(255)));
    for bad in ["", " alice", "alice ", "alice@SALES", "\u{1}alice", "a\u{2028}b", "a\u{85}b", "u".repeat(256).as_str()]
    {
        assert_eq!(fields(SoftEtherInput { user: bad.into(), ..input() }.validate()), [Field::User], "{bad:?}");
    }
}

#[test]
fn every_bad_field_is_reported_in_form_order_with_its_text() {
    english();
    let bad = SoftEtherInput {
        name: "\u{7}".into(),
        host: "https://vpn.example.com".into(),
        port: 0,
        hub: "".into(),
        user: "alice@SALES".into(),
        password: "x".repeat(256),
    };
    let errors = bad.validate().unwrap_err();
    let order: Vec<Field> = errors.iter().map(|e| e.field).collect();
    assert_eq!(order, [Field::Name, Field::Host, Field::Port, Field::Hub, Field::User, Field::Password]);
    assert_eq!(errors[1].message, "Enter the host name or IP address of the server (no https://, path or spaces).");
    assert_eq!(errors[2].message, "The port must be a number from 1 to 65535.");
    assert_eq!(errors[3].message, "Enter the HUB name: no @ and no spaces, at most 255 characters.");
    assert_eq!(errors[4].message, "Enter the user name without @HUB and without spaces at the start or end.");
    assert_eq!(errors[0].message, "The name is too long or contains a control character.");
    assert_eq!(errors[5].message, "The password is too long or contains a control character.");
    assert_eq!(Field::Host.message(), errors[1].message);
}

#[test]
fn the_password_is_never_in_the_debug_text() {
    let form = SoftEtherInput { password: "s3cr3t-pw".into(), ..input() };
    let text = format!("{:?} {:?}", form, form.validate().unwrap());
    assert!(!text.contains("s3cr3t"), "{text}");
    assert!(text.contains("<redacted>"));
}

#[test]
fn the_host_is_trimmed_before_it_is_checked() {
    let ok = SoftEtherInput { host: " vpn.example.com ".into(), name: String::new(), ..input() }.validate().unwrap();
    assert_eq!(ok.host, "vpn.example.com");
    assert_eq!(ok.name, "vpn.example.com");
}

#[test]
fn a_name_of_only_decimal_or_hex_numbers_is_refused_because_resolvers_read_it_as_an_address() {
    for bad in ["0x7f.0.0.1", "0x7F000001", "127.1", "0x.0", "0177.0.0.1"] {
        assert!(!valid_host(bad), "{bad}");
    }
    for good in [
        "0xcafe.example.com",
        "vpn.0xc0.example.com",
        "0x.example.com",
        "0xg.example.com",
        "x0.example.com",
        "a0x1.example.com",
    ] {
        assert!(valid_host(good), "{good}");
    }
}

#[test]
fn the_length_limits_are_inclusive() {
    let label63 = format!("{}.example.com", "a".repeat(63));
    let label64 = format!("{}.example.com", "a".repeat(64));
    assert!(valid_host(&label63));
    assert!(!valid_host(&label64));

    let name255 = SoftEtherInput { name: "n".repeat(255), ..input() }.validate().unwrap();
    assert_eq!(name255.name.chars().count(), 255);
    assert_eq!(fields(SoftEtherInput { name: "n".repeat(256), ..input() }.validate()), [Field::Name]);

    assert!(SoftEtherInput { password: "p".repeat(255), ..input() }.validate().is_ok());
    assert_eq!(fields(SoftEtherInput { password: "p".repeat(256), ..input() }.validate()), [Field::Password]);
}

#[test]
fn the_password_follows_the_openvpn_management_rules() {
    english();
    for bad in ["pass\nword", "pass\rword", "\u{0}", "tab\tpw", "pw\u{7f}", "pw\u{85}", "pw\u{2028}"] {
        let errors = SoftEtherInput { password: bad.into(), ..input() }.validate().unwrap_err();
        assert_eq!(errors.iter().map(|e| e.field).collect::<Vec<_>>(), [Field::Password], "{bad:?}");
        assert_eq!(errors[0].message, "The password is too long or contains a control character.");
    }
    // Counted in UTF-8 bytes: 255 fit, 256 do not.
    let accented = format!("{}a", "é".repeat(127));
    assert_eq!(accented.len(), 255);
    assert!(SoftEtherInput { password: accented.clone(), ..input() }.validate().is_ok());
    assert_eq!(fields(SoftEtherInput { password: format!("{accented}a"), ..input() }.validate()), [Field::Password]);
}

#[test]
fn user_at_hub_fits_in_one_management_value() {
    english();
    // 127 + "@" + 127 = 255 bytes.
    let fits = SoftEtherInput { user: "u".repeat(127), hub: "h".repeat(127), ..input() };
    assert_eq!(vpn_user_name(&fits.user, &fits.hub).len(), 255);
    assert!(fits.validate().is_ok());
    let too_long = SoftEtherInput { user: "u".repeat(128), hub: "h".repeat(127), ..input() };
    let errors = too_long.validate().unwrap_err();
    assert_eq!(errors.iter().map(|e| e.field).collect::<Vec<_>>(), [Field::User]);
    assert_eq!(
        errors[0].message,
        "The user name and the HUB name together are too long (user@HUB: at most 255 bytes)."
    );
    // Counted in bytes: 85 three-byte characters + "@SALES" are 261 bytes but only 91 characters.
    let wide = SoftEtherInput { user: "€".repeat(85), ..input() };
    assert_eq!(fields(wide.validate()), [Field::User]);
    // A bad HUB is reported on the HUB only, not again on the user.
    let bad_hub = SoftEtherInput { user: "u".repeat(200), hub: "h a".repeat(30), ..input() };
    assert_eq!(fields(bad_hub.validate()), [Field::Hub]);
}

#[test]
fn the_vpn_user_name_and_the_url_host() {
    assert_eq!(vpn_user_name("alice", "SALES"), "alice@SALES");
    assert_eq!(url_host("vpn.example.com"), "vpn.example.com");
    assert_eq!(url_host("192.0.2.10"), "192.0.2.10");
    assert_eq!(url_host("2001:db8::1"), "[2001:db8::1]");
}

#[test]
fn the_form_arrives_as_camel_case_json_and_unknown_fields_are_refused() {
    let json = r#"{"name":"","host":"vpn.example.com","port":5555,"hub":"SALES","user":"alice","password":""}"#;
    let parsed: SoftEtherInput = serde_json::from_str(json).unwrap();
    assert_eq!(parsed.port, 5555);
    let extra = r#"{"name":"","host":"h","port":1,"hub":"H","user":"u","password":"","x":1}"#;
    assert!(serde_json::from_str::<SoftEtherInput>(extra).is_err());
}

fn certs(pem: &str) -> Vec<Certificate> {
    x509::pem_certificates(pem)
}

fn config_of(pem: &str) -> String {
    openvpn_config(&input().validate().unwrap(), &ApprovedChain::from_chain(&certs(pem), "vpn.example.com").unwrap())
}

// MARK: - CA choice

#[test]
fn the_pinned_ca_is_a_self_signed_leaf_itself_or_the_top_of_the_chain() {
    let leaf = certs(SELF_SIGNED);
    assert_eq!(ca_choice(&leaf), Ok(&leaf[0]));
    let chain = certs(CHAIN);
    assert_eq!(ca_choice(&chain), Ok(&chain[1]));
    // A self-signed leaf wins even if the server sent more after it.
    let mut padded = certs(SELF_SIGNED);
    padded.extend(certs(CHAIN));
    assert_eq!(ca_choice(&padded).map(|c| c.sha256.clone()), Ok(leaf[0].sha256.clone()));
    // A single certificate that is not self-signed: the server did not send its CA.
    assert_eq!(ca_choice(&chain[..1]), Err(ChainError::MissingCa));
    assert_eq!(ca_choice(&[]), Err(ChainError::NoCertificate));
    let approved = ApprovedChain::from_chain(&chain, "vpn.example.com").unwrap();
    assert_eq!(
        (approved.leaf.sha256.as_str(), approved.ca.sha256.as_str()),
        (chain[0].sha256.as_str(), chain[1].sha256.as_str())
    );
    assert_eq!(ApprovedChain::from_chain(&chain[..1], "vpn.example.com"), Err(ChainError::MissingCa));
}

#[test]
fn the_chain_errors_say_what_to_do() {
    english();
    assert_eq!(ChainError::NoCertificate.message(), "The server sent no certificate.");
    assert_eq!(
        ChainError::MissingCa.message(),
        "The server did not send its CA certificate, so the connection cannot be set up automatically. Write an OpenVPN config by hand instead."
    );
    assert_eq!(
        ChainError::NameNotInCommonName.message(),
        "The server's certificate is issued by a CA but does not carry this server name as its common name (CN), so the connection cannot be pinned to this server on every system. Write an OpenVPN config by hand instead."
    );
}

// MARK: - Generated config

#[test]
fn a_self_signed_server_gets_the_measured_config_with_verify_x509_name() {
    let leaf = &certs(SELF_SIGNED)[0];
    let expected = format!(
        "# SoftEther: vpn.example.com:5555 HUB SALES\n\
         client\n\
         dev tun\n\
         proto tcp-client\n\
         remote vpn.example.com 5555\n\
         nobind\n\
         auth-user-pass\n\
         verify-x509-name vpn.example.com name\n\
         data-ciphers AES-256-GCM:AES-128-GCM:AES-256-CBC:AES-128-CBC\n\
         data-ciphers-fallback AES-128-CBC\n\
         auth SHA1\n\
         <ca>\n\
         {}</ca>\n",
        x509::to_pem(&leaf.der)
    );
    assert_eq!(config_of(SELF_SIGNED), expected);
    assert!(!config_of(SELF_SIGNED).contains("persist-"));
}

#[test]
fn a_ca_issued_chain_pins_the_top_and_a_self_signed_san_only_leaf_has_no_verify_x509_name() {
    let chain = certs(CHAIN);
    let issued = config_of(CHAIN);
    assert!(issued.contains(&format!("<ca>\n{}</ca>\n", x509::to_pem(&chain[1].der))));
    assert!(!issued.contains(&x509::to_pem(&chain[0].der)));
    assert!(issued.contains("verify-x509-name vpn.example.com name\n"));
    // A self-signed leaf, CN "SoftEther VPN Server", the host only in the SAN: the exact <ca> pin alone.
    let san = config_of(SAN_ONLY);
    assert!(!san.contains("verify-x509-name"));
    assert!(san.contains(&format!("<ca>\n{}</ca>\n", x509::to_pem(&certs(SAN_ONLY)[0].der))));
    // The CN's own spelling goes into verify-x509-name (OpenVPN compares it exactly).
    let upper = SoftEtherInput { host: "VPN.EXAMPLE.COM".into(), ..input() }.validate().unwrap();
    let config = openvpn_config(&upper, &ApprovedChain::from_chain(&certs(SELF_SIGNED), "VPN.EXAMPLE.COM").unwrap());
    assert!(
        config.contains("remote VPN.EXAMPLE.COM 5555\nnobind\nauth-user-pass\nverify-x509-name vpn.example.com name\n")
    );
}

#[test]
fn an_ipv6_host_is_bracketed_only_in_the_comment() {
    let v6 = SoftEtherInput { host: "2001:db8::1".into(), ..input() }.validate().unwrap();
    let config = openvpn_config(&v6, &ApprovedChain::from_chain(&certs(SAN_ONLY), "2001:db8::1").unwrap());
    assert!(config.starts_with("# SoftEther: [2001:db8::1]:5555 HUB SALES\n"));
    assert!(config.contains("\nremote 2001:db8::1 5555\n"));
}

#[test]
fn the_generated_config_passes_the_openvpn_validator_on_every_os() {
    for pem in [SELF_SIGNED, SAN_ONLY, CHAIN] {
        let config = config_of(pem);
        for os in TargetOs::ALL {
            let result = OpenVPNValidator.validate_full_for(os, &config, &HashSet::new());
            assert_eq!(result.all_issues(), [], "{os:?}");
            assert!(result.risky.is_empty(), "{os:?}: {:?}", result.risky);
        }
    }
}

#[test]
fn linvpn_can_plan_the_generated_config() {
    let c = Connection::new("Office", VPNKind::Openvpn);
    let config = config_of(SELF_SIGNED);
    let caps = Caps::default();
    let input = Input {
        connection: &c,
        config: config.as_bytes(),
        user: "linvpn-dev",
        uid: 1001,
        runtime_dir: Path::new("/run/user/1001/linvpn/nm/u"),
        caps: &caps,
        client_cert: nm_plan::ImportedCert::None,
    };
    let plan = nm_plan::plan(&input).unwrap();
    let NmValue::StrDict(data) = &plan.settings["vpn"]["data"] else { panic!("no vpn data") };
    assert_eq!(data["connection-type"], "password");
    assert!(data["remote"].starts_with("vpn.example.com:5555"), "{}", data["remote"]);
}

#[test]
fn a_wizard_config_is_recognised_by_its_first_line() {
    assert!(is_softether_config(&config_of(SELF_SIGNED)));
    assert!(is_softether_config(&format!("\u{feff}{CONFIG_MARKER} x")));
    assert!(!is_softether_config("client\n# SoftEther: vpn.example.com:5555 HUB SALES\n"));
    assert!(!is_softether_config("client\ndev tun\n"));
}

// MARK: - Approval warnings

#[test]
fn host_names_match_the_cn_or_a_san_dns_name_with_a_leftmost_wildcard() {
    let se = &certs(SELF_SIGNED)[0];
    assert!(host_matches(se, "vpn.example.com") && host_matches(se, "VPN.example.com"));
    assert!(!host_matches(se, "other.example.com"));
    let san = &certs(SAN_ONLY)[0];
    assert!(host_matches(san, "vpn.example.com"));
    assert!(host_matches(san, "other.example.com"));
    assert!(!host_matches(san, "a.b.example.com"));
    assert!(!host_matches(san, "example.com"));
    assert!(!host_matches(san, "192.0.2.10"));
}

#[test]
fn the_warnings_name_self_signed_a_foreign_host_and_the_validity() {
    english();
    let self_signed = "Self-signed: only you can check that this is the right server. Compare the fingerprint with the server's administrator.";
    let chain = ApprovedChain::from_chain(&certs(SELF_SIGNED), "vpn.example.com").unwrap();
    let valid = chain.leaf.not_before + DAY;
    assert_eq!(approval_warnings(&chain, "vpn.example.com", valid), [self_signed]);
    assert_eq!(
        approval_warnings(&chain, "192.0.2.10", valid),
        [self_signed, "The certificate is not issued to 192.0.2.10."]
    );
    assert_eq!(
        approval_warnings(&chain, "vpn.example.com", chain.leaf.not_after + 1),
        [self_signed, "The certificate has expired."]
    );
    assert_eq!(
        approval_warnings(&chain, "vpn.example.com", chain.leaf.not_before - 1),
        [self_signed, "The certificate is not valid yet."]
    );
    let issued = ApprovedChain::from_chain(&certs(CHAIN), "vpn.example.com").unwrap();
    assert!(approval_warnings(&issued, "vpn.example.com", issued.leaf.not_before + DAY).is_empty());
}

#[test]
fn a_ca_issued_leaf_without_the_host_as_its_cn_is_refused() {
    // OpenVPN would accept any certificate of that CA: verify-x509-name checks only the CN, and peer-fingerprint
    // cannot be used because LinVPN's NetworkManager plugin refuses it.
    let chain = certs(CHAIN_SAN_ONLY);
    assert!(!chain[0].self_issued && host_matches(&chain[0], "vpn.example.com"));
    assert_eq!(ca_choice(&chain), Ok(&chain[1]));
    assert_eq!(ApprovedChain::from_chain(&chain, "vpn.example.com"), Err(ChainError::NameNotInCommonName));
    // The CN rule holds for a CA-issued leaf too: another host than its CN is refused.
    assert_eq!(ApprovedChain::from_chain(&certs(CHAIN), "192.0.2.10"), Err(ChainError::NameNotInCommonName));
    assert!(ApprovedChain::from_chain(&certs(CHAIN), "VPN.example.com").is_ok());
    // A self-signed leaf is pinned exactly by <ca>, so a SAN-only match is enough.
    assert!(ApprovedChain::from_chain(&certs(SAN_ONLY), "vpn.example.com").is_ok());
}

#[test]
fn a_wildcard_san_never_matches_an_ipv6_host() {
    let san = &certs(SAN_ONLY)[0];
    assert!(!host_matches(san, "2001:db8::1"));
    assert!(!host_matches(san, "2001:db8::example.com"));
}

#[test]
fn a_ca_issued_leaf_always_gets_verify_x509_name_so_the_config_fails_closed() {
    // Built by hand, past from_chain's CN check: openvpn_config still never leaves a CA-issued leaf unpinned.
    let chain = certs(CHAIN);
    let by_hand = ApprovedChain { leaf: chain[0].clone(), ca: chain[1].clone() };
    let other = SoftEtherInput { host: "other.example.com".into(), ..input() }.validate().unwrap();
    // The leaf's own CN, though it is not the host.
    assert!(openvpn_config(&other, &by_hand).contains("\nverify-x509-name vpn.example.com name\n"));
    // A CN that is not a plain host name (spaces) or no CN at all: the host, which can never match.
    let san = certs(CHAIN_SAN_ONLY);
    let spaced = ApprovedChain { leaf: san[0].clone(), ca: san[1].clone() };
    assert!(openvpn_config(&other, &spaced).contains("\nverify-x509-name other.example.com name\n"));
    let mut no_cn = chain[0].clone();
    no_cn.common_name = None;
    let unnamed = ApprovedChain { leaf: no_cn, ca: chain[1].clone() };
    assert!(
        openvpn_config(&input().validate().unwrap(), &unnamed).contains("\nverify-x509-name vpn.example.com name\n")
    );
    // A CN with a newline is never written: no directive can be injected.
    let mut evil = chain[0].clone();
    evil.common_name = Some("vpn.example.com\nroute 192.0.2.0 255.255.255.0".into());
    let config = openvpn_config(&other, &ApprovedChain { leaf: evil, ca: chain[1].clone() });
    assert!(config.contains("\nverify-x509-name other.example.com name\n"));
    assert!(!config.contains("\nroute "));
}

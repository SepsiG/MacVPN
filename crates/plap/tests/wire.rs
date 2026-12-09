//! The DLL's request and answer handling against the real protocol code (core `service_proto`) and the service's
//! pre-logon lines (helper `windows::prelogon`), so the two can never drift apart.
#![allow(non_snake_case)]

use WinVPNPLAP::wire::{self, Answer, FieldKind, Listing, Status};
use macvpn_core::managed::files::ManagedFile;
use macvpn_core::managed::scan::{FolderState, ManagedScan};
use macvpn_core::managed::scope::Scope;
use macvpn_core::service_proto::{self as proto, Response};
use macvpn_helper::windows::prelogon::{self, Phase, file_id};
use zeroize::Zeroizing;

#[test]
fn requests_are_what_the_service_reads() {
    let bytes = wire::encode_request(&["prelogon-up", "0123456789abcdef", "--lang", "hu"], b"username=a\npassword=b\n");
    let req = proto::read_request(&mut &bytes[..]).unwrap();
    assert_eq!(req.args, ["prelogon-up", "0123456789abcdef", "--lang", "hu"]);
    assert_eq!(&req.body[..], b"username=a\npassword=b\n");
}

#[test]
fn answers_are_what_the_service_writes() {
    let mut out = Vec::new();
    proto::write_response(
        &mut out,
        &Response { code: 1, stdout: b"x\n".to_vec(), stderr: "Hibás jelszó\n".as_bytes().to_vec() },
    )
    .unwrap();
    assert_eq!(
        wire::parse_response(&out),
        Some(Answer { code: 1, stdout: "x\n".into(), stderr: "Hibás jelszó\n".into() })
    );
    assert_eq!(wire::parse_response(&out[..out.len() - 1]), None);
}

#[test]
fn the_list_parses_what_the_service_renders() {
    let base = "client\nremote vpn.example.com 1194\nauth-user-pass\n";
    let files = vec![
        ManagedFile {
            scope: Scope::Common,
            name: "Mfa.ovpn".into(),
            folder: std::env::temp_dir(),
            content: Zeroizing::new(format!("{base}static-challenge \"Code please\" 1\n")),
        },
        ManagedFile {
            scope: Scope::Common,
            name: "Office.ovpn".into(),
            folder: std::env::temp_dir(),
            content: Zeroizing::new(base.to_string()),
        },
    ];
    let scan = ManagedScan { state: FolderState::Present, files, problems: Vec::new(), kept_items: Vec::new() };
    let list = prelogon::prepare(scan, &|_| false);
    let office = file_id("Office.ovpn");
    let text = prelogon::render_list(&list, Some((&office, &Phase::Connected)));
    let parsed: Listing = wire::parse_list(&text).unwrap();
    assert_eq!(parsed.problem, None);
    assert_eq!(parsed.active, Some((office.clone(), "connected".to_string())));
    assert_eq!(parsed.configs.len(), 2);
    assert_eq!(parsed.configs[0].name, "Mfa");
    assert_eq!(parsed.configs[0].fields, [FieldKind::User, FieldKind::Password, FieldKind::Code]);
    assert_eq!(parsed.configs[0].challenge, Some((true, "Code please".to_string())));
    assert_eq!(parsed.configs[1].file_id, office);
    assert_eq!(parsed.configs[1].challenge, None);
}

#[test]
fn a_problem_or_garbage_in_the_list() {
    assert_eq!(
        wire::parse_list("prelogon 1\nproblem Unsafe folder\n").unwrap().problem.as_deref(),
        Some("Unsafe folder")
    );
    assert!(wire::parse_list("prelogon 2\n").is_none());
    assert!(wire::parse_list("prelogon 1\nconfig nothex user x\n").is_none());
    assert!(wire::parse_list("prelogon 1\nconfig 0123456789abcdef user,telepathy X\n").is_none());
    // A name with spaces is the rest of the line.
    let l = wire::parse_list("prelogon 1\nconfig 0123456789abcdef - Head Office\n").unwrap();
    assert_eq!((l.configs[0].name.as_str(), l.configs[0].fields.len()), ("Head Office", 0));
}

#[test]
fn every_phase_parses() {
    for (phase, want) in [
        (Phase::Idle, Status::Idle),
        (Phase::Connecting, Status::Connecting),
        (Phase::Connected, Status::Connected),
        (
            Phase::NeedsResponse { echo: true, text: "Enter the code".into() },
            Status::NeedsResponse { echo: true, text: "Enter the code".into() },
        ),
        (Phase::Failed("AUTH_FAILED".into()), Status::Failed("AUTH_FAILED".into())),
    ] {
        assert_eq!(wire::parse_status(&phase.line()), Some(want));
    }
    assert_eq!(wire::parse_status("maybe\n"), None);
}

#[test]
fn the_up_body_is_what_the_service_parses() {
    let body = wire::up_body(&[(FieldKind::User, "alice"), (FieldKind::Password, "p w"), (FieldKind::Code, "123456")]);
    let s = prelogon::UpSecrets::parse(&body).unwrap();
    assert_eq!((&s.user[..], &s.pass[..], &s.otp[..]), (&b"alice"[..], &b"p w"[..], &b"123456"[..]));
    assert_eq!(prelogon::parse_respond(&wire::respond_body("654321")).as_deref().map(String::as_str), Some("654321"));
}

#[test]
fn values_with_line_breaks_never_inject_a_line() {
    let body = wire::up_body(&[(FieldKind::User, "alice\npassword=x")]);
    assert_eq!(&body[..], b"username=alicepassword=x\n");
}

#[test]
fn secret_bodies_are_built_in_one_allocation() {
    // A growing buffer would free unwiped copies of the secrets.
    let body = wire::up_body(&[(FieldKind::User, "alice"), (FieldKind::Password, "pa\nss"), (FieldKind::Code, "1")]);
    assert_eq!(&body[..], b"username=alice\npassword=pass\notp=1\n");
    assert_eq!(body.capacity(), body.len());
    let code = wire::respond_body("123456");
    assert_eq!(&code[..], b"response=123456\n");
    assert_eq!(code.capacity(), code.len());
}

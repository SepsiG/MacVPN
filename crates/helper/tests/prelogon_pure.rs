//! The pre-logon pure parts (spec 2026-12-09-win-prelogon-design.md, 3.2; plan R1, R6, R7, R8, R14).

use macvpn_core::managed::files::ManagedFile;
use macvpn_core::managed::scan::{FolderState, ManagedScan};
use macvpn_core::managed::scope::Scope;
use macvpn_core::mfa::AuthUIState;
use macvpn_helper::shared::status_json::{self, StatusLine};
use macvpn_helper::windows::prelogon::{
    self, Field, Phase, PrelogonList, UpSecrets, connection_id, file_id, render_status, up_frame,
};
use zeroize::Zeroizing;

fn file(name: &str, text: &str) -> ManagedFile {
    ManagedFile {
        scope: Scope::Common,
        name: name.into(),
        folder: std::env::temp_dir(),
        content: Zeroizing::new(text.into()),
    }
}

fn scan_of(files: Vec<ManagedFile>) -> ManagedScan {
    ManagedScan { state: FolderState::Present, files, problems: Vec::new(), kept_items: Vec::new() }
}

const USERPASS: &str = "client\ndev tun\nproto udp\nremote vpn.example.com 1194\nauth-user-pass\nnobind\n";

#[test]
fn ids_are_stable_and_shaped() {
    let a = file_id("Office.ovpn");
    assert_eq!(a.len(), 16);
    assert!(a.bytes().all(|b| b.is_ascii_hexdigit() && !b.is_ascii_uppercase()));
    assert_eq!(a, file_id("Office.ovpn"));
    assert_ne!(a, file_id("Home.ovpn"));
    let id = connection_id(&a);
    assert!(macvpn_helper::shared::cli::is_uuid(&id), "{id}");
    assert_eq!(id, id.to_ascii_uppercase());
    assert_eq!(&id[14..15], "8", "version 8");
    assert_eq!(id, connection_id(&a));
}

#[cfg(windows)]
#[test]
fn file_ids_ignore_case_like_windows_names() {
    assert_eq!(file_id("OFFICE.ovpn"), file_id("office.OVPN"));
}

#[test]
fn a_user_password_config_asks_for_both() {
    let list = prelogon::prepare(scan_of(vec![file("Office.ovpn", USERPASS)]), &|_| false);
    assert_eq!(list.folder_problem, None);
    assert_eq!(list.configs.len(), 1, "{:?}", list.skipped);
    let c = &list.configs[0];
    assert_eq!(c.name, "Office");
    assert_eq!(c.fields, [Field::User, Field::Password]);
    assert_eq!(c.file_id, file_id("Office.ovpn"));
    assert!(c.challenge.is_none());
}

#[test]
fn a_static_challenge_adds_the_code_field() {
    let text = format!("{USERPASS}static-challenge \"Enter the code\" 1\n");
    let list = prelogon::prepare(scan_of(vec![file("Mfa.ovpn", &text)]), &|_| false);
    let c = &list.configs[0];
    assert_eq!(c.fields, [Field::User, Field::Password, Field::Code]);
    let ch = c.challenge.as_ref().unwrap();
    assert_eq!((ch.text.as_str(), ch.echo), ("Enter the code", true));
}

#[test]
fn credential_files_are_stripped_and_management_lines_disabled() {
    let text = "client\nremote vpn.example.com 1194\nauth-user-pass creds.txt\nmanagement 127.0.0.1 25340\n";
    let list = prelogon::prepare(scan_of(vec![file("Gui.ovpn", text)]), &|_| false);
    let c = &list.configs[0];
    assert_eq!(c.fields, [Field::User, Field::Password]);
    assert!(!c.config.contains("creds.txt"));
    assert!(c.config.contains("# [disabled on import] management"));
}

#[test]
fn risky_invalid_and_non_openvpn_files_are_left_out_with_a_reason() {
    let risky = "client\nremote vpn.example.com 1194\nup /bin/evil\n";
    let wg = "[Interface]\nPrivateKey = aGVsbG8=\n";
    let list = prelogon::prepare(
        scan_of(vec![file("Risky.ovpn", risky), file("Wg.conf", wg), file("Broken.ovpn", "remote\n")]),
        &|_| false,
    );
    assert!(list.configs.is_empty());
    assert_eq!(list.skipped.len(), 3, "{:?}", list.skipped);
    assert!(
        list.skipped
            .iter()
            .all(|s| s.starts_with("Risky.ovpn: ") || s.starts_with("Wg.conf: ") || s.starts_with("Broken.ovpn: "))
    );
}

#[test]
fn an_unsafe_folder_lists_nothing_and_says_why() {
    let mut scan = scan_of(vec![file("Office.ovpn", USERPASS)]);
    scan.state = FolderState::Untrusted;
    let list = prelogon::prepare(scan, &|_| false);
    assert!(list.configs.is_empty());
    assert_eq!(list.folder_problem.as_deref(), Some("The pre-logon folder has unsafe permissions"));
    let mut absent = scan_of(Vec::new());
    absent.state = FolderState::Absent;
    let none = prelogon::prepare(absent, &|_| false);
    assert_eq!((none.folder_problem, none.configs.len()), (None, 0));
}

#[test]
fn the_list_renders_as_lines() {
    let text = format!("{USERPASS}static-challenge \"Enter the code\" 0\n");
    let list = prelogon::prepare(scan_of(vec![file("Mfa.ovpn", &text), file("Office.ovpn", USERPASS)]), &|_| false);
    let id = file_id("Mfa.ovpn");
    let office = file_id("Office.ovpn");
    assert_eq!(
        prelogon::render_list(&list, Some((&office, &Phase::Connected))),
        format!(
            "prelogon 1\nactive {office} connected\nconfig {id} user,password,code Mfa\nchallenge {id} 0 Enter the code\nconfig {office} user,password Office\n"
        )
    );
    let problem = PrelogonList { folder_problem: Some("bad\nfolder".into()), skipped: Vec::new(), configs: Vec::new() };
    assert_eq!(prelogon::render_list(&problem, None), "prelogon 1\nproblem bad folder\n");
}

#[test]
fn up_secrets_parse_known_lines_once() {
    let s = UpSecrets::parse(b"username=alice\npassword=pw\notp=123456\n").unwrap();
    assert_eq!(
        (&s.user[..], &s.pass[..], &s.otp[..], &s.keypass[..]),
        (&b"alice"[..], &b"pw"[..], &b"123456"[..], &b""[..])
    );
    assert!(UpSecrets::parse(b"").is_some());
    for bad in [&b"username=a\nusername=b\n"[..], b"psk=x\n", b"username=a", b"password=a\0b\n"] {
        assert!(UpSecrets::parse(bad).is_none(), "{}", String::from_utf8_lossy(bad));
    }
}

#[test]
fn the_up_frame_packs_a_static_challenge() {
    let text = format!("{USERPASS}static-challenge \"Enter the code\" 1\n");
    let list = prelogon::prepare(scan_of(vec![file("Mfa.ovpn", &text)]), &|_| false);
    let c = &list.configs[0];
    let s = UpSecrets::parse(b"username=alice\npassword=pw\notp=123456\n").unwrap();
    let frame = up_frame(c, &s).unwrap();
    let (config, secrets) = macvpn_helper::shared::framing::parse_framed(&frame, true).unwrap();
    assert_eq!(&config[..], c.config.as_bytes());
    assert_eq!(&secrets.user[..], b"alice");
    assert!(secrets.packed);
    assert_eq!(&secrets.pass[..], b"SCRV1:cHc=:MTIzNDU2");
    let missing = UpSecrets::parse(b"username=alice\npassword=pw\n").unwrap();
    assert_eq!(up_frame(c, &missing).unwrap_err(), "Fill in every field");
}

#[test]
fn the_up_frame_is_built_in_one_allocation() {
    // A buffer that grows frees unwiped copies of the config and the secrets: it is sized once, exactly.
    let mfa = format!("{USERPASS}static-challenge \"Enter the code\" 1\n");
    let keyed = format!("{USERPASS}askpass\n");
    let list = prelogon::prepare(
        scan_of(vec![file("Keyed.ovpn", &keyed), file("Mfa.ovpn", &mfa), file("Plain.ovpn", USERPASS)]),
        &|_| false,
    );
    assert_eq!(list.configs.len(), 3, "{:?}", list.skipped);
    let s = UpSecrets::parse(b"username=alice\npassword=pw\nkeypass=kp\notp=123456\n").unwrap();
    for c in &list.configs {
        let frame = up_frame(c, &s).unwrap();
        assert_eq!(frame.len(), frame.capacity(), "{}", c.name);
    }
}

#[test]
fn the_phase_follows_the_engine_and_the_bridge() {
    let challenge = AuthUIState::parse(
        br#"{"v":1,"seq":2,"state":"challenge","method":"crv1","text":"Enter the code","echo":true}"#,
    )
    .unwrap();
    let webauth =
        AuthUIState::parse(br#"{"v":1,"seq":2,"state":"webauth","url":"https://sso.example.com/x"}"#).unwrap();
    assert_eq!(prelogon::phase(None, None, None), Phase::Idle);
    assert_eq!(prelogon::phase(Some("Wrong password"), None, None), Phase::Failed("Wrong password".into()));
    assert_eq!(prelogon::phase(None, Some("connected"), Some(&challenge)), Phase::Connected);
    assert_eq!(prelogon::phase(None, Some("connecting"), None), Phase::Connecting);
    assert_eq!(
        prelogon::phase(None, Some("connecting"), Some(&challenge)),
        Phase::NeedsResponse { echo: true, text: "Enter the code".into() }
    );
    assert_eq!(
        prelogon::phase(None, Some("connecting"), Some(&webauth)),
        Phase::Failed("Web sign-in is not available on the sign-in screen".into())
    );
    assert_eq!(prelogon::phase(None, Some("failed"), None), Phase::Failed("The connection dropped".into()));
    assert_eq!(Phase::NeedsResponse { echo: false, text: "a\r\nb".into() }.line(), "needs-response 0 a  b\n");
    assert_eq!(Phase::Idle.line(), "idle\n");
}

#[test]
fn the_status_marker_is_the_last_key_and_nothing_else_changes() {
    let line = |id: &str| StatusLine {
        id: id.into(),
        kind: "openvpn".into(),
        state: "connected",
        iface: "WinVPN0f1e2d3c".into(),
        ip: "10.8.0.2".into(),
        since: Some("1765000000".into()),
        dns: Some("vpn"),
    };
    let a = "0F1E2D3C-4B5A-6978-8796-A5B4C3D2E1F0";
    let b = "1F1E2D3C-4B5A-6978-8796-A5B4C3D2E1F0";
    let lines = [line(a), line(b)];
    assert_eq!(render_status(&lines, None), status_json::render(&lines));
    let marked = render_status(&lines, Some((b, "Office \"HQ\"\\")));
    let plain = status_json::render(&lines);
    let expected = plain.replacen(r#""dns":"vpn"}]"#, r#""dns":"vpn","prelogon":"Office \"HQ\"\\"}]"#, 1);
    assert_eq!(marked, expected);
    let parsed = macvpn_core::status::parse_status(&marked).unwrap();
    assert_eq!(parsed[1].prelogon.as_deref(), Some("Office \"HQ\"\\"));
    assert_eq!(render_status(&[], Some((a, "x"))), "[]\n");
}

#[test]
fn respond_bodies_carry_one_code() {
    assert_eq!(prelogon::parse_respond(b"response=123456\n").as_deref().map(String::as_str), Some("123456"));
    for bad in [&b""[..], b"response=\n", b"kind=crv1\nresponse=1\n", b"response=1", b"response=1\0\n"] {
        assert!(prelogon::parse_respond(bad).is_none(), "{}", String::from_utf8_lossy(bad));
    }
}

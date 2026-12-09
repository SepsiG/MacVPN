//! Building the managed catalog payload.
#![cfg(feature = "vault")]

mod common;

use common::TempDir;
use macvpn_core::catalog::payload::validate_payload;
use macvpn_core::managed::payload::{KeptFile, ManagedFile, build_payload};
use macvpn_core::managed::scope::{Scope, item_id};
use macvpn_core::models::VPNKind;
use std::fs;
use zeroize::Zeroizing;

const OVPN: &str = "client\nremote vpn.example.com 1194\nauth-user-pass\n";

fn file(dir: &std::path::Path, scope: Scope, name: &str, content: &str) -> ManagedFile {
    fs::create_dir_all(dir).unwrap();
    fs::write(dir.join(name), content).unwrap();
    ManagedFile { scope, name: name.into(), folder: dir.to_path_buf(), content: Zeroizing::new(content.into()) }
}

#[test]
fn every_importable_file_becomes_one_connection() {
    let tmp = TempDir::new();
    let files = vec![
        file(tmp.path(), Scope::Common, "Office.ovpn", OVPN),
        file(tmp.path(), Scope::User, "Mine.ovpn", "client\nremote a 1194\nmanagement 127.0.0.1 1\n"),
    ];
    let built = build_payload(&files, &[], &|_| true);
    assert!(built.problems.is_empty(), "{:?}", built.problems);
    let names: Vec<_> = built.payload.connections.iter().map(|c| c.name.as_str()).collect();
    assert_eq!(names, ["Office", "Mine"]);
    assert_eq!(built.payload.connections[0].id, item_id(&Scope::Common, "Office.ovpn"));
    assert_eq!(built.payload.connections[0].kind, VPNKind::Openvpn);
    assert!(built.payload.connections[1].config.contains("# [disabled on import] management"));
    validate_payload(&built.payload).unwrap();
}

#[test]
fn credential_files_are_never_read() {
    let tmp = TempDir::new();
    fs::create_dir_all(tmp.path()).unwrap();
    fs::write(tmp.path().join("auth.txt"), "user\npass\n").unwrap();
    let files = vec![file(tmp.path(), Scope::User, "A.ovpn", "client\nremote a 1194\nauth-user-pass auth.txt\n")];
    let built = build_payload(&files, &[], &|_| true);
    let config = &built.payload.connections[0].config;
    assert!(config.lines().any(|l| l == "auth-user-pass"));
    assert!(!config.contains("auth.txt") && !config.contains("user\npass"));
}

#[test]
fn a_broken_file_is_skipped_and_reported_and_the_rest_imports() {
    let tmp = TempDir::new();
    let files = vec![
        file(tmp.path(), Scope::Common, "Bad.ovpn", "client\nremote a 1194\nplugin x.so\n"),
        file(tmp.path(), Scope::Common, "Good.ovpn", OVPN),
    ];
    let built = build_payload(&files, &[], &|_| true);
    assert_eq!(built.payload.connections.len(), 1);
    let failed: Vec<_> = built.problems.iter().map(|p| p.file.as_str()).collect();
    assert_eq!(failed, ["Bad.ovpn"]);
    assert_eq!(built.failed_items, vec![item_id(&Scope::Common, "Bad.ovpn")]);
}

#[test]
fn two_files_with_the_same_stem_get_distinct_names() {
    let tmp = TempDir::new();
    let user = tmp.path().join("u");
    let files =
        vec![file(tmp.path(), Scope::Common, "Office.ovpn", OVPN), file(&user, Scope::User, "Office.ovpn", OVPN)];
    let built = build_payload(&files, &[], &|_| true);
    let names: Vec<_> = built.payload.connections.iter().map(|c| c.name.as_str()).collect();
    assert_eq!(names, ["Office", "Office (2)"]);
    validate_payload(&built.payload).unwrap();
}

#[test]
fn kept_items_are_passed_through_with_the_failed_ones() {
    let tmp = TempDir::new();
    let unread = KeptFile { scope: Scope::User, name: "Unreadable.ovpn".into() };
    let files = vec![file(tmp.path(), Scope::Common, "Bad.ovpn", "client\nremote a 1194\nplugin x.so\n")];
    let built = build_payload(&files, std::slice::from_ref(&unread), &|_| true);
    assert_eq!(built.failed_items, vec![unread.item_id(), item_id(&Scope::Common, "Bad.ovpn")]);
}

#[test]
fn a_referenced_file_that_fails_the_check_is_reported_and_not_imported() {
    let tmp = TempDir::new();
    fs::create_dir_all(tmp.path()).unwrap();
    let pem = "-----BEGIN CERTIFICATE-----\nAAAA\n-----END CERTIFICATE-----\n";
    fs::write(tmp.path().join("ca.crt"), pem).unwrap();
    let files = vec![file(tmp.path(), Scope::Common, "A.ovpn", "client\nremote a 1194\nca ca.crt\n")];
    let built = build_payload(&files, &[], &|p| !p.ends_with("ca.crt"));
    assert!(built.payload.connections.is_empty());
    assert_eq!(built.problems.len(), 1);
    assert!(built.problems[0].reason.contains("ca.crt"), "{:?}", built.problems);
    assert_eq!(built.failed_items, vec![item_id(&Scope::Common, "A.ovpn")]);
    let allowed = build_payload(&files, &[], &|_| true);
    assert_eq!(allowed.payload.connections.len(), 1, "{:?}", allowed.problems);
}

/// Two files can share an item id (names that differ only in case on a case-sensitive volume where ids ignore
/// case, or two non-UTF-8 names that read the same): the first imports, the second is reported and changes nothing,
/// so the payload stays valid and the rest of the folder still syncs.
#[test]
fn a_second_file_with_the_same_item_id_is_reported_and_the_rest_imports() {
    let tmp = TempDir::new();
    let other = tmp.path().join("other");
    let same = "Office\u{FFFD}.ovpn";
    let files = vec![
        file(tmp.path(), Scope::Common, same, OVPN),
        file(&other, Scope::Common, same, "client\nremote b 1194\n"),
        file(tmp.path(), Scope::Common, "Home.ovpn", OVPN),
    ];
    let built = build_payload(&files, &[], &|_| true);
    let names: Vec<_> = built.payload.connections.iter().map(|c| c.name.as_str()).collect();
    assert_eq!(names, ["Home", "Office\u{FFFD}"]);
    assert!(built.payload.connections[1].config.contains("vpn.example.com"), "the first file wins");
    assert_eq!(built.problems.len(), 1, "{:?}", built.problems);
    assert_eq!(built.problems[0].file, same);
    assert_eq!(built.problems[0].reason, "Another file has the same name");
    validate_payload(&built.payload).unwrap();
}

/// A file with the item id of a file the scan could not read is reported: the kept connection stays as it is.
#[test]
fn a_file_with_the_item_id_of_a_kept_file_is_reported_and_the_kept_one_stays() {
    let tmp = TempDir::new();
    let kept = KeptFile { scope: Scope::Common, name: "Office.ovpn".into() };
    let files = vec![file(tmp.path(), Scope::Common, "Office.ovpn", OVPN)];
    let built = build_payload(&files, std::slice::from_ref(&kept), &|_| true);
    assert!(built.payload.connections.is_empty());
    assert_eq!(built.problems.len(), 1, "{:?}", built.problems);
    assert!(built.failed_items.contains(&kept.item_id()));
}

/// A common file that is kept (unreadable or broken) keeps its name: the user's file of the same name is
/// "Office (2)", as when both import, never a second "Office".
#[test]
fn a_kept_or_broken_common_file_keeps_its_name_against_the_users_file() {
    let tmp = TempDir::new();
    let user = tmp.path().join("u");
    let kept = KeptFile { scope: Scope::Common, name: "Office.ovpn".into() };
    let mine = vec![file(&user, Scope::User, "Office.ovpn", OVPN)];
    let built = build_payload(&mine, &[kept], &|_| true);
    let names: Vec<_> = built.payload.connections.iter().map(|c| c.name.as_str()).collect();
    assert_eq!(names, ["Office (2)"]);

    let files = vec![
        file(tmp.path(), Scope::Common, "Office.ovpn", "client\nremote a 1194\nplugin x.so\n"),
        file(&user, Scope::User, "Office.ovpn", OVPN),
    ];
    let built = build_payload(&files, &[], &|_| true);
    let names: Vec<_> = built.payload.connections.iter().map(|c| c.name.as_str()).collect();
    assert_eq!(names, ["Office (2)"]);
}

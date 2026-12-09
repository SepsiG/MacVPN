//! Reading the managed folder.
#![cfg(feature = "vault")]

mod common;

use common::TempDir;
use macvpn_core::managed::payload::KeptFile;
use macvpn_core::managed::scan::{FolderState, scan};
use macvpn_core::managed::scope::{Scope, item_id};
use std::fs;
use std::path::Path;

fn always(_: &Path) -> std::io::Result<bool> {
    Ok(true)
}

#[test]
fn common_files_then_the_users_own_and_nothing_else() {
    let tmp = TempDir::new();
    let root = tmp.path().join("Managed");
    fs::create_dir_all(root.join("alice")).unwrap();
    fs::create_dir_all(root.join("bob")).unwrap();
    fs::create_dir_all(root.join("alice").join("deeper")).unwrap();
    fs::write(root.join("Office.ovpn"), "client\nremote a 1194\n").unwrap();
    fs::write(root.join(".hidden.ovpn"), "x").unwrap();
    fs::write(root.join("alice").join("Mine.ovpn"), "client\nremote b 1194\n").unwrap();
    fs::write(root.join("bob").join("Bob.ovpn"), "client\nremote c 1194\n").unwrap();
    fs::write(root.join("alice").join("deeper").join("No.ovpn"), "x").unwrap();
    let s = scan(&root, "alice", &always, &|_| true);
    assert_eq!(s.state, FolderState::Present);
    let got: Vec<_> = s.files.iter().map(|f| (f.scope, f.name.as_str())).collect();
    assert_eq!(got, [(Scope::Common, "Office.ovpn"), (Scope::User, "Mine.ovpn")]);
    assert!(s.problems.is_empty());
}

#[test]
fn a_missing_folder_is_absent() {
    let tmp = TempDir::new();
    assert_eq!(scan(&tmp.path().join("nope"), "alice", &always, &|_| true).state, FolderState::Absent);
}

#[test]
fn an_untrusted_folder_is_reported_and_read_no_further() {
    let tmp = TempDir::new();
    let root = tmp.path().join("Managed");
    fs::create_dir_all(&root).unwrap();
    fs::write(root.join("Office.ovpn"), "client\nremote a 1194\n").unwrap();
    let s = scan(&root, "alice", &|_: &Path| Ok(false), &|_| true);
    assert_eq!(s.state, FolderState::Untrusted);
    assert!(s.files.is_empty());
    assert_eq!(s.problems.len(), 1);
}

#[test]
fn an_untrusted_file_is_skipped_alone() {
    let tmp = TempDir::new();
    let root = tmp.path().join("Managed");
    fs::create_dir_all(&root).unwrap();
    fs::write(root.join("A.ovpn"), "client\nremote a 1194\n").unwrap();
    fs::write(root.join("B.ovpn"), "client\nremote b 1194\n").unwrap();
    let s = scan(&root, "alice", &|p: &Path| Ok(!p.ends_with("B.ovpn")), &|_| true);
    assert_eq!(s.files.iter().map(|f| f.name.as_str()).collect::<Vec<_>>(), ["A.ovpn"]);
    assert_eq!(s.problems[0].file, "B.ovpn");
}

#[test]
fn a_file_over_one_megabyte_is_refused() {
    let tmp = TempDir::new();
    let root = tmp.path().join("Managed");
    fs::create_dir_all(&root).unwrap();
    fs::write(root.join("Big.ovpn"), vec![b'#'; 1_048_577]).unwrap();
    let s = scan(&root, "alice", &always, &|_| true);
    assert!(s.files.is_empty());
    assert_eq!(s.problems[0].file, "Big.ovpn");
}

#[test]
fn only_config_files_are_read_and_the_rest_is_ignored_silently() {
    let tmp = TempDir::new();
    let root = tmp.path().join("Managed");
    fs::create_dir_all(&root).unwrap();
    for (name, text) in [
        ("A.ovpn", "client\nremote a 1194\nca ca.crt\n"),
        ("B.CONF", "x"),
        ("c.sstp", "x"),
        ("ca.crt", "-----BEGIN CERTIFICATE-----"),
        ("user.key", "k"),
        ("auth.txt", "u\np"),
        ("notes.txt", "hello"),
    ] {
        fs::write(root.join(name), text).unwrap();
    }
    // The ignored names are never opened: this check would flag them as unreadable or untrusted.
    let s = scan(
        &root,
        "alice",
        &|p: &Path| {
            let name = p.file_name().and_then(|n| n.to_str()).unwrap_or_default();
            assert!(matches!(name, "Managed" | "A.ovpn" | "B.CONF" | "c.sstp"), "{name} was checked");
            Ok(true)
        },
        &|_| true,
    );
    assert_eq!(s.files.iter().map(|f| f.name.as_str()).collect::<Vec<_>>(), ["A.ovpn", "B.CONF", "c.sstp"]);
    assert!(s.problems.is_empty());
    assert!(s.kept_items.is_empty());
}

#[test]
fn the_connections_of_files_that_could_not_be_used_are_kept() {
    let tmp = TempDir::new();
    let root = tmp.path().join("Managed");
    fs::create_dir_all(&root).unwrap();
    fs::write(root.join("Untrusted.ovpn"), "x").unwrap();
    fs::write(root.join("Big.ovpn"), vec![b'#'; 1_048_577]).unwrap();
    fs::write(root.join("Binary.ovpn"), [0xff, 0xfe, 0x00]).unwrap();
    fs::write(root.join("Fine.ovpn"), "client\nremote a 1194\n").unwrap();
    let s = scan(&root, "alice", &|p: &Path| Ok(!p.ends_with("Untrusted.ovpn")), &|_| true);
    let mut kept: Vec<_> = s.kept_items.iter().map(KeptFile::item_id).collect();
    kept.sort();
    let mut expected: Vec<_> =
        ["Untrusted.ovpn", "Big.ovpn", "Binary.ovpn"].iter().map(|n| item_id(&Scope::Common, n)).collect();
    expected.sort();
    assert_eq!(kept, expected);
    assert_eq!(s.files.len(), 1);
    assert_eq!(s.problems.len(), 3);
}

#[test]
fn an_untrusted_user_folder_keeps_its_connections_without_reading_them() {
    let tmp = TempDir::new();
    let root = tmp.path().join("Managed");
    fs::create_dir_all(root.join("alice")).unwrap();
    fs::write(root.join("Office.ovpn"), "client\nremote a 1194\n").unwrap();
    fs::write(root.join("alice").join("Mine.ovpn"), "client\nremote b 1194\n").unwrap();
    fs::write(root.join("alice").join("ca.crt"), "x").unwrap();
    let s = scan(&root, "alice", &|p: &Path| Ok(!p.ends_with("alice")), &|_| true);
    assert_eq!(s.state, FolderState::Present);
    assert_eq!(s.files.iter().map(|f| f.name.as_str()).collect::<Vec<_>>(), ["Office.ovpn"]);
    assert_eq!(s.kept_items, vec![KeptFile { scope: Scope::User, name: "Mine.ovpn".into() }]);
    assert_eq!(s.problems.len(), 1);
    assert_eq!(s.problems[0].file, "alice");
}

#[cfg(unix)]
#[test]
fn a_folder_that_cannot_be_listed_is_unreadable_and_not_empty() {
    use std::os::unix::fs::PermissionsExt;
    let tmp = TempDir::new();
    let root = tmp.path().join("Managed");
    fs::create_dir_all(&root).unwrap();
    fs::write(root.join("Office.ovpn"), "client\nremote a 1194\n").unwrap();
    fs::set_permissions(&root, fs::Permissions::from_mode(0o000)).unwrap();
    // A superuser can list it anyway.
    let listable = fs::read_dir(&root).is_ok();
    let s = scan(&root, "alice", &always, &|_| true);
    fs::set_permissions(&root, fs::Permissions::from_mode(0o755)).unwrap();
    if !listable {
        assert_eq!(s.state, FolderState::Unreadable);
        assert!(s.files.is_empty());
        assert_eq!(s.problems.len(), 1);
    }
}

#[cfg(unix)]
#[test]
fn an_unreadable_user_folder_stops_the_scan_too() {
    use std::os::unix::fs::PermissionsExt;
    let tmp = TempDir::new();
    let root = tmp.path().join("Managed");
    fs::create_dir_all(root.join("alice")).unwrap();
    fs::write(root.join("alice").join("Mine.ovpn"), "x").unwrap();
    fs::set_permissions(root.join("alice"), fs::Permissions::from_mode(0o000)).unwrap();
    let listable = fs::read_dir(root.join("alice")).is_ok();
    let s = scan(&root, "alice", &always, &|_| true);
    fs::set_permissions(root.join("alice"), fs::Permissions::from_mode(0o755)).unwrap();
    if !listable {
        assert_eq!(s.state, FolderState::Unreadable);
    }
}

#[test]
fn a_file_that_fails_the_check_of_the_opened_descriptor_is_kept() {
    let tmp = TempDir::new();
    let root = tmp.path().join("Managed");
    fs::create_dir_all(&root).unwrap();
    fs::write(root.join("Swapped.ovpn"), "client\nremote a 1194\n").unwrap();
    let s = scan(&root, "alice", &always, &|_| false);
    assert!(s.files.is_empty());
    assert_eq!(s.kept_items, vec![KeptFile { scope: Scope::Common, name: "Swapped.ovpn".into() }]);
    assert_eq!(s.problems.len(), 1);
}

#[cfg(unix)]
#[test]
fn a_link_named_like_the_user_is_a_refusal_not_no_user_folder() {
    let tmp = TempDir::new();
    let root = tmp.path().join("Managed");
    let elsewhere = tmp.path().join("elsewhere");
    fs::create_dir_all(&root).unwrap();
    fs::create_dir_all(&elsewhere).unwrap();
    fs::write(elsewhere.join("Mine.ovpn"), "client\nremote b 1194\n").unwrap();
    std::os::unix::fs::symlink(&elsewhere, root.join("alice")).unwrap();
    let s = scan(&root, "alice", &always, &|_| true);
    assert_eq!(s.state, FolderState::Unreadable);
    assert!(s.files.is_empty());
    assert_eq!(s.problems.len(), 1);
    assert_eq!(s.problems[0].file, "alice");
    // A link with another name is just ignored.
    std::fs::remove_file(root.join("alice")).unwrap();
    std::os::unix::fs::symlink(&elsewhere, root.join("bob")).unwrap();
    assert_eq!(scan(&root, "alice", &always, &|_| true).state, FolderState::Present);
}

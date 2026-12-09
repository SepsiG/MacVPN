//! The pre-logon folder's name is reserved: the managed scan never treats it as a user's folder, and the scan and
//! the credential-line stripping are available without the `vault` feature (the WinVPN Service uses them).

mod common;

use common::TempDir;
use macvpn_core::managed::files::strip_credential_files;
use macvpn_core::managed::scan::{FolderState, scan};
use macvpn_core::managed::scope::{RESERVED_FOLDERS, is_reserved, user_folder_matches};
use std::fs;

#[test]
fn prelogon_is_the_one_reserved_name() {
    assert_eq!(RESERVED_FOLDERS, ["prelogon"]);
    assert!(is_reserved("prelogon"));
    assert!(!is_reserved("prelogon2"));
    assert!(!is_reserved("alice"));
}

#[test]
fn reserved_names_compare_like_file_names() {
    assert_eq!(is_reserved("PreLogon"), macvpn_core::fsx::NAMES_CASE_INSENSITIVE);
    if macvpn_core::fsx::NAMES_CASE_INSENSITIVE {
        assert!(!user_folder_matches("PreLogon", "prelogon"));
    }
}

#[test]
fn a_user_named_prelogon_never_gets_the_prelogon_folder() {
    assert!(!user_folder_matches("prelogon", "prelogon"));
    assert!(user_folder_matches("alice", "alice"));
}

#[test]
fn the_scan_skips_the_prelogon_folder_for_a_user_of_that_name() {
    let tmp = TempDir::new();
    let root = tmp.path().join("Managed");
    fs::create_dir_all(root.join("prelogon")).unwrap();
    fs::write(root.join("common.ovpn"), "client\nremote vpn.example.com 1194\n").unwrap();
    fs::write(root.join("prelogon").join("secret.ovpn"), "client\nremote vpn.example.com 1194\n").unwrap();
    let all = |_: &std::path::Path| -> std::io::Result<bool> { Ok(true) };
    let found = scan(&root, "prelogon", &all, &|_| true);
    assert_eq!(found.state, FolderState::Present);
    let names: Vec<&str> = found.files.iter().map(|f| f.name.as_str()).collect();
    assert_eq!(names, ["common.ovpn"]);
}

#[test]
fn credential_files_are_stripped_in_every_build() {
    assert_eq!(&*strip_credential_files("client\nauth-user-pass creds.txt\n"), "client\nauth-user-pass\n");
}

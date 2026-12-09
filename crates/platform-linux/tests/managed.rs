//! The managed folder's location and the login name its per-user sub-folder is named after.
#![cfg(target_os = "linux")]

use macvpn_platform_api::Platform;
use macvpn_platform_linux::LinPlatform;
use std::path::PathBuf;
use std::process::Command;

#[test]
fn the_managed_root_is_under_etc() {
    let expected = PathBuf::from("/etc/linvpn/managed");
    assert_eq!(LinPlatform::new(false).managed_root(), Some(expected.clone()));
    assert_eq!(LinPlatform::new(true).managed_root(), Some(expected));
}

#[test]
fn the_login_name_is_the_accounts_short_name() {
    let name = LinPlatform::new(false).system().login_name().expect("a login name");
    assert!(!name.is_empty());
    // `id -un`: the uid's entry in the user database, as the app reads it.
    let out = Command::new("id").arg("-un").output().unwrap();
    assert_eq!(name, String::from_utf8(out.stdout).unwrap().trim());
}

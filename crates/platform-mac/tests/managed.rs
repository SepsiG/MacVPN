//! The managed folder's location and the login name its per-user sub-folder is named after.
#![cfg(target_os = "macos")]

use macvpn_platform_api::Platform;
use macvpn_platform_mac::api::MacPlatform;
use std::path::PathBuf;
use std::process::Command;

#[test]
fn the_managed_root_is_the_system_application_support_folder() {
    let expected = PathBuf::from("/Library/Application Support/MacVPN/Managed");
    assert_eq!(MacPlatform::new(false).managed_root(), Some(expected.clone()));
    assert_eq!(MacPlatform::new(true).managed_root(), Some(expected));
}

#[test]
fn the_login_name_is_the_accounts_short_name() {
    let name = MacPlatform::new(false).system().login_name().expect("a login name");
    assert!(!name.is_empty());
    // `id -un`: the uid's entry in the user database, as the app reads it.
    let out = Command::new("/usr/bin/id").arg("-un").output().unwrap();
    assert_eq!(name, String::from_utf8(out.stdout).unwrap().trim());
}

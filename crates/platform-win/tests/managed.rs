//! The managed folder's location and the login name its per-user sub-folder is named after. Runs over SSH too (no
//! logon credentials needed).
#![cfg(windows)]

use macvpn_platform_api::Platform;
use macvpn_platform_win::WinPlatform;
use std::process::Command;

#[test]
fn the_managed_root_is_under_program_data() {
    let expected = macvpn_winsys::known::program_data().unwrap().join("WinVPN-Managed");
    assert!(expected.is_absolute());
    assert_eq!(WinPlatform::new(false).managed_root(), Some(expected.clone()));
    assert_eq!(WinPlatform::new(true).managed_root(), Some(expected));
}

#[test]
fn the_login_name_is_the_account_name_without_the_domain() {
    let name = WinPlatform::new(false).system().login_name().expect("a login name");
    assert!(!name.is_empty());
    assert!(!name.contains('\\') && !name.contains('@'), "{name}");
    // `whoami` prints `domain\name` (lower-cased).
    let out = Command::new("whoami").output().unwrap();
    let whoami = String::from_utf8(out.stdout).unwrap();
    let whoami = whoami.trim().rsplit('\\').next().unwrap().to_owned();
    assert!(name.eq_ignore_ascii_case(&whoami), "{name} vs {whoami}");
}

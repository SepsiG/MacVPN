use macvpn_platform_linux::pure::portal::{dark_from_color_scheme, only_remote_uris, paths_from_uris};
use std::path::PathBuf;

#[test]
fn color_scheme_values() {
    assert_eq!(dark_from_color_scheme(1), Some(true));
    assert_eq!(dark_from_color_scheme(2), Some(false));
    assert_eq!(dark_from_color_scheme(0), None);
    assert_eq!(dark_from_color_scheme(7), None);
}

#[test]
fn file_uris_only_percent_decoded() {
    assert_eq!(
        paths_from_uris(&["file:///home/ann/Office%20VPN.ovpn".into(), "file:///tmp/%C3%A1.conf".into()]),
        vec![PathBuf::from("/home/ann/Office VPN.ovpn"), PathBuf::from("/tmp/á.conf")]
    );
    // Other schemes, hosts, relative or broken escapes are dropped.
    assert!(
        paths_from_uris(&[
            "https://example.com/a.ovpn".into(),
            "file://host/a.ovpn".into(),
            "file:relative.ovpn".into(),
            "file:///a%2".into(),
            "file:///a%00b".into(),
        ])
        .is_empty()
    );
}

/// GNOME Files hands over a share it opened itself as `smb://…` (or `sftp://`, `dav://`): no path the app can read.
/// The panel then says to mount the share first instead of doing nothing.
#[test]
fn a_share_location_without_a_local_path_is_recognized() {
    assert!(only_remote_uris(&["smb://fileserver/Team/acme.macvpncatalog".into()]));
    assert!(only_remote_uris(&["sftp://host/home/ann/acme.macvpncatalog".into(), "dav://host/x".into()]));
    // A file URI of another host is remote too; `localhost` is this computer (dropped as before, nothing to say).
    assert!(only_remote_uris(&["file://fileserver/Team/acme.macvpncatalog".into()]));
    assert!(!only_remote_uris(&["file://localhost/home/ann/acme.macvpncatalog".into()]));
    // A local file (a mounted share's folder included) is a path; cancelled is nothing to say.
    assert!(!only_remote_uris(
        &["file:///run/user/1000/gvfs/smb-share:server=fs,share=team/acme.macvpncatalog".into()]
    ));
    assert!(!only_remote_uris(&["file:///mnt/team/acme.macvpncatalog".into(), "smb://fileserver/Team/b".into()]));
    assert!(!only_remote_uris(&[]));
    assert!(!only_remote_uris(&["file:relative.ovpn".into()]));
}

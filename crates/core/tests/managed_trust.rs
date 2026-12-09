//! The managed folder's trust rule.
#![cfg(feature = "vault")]

#[cfg(unix)]
mod unix {
    use macvpn_core::managed::trust::{Meta, chain_is_trusted, is_trusted};
    use std::path::Path;

    fn m(uid: u32, gid: u32, mode: u32) -> Meta {
        Meta { uid, gid, mode, symlink: false }
    }

    #[test]
    fn root_owned_and_not_writable_by_others_is_trusted() {
        assert!(chain_is_trusted(&[m(0, 0, 0o755), m(0, 0, 0o755), m(0, 1000, 0o640)]));
    }

    #[test]
    fn any_weak_link_breaks_the_chain() {
        assert!(!chain_is_trusted(&[m(0, 0, 0o755), m(501, 20, 0o755)]), "user-owned folder");
        assert!(!chain_is_trusted(&[m(0, 0, 0o757)]), "world writable");
        assert!(!chain_is_trusted(&[m(0, 1000, 0o775)]), "group writable by a user group");
        assert!(!chain_is_trusted(&[m(0, 0, 0o775)]), "group writable, even by root's group");
        assert!(!chain_is_trusted(&[m(0, 80, 0o775)]), "group writable, even by macOS admin");
        assert!(!chain_is_trusted(&[Meta { symlink: true, ..m(0, 0, 0o755) }]), "symlink");
        assert!(!chain_is_trusted(&[]), "nothing to check");
    }

    #[test]
    fn real_paths() {
        let root = Path::new("/usr");
        assert!(is_trusted(root, Path::new("/usr/bin")).unwrap());
    }

    /// A user-owned folder whose whole path has no symlink fails for its owner, not for a link on the way.
    #[test]
    fn a_user_owned_folder_without_symlinks_is_untrusted() {
        let base = std::fs::canonicalize(std::env::temp_dir()).unwrap();
        let tmp = base.join(format!("managed-trust-{}", std::process::id()));
        std::fs::create_dir_all(&tmp).unwrap();
        let mut walk = std::path::PathBuf::new();
        for part in tmp.components() {
            walk.push(part);
            assert!(!std::fs::symlink_metadata(&walk).unwrap().file_type().is_symlink(), "{walk:?}");
        }
        assert!(!is_trusted(&tmp, &tmp).unwrap());
        std::fs::remove_dir_all(&tmp).unwrap();
    }

    #[test]
    fn a_relative_path_is_untrusted() {
        assert!(!is_trusted(Path::new("usr"), Path::new("usr/bin")).unwrap());
    }

    /// The system's own folders (no ACL entries, nobody but the owner writes) pass, so the rule is not too strict
    /// for a real managed root such as `/Library/Application Support`.
    #[cfg(target_os = "macos")]
    #[test]
    fn the_real_macos_chain_passes() {
        let p = Path::new("/Library/Application Support");
        assert!(is_trusted(p, p).unwrap());
    }

    #[cfg(target_os = "macos")]
    #[test]
    fn only_a_write_class_allow_acl_entry_is_refused() {
        use macvpn_core::managed::trust::has_allow_acl;
        let base = std::fs::canonicalize(std::env::temp_dir()).unwrap();
        let dir = base.join(format!("managed-acl-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let chmod = |entry: &str| {
            let status = std::process::Command::new("/bin/chmod").args(["+a", entry]).arg(&dir).status().unwrap();
            assert!(status.success());
        };
        assert!(!has_allow_acl(&dir).unwrap(), "no ACL");
        chmod("everyone allow read,readattr,readextattr,readsecurity,list,search");
        assert!(!has_allow_acl(&dir).unwrap(), "a read-only allow entry is accepted");
        chmod("everyone deny write");
        assert!(!has_allow_acl(&dir).unwrap(), "a deny entry is accepted");
        for write in
            ["write", "append", "delete", "delete_child", "writesecurity", "chown", "writeattr", "writeextattr"]
        {
            let single = base.join(format!("managed-acl-{}-{write}", std::process::id()));
            std::fs::create_dir_all(&single).unwrap();
            let status = std::process::Command::new("/bin/chmod")
                .args(["+a", &format!("everyone allow {write}")])
                .arg(&single)
                .status()
                .unwrap();
            assert!(status.success(), "{write}");
            assert!(has_allow_acl(&single).unwrap(), "{write} is refused");
            std::fs::remove_dir_all(&single).unwrap();
        }
        std::fs::remove_dir_all(&dir).unwrap();
    }
}

#[cfg(windows)]
#[test]
fn system32_is_trusted_and_temp_is_not() {
    use macvpn_core::managed::trust::is_trusted;
    let sys = std::path::PathBuf::from(std::env::var("SystemRoot").unwrap()).join("System32").join("kernel32.dll");
    assert!(is_trusted(&sys, &sys).unwrap());
    let tmp = std::env::temp_dir().join(format!("managed-trust-{}.txt", std::process::id()));
    std::fs::write(&tmp, "x").unwrap();
    assert!(!is_trusted(&tmp, &tmp).unwrap());
    std::fs::remove_file(&tmp).unwrap();
}

/// Under `C:\ProgramData`, which lets Users add files and folders, an administrator-owned tree passes with its
/// own root as the root; a folder the user created in their profile does not.
#[cfg(windows)]
#[test]
fn a_tree_below_program_data_is_judged_from_its_root_down() {
    use macvpn_core::managed::trust::is_trusted;
    let root = std::path::PathBuf::from(std::env::var("ProgramData").unwrap()).join("Microsoft");
    let inner = root.join("Windows").join("Start Menu");
    assert!(is_trusted(&root, &inner).unwrap());
    let mine = std::env::temp_dir().join(format!("managed-trust-{}", std::process::id()));
    std::fs::create_dir_all(&mine).unwrap();
    assert!(!is_trusted(&mine, &mine).unwrap());
    std::fs::remove_dir_all(&mine).unwrap();
}

#[cfg(windows)]
mod verbatim {
    use macvpn_core::managed::payload::{ManagedFile, build_payload};
    use macvpn_core::managed::scope::Scope;
    use macvpn_core::managed::trust::{is_trusted, without_verbatim_disk};
    use std::path::{Path, PathBuf};
    use zeroize::Zeroizing;

    #[test]
    fn a_verbatim_drive_path_becomes_a_plain_one_and_nothing_else_changes() {
        let plain = |p: &str| without_verbatim_disk(Path::new(p));
        assert_eq!(plain(r"\\?\C:\Windows\System32"), PathBuf::from(r"C:\Windows\System32"));
        assert_eq!(plain(r"\\?\c:\"), PathBuf::from(r"c:\"));
        assert_eq!(plain(r"\\?\C:"), PathBuf::from(r"C:"));
        for unchanged in [
            r"C:\Windows",
            r"\\?\UNC\server\share\a",
            r"\\server\share\a",
            r"\\.\C:\a",
            r"\\?\Volume{1}\a",
            r"\\?\CC:\a",
        ] {
            assert_eq!(plain(unchanged), PathBuf::from(unchanged), "{unchanged}");
        }
    }

    #[test]
    fn verbatim_paths_are_judged_like_plain_ones() {
        let windows = PathBuf::from(r"C:\Windows");
        let kernel = Path::new(r"\\?\C:\Windows\System32\kernel32.dll");
        assert!(is_trusted(&windows, kernel).unwrap());
        let temp = std::env::temp_dir().join(format!("managed-verbatim-{}.txt", std::process::id()));
        std::fs::write(&temp, "x").unwrap();
        let verbatim = std::fs::canonicalize(&temp).unwrap();
        assert!(verbatim.to_string_lossy().starts_with(r"\\?\"));
        assert!(!is_trusted(&verbatim, &verbatim).unwrap());
        std::fs::remove_file(&temp).unwrap();
        // Other verbatim, UNC and device forms stay refused (or unreadable): never trusted.
        for other in [r"\\?\UNC\server\share\a", r"\\.\C:\Windows"] {
            assert!(!is_trusted(Path::new(other), Path::new(other)).unwrap_or(false), "{other}");
        }
    }

    /// The importer hands the reference hook a canonical (verbatim) path: with the real check, a referenced file in
    /// an admin-owned folder is accepted and one in the user's temp folder is refused.
    #[test]
    fn the_real_check_works_as_the_reference_hook() {
        let system = PathBuf::from(std::env::var("SystemRoot").unwrap());
        let ca = system.join("System32").join("drivers").join("etc").join("hosts");
        let config = Zeroizing::new(format!("client\nremote a 1194\nca {}\n", ca.display()));
        let file = ManagedFile { scope: Scope::Common, name: "A.ovpn".into(), folder: system.clone(), content: config };
        // `hosts` is no certificate, so the import fails on its format: but only after the real check accepted
        // the (verbatim) path, which is what this proves.
        let accepted = std::cell::Cell::new(None);
        let built = build_payload(&[file], &[], &|p| {
            let ok = is_trusted(&system, p).unwrap_or(false);
            accepted.set(Some(ok));
            ok
        });
        assert_eq!(accepted.get(), Some(true));
        assert_eq!(built.problems.len(), 1);
        assert!(built.problems[0].reason.contains("expected format") || built.problems[0].reason.contains("formátum"));
        let temp = std::env::temp_dir().join(format!("managed-ref-{}", std::process::id()));
        std::fs::create_dir_all(&temp).unwrap();
        std::fs::write(temp.join("ca.crt"), "-----BEGIN CERTIFICATE-----\nAAAA\n-----END CERTIFICATE-----\n").unwrap();
        let file = ManagedFile {
            scope: Scope::Common,
            name: "B.ovpn".into(),
            folder: temp.clone(),
            content: Zeroizing::new("client\nremote a 1194\nca ca.crt\n".into()),
        };
        let built = build_payload(&[file], &[], &|p| is_trusted(&temp, p).unwrap_or(false));
        assert!(built.payload.connections.is_empty(), "a user-owned referenced file is refused");
        assert_eq!(built.problems.len(), 1);
        std::fs::remove_dir_all(&temp).unwrap();
    }
}

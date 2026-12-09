//! `C:\ProgramData\WinVPN-Managed` (managed folder spec, sections 2 and 3): administrators copy VPN configs there
//! and every user's WinVPN imports them. Any user may create folders in ProgramData, so the service (SYSTEM)
//! creates this one at start with [`Protection::AdminsUsersRead`] before a user can plant it.
//!
//! An existing folder is left as it is: it is in order when it is a real directory (no reparse point) owned by
//! SYSTEM or Administrators that nobody else can change (`acl_check::is_admin_only_below`, the rule the app applies
//! to the managed files; users may read). One that is not in order is **not** repaired (it may hold planted
//! files or links): the service logs one line and runs normally, and the app ignores the folder by its own check.
//! The MSI does not create the folder (Windows Installer would follow a planted junction).

use macvpn_winsys::acl_check;
use macvpn_winsys::file::{self, Protection};
use macvpn_winsys::sid::Sid;
use std::io;
use std::path::{Path, PathBuf};
use windows_sys::Win32::Storage::FileSystem::FILE_ATTRIBUTE_DIRECTORY;

/// What [`ensure`] found or did.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum State {
    /// The folder was missing and is now created with [`Protection::AdminsUsersRead`].
    Created,
    /// The folder existed and is in order.
    InOrder,
    /// The folder exists but is not in order (a reparse point, not a directory, another owner, or someone else
    /// may change it). Left as it is.
    Unsafe,
}

/// The service's line for `result` in `service.log`, `None` when there is nothing to say.
pub fn log_line(result: &io::Result<State>) -> Option<String> {
    match result {
        Ok(State::Created) => Some("WinVPN-Managed created".to_string()),
        Ok(State::InOrder) => None,
        Ok(State::Unsafe) => Some("WinVPN-Managed has unsafe permissions; managed configs are ignored".to_string()),
        Err(e) => Some(format!("WinVPN-Managed cannot be checked or created ({:?})", e.kind())),
    }
}

/// The production folder: `%ProgramData%\WinVPN-Managed`.
pub(crate) fn root() -> io::Result<PathBuf> {
    Ok(macvpn_winsys::known::program_data()?.join("WinVPN-Managed"))
}

/// The production folder, as SYSTEM: [`root`], owned by SYSTEM or Administrators.
pub fn ensure() -> io::Result<State> {
    ensure_at(&root()?, &[Sid::local_system(), Sid::builtin_administrators()])
}

/// `root` created with [`Protection::AdminsUsersRead`] when missing, then checked (a folder created by someone
/// else in between is checked like any existing one): a real directory, the owner one of `owners`, and nobody but
/// SYSTEM, Administrators, TrustedInstaller and `owners` can change it. The tests pass the user that runs them as
/// `owners`.
pub fn ensure_at(root: &Path, owners: &[Sid]) -> io::Result<State> {
    let created = match file::open_metadata(root, false) {
        Err(e) if e.kind() == io::ErrorKind::NotFound => {
            match file::create_dir(root, Some(Protection::AdminsUsersRead)) {
                Ok(()) => true,
                Err(e) if e.kind() == io::ErrorKind::AlreadyExists => false,
                Err(e) => return Err(e),
            }
        }
        Err(e) => return Err(e),
        Ok(_) => false,
    };
    Ok(match (is_in_order(root, owners)?, created) {
        (true, true) => State::Created,
        (true, false) => State::InOrder,
        (false, _) => State::Unsafe,
    })
}

/// `root` itself (never a link's target) is a directory, not a reparse point, owned by one of `owners`, and only
/// the trusted SIDs (with `owners`) can change it.
pub(crate) fn is_in_order(root: &Path, owners: &[Sid]) -> io::Result<bool> {
    let f = file::open_metadata(root, false)?;
    let info = file::info(&f)?;
    if info.reparse_tag.is_some() || info.attributes & FILE_ATTRIBUTE_DIRECTORY == 0 || !owners.contains(&info.owner) {
        return Ok(false);
    }
    drop(f);
    acl_check::is_admin_only_below_trusting(root, root, owners)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn temp(name: &str) -> PathBuf {
        std::env::temp_dir().join(format!("winvpn-managed-{name}-{}", uuid::Uuid::new_v4()))
    }

    /// A fresh path in `C:\ProgramData`, where the real folder lives (a standard user may create folders there),
    /// removed with what is in it on drop. Not the temp folder: the profile folders above it may grant another
    /// account full control (a test machine's maintainer), which the ancestor rule rightly refuses.
    struct InProgramData(PathBuf);

    impl InProgramData {
        fn new(name: &str) -> InProgramData {
            let base = macvpn_winsys::known::program_data().unwrap();
            InProgramData(base.join(format!("winvpn-managed-test-{name}-{}", uuid::Uuid::new_v4())))
        }
    }

    impl Drop for InProgramData {
        /// The test user owns the folder but may hold no ACE in it (AdminsUsersRead), and ProgramData grants no
        /// delete-child: it first grants itself full control (an owner may always change the DACL).
        fn drop(&mut self) {
            if let Ok(me) = Sid::current_user() {
                let _ = std::process::Command::new(r"C:\Windows\System32\icacls.exe")
                    .arg(&self.0)
                    .args(["/grant", &format!("*{me}:(OI)(CI)(F)"), "/q"])
                    .status();
            }
            let _ = std::fs::remove_dir_all(&self.0);
        }
    }

    fn me() -> Vec<Sid> {
        vec![Sid::current_user().unwrap()]
    }

    fn admins() -> Vec<Sid> {
        vec![Sid::local_system(), Sid::builtin_administrators()]
    }

    /// Grants `BUILTIN\Users` modify on `path` (an explicit ACE next to what is there).
    fn grant_users_modify(path: &Path) {
        let status = std::process::Command::new(r"C:\Windows\System32\icacls.exe")
            .arg(path)
            .args(["/grant", "*S-1-5-32-545:(OI)(CI)(M)", "/q"])
            .status()
            .unwrap();
        assert!(status.success());
    }

    #[test]
    fn a_missing_folder_is_created_users_read_and_then_left_as_it_is() {
        let dir = InProgramData::new("new");
        let root = dir.0.clone();
        assert_eq!(ensure_at(&root, &me()).unwrap(), State::Created);
        let f = file::open_metadata(&root, false).unwrap();
        assert!(file::has_protection(&f, Protection::AdminsUsersRead, true).unwrap());
        drop(f);
        // The next start finds it in order and changes nothing.
        assert_eq!(ensure_at(&root, &me()).unwrap(), State::InOrder);
        // Owned by this user, it is not in order for the service (SYSTEM or Administrators only).
        assert_eq!(ensure_at(&root, &admins()).unwrap(), State::Unsafe);
    }

    #[test]
    fn an_existing_admin_only_folder_of_another_shape_is_in_order() {
        // An administrator's own folder (here: private to its owner and SYSTEM, with a file) is accepted as it is.
        let dir = InProgramData::new("existing");
        let root = dir.0.clone();
        file::create_dir(&root, Some(Protection::Private)).unwrap();
        std::fs::write(root.join("office.ovpn"), b"client\n").unwrap();
        assert_eq!(ensure_at(&root, &me()).unwrap(), State::InOrder);
        let f = file::open_metadata(&root, false).unwrap();
        assert!(file::has_protection(&f, Protection::Private, true).unwrap(), "not changed");
    }

    #[test]
    fn an_existing_folder_others_can_change_is_unsafe_and_not_repaired() {
        let root = temp("bad");
        file::create_dir(&root, Some(Protection::Private)).unwrap();
        std::fs::write(root.join("planted.ovpn"), b"client\n").unwrap();
        grant_users_modify(&root);
        assert_eq!(ensure_at(&root, &me()).unwrap(), State::Unsafe);
        // Not repaired: the DACL and the files stay.
        let f = file::open_metadata(&root, false).unwrap();
        assert!(!file::has_protection(&f, Protection::Private, true).unwrap());
        assert!(!file::has_protection(&f, Protection::AdminsUsersRead, true).unwrap());
        drop(f);
        assert!(root.join("planted.ovpn").exists());
        std::fs::remove_dir_all(&root).unwrap();
        // A file at the name is no directory.
        let file_root = temp("file");
        std::fs::write(&file_root, b"x").unwrap();
        assert_eq!(ensure_at(&file_root, &me()).unwrap(), State::Unsafe);
        std::fs::remove_file(&file_root).unwrap();
    }

    #[test]
    fn a_junction_is_never_followed() {
        let base = temp("junction");
        std::fs::create_dir(&base).unwrap();
        let target = base.join("target");
        file::create_dir(&target, Some(Protection::Private)).unwrap();
        let link = base.join("link");
        file::create_dir(&link, Some(Protection::Private)).unwrap();
        file::make_junction_for_tests(&link, &format!(r"\??\{}", target.display())).unwrap();
        assert_eq!(ensure_at(&link, &me()).unwrap(), State::Unsafe);
        assert_eq!(std::fs::read_dir(&target).unwrap().count(), 0);
        std::fs::remove_dir(&link).unwrap();
        std::fs::remove_dir_all(&base).unwrap();
    }

    #[test]
    fn the_log_says_one_line_for_an_unsafe_folder_and_nothing_when_in_order() {
        assert_eq!(
            log_line(&Ok(State::Unsafe)).as_deref(),
            Some("WinVPN-Managed has unsafe permissions; managed configs are ignored")
        );
        assert_eq!(log_line(&Ok(State::InOrder)), None);
        assert!(log_line(&Ok(State::Created)).is_some());
        let e = log_line(&Err(io::Error::from(io::ErrorKind::PermissionDenied))).unwrap();
        assert!(e.contains("PermissionDenied"), "{e}");
    }
}

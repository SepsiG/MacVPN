//! `C:\ProgramData\WinVPN-Managed\prelogon` (pre-logon spec 3.2, plan R19): the configs the sign-in screen may
//! start. Only SYSTEM and Administrators can read or change it. The service creates it at start with
//! [`Protection::Admins`], and only below a managed folder that is in order ([`managed_dir`]); an existing folder
//! must be a real directory owned by SYSTEM or Administrators that nobody else can change or read. One that is not
//! is never repaired: the service logs it and the sign-in screen says "unsafe permissions".
//!
//! Every file is checked on its own too: a file moved into the folder keeps its own DACL, and every account has
//! "Bypass traverse checking", so a file whose DACL lets users read it could be opened by its full path although
//! the folder is admin-only. Such a file (and a referenced file of that kind) is skipped like an untrusted one, and
//! the service logs why.

use super::managed_dir;
use super::service_log::ServiceLog;
use super::session;
use crate::shared::l10n::tr;
use crate::windows::prelogon::{self, PrelogonList};
use crate::windows::service::{Caller, PrelogonSource};
use macvpn_core::fsx::without_verbatim_disk;
use macvpn_core::managed::scan::{FolderState, scan};
use macvpn_winsys::acl_check;
use macvpn_winsys::file::{self, Protection};
use macvpn_winsys::sid::Sid;
use std::io;
use std::path::{Path, PathBuf};
use windows_sys::Win32::Storage::FileSystem::FILE_ATTRIBUTE_DIRECTORY;

/// The folder's name in the managed folder (reserved there: `managed::scope::RESERVED_FOLDERS`).
pub const FOLDER: &str = "prelogon";
/// The only caller the production service accepts pre-logon requests from.
const LOCAL_SYSTEM: &str = "S-1-5-18";

/// What [`ensure_at`] found or did.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum State {
    /// The folder was missing and is now created with [`Protection::Admins`].
    Created,
    /// The folder existed and is in order.
    InOrder,
    /// It exists but is not in order; left as it is.
    Unsafe,
    /// The managed folder is missing or not in order: nothing was created below it.
    NoManagedFolder,
}

/// The service's line for `result` in `service.log`, `None` when there is nothing to say.
pub fn log_line(result: &io::Result<State>) -> Option<String> {
    match result {
        Ok(State::Created) => Some("pre-logon folder created".to_string()),
        Ok(State::InOrder | State::NoManagedFolder) => None,
        Ok(State::Unsafe) => {
            Some("the pre-logon folder has unsafe permissions; pre-logon configs are ignored".to_string())
        }
        Err(e) => Some(format!("the pre-logon folder cannot be checked or created ({:?})", e.kind())),
    }
}

/// The production folder, as SYSTEM.
pub fn ensure() -> io::Result<State> {
    ensure_at(&managed_dir::root()?, &[Sid::local_system(), Sid::builtin_administrators()])
}

/// `root\prelogon` created with [`Protection::Admins`] when missing (only while `root` is in order), then
/// checked. `owners`: the accepted owners (the tests pass the user that runs them).
pub fn ensure_at(root: &Path, owners: &[Sid]) -> io::Result<State> {
    if !managed_dir::is_in_order(root, owners).unwrap_or(false) {
        return Ok(State::NoManagedFolder);
    }
    let dir = root.join(FOLDER);
    let created = match file::open_metadata(&dir, false) {
        Err(e) if e.kind() == io::ErrorKind::NotFound => match file::create_dir(&dir, Some(Protection::Admins)) {
            Ok(()) => true,
            Err(e) if e.kind() == io::ErrorKind::AlreadyExists => false,
            Err(e) => return Err(e),
        },
        Err(e) => return Err(e),
        Ok(_) => false,
    };
    Ok(match (in_order(root, &dir, owners)?, created) {
        (true, true) => State::Created,
        (true, false) => State::InOrder,
        (false, _) => State::Unsafe,
    })
}

/// A real directory owned by one of `owners`, admin-only from the managed root down, readable by nobody else.
fn in_order(root: &Path, dir: &Path, owners: &[Sid]) -> io::Result<bool> {
    let f = file::open_metadata(dir, false)?;
    let info = file::info(&f)?;
    if info.reparse_tag.is_some() || info.attributes & FILE_ATTRIBUTE_DIRECTORY == 0 || !owners.contains(&info.owner) {
        return Ok(false);
    }
    drop(f);
    Ok(acl_check::is_admin_only_below_trusting(root, dir, owners)? && !acl_check::readable_by_others(dir, owners)?)
}

/// The trust rule for the folder itself and for every file read from it (a config or a file it references):
/// `path` lies in `dir` (or is `dir`), its owner and every DACL from `dir` down let only the trusted SIDs and
/// `owners` change it (`is_admin_only_below_trusting` checks each owner too), and nobody else can read `path`
/// itself. `path` may be the importer's canonical form (`\\?\C:\…`).
fn admin_only_file(dir: &Path, path: &Path, owners: &[Sid]) -> io::Result<bool> {
    let path = without_verbatim_disk(path);
    Ok(acl_check::is_admin_only_below_trusting(dir, &path, owners)? && !acl_check::readable_by_others(&path, owners)?)
}

/// Who may send the pre-logon requests.
enum CallerRule {
    LocalSystem,
    /// The debug console: its own user.
    #[cfg_attr(not(debug_assertions), allow(dead_code))]
    Sid(String),
}

/// The real [`PrelogonSource`]: the folder read with the managed scan under the trust rule.
pub struct FolderSource {
    dir: PathBuf,
    owners: Vec<Sid>,
    caller: CallerRule,
    log: ServiceLog,
}

impl FolderSource {
    /// The service's: `%ProgramData%\WinVPN-Managed\prelogon`, SYSTEM's requests only.
    pub fn service(log: ServiceLog) -> io::Result<FolderSource> {
        Ok(FolderSource {
            dir: managed_dir::root()?.join(FOLDER),
            owners: vec![Sid::local_system(), Sid::builtin_administrators()],
            caller: CallerRule::LocalSystem,
            log,
        })
    }

    /// The debug console's (`--prelogon-dir`) and the tests': `dir`, owned and used by `me`.
    #[cfg(any(debug_assertions, test))]
    pub fn console(dir: &Path, me: Sid) -> FolderSource {
        FolderSource {
            dir: dir.to_path_buf(),
            caller: CallerRule::Sid(me.to_string()),
            owners: vec![me],
            log: ServiceLog::none(),
        }
    }
}

impl PrelogonSource for FolderSource {
    fn is_prelogon_caller(&self, caller: &Caller) -> bool {
        match &self.caller {
            CallerRule::LocalSystem => caller.sid == LOCAL_SYSTEM,
            CallerRule::Sid(sid) => caller.sid == *sid,
        }
    }

    fn list(&self) -> PrelogonList {
        let empty = |problem: Option<String>| PrelogonList {
            folder_problem: problem,
            skipped: Vec::new(),
            configs: Vec::new(),
        };
        let root = self.dir.parent().unwrap_or(&self.dir);
        match in_order(root, &self.dir, &self.owners) {
            Err(e) if e.kind() == io::ErrorKind::NotFound => return empty(None),
            Ok(true) => {}
            _ => return empty(Some(tr("The pre-logon folder has unsafe permissions", &[]))),
        }
        let trusted = |p: &Path| admin_only_file(&self.dir, p, &self.owners);
        let found = scan(&self.dir, "", &trusted, &|_| true);
        if found.state == FolderState::Absent {
            return empty(None);
        }
        prelogon::prepare(found, &|p| trusted(p).unwrap_or(false))
    }

    fn log(&self, line: &str) {
        self.log.line(line);
    }

    fn has_session(&self, sid: &str) -> bool {
        session::user_sids().map_or(true, |present| present.contains(sid))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::windows::service::PrelogonSource;

    const CONFIG: &str = "client\nremote vpn.example.com 1194\nauth-user-pass\n";
    const CERT: &str = "-----BEGIN CERTIFICATE-----\nMIIBfake\n-----END CERTIFICATE-----\n";

    /// A fresh `WinVPN-Managed` in `C:\ProgramData` (a standard user may create folders there), private to the test
    /// user, removed with what is in it on drop. Not the temp folder: the profile folders above it may grant another
    /// account full control (a test machine's maintainer), which the ancestor rule rightly refuses.
    struct TestRoot {
        base: PathBuf,
        root: PathBuf,
    }

    impl TestRoot {
        fn new(root_protection: Protection) -> TestRoot {
            let base = macvpn_winsys::known::program_data()
                .unwrap()
                .join(format!("winvpn-prelogon-test-{}", uuid::Uuid::new_v4()));
            file::create_dir(&base, Some(Protection::Private)).unwrap();
            let root = base.join("WinVPN-Managed");
            file::create_dir(&root, Some(root_protection)).unwrap();
            TestRoot { base, root }
        }

        fn dir(&self) -> PathBuf {
            self.root.join(FOLDER)
        }
    }

    impl Drop for TestRoot {
        /// An `Admins` folder grants the test user (its owner) nothing but the DACL: it first grants itself full
        /// control on everything (an owner may always change the DACL).
        fn drop(&mut self) {
            if let Ok(me) = Sid::current_user() {
                let _ = std::process::Command::new(r"C:\Windows\System32\icacls.exe")
                    .arg(&self.base)
                    .args(["/grant", &format!("*{me}:(OI)(CI)(F)"), "/T", "/C", "/Q"])
                    .output();
            }
            let _ = std::fs::remove_dir_all(&self.base);
        }
    }

    fn me() -> Sid {
        Sid::current_user().unwrap()
    }

    /// Grants `BUILTIN\Users` read on `path` (an explicit ACE next to what is there): a file moved in from a
    /// folder users can read keeps such an ACE.
    fn grant_users_read(path: &Path) {
        let status = std::process::Command::new(r"C:\Windows\System32\icacls.exe")
            .arg(path)
            .args(["/grant", "*S-1-5-32-545:(R)", "/Q"])
            .status()
            .unwrap();
        assert!(status.success());
    }

    /// The DACL of `path` in SDDL (`icacls /save`, which needs only `READ_CONTROL`: the owner always has it).
    fn sddl_dacl(path: &Path) -> String {
        let out = std::env::temp_dir().join(format!("winvpn-prelogon-acl-{}.txt", uuid::Uuid::new_v4()));
        let status = std::process::Command::new(r"C:\Windows\System32\icacls.exe")
            .arg(path)
            .arg("/save")
            .arg(&out)
            .arg("/Q")
            .status()
            .unwrap();
        assert!(status.success());
        let raw = std::fs::read(&out).unwrap();
        let _ = std::fs::remove_file(&out);
        let units: Vec<u16> = raw.as_chunks::<2>().0.iter().map(|&c| u16::from_le_bytes(c)).collect();
        let text = String::from_utf16_lossy(&units);
        text.lines().find(|l| l.starts_with("D:")).unwrap_or_default().trim().to_string()
    }

    #[test]
    fn the_folder_is_created_admin_only_under_a_managed_folder_in_order() {
        let t = TestRoot::new(Protection::Private);
        // The check after the creation opens the folder, which only SYSTEM and Administrators may (the service is
        // SYSTEM): elevated (CI's runner) it is created and in order; a standard user, its owner, is refused.
        let created = ensure_at(&t.root, &[me()]).map_err(|e| e.kind());
        if macvpn_winsys::sid::this_process_is_elevated() {
            assert_eq!(created, Ok(State::Created));
        } else {
            assert_eq!(created, Err(io::ErrorKind::PermissionDenied));
        }
        assert_eq!(sddl_dacl(&t.dir()), "D:P(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)");
    }

    #[test]
    fn an_existing_admin_only_folder_is_in_order_and_left_as_it_is() {
        let t = TestRoot::new(Protection::Private);
        file::create_dir(&t.dir(), Some(Protection::Private)).unwrap();
        assert_eq!(ensure_at(&t.root, &[me()]).unwrap(), State::InOrder);
        let f = file::open_metadata(&t.dir(), false).unwrap();
        assert!(file::has_protection(&f, Protection::Private, true).unwrap(), "not changed");
        drop(f);
        // Owned by this user, neither folder is in order for the service (SYSTEM or Administrators only).
        let admins = [Sid::local_system(), Sid::builtin_administrators()];
        assert_eq!(ensure_at(&t.root, &admins).unwrap(), State::NoManagedFolder);
    }

    #[test]
    fn a_folder_users_can_read_is_unsafe_and_lists_nothing() {
        let t = TestRoot::new(Protection::Private);
        file::create_dir(&t.dir(), Some(Protection::Shared)).unwrap();
        std::fs::write(t.dir().join("Office.ovpn"), CONFIG).unwrap();
        assert_eq!(ensure_at(&t.root, &[me()]).unwrap(), State::Unsafe);
        let list = FolderSource::console(&t.dir(), me()).list();
        assert_eq!(list.folder_problem.as_deref(), Some("The pre-logon folder has unsafe permissions"));
        assert!(list.configs.is_empty());
    }

    #[test]
    fn a_private_folder_lists_its_configs_with_their_references() {
        let t = TestRoot::new(Protection::Private);
        file::create_dir(&t.dir(), Some(Protection::Private)).unwrap();
        std::fs::write(t.dir().join("Office.ovpn"), CONFIG).unwrap();
        std::fs::write(t.dir().join("ca.crt"), CERT).unwrap();
        std::fs::write(t.dir().join("Home.ovpn"), format!("{CONFIG}ca ca.crt\n")).unwrap();
        let list = FolderSource::console(&t.dir(), me()).list();
        assert_eq!(list.folder_problem, None);
        let names: Vec<&str> = list.configs.iter().map(|c| c.name.as_str()).collect();
        assert_eq!(names, ["Home", "Office"], "{:?}", list.skipped);
        assert!(list.configs[0].config.contains("MIIBfake"));
    }

    #[test]
    fn a_file_users_can_read_is_skipped_although_the_folder_is_admin_only() {
        let t = TestRoot::new(Protection::Private);
        file::create_dir(&t.dir(), Some(Protection::Private)).unwrap();
        std::fs::write(t.dir().join("Office.ovpn"), CONFIG).unwrap();
        std::fs::write(t.dir().join("Moved.ovpn"), CONFIG).unwrap();
        grant_users_read(&t.dir().join("Moved.ovpn"));
        std::fs::write(t.dir().join("shared.crt"), CERT).unwrap();
        grant_users_read(&t.dir().join("shared.crt"));
        std::fs::write(t.dir().join("Refers.ovpn"), format!("{CONFIG}ca shared.crt\n")).unwrap();
        let list = FolderSource::console(&t.dir(), me()).list();
        assert_eq!(list.folder_problem, None);
        let names: Vec<&str> = list.configs.iter().map(|c| c.name.as_str()).collect();
        assert_eq!(names, ["Office"], "{:?}", list.skipped);
        assert!(list.skipped.iter().any(|s| s.starts_with("Moved.ovpn: ")), "{:?}", list.skipped);
        assert!(list.skipped.iter().any(|s| s.starts_with("Refers.ovpn: ")), "{:?}", list.skipped);
    }

    #[test]
    fn without_a_managed_folder_in_order_nothing_is_created() {
        let t = TestRoot::new(Protection::Shared);
        assert_eq!(ensure_at(&t.root, &[Sid::local_system()]).unwrap(), State::NoManagedFolder);
        assert!(!t.dir().exists());
    }

    #[test]
    fn a_missing_folder_lists_nothing_without_a_problem() {
        let t = TestRoot::new(Protection::Private);
        let list = FolderSource::console(&t.dir(), me()).list();
        assert_eq!((list.folder_problem, list.configs.len()), (None, 0));
    }

    #[test]
    fn only_the_rules_caller_may_send_the_requests() {
        let t = TestRoot::new(Protection::Private);
        let console = FolderSource::console(&t.dir(), me());
        assert!(console.is_prelogon_caller(&Caller { sid: me().to_string(), session: None }));
        assert!(!console.is_prelogon_caller(&Caller { sid: LOCAL_SYSTEM.into(), session: None }));
        let service = FolderSource { caller: CallerRule::LocalSystem, ..FolderSource::console(&t.dir(), me()) };
        assert!(service.is_prelogon_caller(&Caller { sid: LOCAL_SYSTEM.into(), session: Some(1) }));
        assert!(!service.is_prelogon_caller(&Caller { sid: me().to_string(), session: Some(1) }));
    }

    #[test]
    fn the_log_says_one_line_for_an_unsafe_folder_and_nothing_when_in_order() {
        assert_eq!(
            log_line(&Ok(State::Unsafe)).as_deref(),
            Some("the pre-logon folder has unsafe permissions; pre-logon configs are ignored")
        );
        assert_eq!(log_line(&Ok(State::InOrder)), None);
        assert_eq!(log_line(&Ok(State::NoManagedFolder)), None);
        assert!(log_line(&Ok(State::Created)).is_some());
        let e = log_line(&Err(io::Error::from(io::ErrorKind::PermissionDenied))).unwrap();
        assert!(e.contains("PermissionDenied"), "{e}");
    }
}

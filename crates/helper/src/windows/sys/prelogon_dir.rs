//! `C:\ProgramData\WinVPN-Managed\prelogon` (pre-logon spec 3.2, plan R19): the configs the sign-in screen may
//! start. Only SYSTEM and Administrators can read or change it. The service creates it at start with
//! [`Protection::Admins`], and only below a managed folder that is in order ([`managed_dir`]); an existing folder
//! must be a real directory owned by SYSTEM or Administrators that nobody else can change or read. One that is not
//! is never repaired: the service logs which object fails and why (the owner's SID, or the ACE: its SID, its
//! rights, explicit or inherited) and the sign-in screen says "unsafe permissions".
//!
//! Every file is checked on its own too: a file moved into the folder keeps its own DACL, and every account has
//! "Bypass traverse checking", so a file whose DACL lets users read it could be opened by its full path although
//! the folder is admin-only. Such a file (and a referenced file of that kind) is skipped like an untrusted one, and
//! the service logs why. The one repair: a file whose only fault is its owner (an administrator's `Copy-Item`
//! makes the administrator's own SID the owner) gets `BUILTIN\Administrators` as its owner, through the handle
//! that was checked (`acl_check::set_owner_to_administrators`; its DACL is never changed), is logged and checked
//! again. It runs only while the folder is listed (the sign-in screen asks, or a config is started), never in the
//! background.

use super::managed_dir;
use super::service_log::ServiceLog;
use super::session;
use crate::shared::l10n::tr;
use crate::windows::prelogon::{self, PrelogonList};
use crate::windows::service::{Caller, PrelogonSource};
use macvpn_core::fsx::without_verbatim_disk;
use macvpn_core::managed::scan::{FolderState, scan};
use macvpn_winsys::acl_check::{self, FileCheck, Refusal, Why};
use macvpn_winsys::file::{self, Protection};
use macvpn_winsys::sid::Sid;
use std::cell::RefCell;
use std::collections::BTreeMap;
use std::io;
use std::path::{Path, PathBuf};
use windows_sys::Win32::Storage::FileSystem::FILE_ATTRIBUTE_DIRECTORY;

/// The folder's name in the managed folder (reserved there: `managed::scope::RESERVED_FOLDERS`).
pub const FOLDER: &str = "prelogon";
/// The only caller the production service accepts pre-logon requests from.
const LOCAL_SYSTEM: &str = "S-1-5-18";

/// What [`ensure_at`] found or did.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum State {
    /// The folder was missing and is now created with [`Protection::Admins`].
    Created,
    /// The folder existed and is in order.
    InOrder,
    /// It exists but is not in order (the object that fails and why); left as it is.
    Unsafe(String),
    /// The managed folder is missing or not in order: nothing was created below it.
    NoManagedFolder,
}

/// The service's line for `result` in `service.log`, `None` when there is nothing to say.
pub fn log_line(result: &io::Result<State>) -> Option<String> {
    match result {
        Ok(State::Created) => Some("pre-logon folder created".to_string()),
        Ok(State::InOrder | State::NoManagedFolder) => None,
        Ok(State::Unsafe(why)) => {
            Some(format!("the pre-logon folder has unsafe permissions ({why}); pre-logon configs are ignored"))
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
    Ok(match (folder_problem(root, &dir, owners)?, created) {
        (None, true) => State::Created,
        (None, false) => State::InOrder,
        (Some(why), _) => State::Unsafe(why),
    })
}

/// Why the folder is not in order (`None`: it is): it must be a real directory owned by one of `owners`,
/// admin-only from the managed root down, readable by nobody else. The reason names the object that fails.
fn folder_problem(root: &Path, dir: &Path, owners: &[Sid]) -> io::Result<Option<String>> {
    let f = file::open_metadata(dir, false)?;
    let info = file::info(&f)?;
    let why = if let Some(tag) = info.reparse_tag {
        Some(Why::ReparsePoint(tag))
    } else if info.attributes & FILE_ATTRIBUTE_DIRECTORY == 0 {
        Some(Why::NotAFolder)
    } else if !owners.contains(&info.owner) {
        Some(Why::Owner(info.owner))
    } else {
        None
    };
    if let Some(why) = why {
        return Ok(Some(Refusal { path: dir.to_path_buf(), why }.to_string()));
    }
    drop(f);
    let refusal = match acl_check::admin_only_below_refusal(root, dir, owners)? {
        Some(r) => Some(r),
        None => acl_check::readable_refusal(dir, owners)?,
    };
    Ok(refusal.map(|r| r.to_string()))
}

/// The service's line for a file whose owner it set to Administrators.
fn owner_set_line(name: &str, was: &Sid) -> String {
    format!("pre-logon: {name}: owner set to Administrators (was {was})")
}

/// The trust rule for the folder itself and for every file read from it (a config or a file it references), for
/// one listing: `path` lies in `dir` (or is `dir`), every DACL from `dir` down lets only the trusted SIDs and
/// `owners` change it, its owner is trusted (the folder: one of `owners`, checked before; a file: SYSTEM,
/// Administrators or one of `file_owners`), and nobody else can read `path` itself. A file whose only fault is its
/// owner gets Administrators as its owner and is checked again. Why a path was refused is kept for the log.
struct FileRule<'a> {
    dir: &'a Path,
    owners: &'a [Sid],
    file_owners: &'a [Sid],
    log: &'a ServiceLog,
    /// File name → why it was refused (for the log; the scan's own reason is generic).
    refused: RefCell<BTreeMap<String, String>>,
}

impl FileRule<'_> {
    /// Whether `path` (maybe the importer's canonical form, `\\?\C:\…`) may be read.
    fn check(&self, path: &Path) -> bool {
        let path = without_verbatim_disk(path);
        let name = path.file_name().map_or_else(|| path.display().to_string(), |n| n.to_string_lossy().into_owned());
        // The folder itself (the scan checks it first) has the folder's owners; it is never repaired.
        let folder = path == self.dir;
        let owners = if folder { self.owners } else { self.file_owners };
        let why = match acl_check::check_file_below(self.dir, &path, self.owners, owners) {
            Ok(FileCheck::Trusted) => return true,
            Ok(FileCheck::OwnerOnly(owner)) if !folder => match self.normalize(&path, &name) {
                Ok(true) => return true,
                Ok(false) => return false,
                Err(e) => format!("untrusted owner {owner}; the owner cannot be set to Administrators ({e})"),
            },
            Ok(FileCheck::OwnerOnly(owner)) => format!("untrusted owner {owner}"),
            Ok(FileCheck::Refused(r)) => r.to_string(),
            Err(e) => format!("cannot be checked ({e})"),
        };
        self.refused.borrow_mut().insert(name, why);
        false
    }

    /// Sets the owner of `path` to Administrators, logs it and checks the file again (`Ok(false)`: still refused,
    /// the reason kept).
    fn normalize(&self, path: &Path, name: &str) -> io::Result<bool> {
        let was = acl_check::set_owner_to_administrators(self.dir, path, self.owners, self.file_owners)?;
        self.log.line(&owner_set_line(name, &was));
        let why = match acl_check::check_file_below(self.dir, path, self.owners, self.file_owners)? {
            FileCheck::Trusted => return Ok(true),
            FileCheck::OwnerOnly(owner) => format!("untrusted owner {owner}"),
            FileCheck::Refused(r) => r.to_string(),
        };
        self.refused.borrow_mut().insert(name.to_string(), why);
        Ok(false)
    }

    /// `skipped` with the reasons kept: added to a file's line, or a line of its own (a referenced file).
    fn explain(self, skipped: &mut Vec<String>) {
        for (name, why) in self.refused.into_inner() {
            let prefix = format!("{name}: ");
            match skipped.iter_mut().find(|line| line.starts_with(&prefix)) {
                Some(line) => {
                    line.push_str(&format!(" ({why})"));
                }
                None => skipped.push(format!("{prefix}not trusted: {why}")),
            }
        }
    }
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
    /// The folder's accepted owners, also trusted to change the folder and its files.
    owners: Vec<Sid>,
    /// The accepted owners of a file (besides SYSTEM and Administrators).
    file_owners: Vec<Sid>,
    caller: CallerRule,
    log: ServiceLog,
}

impl FolderSource {
    /// The service's: `%ProgramData%\WinVPN-Managed\prelogon`, SYSTEM's requests only.
    pub fn service(log: ServiceLog) -> io::Result<FolderSource> {
        Ok(FolderSource {
            dir: managed_dir::root()?.join(FOLDER),
            owners: vec![Sid::local_system(), Sid::builtin_administrators()],
            file_owners: vec![Sid::local_system(), Sid::builtin_administrators()],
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
            owners: vec![me.clone()],
            file_owners: vec![me],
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
        let why = match folder_problem(root, &self.dir, &self.owners) {
            Err(e) if e.kind() == io::ErrorKind::NotFound => return empty(None),
            Ok(None) => None,
            Ok(Some(why)) => Some(format!("the folder has unsafe permissions: {why}")),
            Err(e) => Some(format!("the folder cannot be checked ({e})")),
        };
        if let Some(why) = why {
            return PrelogonList {
                skipped: vec![why],
                ..empty(Some(tr("The pre-logon folder has unsafe permissions", &[])))
            };
        }
        let rule = FileRule {
            dir: &self.dir,
            owners: &self.owners,
            file_owners: &self.file_owners,
            log: &self.log,
            refused: RefCell::default(),
        };
        let trusted = |p: &Path| Ok(rule.check(p));
        let found = scan(&self.dir, "", &trusted, &|_| true);
        if found.state == FolderState::Absent {
            return empty(None);
        }
        let mut list = prelogon::prepare(found, &|p| rule.check(p));
        rule.explain(&mut list.skipped);
        list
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
        // The log names the object and the ACE: `Shared` grants BUILTIN\Users read with an explicit ACE.
        let why = format!("{}: an explicit ACE grants S-1-5-32-545 FILE_READ_DATA", t.dir().display());
        assert_eq!(ensure_at(&t.root, &[me()]).unwrap(), State::Unsafe(why.clone()));
        let list = FolderSource::console(&t.dir(), me()).list();
        assert_eq!(list.folder_problem.as_deref(), Some("The pre-logon folder has unsafe permissions"));
        assert!(list.configs.is_empty());
        assert_eq!(list.skipped, [format!("the folder has unsafe permissions: {why}")]);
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
        // The log names each file's reason: the ACE and the SID.
        let read = "an explicit ACE grants S-1-5-32-545 FILE_READ_DATA";
        let line = |name: &str| list.skipped.iter().find(|s| s.starts_with(&format!("{name}: "))).cloned();
        assert!(line("Moved.ovpn").is_some_and(|l| l.contains(&format!("Moved.ovpn: {read}"))), "{:?}", list.skipped);
        assert!(line("Refers.ovpn").is_some(), "{:?}", list.skipped);
        assert!(line("shared.crt").is_some_and(|l| l.contains(&format!("shared.crt: {read}"))), "{:?}", list.skipped);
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

    /// An administrator's `Copy-Item` makes a file owned by the administrator's own SID: when nothing else is wrong
    /// the service sets its owner to Administrators, says so in the log, then checks it again. The test's user may
    /// write (it is in `owners`, as the folder's owner) but is not an accepted file owner (`file_owners` empty),
    /// like an administrator's SID for the service. Only an elevated process may make Administrators the owner
    /// (CI); as a standard user (the test VM) the file stays skipped with the reason.
    #[test]
    fn a_file_whose_only_fault_is_its_owner_gets_administrators_as_its_owner() {
        let t = TestRoot::new(Protection::Private);
        file::create_dir(&t.dir(), Some(Protection::Private)).unwrap();
        let mut f = file::create_new_owned(&t.dir().join("Copied.ovpn"), Protection::Private, &me()).unwrap();
        std::io::Write::write_all(&mut f, CONFIG.as_bytes()).unwrap();
        drop(f);
        drop(file::create_new_owned(&t.dir().join("Moved.ovpn"), Protection::Private, &me()).unwrap());
        grant_users_read(&t.dir().join("Moved.ovpn"));
        let log_path = t.base.join("service.log");
        let source = FolderSource {
            file_owners: Vec::new(),
            log: ServiceLog::open(log_path.clone(), Protection::Private),
            ..FolderSource::console(&t.dir(), me())
        };
        let list = source.list();
        let owner = file::info(&file::open_metadata(&t.dir().join("Copied.ovpn"), false).unwrap()).unwrap().owner;
        let names: Vec<&str> = list.configs.iter().map(|c| c.name.as_str()).collect();
        // A reader's file is never given another owner.
        let moved = file::info(&file::open_metadata(&t.dir().join("Moved.ovpn"), false).unwrap()).unwrap().owner;
        assert_eq!(moved, me());
        assert!(list.skipped.iter().any(|s| s.starts_with("Moved.ovpn: ")), "{:?}", list.skipped);
        let log = std::fs::read_to_string(&log_path).unwrap_or_default();
        if macvpn_winsys::sid::this_process_is_elevated() {
            assert_eq!(names, ["Copied"], "{:?}", list.skipped);
            assert_eq!(owner, Sid::builtin_administrators());
            assert!(log.contains(&owner_set_line("Copied.ovpn", &me())), "{log}");
        } else {
            assert_eq!(names, Vec::<&str>::new());
            assert_eq!(owner, me());
            let line = list.skipped.iter().find(|s| s.starts_with("Copied.ovpn: ")).unwrap();
            assert!(line.contains(&format!("untrusted owner {}", me())) && line.contains("1307"), "{line}");
            assert!(!log.contains("owner set"), "{log}");
        }
    }

    #[test]
    fn the_owner_change_is_one_log_line_with_the_old_owner() {
        let was = Sid::parse("S-1-5-21-1-2-3-1001").unwrap();
        assert_eq!(
            owner_set_line("Office.ovpn", &was),
            "pre-logon: Office.ovpn: owner set to Administrators (was S-1-5-21-1-2-3-1001)"
        );
    }

    #[test]
    fn the_log_says_one_line_for_an_unsafe_folder_and_nothing_when_in_order() {
        let why = r"C:\ProgramData\WinVPN-Managed\prelogon: an explicit ACE grants S-1-5-21-1-2-3-1001 WRITE_DAC";
        assert_eq!(
            log_line(&Ok(State::Unsafe(why.into()))).as_deref(),
            Some(
                format!("the pre-logon folder has unsafe permissions ({why}); pre-logon configs are ignored").as_str()
            )
        );
        assert_eq!(log_line(&Ok(State::InOrder)), None);
        assert_eq!(log_line(&Ok(State::NoManagedFolder)), None);
        assert!(log_line(&Ok(State::Created)).is_some());
        let e = log_line(&Err(io::Error::from(io::ErrorKind::PermissionDenied))).unwrap();
        assert!(e.contains("PermissionDenied"), "{e}");
    }
}

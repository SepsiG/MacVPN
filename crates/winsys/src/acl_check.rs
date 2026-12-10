//! "Only administrators can change this file": what the WinVPN Service requires of `openvpn.exe` before it runs it
//! as SYSTEM.
//!
//! The file and every ancestor directory up to the volume root must be owned by SYSTEM, Administrators or
//! TrustedInstaller, and no ACE of their DACLs may grant anyone else a right that changes them:
//! - on the file and on the directory that contains it, any of write / add file, append / add subdirectory,
//!   delete child, `DELETE`, `WRITE_DAC`, `WRITE_OWNER`, `GENERIC_WRITE`, `GENERIC_ALL` (the directory holds the
//!   DLLs the program loads first, so nobody else may add a file there);
//! - on the directories above it, the same except append / add subdirectory: a new folder next to an existing one
//!   replaces nothing, and every volume root grants it to Authenticated Users (`C:\` has `(AD)`).
//!
//! Inherit-only ACEs are skipped: they grant nothing on the object that carries them, only on objects created in
//! it later, and every object on the path is checked with its own DACL (where what it inherited is stored). Deny
//! ACEs are skipped (they only take rights away). An ACE of any other type (an object or callback ACE, whose
//! grantee is not parsed) that grants one of the rights is a refusal, as is a null DACL. The rule is the plan's
//! (Task 4) with two changes the real `C:\` needs: all inherit-only ACEs are skipped (not only CREATOR OWNER's: `C:\`
//! carries `Authenticated Users:(OI)(CI)(IO)(M)`), and add subdirectory is allowed above the containing directory.
//!
//! Reparse points are not followed: a symbolic link, junction or mount point (a name surrogate) or an app execution
//! alias anywhere on the path is a refusal; other reparse points (WOF-compressed and deduplicated files) are the
//! file itself and are checked as such. Only a plain absolute path on a drive letter is accepted (no UNC: another
//! machine decides what a share contains). Any read failure is an error, which the caller treats as "not
//! admin-only" (fail closed).
//!
//! Every check has a variant that says why (a [`Refusal`]: the object and its untrusted owner, the first ACE that
//! grants a refused right with its SID and whether it is inherited, a null DACL or a reparse point), for the logs.
//! The WinVPN pre-logon folder's files have [`check_file_below`]: a file whose only fault is its owner (an
//! administrator's copy is owned by the administrator's own SID) may get `BUILTIN\Administrators` as its owner
//! with [`set_owner_to_administrators`], the only change any function here makes.

use crate::file::{self, AceEntry};
use crate::sid::Sid;
use crate::util::plain_absolute;
use std::fmt;
use std::fs::File;
use std::io;
use std::path::{Path, PathBuf};
use windows_sys::Win32::Storage::FileSystem::FILE_ATTRIBUTE_DIRECTORY;

const FILE_WRITE_DATA: u32 = 0x0002; // FILE_ADD_FILE on a directory
const FILE_APPEND_DATA: u32 = 0x0004; // FILE_ADD_SUBDIRECTORY on a directory
const FILE_DELETE_CHILD: u32 = 0x0040;
const DELETE: u32 = 0x0001_0000;
const WRITE_DAC: u32 = 0x0004_0000;
const WRITE_OWNER: u32 = 0x0008_0000;
const GENERIC_ALL: u32 = 0x1000_0000;
const GENERIC_WRITE: u32 = 0x4000_0000;
const FILE_READ_DATA: u32 = 0x0001; // FILE_LIST_DIRECTORY on a directory
const GENERIC_READ: u32 = 0x8000_0000;
/// The rights that read a file's data or list a folder.
const READ_RIGHTS: u32 = FILE_READ_DATA | GENERIC_READ | GENERIC_ALL;

/// The rights nobody but the trusted owners may have on the file and its directory.
const WRITE_RIGHTS: u32 = FILE_WRITE_DATA
    | FILE_APPEND_DATA
    | FILE_DELETE_CHILD
    | DELETE
    | WRITE_DAC
    | WRITE_OWNER
    | GENERIC_WRITE
    | GENERIC_ALL;
/// The same for the directories above them.
const ANCESTOR_WRITE_RIGHTS: u32 = WRITE_RIGHTS & !FILE_APPEND_DATA;

/// The rights that could replace or rename a folder whose parent is checked by [`is_admin_only_below`].
const REPLACE_ROOT_RIGHTS: u32 = FILE_DELETE_CHILD | DELETE | WRITE_DAC | WRITE_OWNER | GENERIC_WRITE | GENERIC_ALL;

/// `INHERIT_ONLY_ACE` (winnt.h).
const INHERIT_ONLY_ACE: u8 = 0x08;
/// `INHERITED_ACE` (winnt.h).
const INHERITED_ACE: u8 = 0x10;
/// `IO_REPARSE_TAG_APPEXECLINK` (winnt.h): an app execution alias, which starts another program.
const IO_REPARSE_TAG_APPEXECLINK: u32 = 0x8000_001B;

const TRUSTED_INSTALLER: &str = "S-1-5-80-956008885-3418522649-1831038044-1853292631-2271478464";
const ADMINISTRATORS: &str = "S-1-5-32-544";

/// SYSTEM, Administrators and TrustedInstaller.
fn trusted() -> io::Result<[Sid; 3]> {
    Ok([Sid::local_system(), Sid::parse(ADMINISTRATORS)?, Sid::parse(TRUSTED_INSTALLER)?])
}

/// The rights a refusal names, in this order.
const RIGHT_NAMES: [(u32, &str); 10] = [
    (FILE_READ_DATA, "FILE_READ_DATA"),
    (FILE_WRITE_DATA, "FILE_WRITE_DATA"),
    (FILE_APPEND_DATA, "FILE_APPEND_DATA"),
    (FILE_DELETE_CHILD, "FILE_DELETE_CHILD"),
    (DELETE, "DELETE"),
    (WRITE_DAC, "WRITE_DAC"),
    (WRITE_OWNER, "WRITE_OWNER"),
    (GENERIC_READ, "GENERIC_READ"),
    (GENERIC_WRITE, "GENERIC_WRITE"),
    (GENERIC_ALL, "GENERIC_ALL"),
];

/// Why one object is not admin-only (the first finding), for the logs. SIDs are given as strings: nothing is
/// looked up.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Why {
    /// Its owner is not trusted (an owner may always rewrite the DACL).
    Owner(Sid),
    /// An allow ACE (or an ACE of a type whose grantee is not parsed: `grantee` `None`) that applies to the object
    /// grants `rights` (only the refused ones) to an untrusted SID.
    Grant {
        /// The SID the ACE grants the rights to.
        grantee: Option<Sid>,
        /// The refused rights it grants.
        rights: u32,
        /// Whether the ACE was inherited from the folder above (else it was set on the object itself).
        inherited: bool,
    },
    /// A null DACL: everyone has every right.
    NullDacl,
    /// A symbolic link, junction, mount point or app execution alias (its tag).
    ReparsePoint(u32),
    /// Not a folder where one is required.
    NotAFolder,
    /// The path is not the root or below it.
    Outside,
}

impl fmt::Display for Why {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Why::Owner(sid) => write!(f, "untrusted owner {sid}"),
            Why::Grant { grantee, rights, inherited } => {
                let origin = if *inherited { "an inherited" } else { "an explicit" };
                let names: Vec<&str> =
                    RIGHT_NAMES.iter().filter(|(bit, _)| rights & bit != 0).map(|(_, name)| *name).collect();
                match grantee {
                    Some(sid) => write!(f, "{origin} ACE grants {sid} {}", names.join("|")),
                    None => write!(f, "{origin} ACE of another type grants {}", names.join("|")),
                }
            }
            Why::NullDacl => write!(f, "no DACL (everyone has full access)"),
            Why::ReparsePoint(tag) => write!(f, "a reparse point (tag {tag:#010x})"),
            Why::NotAFolder => write!(f, "not a folder"),
            Why::Outside => write!(f, "outside the checked folder"),
        }
    }
}

/// [`Why`] with the object it is about: `<path>: <why>`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Refusal {
    /// The object that failed (the checked path or one of its ancestors).
    pub path: PathBuf,
    /// What is wrong with it.
    pub why: Why,
}

impl fmt::Display for Refusal {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}: {}", self.path.display(), self.why)
    }
}

/// What [`check_file_below`] found.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum FileCheck {
    /// Only the trusted SIDs can change it and nobody else can read it.
    Trusted,
    /// Everything is in order but its owner (this SID): [`set_owner_to_administrators`] may fix that.
    OwnerOnly(Sid),
    /// Something else is wrong (the first finding).
    Refused(Refusal),
}

/// Whether only SYSTEM, Administrators and TrustedInstaller can change the file at `path` (see the module
/// documentation). `Err` when the path is not a plain absolute path or anything on it cannot be read.
pub fn is_admin_only(path: &Path) -> io::Result<bool> {
    plain_absolute(path)?;
    let rights_at = |depth| if depth <= 1 { WRITE_RIGHTS } else { ANCESTOR_WRITE_RIGHTS };
    Ok(chain_refusal(path, &trusted()?, rights_at, 0)?.is_none())
}

/// Like [`is_admin_only`], for a folder tree whose parents are not admin-only in the strict sense, such as
/// `C:\ProgramData` (`BUILTIN\Users` may add files and folders there, without the inherit-only flag).
///
/// From `root` down to `path` (both included) the full rule applies: a trusted owner and no ACE that grants any
/// other SID a write right. Above `root` only the rights that could replace or rename `root` are refused: `DELETE`,
/// delete child, `WRITE_DAC`, `WRITE_OWNER`, `GENERIC_WRITE` and `GENERIC_ALL`. Reparse points are refused
/// everywhere. `path` must be `root` or below it (compared by components, case-insensitively), else `Ok(false)`.
pub fn is_admin_only_below(root: &Path, path: &Path) -> io::Result<bool> {
    is_admin_only_below_trusting(root, path, &[])
}

/// [`is_admin_only_below`] with `also` trusted next to SYSTEM, Administrators and TrustedInstaller (as owners and
/// as writers). The WinVPN Service passes nothing; its tests pass the user that runs them, who cannot create a
/// folder owned by SYSTEM.
pub fn is_admin_only_below_trusting(root: &Path, path: &Path, also: &[Sid]) -> io::Result<bool> {
    Ok(admin_only_below_refusal(root, path, also)?.is_none())
}

/// [`is_admin_only_below_trusting`] with the reason: `None` when `path` is admin-only below `root`, else the first
/// object that is not and why.
pub fn admin_only_below_refusal(root: &Path, path: &Path, also: &[Sid]) -> io::Result<Option<Refusal>> {
    let (writers, inside) = below_root(root, path, also)?;
    let Some(inside) = inside else { return Ok(Some(Refusal { path: path.to_path_buf(), why: Why::Outside })) };
    chain_refusal(path, &writers, |depth| rights_below_root(depth, inside), 0)
}

/// Whether anyone but SYSTEM, Administrators, TrustedInstaller and `also` can read `path` itself (list it, when
/// it is a folder), by its own DACL: the WinVPN pre-logon folder must be admin-only for reading too. Any allow ACE
/// that applies to the object (inherited ones included) and grants a read right to an untrusted SID makes it
/// readable. Deny ACEs are ignored, so the check can only fail closed (a deny that would in fact block the read
/// still counts as readable). A null DACL or an ACE whose grantee is not parsed counts as readable. The owner is
/// **not** checked (an owner can always rewrite the DACL): the caller must check it. Reparse points are not
/// followed (the caller checks the chain with [`is_admin_only_below_trusting`]). `Err` when the path is not plain
/// or cannot be read.
pub fn readable_by_others(path: &Path, also: &[Sid]) -> io::Result<bool> {
    Ok(readable_refusal(path, also)?.is_some())
}

/// [`readable_by_others`] with the reason: the first ACE that lets another SID read `path`.
pub fn readable_refusal(path: &Path, also: &[Sid]) -> io::Result<Option<Refusal>> {
    plain_absolute(path)?;
    let mut trusted = trusted()?.to_vec();
    trusted.extend_from_slice(also);
    let f = file::open_metadata(path, false)?;
    let (_, aces) = file::owner_and_aces(&f)?;
    Ok(grant_refusal(aces.as_deref(), READ_RIGHTS, &trusted).map(|why| Refusal { path: path.to_path_buf(), why }))
}

/// The rule for a file of the WinVPN pre-logon folder (or the folder itself), with the reason: every object from
/// `root` down to `path` admin-only as [`admin_only_below_refusal`] says (with `also` trusted as owners and writers
/// above `path`, and as writers and readers of `path`), nobody else may read `path`, and `path` is owned by
/// SYSTEM, Administrators, TrustedInstaller or one of `owners`. A name surrogate or app execution alias is refused
/// (`path` included); `path` is opened without following it. [`FileCheck::OwnerOnly`] when only the owner of
/// `path` itself fails. The service passes SYSTEM and Administrators for both; its tests pass their own user in
/// `also` only, so that a file of theirs has an untrusted owner.
pub fn check_file_below(root: &Path, path: &Path, also: &[Sid], owners: &[Sid]) -> io::Result<FileCheck> {
    let f = file::open_metadata(path, false)?;
    check_open_file_below(&f, root, path, also, owners)
}

/// [`check_file_below`] on the handle `f` of `path` (opened without following a reparse point).
fn check_open_file_below(f: &File, root: &Path, path: &Path, also: &[Sid], owners: &[Sid]) -> io::Result<FileCheck> {
    let (writers, inside) = below_root(root, path, also)?;
    let refused = |why| Ok(FileCheck::Refused(Refusal { path: path.to_path_buf(), why }));
    let Some(inside) = inside else { return refused(Why::Outside) };
    if let Some(r) = chain_refusal(path, &writers, |depth| rights_below_root(depth, inside), 1)? {
        return Ok(FileCheck::Refused(r));
    }
    if let Some(tag) = file::info(f)?.reparse_tag.filter(|t| refused_tag(*t)) {
        return refused(Why::ReparsePoint(tag));
    }
    let mut owners = owners.to_vec();
    owners.extend(trusted()?);
    let (owner, aces) = file::owner_and_aces(f)?;
    Ok(file_verdict(path, &owner, aces.as_deref(), &writers, &owners))
}

/// Sets the owner of the file `path` below `root` to `BUILTIN\Administrators` when [`check_file_below`] (with the
/// same arguments) finds that only its owner is wrong, and returns the owner it had. Nothing else is changed (not
/// the DACL, never a folder). The file is opened once, with `WRITE_OWNER` and without following a reparse point;
/// the check and the change use that handle. Refused (`Err`, nothing changed) for a folder, any reparse point, a
/// file with more than one name (hard links: not what an administrator's copy makes) or a file that is not
/// [`FileCheck::OwnerOnly`]. The caller must check the file again afterwards. Needs the right to make
/// Administrators an owner: the WinVPN Service (SYSTEM) and elevated administrators have it; anyone else gets
/// `ERROR_INVALID_OWNER`.
pub fn set_owner_to_administrators(root: &Path, path: &Path, also: &[Sid], owners: &[Sid]) -> io::Result<Sid> {
    let refuse = |what: String| Err(io::Error::new(io::ErrorKind::InvalidData, format!("{}: {what}", path.display())));
    let f = file::open_for_owner_change(path)?;
    let info = file::info(&f)?;
    if info.attributes & FILE_ATTRIBUTE_DIRECTORY != 0 {
        return refuse("a folder".into());
    }
    if let Some(tag) = info.reparse_tag {
        return refuse(Why::ReparsePoint(tag).to_string());
    }
    if info.links != 1 {
        return refuse(format!("{} names (hard links)", info.links));
    }
    match check_open_file_below(&f, root, path, also, owners)? {
        FileCheck::OwnerOnly(was) => {
            file::set_owner(&f, &Sid::parse(ADMINISTRATORS)?)?;
            Ok(was)
        }
        FileCheck::Trusted => refuse("the owner is trusted already".into()),
        FileCheck::Refused(r) => refuse(r.why.to_string()),
    }
}

/// The trusted writers (SYSTEM, Administrators, TrustedInstaller and `also`) and how many levels of `path` lie
/// within `root` (`None`: `path` is not `root` or below it).
fn below_root(root: &Path, path: &Path, also: &[Sid]) -> io::Result<(Vec<Sid>, Option<usize>)> {
    plain_absolute(root)?;
    plain_absolute(path)?;
    let mut writers = trusted()?.to_vec();
    writers.extend_from_slice(also);
    // `depth` counts from `path` upwards: 0 is `path`, so the object is within the tree while depth <= path_depth - root_depth.
    let inside = below_depth(root, path).map(|depth| depth - component_keys(root).len());
    Ok((writers, inside))
}

/// The pure rule for the file itself: no ACE that applies to it grants a write or read right to anyone but
/// `writers`, and its owner is one of `owners`; [`FileCheck::OwnerOnly`] when only the owner fails.
fn file_verdict(path: &Path, owner: &Sid, aces: Option<&[AceEntry]>, writers: &[Sid], owners: &[Sid]) -> FileCheck {
    let finding = grant_refusal(aces, WRITE_RIGHTS, writers).or_else(|| grant_refusal(aces, READ_RIGHTS, writers));
    match finding {
        Some(why) => FileCheck::Refused(Refusal { path: path.to_path_buf(), why }),
        None if owners.contains(owner) => FileCheck::Trusted,
        None => FileCheck::OwnerOnly(owner.clone()),
    }
}

/// The rights refused on the object `depth` levels above `path`, when `inside` levels of the chain lie within the
/// root (`depth <= inside` is `root` or below).
fn rights_below_root(depth: usize, inside: usize) -> u32 {
    if depth <= inside { WRITE_RIGHTS } else { REPLACE_ROOT_RIGHTS }
}

/// The lowercase components of a plain absolute path (the file system compares names case-insensitively).
fn component_keys(path: &Path) -> Vec<String> {
    path.components().map(|c| c.as_os_str().to_string_lossy().to_lowercase()).collect()
}

/// The number of components of `path` when it is `root` or below it, else `None`.
fn below_depth(root: &Path, path: &Path) -> Option<usize> {
    let (r, p) = (component_keys(root), component_keys(path));
    (p.len() >= r.len() && p[..r.len()] == r[..]).then_some(p.len())
}

/// A reparse point the checks refuse: a name surrogate (symlink, junction, mount point) or an app execution alias.
fn refused_tag(tag: u32) -> bool {
    file::is_name_surrogate(tag) || tag == IO_REPARSE_TAG_APPEXECLINK
}

/// Walks `path` and its ancestors from `from_depth` up (`depth` 0 is `path`), refusing reparse points and
/// applying [`write_refusal`] with `trusted` and the rights `rights_at(depth)`: the first object that fails.
fn chain_refusal(
    path: &Path,
    trusted: &[Sid],
    rights_at: impl Fn(usize) -> u32,
    from_depth: usize,
) -> io::Result<Option<Refusal>> {
    for (depth, p) in path.ancestors().enumerate().skip(from_depth) {
        let refusal = |why| Ok(Some(Refusal { path: p.to_path_buf(), why }));
        let f = file::open_metadata(p, false)?;
        if let Some(tag) = file::info(&f)?.reparse_tag.filter(|t| refused_tag(*t)) {
            return refusal(Why::ReparsePoint(tag));
        }
        let (owner, aces) = file::owner_and_aces(&f)?;
        if let Some(why) = write_refusal(&owner, aces.as_deref(), rights_at(depth), trusted) {
            return refusal(why);
        }
    }
    Ok(None)
}

/// The rule for one object: a trusted owner, a DACL, and no ACE that applies to the object and grants any of
/// `rights` to anyone but the trusted SIDs. `None` when it holds, else the first finding.
fn write_refusal(owner: &Sid, aces: Option<&[AceEntry]>, rights: u32, trusted: &[Sid]) -> Option<Why> {
    if !trusted.contains(owner) {
        return Some(Why::Owner(owner.clone()));
    }
    grant_refusal(aces, rights, trusted)
}

/// The first ACE that applies to the object and grants any of `rights` to anyone but `trusted` (inherit-only and
/// deny ACEs are skipped; an ACE of another type, whose grantee is not parsed, counts). A null DACL grants all.
fn grant_refusal(aces: Option<&[AceEntry]>, rights: u32, trusted: &[Sid]) -> Option<Why> {
    let Some(aces) = aces else { return Some(Why::NullDacl) };
    aces.iter().find_map(|a| {
        if a.flags & INHERIT_ONLY_ACE != 0 || a.mask & rights == 0 {
            return None;
        }
        match (&a.sid, a.allow) {
            (Some(sid), true) if trusted.contains(sid) => None,
            // A deny ACE (allow and deny ACEs are the only ones whose SID is parsed).
            (Some(_), false) => None,
            // An untrusted allow, or any other type: its grantee is unknown.
            (grantee, _) => Some(Why::Grant {
                grantee: grantee.clone(),
                rights: a.mask & rights,
                inherited: a.flags & INHERITED_ACE != 0,
            }),
        }
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn ace(allow: bool, sid: Option<&Sid>, mask: u32, flags: u8) -> AceEntry {
        AceEntry { allow, sid: sid.cloned(), mask, flags }
    }

    /// The write rule as a yes/no.
    fn only_trusted_can_write(owner: &Sid, aces: Option<&[AceEntry]>, rights: u32, trusted: &[Sid]) -> bool {
        write_refusal(owner, aces, rights, trusted).is_none()
    }

    /// The read rule as a yes/no.
    fn others_can_read(aces: Option<&[AceEntry]>, trusted: &[Sid]) -> bool {
        grant_refusal(aces, READ_RIGHTS, trusted).is_some()
    }

    #[test]
    fn a_refusal_names_the_owner_or_the_ace_and_its_rights() {
        let trusted = trusted().unwrap();
        let [system, admins, _] = trusted.clone();
        let user = Sid::parse("S-1-5-21-1-2-3-1001").unwrap();
        const FULL: u32 = 0x001F_01FF;
        assert_eq!(write_refusal(&user, Some(&[]), WRITE_RIGHTS, &trusted), Some(Why::Owner(user.clone())));
        // Explorer's "You don't have permission - Continue" adds the user's own explicit full-control ACE.
        let explorer = [
            ace(true, Some(&system), FULL, 0x03),
            ace(true, Some(&admins), FULL, 0x03),
            ace(true, Some(&user), FULL, 0x03),
        ];
        let why = write_refusal(&system, Some(&explorer), WRITE_RIGHTS, &trusted).unwrap();
        assert_eq!(why, Why::Grant { grantee: Some(user.clone()), rights: FULL & WRITE_RIGHTS, inherited: false });
        let refusal = Refusal { path: PathBuf::from(r"C:\ProgramData\WinVPN-Managed\prelogon"), why };
        assert_eq!(
            refusal.to_string(),
            "C:\\ProgramData\\WinVPN-Managed\\prelogon: an explicit ACE grants S-1-5-21-1-2-3-1001 \
             FILE_WRITE_DATA|FILE_APPEND_DATA|FILE_DELETE_CHILD|DELETE|WRITE_DAC|WRITE_OWNER"
        );
        // An inherited read ACE for Users, an ACE whose grantee is not parsed, a null DACL, an owner, a link.
        let users = Sid::builtin_users();
        let read = grant_refusal(Some(&[ace(true, Some(&users), 0x0012_0089, 0x10)]), READ_RIGHTS, &trusted);
        assert_eq!(read.unwrap().to_string(), "an inherited ACE grants S-1-5-32-545 FILE_READ_DATA");
        let other = grant_refusal(Some(&[ace(true, None, GENERIC_ALL, 0)]), WRITE_RIGHTS, &trusted);
        assert_eq!(other.unwrap().to_string(), "an explicit ACE of another type grants GENERIC_ALL");
        assert_eq!(Why::NullDacl.to_string(), "no DACL (everyone has full access)");
        assert_eq!(Why::Owner(user).to_string(), "untrusted owner S-1-5-21-1-2-3-1001");
        assert_eq!(Why::ReparsePoint(0xA000_000C).to_string(), "a reparse point (tag 0xa000000c)");
    }

    #[test]
    fn a_file_whose_only_fault_is_its_owner_may_have_its_owner_set() {
        let trusted = trusted().unwrap();
        let [system, admins, _] = trusted.clone();
        let (admin_user, users) = (Sid::parse("S-1-5-21-1-2-3-500").unwrap(), Sid::builtin_users());
        let path = Path::new(r"C:\ProgramData\WinVPN-Managed\prelogon\Office.ovpn");
        const FULL: u32 = 0x001F_01FF;
        // Copy-Item by an elevated administrator: the folder's inherited ACEs, the admin's own SID as the owner.
        let inherited = [ace(true, Some(&system), FULL, 0x10), ace(true, Some(&admins), FULL, 0x10)];
        let verdict = |owner: &Sid, aces: &[AceEntry]| file_verdict(path, owner, Some(aces), &trusted, &trusted);
        assert_eq!(verdict(&admin_user, &inherited), FileCheck::OwnerOnly(admin_user.clone()));
        assert_eq!(verdict(&admins, &inherited), FileCheck::Trusted);
        assert_eq!(verdict(&system, &inherited), FileCheck::Trusted);
        // Anything else wrong stays a refusal, whoever the owner is: the owner's own ACE, a reader, no DACL.
        let own_ace = [inherited[0].clone(), ace(true, Some(&admin_user), FULL, 0)];
        let refused = |why| FileCheck::Refused(Refusal { path: path.to_path_buf(), why });
        assert_eq!(
            verdict(&admin_user, &own_ace),
            refused(Why::Grant { grantee: Some(admin_user.clone()), rights: FULL & WRITE_RIGHTS, inherited: false })
        );
        let readable = [inherited[0].clone(), ace(true, Some(&users), 0x0012_00A9, 0x10)];
        assert_eq!(
            verdict(&admin_user, &readable),
            refused(Why::Grant { grantee: Some(users.clone()), rights: FILE_READ_DATA, inherited: true })
        );
        assert_eq!(file_verdict(path, &admin_user, None, &trusted, &trusted), refused(Why::NullDacl));
        // The owners a file may have can be narrower than the writers (the tests' own user writes, never owns).
        assert_eq!(
            file_verdict(path, &admin_user, Some(&own_ace), &[system.clone(), admin_user.clone()], &trusted),
            FileCheck::OwnerOnly(admin_user)
        );
    }

    #[test]
    fn the_rule_allows_writes_only_to_trusted_sids() {
        let trusted = trusted().unwrap();
        let [system, admins, ti] = trusted.clone();
        let (users, auth) = (Sid::builtin_users(), Sid::parse("S-1-5-11").unwrap());
        let creator_owner = Sid::parse("S-1-3-0").unwrap();
        const RX: u32 = 0x0012_00A9;
        const MODIFY: u32 = 0x0013_01BF;
        // System32 as it is on Windows 11.
        let system32 = [
            ace(true, Some(&ti), 0x001F_01FF, 0),
            ace(true, Some(&ti), GENERIC_ALL, 0x02 | INHERIT_ONLY_ACE),
            ace(true, Some(&system), MODIFY, 0),
            ace(true, Some(&admins), MODIFY, 0),
            ace(true, Some(&users), RX, 0),
            ace(true, Some(&creator_owner), GENERIC_ALL, 0x03 | INHERIT_ONLY_ACE),
        ];
        let check =
            |owner: &Sid, aces: &[AceEntry], rights| only_trusted_can_write(owner, Some(aces), rights, &trusted);
        assert!(check(&ti, &system32, WRITE_RIGHTS));
        assert!(check(&admins, &system32, WRITE_RIGHTS));
        // An untrusted owner (implicit WRITE_DAC) or a null DACL.
        assert!(!check(&users, &system32, WRITE_RIGHTS));
        assert!(!only_trusted_can_write(&system, None, WRITE_RIGHTS, &trusted));
        // `C:\`: add subdirectory for Authenticated Users is fine above the containing directory only; an
        // inherit-only modify ACE grants nothing on the root itself.
        let root = [
            ace(true, Some(&admins), 0x001F_01FF, 0x03),
            ace(true, Some(&auth), MODIFY, 0x03 | INHERIT_ONLY_ACE),
            ace(true, Some(&auth), FILE_APPEND_DATA, 0),
        ];
        assert!(check(&ti, &root, ANCESTOR_WRITE_RIGHTS));
        assert!(!check(&ti, &root, WRITE_RIGHTS));
        // The same modify ACE once inherited (no longer inherit-only) by a folder created in `C:\`.
        let inherited = [ace(true, Some(&admins), 0x001F_01FF, 0x10), ace(true, Some(&auth), MODIFY, 0x13)];
        assert!(!check(&admins, &inherited, ANCESTOR_WRITE_RIGHTS));
        // Each write right on its own, for an untrusted SID.
        for right in [FILE_WRITE_DATA, FILE_DELETE_CHILD, DELETE, WRITE_DAC, WRITE_OWNER, GENERIC_WRITE, GENERIC_ALL] {
            assert!(!check(&system, &[ace(true, Some(&users), right, 0)], ANCESTOR_WRITE_RIGHTS), "{right:#x}");
        }
        // A deny ACE is skipped; an ACE of an unparsed type that grants a write right is not.
        assert!(check(&system, &[ace(false, Some(&users), GENERIC_ALL, 0)], WRITE_RIGHTS));
        assert!(!check(&system, &[ace(false, None, WRITE_DAC, 0)], WRITE_RIGHTS));
        assert!(check(&system, &[ace(false, None, RX, 0)], WRITE_RIGHTS));
        // Write attributes and extended attributes do not change the content.
        assert!(check(&system, &[ace(true, Some(&users), RX | 0x0110, 0)], WRITE_RIGHTS));
    }

    #[test]
    fn below_root_the_full_rule_applies_and_above_it_only_the_replace_rights() {
        // path = C:\ProgramData\M\a, root = C:\ProgramData\M: components C:\, ProgramData, M, a.
        let (root, path) = (Path::new(r"C:\ProgramData\M"), Path::new(r"C:\ProgramData\M\a"));
        let inside = below_depth(root, path).unwrap() - component_keys(root).len();
        assert_eq!(inside, 1);
        assert_eq!(rights_below_root(0, inside), WRITE_RIGHTS, "path");
        assert_eq!(rights_below_root(1, inside), WRITE_RIGHTS, "root");
        assert_eq!(rights_below_root(2, inside), REPLACE_ROOT_RIGHTS, "ProgramData");
        assert_eq!(rights_below_root(3, inside), REPLACE_ROOT_RIGHTS, "C:\\");

        let trusted = trusted().unwrap();
        let [system, _, _] = trusted.clone();
        let users = Sid::builtin_users();
        // ProgramData: Users may add files and folders (CI, no inherit-only flag).
        let program_data = [ace(true, Some(&users), FILE_WRITE_DATA | FILE_APPEND_DATA | 0x0010 | 0x0100, 0x02)];
        assert!(only_trusted_can_write(&system, Some(&program_data), REPLACE_ROOT_RIGHTS, &trusted));
        assert!(!only_trusted_can_write(&system, Some(&program_data), WRITE_RIGHTS, &trusted));
        // Users that may delete or change the DACL of the parent could replace the root.
        for right in [DELETE, FILE_DELETE_CHILD, WRITE_DAC, WRITE_OWNER, GENERIC_WRITE, GENERIC_ALL] {
            let aces = [ace(true, Some(&users), right, 0)];
            assert!(!only_trusted_can_write(&system, Some(&aces), REPLACE_ROOT_RIGHTS, &trusted), "{right:#x}");
        }
    }

    #[test]
    fn the_path_must_be_the_root_or_below_it() {
        let root = Path::new(r"C:\ProgramData\WinVPN-Managed");
        assert!(below_depth(root, root).is_some());
        assert!(below_depth(root, Path::new(r"c:\programdata\winvpn-managed\Alice\a.ovpn")).is_some());
        assert!(below_depth(root, Path::new(r"C:\ProgramData")).is_none());
        assert!(below_depth(root, Path::new(r"C:\ProgramData\WinVPN-Managed2\a")).is_none());
        assert!(below_depth(root, Path::new(r"D:\ProgramData\WinVPN-Managed")).is_none());
    }

    #[test]
    fn only_trusted_sids_may_read() {
        let trusted = trusted().unwrap();
        let [system, admins, _] = trusted.clone();
        let users = Sid::builtin_users();
        const FULL: u32 = 0x001F_01FF;
        let admin_only = [ace(true, Some(&system), FULL, 0), ace(true, Some(&admins), FULL, 0)];
        assert!(!others_can_read(Some(&admin_only), &trusted));
        let with_users = [ace(true, Some(&system), FULL, 0), ace(true, Some(&users), 0x0012_0089, 0)];
        assert!(others_can_read(Some(&with_users), &trusted));
        // An inherited allow ACE (OBJECT_INHERIT | CONTAINER_INHERIT | INHERITED) applies to the object too.
        assert!(others_can_read(Some(&[ace(true, Some(&users), 0x0012_00A9, 0x13)]), &trusted));
        // Inherit-only grants nothing here; a deny ACE grants nothing (it is ignored); generic rights count.
        assert!(!others_can_read(Some(&[ace(true, Some(&users), 0x0012_0089, INHERIT_ONLY_ACE)]), &trusted));
        assert!(!others_can_read(Some(&[ace(false, Some(&users), 0x0012_0089, 0)]), &trusted));
        assert!(others_can_read(Some(&[ace(true, Some(&users), GENERIC_READ, 0)]), &trusted));
        assert!(others_can_read(Some(&[ace(true, Some(&users), GENERIC_ALL, 0)]), &trusted));
        // A right that reads nothing (synchronize only) is fine.
        assert!(!others_can_read(Some(&[ace(true, Some(&users), 0x0010_0000, 0)]), &trusted));
        // Unknown grantee or a null DACL: readable (fail closed).
        assert!(others_can_read(Some(&[ace(true, None, FILE_READ_DATA, 0)]), &trusted));
        assert!(others_can_read(None, &trusted));
    }
}

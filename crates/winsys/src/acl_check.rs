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

use crate::file::{self, AceEntry};
use crate::sid::Sid;
use crate::util::plain_absolute;
use std::io;
use std::path::Path;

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
/// `IO_REPARSE_TAG_APPEXECLINK` (winnt.h): an app execution alias, which starts another program.
const IO_REPARSE_TAG_APPEXECLINK: u32 = 0x8000_001B;

const TRUSTED_INSTALLER: &str = "S-1-5-80-956008885-3418522649-1831038044-1853292631-2271478464";
const ADMINISTRATORS: &str = "S-1-5-32-544";

/// SYSTEM, Administrators and TrustedInstaller.
fn trusted() -> io::Result<[Sid; 3]> {
    Ok([Sid::local_system(), Sid::parse(ADMINISTRATORS)?, Sid::parse(TRUSTED_INSTALLER)?])
}

/// Whether only SYSTEM, Administrators and TrustedInstaller can change the file at `path` (see the module
/// documentation). `Err` when the path is not a plain absolute path or anything on it cannot be read.
pub fn is_admin_only(path: &Path) -> io::Result<bool> {
    plain_absolute(path)?;
    check_chain(path, &trusted()?, |depth| if depth <= 1 { WRITE_RIGHTS } else { ANCESTOR_WRITE_RIGHTS })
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
    plain_absolute(root)?;
    plain_absolute(path)?;
    let root_depth = component_keys(root).len();
    let Some(path_depth) = below_depth(root, path) else { return Ok(false) };
    // `depth` counts from `path` upwards: 0 is `path`, so the object is within the tree while depth <= path_depth - root_depth.
    let inside = path_depth - root_depth;
    let mut trusted = trusted()?.to_vec();
    trusted.extend_from_slice(also);
    check_chain(path, &trusted, |depth| rights_below_root(depth, inside))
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
    plain_absolute(path)?;
    let mut trusted = trusted()?.to_vec();
    trusted.extend_from_slice(also);
    let f = file::open_metadata(path, false)?;
    let (_, aces) = file::owner_and_aces(&f)?;
    Ok(others_can_read(aces.as_deref(), &trusted))
}

/// The pure rule of [`readable_by_others`].
fn others_can_read(aces: Option<&[AceEntry]>, trusted: &[Sid]) -> bool {
    let Some(aces) = aces else { return true };
    aces.iter().any(|a| {
        if a.flags & INHERIT_ONLY_ACE != 0 || a.mask & READ_RIGHTS == 0 {
            return false;
        }
        match (&a.sid, a.allow) {
            (Some(sid), true) => !trusted.contains(sid),
            (Some(_), false) => false,
            (None, _) => true,
        }
    })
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

/// Walks `path` and its ancestors (`depth` 0 is `path`), refusing reparse points and applying
/// [`only_trusted_can_write`] with `trusted` and the rights `rights_at(depth)`.
fn check_chain(path: &Path, trusted: &[Sid], rights_at: impl Fn(usize) -> u32) -> io::Result<bool> {
    for (depth, p) in path.ancestors().enumerate() {
        let f = file::open_metadata(p, false)?;
        if let Some(tag) = file::info(&f)?.reparse_tag
            && (file::is_name_surrogate(tag) || tag == IO_REPARSE_TAG_APPEXECLINK)
        {
            return Ok(false);
        }
        let (owner, aces) = file::owner_and_aces(&f)?;
        if !only_trusted_can_write(&owner, aces.as_deref(), rights_at(depth), trusted) {
            return Ok(false);
        }
    }
    Ok(true)
}

/// The rule for one object: a trusted owner, a DACL, and no ACE that applies to the object and grants any of
/// `rights` to anyone but the trusted SIDs.
fn only_trusted_can_write(owner: &Sid, aces: Option<&[AceEntry]>, rights: u32, trusted: &[Sid]) -> bool {
    if !trusted.contains(owner) {
        return false;
    }
    let Some(aces) = aces else { return false };
    aces.iter().all(|a| {
        if a.flags & INHERIT_ONLY_ACE != 0 || a.mask & rights == 0 {
            return true;
        }
        match (&a.sid, a.allow) {
            (Some(sid), true) => trusted.contains(sid),
            // A deny ACE (allow and deny ACEs are the only ones whose SID is parsed).
            (Some(_), false) => true,
            // Any other type: its grantee is unknown.
            (None, _) => false,
        }
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn ace(allow: bool, sid: Option<&Sid>, mask: u32, flags: u8) -> AceEntry {
        AceEntry { allow, sid: sid.cloned(), mask, flags }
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

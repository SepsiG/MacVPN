//! The safe file operations: the only module of core with an OS `cfg` (spec 3). This file holds the portable types
//! and the steps that are the same everywhere; `unix.rs` and `windows.rs` hold the OS calls.
//!
//! On Unix every function does exactly what its call sites did before (the flags, the order of the checks and the
//! error kinds). On Windows the owner, the private and shared DACLs, the identity and the link count are read from
//! the open handle through `macvpn-winsys`; a check that cannot be completed fails closed.

use crate::models::uuid_string;
use std::fmt;
use std::fs::{self, File, Metadata};
use std::io::{self, Write};
use std::path::{Path, PathBuf};
use uuid::Uuid;

#[cfg(unix)]
mod unix;
#[cfg(unix)]
use unix as imp;

#[cfg(windows)]
mod windows;
#[cfg(windows)]
use windows as imp;

/// Who may read a file or directory we create.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Access {
    /// Only the owner. Unix: files 0600, directories 0700.
    Private,
    /// Everyone may read. Unix: files 0644, directories 0755.
    Shared,
}

/// Whether the last path component may be a symlink.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Follow {
    /// The last component is never a symlink (`O_NOFOLLOW`; Windows: no symlink or junction).
    No,
    Yes,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum OpenFor {
    Read,
    Write,
}

/// Opaque owner identity (Unix: the uid; Windows: the SID string).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FileOwner(imp::OwnerId);

impl FileOwner {
    /// The owner with this uid (the platform layer knows the process's uid; core has no `getuid`).
    #[cfg(unix)]
    pub fn from_uid(uid: u32) -> FileOwner {
        FileOwner(uid)
    }

    /// The owner with this SID string (`S-1-5-21-…`).
    #[cfg(windows)]
    pub fn from_sid(sid: String) -> FileOwner {
        FileOwner(sid)
    }

    /// The user this process runs as (Windows knows it without the platform layer).
    #[cfg(windows)]
    pub fn current_user() -> io::Result<FileOwner> {
        macvpn_winsys::sid::Sid::current_user().map(|s| FileOwner(s.to_string()))
    }
}

/// Opaque file identity (Unix: (dev, ino); Windows: the volume serial number and the 128-bit file id).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct FileId(imp::FileIdent);

/// Creates `dir` and its missing parents 0700, then sets `dir` itself to 0700 (an existing leaf is tightened; an
/// existing parent is left alone). `ConnectionStore::save`.
pub fn create_private_dir_all(dir: &Path) -> io::Result<()> {
    imp::create_private_dir_all(dir)
}

/// Creates `dir` and its missing parents 0700; an existing directory keeps its mode (`ensure_private_parent`, the
/// app's vault directory).
pub fn create_missing_private_dirs(dir: &Path) -> io::Result<()> {
    imp::create_missing_private_dirs(dir)
}

/// Creates `dir` (0700) if missing (its parents with the default mode), refuses anything but a real directory (a
/// symlink included: `NotADirectory`), tightens its mode to 0700 through the open handle, and returns its owner.
pub fn ensure_private_dir(dir: &Path) -> io::Result<FileOwner> {
    imp::ensure_private_dir(dir).map(FileOwner)
}

/// A new file for writing: `create_new` (never an existing file or a symlink at the path), with `access`.
pub fn create_new(path: &Path, access: Access) -> io::Result<File> {
    imp::create_new(path, access, false)
}

/// [`create_new`] for reading and writing (the vault database).
pub fn create_new_rw(path: &Path, access: Access) -> io::Result<File> {
    imp::create_new(path, access, true)
}

/// What the system says about a file: its [`Metadata`] (`Stat` derefs to it) plus, where the platform reads them
/// from an open handle (Windows), the owner, the access shape, the identity and the link count.
#[derive(Debug, Clone)]
pub struct Stat {
    meta: Metadata,
    /// Unix: `()` (the metadata says it all). Windows: what the open handle says (`None` when it could not be
    /// read: every check then fails closed).
    #[cfg_attr(unix, allow(dead_code))]
    extra: imp::Extra,
}

impl std::ops::Deref for Stat {
    type Target = Metadata;
    fn deref(&self) -> &Metadata {
        &self.meta
    }
}

/// The open file's [`Stat`] (Unix: `fstat`).
pub fn stat(file: &File) -> io::Result<Stat> {
    imp::stat(file)
}

/// The [`Stat`] of the file at `path` (Unix: `lstat` for [`Follow::No`], `stat` for [`Follow::Yes`]).
pub fn stat_path(path: &Path, follow: Follow) -> io::Result<Stat> {
    imp::stat_path(path, follow)
}

/// Opens with `O_NONBLOCK` (never hangs on a FIFO), checks the open descriptor (`fstat`) and refuses anything but
/// a regular file ([`not_regular_file`]), then clears `O_NONBLOCK`. `follow`: [`Follow::No`] refuses a symlink as
/// the last component ([`is_symlink_refused`]). `noctty`: also `O_NOCTTY` (a swapped-in terminal never becomes
/// the controlling one). Returns the file and its [`Stat`].
pub fn open_regular(path: &Path, open: OpenFor, follow: Follow, noctty: bool) -> io::Result<(File, Stat)> {
    imp::open_regular(path, open, follow, noctty)
}

/// Opens for appending, creating the file with `access` if missing; never through a symlink.
pub fn open_append(path: &Path, access: Access) -> io::Result<File> {
    imp::open_append(path, access)
}

/// Sets the access of an open file (on the descriptor, never by path). Windows: the handle needs `WRITE_DAC`, which
/// the handles of [`create_new`], [`create_new_rw`] and [`open_append`] have.
pub fn set_access(file: &File, access: Access) -> io::Result<()> {
    imp::set_access(file, access)
}

/// Whether the permissions are exactly `access` (Unix: `mode & 0o7777` is 0600 / 0644 for a file, 0700 / 0755 for
/// a directory; Windows: the DACL shape, see `macvpn_winsys::file::Protection`).
pub fn has_access(stat: &Stat, access: Access) -> bool {
    imp::has_access(stat, access)
}

/// The owner of a file.
pub fn owner(stat: &Stat) -> io::Result<FileOwner> {
    imp::owner(stat).map(FileOwner)
}

/// The identity of a file; `None` where the platform cannot tell.
pub fn file_id(stat: &Stat) -> Option<FileId> {
    imp::file_id(stat).map(FileId)
}

/// The number of hard links, never less than the real one: where the platform cannot tell it is `u64::MAX`, so a
/// caller that acts only on a single link (`store::shred_file`) fails closed.
pub fn hard_links(stat: &Stat) -> u64 {
    imp::hard_links(stat)
}

/// Flushes a written file to stable storage (`File::sync_all`). A filesystem that cannot do it fully counts as done:
/// macOS's SMB client answers the full sync (`F_FULLFSYNC`) with ENOTSUP, and a team catalog published to a share
/// failed with "Cannot write" although the folder was writable; the share's own close flushes the data. Every other
/// error is returned.
pub fn sync_file(file: &File) -> io::Result<()> {
    tolerate_unsupported_sync(file.sync_all())
}

/// The rule of [`sync_file`] on a sync result: "not supported by this filesystem" becomes `Ok`.
#[doc(hidden)]
pub fn tolerate_unsupported_sync(result: io::Result<()>) -> io::Result<()> {
    match result {
        Err(e) if imp::is_sync_unsupported(&e) => Ok(()),
        other => other,
    }
}

/// Makes a rename in `dir` durable (an fsync of the directory). Best effort: errors are ignored.
pub fn sync_dir(dir: &Path) {
    imp::sync_dir(dir);
}

/// Writes `data` to `path` atomically: a temp file in the same directory ([`create_new`] with `access`), the data,
/// an fsync, a rename over `path` and [`sync_dir`]. The temp file is removed on any error. Never a state with wider
/// permissions, and no empty or truncated file after a power loss.
pub fn atomic_write(path: &Path, data: &[u8], access: Access) -> io::Result<()> {
    let dir = path.parent().unwrap_or(Path::new("."));
    let tmp = dir.join(format!(".tmp-{}", uuid_string(&Uuid::new_v4())));
    let result = (|| {
        let mut file = create_new(&tmp, access)?;
        file.write_all(data)?;
        sync_file(&file)?;
        drop(file);
        fs::rename(&tmp, path)
    })();
    if let Err(e) = result {
        let _ = fs::remove_file(&tmp);
        return Err(e);
    }
    // Durability of the rename; if the directory cannot be opened, the write still succeeded.
    sync_dir(dir);
    Ok(())
}

/// The refusal of anything but a regular file: `InvalidInput`, "not a regular file".
pub fn not_regular_file() -> io::Error {
    io::Error::new(io::ErrorKind::InvalidInput, NotRegularFile)
}

/// Whether `e` is [`not_regular_file`]'s error (from [`open_regular`]).
pub fn is_not_regular_file(e: &io::Error) -> bool {
    e.get_ref().is_some_and(|inner| inner.is::<NotRegularFile>())
}

/// Whether `e` means "the file cannot be reached right now" (a missing file, a share or server that went away),
/// as opposed to a refusal.
pub fn is_unavailable(e: &io::Error) -> bool {
    imp::is_unavailable(e)
}

/// Whether `e` is the refusal of a symlink by [`Follow::No`] (Unix: `ELOOP`).
pub fn is_symlink_refused(e: &io::Error) -> bool {
    imp::is_symlink_refused(e)
}

/// Whether `c` separates path components in a path a user typed (Unix: `/`; Windows: `/` and `\`).
pub fn is_separator(c: char) -> bool {
    imp::is_separator(c)
}

/// Whether a typed path is a Windows device, verbatim or NT object path (`\\?\…`, `\\.\…`, `\??\…`, with either
/// slash: Windows reads `/` as `\`), never an ordinary file. Always `false` on Unix, where these are ordinary paths.
pub fn is_device_path(path: &str) -> bool {
    imp::is_device_path(path)
}

/// Whether a referenced path names an alternate data stream (Windows: a component with `:` after the drive).
/// Always `false` on Unix, where `:` is an ordinary file name character.
pub fn names_a_stream(path: &Path) -> bool {
    imp::names_a_stream(path)
}

/// The path that `reference` (a file named in an imported config) stands for, relative to `base` (a canonical
/// directory), ready for `canonicalize`; `None` for a form that is refused before the file system is asked.
///
/// Unix: an absolute reference (Swift's Character-wise `hasPrefix("/")`) as it is, anything else `base/reference`
/// as text: exactly the string 1.5.0 handed to `realpath`.
///
/// Windows: only a drive with a root (`C:\…`, `C:/…`) is absolute. UNC (`\\server\share`), device (`\\.\…`),
/// verbatim (`\\?\…`), NT (`\??\…`), rooted (`\x`) and drive-relative (`C:x`) forms are `None`: no SMB
/// connection (which would send the user's credentials to the server) and no device is ever opened. The path is
/// built lexically in the verbatim form (`\\?\C:\…`; `.` is dropped and `..` removes the component before it,
/// as Win32's own path normalization does), so no reserved device name (`CON`, `NUL`, …) and no trimming of
/// trailing dots applies: every name is taken literally.
pub fn join_reference(base: &Path, reference: &str) -> Option<PathBuf> {
    imp::join_reference(base, reference)
}

/// The canonical path of `joined` (from [`join_reference`]), for the caller's containment check below `base` (a
/// canonical directory).
///
/// Unix: `realpath(joined)`, exactly as 1.5.0. A symlink inside the folder is followed: one that points at an
/// autofs or network mount (`/net/…`, `/Volumes/share`) reaches a share that is already mounted or mounts it with
/// the credentials macOS already holds; no new credentials are sent to a server named by the config.
///
/// Windows: refused ([`is_outside_base`]) before the file system is asked when `joined` is not lexically below
/// `base` (components compared case-insensitively). Then every name below `base` is opened as itself, one at a
/// time, and a name-surrogate reparse point (a symlink, a junction, a mount point) is refused the same way,
/// whatever its target: canonicalizing would follow it, and a target on a UNC path (`\\attacker\s\x`, say from a
/// mounted VHDX) would open an SMB session that sends the user's NTLM credentials before any containment check
/// runs. Other reparse points (Cloud Files placeholders, dedup) are walked through. Only then is the path
/// canonicalized.
pub fn canonicalize_reference(base: &Path, joined: &Path) -> io::Result<PathBuf> {
    imp::canonicalize_reference(base, joined)
}

/// Whether `e` is [`canonicalize_reference`]'s refusal of a path outside `base` or through a reparse point
/// (always `false` on Unix, where it is never refused).
pub fn is_outside_base(e: &io::Error) -> bool {
    imp::is_outside_base(e)
}

/// The marker inside [`not_regular_file`]'s error; it displays (and debug-prints) as the plain message did.
struct NotRegularFile;

impl fmt::Display for NotRegularFile {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("not a regular file")
    }
}

impl fmt::Debug for NotRegularFile {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        fmt::Debug::fmt("not a regular file", f)
    }
}

impl std::error::Error for NotRegularFile {}

/// Whether file names compare case-insensitively on this OS (Windows, and macOS with its default APFS volume).
pub const NAMES_CASE_INSENSITIVE: bool = cfg!(any(windows, target_os = "macos"));

// MARK: - admin-only trees (the managed folder's trust rule)

/// One path component's owner and mode, for [`chain_is_admin_only`] (Unix).
#[cfg(feature = "vault")]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ChainLink {
    /// The owner's user id.
    pub uid: u32,
    /// The owning group id (not part of the rule: any group write is refused).
    pub gid: u32,
    /// The mode bits (`st_mode`).
    pub mode: u32,
    /// Whether the component is a symbolic link.
    pub symlink: bool,
}

/// The pure Unix rule over the components from `/` to an item: every one is owned by root, is no symlink and is
/// neither group- nor world-writable (no group exception: this also covers a Linux POSIX ACL, whose mask shows in
/// the group bits).
#[cfg(feature = "vault")]
pub fn chain_is_admin_only(chain: &[ChainLink]) -> bool {
    !chain.is_empty() && chain.iter().all(|m| !m.symlink && m.uid == 0 && m.mode & 0o022 == 0)
}

/// Whether only an administrator can have written `path` (a folder or a file at or below `root`).
///
/// - Unix: every component from `/` to `path` passes [`chain_is_admin_only`]; macOS: none has an extended ACL entry
///   that allows a write-class right ([`has_allow_acl`]). `root` is not used. A relative path is `Ok(false)`.
/// - Windows: `path` is admin-only from `root` down, and above `root` only what could replace or rename `root` is
///   refused (`macvpn_winsys::acl_check::is_admin_only_below`). Verbatim drive paths are written as plain ones
///   first ([`without_verbatim_disk`]).
///
/// # Errors
/// Any component's metadata or ACL cannot be read (callers treat it as untrusted).
#[cfg(feature = "vault")]
pub fn admin_only_below(root: &Path, path: &Path) -> io::Result<bool> {
    imp::admin_only_below(root, path)
}

/// Whether an open file's metadata passes the file part of [`admin_only_below`]: Unix: owned by root, not group-
/// or world-writable (so the read uses the checked file); Windows: always `true` (the path check opened its own
/// handle, and every folder on the way is admin-only).
#[cfg(feature = "vault")]
pub fn opened_admin_only(meta: &Metadata) -> bool {
    imp::opened_admin_only(meta)
}

/// Whether `path` has an extended ACL entry that allows a write-class right (macOS; a symlink is not followed):
/// write / add file, append / add subdirectory, delete, delete child, write security, change owner, write
/// attributes or write extended attributes. Read-only allow entries and deny entries are accepted. Other OSes:
/// `Ok(false)` (Linux ACLs show in the group bits; Windows ACLs are part of [`admin_only_below`]).
///
/// # Errors
/// The ACL cannot be read.
#[cfg(feature = "vault")]
pub fn has_allow_acl(path: &Path) -> io::Result<bool> {
    imp::has_allow_acl(path)
}

/// `\\?\C:\dir` (a verbatim path to a drive, as `fs::canonicalize` returns it on Windows) as `C:\dir`; every other
/// path, including the other verbatim, UNC and device forms, is returned unchanged (the Windows check then refuses
/// it). Pure text: the same on every OS, in every build (the WinVPN Service's pre-logon folder checks the
/// importer's canonical references with it).
pub fn without_verbatim_disk(path: &Path) -> PathBuf {
    let text = path.to_string_lossy();
    if let Some(rest) = text.strip_prefix(r"\\?\") {
        let mut chars = rest.chars();
        if let (Some(drive), Some(':')) = (chars.next(), chars.next())
            && drive.is_ascii_alphabetic()
            && matches!(chars.next(), None | Some('\\'))
        {
            return PathBuf::from(rest);
        }
    }
    path.to_path_buf()
}

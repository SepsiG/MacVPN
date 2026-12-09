//! "Only an administrator can have written this": the managed folder's trust rule (spec section 3), over the OS
//! checks in [`crate::fsx`] (the one core module with OS code). A failure to read any metadata is an error; callers
//! treat it as untrusted (fail closed).
//!
//! - Unix: every component from `/` to the item is owned by root, is no symlink and is neither group- nor
//!   world-writable (no group exception: this also covers a Linux POSIX ACL, whose mask shows in the group bits).
//!   macOS: also no extended ACL entry that allows a write-class right ([`has_allow_acl`]).
//! - Windows: the folder tree from the managed root down must be admin-only in the full sense, while above the root
//!   only what could replace or rename the root is refused (`C:\ProgramData` lets Users add files and folders).
//!
//! The check is on the path, then the file is opened: on Unix [`opened_file_is_trusted`] re-checks the open
//! descriptor, so the read uses the checked file. On Windows the check opens its own handle (a swap in between is
//! not excluded by this module; the folders are admin-only, so only an administrator could do it).

use crate::fsx;
use std::io;
use std::path::Path;

/// One path component's owner and mode (Unix), and the pure rule over the chain from `/` to the item.
pub use crate::fsx::{
    ChainLink as Meta, chain_is_admin_only as chain_is_trusted, has_allow_acl, without_verbatim_disk,
};

/// Whether an open file's metadata passes the file part of the rule (Unix: owned by root, not group- or
/// world-writable; Windows: always true, see the module documentation).
pub fn opened_file_is_trusted(meta: &std::fs::Metadata) -> bool {
    fsx::opened_admin_only(meta)
}

/// Whether `path` (the managed `root`, or a file or folder below it) and every folder above it pass the rule.
/// `root` is used on Windows only.
///
/// # Errors
/// Any component's metadata or ACL cannot be read, or (Windows) the path is not a plain absolute path.
pub fn is_trusted(root: &Path, path: &Path) -> io::Result<bool> {
    fsx::admin_only_below(root, path)
}

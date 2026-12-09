//! Reads the managed folder: its regular files (every user), then the files of the sub-folder named after the
//! user. Hidden names, other users' folders and deeper folders are ignored. Each folder and file must pass the
//! trust check; an untrusted folder stops the scan (nothing is applied), an untrusted file is skipped.

use super::files::{KeptFile, ManagedFile, ManagedProblem};
use super::scope::{Scope, user_folder_matches};
use crate::fsx::{self, Follow, OpenFor};
use crate::importer::MAX_INLINE_FILE_SIZE;
use crate::l10n;
use std::io::Read;
use std::path::{Path, PathBuf};
use zeroize::Zeroizing;

/// The extensions of the files that are configs, as the manual import takes them (the drop zone's `.ovpn`,
/// `.conf`, `.sstp`; compared case-insensitively). Other files (certificates, keys, credential files, notes) are
/// ignored: never read, never reported. A config's referenced files are read through the importer.
pub const CONFIG_EXTENSIONS: &[&str] = &["ovpn", "conf", "sstp"];

/// What the scan found.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum FolderState {
    /// No managed folder: managed connections are removed.
    Absent,
    /// The folder fails the trust check: nothing is changed.
    Untrusted,
    /// The folder (or the user's own sub-folder) cannot be listed: nothing is changed.
    Unreadable,
    /// The folder exists and is trusted.
    Present,
}

/// The result of [`scan`].
pub struct ManagedScan {
    /// Whether the folder exists, is trusted and could be read.
    pub state: FolderState,
    /// The readable, trusted config files: common ones first, then the user's.
    pub files: Vec<ManagedFile>,
    /// What was skipped, and why.
    pub problems: Vec<ManagedProblem>,
    /// Config files that exist but could not be used (untrusted, unreadable, too large, not UTF-8, or in an
    /// untrusted user folder): the caller keeps their current connections.
    pub kept_items: Vec<KeptFile>,
}

/// The trust check of [`scan`]: `Err` and `Ok(false)` both mean untrusted.
pub type TrustCheck<'a> = &'a dyn Fn(&Path) -> std::io::Result<bool>;

/// The check of an opened file's metadata (`trust::opened_file_is_trusted` in production): the read then
/// uses the descriptor that was checked.
pub type OpenedCheck<'a> = &'a dyn Fn(&std::fs::Metadata) -> bool;

/// Whether `name` has one of the [`CONFIG_EXTENSIONS`].
pub fn is_config_name(name: &str) -> bool {
    Path::new(name)
        .extension()
        .and_then(|e| e.to_str())
        .is_some_and(|e| CONFIG_EXTENSIONS.iter().any(|c| c.eq_ignore_ascii_case(e)))
}

/// Scans `root` for the user `login`; `trusted` is `trust::is_trusted` (with the managed root) and `opened` is
/// `trust::opened_file_is_trusted` in production.
pub fn scan(root: &Path, login: &str, trusted: TrustCheck<'_>, opened: OpenedCheck<'_>) -> ManagedScan {
    let mut out =
        ManagedScan { state: FolderState::Present, files: Vec::new(), problems: Vec::new(), kept_items: Vec::new() };
    match std::fs::symlink_metadata(root) {
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
            out.state = FolderState::Absent;
            return out;
        }
        Ok(md) if md.is_dir() && trusted(root).unwrap_or(false) => {}
        _ => {
            out.state = FolderState::Untrusted;
            out.problems.push(untrusted(root));
            return out;
        }
    }
    let Some(listing) = list(root, Scope::Common, &mut out).filter(|l| !l.incomplete) else {
        out.state = FolderState::Unreadable;
        return out;
    };
    // A link named like the user is never followed, and never "no user folder": the user's connections stay.
    if let Some(link) = listing.links.iter().find(|n| user_folder_matches(n, login)) {
        out.problems.push(ManagedProblem { file: link.clone(), reason: untrusted_reason() });
        out.state = FolderState::Unreadable;
        return out;
    }
    read_files(&listing.files, Scope::Common, (trusted, opened), &mut out);
    let user_dir = listing.folders.into_iter().find(|d| user_folder_matches(&name_of(d), login));
    if let Some(user_dir) = user_dir {
        // The names are listed either way (never the contents), so the user's connections survive a bad folder.
        let Some(mine) = list(&user_dir, Scope::User, &mut out).filter(|l| !l.incomplete) else {
            out.state = FolderState::Unreadable;
            return out;
        };
        if trusted(&user_dir).unwrap_or(false) {
            read_files(&mine.files, Scope::User, (trusted, opened), &mut out);
        } else {
            out.problems.push(untrusted(&user_dir));
            out.kept_items.extend(mine.files.iter().map(|f| KeptFile { scope: Scope::User, name: name_of(f) }));
        }
    }
    out
}

fn name_of(p: &Path) -> String {
    p.file_name().map(|n| n.to_string_lossy().into_owned()).unwrap_or_default()
}

/// The config files and the folders directly in a directory, each sorted by name.
struct Listing {
    files: Vec<PathBuf>,
    folders: Vec<PathBuf>,
    /// The names of links (symlinks, junctions): never followed, but one named like the user is a refusal.
    links: Vec<String>,
    /// An entry could not be read or examined, so the listing may be missing a folder or file.
    incomplete: bool,
}

/// Not covered by a test: a `read_dir` iterator error or a failing `file_type` needs a file system that fails in
/// the middle of a listing (nothing portable can simulate it); those paths set `incomplete`, which makes the scan
/// [`FolderState::Unreadable`], like a directory that cannot be listed.
///
/// Lists `dir` (no hidden names; files only when they are configs; no links followed). `None` when the directory
/// cannot be listed (a problem is recorded). An entry that cannot be examined is a problem, and when it is a
/// config-named file also a kept item.
fn list(dir: &Path, scope: Scope, out: &mut ManagedScan) -> Option<Listing> {
    let entries = match std::fs::read_dir(dir) {
        Ok(entries) => entries,
        Err(_) => {
            out.problems
                .push(ManagedProblem { file: name_of(dir), reason: l10n::tr("The folder cannot be read", &[]) });
            return None;
        }
    };
    let mut listing = Listing { files: Vec::new(), folders: Vec::new(), links: Vec::new(), incomplete: false };
    for entry in entries {
        let Ok(entry) = entry else {
            out.problems
                .push(ManagedProblem { file: name_of(dir), reason: l10n::tr("The folder cannot be read", &[]) });
            listing.incomplete = true;
            continue;
        };
        let path = entry.path();
        let name = name_of(&path);
        if name.starts_with('.') {
            continue;
        }
        match entry.file_type() {
            Ok(t) if t.is_dir() => listing.folders.push(path),
            Ok(t) if t.is_file() && is_config_name(&name) => listing.files.push(path),
            Ok(t) if t.is_symlink() => {
                if is_config_name(&name) {
                    out.problems.push(untrusted(&path));
                    out.kept_items.push(KeptFile { scope, name: name.clone() });
                }
                listing.links.push(name);
            }
            Ok(_) => {}
            Err(_) => {
                out.problems
                    .push(ManagedProblem { file: name.clone(), reason: l10n::tr("The file cannot be read", &[]) });
                if is_config_name(&name) {
                    out.kept_items.push(KeptFile { scope, name: name.clone() });
                } else {
                    // It may be the user's folder.
                    listing.incomplete = true;
                }
            }
        }
    }
    listing.files.sort();
    listing.folders.sort();
    Some(listing)
}

fn read_files(paths: &[PathBuf], scope: Scope, checks: (TrustCheck<'_>, OpenedCheck<'_>), out: &mut ManagedScan) {
    let (trusted, opened) = checks;
    for path in paths {
        let name = name_of(path);
        let read = if trusted(path).unwrap_or(false) { read_limited(path, opened) } else { Err(untrusted_reason()) };
        match read {
            Ok(content) => out.files.push(ManagedFile {
                scope,
                name,
                folder: path.parent().map(Path::to_path_buf).unwrap_or_default(),
                content,
            }),
            Err(reason) => {
                out.kept_items.push(KeptFile { scope, name: name.clone() });
                out.problems.push(ManagedProblem { file: name, reason });
            }
        }
    }
}

/// Reads a config file through the descriptor that was checked (Unix: owner and write bits of the open file).
fn read_limited(path: &Path, opened: OpenedCheck<'_>) -> Result<Zeroizing<String>, String> {
    let unreadable = || l10n::tr("The file cannot be read", &[]);
    let (file, stat) = fsx::open_regular(path, OpenFor::Read, Follow::No, true).map_err(|_| unreadable())?;
    if !opened(&stat) {
        return Err(untrusted_reason());
    }
    let mut bytes = Zeroizing::new(Vec::new());
    file.take(MAX_INLINE_FILE_SIZE as u64 + 1).read_to_end(&mut bytes).map_err(|_| unreadable())?;
    if bytes.len() > MAX_INLINE_FILE_SIZE {
        return Err(l10n::tr("The file is larger than 1 MB", &[]));
    }
    std::str::from_utf8(&bytes)
        .map(|text| Zeroizing::new(text.to_string()))
        .map_err(|_| l10n::tr("The file is not UTF-8 text", &[]))
}

fn untrusted_reason() -> String {
    l10n::tr("Ignored: users other than administrators can change it", &[])
}

fn untrusted(path: &Path) -> ManagedProblem {
    ManagedProblem { file: name_of(path), reason: untrusted_reason() }
}

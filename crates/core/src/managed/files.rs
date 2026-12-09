//! The files the managed folder scan reads, the ones it keeps or skips, and the credential-line stripping. Shared
//! by the managed catalog (`payload`, `vault` builds) and the WinVPN Service's pre-logon folder (every build).

use super::scope::{Scope, item_id};
use std::path::PathBuf;
use uuid::Uuid;
use zeroize::Zeroizing;

/// One file read from the managed folder.
#[derive(Clone)]
pub struct ManagedFile {
    /// Whether the file is for every user or for the current user only.
    pub scope: Scope,
    /// The file name (no folder).
    pub name: String,
    /// The folder it was read from: the base for the files its config references.
    pub folder: PathBuf,
    /// The file's text (wiped on drop: it can carry keys).
    pub content: Zeroizing<String>,
}

/// A file (or folder) that was left out, with a reason in the user's language. Never contains file contents.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ManagedProblem {
    /// The file or folder name.
    pub file: String,
    /// Why it was left out.
    pub reason: String,
}

/// A config file the scan found but could not use (untrusted, unreadable, too large, not UTF-8, or in an untrusted
/// user folder): its current connection is kept as stored.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct KeptFile {
    /// Whether the file is for every user or for the current user only.
    pub scope: Scope,
    /// The file name (no folder).
    pub name: String,
}

impl KeptFile {
    /// The payload item id of the file's connection ([`item_id`]).
    pub fn item_id(&self) -> Uuid {
        item_id(&self.scope, &self.name)
    }
}

/// `auth-user-pass <file>` / `askpass <file>` become the bare directive: a managed payload never carries a user's
/// secrets; the user is asked at the first connect. Other lines (and `[inline]` ones) are unchanged.
pub fn strip_credential_files(content: &str) -> Zeroizing<String> {
    let mut out = Zeroizing::new(String::with_capacity(content.len()));
    for (i, raw) in content.split('\n').enumerate() {
        if i > 0 {
            out.push('\n');
        }
        let mut words = raw.split_whitespace();
        let first = words.next().unwrap_or_default().to_lowercase();
        let directive = first.strip_prefix("--").unwrap_or(&first);
        let has_file = words.next().is_some_and(|argument| argument != "[inline]");
        if matches!(directive, "auth-user-pass" | "askpass") && has_file {
            out.push_str(directive);
            if raw.ends_with('\r') {
                out.push('\r');
            }
        } else {
            out.push_str(raw);
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::strip_credential_files;

    #[test]
    fn credential_file_arguments_are_dropped_and_everything_else_is_kept() {
        let input = "client\n--auth-user-pass f\nAskPass \"a b\"\n  auth-user-pass\tx.txt\nauth-user-pass [inline]\n\
                     auth-user-pass\nremote a 1\n";
        let expected = "client\nauth-user-pass\naskpass\nauth-user-pass\nauth-user-pass [inline]\nauth-user-pass\n\
                        remote a 1\n";
        assert_eq!(&*strip_credential_files(input), expected);
    }

    #[test]
    fn carriage_returns_survive() {
        assert_eq!(&*strip_credential_files("auth-user-pass f\r\nclient\r\n"), "auth-user-pass\r\nclient\r\n");
    }
}

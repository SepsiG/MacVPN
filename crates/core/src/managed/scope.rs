//! Who a managed file is for, and its stable item id.

use sha2::{Digest, Sha256};
use uuid::{Builder, Uuid};

const ITEM_ID_DOMAIN: &[u8] = b"macvpn-managed-item-v1\n";

/// Where a managed file lies: directly in the managed folder (every user) or in the user's own sub-folder.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Scope {
    /// Directly in the managed folder: for every user.
    Common,
    /// In the sub-folder named after the user.
    User,
}

impl Scope {
    fn as_str(self) -> &'static str {
        match self {
            Scope::Common => "common",
            Scope::User => "user",
        }
    }
}

fn name_key(name: &str) -> String {
    if crate::fsx::NAMES_CASE_INSENSITIVE { name.to_lowercase() } else { name.to_string() }
}

/// The payload item id of a managed file: stable while the file keeps its scope and name, so its connection keeps
/// its pins, ranking and stored login across changes.
pub fn item_id(scope: &Scope, file_name: &str) -> Uuid {
    let mut hash = Sha256::new();
    hash.update(ITEM_ID_DOMAIN);
    hash.update(scope.as_str().as_bytes());
    hash.update(b"\n");
    hash.update(name_key(file_name).as_bytes());
    let digest = hash.finalize();
    let mut bytes = [0u8; 16];
    bytes.copy_from_slice(&digest[..16]);
    Builder::from_custom_bytes(bytes).into_uuid()
}

/// Folder names in the managed folder that are never a user's folder: `prelogon` holds the sign-in screen's
/// configs (WinVPN pre-logon VPN), which no user may read.
pub const RESERVED_FOLDERS: [&str; 1] = ["prelogon"];

/// Whether `name` is one of the [`RESERVED_FOLDERS`] (compared like file names).
pub fn is_reserved(name: &str) -> bool {
    RESERVED_FOLDERS.iter().any(|r| name_key(r) == name_key(name))
}

/// Whether a sub-folder named `folder` is the one of the user `login` (case-insensitive where file names are). A
/// reserved name never is.
pub fn user_folder_matches(folder: &str, login: &str) -> bool {
    !login.is_empty() && !is_reserved(folder) && name_key(folder) == name_key(login)
}

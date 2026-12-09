# Managed folder Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** MacVPN, WinVPN and LinVPN import VPN configs that an administrator copies into an admin-only folder (common part plus a per-user sub-folder), keep them in step with it and remove them when the files go away.

**Architecture:** A pure core module (`macvpn_core::managed`) scans the folder (trust check, importer) and builds a `CatalogPayload`. The app-core `CatalogService` applies it through the existing team catalog planner/executor under a fixed, well-known catalog id. A `ManagedService` in app-core debounces sync requests coming from a file system watcher (`notify` crate), app start and vault unlock. The UI shows a "Managed" root folder, a badge, a read-only reason and a Settings section.

**Tech Stack:** Rust (workspace crates `core`, `app-core`, `platform-api`, `platform-{mac,win,linux}`, `winsys`, `helper`), Tauri 2, Svelte 5 + TypeScript (Vitest), WiX (MSI), Debian packaging.

**Spec:** `docs/superpowers/specs/2026-12-09-managed-folder-design.md` (read it first).

**Conventions for every task**
- Test first, see it fail, then implement. Run only the touched crate's tests per task (`cargo test -p <crate>`); the full suite runs once in Task 12.
- `cargo fmt`, `cargo clippy -p <crate> --all-targets -- -D warnings` clean before each commit; for Windows-only code also `cargo clippy --target x86_64-pc-windows-msvc -p <crate>` (see `scripts/check-windows.sh`).
- Every user-facing string goes through `l10n::tr` (Rust) or the UI's `t()` and gets a Hungarian entry in `crates/core/l10n/strings.json`; run `scripts/check-l10n.sh`.
- Doc comments (`///`, `//!`) on every public item. No `unwrap()` outside tests.
- Commit messages: imperative, scope prefix (`core:`, `app-core:`, `ui:`, …), ending with the `Co-Authored-By` line.

---

## File structure

| File | Responsibility |
| --- | --- |
| `crates/core/src/managed/mod.rs` (new) | Module doc, `MANAGED_CATALOG_ID`, `MANAGED_ROOT_NAME`, re-exports |
| `crates/core/src/managed/scope.rs` (new) | `Scope` (common / user), user-name matching, item id derivation |
| `crates/core/src/managed/payload.rs` (new) | `ManagedFile` → `CatalogPayload` + `ManagedProblem`s (importer, credential lines stripped) |
| `crates/core/src/managed/trust.rs` (new) | Unix: owner/mode chain check (pure rule + `std::fs` reader). Windows: `winsys::acl_check::is_admin_only` |
| `crates/core/src/managed/scan.rs` (new) | Reads the folder and the user's sub-folder into `ManagedScan` |
| `crates/core/src/lib.rs` | `pub mod managed;` (behind the `vault` feature, like `catalog`) |
| `crates/app-core/src/catalog.rs` | `apply` split into `apply_payload`; `apply_managed`; managed id excluded from refresh/view/unsubscribe; badge kind |
| `crates/app-core/src/managed.rs` (new) | `ManagedService`: sync, debounce, status view |
| `crates/app-core/src/folder_watch.rs` (new) | `watch_folders(root, sub_folders, on_change)` over `notify` (non-recursive; nothing above the root) |
| `crates/platform-api/src/lib.rs` | `fn managed_root(&self) -> Option<PathBuf>` on the platform trait |
| `crates/platform-{mac,win,linux}/src/...platform.rs` | `managed_root` implementations |
| `crates/winsys/src/file.rs` | `Protection::AdminsUsersRead` |
| `crates/helper/src/windows/sys/managed_dir.rs` (new) | The service creates/checks `C:\ProgramData\WinVPN-Managed` |
| `packaging/linux/deb/...` | `/etc/linvpn/managed` (root:root 0755) in the package |
| `app/src-tauri/src/managed.rs` (new), `main.rs` | Wiring, Tauri commands `managed_view`, `managed_sync_now` |
| `app/ui/src/lib/manage/ManagedSection.svelte` (new), `catalog/TeamBadge.svelte`, `manage/Detail.svelte` | UI |
| `docs/*user-guide*.md`, `README.md`, `docs/manual-test-checklist.md` | Admin guide EN/HU, checklist |

---

### Task 1: Scope and item ids

**Files:**
- Create: `crates/core/src/managed/mod.rs`, `crates/core/src/managed/scope.rs`
- Modify: `crates/core/src/lib.rs` (add `pub mod managed;` next to `pub mod catalog;`, same `cfg(feature = "vault")`)
- Test: `crates/core/tests/managed_scope.rs`

- [ ] **Step 1: Write the failing test**

```rust
//! The managed folder's scopes and item ids.
#![cfg(feature = "vault")]

use macvpn_core::managed::scope::{Scope, item_id, user_folder_matches};
use macvpn_core::managed::MANAGED_CATALOG_ID;

#[test]
fn an_item_id_is_stable_and_depends_on_scope_and_name() {
    let a = item_id(&Scope::Common, "Office.ovpn");
    assert_eq!(a, item_id(&Scope::Common, "Office.ovpn"));
    assert_ne!(a, item_id(&Scope::User, "Office.ovpn"));
    assert_ne!(a, item_id(&Scope::Common, "Home.ovpn"));
    assert_ne!(a, MANAGED_CATALOG_ID);
}

#[test]
fn file_names_compare_like_the_file_system() {
    let same = item_id(&Scope::Common, "office.ovpn") == item_id(&Scope::Common, "OFFICE.ovpn");
    assert_eq!(same, cfg!(any(windows, target_os = "macos")));
}

#[test]
fn the_user_folder_matches_the_login_name() {
    assert!(user_folder_matches("alice", "alice"));
    assert_eq!(user_folder_matches("Alice", "alice"), cfg!(any(windows, target_os = "macos")));
    assert!(!user_folder_matches("bob", "alice"));
    assert!(!user_folder_matches("", ""));
}

#[test]
fn the_managed_catalog_id_is_fixed() {
    assert_eq!(MANAGED_CATALOG_ID.to_string(), "6d616e61-6765-4466-9f6c-646572000001");
}
```

- [ ] **Step 2: Run it** — `cargo test -p macvpn-core --test managed_scope` → fails to compile (`managed` missing).

- [ ] **Step 3: Implement**

`crates/core/src/managed/mod.rs`:

```rust
//! The managed folder (spec `2026-12-09-managed-folder-design.md`): VPN configs an administrator copies into an
//! admin-only folder, imported as a read-only catalog under [`MANAGED_CATALOG_ID`]. This module is pure apart from
//! [`scan`] and [`trust`], which read the file system.

pub mod payload;
pub mod scan;
pub mod scope;
pub mod trust;

use uuid::Uuid;

/// The well-known catalog id of the managed subscription (ASCII "managed folder" in the first bytes, a valid v4
/// layout). The app recognises the managed subscription by it.
pub const MANAGED_CATALOG_ID: Uuid = Uuid::from_u128(0x6d616e61_6765_4466_9f6c_646572000001);

/// The name of the managed root folder in the connection list (also the subscription's name). Not translated: it
/// is stored in the vault; the UI shows the badge text in the user's language.
pub const MANAGED_ROOT_NAME: &str = "Managed";
```

`crates/core/src/managed/scope.rs`:

```rust
//! Who a managed file is for, and its stable item id.

use sha2::{Digest, Sha256};
use uuid::{Builder, Uuid};

const ITEM_ID_DOMAIN: &[u8] = b"macvpn-managed-item-v1\n";

/// Where a managed file lies: directly in the managed folder (every user) or in the user's own sub-folder.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Scope {
    Common,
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

/// Whether file names compare case-insensitively on this OS (Windows, macOS' default APFS).
const CASE_INSENSITIVE: bool = cfg!(any(windows, target_os = "macos"));

fn name_key(name: &str) -> String {
    if CASE_INSENSITIVE { name.to_lowercase() } else { name.to_string() }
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

/// Whether a sub-folder named `folder` is the one of the user `login` (case-insensitive where file names are).
pub fn user_folder_matches(folder: &str, login: &str) -> bool {
    !login.is_empty() && name_key(folder) == name_key(login)
}
```

Create empty-but-documented `payload.rs`, `scan.rs`, `trust.rs` (`//! …` line only) so the module compiles; Tasks 2–4 fill them.

- [ ] **Step 4: Run** — `cargo test -p macvpn-core --test managed_scope` → 4 passed.
- [ ] **Step 5: Commit** — `git add crates/core && git commit -m "core: managed folder scopes and item ids"`

---

### Task 2: Payload from managed files

**Files:**
- Modify: `crates/core/src/managed/payload.rs`
- Test: `crates/core/tests/managed_payload.rs`

The builder runs each file through `importer::prepare` with the file's folder as the base (so `ca ca.crt` next to it is inlined), drops credential-file lines, and refuses a file with blocking issues.

- [ ] **Step 1: Write the failing test**

```rust
//! Building the managed catalog payload.
#![cfg(feature = "vault")]

mod common;

use common::TempDir;
use macvpn_core::catalog::payload::validate_payload;
use macvpn_core::managed::payload::{ManagedFile, build_payload};
use macvpn_core::managed::scope::{Scope, item_id};
use macvpn_core::models::VPNKind;
use std::fs;

const OVPN: &str = "client\nremote vpn.example.com 1194\nauth-user-pass\n";

fn file(dir: &std::path::Path, scope: Scope, name: &str, content: &str) -> ManagedFile {
    fs::write(dir.join(name), content).unwrap();
    ManagedFile { scope, name: name.into(), folder: dir.to_path_buf(), content: content.into() }
}

#[test]
fn every_importable_file_becomes_one_connection() {
    let tmp = TempDir::new();
    let files = vec![
        file(tmp.path(), Scope::Common, "Office.ovpn", OVPN),
        file(tmp.path(), Scope::User, "Mine.ovpn", "client\nremote a 1194\nmanagement 127.0.0.1 1\n"),
    ];
    let built = build_payload(&files);
    assert!(built.problems.is_empty(), "{:?}", built.problems);
    let names: Vec<_> = built.payload.connections.iter().map(|c| c.name.as_str()).collect();
    assert_eq!(names, ["Office", "Mine"]);
    assert_eq!(built.payload.connections[0].id, item_id(&Scope::Common, "Office.ovpn"));
    assert_eq!(built.payload.connections[0].kind, VPNKind::Openvpn);
    assert!(built.payload.connections[1].config.contains("# [disabled on import] management"));
    validate_payload(&built.payload).unwrap();
}

#[test]
fn credential_files_are_never_read() {
    let tmp = TempDir::new();
    fs::write(tmp.path().join("auth.txt"), "user\npass\n").unwrap();
    let files = vec![file(tmp.path(), Scope::User, "A.ovpn", "client\nremote a 1194\nauth-user-pass auth.txt\n")];
    let built = build_payload(&files);
    let config = &built.payload.connections[0].config;
    assert!(config.lines().any(|l| l == "auth-user-pass"));
    assert!(!config.contains("auth.txt") && !config.contains("user\npass"));
}

#[test]
fn a_broken_file_is_skipped_and_reported_and_the_rest_imports() {
    let tmp = TempDir::new();
    let files = vec![
        file(tmp.path(), Scope::Common, "Bad.ovpn", "client\nremote a 1194\nplugin x.so\n"),
        file(tmp.path(), Scope::Common, "Good.ovpn", OVPN),
    ];
    let built = build_payload(&files);
    assert_eq!(built.payload.connections.len(), 1);
    let failed: Vec<_> = built.problems.iter().map(|p| p.file.as_str()).collect();
    assert_eq!(failed, ["Bad.ovpn"]);
    assert_eq!(built.failed_items, vec![item_id(&Scope::Common, "Bad.ovpn")]);
}

#[test]
fn two_files_with_the_same_stem_get_distinct_names() {
    let tmp = TempDir::new();
    let user = tmp.path().join("u");
    fs::create_dir(&user).unwrap();
    let files =
        vec![file(tmp.path(), Scope::Common, "Office.ovpn", OVPN), file(&user, Scope::User, "Office.ovpn", OVPN)];
    let built = build_payload(&files);
    let names: Vec<_> = built.payload.connections.iter().map(|c| c.name.as_str()).collect();
    assert_eq!(names, ["Office", "Office (2)"]);
    validate_payload(&built.payload).unwrap();
}
```

(`crates/core/tests/common/mod.rs` already provides `TempDir`; check its API and adjust `tmp.path()` if it differs.)

- [ ] **Step 2: Run** — `cargo test -p macvpn-core --test managed_payload` → compile error.

- [ ] **Step 3: Implement** `crates/core/src/managed/payload.rs`:

```rust
//! The managed files as a catalog payload: one connection per importable file, named after the file, with the
//! import's fixes and checks. A file that cannot be imported is reported and left out; its item id is returned so
//! the caller keeps the connection it had (a broken copy never deletes a working connection).

use super::scope::{Scope, item_id};
use crate::catalog::payload::{CatalogConnection, CatalogPayload, payload_version};
use crate::dns_settings::DnsSetting;
use crate::importer;
use crate::l10n;
use crate::models::OTPSetting;
use std::collections::{BTreeMap, HashSet};
use std::path::PathBuf;
use uuid::Uuid;
use zeroize::Zeroizing;

/// One file read from the managed folder.
#[derive(Clone)]
pub struct ManagedFile {
    pub scope: Scope,
    /// The file name (no folder).
    pub name: String,
    /// The folder it was read from: the base for the files its config references.
    pub folder: PathBuf,
    pub content: Zeroizing<String>,
}

/// A file (or folder) that was left out, with a reason in the user's language. Never contains file contents.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ManagedProblem {
    pub file: String,
    pub reason: String,
}

/// The result of [`build_payload`].
pub struct BuiltPayload {
    pub payload: CatalogPayload,
    pub problems: Vec<ManagedProblem>,
    /// Item ids of the files that failed: the caller keeps their current connections.
    pub failed_items: Vec<Uuid>,
}

/// Builds the payload from `files` (in the order given: common files first, then the user's).
pub fn build_payload(files: &[ManagedFile]) -> BuiltPayload {
    let mut connections = Vec::new();
    let mut problems = Vec::new();
    let mut failed_items = Vec::new();
    let mut names = HashSet::new();
    for f in files {
        match connection(f) {
            Ok(mut c) => {
                c.name = unique_name(&c.name, &mut names);
                connections.push(c);
            }
            Err(reason) => {
                failed_items.push(item_id(&f.scope, &f.name));
                problems.push(ManagedProblem { file: f.name.clone(), reason });
            }
        }
    }
    let payload = CatalogPayload {
        version: payload_version(&connections),
        folders: Vec::new(),
        connections,
        credential_slots: Vec::new(),
        shared_secrets: BTreeMap::new(),
    };
    BuiltPayload { payload, problems, failed_items }
}

fn connection(f: &ManagedFile) -> Result<CatalogConnection, String> {
    let without_credentials = strip_credential_files(&f.content);
    let prepared = importer::prepare(&f.name, &without_credentials, &f.folder).map_err(|e| e.message())?;
    if let Some(issue) = prepared.issues.first() {
        return Err(l10n::tr("Line %d: %@", &[l10n::Arg::Int(issue.line), l10n::Arg::Str(&issue.message)]));
    }
    let stem = std::path::Path::new(&f.name).file_stem().and_then(|s| s.to_str()).unwrap_or(&f.name);
    Ok(CatalogConnection {
        id: item_id(&f.scope, &f.name),
        name: stem.to_string(),
        kind: prepared.kind,
        folder: None,
        color: None,
        config: Zeroizing::new(prepared.config),
        native: None,
        otp: OTPSetting::default(),
        dns: DnsSetting::default(),
        slot: None,
        secret_refs: BTreeMap::new(),
    })
}

/// `auth-user-pass <file>` / `askpass <file>` become the bare directive: a managed payload never carries a user's
/// secrets; the user is asked at the first connect.
fn strip_credential_files(content: &str) -> String {
    content
        .split('\n')
        .map(|raw| {
            let line = raw.trim();
            let first = line.split([' ', '\t']).next().unwrap_or_default().to_ascii_lowercase();
            let first = first.strip_prefix("--").unwrap_or(&first).to_string();
            if (first == "auth-user-pass" || first == "askpass") && line.split([' ', '\t']).nth(1).is_some_and(|a| a != "[inline]") {
                first
            } else {
                raw.to_string()
            }
        })
        .collect::<Vec<_>>()
        .join("\n")
}

fn unique_name(base: &str, taken: &mut HashSet<String>) -> String {
    let mut n = 1;
    let mut name = base.to_string();
    while !taken.insert(name.to_lowercase()) {
        n += 1;
        name = format!("{base} ({n})");
    }
    name
}
```

Verify against the code before running: the exact field names of `CatalogConnection`/`CatalogPayload` (`crates/core/src/catalog/payload.rs:87-133`), `OTPSetting`/`DnsSetting` `Default` impls (add `#[derive(Default)]` only if missing and the default is "off"/"automatic"), the `l10n::Arg` variants (`crates/core/src/l10n.rs`; use the existing format key for "line N: message" if one exists, otherwise add `"Line %d: %@"` to `strings.json` with HU `"%d. sor: %@"`), and that `ValidationIssue` has `line`/`message`. A kind that `importer::prepare` refuses is reported through `e.message()`; non-config files never reach the builder (the scan ignores them by extension).

- [ ] **Step 4: Run** — `cargo test -p macvpn-core --test managed_payload` → 4 passed; `scripts/check-l10n.sh` clean.
- [ ] **Step 5: Commit** — `core: managed files to a catalog payload`

---

### Task 3: Trust check

**Files:**
- Modify: `crates/core/src/managed/trust.rs`
- Test: `crates/core/tests/managed_trust.rs`

Unix rule (pure, over metadata): every path component from `/` to the item is owned by uid 0, is not a symlink, is not world-writable, and is group-writable only when its gid is 0 (macOS also gid 80 `admin`). Files: also regular. Windows: `macvpn_winsys::acl_check::is_admin_only(file)` (it checks the file, its folder and all ancestors; reparse points refused).

- [ ] **Step 1: Write the failing test**

```rust
//! The managed folder's trust rule.
#![cfg(feature = "vault")]

#[cfg(unix)]
mod unix {
    use macvpn_core::managed::trust::{Meta, chain_is_trusted, is_trusted};
    use std::path::Path;

    fn m(uid: u32, gid: u32, mode: u32) -> Meta {
        Meta { uid, gid, mode, symlink: false }
    }

    #[test]
    fn root_owned_and_not_writable_by_others_is_trusted() {
        assert!(chain_is_trusted(&[m(0, 0, 0o755), m(0, 0, 0o755), m(0, 1000, 0o640)]));
    }

    #[test]
    fn any_weak_link_breaks_the_chain() {
        assert!(!chain_is_trusted(&[m(0, 0, 0o755), m(501, 20, 0o755)]), "user-owned folder");
        assert!(!chain_is_trusted(&[m(0, 0, 0o757)]), "world writable");
        assert!(!chain_is_trusted(&[m(0, 1000, 0o775)]), "group writable by a user group");
        assert!(chain_is_trusted(&[m(0, 0, 0o775)]), "group writable by root's group");
        assert!(!chain_is_trusted(&[Meta { symlink: true, ..m(0, 0, 0o755) }]), "symlink");
        assert!(!chain_is_trusted(&[]), "nothing to check");
    }

    #[test]
    fn real_paths() {
        assert!(is_trusted(Path::new("/usr/bin")).unwrap());
        let tmp = std::env::temp_dir().join(format!("managed-trust-{}", std::process::id()));
        std::fs::create_dir_all(&tmp).unwrap();
        assert!(!is_trusted(&tmp).unwrap());
        std::fs::remove_dir_all(&tmp).unwrap();
    }
}

#[cfg(windows)]
#[test]
fn system32_is_trusted_and_temp_is_not() {
    use macvpn_core::managed::trust::is_trusted;
    let sys = std::path::PathBuf::from(std::env::var("SystemRoot").unwrap()).join("System32").join("kernel32.dll");
    assert!(is_trusted(&sys).unwrap());
    let tmp = std::env::temp_dir().join(format!("managed-trust-{}.txt", std::process::id()));
    std::fs::write(&tmp, "x").unwrap();
    assert!(!is_trusted(&tmp).unwrap());
    std::fs::remove_file(&tmp).unwrap();
}
```

(macOS: `/usr/bin` is root:wheel 0755 under the sealed system volume — trusted. Linux CI: `/usr/bin` root:root 0755.)

- [ ] **Step 2: Run** — compile error.

- [ ] **Step 3: Implement** `crates/core/src/managed/trust.rs`:

```rust
//! "Only an administrator can have written this": the managed folder's trust rule (spec section 3). A failure to
//! read any metadata is an error; callers treat it as untrusted (fail closed).

use std::io;
use std::path::Path;

/// One path component's owner and mode (Unix).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Meta {
    pub uid: u32,
    pub gid: u32,
    pub mode: u32,
    pub symlink: bool,
}

/// Groups whose write access is accepted: root's group, and on macOS `admin` (gid 80).
const ADMIN_GIDS: &[u32] = if cfg!(target_os = "macos") { &[0, 80] } else { &[0] };

/// The pure rule over the components from `/` to the item.
pub fn chain_is_trusted(chain: &[Meta]) -> bool {
    !chain.is_empty()
        && chain.iter().all(|m| {
            !m.symlink
                && m.uid == 0
                && m.mode & 0o002 == 0
                && (m.mode & 0o020 == 0 || ADMIN_GIDS.contains(&m.gid))
        })
}

/// Whether `path` (a folder or a file) and every folder above it pass the rule.
#[cfg(unix)]
pub fn is_trusted(path: &Path) -> io::Result<bool> {
    use std::os::unix::fs::MetadataExt;
    if !path.is_absolute() {
        return Ok(false);
    }
    let mut chain = Vec::new();
    let mut current = std::path::PathBuf::new();
    for part in path.components() {
        current.push(part);
        let md = std::fs::symlink_metadata(&current)?;
        chain.push(Meta { uid: md.uid(), gid: md.gid(), mode: md.mode(), symlink: md.file_type().is_symlink() });
    }
    Ok(chain_is_trusted(&chain))
}

/// Whether `path` (a file, or a folder) is admin-only: the WinVPN Service's rule for `openvpn.exe`.
#[cfg(windows)]
pub fn is_trusted(path: &Path) -> io::Result<bool> {
    macvpn_winsys::acl_check::is_admin_only(path)
}
```

Check before running: `macvpn-core` must already depend on `macvpn-winsys` for Windows (`fsx/windows.rs` uses it); if `acl_check` is not `pub` from `winsys`, make it so. If `is_admin_only` only accepts files, call it for files only and check the folder through the first file (document that in the scan).

- [ ] **Step 4: Run** — `cargo test -p macvpn-core --test managed_trust`; Windows part via `scripts/check-windows.sh` (compiles) and in CI.
- [ ] **Step 5: Commit** — `core: managed folder trust rule`

---

### Task 4: Folder scan

**Files:**
- Modify: `crates/core/src/managed/scan.rs`
- Test: `crates/core/tests/managed_scan.rs`

`scan(root, login, trusted)` takes the trust check as a parameter so the test can run without root-owned folders.

- [ ] **Step 1: Write the failing test**

```rust
//! Reading the managed folder.
#![cfg(feature = "vault")]

mod common;

use common::TempDir;
use macvpn_core::managed::scan::{FolderState, scan};
use macvpn_core::managed::scope::Scope;
use std::fs;
use std::path::Path;

fn always(_: &Path) -> std::io::Result<bool> {
    Ok(true)
}

#[test]
fn common_files_then_the_users_own_and_nothing_else() {
    let tmp = TempDir::new();
    let root = tmp.path().join("Managed");
    fs::create_dir_all(root.join("alice")).unwrap();
    fs::create_dir_all(root.join("bob")).unwrap();
    fs::create_dir_all(root.join("alice").join("deeper")).unwrap();
    fs::write(root.join("Office.ovpn"), "client\nremote a 1194\n").unwrap();
    fs::write(root.join(".hidden.ovpn"), "x").unwrap();
    fs::write(root.join("alice").join("Mine.ovpn"), "client\nremote b 1194\n").unwrap();
    fs::write(root.join("bob").join("Bob.ovpn"), "client\nremote c 1194\n").unwrap();
    fs::write(root.join("alice").join("deeper").join("No.ovpn"), "x").unwrap();
    let s = scan(&root, "alice", &always);
    assert_eq!(s.state, FolderState::Present);
    let got: Vec<_> = s.files.iter().map(|f| (f.scope, f.name.as_str())).collect();
    assert_eq!(got, [(Scope::Common, "Office.ovpn"), (Scope::User, "Mine.ovpn")]);
    assert!(s.problems.is_empty());
}

#[test]
fn a_missing_folder_is_absent() {
    let tmp = TempDir::new();
    assert_eq!(scan(&tmp.path().join("nope"), "alice", &always).state, FolderState::Absent);
}

#[test]
fn an_untrusted_folder_is_reported_and_read_no_further() {
    let tmp = TempDir::new();
    let root = tmp.path().join("Managed");
    fs::create_dir_all(&root).unwrap();
    fs::write(root.join("Office.ovpn"), "client\nremote a 1194\n").unwrap();
    let s = scan(&root, "alice", &|_: &Path| Ok(false));
    assert_eq!(s.state, FolderState::Untrusted);
    assert!(s.files.is_empty());
    assert_eq!(s.problems.len(), 1);
}

#[test]
fn an_untrusted_file_is_skipped_alone() {
    let tmp = TempDir::new();
    let root = tmp.path().join("Managed");
    fs::create_dir_all(&root).unwrap();
    fs::write(root.join("A.ovpn"), "client\nremote a 1194\n").unwrap();
    fs::write(root.join("B.ovpn"), "client\nremote b 1194\n").unwrap();
    let s = scan(&root, "alice", &|p: &Path| Ok(!p.ends_with("B.ovpn")));
    assert_eq!(s.files.iter().map(|f| f.name.as_str()).collect::<Vec<_>>(), ["A.ovpn"]);
    assert_eq!(s.problems[0].file, "B.ovpn");
}

#[test]
fn a_file_over_one_megabyte_is_refused() {
    let tmp = TempDir::new();
    let root = tmp.path().join("Managed");
    fs::create_dir_all(&root).unwrap();
    fs::write(root.join("Big.ovpn"), vec![b'#'; 1_048_577]).unwrap();
    let s = scan(&root, "alice", &always);
    assert!(s.files.is_empty());
    assert_eq!(s.problems[0].file, "Big.ovpn");
}
```

- [ ] **Step 2: Run** — compile error.

- [ ] **Step 3: Implement** `crates/core/src/managed/scan.rs`:

```rust
//! Reads the managed folder: its regular files (every user), then the files of the sub-folder named after the
//! user. Hidden names, other users' folders and deeper folders are ignored. Each folder and file must pass the
//! trust check; an untrusted folder stops the scan (nothing is applied), an untrusted file is skipped.

use super::payload::{ManagedFile, ManagedProblem};
use super::scope::{Scope, user_folder_matches};
use crate::fsx::{self, Follow, OpenFor};
use crate::importer::MAX_INLINE_FILE_SIZE;
use crate::l10n;
use std::io::Read;
use std::path::{Path, PathBuf};
use zeroize::Zeroizing;

/// What the scan found.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum FolderState {
    /// No managed folder: managed connections are removed.
    Absent,
    /// The folder fails the trust check: nothing is changed.
    Untrusted,
    Present,
}

pub struct ManagedScan {
    pub state: FolderState,
    pub files: Vec<ManagedFile>,
    pub problems: Vec<ManagedProblem>,
}

/// Scans `root` for the user `login`; `trusted` is [`super::trust::is_trusted`] in production.
pub fn scan(root: &Path, login: &str, trusted: &dyn Fn(&Path) -> std::io::Result<bool>) -> ManagedScan {
    let mut out = ManagedScan { state: FolderState::Present, files: Vec::new(), problems: Vec::new() };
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
    let (common, folders) = entries(root);
    read_files(&common, Scope::Common, trusted, &mut out);
    if let Some(user_dir) = folders.into_iter().find(|d| file_name(d).is_some_and(|n| user_folder_matches(n, login))) {
        if trusted(&user_dir).unwrap_or(false) {
            let (mine, _) = entries(&user_dir);
            read_files(&mine, Scope::User, trusted, &mut out);
        } else {
            out.problems.push(untrusted(&user_dir));
        }
    }
    out
}

fn file_name(p: &Path) -> Option<&str> {
    p.file_name().and_then(|n| n.to_str())
}

/// The regular files and the folders directly in `dir` (no hidden names, no links), each sorted by name.
fn entries(dir: &Path) -> (Vec<PathBuf>, Vec<PathBuf>) {
    let mut files = Vec::new();
    let mut folders = Vec::new();
    for entry in std::fs::read_dir(dir).into_iter().flatten().flatten() {
        let path = entry.path();
        if file_name(&path).is_none_or(|n| n.starts_with('.')) {
            continue;
        }
        match entry.file_type() {
            Ok(t) if t.is_file() => files.push(path),
            Ok(t) if t.is_dir() => folders.push(path),
            _ => {}
        }
    }
    files.sort();
    folders.sort();
    (files, folders)
}

fn read_files(paths: &[PathBuf], scope: Scope, trusted: &dyn Fn(&Path) -> std::io::Result<bool>, out: &mut ManagedScan) {
    for path in paths {
        let Some(name) = file_name(path).map(str::to_string) else { continue };
        if !trusted(path).unwrap_or(false) {
            out.problems.push(untrusted(path));
            continue;
        }
        match read_limited(path) {
            Ok(content) => out.files.push(ManagedFile {
                scope,
                name,
                folder: path.parent().map(Path::to_path_buf).unwrap_or_default(),
                content,
            }),
            Err(reason) => out.problems.push(ManagedProblem { file: name, reason }),
        }
    }
}

fn read_limited(path: &Path) -> Result<Zeroizing<String>, String> {
    let too_large = || l10n::tr("The file is larger than 1 MB", &[]);
    let (file, _) = fsx::open_regular(path, OpenFor::Read, Follow::No, true).map_err(|e| e.to_string())?;
    let mut bytes = Zeroizing::new(Vec::new());
    file.take(MAX_INLINE_FILE_SIZE as u64 + 1).read_to_end(&mut bytes).map_err(|e| e.to_string())?;
    if bytes.len() > MAX_INLINE_FILE_SIZE {
        return Err(too_large());
    }
    String::from_utf8(bytes.to_vec()).map(Zeroizing::new).map_err(|_| l10n::tr("The file is not UTF-8 text", &[]))
}

fn untrusted(path: &Path) -> ManagedProblem {
    ManagedProblem {
        file: file_name(path).unwrap_or_default().to_string(),
        reason: l10n::tr("Ignored: users other than administrators can change it", &[]),
    }
}
```

Check: `fsx::open_regular` signature (`crates/core/src/fsx/mod.rs:136`) and `OpenFor` variant names; `MAX_INLINE_FILE_SIZE` is `pub` in `importer` (it is imported by tests) and equals 1 MB. Add the three new strings with Hungarian to `strings.json`:
`"The file is larger than 1 MB"` → `"A fájl nagyobb 1 MB-nál"`, `"The file is not UTF-8 text"` → `"A fájl nem UTF-8 szöveg"`, `"Ignored: users other than administrators can change it"` → `"Kihagyva: nem csak rendszergazda módosíthatja"`.

- [ ] **Step 4: Run** — `cargo test -p macvpn-core --test managed_scan` → 5 passed; `scripts/check-l10n.sh`.
- [ ] **Step 5: Commit** — `core: scan the managed folder`

---

### Task 5: Apply a managed payload through the catalog service

**Files:**
- Modify: `crates/app-core/src/catalog.rs`
- Test: `crates/app-core/tests/managed_apply.rs` (uses `tests/catalog_support/mod.rs`)

Changes in `CatalogService`:
1. Split `fn apply(record, opened, validators, now)` (`catalog.rs:~829`) into a thin wrapper and `fn apply_payload(&self, record, name: &str, version: u64, payload: &CatalogPayload, validators, now, signed_by_successor: bool, publisher: Option<(PublisherKey, Option<PublisherKey>)>) -> RefreshResult` holding the loop, the log, `forget`, `reload`, `applied`, `update_pending_keys` and the notification. Behaviour for team catalogs must stay byte-for-byte the same (all existing catalog tests green).
2. `pub fn apply_managed(&self, root: &Path, built: &BuiltPayload) -> RefreshResult`:
   - loads the record of `MANAGED_CATALOG_ID`; if none, creates it with `Vault::add_subscription(&record, &TeamKey::from_bytes(&[0; 32])?, None)` where `record = SubscriptionRecord { catalog_id: MANAGED_CATALOG_ID, name: MANAGED_ROOT_NAME.into(), source: CatalogSource::File(root.into()), pinned: Fingerprint::from_bytes(&[0; 16])?, applied_version: None, reapply: false, status: Ok, validators: default, last_*: None, failures: 0, has_bearer: false, publisher_key: None, successor_key: None, added: now }`;
   - keeps the connections of `built.failed_items` that exist now: their payload entries are rebuilt from the vault (`v.config(&local)`, name and kind from the stored connection) so the planner sees them unchanged;
   - version = `applied_version.unwrap_or(0) + 1`;
   - calls `apply_payload` and returns its result; the notification text is the existing `update_text` with the name "Managed".
3. `pub fn remove_managed(&self) -> RefreshResult`: applies an empty payload (folder absent). No-op when no record exists.
4. Exclude `MANAGED_CATALOG_ID` from `refresh_all`, `tick` (scheduler), `view()`, and make `unsubscribe` and `update_subscription` return `CatalogServiceError::Managed` (new variant, message `l10n::tr("Managed by your organisation", &[])`).
5. `CatalogBadge` gets `managed: bool` (true for items of `MANAGED_CATALOG_ID`); `read_only_reason` returns `"Managed by your organisation"` for them.

- [ ] **Step 1: Write the failing test** (`crates/app-core/tests/managed_apply.rs`):

```rust
//! The managed payload through the catalog service.
mod catalog_support;
mod common;

use catalog_support::Fixture;
use macvpn_app_core::catalog::RefreshResult;
use macvpn_core::catalog::ids::{CatalogItemKind, local_id};
use macvpn_core::managed::MANAGED_CATALOG_ID;
use macvpn_core::managed::payload::{ManagedFile, build_payload};
use macvpn_core::managed::scope::{Scope, item_id};
use std::path::Path;
use zeroize::Zeroizing;

fn files(dir: &Path, list: &[(&str, &str)]) -> Vec<ManagedFile> {
    list.iter()
        .map(|(n, c)| ManagedFile { scope: Scope::User, name: (*n).into(), folder: dir.into(), content: Zeroizing::new((*c).into()) })
        .collect()
}

const A: &str = "client\nremote a.example.com 1194\nauth-user-pass\n";
const B: &str = "client\nremote b.example.com 1194\nauth-user-pass\n";

#[test]
fn add_change_and_remove_follow_the_folder() {
    let fx = Fixture::new();
    let dir = fx.tmp_dir();
    let id = local_id(MANAGED_CATALOG_ID, CatalogItemKind::Connection, item_id(&Scope::User, "Office.ovpn"));

    let r = fx.service.apply_managed(&dir, &build_payload(&files(&dir, &[("Office.ovpn", A)])));
    assert!(matches!(r, RefreshResult::Applied(s) if s.added == 1));
    assert!(fx.config_of(id).contains("a.example.com"));
    assert!(fx.service.view().is_empty(), "never listed as a team catalog");
    assert!(fx.service.badges().values().any(|b| b.managed));

    let r = fx.service.apply_managed(&dir, &build_payload(&files(&dir, &[("Office.ovpn", B)])));
    assert!(matches!(r, RefreshResult::Applied(s) if s.changed == 1));

    let r = fx.service.apply_managed(&dir, &build_payload(&files(&dir, &[])));
    assert!(matches!(r, RefreshResult::Applied(s) if s.removed == 1));
}

#[test]
fn a_broken_file_keeps_its_working_connection() {
    let fx = Fixture::new();
    let dir = fx.tmp_dir();
    fx.service.apply_managed(&dir, &build_payload(&files(&dir, &[("Office.ovpn", A)])));
    let broken = build_payload(&files(&dir, &[("Office.ovpn", "client\nremote a 1194\nplugin x.so\n")]));
    let r = fx.service.apply_managed(&dir, &broken);
    assert!(!matches!(r, RefreshResult::Applied(s) if s.removed > 0));
    let id = local_id(MANAGED_CATALOG_ID, CatalogItemKind::Connection, item_id(&Scope::User, "Office.ovpn"));
    assert!(fx.config_of(id).contains("a.example.com"));
}

#[test]
fn the_managed_subscription_cannot_be_unsubscribed_or_refreshed() {
    let fx = Fixture::new();
    let dir = fx.tmp_dir();
    fx.service.apply_managed(&dir, &build_payload(&files(&dir, &[("Office.ovpn", A)])));
    assert!(fx.service.unsubscribe(MANAGED_CATALOG_ID).is_err());
    assert!(fx.service.refresh_all(macvpn_app_core::catalog_schedule::RefreshTrigger::Manual).is_empty());
}

#[test]
fn removing_with_no_subscription_does_nothing() {
    let fx = Fixture::new();
    assert!(matches!(fx.service.remove_managed(), RefreshResult::Unchanged));
}
```

Add to `catalog_support::Fixture` the two small helpers the test uses if missing: `tmp_dir() -> PathBuf` (a folder inside the fixture's `TempDir`) and `config_of(local_id) -> String` (reads the vault). Check the real names of `RefreshTrigger` and its manual variant in `catalog_schedule.rs`.

- [ ] **Step 2: Run** — `cargo test -p macvpn-app-core --test managed_apply` → compile errors.
- [ ] **Step 3: Implement** the five changes above. Keep `apply` for team catalogs as a wrapper: `self.apply_payload(record, &opened.header.name, opened.header.version, &opened.payload, validators, now, opened.signed_by_successor, Some((opened.header.publisher_key, opened.header.successor_key)))`.
- [ ] **Step 4: Run** — `cargo test -p macvpn-app-core` (all catalog tests must stay green) → pass.
- [ ] **Step 5: Commit** — `app-core: apply the managed folder through the catalog service`

---

### Task 6: ManagedService (sync and debounce)

**Files:**
- Create: `crates/app-core/src/managed.rs`; Modify: `crates/app-core/src/lib.rs` (`pub mod managed;`)
- Test: `crates/app-core/tests/managed_service.rs`

```rust
/// Production wiring: the platform's managed root and the login name; `trusted` is `trust::is_trusted`.
pub struct ManagedDeps {
    pub root: PathBuf,
    pub login: String,
    pub trusted: Arc<dyn Fn(&Path) -> io::Result<bool> + Send + Sync>,
    pub catalogs: Arc<CatalogService>,
    pub clock: Arc<dyn Clock>,
}

/// The status the Settings section shows.
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize)]
pub struct ManagedView {
    pub folder: String,
    pub user_folder: String,
    pub state: &'static str, // "absent" | "untrusted" | "present"
    pub last_sync: Option<String>, // ISO 8601
    pub problems: Vec<ManagedProblemView>, // { file, reason }
    pub connections: usize,
}

impl ManagedService {
    pub fn new(deps: ManagedDeps) -> Arc<Self>;
    /// Scans and applies now (caller's thread). Locked vault: remembered, retried by `unlocked()`.
    pub fn sync(&self) -> RefreshResult;
    /// Asks for a sync after `DEBOUNCE` (2 s) of quiet; repeated calls inside the window merge.
    pub fn request(&self);
    pub fn unlocked(&self);
    pub fn view(&self) -> ManagedView;
    /// Runs the debounce loop on its own thread (blocks on a condvar; no polling) until `stop()`.
    pub fn start(self: &Arc<Self>) -> JoinHandle<()>;
    pub fn stop(&self);
}
```

`sync`: `scan(&root, &login, &*trusted)` → `Absent` ⇒ `catalogs.remove_managed()`; `Untrusted` ⇒ no apply, problems stored; `Present` ⇒ `build_payload`, problems = scan problems + payload problems, `catalogs.apply_managed(&root, &built)`. Store `last_sync` only on a completed apply/remove. Log one line per sync (counts only, never file contents).

Debounce loop: `Mutex<State { due: Option<Instant>, stop: bool }>` + `Condvar`; `request()` sets `due = now + DEBOUNCE` and notifies; the loop waits with `wait_timeout(due - now)` or `wait()` when `due` is `None`.

- [ ] **Step 1: Write the failing test** — cover: (a) a present folder applies and `view()` reports `present`, 1 connection; (b) `Untrusted` changes nothing and lists the problem; (c) `Absent` after present removes the connection; (d) three `request()` calls within 100 ms lead to exactly one sync (count syncs through a counter in a fake `trusted` closure that is called once per scan root) after the debounce, using a test-only `DEBOUNCE` override `ManagedService::with_debounce(Duration::from_millis(50))`; (e) a locked vault sync returns `Locked` and `unlocked()` runs it. Use `Fixture` from `catalog_support` for the vault and service.
- [ ] **Step 2: Run** — fails.
- [ ] **Step 3: Implement** as above.
- [ ] **Step 4: Run** — `cargo test -p macvpn-app-core --test managed_service` → pass.
- [ ] **Step 5: Commit** — `app-core: managed folder service with debounced sync`

---

### Task 7: Folder watcher and platform roots

**Decision needed before this task (crate choice):** `notify` 8.x (CC0-1.0, FSEvents/inotify/ReadDirectoryChangesW, widely used) vs. own code per OS (the Windows `FindFirstChangeNotification` loop exists in `crates/winsys/src/ras/watch.rs`; macOS kqueue and Linux inotify would be new). Recommendation: `notify` with `default-features = false, features = ["macos_fsevent"]` — one implementation, event-driven on every OS. Confirm the licence is accepted by `scripts/third-party-notices.mjs --check` (all three OS variants) and the dependency tree is small (`cargo tree -p notify`).

**Files:**
- Create: `crates/app-core/src/folder_watch.rs`
- Modify: `crates/app-core/Cargo.toml` (`notify`), `crates/platform-api/src/lib.rs` (trait method), `crates/platform-mac/src/...platform.rs`, `crates/platform-win/src/win/platform.rs`, `crates/platform-linux/src/lin/platform.rs`
- Test: `crates/app-core/tests/folder_watch.rs`, platform tests for `managed_root`

```rust
/// Watches `root` and its `sub_folders` (relative, e.g. the login name), non-recursively. A missing `root`: an
/// inactive watch (no thread, no system watch), not an error. A missing sub-folder is watched through its nearest
/// existing ancestor inside `root` and taken over when it appears. A deleted `root` reports once and ends the watch.
/// `on_change` runs on the watcher's thread; it should only call `ManagedService::request` (which debounces).
/// Dropping the handle stops the watch.
pub fn watch_folders(root: PathBuf, sub_folders: Vec<PathBuf>, on_change: Box<dyn Fn() + Send + Sync>) -> io::Result<FolderWatch>;
```

Implementation notes: create a `notify::recommended_watcher` with a closure that filters events whose paths start with one of the folders (or lie inside the root on the path towards a missing sub-folder), calls `on_change`, and when a watched-for folder appears, adds a watch on it. Watch the root (the common folder) and the user's sub-folder (`sub_folders = [login]`); never anything above the root; the root is watched non-recursively, so a new user folder shows up as an event on the root.

Platform roots (`fn managed_root(&self) -> Option<PathBuf>` on the platform trait, default `None`):
- macOS: `/Library/Application Support/MacVPN/Managed`
- Windows: `macvpn_winsys::known::program_data()?.join("WinVPN-Managed")`
- Linux: `/etc/linvpn/managed`

Login name: macOS/Linux `std::env::var("USER")` cross-checked with the uid's passwd entry (use the existing helper for the current user name if one exists — search `getpwuid` in the platform crates); Windows `GetUserNameW` via `winsys` (search for an existing helper first).

- [ ] **Step 1: Write the failing test** — `folder_watch.rs`: create a temp folder, start `watch_folders([folder])` with a counter, write a file, wait (with a 5 s timeout on a channel, not a sleep loop) for at least one call; then watch a not-yet-existing sub-folder, create it and a file in it, expect a call. Platform tests: each `managed_root()` equals the path above (`#[cfg(target_os)]`).
- [ ] **Step 2–4:** fail → implement → pass (`cargo test -p macvpn-app-core --test folder_watch`, platform crates' tests on their OS / via `check-windows.sh`).
- [ ] **Step 5:** `node scripts/third-party-notices.mjs` (regenerate) and `--check` for default, `--os windows`, `--os linux`; commit the updated `THIRD-PARTY-NOTICES*.txt`. Commit — `app-core: folder watcher for the managed folder`

---

### Task 8: WinVPN Service creates `C:\ProgramData\WinVPN-Managed`

**Files:**
- Modify: `crates/winsys/src/file.rs` (`Protection::AdminsUsersRead`: protected; SYSTEM and Administrators full control; `BUILTIN\Users` read and execute; inherited by children)
- Create: `crates/helper/src/windows/sys/managed_dir.rs`; Modify: the service start-up next to `data_dir::open_service()` to call `managed_dir::ensure()`
- Test: `crates/winsys/tests/...` for the new protection's SDDL; `crates/helper` unit test with `open_at`-style injectable root and owners (mirror `data_dir.rs` tests)

Rule (as `data_dir.rs`): missing ⇒ create with `AdminsUsersRead`; existing ⇒ accept only a real directory owned by SYSTEM/Administrators whose DACL passes `acl_check::is_admin_only`-style "nobody else can change it" (Users may read). An existing folder that fails is **not** repaired: log one line ("WinVPN-Managed has unsafe permissions; managed configs are ignored") and continue (the service must not run degraded for this).

- [ ] Steps: failing tests → implement → `cargo clippy --target x86_64-pc-windows-msvc -p macvpn-helper -p macvpn-winsys` and Windows CI → commit `helper (Windows): create the managed folder`. No macOS root bump (macOS helper unchanged).

---

### Task 9: Linux package and macOS

**Files:**
- Modify: `scripts/build-deb.sh` / `packaging/linux/deb/` so the package ships the empty directory `/etc/linvpn/managed` (root:root 0755) — check how other `/etc` paths are installed; `scripts/test-build-deb.sh` asserts it.
- macOS: nothing is created (the DMG is drag-installed); the docs (Task 11) give the `sudo mkdir -p` / `chown root:wheel` / `chmod 755` lines and the Jamf/MDM approach.

- [ ] Steps: failing assertion in `test-build-deb.sh` → package change → `scripts/test-build-deb.sh` → commit `packaging (Linux): ship /etc/linvpn/managed`.

---

### Task 10: App wiring and UI

**Files:**
- Create: `app/src-tauri/src/managed.rs`; Modify: `app/src-tauri/src/main.rs` (build `ManagedService` after `CatalogService` (`main.rs:213`), start its thread, `watch_folders`, call `managed.unlocked()` where `catalogs.unlocked()`/`wake()` are called, initial `request()` at start), register commands `managed_view`, `managed_sync_now`
- UI: `app/ui/src/lib/manage/ManagedSection.svelte` (new; in the Settings area next to the team catalogs section — find where `TeamCatalogs.svelte` is mounted), `app/ui/src/lib/catalog/TeamBadge.svelte` (text "Managed" when `badge.managed`), `app/ui/src/lib/manage/Detail.svelte` (read-only reason already comes from `read_only_reason`; verify), `app/ui/src/lib/api.ts` (two calls), tests next to them (`*.test.ts`, Vitest)
- l10n: `"Managed"`→`"Felügyelt"`, `"Managed by your organisation"`→`"A szervezeted kezeli"`, `"Managed configs"`→`"Felügyelt konfigurációk"`, `"Folder"`, `"Your folder"`→`"Saját mappa"`, `"Last sync"`→`"Utolsó szinkronizálás"`, `"Sync now"`→`"Szinkronizálás most"`, `"No managed folder on this computer"`→`"Ezen a gépen nincs felügyelt mappa"`, `"%@: %@"` (file: reason) if not present

- After a backup restore (where `catalogs.reschedule()` is called: `app/src-tauri/src/backup.rs`), call `ManagedService::request()`, so the restored managed subscription matches this machine's folder again (spec 4, backup and restore).
- The managed root folder is stored as "Managed": show the localized label ("Felügyelt") for the root of `MANAGED_CATALOG_ID` in the connection list.

Section content (per spec 6): folder path, user folder path, state text, last sync, problem list, "Sync now". Hidden entirely when the state is `absent` and there are no managed connections, except a single muted line "No managed folder on this computer".

- [ ] Steps: Vitest for the view mapping (`managedView → rows`) and the badge text → implement → `npm --prefix app/ui test` and `npm --prefix app/ui run check` → Rust command unit test in `managed.rs` (view serialisation) → commit `ui: managed configs section and badge`.
- [ ] Smoke (memory "smoke only when needed": UI changed → run the existing smoke on macOS after a heads-up to the user).

---

### Task 11: Documentation

**Files:**
- `docs/user-guide.en.md`/`.hu.md`, `docs/winvpn-user-guide.en.md`/`.hu.md`, `docs/linvpn-user-guide.en.md`/`.hu.md`: a section "Managed configs (for administrators)" with
  - the folder per OS, the common/per-user layout, the trust rule in one paragraph;
  - Windows: Group Policy Preferences → Computer Configuration → Preferences → Windows Settings → Files (source `\\server\share\vpn\%LogonUser%.ovpn`, destination `C:\ProgramData\WinVPN-Managed\%LogonUser%\Company.ovpn`, action Replace; item-level targeting optional) plus the `icacls "C:\ProgramData\WinVPN-Managed\<user>" /inheritance:r /grant:r "SYSTEM:(OI)(CI)F" "Administrators:(OI)(CI)F" "<DOMAIN>\<user>:(OI)(CI)RX"` line; Intune: a PowerShell script (as SYSTEM) doing the same copy and `icacls`;
  - macOS: `sudo mkdir -p "/Library/Application Support/MacVPN/Managed/<user>"`, `sudo chown root:wheel` the folder, `sudo chown root:<user>` + `chmod 750` the user folder and `640` the files; Jamf/Munki: a package or a script that does the same;
  - Linux: the folder from the package; Ansible `copy` with `owner: root`, `group: <user>`, `mode: "0640"`;
  - what happens on change/removal/broken file; `management` lines are commented out; passwords asked at first connect.
- `README.md` (EN/HU): one feature bullet.
- `docs/manual-test-checklist.md`: items for each OS (folder created/ACL, common + user file, change, removal while connected, broken file, untrusted folder, other user's folder invisible, GPO copy on a domain-joined Windows if available).
- [ ] Commit `docs: managed configs for administrators`.

---

### Task 12: Full verification, review, merge

- [ ] `cargo fmt --check`; `cargo clippy --workspace --all-targets -- -D warnings`; `cargo clippy --target x86_64-pc-windows-msvc -p macvpn-helper -p macvpn-core -p macvpn-app-core -p macvpn-platform-win`; `cargo test --workspace`; `scripts/test-root.sh`; `scripts/check-windows.sh`; `scripts/check-l10n.sh`; `scripts/check-ignored.sh`; `npm --prefix app/ui test`; notices `--check` ×3.
- [ ] Windows VM (non-admin `winvpn-dev`, see memory): build and run `macvpn-core` managed tests and `folder_watch`; the admin-only parts go to the manual checklist. Linux VM: the same plus a root-owned `/etc/linvpn/managed` end to end if sudo is available there.
- [ ] Energy review: no polling (watcher + condvar), one scan per debounced burst, files ≤ 1 MB, no watch and no work while the folder is absent.
- [ ] crit review of `git diff develop...feat/managed-folder`; address comments.
- [ ] Merge into `develop` (no fast-forward), delete the branch and the worktree. Release is a separate decision.

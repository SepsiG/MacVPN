# WinVPN Pre-logon VPN Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** On the Windows sign-in screen a user picks a pre-logon VPN config, types the VPN credentials (and an MFA code when the server asks), connects, and signs in to Windows over the live tunnel; after the sign-in the user's WinVPN app shows the connection as a "Pre-logon" row and can disconnect it.

**Architecture:** A thin Rust PLAP credential provider DLL (`crates/plap`, `WinVPNPLAP.dll`, loaded by LogonUI as SYSTEM) talks to the WinVPN Service over `\\.\pipe\WinVPN` with five new requests (`prelogon-list|up|status|respond|down`). The service reads the admin-only folder `C:\ProgramData\WinVPN-Managed\prelogon\` with the managed folder's scan and import preparation, runs the config through the existing `up` path under a reserved owner, and hands the connection to the user SID at `WTS_SESSION_LOGON`. Its `status` marks the connection (`"prelogon":"<name>"`), and the app shows it as its own read-only row. The MSI installs and registers the DLL in an optional `PreLogon` feature (off by default).

**Tech Stack:** Rust (workspace crates `core`, `helper`, `winsys`, `app-core`, `platform-api`, `platform-win`, new `plap`), `windows`/`windows-core` 0.62.2 (`#[implement]` COM), Tauri 2, Svelte 5 + TypeScript (Vitest), WiX 3.14 (MSI).

**Spec:** `docs/superpowers/specs/2026-12-09-win-prelogon-design.md` (read it first, including section 9, the spike results). The spike's code is a model for the COM details (branch `spike/plap`, crate `crates/plap-spike`: `provider.rs`, `wire.rs`, `register.ps1`); nothing of it is copied without the changes this plan names.

**Conventions for every task**
- Test first, see it fail, then implement. Run only the touched crate's tests per task (`cargo test -p <crate> --test <name>`); the full suite runs once in Task 20.
- `cargo fmt`, `cargo clippy -p <crate> --all-targets -- -D warnings` clean before each commit. Windows-only code also passes `scripts/check-windows.sh` (both Windows targets, dev and release), and its tests run on the VM through `scripts/win-remote.sh`.
- VM commands: `WINVPN_SSH` and `WINVPN_REMOTE_DIR` come from the environment (for example `WINVPN_REMOTE_DIR=winvpn-work-slot1`); never write a host name or address into the repo, a commit or a log you paste.
- Every user-facing string goes through `tr` (helper: `crate::shared::l10n::tr`; core: `l10n::tr`), the DLL's text table (Task 10) or the UI's `t()`, and gets a Hungarian entry in `crates/core/l10n/strings.json`; run `scripts/check-l10n.sh`.
- Doc comments (`///`, `//!`) on every public item. No `unwrap()`/`expect()` outside tests. No new timers in the service.
- OS-specific code (`cfg(windows)`, `unsafe`) only in the places `crates/app-core/tests/cfg_rule.rs` allows; Task 10 adds `crates/plap/` to both lists.
- Commit messages: imperative, scope prefix (`core:`, `helper:`, `plap:`, `app-core:`, `ui:`, `msi:`, `docs:`), ending with `Co-Authored-By: Claude Opus 5.5 <noreply@anthropic.com>`.
- "Verify against the code before running" notes name the places where the surrounding code is quoted from memory of this plan's research: read the named lines first and adapt the anchor, not the behaviour.

**Helper VERSION rule (`crates/helper/VERSION`, now 21):** every helper change in this plan is in `crates/helper/src/windows/` (compiled on macOS for its tests, but not part of the macOS root layer's behaviour) or in `crates/helper/tests/`. `crates/helper/src/shared/`, `crates/helper/src/macos/` and `crates/helper/src/main.rs` stay untouched, so **no VERSION bump**. Task 20 checks this with `git diff develop -- crates/helper/src/shared crates/helper/src/macos crates/helper/src/main.rs` (must be empty). If an implementer finds they must touch one of those paths, they stop and bump `crates/helper/VERSION` to 22 in the same commit.

---

## File structure

| File | Responsibility |
| --- | --- |
| `crates/core/src/service_proto.rs` | `PRELOGON_*` request names, `SERVICE_VERSION = 3`, `PRELOGON_SERVICE_VERSION` |
| `crates/core/src/lib.rs` | `pub mod managed;` no longer behind the `vault` feature |
| `crates/core/src/managed/mod.rs` | `payload` and `trust` stay `vault`-only; new `files` module; `scan`, `scope` for every build |
| `crates/core/src/managed/files.rs` (new) | `ManagedFile`, `ManagedProblem`, `KeptFile`, `strip_credential_files` (moved out of `payload.rs`) |
| `crates/core/src/managed/scope.rs` | `RESERVED_FOLDERS`, `is_reserved`; `user_folder_matches` never matches a reserved name |
| `crates/core/src/status.rs` | `RootStatus.prelogon: Option<String>` (the `"prelogon"` key) |
| `crates/winsys/src/acl_check.rs` | `readable_by_others(path, also)`: the folder's own DACL lets anyone else read |
| `crates/helper/src/windows/prelogon.rs` (new, pure, every OS) | Ids, the up-secrets parser, config preparation, the list/status wire rendering, the status JSON marker |
| `crates/helper/src/windows/mod.rs` | `pub mod prelogon;` |
| `crates/helper/src/windows/service.rs` | `Caller.session`, `Host::prelogon`, the five requests, the pre-logon record, `owners()` without it, `hand_over_prelogon` |
| `crates/helper/src/windows/sys/prelogon_dir.rs` (new, Windows) | Creates/checks `WinVPN-Managed\prelogon`; the real `PrelogonSource` (scan with the trust rule) |
| `crates/helper/src/windows/sys/mod.rs` | `RealHost.prelogon`; `real_host` gets the source |
| `crates/helper/src/windows/sys/host.rs` | Ensures the folder at start; `WTS_SESSION_LOGON` → handover thread |
| `crates/helper/src/windows/sys/session.rs` | `after_logon(service, session, log)`: the session's user SID, then `hand_over_prelogon` |
| `crates/helper/src/windows/sys/server.rs` | `Caller.session` from the peer's pid (`ProcessIdToSessionId`) |
| `crates/helper/src/windows/sys/console.rs` | `--prelogon-dir <abs dir>`: the console user is the pre-logon caller (debug builds) |
| `crates/helper/tests/service_prelogon.rs` (new) | The requests, limits, owner and handover over the fake engine (every OS) |
| `crates/helper/tests/prelogon_console.rs` (new, Windows) | End to end over the console with the fake OpenVPN |
| `crates/plap/Cargo.toml`, `src/lib.rs` (new) | Package `macvpn-plap`, lib `WinVPNPLAP` (`cdylib` + `rlib`) |
| `crates/plap/src/texts.rs` (new, pure) | The DLL's EN/HU text table, the language rule |
| `crates/plap/src/wire.rs` (new, pure) | Request encoding, response parsing, the list/status parsers |
| `crates/plap/src/tile.rs` (new, pure) | Field layout per config, the connect state machine, the timeout rule |
| `crates/plap/src/client.rs` (new, Windows) | The pipe client (SYSTEM-owned pipe check through winsys), worker threads with timeouts |
| `crates/plap/src/com.rs` (new, Windows) | Class factory, `ICredentialProvider`, `ICredentialProviderCredential` + `IConnectableCredentialProviderCredential`, exports |
| `crates/plap/tests/texts.rs`, `wire.rs`, `tile.rs` (new) | Pure tests (every OS) |
| `crates/plap/tests/com_host.rs` (new, Windows) | In-process COM host over the console service (VM, no admin) |
| `crates/plap/tests/registration_admin.rs` (new, Windows, ignored) | The installed registration (CI `windows-admin`) |
| `crates/app-core/tests/cfg_rule.rs` | `crates/plap/` in `CFG_ALLOWED` and `UNSAFE_ALLOWED` |
| `crates/platform-api/src/helper.rs` | `HelperClient::may_report_prelogon` (default `false`) |
| `crates/platform-win/src/win/service_client.rs`, `ras_engine.rs` | `may_report_prelogon` → `true`; `SERVICE_VERSION` 3 accepted |
| `crates/app-core/src/manager.rs` | `PrelogonEntry` in `Inner` and `ManagerSnapshot`; the 120 s start window; `disconnect_prelogon` |
| `crates/app-core/src/view_model.rs` | `ViewModel.prelogon: Option<RowView>`, `RowView.prelogon` |
| `crates/app-core/tests/prelogon_row.rs` (new) | Manager and view model tests |
| `app/src-tauri/src/commands.rs`, `manage.rs` | Disconnect, log and selection accept the pre-logon id |
| `app/ui/src/lib/api.ts`, `Menu.svelte`, `MenuRow.svelte`, `manage/Sidebar.svelte`, `manage/Manage.svelte`, `manage/PrelogonDetail.svelte` (new) | The row and its read-only detail |
| `app/ui/src/lib/prelogon.test.ts` (new) | Vitest |
| `crates/core/l10n/strings.json` | EN/HU entries |
| `app/src-tauri/wix/service.wxs.in` | Feature `PreLogon`, the DLL component, the COM and PLAP registry keys |
| `scripts/build-msi.sh`, `scripts/test-build-msi.sh` | Build the DLL, `@PLAP_DLL@`, the DLL gates, the feature and registry checks |
| `scripts/bundle-baseline/winvpn-msi-files.txt` | `PFiles/WinVPN/WinVPNPLAP.dll` |
| `scripts/third-party-notices.mjs` | `macvpn-plap` in the Windows root packages |
| `scripts/check-windows.sh`, `scripts/win-remote.sh`, `.github/workflows/ci.yml` | The new package; the admin job installs with `PRELOGON=1` |
| `docs/winvpn-user-guide.en.md`, `.hu.md`, `docs/architecture.md`, `docs/manual-test-checklist.md` | Admin guide, architecture, manual checks |

---

## Resolved points (the spec left these open; **please review each**)

> **R1 — Wire format.** *Review.* `prelogon-list` answers (stdout, UTF-8 lines):
> `prelogon 1`, then optionally `problem <text>`, optionally `active <file-id> <connecting|connected|needs-response|failed>`, then per config `config <file-id> <fields> <name>` (fields: comma list of `user`, `password`, `keypass`, `code`, or `-`) and, for a static challenge, `challenge <file-id> <0|1> <text>` (echo flag). `prelogon-status` answers one line: `idle`, `connecting`, `connected`, `needs-response <0|1> <text>` or `failed <text>`. `prelogon-up <file-id>` takes a body of secret lines (`username=`, `password=`, `keypass=`, `otp=`, each at most once). `prelogon-respond` takes `response=<code>\n`. The DLL adds `--lang hu` when the display language is Hungarian, so every text arrives localized. Texts are one line (line ends become spaces).

> **R2 — Caller check.** *Review.* A pre-logon request is accepted only when `Host::prelogon()` is present and its `is_prelogon_caller(caller)` holds: production compares the pipe identity's SID with `S-1-5-18`; any other caller gets the usage error (exit 2), as the spec says. The debug-only console flag `--prelogon-dir <abs dir>` makes the console's own user the pre-logon caller (the test seam of spec section 6). Release builds have no console (existing MSI gate).

> **R3 — Owner and limits.** *Review.* The pre-logon connection is owned by the reserved owner string `prelogon` (`PRELOGON_OWNER`; a SID always starts with `S-`, so it can never collide). It goes through the **existing** `up`, `status`, `respond`, `down` and `auth-state` code paths with a synthetic `Caller { sid: "prelogon", .. }`, so the engine, the log, the DNS handling and the epoch/busy rules are unchanged. At most one: `prelogon-up` refuses while the record holds another live connection ("A pre-logon connection is already running"). It counts against `MAX_TOTAL`; `MAX_PER_USER` does not apply to SYSTEM's requests because the owner is not SYSTEM. The pipe server's in-flight slots are keyed by the pipe SID (`S-1-5-18`), separate from every user's. `owners()` leaves `prelogon` out (a logoff never drops it); `shutdown()` takes it down like everything else.

> **R4 — Protocol version.** *Review.* `SERVICE_VERSION` becomes 3 (the app requires exactly the matching service; the MSI ships both). `DNS_SERVICE_VERSION` stays 2. `PRELOGON_SERVICE_VERSION = 3` documents the first version with the requests.

> **R5 — Reserved name.** *Review.* `managed::scope::RESERVED_FOLDERS = ["prelogon"]` and `is_reserved(name)` (compared like file names: case-insensitive on Windows). `user_folder_matches` returns `false` for a reserved name, so a user called `prelogon` never gets that folder, and a link of that name is not "the user's link". To let the service (built without `vault`) reuse the scan, `managed` is compiled in every build; `payload` and `trust` stay `vault`-only, and the shared types move to a new `files` module (re-exported from `payload`).

> **R6 — Ids.** *Review.* File id: 16 lowercase hex digits, the first 8 bytes of SHA-256(`"winvpn-prelogon-file-v1\n"` + the case-folded file name). Connection id: a UUID (version 8) from the first 16 bytes of SHA-256(`"winvpn-prelogon-connection-v1\n"` + file id), upper-case as the service writes ids. Stable across restarts, so a log stays with its config.

> **R7 — Which configs are listed.** *Review.* Only OpenVPN configs (`.ovpn`, `.conf` that import as OpenVPN) that pass `importer::prepare_with` with no blocking issue **and no risky directive** (the service never accepts a risky directive on the admin's behalf; the reason goes to the list's `problem` line and to `service.log`). Referenced files must lie inside the pre-logon folder (the trust rule refuses anything outside it). Credential-file lines are stripped. Fields: `required_fields(Openvpn, config)` (user name, password, key password) plus `code` for a static challenge. Web sign-in is not supported on the sign-in screen.

> **R8 — Dynamic challenge and web sign-in.** *Review.* While `up` blocks, `prelogon-status` reads the bridge's `AuthUIState`: `Challenge` → `needs-response <echo> <text>`; `Pending` → `connecting`; `Webauth` → `failed "Web sign-in is not available on the sign-in screen"` (the DLL then sends `prelogon-down`). `prelogon-respond` answers with kind `static` when the challenge's method is `static`, otherwise `crv1`. The DLL's `Connect` returns when a code is needed (the code field appears, the 60 s clock pauses); the next `Connect` sends `prelogon-respond` and resumes waiting.

> **R9 — DLL texts.** *Review.* The DLL does not link `macvpn-core` (keeps LogonUI's DLL small). Its few texts live in a static EN/HU table (`crates/plap/src/texts.rs`); each English key is also an entry of `strings.json` (scope `platform`, `only: ["windows"]`), and a test checks the table equals those entries. The language rule: `GetUserDefaultUILanguage() & 0x3ff == 0x0e` → Hungarian.

> **R10 — DLL dependencies.** *Review.* `windows = "=0.62.2"` and `windows-core = "=0.62.2"` (MIT OR Apache-2.0, maintained by Microsoft, already in `Cargo.lock` through Tauri, so no new crate enters the build; `#[implement]` is the only maintained way to write COM servers in Rust), `macvpn-winsys` (the SYSTEM-owned pipe check; windows-sys only) and `zeroize` (already used). Dev-dependencies only: `macvpn-core`, `macvpn-helper`, `serde_json`, `uuid` (all already in the workspace). Package `macvpn-plap`, lib name `WinVPNPLAP`, `crate-type = ["cdylib", "rlib"]`; the `windows` crates are `[target.'cfg(windows)'.dependencies]`, so macOS and Linux build only the pure modules.

> **R11 — Blocking model.** *Review.* `prelogon-up` blocks like `up`. The DLL runs it on a worker thread and polls `prelogon-status` every 500 ms on separate pipe connections (the only polling; it ends when `Connect` returns). The list is loaded on a worker thread at `SetUsageScenario`; when it arrives the provider calls `ICredentialProviderEvents::CredentialsChanged` through a `windows::core::AgileReference` (LogonUI calls everything on its UI thread). Until then the provider reports one "Loading…" info tile.

> **R12 — Outcome to LogonUI.** *Review.* `Connect` always returns `S_OK` (a failure is shown in the tile, never as a COM error). Connected → `GetSerialization` answers `CPGSR_NO_CREDENTIAL_FINISHED` (LogonUI returns to the sign-in tiles); otherwise `CPGSR_NO_CREDENTIAL_NOT_FINISHED` with the status text and an error/warning icon. A credential provider's field labels are fixed per provider, so the submit arrow keeps its "Connect" tooltip: when this tile's config is the running pre-logon connection, or another config's runs, the status line says so and adds "Press the arrow to disconnect it.", and `Connect` sends `prelogon-down`. The code field is a plain text field (codes are one-time; a challenge's echo flag is not applied on the sign-in screen), and the challenge's text is shown in the status line.

> **R13 — Handover.** *Review.* `Caller` gets `session: Option<u32>`, filled by the pipe server from the peer's pid (`ProcessIdToSessionId`). The record keeps LogonUI's session. On `WTS_SESSION_LOGON` (event 5, data `WTSSESSION_NOTIFICATION.dwSessionId`) a thread reads that session's user SID (`WTSQueryUserToken`) and calls `hand_over_prelogon(session, sid)`; when the token is not there yet it retries after 2 s and 5 s (on that thread only; no timer). A `prelogon-up` whose session cannot be read (`session: None`) is refused ("The sign-in screen's session cannot be read"; review fix), so every record has LogonUI's session. The owner of the connection and of its log become the user SID; the record keeps the name, so `status` still marks it.

> **R14 — Status marker.** *Review.* The user's `status` JSON gets a last key `"prelogon":"<name>"` on the handed-over connection, rendered by `windows/prelogon.rs` around the shared `status_json::render` (the shared renderer is untouched). Core parses it into `RootStatus.prelogon`.

> **R15 — App row.** *Review.* `ViewModel.prelogon: Option<RowView>` (with `RowView.prelogon = true`), kept apart from `rows`, the folder tree, ranking, the tray's per-row menu and the control API. Menu and Sidebar show it first, above the tree. Detail: a new read-only `PrelogonDetail.svelte` (state, address, since, traffic, log, Disconnect). New `HelperClient::may_report_prelogon()` (default `false`, Windows `true`): the manager queries `status` for 120 s after start even without root-backed connections, and every refresh while the row is shown.

> **R16 — MSI.** *Review.* Feature `PreLogon` (title "Pre-logon VPN"), `Level="1000"` (off) with `<Condition Level="1">PRELOGON="1"</Condition>`: `ADDLOCAL=ALL` turns it on, `PRELOGON=1` only at a first install (or over 2.1.16 and older); Windows Installer keeps a feature's state on a major upgrade (MigrateFeatureStates), Absent too, so an upgrade needs `ADDLOCAL=ALL`. Fixed CLSID `{6B8E2F4A-3C1D-4E7B-9A52-0D4F8C1E7B36}` and fixed component GUIDs. Registry (HKLM, 64-bit): `Software\Classes\CLSID\{CLSID}` (default "WinVPN Pre-logon Provider"), `…\InprocServer32` (default `[#WinVPNPLAPDll]`, `ThreadingModel=Apartment`), `Software\Microsoft\Windows\CurrentVersion\Authentication\PLAP Providers\{CLSID}` (default "WinVPN"). `build-msi.sh` builds `macvpn-plap` in release and gates the DLL (machine type, exports, no test-pipe string, pinned imports).

> **R17 — Helper VERSION.** *Review.* No bump (see "Helper VERSION rule" above).

> **R18 — Timeouts.** *Review.* One attempt: 60 s of `Connect` time (the wait for the user's code does not count), then `prelogon-down`. Pipe calls: list 3 s, status/respond 5 s, down 30 s, the up worker 480 s (it returns once down lands). `QueryContinue` is checked at every 500 ms poll.

> **R19 — Folder ACL.** *Review.* The service creates `prelogon` only when `WinVPN-Managed` is in order, with `Protection::Admins` (SYSTEM and Administrators full, no Users). An existing folder must be a real directory owned by SYSTEM/Administrators, pass `is_admin_only_below_trusting(managed_root, prelogon, owners)` and not be `readable_by_others` (read rights: `FILE_READ_DATA` / list, `GENERIC_READ`, `GENERIC_ALL`; a null DACL or an unknown ACE type with those rights counts as readable). Otherwise the list's `problem` says "The pre-logon folder has unsafe permissions" and nothing is listed.

> **R20 — Unloading.** *Review.* `DllCanUnloadNow` answers `S_FALSE` (LogonUI unloads providers when it exits; worker threads may still be running).

> **R21 — Tiles.** *Review.* No configs and no problem → no tile (Windows hides the provider). Service unreachable, degraded or unsafe folder → one info tile with the reason and no submit button. Otherwise one tile per config.

---

### Task 1: Protocol names and service version 3

**Files:**
- Modify: `crates/core/src/service_proto.rs` (after `DNS_RELEASE`)
- Test: `crates/core/tests/service_proto.rs`

- [ ] **Step 1: Write the failing test**

Replace `the_dns_requests_came_with_service_version_2` at the end of `crates/core/tests/service_proto.rs` with:

```rust
#[test]
fn the_dns_requests_came_with_service_version_2() {
    assert_eq!(proto::DNS_SERVICE_VERSION, 2);
    assert_eq!([proto::DNS_CHECK, proto::DNS_APPLY, proto::DNS_RELEASE], ["dns-check", "dns-apply", "dns-release"]);
}

#[test]
fn the_prelogon_requests_came_with_service_version_3() {
    assert_eq!((proto::SERVICE_VERSION, proto::PRELOGON_SERVICE_VERSION), (3, 3));
    assert_eq!(
        [proto::PRELOGON_LIST, proto::PRELOGON_UP, proto::PRELOGON_STATUS, proto::PRELOGON_RESPOND, proto::PRELOGON_DOWN],
        ["prelogon-list", "prelogon-up", "prelogon-status", "prelogon-respond", "prelogon-down"]
    );
    for name in proto::PRELOGON_REQUESTS {
        assert!(proto::is_valid_arg(name), "{name}");
    }
}
```

- [ ] **Step 2: Run it to see it fail**

Run: `cargo test -p macvpn-core --test service_proto prelogon`
Expected: compile error, `cannot find value PRELOGON_SERVICE_VERSION in module proto`.

- [ ] **Step 3: Implement**

In `crates/core/src/service_proto.rs` change `SERVICE_VERSION` to 3 and add after `DNS_RELEASE`:

```rust
/// The protocol and service version: the app requires exactly this one (the MSI installs both together).
pub const SERVICE_VERSION: u32 = 3;
```

```rust
// MARK: - Pre-logon (service version 3)

/// The first service version with the pre-logon requests (spec `2026-12-09-win-prelogon-design.md`, 3.2). They
/// are accepted only from the sign-in screen's credential provider (SYSTEM); anyone else gets the usage error.
pub const PRELOGON_SERVICE_VERSION: u32 = 3;
/// `prelogon-list`: the trusted configs of the pre-logon folder with the fields each one needs.
pub const PRELOGON_LIST: &str = "prelogon-list";
/// `prelogon-up <file-id>`: starts that config; the body holds the secret lines. Blocks like `up`.
pub const PRELOGON_UP: &str = "prelogon-up";
/// `prelogon-status`: the pre-logon connection's state as one line.
pub const PRELOGON_STATUS: &str = "prelogon-status";
/// `prelogon-respond`: the MFA answer (`response=<code>` in the body).
pub const PRELOGON_RESPOND: &str = "prelogon-respond";
/// `prelogon-down`: cancels the attempt or takes the connection down.
pub const PRELOGON_DOWN: &str = "prelogon-down";
/// Every pre-logon request name.
pub const PRELOGON_REQUESTS: [&str; 5] =
    [PRELOGON_LIST, PRELOGON_UP, PRELOGON_STATUS, PRELOGON_RESPOND, PRELOGON_DOWN];
```

- [ ] **Step 4: Run the tests**

Run: `cargo test -p macvpn-core --test service_proto`
Expected: all pass.
Run: `cargo test -p macvpn-platform-win --test pure`
Expected: all pass (those tests read `SERVICE_VERSION`, they do not hard-code 2).

- [ ] **Step 5: Lint and commit**

```bash
cargo fmt && cargo clippy -p macvpn-core --all-targets -- -D warnings
git add crates/core/src/service_proto.rs crates/core/tests/service_proto.rs
git commit -m "core: pre-logon request names, service version 3" -m "Co-Authored-By: Claude Opus 5.5 <noreply@anthropic.com>"
```

---

### Task 2: The managed scan in every build, and the reserved `prelogon` name

**Files:**
- Create: `crates/core/src/managed/files.rs`
- Modify: `crates/core/src/lib.rs`, `crates/core/src/managed/mod.rs`, `crates/core/src/managed/payload.rs`, `crates/core/src/managed/scan.rs`, `crates/core/src/managed/scope.rs`
- Test: `crates/core/tests/managed_reserved.rs` (new, runs without the `vault` feature)

- [ ] **Step 1: Write the failing test**

```rust
//! The pre-logon folder's name is reserved: the managed scan never treats it as a user's folder, and the scan and
//! the credential-line stripping are available without the `vault` feature (the WinVPN Service uses them).

mod common;

use common::TempDir;
use macvpn_core::managed::files::strip_credential_files;
use macvpn_core::managed::scan::{FolderState, scan};
use macvpn_core::managed::scope::{RESERVED_FOLDERS, is_reserved, user_folder_matches};
use std::fs;

#[test]
fn prelogon_is_the_one_reserved_name() {
    assert_eq!(RESERVED_FOLDERS, ["prelogon"]);
    assert!(is_reserved("prelogon"));
    assert!(!is_reserved("prelogon2"));
    assert!(!is_reserved("alice"));
}

#[cfg(windows)]
#[test]
fn reserved_names_compare_like_file_names() {
    assert!(is_reserved("PreLogon"));
}

#[test]
fn a_user_named_prelogon_never_gets_the_prelogon_folder() {
    assert!(!user_folder_matches("prelogon", "prelogon"));
    assert!(user_folder_matches("alice", "alice"));
}

#[test]
fn the_scan_skips_the_prelogon_folder_for_a_user_of_that_name() {
    let tmp = TempDir::new();
    let root = tmp.path().join("Managed");
    fs::create_dir_all(root.join("prelogon")).unwrap();
    fs::write(root.join("common.ovpn"), "client\nremote vpn.example.com 1194\n").unwrap();
    fs::write(root.join("prelogon").join("secret.ovpn"), "client\nremote vpn.example.com 1194\n").unwrap();
    let all = |_: &std::path::Path| -> std::io::Result<bool> { Ok(true) };
    let found = scan(&root, "prelogon", &all, &|_| true);
    assert_eq!(found.state, FolderState::Present);
    let names: Vec<&str> = found.files.iter().map(|f| f.name.as_str()).collect();
    assert_eq!(names, ["common.ovpn"]);
}

#[test]
fn credential_files_are_stripped_in_every_build() {
    assert_eq!(&*strip_credential_files("client\nauth-user-pass creds.txt\n"), "client\nauth-user-pass\n");
}
```

`common::TempDir` is the shared test helper `crates/core/tests/managed_scan.rs` already uses. The file has no `#![cfg(feature = "vault")]`: it must build without the feature (core has no default features).

- [ ] **Step 2: Run it to see it fail**

Run: `cargo test -p macvpn-core --test managed_reserved`
Expected: compile error, `could not find managed in macvpn_core` (the module is behind `vault`, which is not a default feature).

- [ ] **Step 3: Implement**

1. `crates/core/src/managed/files.rs` (new): move `ManagedFile`, `ManagedProblem`, `KeptFile` (with its `impl`) and `strip_credential_files` out of `payload.rs` unchanged, make `strip_credential_files` `pub`, and give the module this header:

```rust
//! The files the managed folder scan reads, the ones it keeps or skips, and the credential-line stripping. Shared
//! by the managed catalog (`payload`, `vault` builds) and the WinVPN Service's pre-logon folder (every build).

use super::scope::{Scope, item_id};
use uuid::Uuid;
use zeroize::Zeroizing;
```

Move `strip_credential_files`'s unit tests (`payload.rs` `mod tests`, the two `strip_credential_files` tests) with it.

2. `payload.rs`: delete the moved items and add

```rust
pub use super::files::{KeptFile, ManagedFile, ManagedProblem};
use super::files::strip_credential_files;
```

3. `scan.rs`: `use super::files::{KeptFile, ManagedFile, ManagedProblem};` instead of `super::payload::…`. Fix its doc links to `super::trust::…` so they still resolve without `vault`: write them as plain code (`` `trust::is_trusted` ``) instead of intra-doc links.

4. `mod.rs`:

```rust
pub mod files;
#[cfg(feature = "vault")]
pub mod payload;
pub mod scan;
pub mod scope;
#[cfg(feature = "vault")]
pub mod trust;
```

and change the module doc's last sentence to: "`scan` reads the file system; `payload` and `trust` (the catalog side) need the `vault` feature."

5. `lib.rs`: remove `#[cfg(feature = "vault")]` above `pub mod managed;`.

6. `scope.rs`:

```rust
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
```

`MANAGED_CATALOG_ID` uses `uuid`, which core always has; `scope.rs` uses `sha2` (a plain dependency). Nothing else in `scan`/`scope`/`files` needs `vault` (check with the build below).

- [ ] **Step 4: Run the tests**

Run: `cargo test -p macvpn-core --test managed_reserved`
Expected: 5 passed (4 on macOS/Linux).
Run: `cargo test -p macvpn-core --features vault --test managed_scan --test managed_payload --test managed_scope --test managed_trust`
Expected: all pass (the existing managed tests).
Run: `cargo build -p macvpn-helper`
Expected: builds (the helper uses core without `vault`).

- [ ] **Step 5: Lint and commit**

```bash
cargo fmt && cargo clippy -p macvpn-core --all-targets -- -D warnings && cargo clippy -p macvpn-core --features vault --all-targets -- -D warnings
git add crates/core/src/lib.rs crates/core/src/managed crates/core/tests/managed_reserved.rs
git commit -m "core: managed scan without the vault feature; reserve the prelogon folder name" -m "Co-Authored-By: Claude Opus 5.5 <noreply@anthropic.com>"
```

---

### Task 3: The `prelogon` key of `status`

**Files:**
- Modify: `crates/core/src/status.rs`
- Modify (construction sites): `crates/platform-linux/src/lin/nm/helper_impl.rs:336`, `crates/platform-win/src/pure/ras_state.rs:161`, `app/src-tauri/src/platform/smoke/mod.rs:239`, and every `RootStatus {` in tests (`grep -rn "RootStatus {" crates app --include=*.rs`)
- Test: `crates/core/tests/status_dns.rs` (the status parser's tests)

- [ ] **Step 1: Write the failing test**

Append to `crates/core/tests/status_dns.rs`:

```rust
#[test]
fn a_prelogon_connection_carries_its_name() {
    let json = r#"[{"id":"0F1E2D3C-4B5A-6978-8796-A5B4C3D2E1F0","kind":"openvpn","state":"connected","iface":"WinVPN0f1e2d3c","ip":"10.8.0.2","since":1765000000,"prelogon":"Office"}]"#;
    let parsed = macvpn_core::status::parse_status(json).unwrap();
    assert_eq!(parsed[0].prelogon.as_deref(), Some("Office"));
}

#[test]
fn other_connections_have_no_prelogon_name() {
    let json = r#"[{"id":"0F1E2D3C-4B5A-6978-8796-A5B4C3D2E1F0","kind":"openvpn","state":"connected","iface":null,"ip":null,"since":null}]"#;
    assert_eq!(macvpn_core::status::parse_status(json).unwrap()[0].prelogon, None);
}

#[test]
fn a_prelogon_key_that_is_not_text_is_ignored() {
    let json = r#"[{"id":"0F1E2D3C-4B5A-6978-8796-A5B4C3D2E1F0","kind":"openvpn","state":"connected","iface":null,"ip":null,"since":null,"prelogon":7}]"#;
    assert_eq!(macvpn_core::status::parse_status(json).unwrap()[0].prelogon, None);
}
```

- [ ] **Step 2: Run it to see it fail**

Run: `cargo test -p macvpn-core --test status_dns prelogon`
Expected: compile error, `no field prelogon on type RootStatus`.

- [ ] **Step 3: Implement**

In `RootStatus` after `dns`:

```rust
    /// WinVPN service version 3: the pre-logon connection's display name (a connection started on the Windows
    /// sign-in screen and handed to the signed-in user). `None` for every other connection and platform.
    pub prelogon: Option<String>,
```

In `from_json` after `dns: …`:

```rust
            prelogon: obj.get("prelogon").and_then(Value::as_str).map(str::to_string),
```

Add `prelogon: None,` to every other `RootStatus { … }` literal the grep lists.

- [ ] **Step 4: Run the tests**

Run: `cargo test -p macvpn-core --test status_dns`
Expected: all pass.
Run: `cargo build -p macvpn-platform-win -p macvpn-platform-linux -p macvpn-app-core && cargo test -p macvpn-app-core --no-run`
Expected: builds (all literals updated).

- [ ] **Step 5: Lint and commit**

```bash
cargo fmt && cargo clippy -p macvpn-core -p macvpn-app-core -p macvpn-platform-win -p macvpn-platform-linux --all-targets -- -D warnings
git add -A crates/core crates/platform-linux crates/platform-win app/src-tauri/src/platform crates/app-core
git commit -m "core: parse the prelogon key of the service status" -m "Co-Authored-By: Claude Opus 5.5 <noreply@anthropic.com>"
```

---

### Task 4: winsys `readable_by_others`

**Files:**
- Modify: `crates/winsys/src/acl_check.rs`
- Test: unit tests in the same file (the pure rule over `AceEntry`), plus `crates/winsys/tests/trust.rs` (the admin-only path tests; Windows, standard user)

- [ ] **Step 1: Write the failing tests**

In `acl_check.rs` `mod tests` (the helper `ace(allow, sid, mask, flags)` exists there):

```rust
    #[test]
    fn only_trusted_sids_may_read() {
        let trusted = trusted().unwrap();
        let [system, admins, _] = trusted.clone();
        let users = Sid::parse("S-1-5-32-545").unwrap();
        const FULL: u32 = 0x001F_01FF;
        let admin_only = [ace(true, Some(&system), FULL, 0), ace(true, Some(&admins), FULL, 0)];
        assert!(!others_can_read(Some(&admin_only), &trusted));
        let with_users = [ace(true, Some(&system), FULL, 0), ace(true, Some(&users), 0x0012_0089, 0)];
        assert!(others_can_read(Some(&with_users), &trusted));
        // Inherit-only grants nothing here; a deny ACE takes rights away; generic rights count.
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
```

Append to `crates/winsys/tests/trust.rs`:

```rust
#[test]
fn a_private_folder_is_not_readable_by_others_and_an_inheriting_one_is() {
    let base = std::env::temp_dir().join(format!("winvpn-read-{}", uuid::Uuid::new_v4()));
    macvpn_winsys::file::create_dir(&base, Some(macvpn_winsys::file::Protection::Private)).unwrap();
    let me = macvpn_winsys::sid::Sid::current_user().unwrap();
    assert!(!macvpn_winsys::acl_check::readable_by_others(&base, &[me.clone()]).unwrap());
    let open = base.join("open");
    // `Shared`: the owner and SYSTEM full access, `BUILTIN\Users` read.
    macvpn_winsys::file::create_dir(&open, Some(macvpn_winsys::file::Protection::Shared)).unwrap();
    assert!(macvpn_winsys::acl_check::readable_by_others(&open, &[me]).unwrap());
    std::fs::remove_dir_all(&base).unwrap();
}
```

(`Protection::Private`: the owner and SYSTEM only, so with the test user in `also` nobody else can read.)

- [ ] **Step 2: Run them to see them fail**

Run: `cargo test -p macvpn-winsys --lib acl_check` (on macOS the module is Windows-only; run on the VM:)
`scripts/win-remote.sh run 'cargo test -p macvpn-winsys --lib acl_check'`
Expected: compile error, `cannot find function others_can_read`.

- [ ] **Step 3: Implement**

```rust
const FILE_READ_DATA: u32 = 0x0001; // FILE_LIST_DIRECTORY on a directory
const GENERIC_READ: u32 = 0x8000_0000;
/// The rights that read a file's data or list a folder.
const READ_RIGHTS: u32 = FILE_READ_DATA | GENERIC_READ | GENERIC_ALL;

/// Whether anyone but SYSTEM, Administrators, TrustedInstaller and `also` can read `path` itself (list it, when
/// it is a folder), by its own DACL: the WinVPN pre-logon folder must be admin-only for reading too. A null DACL
/// or an ACE whose grantee is not parsed counts as readable. Reparse points are not followed (the caller checks
/// the chain with [`is_admin_only_below_trusting`]). `Err` when the path is not plain or cannot be read.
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
```

- [ ] **Step 4: Run the tests (VM)**

```bash
scripts/check-windows.sh
scripts/win-remote.sh run 'cargo test -p macvpn-winsys --lib acl_check'
scripts/win-remote.sh run 'cargo test -p macvpn-winsys --test trust readable'
```
Expected: `check-windows.sh` ends with its OK line; both test runs pass.

- [ ] **Step 5: Commit**

```bash
cargo fmt
git add crates/winsys
git commit -m "winsys: readable_by_others for admin-only folders" -m "Co-Authored-By: Claude Opus 5.5 <noreply@anthropic.com>"
```

---

### Task 5: The helper's pure pre-logon module

Everything the service decides about pre-logon that needs no system call: ids, the up-secrets parser, the config preparation from a `ManagedScan`, the list and status lines, and the status JSON marker. Compiled and tested on every OS (like `windows/service.rs`).

**Files:**
- Create: `crates/helper/src/windows/prelogon.rs`
- Modify: `crates/helper/src/windows/mod.rs` (`pub mod prelogon;` after `pub mod logs;`)
- Modify: `crates/core/l10n/strings.json` (the texts below)
- Test: `crates/helper/tests/prelogon_pure.rs` (new)

- [ ] **Step 1: Write the failing test**

```rust
//! The pre-logon pure parts (spec 2026-12-09-win-prelogon-design.md, 3.2; plan R1, R6, R7, R8, R14).

use macvpn_core::managed::files::ManagedFile;
use macvpn_core::managed::scan::{FolderState, ManagedScan};
use macvpn_core::managed::scope::Scope;
use macvpn_core::mfa::AuthUIState;
use macvpn_helper::shared::status_json::{self, StatusLine};
use macvpn_helper::windows::prelogon::{
    self, Field, Phase, PrelogonList, UpSecrets, connection_id, file_id, render_status, up_frame,
};
use std::path::PathBuf;
use zeroize::Zeroizing;

fn file(name: &str, text: &str) -> ManagedFile {
    ManagedFile { scope: Scope::Common, name: name.into(), folder: PathBuf::from("/nowhere"), content: Zeroizing::new(text.into()) }
}

fn scan_of(files: Vec<ManagedFile>) -> ManagedScan {
    ManagedScan { state: FolderState::Present, files, problems: Vec::new(), kept_items: Vec::new() }
}

const USERPASS: &str = "client\ndev tun\nproto udp\nremote vpn.example.com 1194\nauth-user-pass\nnobind\n";

#[test]
fn ids_are_stable_and_shaped() {
    let a = file_id("Office.ovpn");
    assert_eq!(a.len(), 16);
    assert!(a.bytes().all(|b| b.is_ascii_hexdigit() && !b.is_ascii_uppercase()));
    assert_eq!(a, file_id("Office.ovpn"));
    assert_ne!(a, file_id("Home.ovpn"));
    let id = connection_id(&a);
    assert!(macvpn_helper::shared::cli::is_uuid(&id), "{id}");
    assert_eq!(id, id.to_ascii_uppercase());
    assert_eq!(&id[14..15], "8", "version 8");
    assert_eq!(id, connection_id(&a));
}

#[cfg(windows)]
#[test]
fn file_ids_ignore_case_like_windows_names() {
    assert_eq!(file_id("OFFICE.ovpn"), file_id("office.OVPN"));
}

#[test]
fn a_user_password_config_asks_for_both() {
    let list = prelogon::prepare(scan_of(vec![file("Office.ovpn", USERPASS)]), &|_| false);
    assert_eq!(list.folder_problem, None);
    assert_eq!(list.configs.len(), 1);
    let c = &list.configs[0];
    assert_eq!(c.name, "Office");
    assert_eq!(c.fields, [Field::User, Field::Password]);
    assert_eq!(c.file_id, file_id("Office.ovpn"));
    assert!(c.challenge.is_none());
}

#[test]
fn a_static_challenge_adds_the_code_field() {
    let text = format!("{USERPASS}static-challenge \"Enter the code\" 1\n");
    let list = prelogon::prepare(scan_of(vec![file("Mfa.ovpn", &text)]), &|_| false);
    let c = &list.configs[0];
    assert_eq!(c.fields, [Field::User, Field::Password, Field::Code]);
    let ch = c.challenge.as_ref().unwrap();
    assert_eq!((ch.text.as_str(), ch.echo), ("Enter the code", true));
}

#[test]
fn credential_files_are_stripped_and_management_lines_disabled() {
    let text = "client\nremote vpn.example.com 1194\nauth-user-pass creds.txt\nmanagement 127.0.0.1 25340\n";
    let list = prelogon::prepare(scan_of(vec![file("Gui.ovpn", text)]), &|_| false);
    let c = &list.configs[0];
    assert_eq!(c.fields, [Field::User, Field::Password]);
    assert!(!c.config.contains("creds.txt"));
    assert!(c.config.contains("# [disabled on import] management"));
}

#[test]
fn risky_invalid_and_non_openvpn_files_are_left_out_with_a_reason() {
    let risky = "client\nremote vpn.example.com 1194\nup /bin/evil\n";
    let wg = "[Interface]\nPrivateKey = aGVsbG8=\n";
    let list = prelogon::prepare(
        scan_of(vec![file("Risky.ovpn", risky), file("Wg.conf", wg), file("Broken.ovpn", "remote\n")]),
        &|_| false,
    );
    assert!(list.configs.is_empty());
    assert_eq!(list.skipped.len(), 3, "{:?}", list.skipped);
    assert!(list.skipped.iter().all(|s| s.starts_with("Risky.ovpn: ") || s.starts_with("Wg.conf: ") || s.starts_with("Broken.ovpn: ")));
}

#[test]
fn an_unsafe_folder_lists_nothing_and_says_why() {
    let mut scan = scan_of(vec![file("Office.ovpn", USERPASS)]);
    scan.state = FolderState::Untrusted;
    let list = prelogon::prepare(scan, &|_| false);
    assert!(list.configs.is_empty());
    assert_eq!(list.folder_problem.as_deref(), Some("The pre-logon folder has unsafe permissions"));
    let mut absent = scan_of(Vec::new());
    absent.state = FolderState::Absent;
    let none = prelogon::prepare(absent, &|_| false);
    assert_eq!((none.folder_problem, none.configs.len()), (None, 0));
}

#[test]
fn the_list_renders_as_lines() {
    let text = format!("{USERPASS}static-challenge \"Enter the code\" 0\n");
    let list = prelogon::prepare(scan_of(vec![file("Mfa.ovpn", &text), file("Office.ovpn", USERPASS)]), &|_| false);
    let id = file_id("Mfa.ovpn");
    let office = file_id("Office.ovpn");
    assert_eq!(
        prelogon::render_list(&list, Some((&office, &Phase::Connected))),
        format!(
            "prelogon 1\nactive {office} connected\nconfig {id} user,password,code Mfa\nchallenge {id} 0 Enter the code\nconfig {office} user,password Office\n"
        )
    );
    let problem = PrelogonList { folder_problem: Some("bad\nfolder".into()), skipped: Vec::new(), configs: Vec::new() };
    assert_eq!(prelogon::render_list(&problem, None), "prelogon 1\nproblem bad folder\n");
}

#[test]
fn up_secrets_parse_known_lines_once() {
    let s = UpSecrets::parse(b"username=alice\npassword=pw\notp=123456\n").unwrap();
    assert_eq!((&s.user[..], &s.pass[..], &s.otp[..], &s.keypass[..]), (&b"alice"[..], &b"pw"[..], &b"123456"[..], &b""[..]));
    assert!(UpSecrets::parse(b"").is_some());
    for bad in [&b"username=a\nusername=b\n"[..], b"psk=x\n", b"username=a", b"password=a\0b\n"] {
        assert!(UpSecrets::parse(bad).is_none(), "{}", String::from_utf8_lossy(bad));
    }
}

#[test]
fn the_up_frame_packs_a_static_challenge() {
    let text = format!("{USERPASS}static-challenge \"Enter the code\" 1\n");
    let list = prelogon::prepare(scan_of(vec![file("Mfa.ovpn", &text)]), &|_| false);
    let c = &list.configs[0];
    let s = UpSecrets::parse(b"username=alice\npassword=pw\notp=123456\n").unwrap();
    let frame = up_frame(c, &s).unwrap();
    let (config, secrets) = macvpn_helper::shared::framing::parse_framed(&frame, true).unwrap();
    assert_eq!(&config[..], c.config.as_bytes());
    assert_eq!(&secrets.user[..], b"alice");
    assert!(secrets.packed);
    assert_eq!(&secrets.pass[..], b"SCRV1:cHc=:MTIzNDU2");
    let missing = UpSecrets::parse(b"username=alice\npassword=pw\n").unwrap();
    assert_eq!(up_frame(c, &missing).unwrap_err(), "Fill in every field");
}

#[test]
fn the_phase_follows_the_engine_and_the_bridge() {
    let challenge = AuthUIState::parse(br#"{"v":1,"seq":2,"state":"challenge","method":"crv1","text":"Enter the code","echo":true}"#).unwrap();
    let webauth = AuthUIState::parse(br#"{"v":1,"seq":2,"state":"webauth","url":"https://sso.example.com/x"}"#).unwrap();
    assert_eq!(prelogon::phase(None, None, None), Phase::Idle);
    assert_eq!(prelogon::phase(Some("Wrong password"), None, None), Phase::Failed("Wrong password".into()));
    assert_eq!(prelogon::phase(None, Some("connected"), Some(&challenge)), Phase::Connected);
    assert_eq!(prelogon::phase(None, Some("connecting"), None), Phase::Connecting);
    assert_eq!(
        prelogon::phase(None, Some("connecting"), Some(&challenge)),
        Phase::NeedsResponse { echo: true, text: "Enter the code".into() }
    );
    assert_eq!(
        prelogon::phase(None, Some("connecting"), Some(&webauth)),
        Phase::Failed("Web sign-in is not available on the sign-in screen".into())
    );
    assert_eq!(prelogon::phase(None, Some("failed"), None), Phase::Failed("The connection dropped".into()));
    assert_eq!(Phase::NeedsResponse { echo: false, text: "a\r\nb".into() }.line(), "needs-response 0 a  b\n");
    assert_eq!(Phase::Idle.line(), "idle\n");
}

#[test]
fn the_status_marker_is_the_last_key_and_nothing_else_changes() {
    let line = |id: &str| StatusLine {
        id: id.into(), kind: "openvpn".into(), state: "connected", iface: "WinVPN0f1e2d3c".into(),
        ip: "10.8.0.2".into(), since: Some("1765000000".into()), dns: Some("vpn"),
    };
    let a = "0F1E2D3C-4B5A-6978-8796-A5B4C3D2E1F0";
    let b = "1F1E2D3C-4B5A-6978-8796-A5B4C3D2E1F0";
    let lines = [line(a), line(b)];
    assert_eq!(render_status(&lines, None), status_json::render(&lines));
    let marked = render_status(&lines, Some((b, "Office \"HQ\"\\")));
    let plain = status_json::render(&lines);
    let expected = plain.replacen(r#""dns":"vpn"}]"#, r#""dns":"vpn","prelogon":"Office \"HQ\"\\"}]"#, 1);
    assert_eq!(marked, expected);
    let parsed = macvpn_core::status::parse_status(&marked).unwrap();
    assert_eq!(parsed[1].prelogon.as_deref(), Some("Office \"HQ\"\\"));
    assert_eq!(render_status(&[], Some((a, "x"))), "[]\n");
}
```

(Verify against the code before running: `macvpn_helper::shared` must be reachable from an integration test; `crates/helper/tests/*.rs` already use `macvpn_helper::shared::…` — check one with `grep -ln "macvpn_helper::shared" crates/helper/tests | head -1`. The SCRV1 expectation is `SCRV1:base64("pw"):base64("123456")`; check `static_challenge_password`'s test in `crates/core/tests` if the format differs.)

- [ ] **Step 2: Run it to see it fail**

Run: `cargo test -p macvpn-helper --test prelogon_pure`
Expected: compile error, `could not find prelogon in windows`.

- [ ] **Step 3: Implement**

`crates/helper/src/windows/prelogon.rs`:

```rust
//! The WinVPN pre-logon VPN's pure parts (spec `2026-12-09-win-prelogon-design.md` 3.2, plan R1, R6–R8, R14): the
//! sign-in screen's credential provider (SYSTEM) asks the service for the configs of the admin-only pre-logon
//! folder, starts one with the user's VPN credentials and follows it. Ids, the up body, the config preparation,
//! the answers' lines and the status marker live here; the service ([`super::service`]) holds the state.

use crate::shared::l10n::tr;
use crate::shared::status_json::{self, StatusLine};
use macvpn_core::credentials::{CredentialField, required_fields};
use macvpn_core::importer::{self, AcceptReference};
use macvpn_core::managed::files::{ManagedFile, strip_credential_files};
use macvpn_core::managed::scan::{FolderState, ManagedScan};
use macvpn_core::mfa::{self, AuthResponseKind, AuthUIMethod, AuthUIState, AuthUIStateKind, StaticChallenge};
use macvpn_core::models::VPNKind;
use sha2::{Digest, Sha256};
use std::fmt::Write as _;
use zeroize::Zeroizing;

/// The owner of the pre-logon connection until a user signs in (never a SID: SIDs start with `S-`).
pub const PRELOGON_OWNER: &str = "prelogon";
/// The first line of `prelogon-list`'s answer (the format's version).
pub const LIST_HEADER: &str = "prelogon 1";
/// The longest secret value the up body takes (bytes).
const SECRET_MAX: usize = 1024;

const FILE_ID_DOMAIN: &[u8] = b"winvpn-prelogon-file-v1\n";
const CONNECTION_ID_DOMAIN: &[u8] = b"winvpn-prelogon-connection-v1\n";

/// A file's stable id: 16 lower-case hex digits of SHA-256 over the case-folded file name.
pub fn file_id(file_name: &str) -> String {
    let digest = Sha256::new().chain_update(FILE_ID_DOMAIN).chain_update(file_name.to_lowercase()).finalize();
    hex(&digest[..8])
}

/// The connection id of a pre-logon config: a version 8 UUID from its file id, upper-case like every id the
/// service writes.
pub fn connection_id(file_id: &str) -> String {
    let digest = Sha256::new().chain_update(CONNECTION_ID_DOMAIN).chain_update(file_id).finalize();
    let mut b = [0u8; 16];
    b.copy_from_slice(&digest[..16]);
    b[6] = (b[6] & 0x0f) | 0x80;
    b[8] = (b[8] & 0x3f) | 0x80;
    let h = hex(&b).to_ascii_uppercase();
    format!("{}-{}-{}-{}-{}", &h[..8], &h[8..12], &h[12..16], &h[16..20], &h[20..])
}

fn hex(bytes: &[u8]) -> String {
    bytes.iter().fold(String::with_capacity(bytes.len() * 2), |mut s, b| {
        let _ = write!(s, "{b:02x}");
        s
    })
}

/// A field the sign-in screen tile shows.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Field {
    User,
    Password,
    /// The private key's password.
    KeyPass,
    /// The static challenge's code (the server's dynamic challenge is asked later, by `prelogon-status`).
    Code,
}

impl Field {
    /// The word in `prelogon-list`'s `config` line.
    pub fn raw(self) -> &'static str {
        match self {
            Field::User => "user",
            Field::Password => "password",
            Field::KeyPass => "keypass",
            Field::Code => "code",
        }
    }
}

/// One config the sign-in screen may start.
pub struct PrelogonConfig {
    pub file_id: String,
    /// The file name without its extension, on one line.
    pub name: String,
    /// The prepared config (references inlined, credential files stripped, `management` lines disabled).
    pub config: Zeroizing<String>,
    pub fields: Vec<Field>,
    pub challenge: Option<StaticChallenge>,
}

/// The pre-logon folder as the service lists it.
pub struct PrelogonList {
    /// Why nothing can be listed (the folder is unsafe or unreadable), in the request's language.
    pub folder_problem: Option<String>,
    /// `<file>: <reason>` for every file left out (for `service.log`, never for the sign-in screen).
    pub skipped: Vec<String>,
    pub configs: Vec<PrelogonConfig>,
}

impl PrelogonList {
    /// The config of `file_id`.
    pub fn find(&self, file_id: &str) -> Option<&PrelogonConfig> {
        self.configs.iter().find(|c| c.file_id == file_id)
    }
}

/// The pre-logon list from a scan of the folder (`scan(dir, "", …)`: no user sub-folder). `accept` is the
/// importer's reference check (production: the trust rule, which refuses anything outside the folder).
pub fn prepare(scan: ManagedScan, accept: AcceptReference<'_>) -> PrelogonList {
    let folder_problem = match scan.state {
        FolderState::Present | FolderState::Absent => None,
        FolderState::Untrusted => Some(tr("The pre-logon folder has unsafe permissions", &[])),
        FolderState::Unreadable => Some(tr("The pre-logon folder cannot be read", &[])),
    };
    let mut skipped: Vec<String> = scan.problems.iter().map(|p| format!("{}: {}", p.file, p.reason)).collect();
    let mut configs = Vec::new();
    if folder_problem.is_none() {
        for f in &scan.files {
            match prepare_one(f, accept) {
                Ok(c) => configs.push(c),
                Err(reason) => skipped.push(format!("{}: {}", f.name, one_line(&reason))),
            }
        }
    }
    PrelogonList { folder_problem, skipped, configs }
}

fn prepare_one(f: &ManagedFile, accept: AcceptReference<'_>) -> Result<PrelogonConfig, String> {
    let text = strip_credential_files(&f.content);
    let p = importer::prepare_with(&f.name, &text, &f.folder, accept).map_err(|e| e.message())?;
    if p.kind != VPNKind::Openvpn {
        return Err(tr("Only OpenVPN configs can be used on the sign-in screen", &[]));
    }
    if let Some(issue) = p.issues.first() {
        return Err(issue.display());
    }
    if let Some(r) = p.risky.first() {
        return Err(tr("Not allowed on the sign-in screen: %@", &[&r.directive]));
    }
    let required = required_fields(VPNKind::Openvpn, Some(&p.config));
    let mut fields = Vec::new();
    if required.contains(CredentialField::Username) {
        fields.push(Field::User);
    }
    if required.contains(CredentialField::Password) {
        fields.push(Field::Password);
    }
    if required.contains(CredentialField::KeyPassword) || p.has_encrypted_key {
        fields.push(Field::KeyPass);
    }
    let challenge = mfa::static_challenge(&p.config);
    if challenge.is_some() {
        fields.push(Field::Code);
    }
    let name = std::path::Path::new(&f.name).file_stem().and_then(|s| s.to_str()).unwrap_or(&f.name);
    Ok(PrelogonConfig {
        file_id: file_id(&f.name),
        name: one_line(name),
        config: Zeroizing::new(p.config),
        fields,
        challenge,
    })
}

/// `text` on one line: line ends and other control characters become spaces.
pub fn one_line(text: &str) -> String {
    text.chars().map(|c| if c.is_control() { ' ' } else { c }).collect()
}

/// `prelogon-list`'s answer (plan R1). `active`: the running pre-logon connection's file id and phase.
pub fn render_list(list: &PrelogonList, active: Option<(&str, &Phase)>) -> String {
    let mut out = format!("{LIST_HEADER}\n");
    if let Some(p) = &list.folder_problem {
        let _ = writeln!(out, "problem {}", one_line(p));
    }
    if let Some((id, phase)) = active {
        let _ = writeln!(out, "active {id} {}", phase.word());
    }
    for c in &list.configs {
        let fields = if c.fields.is_empty() {
            "-".to_string()
        } else {
            c.fields.iter().map(|f| f.raw()).collect::<Vec<_>>().join(",")
        };
        let _ = writeln!(out, "config {} {fields} {}", c.file_id, c.name);
        if let Some(ch) = &c.challenge {
            let _ = writeln!(out, "challenge {} {} {}", c.file_id, u8::from(ch.echo), one_line(&ch.text));
        }
    }
    out
}

/// The secret lines of a `prelogon-up` body (zeroed on drop). Empty values stand for fields the config does not
/// need.
#[derive(Default)]
pub struct UpSecrets {
    pub user: Zeroizing<Vec<u8>>,
    pub pass: Zeroizing<Vec<u8>>,
    pub keypass: Zeroizing<Vec<u8>>,
    pub otp: Zeroizing<Vec<u8>>,
}

impl UpSecrets {
    /// Complete `key=value` lines of `username`, `password`, `keypass`, `otp`, each at most once, at most
    /// 1024 bytes, UTF-8, no NUL; `None` for anything else.
    pub fn parse(body: &[u8]) -> Option<UpSecrets> {
        let mut s = UpSecrets::default();
        if body.is_empty() {
            return Some(s);
        }
        let body = body.strip_suffix(b"\n")?;
        let mut seen = [false; 4];
        for line in body.split(|&b| b == b'\n') {
            let (slot, key) = [&b"username="[..], b"password=", b"keypass=", b"otp="]
                .iter()
                .enumerate()
                .find_map(|(i, k)| line.strip_prefix(*k).map(|v| (i, v)))?;
            if key.len() > SECRET_MAX || key.contains(&0) || std::str::from_utf8(key).is_err() {
                return None;
            }
            if std::mem::replace(&mut seen[slot], true) {
                return None;
            }
            let value = Zeroizing::new(key.to_vec());
            match slot {
                0 => s.user = value,
                1 => s.pass = value,
                2 => s.keypass = value,
                _ => s.otp = value,
            }
        }
        Some(s)
    }
}

/// The framed `up` body for `config` (`config <len>` + secret lines, as the app sends it): a static challenge's
/// code is packed into the password (`challenge=packed`). A field the config needs but the body left empty is
/// refused ("Fill in every field").
pub fn up_frame(config: &PrelogonConfig, s: &UpSecrets) -> Result<Zeroizing<Vec<u8>>, String> {
    let empty = |f: Field| match f {
        Field::User => s.user.is_empty(),
        Field::Password => s.pass.is_empty(),
        Field::KeyPass => s.keypass.is_empty(),
        Field::Code => s.otp.is_empty(),
    };
    if config.fields.iter().any(|f| empty(*f)) {
        return Err(tr("Fill in every field", &[]));
    }
    let text = |v: &[u8]| String::from_utf8_lossy(v).into_owned();
    let mut out = Zeroizing::new(format!("config {}\n", config.config.len()).into_bytes());
    out.extend_from_slice(config.config.as_bytes());
    let mut line = |key: &str, value: &[u8]| {
        out.extend_from_slice(key.as_bytes());
        out.extend_from_slice(value);
        out.push(b'\n');
    };
    if config.fields.contains(&Field::User) {
        line("username=", &s.user);
    }
    match &config.challenge {
        Some(ch) => {
            let pass = Zeroizing::new(text(&s.pass));
            let code = Zeroizing::new(text(&s.otp));
            let packed = Zeroizing::new(mfa::static_challenge_password(&pass, &code, ch.format));
            line("password=", packed.as_bytes());
            line("challenge=packed", b"");
        }
        None if config.fields.contains(&Field::Password) => line("password=", &s.pass),
        None => {}
    }
    if config.fields.contains(&Field::KeyPass) {
        line("keypass=", &s.keypass);
    }
    Ok(out)
}

/// The pre-logon connection's phase as `prelogon-status` reports it (plan R1, R8).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Phase {
    Idle,
    Connecting,
    Connected,
    NeedsResponse { echo: bool, text: String },
    Failed(String),
}

impl Phase {
    /// The word of the list's `active` line.
    pub fn word(&self) -> &'static str {
        match self {
            Phase::Idle => "idle",
            Phase::Connecting => "connecting",
            Phase::Connected => "connected",
            Phase::NeedsResponse { .. } => "needs-response",
            Phase::Failed(_) => "failed",
        }
    }

    /// `prelogon-status`'s answer line.
    pub fn line(&self) -> String {
        match self {
            Phase::NeedsResponse { echo, text } => format!("needs-response {} {}\n", u8::from(*echo), one_line(text)),
            Phase::Failed(text) => format!("failed {}\n", one_line(text)),
            other => format!("{}\n", other.word()),
        }
    }
}

/// The phase from what the service knows: `failed` the reason of the last attempt that failed (no connection
/// left); `run_state` the connection's `status` state (`None`: no connection); `auth` the bridge's state.
pub fn phase(failed: Option<&str>, run_state: Option<&str>, auth: Option<&AuthUIState>) -> Phase {
    if let Some(reason) = failed {
        return Phase::Failed(reason.to_string());
    }
    match run_state {
        None => Phase::Idle,
        Some("connected") => Phase::Connected,
        Some("connecting") => match auth {
            Some(a) if a.state == AuthUIStateKind::Challenge => Phase::NeedsResponse {
                echo: a.echo.unwrap_or(false),
                text: a.text.clone().filter(|t| !t.trim().is_empty()).unwrap_or_else(|| tr("The server asks for a code.", &[])),
            },
            Some(a) if a.state == AuthUIStateKind::Webauth => {
                Phase::Failed(tr("Web sign-in is not available on the sign-in screen", &[]))
            }
            _ => Phase::Connecting,
        },
        Some(_) => Phase::Failed(tr("The connection dropped", &[])),
    }
}

/// The `respond` kind for the bridge's current challenge: `static` for a static challenge, otherwise `crv1`.
pub fn respond_kind(auth: Option<&AuthUIState>) -> AuthResponseKind {
    match auth.and_then(|a| a.method) {
        Some(AuthUIMethod::Static) => AuthResponseKind::Static,
        _ => AuthResponseKind::Crv1,
    }
}

/// `status`'s JSON with `"prelogon":"<name>"` as the last key of the connection `marked.0` (plan R14). Without a
/// marked line it is byte for byte [`status_json::render`].
pub fn render_status(lines: &[StatusLine], marked: Option<(&str, &str)>) -> String {
    let Some((id, name)) = marked.filter(|(id, _)| lines.iter().any(|l| l.id == *id)) else {
        return status_json::render(lines);
    };
    let objects: Vec<String> = lines
        .iter()
        .map(|l| {
            let one = status_json::render(std::slice::from_ref(l));
            let mut object = one.trim_end_matches('\n').trim_start_matches('[').trim_end_matches(']').to_string();
            if l.id == id {
                object.truncate(object.len() - 1);
                let _ = write!(object, ",\"prelogon\":\"{}\"}}", json_escape(name));
            }
            object
        })
        .collect();
    format!("[{}]\n", objects.join(","))
}

fn json_escape(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    for c in s.chars() {
        match c {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            c if (c as u32) < 0x20 => {
                let _ = write!(out, "\\u{:04x}", c as u32);
            }
            c => out.push(c),
        }
    }
    out
}
```

Notes for the implementer:
- `prepare_with`'s `accept` is called for referenced files only; the test passes `&|_| false` (no references in its configs).
- `StaticChallenge` must be `Clone`/`Debug` only if the tests need it; they compare fields, not the struct.
- `one_line` keeps the name readable; the DLL shows it as given.

Add to `crates/core/l10n/strings.json` (keys in alphabetical position; every entry `"scope": "mvpn", "only": ["windows"]`):

| Key | hu |
| --- | --- |
| `The pre-logon folder has unsafe permissions` | `A bejelentkezés előtti mappa jogosultságai nem biztonságosak` |
| `The pre-logon folder cannot be read` | `A bejelentkezés előtti mappa nem olvasható` |
| `Only OpenVPN configs can be used on the sign-in screen` | `A bejelentkezési képernyőn csak OpenVPN-configok használhatók` |
| `Not allowed on the sign-in screen: %@` | `A bejelentkezési képernyőn nem engedélyezett: %@` |
| `Fill in every field` | `Tölts ki minden mezőt` |
| `Web sign-in is not available on the sign-in screen` | `Webes bejelentkezés nem érhető el a bejelentkezési képernyőn` |

`The server asks for a code.` and `The connection dropped` already exist (check that their entries have no `only` list that leaves Windows out: `grep -n -A4 '"The server asks for a code."' crates/core/l10n/strings.json`).

- [ ] **Step 4: Run the tests**

Run: `cargo test -p macvpn-helper --test prelogon_pure`
Expected: 11 passed on macOS (12 on Windows).
Run: `cargo test -p macvpn-helper --lib every_call_site_has_a_translation && scripts/check-l10n.sh`
Expected: pass; `check-l10n.sh` prints its OK line.

- [ ] **Step 5: Lint and commit**

```bash
cargo fmt && cargo clippy -p macvpn-helper --all-targets -- -D warnings
git add crates/helper/src/windows/prelogon.rs crates/helper/src/windows/mod.rs crates/helper/tests/prelogon_pure.rs crates/core/l10n/strings.json
git commit -m "helper: pre-logon ids, list, secrets and status lines" -m "Co-Authored-By: Claude Opus 5.5 <noreply@anthropic.com>"
```

---

### Task 6: The service's pre-logon requests

**Files:**
- Modify: `crates/helper/src/windows/service.rs`
- Modify: `crates/helper/src/windows/prelogon.rs` (`parse_respond`)
- Modify (`Caller` literals get `session: None`): `crates/helper/src/windows/sys/server.rs:153` (Task 8 fills it), `crates/helper/src/windows/sys/session.rs:185`, `crates/helper/tests/service_core.rs:125,129`, `crates/helper/tests/service_dns.rs:197,201`, `crates/helper/tests/diagnostics.rs:251` (find them all with `grep -rn "Caller {" crates/helper`)
- Modify: `crates/core/l10n/strings.json`
- Test: `crates/helper/tests/service_prelogon.rs` (new, every OS)

- [ ] **Step 1: Write the failing test**

```rust
//! The pre-logon requests over a fake OpenVPN engine (plan R2, R3, R8, R11; spec 3.2 and 5).

use macvpn_core::managed::files::ManagedFile;
use macvpn_core::managed::scan::{FolderState, ManagedScan};
use macvpn_core::managed::scope::Scope;
use macvpn_core::models::VPNKind;
use macvpn_core::service_proto::{EngineFacts, OpenVpnFacts, Request, Response, SERVICE_VERSION, WireGuardFacts};
use macvpn_helper::windows::logs::FileLogStore;
use macvpn_helper::windows::prelogon::{self, PrelogonList, connection_id, file_id};
use macvpn_helper::windows::service::{
    Caller, Engine, EngineState, Host, LogStore, PrelogonSource, Service, UpRequest,
};
use std::path::PathBuf;
use std::sync::{Arc, Condvar, Mutex};
use std::time::{Duration, Instant};
use zeroize::Zeroizing;

const SYSTEM: &str = "S-1-5-18";
const USERPASS: &str = "client\ndev tun\nproto udp\nremote vpn.example.com 1194\nauth-user-pass\nnobind\n";
const CHALLENGE: &[u8] = br#"{"v":1,"seq":1,"state":"challenge","method":"crv1","text":"Enter the code","echo":false}"#;

/// The OpenVPN engine: `up` connects at once, or (`ask`) shows a challenge and waits for `respond` or `down`.
#[derive(Default)]
struct Ovpn {
    ask: bool,
    fail_up: Option<String>,
    up: Mutex<Vec<(String, String, String)>>,
    running: Mutex<Vec<String>>,
    down: Mutex<Vec<String>>,
    answered: Mutex<Vec<String>>,
    auth: Mutex<Option<Vec<u8>>>,
    wake: Condvar,
}

impl Engine for Ovpn {
    fn up(&self, req: &UpRequest<'_>) -> Result<(), String> {
        let text = |v: &[u8]| String::from_utf8_lossy(v).into_owned();
        self.up.lock().unwrap().push((req.id.to_string(), text(&req.secrets.user), text(&req.secrets.pass)));
        if let Some(m) = &self.fail_up {
            return Err(m.clone());
        }
        if self.ask {
            *self.auth.lock().unwrap() = Some(CHALLENGE.to_vec());
            let mut auth = self.auth.lock().unwrap();
            let until = Instant::now() + Duration::from_secs(10);
            while auth.is_some() && Instant::now() < until {
                auth = self.wake.wait_timeout(auth, Duration::from_millis(100)).unwrap().0;
            }
            if self.down.lock().unwrap().iter().any(|d| d == req.id) {
                return Err("cancelled".into());
            }
        }
        self.running.lock().unwrap().push(req.id.to_string());
        Ok(())
    }
    fn down(&self, id: &str) -> Result<(), String> {
        self.down.lock().unwrap().push(id.to_string());
        self.running.lock().unwrap().retain(|r| r != id);
        *self.auth.lock().unwrap() = None;
        self.wake.notify_all();
        Ok(())
    }
    fn state(&self, id: &str) -> Option<EngineState> {
        self.running.lock().unwrap().iter().any(|r| r == id).then(|| EngineState {
            state: "connected",
            iface: "WinVPN0f1e2d3c".into(),
            ip: "10.8.0.2".into(),
            since: Some(1_765_000_000),
        })
    }
    fn respond(&self, _id: &str, body: &[u8]) -> Result<(), String> {
        self.answered.lock().unwrap().push(String::from_utf8_lossy(body).into_owned());
        *self.auth.lock().unwrap() = None;
        self.wake.notify_all();
        Ok(())
    }
    fn auth_state(&self, _id: &str) -> Option<Vec<u8>> {
        self.auth.lock().unwrap().clone()
    }
}

struct Source {
    files: Vec<(&'static str, String)>,
    state: FolderState,
    logged: Mutex<Vec<String>>,
}

impl PrelogonSource for Source {
    fn is_prelogon_caller(&self, caller: &Caller) -> bool {
        caller.sid == SYSTEM
    }
    fn list(&self) -> PrelogonList {
        let files = self
            .files
            .iter()
            .map(|(name, text)| ManagedFile {
                scope: Scope::Common,
                name: name.to_string(),
                folder: PathBuf::from("/nowhere"),
                content: Zeroizing::new(text.clone()),
            })
            .collect();
        let scan = ManagedScan { state: self.state, files, problems: Vec::new(), kept_items: Vec::new() };
        prelogon::prepare(scan, &|_| false)
    }
    fn log(&self, line: &str) {
        self.logged.lock().unwrap().push(line.to_string());
    }
}

struct TestHost {
    ovpn: Ovpn,
    logs: FileLogStore,
    problem: Option<String>,
    source: Option<Source>,
}

impl Host for TestHost {
    fn engine(&self, kind: VPNKind) -> Option<&dyn Engine> {
        (kind == VPNKind::Openvpn).then_some(&self.ovpn as &dyn Engine)
    }
    fn facts(&self) -> EngineFacts {
        EngineFacts {
            service_version: SERVICE_VERSION,
            problem: None,
            openvpn: OpenVpnFacts { version: None, path: None, dco: None, tap_windows6: None, problem: None },
            wireguard: WireGuardFacts { dll_version: None, problem: None },
        }
    }
    fn logs(&self) -> &dyn LogStore {
        &self.logs
    }
    fn problem(&self) -> Option<String> {
        self.problem.clone()
    }
    fn prelogon(&self) -> Option<&dyn PrelogonSource> {
        self.source.as_ref().map(|s| s as &dyn PrelogonSource)
    }
}

struct Fixture {
    service: Arc<Service<TestHost>>,
    dir: PathBuf,
}

impl Drop for Fixture {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.dir);
    }
}

fn fixture_with(ovpn: Ovpn, problem: Option<String>) -> Fixture {
    let dir = std::env::temp_dir().join(format!("winvpn-prelogon-{}", uuid::Uuid::new_v4()));
    std::fs::create_dir(&dir).unwrap();
    let source = Source {
        // In name order, as the real scan lists them.
        files: vec![("Home.ovpn", USERPASS.to_string()), ("Office.ovpn", USERPASS.to_string())],
        state: FolderState::Present,
        logged: Mutex::default(),
    };
    let host = TestHost { ovpn, logs: FileLogStore::new(dir.clone()), problem, source: Some(source) };
    Fixture { service: Arc::new(Service::new(host)), dir }
}

fn fixture() -> Fixture {
    fixture_with(Ovpn::default(), None)
}

fn system() -> Caller {
    Caller { sid: SYSTEM.into(), session: Some(1) }
}

fn alice() -> Caller {
    Caller { sid: "S-1-5-21-1-2-3-1001".into(), session: Some(2) }
}

fn call(f: &Fixture, who: &Caller, args: &[&str], body: &[u8]) -> Response {
    let req = Request { args: args.iter().map(|s| s.to_string()).collect(), body: Zeroizing::new(body.to_vec()) };
    f.service.handle(who, &req)
}

fn out(r: &Response) -> String {
    String::from_utf8_lossy(&r.stdout).into_owned()
}

fn err(r: &Response) -> String {
    String::from_utf8_lossy(&r.stderr).trim_end().to_string()
}

const UP_BODY: &[u8] = b"username=alice\npassword=pw\n";

#[test]
fn only_the_prelogon_caller_may_send_the_requests() {
    let f = fixture();
    for args in [
        &["prelogon-list"][..],
        &["prelogon-up", &file_id("Office.ovpn")],
        &["prelogon-status"],
        &["prelogon-respond"],
        &["prelogon-down"],
    ] {
        let r = call(&f, &alice(), args, UP_BODY);
        assert_eq!(r.code, 2, "{args:?}");
        assert!(err(&r).starts_with("Usage:"), "{args:?}");
    }
    assert!(f.service.host().ovpn.up.lock().unwrap().is_empty());
}

#[test]
fn a_host_without_a_prelogon_source_refuses_them() {
    let dir = std::env::temp_dir().join(format!("winvpn-prelogon-{}", uuid::Uuid::new_v4()));
    std::fs::create_dir(&dir).unwrap();
    let host = TestHost { ovpn: Ovpn::default(), logs: FileLogStore::new(dir.clone()), problem: None, source: None };
    let bare = Fixture { service: Arc::new(Service::new(host)), dir };
    assert_eq!(call(&bare, &system(), &["prelogon-list"], b"").code, 2);
}

#[test]
fn the_list_shows_the_configs_and_the_running_one() {
    let f = fixture();
    let (home, office) = (file_id("Home.ovpn"), file_id("Office.ovpn"));
    let r = call(&f, &system(), &["prelogon-list"], b"");
    assert_eq!(r.code, 0, "{}", err(&r));
    assert_eq!(out(&r), format!("prelogon 1\nconfig {home} user,password Home\nconfig {office} user,password Office\n"));
    assert_eq!(call(&f, &system(), &["prelogon-up", &office], UP_BODY).code, 0);
    assert!(out(&call(&f, &system(), &["prelogon-list"], b"")).contains(&format!("active {office} connected\n")));
}

#[test]
fn a_degraded_service_lists_its_problem() {
    let f = fixture_with(Ovpn::default(), Some("The data directory is unsafe".into()));
    assert_eq!(out(&call(&f, &system(), &["prelogon-list"], b"")), "prelogon 1\nproblem The data directory is unsafe\n");
    let r = call(&f, &system(), &["prelogon-up", &file_id("Office.ovpn")], UP_BODY);
    assert_eq!((r.code, err(&r)), (1, "The data directory is unsafe".to_string()));
}

#[test]
fn up_runs_the_config_under_the_prelogon_owner() {
    let f = fixture();
    let office = file_id("Office.ovpn");
    let r = call(&f, &system(), &["prelogon-up", &office], UP_BODY);
    assert_eq!(r.code, 0, "{}", err(&r));
    let up = f.service.host().ovpn.up.lock().unwrap().clone();
    assert_eq!(up, [(connection_id(&office), "alice".to_string(), "pw".to_string())]);
    assert_eq!(out(&call(&f, &system(), &["prelogon-status"], b"")), "connected\n");
    // Nobody's status shows it before the handover, and a logoff never drops it.
    assert_eq!(out(&call(&f, &alice(), &["status"], b"")), "[]\n");
    assert_eq!(out(&call(&f, &system(), &["status"], b"")), "[]\n");
    assert!(f.service.owners().is_empty());
}

#[test]
fn only_one_prelogon_connection_runs() {
    let f = fixture();
    let (home, office) = (file_id("Home.ovpn"), file_id("Office.ovpn"));
    assert_eq!(call(&f, &system(), &["prelogon-up", &office], UP_BODY).code, 0);
    let r = call(&f, &system(), &["prelogon-up", &home], UP_BODY);
    assert_eq!((r.code, err(&r)), (1, "A pre-logon connection is already running".to_string()));
    assert_eq!(call(&f, &system(), &["prelogon-down"], b"").code, 0);
    assert_eq!(out(&call(&f, &system(), &["prelogon-status"], b"")), "idle\n");
    assert_eq!(f.service.host().ovpn.down.lock().unwrap().clone(), [connection_id(&office)]);
    assert_eq!(call(&f, &system(), &["prelogon-up", &home], UP_BODY).code, 0);
}

#[test]
fn bad_input_unknown_files_and_missing_fields_are_refused() {
    let f = fixture();
    let office = file_id("Office.ovpn");
    assert_eq!(call(&f, &system(), &["prelogon-up", &office], b"psk=x\n").code, 2);
    let r = call(&f, &system(), &["prelogon-up", "0123456789abcdef"], UP_BODY);
    assert_eq!((r.code, err(&r)), (1, "This pre-logon config is no longer available".to_string()));
    let r = call(&f, &system(), &["prelogon-up", &office], b"username=alice\n");
    assert_eq!((r.code, err(&r)), (1, "Fill in every field".to_string()));
    assert!(f.service.host().ovpn.up.lock().unwrap().is_empty());
}

#[test]
fn a_failed_attempt_is_reported_until_the_next_one() {
    let f = fixture_with(Ovpn { fail_up: Some("AUTH_FAILED".into()), ..Ovpn::default() }, None);
    let office = file_id("Office.ovpn");
    let r = call(&f, &system(), &["prelogon-up", &office], UP_BODY);
    assert_eq!((r.code, err(&r)), (1, "AUTH_FAILED".to_string()));
    assert_eq!(out(&call(&f, &system(), &["prelogon-status"], b"")), "failed AUTH_FAILED\n");
    assert!(out(&call(&f, &system(), &["prelogon-list"], b"")).contains(&format!("active {office} failed\n")));
    assert_eq!(call(&f, &system(), &["prelogon-down"], b"").code, 0);
    assert_eq!(out(&call(&f, &system(), &["prelogon-status"], b"")), "idle\n");
}

#[test]
fn a_challenge_is_answered_through_respond() {
    let f = fixture_with(Ovpn { ask: true, ..Ovpn::default() }, None);
    let office = file_id("Office.ovpn");
    let service = f.service.clone();
    let up = std::thread::spawn(move || {
        let req = Request {
            args: vec!["prelogon-up".into(), file_id("Office.ovpn")],
            body: Zeroizing::new(UP_BODY.to_vec()),
        };
        service.handle(&Caller { sid: SYSTEM.into(), session: Some(1) }, &req)
    });
    let until = Instant::now() + Duration::from_secs(10);
    loop {
        let s = out(&call(&f, &system(), &["prelogon-status"], b""));
        if s == "needs-response 0 Enter the code\n" {
            break;
        }
        assert!(s == "connecting\n" || s == "idle\n", "{s}");
        assert!(Instant::now() < until, "no challenge");
        std::thread::sleep(Duration::from_millis(20));
    }
    assert_eq!(call(&f, &system(), &["prelogon-respond"], b"response=123456\n").code, 0);
    assert_eq!(up.join().unwrap().code, 0);
    assert_eq!(f.service.host().ovpn.answered.lock().unwrap().clone(), ["kind=crv1\nresponse=123456\n"]);
    assert_eq!(out(&call(&f, &system(), &["prelogon-status"], b"")), "connected\n");
    assert!(out(&call(&f, &system(), &["prelogon-list"], b"")).contains(&format!("active {office} connected\n")));
}

#[test]
fn down_cancels_a_waiting_attempt() {
    let f = fixture_with(Ovpn { ask: true, ..Ovpn::default() }, None);
    let service = f.service.clone();
    let up = std::thread::spawn(move || {
        let req = Request {
            args: vec!["prelogon-up".into(), file_id("Office.ovpn")],
            body: Zeroizing::new(UP_BODY.to_vec()),
        };
        service.handle(&Caller { sid: SYSTEM.into(), session: Some(1) }, &req)
    });
    let until = Instant::now() + Duration::from_secs(10);
    while !out(&call(&f, &system(), &["prelogon-status"], b"")).starts_with("needs-response") {
        assert!(Instant::now() < until, "no challenge");
        std::thread::sleep(Duration::from_millis(20));
    }
    assert_eq!(call(&f, &system(), &["prelogon-down"], b"").code, 0);
    assert_eq!(up.join().unwrap().code, 1);
    assert_eq!(out(&call(&f, &system(), &["prelogon-status"], b"")), "idle\n");
}

#[test]
fn shutdown_takes_the_prelogon_connection_down() {
    let f = fixture();
    let office = file_id("Office.ovpn");
    assert_eq!(call(&f, &system(), &["prelogon-up", &office], UP_BODY).code, 0);
    f.service.shutdown();
    assert_eq!(f.service.host().ovpn.down.lock().unwrap().clone(), [connection_id(&office)]);
}

#[test]
fn respond_without_a_connection_says_so() {
    let f = fixture();
    let r = call(&f, &system(), &["prelogon-respond"], b"response=123456\n");
    assert_eq!((r.code, err(&r)), (1, "No pre-logon connection is running".to_string()));
    assert_eq!(call(&f, &system(), &["prelogon-respond"], b"bogus\n").code, 2);
}
```

- [ ] **Step 2: Run it to see it fail**

Run: `cargo test -p macvpn-helper --test service_prelogon`
Expected: compile error, `no PrelogonSource in windows::service` / `struct Caller has no field named session`.

- [ ] **Step 3: Implement**

1. `Caller`:

```rust
/// Who sent the request: the SID from the client's token (string form) and the client process' session.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Caller {
    pub sid: String,
    /// The Windows session of the client process (`None`: unknown). The pre-logon handover targets it.
    pub session: Option<u32>,
}
```

Add `session: None` to every literal the grep found.

2. `PrelogonSource` and the `Host` hook (after `trait Host`'s `now`):

```rust
/// The pre-logon folder and the rule for who may use it (spec 3.2).
pub trait PrelogonSource: Send + Sync {
    /// Whether `caller` is the sign-in screen's credential provider (production: SYSTEM, `S-1-5-18`).
    fn is_prelogon_caller(&self, caller: &Caller) -> bool;
    /// The folder's configs now (scanned, trust-checked and prepared), in the request's language.
    fn list(&self) -> prelogon::PrelogonList;
    /// One `service.log` line.
    fn log(&self, line: &str);
}
```

```rust
    /// The pre-logon folder (plan R2). `None` (the default): every pre-logon request gets the usage error.
    fn prelogon(&self) -> Option<&dyn PrelogonSource> {
        None
    }
```

3. The record and the field. Lock order becomes `prelogon`, `owned`, `busy`, `log_owner` (update the field doc):

```rust
/// The pre-logon connection (plan R3, R13): at most one.
struct PrelogonRecord {
    /// The connection id ([`prelogon::connection_id`]).
    id: String,
    file_id: String,
    /// The name `status` marks it with.
    name: String,
    /// The sign-in screen's session: the handover goes to the user who signs in there.
    session: Option<u32>,
    /// [`PRELOGON_OWNER`] until the handover, then the user's SID.
    owner: String,
    /// The last attempt's failure (its connection is gone); cleared by the next `prelogon-up` or `prelogon-down`.
    failed: Option<String>,
}
```

In `Service`: `prelogon: Mutex<Option<PrelogonRecord>>,` (initialised `Mutex::default()` in `new`).

4. Dispatch (`dispatch`'s match, before `_ => usage()`):

```rust
            PRELOGON_LIST | PRELOGON_UP | PRELOGON_STATUS | PRELOGON_RESPOND | PRELOGON_DOWN => {
                self.prelogon_request(caller, a, body)
            }
```

and import `PRELOGON_DOWN, PRELOGON_LIST, PRELOGON_RESPOND, PRELOGON_STATUS, PRELOGON_UP` in the existing `macvpn_core::service_proto::{…}` import, plus

```rust
use crate::windows::prelogon::{self, PRELOGON_OWNER, Phase, UpSecrets};
use macvpn_core::mfa::AuthUIState;
use zeroize::Zeroizing;
```

(`zeroize` may already be imported; check.)

5. The handlers (a new `impl<H: Host> Service<H>` block at the end of the file, before `#[cfg(test)]` if any):

```rust
/// The pre-logon requests (spec 3.2; plan R1–R3, R8).
impl<H: Host> Service<H> {
    fn prelogon_owner() -> Caller {
        Caller { sid: PRELOGON_OWNER.to_string(), session: None }
    }

    fn request(cmd: &str, id: &str) -> cli::Args {
        cli::Args { cmd: cmd.to_string(), kind: "openvpn".to_string(), id: id.to_string(), ..cli::Args::default() }
    }

    fn prelogon_request(&self, caller: &Caller, a: &cli::Args, body: &[u8]) -> Response {
        let Some(source) = self.host.prelogon().filter(|s| s.is_prelogon_caller(caller)) else { return usage() };
        let plain = a.kind.is_empty() && a.id.is_empty() && !a.debug && !a.accept_risky_set;
        match a.cmd.as_str() {
            PRELOGON_LIST if plain => self.prelogon_list(source),
            PRELOGON_UP if !a.kind.is_empty() && a.id.is_empty() => self.prelogon_up(source, caller, &a.kind, body),
            PRELOGON_STATUS if plain => Response::ok(self.prelogon_phase().map_or(Phase::Idle, |(_, p)| p).line()),
            PRELOGON_RESPOND if plain => self.prelogon_respond(body),
            PRELOGON_DOWN if plain => self.prelogon_down(),
            _ => usage(),
        }
    }

    fn prelogon_list(&self, source: &dyn PrelogonSource) -> Response {
        let mut list = source.list();
        for line in &list.skipped {
            source.log(&format!("pre-logon: {line}"));
        }
        if let Some(problem) = self.host.problem() {
            list.folder_problem = Some(problem);
            list.configs.clear();
        }
        let active = self.prelogon_phase();
        Response::ok(prelogon::render_list(&list, active.as_ref().map(|(f, p)| (f.as_str(), p))))
    }

    fn prelogon_up(&self, source: &dyn PrelogonSource, caller: &Caller, file_id: &str, body: &[u8]) -> Response {
        let Some(secrets) = UpSecrets::parse(body) else { return Response::fail(2, &tr("Invalid input", &[])) };
        if let Some(problem) = self.host.problem() {
            return Response::fail(1, &problem);
        }
        let list = source.list();
        if let Some(problem) = list.folder_problem {
            return Response::fail(1, &problem);
        }
        let Some(config) = list.find(file_id) else {
            return Response::fail(1, &tr("This pre-logon config is no longer available", &[]));
        };
        let frame = match prelogon::up_frame(config, &secrets) {
            Ok(f) => f,
            Err(m) => return Response::fail(1, &m),
        };
        let id = prelogon::connection_id(file_id);
        {
            let mut record = lock(&self.prelogon);
            let other_running = record.as_ref().is_some_and(|r| r.id != id && lock(&self.owned).contains_key(&r.id));
            if other_running {
                return Response::fail(1, &tr("A pre-logon connection is already running", &[]));
            }
            *record = Some(PrelogonRecord {
                id: id.clone(),
                file_id: file_id.to_string(),
                name: config.name.clone(),
                session: caller.session,
                owner: PRELOGON_OWNER.to_string(),
                failed: None,
            });
        }
        source.log(&format!("pre-logon: {} up", config.name));
        let response = self.up(&Self::prelogon_owner(), &Self::request("up", &id), &frame);
        if response.code != 0 {
            let reason = String::from_utf8_lossy(&response.stderr).trim().to_string();
            source.log(&format!("pre-logon: {} failed", config.name));
            if let Some(r) = lock(&self.prelogon).as_mut().filter(|r| r.id == id && r.owner == PRELOGON_OWNER) {
                r.failed = Some(reason);
            }
        }
        response
    }

    /// The record's file id and phase while the sign-in screen owns it; `None` after the handover or without one.
    fn prelogon_phase(&self) -> Option<(String, Phase)> {
        let (id, file_id, failed) = {
            let record = lock(&self.prelogon);
            let r = record.as_ref().filter(|r| r.owner == PRELOGON_OWNER)?;
            (r.id.clone(), r.file_id.clone(), r.failed.clone())
        };
        let run = if failed.is_some() { None } else { self.run_state_of(&id) };
        let auth = match run {
            Some("connecting") => self
                .host
                .engine(VPNKind::Openvpn)
                .and_then(|e| e.auth_state(&id))
                .and_then(|j| AuthUIState::parse(&j)),
            _ => None,
        };
        let phase = prelogon::phase(failed.as_deref(), run, auth.as_ref());
        (phase != Phase::Idle).then_some((file_id, phase))
    }

    /// `status`'s state of a recorded connection (`None`: not recorded), as [`run_state`] computes it.
    fn run_state_of(&self, id: &str) -> Option<&'static str> {
        let kind = lock(&self.owned).get(id).map(|o| o.kind)?;
        let up_running = lock(&self.busy).contains_key(id);
        let st = self.host.engine(kind).and_then(|e| e.state(id));
        Some(run_state(st.as_ref(), up_running))
    }

    /// The live record's connection id (owned by the sign-in screen).
    fn prelogon_id(&self) -> Option<String> {
        lock(&self.prelogon).as_ref().filter(|r| r.owner == PRELOGON_OWNER).map(|r| r.id.clone())
    }

    fn prelogon_respond(&self, body: &[u8]) -> Response {
        let Some(code) = prelogon::parse_respond(body) else { return Response::fail(2, &tr("Invalid input", &[])) };
        let Some(id) = self.prelogon_id().filter(|id| lock(&self.owned).contains_key(id)) else {
            return Response::fail(1, &tr("No pre-logon connection is running", &[]));
        };
        let auth = self.host.engine(VPNKind::Openvpn).and_then(|e| e.auth_state(&id)).and_then(|j| AuthUIState::parse(&j));
        let Some(payload) = prelogon::respond_kind(auth.as_ref()).stdin_payload(&code).map(Zeroizing::new) else {
            return Response::fail(1, &tr("Invalid response", &[]));
        };
        self.respond(&Self::prelogon_owner(), &Self::request("respond", &id), payload.as_bytes())
    }

    fn prelogon_down(&self) -> Response {
        let Some(id) = self.prelogon_id() else { return Response::ok(Vec::new()) };
        let response = if lock(&self.owned).contains_key(&id) {
            self.down(&Self::prelogon_owner(), &Self::request("down", &id))
        } else {
            Response::ok(Vec::new())
        };
        if response.code == 0 {
            let mut record = lock(&self.prelogon);
            if record.as_ref().is_some_and(|r| r.id == id && r.owner == PRELOGON_OWNER) {
                *record = None;
            }
        }
        response
    }
}
```

6. `owners()` leaves the pre-logon owner out; `shutdown()` takes it down too:

```rust
    /// The SIDs that own a connection (the host's logoff check); the sign-in screen's [`PRELOGON_OWNER`] is none.
    pub fn owners(&self) -> HashSet<String> {
        lock(&self.owned).values().map(|o| o.sid.clone()).filter(|s| s != PRELOGON_OWNER).collect()
    }
```

In `shutdown`, after the `for sid in self.owners()` loop: `self.drop_user(PRELOGON_OWNER);`

7. `prelogon.rs` — `parse_respond`, with its unit test in `crates/helper/tests/prelogon_pure.rs`:

```rust
#[test]
fn respond_bodies_carry_one_code() {
    assert_eq!(prelogon::parse_respond(b"response=123456\n").as_deref().map(String::as_str), Some("123456"));
    for bad in [&b""[..], b"response=\n", b"kind=crv1\nresponse=1\n", b"response=1", b"response=1\0\n"] {
        assert!(prelogon::parse_respond(bad).is_none(), "{}", String::from_utf8_lossy(bad));
    }
}
```

```rust
/// The code of a `prelogon-respond` body (`response=<code>\n`, 1–256 bytes of UTF-8 without NUL).
pub fn parse_respond(body: &[u8]) -> Option<Zeroizing<String>> {
    let code = body.strip_prefix(b"response=")?.strip_suffix(b"\n")?;
    if code.is_empty() || code.len() > 256 || code.contains(&0) || code.contains(&b'\n') {
        return None;
    }
    std::str::from_utf8(code).ok().map(|s| Zeroizing::new(s.to_string()))
}
```

8. `usage()`'s text gains `| prelogon-list | prelogon-up <file-id> | prelogon-status | prelogon-respond | prelogon-down` at its end; update the key in `strings.json` (keep the Hungarian entry's own wording and add the same suffix).

9. `strings.json` (`"scope": "mvpn", "only": ["windows"]`):

| Key | hu |
| --- | --- |
| `This pre-logon config is no longer available` | `Ez a bejelentkezés előtti config már nem érhető el` |
| `A pre-logon connection is already running` | `Már fut egy bejelentkezés előtti kapcsolat` |
| `No pre-logon connection is running` | `Nem fut bejelentkezés előtti kapcsolat` |

(`Invalid input` and `Invalid response` exist; check their `only` lists include Windows.)

- [ ] **Step 4: Run the tests**

Run: `cargo test -p macvpn-helper --test service_prelogon --test prelogon_pure --test service_core --test service_dns --test diagnostics`
Expected: all pass.
Run: `scripts/check-l10n.sh && cargo test -p macvpn-helper --lib every_call_site_has_a_translation`
Expected: pass.

- [ ] **Step 5: Lint, Windows build, commit**

```bash
cargo fmt && cargo clippy -p macvpn-helper --all-targets -- -D warnings
scripts/check-windows.sh
git add crates/helper crates/core/l10n/strings.json
git commit -m "helper: pre-logon requests in the WinVPN Service" -m "Co-Authored-By: Claude Opus 5.5 <noreply@anthropic.com>"
```

---

### Task 7: The handover at the Windows sign-in, and the status marker

**Files:**
- Modify: `crates/helper/src/windows/service.rs` (`hand_over_prelogon`, `status` marks the record, the record is dropped when its connection is gone)
- Test: `crates/helper/tests/service_prelogon.rs` (append)

- [ ] **Step 1: Write the failing tests**

```rust
#[test]
fn the_user_who_signs_in_on_that_session_takes_the_connection_over() {
    let f = fixture();
    let office = file_id("Office.ovpn");
    let id = connection_id(&office);
    assert_eq!(call(&f, &system(), &["prelogon-up", &office], UP_BODY).code, 0);
    // Another session's logon (a second user over RDP) does not take it.
    assert!(!f.service.hand_over_prelogon(7, "S-1-5-21-1-2-3-1009"));
    assert!(f.service.hand_over_prelogon(1, &alice().sid));
    let status = out(&call(&f, &alice(), &["status"], b""));
    assert!(status.contains(&format!("\"id\":\"{id}\"")), "{status}");
    assert!(status.ends_with(",\"prelogon\":\"Office\"}]\n"), "{status}");
    let parsed = macvpn_core::status::parse_status(&status).unwrap();
    assert_eq!(parsed[0].prelogon.as_deref(), Some("Office"));
    // The sign-in screen no longer sees it; the user's logoff check does; the user's log request works.
    assert_eq!(out(&call(&f, &system(), &["prelogon-status"], b"")), "idle\n");
    assert_eq!(f.service.owners(), [alice().sid].into_iter().collect());
    assert_eq!(call(&f, &alice(), &["log", &id, "0"], b"").code, 0);
    // A second handover changes nothing.
    assert!(!f.service.hand_over_prelogon(1, "S-1-5-21-1-2-3-1009"));
    // The user takes it down like any connection; the marker goes with it.
    assert_eq!(call(&f, &alice(), &["down", "openvpn", &id], b"").code, 0);
    assert_eq!(out(&call(&f, &alice(), &["status"], b"")), "[]\n");
}

#[test]
fn a_record_without_a_session_goes_to_the_first_logon() {
    let f = fixture();
    let office = file_id("Office.ovpn");
    let nobody = Caller { sid: SYSTEM.into(), session: None };
    assert_eq!(call(&f, &nobody, &["prelogon-up", &office], UP_BODY).code, 0);
    assert!(f.service.hand_over_prelogon(3, &alice().sid));
}

#[test]
fn nothing_to_hand_over_after_a_failed_attempt() {
    let f = fixture_with(Ovpn { fail_up: Some("AUTH_FAILED".into()), ..Ovpn::default() }, None);
    assert_eq!(call(&f, &system(), &["prelogon-up", &file_id("Office.ovpn")], UP_BODY).code, 1);
    assert!(!f.service.hand_over_prelogon(1, &alice().sid));
}

#[test]
fn the_user_loses_it_at_logoff_like_their_own() {
    let f = fixture();
    let office = file_id("Office.ovpn");
    assert_eq!(call(&f, &system(), &["prelogon-up", &office], UP_BODY).code, 0);
    assert!(f.service.hand_over_prelogon(1, &alice().sid));
    f.service.drop_user(&alice().sid);
    assert_eq!(f.service.host().ovpn.down.lock().unwrap().clone(), [connection_id(&office)]);
    assert!(f.service.owners().is_empty());
}
```

- [ ] **Step 2: Run them to see them fail**

Run: `cargo test -p macvpn-helper --test service_prelogon over`
Expected: compile error, `no method named hand_over_prelogon`.

- [ ] **Step 3: Implement**

In the pre-logon `impl` block:

```rust
    /// `WTS_SESSION_LOGON` (plan R13): the user `sid` signed in on `session`. The sign-in screen's running
    /// connection of that session (or of an unknown session) becomes `sid`'s, with its log. `true` when it did.
    pub fn hand_over_prelogon(&self, session: u32, sid: &str) -> bool {
        let mut record = lock(&self.prelogon);
        let Some(r) = record.as_mut().filter(|r| r.owner == PRELOGON_OWNER && r.failed.is_none()) else {
            return false;
        };
        if r.session.is_some_and(|s| s != session) {
            return false;
        }
        let mut owned = lock(&self.owned);
        let Some(o) = owned.get_mut(&r.id).filter(|o| o.sid == PRELOGON_OWNER) else { return false };
        o.sid = sid.to_string();
        drop(owned);
        if let Some(l) = lock(&self.log_owner).get_mut(&r.id) {
            l.sid = sid.to_string();
        }
        r.owner = sid.to_string();
        true
    }

    /// The handed-over connection `status` marks for `sid`: its id and name. A record whose connection is gone
    /// is dropped here.
    fn prelogon_mark(&self, sid: &str) -> Option<(String, String)> {
        let mut record = lock(&self.prelogon);
        let r = record.as_ref().filter(|r| r.owner != PRELOGON_OWNER)?;
        let owned = lock(&self.owned).get(&r.id).is_some_and(|o| o.sid == r.owner);
        if !owned {
            *record = None;
            return None;
        }
        (r.owner == sid).then(|| (r.id.clone(), r.name.clone()))
    }
```

In `status`, take the mark before the `owned` lock (lock order) and render with it:

```rust
        let mark = self.prelogon_mark(&caller.sid);
        // … unchanged collection of `lines` …
        prelogon::render_status(&lines, mark.as_ref().map(|(id, name)| (id.as_str(), name.as_str())))
```

replacing the final `status_json::render(&lines)`. (If `status_json` is then unused in `service.rs`, drop it from the import.)

- [ ] **Step 4: Run the tests**

Run: `cargo test -p macvpn-helper --test service_prelogon --test service_core --test service_dns`
Expected: all pass (`service_core`'s golden status outputs are unchanged: no record, no marker).

- [ ] **Step 5: Lint and commit**

```bash
cargo fmt && cargo clippy -p macvpn-helper --all-targets -- -D warnings
scripts/check-windows.sh
git add crates/helper/src/windows/service.rs crates/helper/tests/service_prelogon.rs
git commit -m "helper: hand the pre-logon connection to the signed-in user" -m "Co-Authored-By: Claude Opus 5.5 <noreply@anthropic.com>"
```

---

### Task 8: The pre-logon folder, the session of each request and the logon event (Windows)

**Files:**
- Create: `crates/helper/src/windows/sys/prelogon_dir.rs`
- Modify: `crates/helper/src/windows/sys/mod.rs` (`mod prelogon_dir;`, `RealHost.prelogon`, `real_host` parameter)
- Modify: `crates/helper/src/windows/sys/managed_dir.rs` (`is_in_order` becomes `pub(crate)`)
- Modify: `crates/helper/src/windows/sys/host.rs` (ensure the folder at start, `WTS_SESSION_LOGON`)
- Modify: `crates/helper/src/windows/sys/session.rs` (`user_of`, `after_logon`)
- Modify: `crates/helper/src/windows/sys/server.rs` (`Caller.session`)
- Modify: `crates/helper/src/windows/sys/console.rs` (`--prelogon-dir`)
- Modify: `crates/helper/src/windows/service.rs` (`prelogon_waiting`)
- Test: `crates/helper/tests/service_prelogon.rs` (append, every OS), unit tests in `prelogon_dir.rs` (VM)

- [ ] **Step 1: Write the failing tests**

Append to `crates/helper/tests/service_prelogon.rs`:

```rust
#[test]
fn a_logon_looks_for_the_user_only_while_a_connection_waits() {
    let f = fixture();
    assert!(!f.service.prelogon_waiting());
    assert_eq!(call(&f, &system(), &["prelogon-up", &file_id("Office.ovpn")], UP_BODY).code, 0);
    assert!(f.service.prelogon_waiting());
    assert!(f.service.hand_over_prelogon(1, &alice().sid));
    assert!(!f.service.prelogon_waiting());
}
```

In `prelogon_dir.rs` (`#[cfg(test)] mod tests`, run on the VM as the standard user):

```rust
#[cfg(test)]
mod tests {
    use super::*;
    use macvpn_winsys::file::{self, Protection};

    fn temp_root() -> PathBuf {
        let base = std::env::temp_dir().join(format!("winvpn-prelogon-dir-{}", uuid::Uuid::new_v4()));
        file::create_dir(&base, Some(Protection::Private)).unwrap();
        let root = base.join("WinVPN-Managed");
        file::create_dir(&root, Some(Protection::Private)).unwrap();
        root
    }

    #[test]
    fn the_folder_is_created_admin_only_under_a_managed_folder_in_order() {
        let root = temp_root();
        let me = Sid::current_user().unwrap();
        assert_eq!(ensure_at(&root, &[me.clone()]).unwrap(), State::Created);
        let f = file::open_metadata(&root.join(FOLDER), false).unwrap();
        assert!(file::has_protection(&f, Protection::Admins, true).unwrap());
        drop(f);
        assert_eq!(ensure_at(&root, &[me.clone()]).unwrap(), State::InOrder);
        std::fs::remove_dir_all(root.parent().unwrap()).unwrap();
    }

    #[test]
    fn a_folder_users_can_read_is_unsafe_and_lists_nothing() {
        let root = temp_root();
        let me = Sid::current_user().unwrap();
        let dir = root.join(FOLDER);
        file::create_dir(&dir, Some(Protection::Shared)).unwrap();
        std::fs::write(dir.join("Office.ovpn"), "client\nremote vpn.example.com 1194\n").unwrap();
        assert_eq!(ensure_at(&root, &[me.clone()]).unwrap(), State::Unsafe);
        let source = FolderSource::console(&dir, me);
        let list = source.list();
        assert_eq!(list.folder_problem.as_deref(), Some("The pre-logon folder has unsafe permissions"));
        assert!(list.configs.is_empty());
        std::fs::remove_dir_all(root.parent().unwrap()).unwrap();
    }

    #[test]
    fn a_private_folder_lists_its_configs() {
        let root = temp_root();
        let me = Sid::current_user().unwrap();
        let dir = root.join(FOLDER);
        file::create_dir(&dir, Some(Protection::Private)).unwrap();
        std::fs::write(dir.join("Office.ovpn"), "client\nremote vpn.example.com 1194\nauth-user-pass\n").unwrap();
        let list = FolderSource::console(&dir, me).list();
        assert_eq!(list.folder_problem, None);
        assert_eq!(list.configs.len(), 1);
        std::fs::remove_dir_all(root.parent().unwrap()).unwrap();
    }

    #[test]
    fn without_a_managed_folder_in_order_nothing_is_created() {
        let base = std::env::temp_dir().join(format!("winvpn-prelogon-dir-{}", uuid::Uuid::new_v4()));
        file::create_dir(&base, Some(Protection::Private)).unwrap();
        let root = base.join("WinVPN-Managed");
        file::create_dir(&root, Some(Protection::Shared)).unwrap();
        let someone_else = Sid::local_system();
        assert_eq!(ensure_at(&root, &[someone_else]).unwrap(), State::NoManagedFolder);
        assert!(!root.join(FOLDER).exists());
        std::fs::remove_dir_all(&base).unwrap();
    }
}
```

(`managed_dir.rs`' own tests create their folders in `%ProgramData%` through a private `InProgramData` helper; a folder under the user's temp directory works the same here because the test user is in `owners`. If the chain check refuses the temp directory on the VM, move these tests to that helper's pattern.)

- [ ] **Step 2: Run them to see them fail**

Run: `cargo test -p macvpn-helper --test service_prelogon waiting`
Expected: compile error, `no method named prelogon_waiting`.
Run: `scripts/check-windows.sh`
Expected: fails, `file not found for module prelogon_dir` once `mod prelogon_dir;` is added (add it first).

- [ ] **Step 3: Implement**

1. `service.rs`, pre-logon `impl`:

```rust
    /// A sign-in screen connection runs and nobody took it over yet (the logon event reads the user only then).
    pub fn prelogon_waiting(&self) -> bool {
        lock(&self.prelogon).as_ref().is_some_and(|r| r.owner == PRELOGON_OWNER && r.failed.is_none())
    }
```

2. `managed_dir.rs`: `fn is_in_order` → `pub(crate) fn is_in_order`; add `pub(crate) fn root() -> io::Result<PathBuf>` returning `program_data()?.join("WinVPN-Managed")` and use it in `ensure()`.

3. `prelogon_dir.rs`:

```rust
//! `C:\ProgramData\WinVPN-Managed\prelogon` (pre-logon spec 3.2, plan R19): the configs the sign-in screen may
//! start. Only SYSTEM and Administrators can read or change it. The service creates it at start with
//! [`Protection::Admins`], and only below a managed folder that is in order ([`managed_dir`]); an existing folder
//! must be a real directory owned by SYSTEM or Administrators that nobody else can change or read. One that is not
//! is never repaired: the service logs it and the sign-in screen says "unsafe permissions".

use super::managed_dir;
use super::service_log::ServiceLog;
use crate::shared::l10n::tr;
use crate::windows::prelogon::{self, PrelogonList};
use crate::windows::service::{Caller, PrelogonSource};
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
    Created,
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
        Ok(State::Unsafe) => Some("the pre-logon folder has unsafe permissions; pre-logon configs are ignored".to_string()),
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
    Ok(acl_check::is_admin_only_below_trusting(root, dir, owners)?
        && !acl_check::readable_by_others(dir, owners)?)
}

/// Who may send the pre-logon requests.
enum CallerRule {
    LocalSystem,
    /// The debug console: its own user.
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

    /// The debug console's (`--prelogon-dir`): `dir`, owned and used by `me`.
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
        let empty = |problem: Option<String>| PrelogonList { folder_problem: problem, skipped: Vec::new(), configs: Vec::new() };
        let root = self.dir.parent().unwrap_or(&self.dir);
        match in_order(root, &self.dir, &self.owners) {
            Err(e) if e.kind() == io::ErrorKind::NotFound => return empty(None),
            Ok(true) => {}
            _ => return empty(Some(tr("The pre-logon folder has unsafe permissions", &[]))),
        }
        let trusted = |p: &Path| acl_check::is_admin_only_below_trusting(&self.dir, p, &self.owners);
        let found = scan(&self.dir, "", &trusted, &|_| true);
        if found.state == FolderState::Absent {
            return empty(None);
        }
        prelogon::prepare(found, &|p| trusted(p).unwrap_or(false))
    }

    fn log(&self, line: &str) {
        self.log.line(line);
    }
}
```

4. `sys/mod.rs`: `mod prelogon_dir;`; in `RealHost` add

```rust
    /// The pre-logon folder (the service's and the console's with `--prelogon-dir`); `None`: no pre-logon requests.
    pub prelogon: Option<Box<dyn PrelogonSource>>,
```

with `fn prelogon(&self) -> Option<&dyn PrelogonSource> { self.prelogon.as_deref() }` in `impl Host for RealHost`, a new last parameter `prelogon: Option<Box<dyn PrelogonSource>>` of `real_host` (stored in the `Ok` arm; the degraded arm stores it too, so the sign-in screen sees the degraded reason in `prelogon-list`), and import `PrelogonSource`.

5. `host.rs` `service_main`, after the managed folder lines:

```rust
    if let Some(line) = prelogon_dir::log_line(&prelogon_dir::ensure()) {
        log.line(&line);
    }
```

and pass `prelogon_dir::FolderSource::service(log.clone()).ok().map(|s| Box::new(s) as Box<dyn PrelogonSource>)` to `real_host`. The handler:

```rust
/// `WTS_SESSION_LOGON` (winuser.h).
const WTS_SESSION_LOGON: u32 = 5;
```

```rust
        SERVICE_CONTROL_SESSIONCHANGE => {
            let log = || LOG.get().cloned().unwrap_or_else(ServiceLog::none);
            if event == WTS_SESSION_LOGOFF
                && let Some(s) = SERVICE.get().cloned()
            {
                let log = log();
                // The handler must return at once: the sessions are looked at on a thread of their own.
                let _ = std::thread::Builder::new()
                    .name("winvpn-logoff".into())
                    .spawn(move || session::after_logoff(&s, &log));
            } else if event == WTS_SESSION_LOGON
                && !data.is_null()
                && let Some(s) = SERVICE.get().cloned().filter(|s| s.prelogon_waiting())
            {
                // SAFETY: for SERVICE_CONTROL_SESSIONCHANGE the SCM passes a WTSSESSION_NOTIFICATION, valid for
                // the duration of the call; only its session id is copied.
                let session = unsafe { (*data.cast::<WTSSESSION_NOTIFICATION>()).dwSessionId };
                let log = log();
                let _ = std::thread::Builder::new()
                    .name("winvpn-logon".into())
                    .spawn(move || session::after_logon(&s, session, &log));
            }
            NO_ERROR
        }
```

Rename the handler's `_data` parameter to `data` and import `windows_sys::Win32::System::RemoteDesktop::WTSSESSION_NOTIFICATION`.

6. `session.rs`: move the per-session token read out of `user_sids` into

```rust
/// The user of session `id` as a SID string; `None` when the session has no user (yet) or is gone.
pub(crate) fn user_of(id: u32) -> io::Result<Option<String>> {
    let mut token: HANDLE = std::ptr::null_mut();
    // SAFETY: a session id; `token` is a valid out pointer.
    if unsafe { WTSQueryUserToken(id, &mut token) } == 0 {
        let e = io::Error::last_os_error();
        let gone = [ERROR_NO_TOKEN, ERROR_CTX_WINSTATION_NOT_FOUND, ERROR_FILE_NOT_FOUND];
        if e.raw_os_error().is_some_and(|c| gone.iter().any(|&g| g as i32 == c)) {
            return Ok(None);
        }
        return Err(e);
    }
    if token.is_null() {
        return Err(io::Error::new(io::ErrorKind::InvalidData, "no token"));
    }
    // SAFETY: a primary token handle the call just returned; nobody else owns it; closed on drop.
    let token = unsafe { OwnedHandle::from_raw_handle(token) };
    Ok(Some(Sid::of_token(token.as_handle())?.to_string()))
}
```

and let `user_sids`' loop call it (`if let Some(sid) = user_of(id)? { users.insert(sid); }`). Then:

```rust
/// The pauses before each look at the new session's user: the token can lag behind the logon event.
const LOGON_PAUSES: [Duration; 3] = [Duration::ZERO, Duration::from_secs(2), Duration::from_secs(5)];

/// A user signed in on `session` while a sign-in screen connection runs: it becomes theirs (plan R13).
pub fn after_logon<H: Host>(service: &Service<H>, session: u32, log: &ServiceLog) {
    for pause in LOGON_PAUSES {
        std::thread::sleep(pause);
        if let Ok(Some(sid)) = user_of(session) {
            if service.hand_over_prelogon(session, &sid) {
                log.line("pre-logon connection handed over to the signed-in user");
            }
            return;
        }
    }
    log.line("pre-logon: the signed-in user cannot be read; the connection stays with the sign-in screen");
}
```

7. `server.rs`: build the caller where the peer is known:

```rust
                        Ok(peer) => {
                            let caller = Caller { sid: peer.sid.to_string(), session: session_of(peer.pid) };
                            handle(stream, caller, &service, &in_flight, &*thread_log)
                        }
```

`handle` takes `caller: Caller` instead of `sid: String` (its `Slot::take(in_flight, &caller.sid)`, `service.handle(&caller, &req)`), and:

```rust
/// The Windows session of process `pid` (`None`: it cannot be read, or the process is gone).
fn session_of(pid: u32) -> Option<u32> {
    let mut session = 0u32;
    // SAFETY: a plain out parameter.
    (unsafe { ProcessIdToSessionId(pid, &mut session) } != 0).then_some(session)
}
```

with `use windows_sys::Win32::System::RemoteDesktop::ProcessIdToSessionId;`.

8. `console.rs`: a new option `"--prelogon-dir" if prelogon_dir.is_none() => prelogon_dir = Some(PathBuf::from(it.next()?)).filter(|p| p.is_absolute())` (refused when relative, like `--wireguard-updates`), the usage text gains `[--prelogon-dir <absolute dir>]`, and the host gets `o.prelogon_dir.map(|d| Box::new(prelogon_dir::FolderSource::console(&d, me.clone())) as Box<dyn PrelogonSource>)` (import `super::prelogon_dir`).

- [ ] **Step 4: Run the tests**

```bash
cargo test -p macvpn-helper --test service_prelogon
scripts/check-windows.sh
scripts/win-remote.sh run 'cargo test -p macvpn-helper --lib prelogon_dir'
scripts/win-remote.sh run 'cargo test -p macvpn-helper --lib session'
```
Expected: all pass; `check-windows.sh` prints its OK line.

- [ ] **Step 5: Lint and commit**

```bash
cargo fmt && cargo clippy -p macvpn-helper --all-targets -- -D warnings
git add crates/helper/src/windows crates/helper/tests/service_prelogon.rs
git commit -m "helper: pre-logon folder, request sessions and the logon handover in the service host" -m "Co-Authored-By: Claude Opus 5.5 <noreply@anthropic.com>"
```

---

### Task 9: The pre-logon flow end to end over the console (VM, standard user)

**Files:**
- Create: `crates/helper/tests/prelogon_console.rs`

- [ ] **Step 1: Write the test** (it exercises Tasks 5–8 together; it fails until they are in)

```rust
//! The pre-logon requests end to end as a standard user: the debug console with `--fake-openvpn` and
//! `--prelogon-dir` (the console's own user is the pre-logon caller) runs the real OpenVPN engine over a folder
//! the test fills (plan Task 9; spec section 6).
#![cfg(all(windows, debug_assertions))]

use macvpn_core::service_proto::{self as proto, Response};
use macvpn_helper::windows::prelogon::file_id;
use macvpn_winsys::file::{self, Protection};
use macvpn_winsys::pipe::{self, ServerTrust};
use std::io::{BufRead, BufReader};
use std::path::PathBuf;
use std::process::{Child, Command, Stdio};
use std::time::{Duration, Instant};

const BASE: &str = "client\ndev tun\nproto udp\nremote vpn.example.com 1194\nnobind\nauth-user-pass\n";

struct Console {
    child: Child,
    pipe: String,
    data: PathBuf,
    base: PathBuf,
}

impl Console {
    fn start() -> Console {
        let id = uuid::Uuid::new_v4();
        let base = std::env::temp_dir().join(format!("winvpn-prelogon-e2e-{id}"));
        let dir = base.join("WinVPN-Managed").join("prelogon");
        for d in [&base, &base.join("WinVPN-Managed"), &dir] {
            file::create_dir(d, Some(Protection::Private)).unwrap();
        }
        std::fs::write(dir.join("Office.ovpn"), format!("# winvpn-fake: userpass\n{BASE}")).unwrap();
        std::fs::write(dir.join("Mfa.ovpn"), format!("# winvpn-fake: crv1\n{BASE}")).unwrap();
        std::fs::write(dir.join("Denied.ovpn"), format!("# winvpn-fake: authfail\n{BASE}")).unwrap();
        let pipe = format!(r"\\.\pipe\WinVPN-test-{id}");
        let data = std::env::temp_dir().join(format!("winvpn-prelogon-data-{id}"));
        let mut child = Command::new(env!("CARGO_BIN_EXE_mvpn"))
            .args(["console", "--pipe", &pipe, "--data", data.to_str().unwrap(), "--fake-openvpn"])
            .args(["--prelogon-dir", dir.to_str().unwrap()])
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .spawn()
            .unwrap();
        let mut first = String::new();
        BufReader::new(child.stdout.as_mut().unwrap()).read_line(&mut first).unwrap();
        assert_eq!(first.trim(), "ready");
        Console { child, pipe, data, base }
    }

    fn call(&self, args: &[&str], body: &[u8]) -> Response {
        let mut s = pipe::connect_with(&self.pipe, Duration::from_secs(5), ServerTrust::SameUser).unwrap();
        proto::write_request(&mut s, args, body).unwrap();
        proto::read_response(&mut s).unwrap()
    }

    fn status(&self) -> String {
        String::from_utf8(self.call(&["prelogon-status"], b"").stdout).unwrap()
    }

    fn wait_for(&self, want: &str) {
        let until = Instant::now() + Duration::from_secs(20);
        loop {
            let s = self.status();
            if s.starts_with(want) {
                return;
            }
            assert!(Instant::now() < until, "waiting for {want}, last {s}");
            std::thread::sleep(Duration::from_millis(100));
        }
    }
}

impl Drop for Console {
    fn drop(&mut self) {
        drop(self.child.stdin.take());
        let _ = self.child.wait();
        let _ = std::fs::remove_dir_all(&self.data);
        let _ = std::fs::remove_dir_all(&self.base);
    }
}

fn err(r: &Response) -> String {
    String::from_utf8_lossy(&r.stderr).trim().to_string()
}

#[test]
fn the_list_shows_the_folders_configs() {
    let c = Console::start();
    let r = c.call(&["prelogon-list"], b"");
    assert_eq!(r.code, 0, "{}", err(&r));
    let out = String::from_utf8(r.stdout).unwrap();
    for name in ["Denied", "Mfa", "Office"] {
        let id = file_id(&format!("{name}.ovpn"));
        assert!(out.contains(&format!("config {id} user,password {name}\n")), "{out}");
    }
}

#[test]
fn user_name_and_password_connect_and_down_disconnects() {
    let c = Console::start();
    let r = c.call(&["prelogon-up", &file_id("Office.ovpn")], b"username=alice\npassword=pw\n");
    assert_eq!(r.code, 0, "{}", err(&r));
    assert_eq!(c.status(), "connected\n");
    // The console user's own status does not show the sign-in screen's connection before a handover.
    assert_eq!(String::from_utf8(c.call(&["status"], b"").stdout).unwrap(), "[]\n");
    assert_eq!(c.call(&["prelogon-down"], b"").code, 0);
    assert_eq!(c.status(), "idle\n");
}

#[test]
fn a_server_challenge_is_answered_with_respond() {
    let c = Console::start();
    let (pipe, mfa) = (c.pipe.clone(), file_id("Mfa.ovpn"));
    let up = std::thread::spawn(move || {
        let mut s = pipe::connect_with(&pipe, Duration::from_secs(5), ServerTrust::SameUser).unwrap();
        proto::write_request(&mut s, &["prelogon-up", &mfa], b"username=alice\npassword=pw\n").unwrap();
        proto::read_response(&mut s).unwrap()
    });
    c.wait_for("needs-response 1 Enter the code");
    assert_eq!(c.call(&["prelogon-respond"], b"response=123456\n").code, 0);
    let r = up.join().unwrap();
    assert_eq!(r.code, 0, "{}", err(&r));
    assert_eq!(c.status(), "connected\n");
}

#[test]
fn an_authentication_failure_is_reported() {
    let c = Console::start();
    let r = c.call(&["prelogon-up", &file_id("Denied.ovpn")], b"username=alice\npassword=wrong\n");
    assert_eq!(r.code, 1);
    assert!(c.status().starts_with("failed "));
    assert_eq!(c.call(&["prelogon-down"], b"").code, 0);
    assert_eq!(c.status(), "idle\n");
}
```

(Verify against the code before running: the fake `crv1` scenario's challenge is `CRV1:R,E:…:Enter the code` (`E`: echo on), which the bridge reports as `echo: true`; if the bridge reports it as `false`, change the expected `needs-response 1` to `0`. The `userpass` scenario accepts any user name and password; read `fake_openvpn.rs` around its `"userpass"` arm.)

- [ ] **Step 2: Run it on the VM**

```bash
scripts/win-remote.sh run 'cargo build -p macvpn-helper --bin mvpn'
scripts/win-remote.sh run 'cargo test -p macvpn-helper --test prelogon_console'
```
Expected: 4 passed. If it fails, fix the service code of Tasks 6–8 (not the test's expectations, unless a note above says so) and commit the fix with the test.

- [ ] **Step 3: Commit**

```bash
cargo fmt && cargo clippy -p macvpn-helper --all-targets -- -D warnings && scripts/check-windows.sh
git add crates/helper/tests/prelogon_console.rs
git commit -m "helper: pre-logon end-to-end test over the console" -m "Co-Authored-By: Claude Opus 5.5 <noreply@anthropic.com>"
```

---

### Task 10: The `plap` crate, its texts, and the build lists

**Files:**
- Create: `crates/plap/Cargo.toml`, `crates/plap/src/lib.rs`, `crates/plap/src/texts.rs`
- Modify: root `Cargo.toml` (`members` gains `"crates/plap"`)
- Modify: `crates/app-core/tests/cfg_rule.rs` (`CFG_ALLOWED`, `UNSAFE_ALLOWED`, and the test that pins both lists)
- Modify: `scripts/check-windows.sh`, `scripts/win-remote.sh`, `scripts/test-win-remote.sh` (its expected package list, if it pins one), `.github/workflows/ci.yml` (the windows job's `-p` list)
- Modify: `crates/core/l10n/strings.json`
- Test: `crates/plap/tests/texts.rs`

- [ ] **Step 1: Write the failing tests**

`crates/plap/tests/texts.rs`:

```rust
//! The DLL's texts are the shared l10n table's (plan R9).
#![allow(non_snake_case)]

use WinVPNPLAP::texts::{Lang, TABLE, Text, text};

#[test]
fn every_text_is_an_entry_of_the_shared_table_with_the_same_hungarian() {
    let json: serde_json::Value = serde_json::from_str(include_str!("../../core/l10n/strings.json")).unwrap();
    for (t, en, hu) in TABLE {
        let entry = &json["strings"][*en];
        assert!(entry.is_object(), "{en:?} is not in strings.json");
        assert_eq!(entry["hu"], *hu, "{en:?}");
        if let Some(only) = entry.get("only") {
            assert!(only.as_array().unwrap().iter().any(|o| o == "windows"), "{en:?} is not shown on Windows");
        }
        assert!(entry.get("variants").and_then(|v| v.get("windows")).is_none(), "{en:?} has a Windows variant");
        assert_eq!((text(*t, Lang::En), text(*t, Lang::Hu)), (*en, *hu));
    }
}

#[test]
fn every_text_has_exactly_one_row() {
    for t in Text::ALL {
        assert_eq!(TABLE.iter().filter(|r| r.0 == t).count(), 1, "{t:?}");
    }
}

#[test]
fn hungarian_follows_the_primary_language() {
    assert_eq!(Lang::from_langid(0x040e), Lang::Hu);
    assert_eq!(Lang::from_langid(0x0409), Lang::En);
    assert_eq!(Lang::from_langid(0x0407), Lang::En);
    assert_eq!(Lang::from_langid(0), Lang::En);
}
```

In `crates/app-core/tests/cfg_rule.rs`, extend `the_allow_lists_are_exactly_the_platform_places`' expected arrays with `"crates/plap/"` (after `"crates/unixsys/"` in `CFG_ALLOWED`'s list and after `"crates/helper/"` in `UNSAFE_ALLOWED`'s).

- [ ] **Step 2: Run them to see them fail**

Run: `cargo test -p macvpn-app-core --test cfg_rule the_allow_lists`
Expected: FAIL, the arrays differ.
Run: `cargo test -p macvpn-plap --test texts`
Expected: error, `package ID specification macvpn-plap did not match any packages`.

- [ ] **Step 3: Implement**

`crates/plap/Cargo.toml`:

```toml
# WinVPN's pre-logon access provider (PLAP): the credential provider DLL LogonUI loads on the Windows sign-in
# screen (spec docs/superpowers/specs/2026-12-09-win-prelogon-design.md, 3.1). A thin client of the WinVPN
# Service: it never reads a config. Keep its dependencies minimal: it runs inside LogonUI.exe.
[package]
name = "macvpn-plap"
version.workspace = true
edition.workspace = true
license.workspace = true
publish.workspace = true
rust-version.workspace = true

[lib]
name = "WinVPNPLAP"
crate-type = ["cdylib", "rlib"]

[lints]
workspace = true

[dependencies]
zeroize = "1.9.1"

# The workspace's pin (MIT OR Apache-2.0, Microsoft's windows-rs; already in Cargo.lock through Tauri). Only
# Windows builds the COM side; other OSes build the pure modules and their tests.
[target.'cfg(windows)'.dependencies]
macvpn-winsys = { path = "../winsys" }
windows-core = "=0.62.2"
windows = { version = "=0.62.2", features = [
  "Win32_Foundation",
  "Win32_Globalization",
  "Win32_Graphics_Gdi",
  "Win32_System_Com",
  "Win32_UI_Shell",
] }

[dev-dependencies]
macvpn-core = { path = "../core" }
macvpn-helper = { path = "../helper" }
serde_json = "1.0.154"
uuid = { version = "1.26.1", features = ["v4"] }
```

(The root `[workspace.package]` has `version`, `edition`, `license`, `publish` and `rust-version`; `Cargo.lock` already holds `windows` and `windows-core` 0.62.2, so the lock gains only the new package.)

`crates/plap/src/lib.rs`:

```rust
//! WinVPN's pre-logon access provider (spec `2026-12-09-win-prelogon-design.md`, 3.1): LogonUI loads this DLL as
//! SYSTEM on the Windows sign-in screen ("Network sign-in"); it shows one tile per pre-logon config and drives the
//! WinVPN Service's `prelogon-*` requests. The pure parts ([`texts`], [`wire`], [`tile`]) build and are tested on
//! every OS; the pipe client and the COM server are Windows only.
//!
//! The DLL must never stop anyone from signing in: every COM entry point catches panics, only `Connect` waits
//! (with timeouts, on worker threads), and every failure becomes a text on the tile.
#![allow(non_snake_case)]

pub mod texts;
```

(`wire` and `tile` are added by Tasks 11 and 12; `client` and `com` by Task 13.)

`crates/plap/src/texts.rs`:

```rust
//! The DLL's texts in English and Hungarian (plan R9). Each English text is also a key of the shared table
//! `crates/core/l10n/strings.json` with the same Hungarian text (`tests/texts.rs` checks it); the DLL keeps its
//! own copy so LogonUI does not load the core library. Texts the service sends come already translated.

/// The sign-in screen's language.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Lang {
    En,
    Hu,
}

impl Lang {
    /// Hungarian when the primary language of the Windows display language (`GetUserDefaultUILanguage`) is
    /// Hungarian (`LANG_HUNGARIAN`, 0x0e); English otherwise.
    pub fn from_langid(langid: u16) -> Lang {
        if langid & 0x3ff == 0x0e { Lang::Hu } else { Lang::En }
    }

    /// The `--lang` value the service gets.
    pub fn arg(self) -> &'static str {
        match self {
            Lang::En => "en",
            Lang::Hu => "hu",
        }
    }
}

/// One text of the tiles.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Text {
    /// The info tile's title (no configs to show, or a problem).
    Title,
    Username,
    Password,
    KeyPassword,
    Code,
    Connect,
    PressToDisconnect,
    Connecting,
    Connected,
    Disconnected,
    Loading,
    ServiceUnavailable,
    AlreadyRunning,
    TimedOut,
    Cancelled,
    ServerAsksForCode,
}

impl Text {
    /// Every text (the table test checks each has one row).
    pub const ALL: [Text; 16] = [
        Text::Title,
        Text::Username,
        Text::Password,
        Text::KeyPassword,
        Text::Code,
        Text::Connect,
        Text::PressToDisconnect,
        Text::Connecting,
        Text::Connected,
        Text::Disconnected,
        Text::Loading,
        Text::ServiceUnavailable,
        Text::AlreadyRunning,
        Text::TimedOut,
        Text::Cancelled,
        Text::ServerAsksForCode,
    ];
}

/// (text, English, Hungarian).
pub const TABLE: [(Text, &str, &str); 16] = [
    (Text::Title, "WinVPN pre-logon VPN", "WinVPN bejelentkezés előtti VPN"),
    (Text::Username, "Username", "Felhasználónév"),
    (Text::Password, "Password", "Jelszó"),
    (Text::KeyPassword, "Private key password", "Privát kulcs jelszava"),
    (Text::Code, "One-time code", "Egyszer használatos kód"),
    (Text::Connect, "Connect", "Csatlakozás"),
    (Text::PressToDisconnect, "Press the arrow to disconnect it.", "A nyílra kattintva bonthatod."),
    (Text::Connecting, "Connecting…", "Csatlakozás…"),
    (Text::Connected, "Connected. You can sign in to Windows now.", "Csatlakozva. Most már bejelentkezhetsz a Windowsba."),
    (Text::Disconnected, "The pre-logon connection was disconnected", "A bejelentkezés előtti kapcsolat bontva"),
    (Text::Loading, "Loading the pre-logon connections…", "A bejelentkezés előtti kapcsolatok betöltése…"),
    (Text::ServiceUnavailable, "The WinVPN Service is not available", "A WinVPN szolgáltatás nem érhető el"),
    (Text::AlreadyRunning, "A pre-logon connection is already running", "Már fut egy bejelentkezés előtti kapcsolat"),
    (Text::TimedOut, "The connection attempt timed out", "A csatlakozási kísérlet túllépte az időkorlátot"),
    (Text::Cancelled, "Cancelled", "Megszakítva"),
    (Text::ServerAsksForCode, "The server asks for a code.", "A szerver kódot kér."),
];

/// `t` in `lang`.
pub fn text(t: Text, lang: Lang) -> &'static str {
    let row = TABLE.iter().find(|r| r.0 == t).map_or(("", ""), |r| (r.1, r.2));
    match lang {
        Lang::En => row.0,
        Lang::Hu => row.1,
    }
}
```

Add to `strings.json` (`"scope": "platform", "only": ["windows"]`) the rows that are new: `WinVPN pre-logon VPN`, `Press the arrow to disconnect it.`, `Connected. You can sign in to Windows now.`, `The pre-logon connection was disconnected`, `Loading the pre-logon connections…`, `The WinVPN Service is not available`, `The connection attempt timed out` (Hungarian as in the table). The others exist (`A pre-logon connection is already running` since Task 6).

Build lists:
- root `Cargo.toml` `members`: add `"crates/plap"` after `"crates/helper"`.
- `cfg_rule.rs`: `"crates/plap/"` in both lists (same places as the test).
- `scripts/check-windows.sh`: `PACKAGES` gains `-p macvpn-plap`; its header comment and final OK line name it.
- `scripts/win-remote.sh`: the package loop gains `macvpn-plap:crates/plap`; update `scripts/test-win-remote.sh` if it asserts the printed package list (`grep -n "macvpn-winsys" scripts/test-win-remote.sh`).
- `.github/workflows/ci.yml`: the windows job's test command gains `-p macvpn-plap` (`grep -n "macvpn-control-client -p macvpn-app" .github/workflows/ci.yml`).

- [ ] **Step 4: Run the tests**

```bash
cargo test -p macvpn-plap --test texts
cargo test -p macvpn-app-core --test cfg_rule
scripts/check-l10n.sh
scripts/check-windows.sh
bash scripts/test-win-remote.sh
```
Expected: all pass; `check-windows.sh` prints its OK line naming `macvpn-plap`.

- [ ] **Step 5: Lint and commit**

```bash
cargo fmt && cargo clippy -p macvpn-plap --all-targets -- -D warnings
git add Cargo.toml Cargo.lock crates/plap crates/app-core/tests/cfg_rule.rs scripts/check-windows.sh scripts/win-remote.sh scripts/test-win-remote.sh .github/workflows/ci.yml crates/core/l10n/strings.json
git commit -m "plap: crate skeleton and the sign-in screen texts" -m "Co-Authored-By: Claude Opus 5.5 <noreply@anthropic.com>"
```

---

### Task 11: The DLL's wire format, checked against the service's

**Files:**
- Create: `crates/plap/src/wire.rs`
- Modify: `crates/plap/src/lib.rs` (`pub mod wire;`)
- Test: `crates/plap/tests/wire.rs`

- [ ] **Step 1: Write the failing test**

```rust
//! The DLL's request and answer handling against the real protocol code (core `service_proto`) and the service's
//! pre-logon lines (helper `windows::prelogon`), so the two can never drift apart.
#![allow(non_snake_case)]

use WinVPNPLAP::wire::{self, Answer, FieldKind, Listing, Status};
use macvpn_core::managed::files::ManagedFile;
use macvpn_core::managed::scan::{FolderState, ManagedScan};
use macvpn_core::managed::scope::Scope;
use macvpn_core::service_proto::{self as proto, Response};
use macvpn_helper::windows::prelogon::{self, Phase, file_id};
use std::path::PathBuf;
use zeroize::Zeroizing;

#[test]
fn requests_are_what_the_service_reads() {
    let bytes = wire::encode_request(&["prelogon-up", "0123456789abcdef", "--lang", "hu"], b"username=a\npassword=b\n");
    let req = proto::read_request(&mut &bytes[..]).unwrap();
    assert_eq!(req.args, ["prelogon-up", "0123456789abcdef", "--lang", "hu"]);
    assert_eq!(&req.body[..], b"username=a\npassword=b\n");
}

#[test]
fn answers_are_what_the_service_writes() {
    let mut out = Vec::new();
    proto::write_response(&mut out, &Response { code: 1, stdout: b"x\n".to_vec(), stderr: "Hibás jelszó\n".as_bytes().to_vec() })
        .unwrap();
    assert_eq!(
        wire::parse_response(&out),
        Some(Answer { code: 1, stdout: "x\n".into(), stderr: "Hibás jelszó\n".into() })
    );
    assert_eq!(wire::parse_response(&out[..out.len() - 1]), None);
}

#[test]
fn the_list_parses_what_the_service_renders() {
    let base = "client\nremote vpn.example.com 1194\nauth-user-pass\n";
    let files = vec![
        ManagedFile { scope: Scope::Common, name: "Mfa.ovpn".into(), folder: PathBuf::from("/x"), content: Zeroizing::new(format!("{base}static-challenge \"Code please\" 1\n")) },
        ManagedFile { scope: Scope::Common, name: "Office.ovpn".into(), folder: PathBuf::from("/x"), content: Zeroizing::new(base.to_string()) },
    ];
    let scan = ManagedScan { state: FolderState::Present, files, problems: Vec::new(), kept_items: Vec::new() };
    let list = prelogon::prepare(scan, &|_| false);
    let office = file_id("Office.ovpn");
    let text = prelogon::render_list(&list, Some((&office, &Phase::Connected)));
    let parsed: Listing = wire::parse_list(&text).unwrap();
    assert_eq!(parsed.problem, None);
    assert_eq!(parsed.active, Some((office.clone(), "connected".to_string())));
    assert_eq!(parsed.configs.len(), 2);
    assert_eq!(parsed.configs[0].name, "Mfa");
    assert_eq!(parsed.configs[0].fields, [FieldKind::User, FieldKind::Password, FieldKind::Code]);
    assert_eq!(parsed.configs[0].challenge, Some((true, "Code please".to_string())));
    assert_eq!(parsed.configs[1].file_id, office);
    assert_eq!(parsed.configs[1].challenge, None);
}

#[test]
fn a_problem_or_garbage_in_the_list() {
    assert_eq!(wire::parse_list("prelogon 1\nproblem Unsafe folder\n").unwrap().problem.as_deref(), Some("Unsafe folder"));
    assert!(wire::parse_list("prelogon 2\n").is_none());
    assert!(wire::parse_list("prelogon 1\nconfig nothex user x\n").is_none());
    assert!(wire::parse_list("prelogon 1\nconfig 0123456789abcdef user,telepathy X\n").is_none());
    // A name with spaces is the rest of the line.
    let l = wire::parse_list("prelogon 1\nconfig 0123456789abcdef - Head Office\n").unwrap();
    assert_eq!((l.configs[0].name.as_str(), l.configs[0].fields.len()), ("Head Office", 0));
}

#[test]
fn every_phase_parses() {
    for (phase, want) in [
        (Phase::Idle, Status::Idle),
        (Phase::Connecting, Status::Connecting),
        (Phase::Connected, Status::Connected),
        (Phase::NeedsResponse { echo: true, text: "Enter the code".into() }, Status::NeedsResponse { echo: true, text: "Enter the code".into() }),
        (Phase::Failed("AUTH_FAILED".into()), Status::Failed("AUTH_FAILED".into())),
    ] {
        assert_eq!(wire::parse_status(&phase.line()), Some(want));
    }
    assert_eq!(wire::parse_status("maybe\n"), None);
}

#[test]
fn the_up_body_is_what_the_service_parses() {
    let body = wire::up_body(&[(FieldKind::User, "alice"), (FieldKind::Password, "p w"), (FieldKind::Code, "123456")]);
    let s = prelogon::UpSecrets::parse(&body).unwrap();
    assert_eq!((&s.user[..], &s.pass[..], &s.otp[..]), (&b"alice"[..], &b"p w"[..], &b"123456"[..]));
    assert_eq!(prelogon::parse_respond(&wire::respond_body("654321")).as_deref().map(String::as_str), Some("654321"));
}

#[test]
fn values_with_line_breaks_never_inject_a_line() {
    let body = wire::up_body(&[(FieldKind::User, "alice\npassword=x")]);
    assert_eq!(&body[..], b"username=alicepassword=x\n");
}
```

- [ ] **Step 2: Run it to see it fail**

Run: `cargo test -p macvpn-plap --test wire`
Expected: compile error, `could not find wire in WinVPNPLAP`.

- [ ] **Step 3: Implement**

`crates/plap/src/wire.rs`:

```rust
//! The WinVPN Service's wire format as the DLL needs it (core `service_proto`, hand-written here so LogonUI does
//! not load the core library; `tests/wire.rs` checks both against each other) and the `prelogon-*` answers' lines
//! (plan R1).
//!
//! ```text
//! request:  winvpn 1\n args <n>\n <arg>\n × n  body <len>\n <len bytes>
//! response: winvpn 1\n exit <code>\n stdout <len>\n <bytes> stderr <len>\n <bytes>
//! ```

use zeroize::Zeroizing;

/// The service's pipe.
pub const PIPE_NAME: &str = r"\\.\pipe\WinVPN";
/// The longest answer the DLL reads (the list of a full folder fits many times).
pub const ANSWER_MAX: usize = 256 * 1024;

/// A request's bytes (zeroed on drop: the body can hold secrets).
pub fn encode_request(args: &[&str], body: &[u8]) -> Zeroizing<Vec<u8>> {
    let mut out = Zeroizing::new(Vec::with_capacity(64 + body.len()));
    out.extend_from_slice(b"winvpn 1\n");
    out.extend_from_slice(format!("args {}\n", args.len()).as_bytes());
    for a in args {
        out.extend_from_slice(a.as_bytes());
        out.push(b'\n');
    }
    out.extend_from_slice(format!("body {}\n", body.len()).as_bytes());
    out.extend_from_slice(body);
    out
}

/// A parsed answer.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Answer {
    pub code: i32,
    pub stdout: String,
    pub stderr: String,
}

/// A complete answer; `None` while incomplete or when malformed.
pub fn parse_response(buf: &[u8]) -> Option<Answer> {
    let rest = buf.strip_prefix(b"winvpn 1\n")?;
    let (code, rest) = number_line(rest, "exit")?;
    let (stdout, rest) = part(rest, "stdout")?;
    let (stderr, rest) = part(rest, "stderr")?;
    if !rest.is_empty() {
        return None;
    }
    Some(Answer { code: i32::try_from(code).ok()?, stdout, stderr })
}

fn number_line<'a>(buf: &'a [u8], word: &str) -> Option<(i64, &'a [u8])> {
    let end = buf.iter().position(|&b| b == b'\n')?;
    let line = std::str::from_utf8(&buf[..end]).ok()?;
    let value = line.strip_prefix(word)?.strip_prefix(' ')?.parse().ok()?;
    Some((value, &buf[end + 1..]))
}

fn part<'a>(buf: &'a [u8], word: &str) -> Option<(String, &'a [u8])> {
    let (len, rest) = number_line(buf, word)?;
    let len = usize::try_from(len).ok()?;
    let bytes = rest.get(..len)?;
    Some((String::from_utf8_lossy(bytes).into_owned(), &rest[len..]))
}

/// A field of a tile.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum FieldKind {
    User,
    Password,
    KeyPass,
    Code,
}

impl FieldKind {
    fn parse(word: &str) -> Option<FieldKind> {
        match word {
            "user" => Some(FieldKind::User),
            "password" => Some(FieldKind::Password),
            "keypass" => Some(FieldKind::KeyPass),
            "code" => Some(FieldKind::Code),
            _ => None,
        }
    }

    /// The up body's key.
    fn key(self) -> &'static str {
        match self {
            FieldKind::User => "username=",
            FieldKind::Password => "password=",
            FieldKind::KeyPass => "keypass=",
            FieldKind::Code => "otp=",
        }
    }
}

/// One config of `prelogon-list`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ListedConfig {
    pub file_id: String,
    pub name: String,
    pub fields: Vec<FieldKind>,
    /// A static challenge: (echo, text).
    pub challenge: Option<(bool, String)>,
}

/// `prelogon-list`'s answer.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct Listing {
    pub problem: Option<String>,
    /// The running connection's file id and phase word.
    pub active: Option<(String, String)>,
    pub configs: Vec<ListedConfig>,
}

fn is_file_id(s: &str) -> bool {
    s.len() == 16 && s.bytes().all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
}

/// Parses `prelogon-list`'s stdout; `None` for another format version or a malformed line.
pub fn parse_list(stdout: &str) -> Option<Listing> {
    let mut lines = stdout.lines();
    if lines.next()? != "prelogon 1" {
        return None;
    }
    let mut out = Listing::default();
    for line in lines {
        let (word, rest) = line.split_once(' ')?;
        match word {
            "problem" => out.problem = Some(rest.to_string()),
            "active" => {
                let (id, phase) = rest.split_once(' ')?;
                if !is_file_id(id) {
                    return None;
                }
                out.active = Some((id.to_string(), phase.to_string()));
            }
            "config" => {
                let mut parts = rest.splitn(3, ' ');
                let (id, fields, name) = (parts.next()?, parts.next()?, parts.next()?);
                if !is_file_id(id) || name.is_empty() {
                    return None;
                }
                let fields = if fields == "-" {
                    Vec::new()
                } else {
                    fields.split(',').map(FieldKind::parse).collect::<Option<Vec<_>>>()?
                };
                out.configs.push(ListedConfig { file_id: id.to_string(), name: name.to_string(), fields, challenge: None });
            }
            "challenge" => {
                let mut parts = rest.splitn(3, ' ');
                let (id, echo, text) = (parts.next()?, parts.next()?, parts.next().unwrap_or(""));
                let echo = match echo {
                    "0" => false,
                    "1" => true,
                    _ => return None,
                };
                let config = out.configs.iter_mut().find(|c| c.file_id == id)?;
                config.challenge = Some((echo, text.to_string()));
            }
            _ => return None,
        }
    }
    Some(out)
}

/// `prelogon-status`'s answer.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Status {
    Idle,
    Connecting,
    Connected,
    NeedsResponse { echo: bool, text: String },
    Failed(String),
}

/// Parses `prelogon-status`'s stdout.
pub fn parse_status(stdout: &str) -> Option<Status> {
    let line = stdout.strip_suffix('\n').unwrap_or(stdout);
    match line {
        "idle" => return Some(Status::Idle),
        "connecting" => return Some(Status::Connecting),
        "connected" => return Some(Status::Connected),
        _ => {}
    }
    if let Some(rest) = line.strip_prefix("needs-response ") {
        let (echo, text) = rest.split_once(' ').unwrap_or((rest, ""));
        return match echo {
            "0" => Some(Status::NeedsResponse { echo: false, text: text.to_string() }),
            "1" => Some(Status::NeedsResponse { echo: true, text: text.to_string() }),
            _ => None,
        };
    }
    line.strip_prefix("failed ").map(|t| Status::Failed(t.to_string()))
}

/// The `prelogon-up` body: one line per field, line breaks and NULs removed from the values.
pub fn up_body(values: &[(FieldKind, &str)]) -> Zeroizing<Vec<u8>> {
    let mut out = Zeroizing::new(Vec::new());
    for (field, value) in values {
        out.extend_from_slice(field.key().as_bytes());
        out.extend(value.bytes().filter(|b| !matches!(b, b'\n' | b'\r' | 0)));
        out.push(b'\n');
    }
    out
}

/// The `prelogon-respond` body.
pub fn respond_body(code: &str) -> Zeroizing<Vec<u8>> {
    let mut out = Zeroizing::new(b"response=".to_vec());
    out.extend(code.bytes().filter(|b| !matches!(b, b'\n' | b'\r' | 0)));
    out.push(b'\n');
    out
}
```

- [ ] **Step 4: Run the tests**

Run: `cargo test -p macvpn-plap --test wire`
Expected: 7 passed.

- [ ] **Step 5: Lint and commit**

```bash
cargo fmt && cargo clippy -p macvpn-plap --all-targets -- -D warnings && scripts/check-windows.sh
git add crates/plap
git commit -m "plap: the service wire format and the pre-logon answers" -m "Co-Authored-By: Claude Opus 5.5 <noreply@anthropic.com>"
```

---

### Task 12: The tile model and the connect loop (pure)

What a tile shows and what `Connect` does next, without COM or pipes: the COM side (Task 13) only asks this module and carries out its answer.

**Files:**
- Create: `crates/plap/src/tile.rs`
- Modify: `crates/plap/src/lib.rs` (`pub mod tile;`)
- Test: `crates/plap/tests/tile.rs`

- [ ] **Step 1: Write the failing test**

```rust
//! The tiles' fields and the connect loop's decisions (plan R8, R12, R18, R21).
#![allow(non_snake_case)]

use WinVPNPLAP::texts::{Lang, Text};
use WinVPNPLAP::tile::{
    ATTEMPT_LIMIT, Decision, Entry, Field, Tile, TilePhase, decide, info_tile_needed,
};
use WinVPNPLAP::texts::text;
use WinVPNPLAP::wire::{FieldKind, ListedConfig, Listing, Status};
use std::time::Duration;

fn config(id: &str, fields: Vec<FieldKind>) -> ListedConfig {
    ListedConfig { file_id: id.into(), name: "Office".into(), fields, challenge: None }
}

const A: &str = "0123456789abcdef";
const B: &str = "fedcba9876543210";

#[test]
fn a_tile_shows_the_fields_its_config_needs() {
    let t = Tile::new(config(A, vec![FieldKind::User, FieldKind::Password]), None);
    assert!(t.shown(Field::Title) && t.shown(Field::Status) && t.shown(Field::Submit));
    assert!(t.shown(Field::User) && t.shown(Field::Password));
    assert!(!t.shown(Field::KeyPass) && !t.shown(Field::Code));
    assert_eq!(t.entry(), Entry::Up);
    assert_eq!(Field::Submit.label(), Some(Text::Connect));
}

#[test]
fn a_static_challenge_shows_its_text_above_the_code_field() {
    let mut c = config(A, vec![FieldKind::User, FieldKind::Password, FieldKind::Code]);
    c.challenge = Some((true, "Token code".into()));
    let t = Tile::new(c, None);
    assert!(t.shown(Field::Code));
    assert_eq!(t.status_text(Lang::En), "Token code");
}

#[test]
fn a_server_challenge_shows_only_the_code_field() {
    let mut t = Tile::new(config(A, vec![FieldKind::User, FieldKind::Password]), None);
    t.phase = TilePhase::NeedsCode { echo: false, text: "Enter the code".into() };
    assert!(t.shown(Field::Code));
    assert!(!t.shown(Field::User) && !t.shown(Field::Password));
    assert_eq!(t.entry(), Entry::Respond);
    assert_eq!(t.status_text(Lang::En), "Enter the code");
}

#[test]
fn the_running_config_offers_disconnect_and_another_config_says_one_runs() {
    let active = (A.to_string(), "connected".to_string());
    let mine = Tile::new(config(A, vec![FieldKind::User]), Some(&active));
    assert_eq!(mine.phase, TilePhase::Connected);
    assert_eq!(mine.entry(), Entry::Down);
    assert!(!mine.shown(Field::User));
    assert_eq!(
        mine.status_text(Lang::En),
        "Connected. You can sign in to Windows now. Press the arrow to disconnect it."
    );
    let other = Tile::new(config(B, vec![FieldKind::User]), Some(&active));
    assert_eq!(other.phase, TilePhase::OtherRunning);
    assert_eq!(other.entry(), Entry::Down);
    assert_eq!(
        other.status_text(Lang::En),
        "A pre-logon connection is already running. Press the arrow to disconnect it."
    );
    // A failed leftover is not "running".
    let failed = (A.to_string(), "failed".to_string());
    assert_eq!(Tile::new(config(B, vec![]), Some(&failed)).phase, TilePhase::Ready);
}

#[test]
fn the_loop_waits_finishes_or_takes_down() {
    let s = Duration::from_secs(1);
    assert_eq!(decide(&Status::Connecting, s, false), Decision::Wait);
    assert_eq!(decide(&Status::Idle, s, false), Decision::Wait);
    assert_eq!(decide(&Status::Connected, s, false), Decision::Finish(TilePhase::Connected));
    assert_eq!(
        decide(&Status::NeedsResponse { echo: true, text: "Code".into() }, s, false),
        Decision::Finish(TilePhase::NeedsCode { echo: true, text: "Code".into() })
    );
    assert_eq!(decide(&Status::Failed("AUTH_FAILED".into()), s, false), Decision::TakeDown(TilePhase::Failed("AUTH_FAILED".into())));
    assert_eq!(decide(&Status::Connecting, s, true), Decision::TakeDown(TilePhase::Cancelled));
    assert_eq!(decide(&Status::Connecting, ATTEMPT_LIMIT, false), Decision::TakeDown(TilePhase::TimedOut));
    // Connected wins over a limit reached in the same poll.
    assert_eq!(decide(&Status::Connected, ATTEMPT_LIMIT, false), Decision::Finish(TilePhase::Connected));
}

#[test]
fn texts_of_the_outcomes() {
    let t = |phase| Tile { phase, ..Tile::new(config(A, vec![]), None) };
    assert_eq!(
        t(TilePhase::Connected).status_text(Lang::Hu),
        format!("{} {}", text(Text::Connected, Lang::Hu), text(Text::PressToDisconnect, Lang::Hu))
    );
    assert_eq!(t(TilePhase::TimedOut).status_text(Lang::En), "The connection attempt timed out");
    assert_eq!(t(TilePhase::Cancelled).status_text(Lang::En), "Cancelled");
    assert_eq!(t(TilePhase::Failed("Wrong password".into())).status_text(Lang::En), "Wrong password");
    assert_eq!(t(TilePhase::Disconnected).status_text(Lang::En), "The pre-logon connection was disconnected");
    assert!(t(TilePhase::Connected).finished());
    assert!(!t(TilePhase::Failed(String::new())).finished());
}

#[test]
fn an_info_tile_only_for_problems() {
    let empty = Listing::default();
    assert_eq!(info_tile_needed(Some(&empty)), None);
    let problem = Listing { problem: Some("Unsafe".into()), ..Listing::default() };
    assert_eq!(info_tile_needed(Some(&problem)), Some("Unsafe".to_string()));
    assert_eq!(info_tile_needed(None), Some(String::new()));
}
```

(`info_tile_needed(None)`: the service could not be asked; the COM side shows `Text::ServiceUnavailable`, so the pure function returns an empty reason for "use the default text".)

- [ ] **Step 2: Run it to see it fail**

Run: `cargo test -p macvpn-plap --test tile`
Expected: compile error, `could not find tile in WinVPNPLAP`.

- [ ] **Step 3: Implement**

`crates/plap/src/tile.rs`:

```rust
//! A tile's fields and the `Connect` loop's decisions (plan R8, R12, R18, R21). Pure: the COM side asks, then does
//! what the answer says (pipe calls, `QueryContinue`, `SetFieldString`).

use crate::texts::{Lang, Text, text};
use crate::wire::{FieldKind, ListedConfig, Listing, Status};
use std::time::Duration;

/// One attempt's `Connect` time before it is taken down (the wait for the user's code does not count).
pub const ATTEMPT_LIMIT: Duration = Duration::from_secs(60);
/// How often `Connect` asks for the status (the only polling of the design).
pub const POLL: Duration = Duration::from_millis(500);

/// The provider's fields, in descriptor order (the id is the index).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Field {
    Title,
    Status,
    User,
    Password,
    KeyPass,
    Code,
    Submit,
}

impl Field {
    pub const ALL: [Field; 7] =
        [Field::Title, Field::Status, Field::User, Field::Password, Field::KeyPass, Field::Code, Field::Submit];

    /// The field id LogonUI uses.
    pub fn id(self) -> u32 {
        self as u32
    }

    /// The field of `id`.
    pub fn from_id(id: u32) -> Option<Field> {
        Field::ALL.get(usize::try_from(id).ok()?).copied()
    }

    /// The label of an input field (`None`: no label of its own).
    pub fn label(self) -> Option<Text> {
        match self {
            Field::User => Some(Text::Username),
            Field::Password => Some(Text::Password),
            Field::KeyPass => Some(Text::KeyPassword),
            Field::Code => Some(Text::Code),
            // The arrow's tooltip; in the Connected and OtherRunning phases the status line says it disconnects.
            Field::Submit => Some(Text::Connect),
            Field::Title | Field::Status => None,
        }
    }
}

/// Where a tile is.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum TilePhase {
    /// Fields to fill in, Connect.
    Ready,
    /// This config's connection runs (from the list, or connected now): Disconnect.
    Connected,
    /// Another config's connection runs: Disconnect.
    OtherRunning,
    /// The server asks for a code; the next `Connect` sends it.
    NeedsCode { echo: bool, text: String },
    Failed(String),
    TimedOut,
    Cancelled,
    Disconnected,
}

/// What `Connect` does first.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Entry {
    Up,
    Respond,
    Down,
}

/// What `Connect` does after a status answer.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Decision {
    Wait,
    /// Return from `Connect` in this phase.
    Finish(TilePhase),
    /// Send `prelogon-down`, then return in this phase.
    TakeDown(TilePhase),
}

/// One config's tile.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Tile {
    pub config: ListedConfig,
    pub phase: TilePhase,
    /// `Connect` time spent in this attempt so far (paused while the user types a code).
    pub spent: Duration,
}

impl Tile {
    /// A tile for `config`; `active`: the list's running connection (file id, phase word).
    pub fn new(config: ListedConfig, active: Option<&(String, String)>) -> Tile {
        let phase = match active {
            Some((id, word)) if word != "failed" && word != "idle" => {
                if *id == config.file_id { TilePhase::Connected } else { TilePhase::OtherRunning }
            }
            _ => TilePhase::Ready,
        };
        Tile { config, phase, spent: Duration::ZERO }
    }

    fn needs(&self, kind: FieldKind) -> bool {
        self.config.fields.contains(&kind)
    }

    /// Whether the selected tile shows `field`.
    pub fn shown(&self, field: Field) -> bool {
        let entering = matches!(
            self.phase,
            TilePhase::Ready | TilePhase::Failed(_) | TilePhase::TimedOut | TilePhase::Cancelled | TilePhase::Disconnected
        );
        match field {
            Field::Title | Field::Status | Field::Submit => true,
            Field::User => entering && self.needs(FieldKind::User),
            Field::Password => entering && self.needs(FieldKind::Password),
            Field::KeyPass => entering && self.needs(FieldKind::KeyPass),
            Field::Code => match self.phase {
                TilePhase::NeedsCode { .. } => true,
                _ => entering && self.needs(FieldKind::Code),
            },
        }
    }

    /// What the next `Connect` does.
    pub fn entry(&self) -> Entry {
        match self.phase {
            TilePhase::Connected | TilePhase::OtherRunning => Entry::Down,
            TilePhase::NeedsCode { .. } => Entry::Respond,
            _ => Entry::Up,
        }
    }

    /// The status line above the submit button (it also carries the challenge's text: the code field's label is
    /// the provider's, the same for every tile).
    pub fn status_text(&self, lang: Lang) -> String {
        let press = text(Text::PressToDisconnect, lang);
        match &self.phase {
            TilePhase::Ready => self.config.challenge.as_ref().map(|(_, t)| t.clone()).unwrap_or_default(),
            TilePhase::Connected => format!("{} {press}", text(Text::Connected, lang)),
            TilePhase::OtherRunning => format!("{}. {press}", text(Text::AlreadyRunning, lang)),
            TilePhase::NeedsCode { text: t, .. } if !t.is_empty() => t.clone(),
            TilePhase::NeedsCode { .. } => text(Text::ServerAsksForCode, lang).to_string(),
            TilePhase::Failed(reason) => reason.clone(),
            TilePhase::TimedOut => text(Text::TimedOut, lang).to_string(),
            TilePhase::Cancelled => text(Text::Cancelled, lang).to_string(),
            TilePhase::Disconnected => text(Text::Disconnected, lang).to_string(),
        }
    }

    /// LogonUI may leave the tiles (`GetSerialization` answers "finished").
    pub fn finished(&self) -> bool {
        self.phase == TilePhase::Connected
    }
}

/// The loop's decision for one status answer, after `spent` of `Connect` time; `cancelled`: `QueryContinue` said
/// stop.
pub fn decide(status: &Status, spent: Duration, cancelled: bool) -> Decision {
    match status {
        Status::Connected => Decision::Finish(TilePhase::Connected),
        Status::NeedsResponse { echo, text } => Decision::Finish(TilePhase::NeedsCode { echo: *echo, text: text.clone() }),
        Status::Failed(reason) => Decision::TakeDown(TilePhase::Failed(reason.clone())),
        Status::Idle | Status::Connecting if cancelled => Decision::TakeDown(TilePhase::Cancelled),
        Status::Idle | Status::Connecting if spent >= ATTEMPT_LIMIT => Decision::TakeDown(TilePhase::TimedOut),
        Status::Idle | Status::Connecting => Decision::Wait,
    }
}

/// The info tile's reason (plan R21): `None` when the list has configs or nothing at all (no tile); `Some("")`
/// when the service could not be asked (the caller shows "The WinVPN Service is not available").
pub fn info_tile_needed(listing: Option<&Listing>) -> Option<String> {
    match listing {
        None => Some(String::new()),
        Some(l) => l.problem.clone(),
    }
}
```

(The `NeedsResponse` and `Failed` arms come before the cancel/timeout arms on purpose: an answer that already arrived wins.)

- [ ] **Step 4: Run the tests**

Run: `cargo test -p macvpn-plap --test tile`
Expected: 7 passed.

- [ ] **Step 5: Lint and commit**

```bash
cargo fmt && cargo clippy -p macvpn-plap --all-targets -- -D warnings && scripts/check-windows.sh
git add crates/plap
git commit -m "plap: tile fields and the connect loop decisions" -m "Co-Authored-By: Claude Opus 5.5 <noreply@anthropic.com>"
```

---

### Task 13: The pipe client and the COM provider (Windows), with an in-process COM host test

**Files:**
- Create: `crates/plap/src/client.rs`, `crates/plap/src/com.rs`
- Modify: `crates/plap/src/lib.rs`
- Test: `crates/plap/tests/com_host.rs` (Windows, debug builds; VM as the standard user)

- [ ] **Step 1: Write the failing test**

`crates/plap/tests/com_host.rs` drives the DLL the way LogonUI does (spec section 6: "a small COM test host … without admin rights"): `DllGetClassObject` in-process, `CPUS_PLAP`, the events, the fields, `Connect` and `GetSerialization`, against the console service of Task 9.

```rust
//! The provider in-process, as LogonUI drives it, over the debug console service (`--fake-openvpn`,
//! `--prelogon-dir`). Needs `mvpn.exe` next to the test binary's folder: run
//! `cargo build -p macvpn-helper --bin mvpn` first (the commands in the plan do).
#![cfg(all(windows, debug_assertions))]
#![allow(non_snake_case)]

use std::io::{BufRead, BufReader};
use std::path::PathBuf;
use std::process::{Child, Command, Stdio};
use std::sync::mpsc::{self, Sender};
use std::sync::{Arc, Mutex};
use std::time::Duration;
use WinVPNPLAP::com::{CLSID_PROVIDER, DllGetClassObject};
use WinVPNPLAP::tile::Field;
use macvpn_winsys::file::{self, Protection};
use windows::Win32::Foundation::*;
use windows::Win32::System::Com::*;
use windows::Win32::UI::Shell::*;
use windows::core::*;

const BASE: &str = "client\ndev tun\nproto udp\nremote vpn.example.com 1194\nnobind\nauth-user-pass\n";

struct Console {
    child: Child,
    pipe: String,
    dirs: [PathBuf; 2],
}

impl Console {
    fn start() -> Console {
        let id = uuid::Uuid::new_v4();
        let base = std::env::temp_dir().join(format!("winvpn-plap-host-{id}"));
        let dir = base.join("WinVPN-Managed").join("prelogon");
        for d in [&base, &base.join("WinVPN-Managed"), &dir] {
            file::create_dir(d, Some(Protection::Private)).unwrap();
        }
        std::fs::write(dir.join("Office.ovpn"), format!("# winvpn-fake: userpass\n{BASE}")).unwrap();
        std::fs::write(dir.join("Mfa.ovpn"), format!("# winvpn-fake: crv1\n{BASE}")).unwrap();
        std::fs::write(dir.join("Slow.ovpn"), format!("# winvpn-fake: hang\n{BASE}")).unwrap();
        let pipe = format!(r"\\.\pipe\WinVPN-test-{id}");
        let data = std::env::temp_dir().join(format!("winvpn-plap-data-{id}"));
        let mvpn = std::env::current_exe().unwrap().parent().unwrap().parent().unwrap().join("mvpn.exe");
        let mut child = Command::new(mvpn)
            .args(["console", "--pipe", &pipe, "--data", data.to_str().unwrap(), "--fake-openvpn"])
            .args(["--prelogon-dir", dir.to_str().unwrap()])
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .spawn()
            .unwrap();
        let mut first = String::new();
        BufReader::new(child.stdout.as_mut().unwrap()).read_line(&mut first).unwrap();
        assert_eq!(first.trim(), "ready");
        Console { child, pipe, dirs: [base, data] }
    }
}

impl Drop for Console {
    fn drop(&mut self) {
        drop(self.child.stdin.take());
        let _ = self.child.wait();
        for d in &self.dirs {
            let _ = std::fs::remove_dir_all(d);
        }
    }
}

#[implement(ICredentialProviderEvents)]
struct Events(Mutex<Sender<usize>>);

impl ICredentialProviderEvents_Impl for Events_Impl {
    fn CredentialsChanged(&self, context: usize) -> Result<()> {
        let _ = self.0.lock().unwrap().send(context);
        Ok(())
    }
}

/// Records the status line LogonUI would show.
#[implement(ICredentialProviderCredentialEvents)]
struct TileEvents(Arc<Mutex<Vec<String>>>);

impl ICredentialProviderCredentialEvents_Impl for TileEvents_Impl {
    fn SetFieldState(&self, _: Ref<ICredentialProviderCredential>, _: u32, _: CREDENTIAL_PROVIDER_FIELD_STATE) -> Result<()> {
        Ok(())
    }
    fn SetFieldInteractiveState(
        &self,
        _: Ref<ICredentialProviderCredential>,
        _: u32,
        _: CREDENTIAL_PROVIDER_FIELD_INTERACTIVE_STATE,
    ) -> Result<()> {
        Ok(())
    }
    fn SetFieldString(&self, _: Ref<ICredentialProviderCredential>, id: u32, text: &PCWSTR) -> Result<()> {
        if id == Field::Status.id() {
            // SAFETY: LogonUI's contract: a NUL-terminated string alive across the call.
            self.0.lock().unwrap().push(unsafe { text.to_string() }.unwrap_or_default());
        }
        Ok(())
    }
    fn SetFieldCheckbox(&self, _: Ref<ICredentialProviderCredential>, _: u32, _: BOOL, _: &PCWSTR) -> Result<()> {
        Ok(())
    }
    fn SetFieldBitmap(&self, _: Ref<ICredentialProviderCredential>, _: u32, _: HBITMAP) -> Result<()> {
        Ok(())
    }
    fn SetFieldComboBoxSelectedItem(&self, _: Ref<ICredentialProviderCredential>, _: u32, _: u32) -> Result<()> {
        Ok(())
    }
    fn DeleteFieldComboBoxItem(&self, _: Ref<ICredentialProviderCredential>, _: u32, _: u32) -> Result<()> {
        Ok(())
    }
    fn AppendFieldComboBoxItem(&self, _: Ref<ICredentialProviderCredential>, _: u32, _: &PCWSTR) -> Result<()> {
        Ok(())
    }
    fn SetFieldSubmitButton(&self, _: Ref<ICredentialProviderCredential>, _: u32, _: u32) -> Result<()> {
        Ok(())
    }
    fn OnCreatingWindow(&self) -> Result<HWND> {
        Ok(HWND::default())
    }
}

/// `QueryContinue` answers "go on" for `polls` calls, then "stop" (the user pressed Cancel).
#[implement(IQueryContinueWithStatus)]
struct Query(Mutex<u32>);

impl IQueryContinue_Impl for Query_Impl {
    fn QueryContinue(&self) -> Result<()> {
        let mut left = self.0.lock().unwrap();
        if *left == 0 {
            return Err(Error::from_hresult(S_FALSE));
        }
        *left -= 1;
        Ok(())
    }
}

impl IQueryContinueWithStatus_Impl for Query_Impl {
    fn SetStatusMessage(&self, _: &PCWSTR) -> Result<()> {
        Ok(())
    }
}

use windows::Win32::Graphics::Gdi::HBITMAP;

struct Host {
    provider: ICredentialProvider,
    _console: Console,
    _events: ICredentialProviderEvents,
}

fn host() -> Host {
    let console = Console::start();
    assert!(WinVPNPLAP::client::use_test_pipe(&console.pipe));
    // SAFETY: once per test thread, balanced by the process exit.
    unsafe { CoInitializeEx(None, COINIT_APARTMENTTHREADED) }.ok().unwrap();
    let mut factory: *mut std::ffi::c_void = std::ptr::null_mut();
    // SAFETY: valid pointers to a GUID, an IID and an out pointer.
    let hr = unsafe { DllGetClassObject(&CLSID_PROVIDER, &IClassFactory::IID, &mut factory) };
    assert_eq!(hr, S_OK);
    // SAFETY: DllGetClassObject returned an IClassFactory with one reference, now owned here.
    let factory = unsafe { IClassFactory::from_raw(factory) };
    // SAFETY: no aggregation; the IID matches the type.
    let provider: ICredentialProvider = unsafe { factory.CreateInstance(None) }.unwrap();
    let (tx, rx) = mpsc::channel();
    let events: ICredentialProviderEvents = Events(Mutex::new(tx)).into();
    // SAFETY: plain COM calls on this STA.
    unsafe {
        provider.SetUsageScenario(CPUS_PLAP, 0).unwrap();
        provider.Advise(&events, 42).unwrap();
    }
    assert_eq!(rx.recv_timeout(Duration::from_secs(10)), Ok(42), "the list never arrived");
    Host { provider, _console: console, _events: events }
}

fn tiles(p: &ICredentialProvider) -> u32 {
    let (mut count, mut default, mut auto) = (0u32, 0u32, BOOL(0));
    // SAFETY: valid out pointers.
    unsafe { p.GetCredentialCount(&mut count, &mut default, &mut auto) }.unwrap();
    assert_eq!((default, auto), (CREDENTIAL_PROVIDER_NO_DEFAULT, FALSE));
    count
}

fn tile(p: &ICredentialProvider, index: u32) -> (ICredentialProviderCredential, Arc<Mutex<Vec<String>>>) {
    // SAFETY: an index below the count.
    let c = unsafe { p.GetCredentialAt(index) }.unwrap();
    let seen = Arc::new(Mutex::new(Vec::new()));
    let events: ICredentialProviderCredentialEvents = TileEvents(seen.clone()).into();
    // SAFETY: plain COM call.
    unsafe { c.Advise(&events) }.unwrap();
    (c, seen)
}

fn title(c: &ICredentialProviderCredential) -> String {
    // SAFETY: the provider returns a CoTaskMem string, freed here.
    unsafe {
        let s = c.GetStringValue(Field::Title.id()).unwrap();
        let out = s.to_string().unwrap();
        CoTaskMemFree(Some(s.0.cast()));
        out
    }
}

fn set(c: &ICredentialProviderCredential, field: Field, value: &str) {
    // SAFETY: a NUL-terminated string alive across the call.
    unsafe { c.SetStringValue(field.id(), &PCWSTR(HSTRING::from(value).as_ptr())) }.unwrap();
}

fn connect(c: &ICredentialProviderCredential, polls: u32) {
    let connectable: IConnectableCredentialProviderCredential = c.cast().unwrap();
    let query: IQueryContinueWithStatus = Query(Mutex::new(polls)).into();
    // SAFETY: plain COM call; it blocks like LogonUI's.
    unsafe { connectable.Connect(&query) }.unwrap();
}

fn serialization(c: &ICredentialProviderCredential) -> (CREDENTIAL_PROVIDER_GET_SERIALIZATION_RESPONSE, String) {
    let mut response = CPGSR_NO_CREDENTIAL_NOT_FINISHED;
    let mut cs = CREDENTIAL_PROVIDER_CREDENTIAL_SERIALIZATION::default();
    let mut text = PWSTR::null();
    let mut icon = CPSI_NONE;
    // SAFETY: valid out pointers; the text is CoTaskMem, freed here.
    unsafe {
        c.GetSerialization(&mut response, &mut cs, &mut text, &mut icon).unwrap();
        let t = if text.is_null() { String::new() } else { text.to_string().unwrap() };
        if !text.is_null() {
            CoTaskMemFree(Some(text.0.cast()));
        }
        (response, t)
    }
}

#[test]
fn a_tile_per_config_then_connect_and_disconnect() {
    let h = host();
    assert_eq!(tiles(&h.provider), 3);
    let (office, _) = tile(&h.provider, 1);
    assert_eq!(title(&office), "Office");
    set(&office, Field::User, "alice");
    set(&office, Field::Password, "pw");
    connect(&office, u32::MAX);
    assert_eq!(serialization(&office).0, CPGSR_NO_CREDENTIAL_FINISHED);
    // Pressing the arrow again disconnects.
    connect(&office, u32::MAX);
    let (response, text) = serialization(&office);
    assert_eq!((response, text.as_str()), (CPGSR_NO_CREDENTIAL_NOT_FINISHED, "The pre-logon connection was disconnected"));
}

#[test]
fn a_server_challenge_asks_for_the_code_then_connects() {
    let h = host();
    let (mfa, seen) = tile(&h.provider, 0);
    assert_eq!(title(&mfa), "Mfa");
    set(&mfa, Field::User, "alice");
    set(&mfa, Field::Password, "pw");
    connect(&mfa, u32::MAX);
    let (response, text) = serialization(&mfa);
    assert_eq!((response, text.as_str()), (CPGSR_NO_CREDENTIAL_NOT_FINISHED, "Enter the code"));
    assert_eq!(seen.lock().unwrap().last().map(String::as_str), Some("Enter the code"));
    set(&mfa, Field::Code, "123456");
    connect(&mfa, u32::MAX);
    assert_eq!(serialization(&mfa).0, CPGSR_NO_CREDENTIAL_FINISHED);
}

#[test]
fn cancel_takes_the_attempt_down() {
    let h = host();
    let (slow, _) = tile(&h.provider, 2);
    assert_eq!(title(&slow), "Slow");
    set(&slow, Field::User, "alice");
    set(&slow, Field::Password, "pw");
    connect(&slow, 2);
    let (response, text) = serialization(&slow);
    assert_eq!((response, text.as_str()), (CPGSR_NO_CREDENTIAL_NOT_FINISHED, "Cancelled"));
}
```

(Verify against the code before running: the 0.62.2 trait method signatures of `ICredentialProviderCredentialEvents_Impl` and `IQueryContinue_Impl` — the compiler lists the expected ones; copy them. Each test starts its own console and pipe, but `use_test_pipe` is set once per process: run this test binary with `--test-threads=1` and make `use_test_pipe` replace the name (a `Mutex<Option<String>>`, see below), so each test points the DLL at its own console.)

- [ ] **Step 2: Run it to see it fail (VM)**

```bash
scripts/win-remote.sh run 'cargo build -p macvpn-helper --bin mvpn && cargo test -p macvpn-plap --test com_host -- --test-threads=1'
```
Expected: compile error, `could not find com in WinVPNPLAP`.

- [ ] **Step 3: Implement**

`lib.rs` gains:

```rust
pub mod tile;
pub mod wire;

#[cfg(windows)]
#[allow(unsafe_code)]
pub mod client;
#[cfg(windows)]
#[allow(unsafe_code)]
pub mod com;
```

`crates/plap/src/client.rs`:

```rust
//! The WinVPN Service client of the DLL: one request per pipe connection, on a worker thread with a deadline, so
//! LogonUI's thread never waits longer than the deadline. The pipe must be owned by SYSTEM (a squatter's pipe is
//! refused by winsys). Errors are never shown as such: the tile says "The WinVPN Service is not available".

use crate::texts::Lang;
use crate::wire::{self, Answer, Listing, Status};
use macvpn_winsys::pipe::{self, ServerTrust};
use std::io::{ErrorKind, Read, Write};
use std::panic::{AssertUnwindSafe, catch_unwind};
use std::sync::mpsc::{self, Receiver};
use std::time::Duration;
use zeroize::Zeroizing;

/// `prelogon-list`'s deadline.
pub const LIST_TIMEOUT: Duration = Duration::from_secs(3);
/// `prelogon-status` and `prelogon-respond`.
pub const STATUS_TIMEOUT: Duration = Duration::from_secs(5);
/// `prelogon-down` (the engine stops OpenVPN).
pub const DOWN_TIMEOUT: Duration = Duration::from_secs(30);
/// `prelogon-up` blocks until connected or failed; `Connect` takes it down after 60 s, which makes it return.
pub const UP_TIMEOUT: Duration = Duration::from_secs(480);
/// How long opening the pipe may wait for a free instance.
const OPEN_TIMEOUT: Duration = Duration::from_secs(3);

#[cfg(debug_assertions)]
static TEST_PIPE: std::sync::Mutex<Option<String>> = std::sync::Mutex::new(None);

/// Debug builds only: the tests' console pipe (`\\.\pipe\WinVPN-test-…`, served as the test user). `false` for
/// any other name. Release builds have no such switch (the MSI gate checks the DLL has no `WinVPN-test-`).
#[cfg(debug_assertions)]
pub fn use_test_pipe(name: &str) -> bool {
    if !name.starts_with(r"\\.\pipe\WinVPN-test-") {
        return false;
    }
    match TEST_PIPE.lock() {
        Ok(mut p) => {
            *p = Some(name.to_string());
            true
        }
        Err(_) => false,
    }
}

fn endpoint() -> (String, ServerTrust) {
    #[cfg(debug_assertions)]
    if let Some(p) = TEST_PIPE.lock().ok().and_then(|p| p.clone()) {
        return (p, ServerTrust::SameUser);
    }
    (wire::PIPE_NAME.to_string(), ServerTrust::LocalSystem)
}

fn with_lang(cmd: &str, arg: Option<&str>, lang: Lang) -> Vec<String> {
    let mut args = vec![cmd.to_string()];
    args.extend(arg.map(str::to_string));
    args.extend(["--lang".to_string(), lang.arg().to_string()]);
    args
}

/// Starts one request on a worker thread; the receiver gets its answer (`Err`: no answer).
fn start(args: Vec<String>, body: Zeroizing<Vec<u8>>) -> Receiver<Result<Answer, ()>> {
    let (tx, rx) = mpsc::channel();
    let spawned = std::thread::Builder::new().name("winvpn-plap".into()).spawn(move || {
        let answer = catch_unwind(AssertUnwindSafe(|| ask(&args, &body))).unwrap_or(Err(()));
        let _ = tx.send(answer);
    });
    if spawned.is_err() {
        let (tx, rx2) = mpsc::channel();
        let _ = tx.send(Err(()));
        return rx2;
    }
    rx
}

/// One request, waiting at most `timeout` for the answer (a late worker is left to finish on its own).
fn call(args: Vec<String>, body: Zeroizing<Vec<u8>>, timeout: Duration) -> Result<Answer, ()> {
    start(args, body).recv_timeout(timeout).unwrap_or(Err(()))
}

fn ask(args: &[String], body: &[u8]) -> Result<Answer, ()> {
    let (name, trust) = endpoint();
    let mut stream = pipe::connect_with(&name, OPEN_TIMEOUT, trust).map_err(drop)?;
    let args: Vec<&str> = args.iter().map(String::as_str).collect();
    stream.write_all(&wire::encode_request(&args, body)).map_err(drop)?;
    let mut answer = Vec::new();
    let mut chunk = [0u8; 4096];
    loop {
        match stream.read(&mut chunk) {
            Ok(0) => break,
            Ok(n) => answer.extend_from_slice(&chunk[..n]),
            Err(e) if e.kind() == ErrorKind::BrokenPipe => break,
            Err(_) => return Err(()),
        }
        if answer.len() > wire::ANSWER_MAX || wire::parse_response(&answer).is_some() {
            break;
        }
    }
    wire::parse_response(&answer).ok_or(())
}

/// `prelogon-list`; `None`: the service could not be asked or answered something else.
pub fn list(lang: Lang) -> Option<Listing> {
    let a = call(with_lang("prelogon-list", None, lang), Zeroizing::default(), LIST_TIMEOUT).ok()?;
    if a.code != 0 {
        return None;
    }
    wire::parse_list(&a.stdout)
}

/// `prelogon-status`; `None`: no answer.
pub fn status(lang: Lang) -> Option<Status> {
    let a = call(with_lang("prelogon-status", None, lang), Zeroizing::default(), STATUS_TIMEOUT).ok()?;
    (a.code == 0).then(|| wire::parse_status(&a.stdout)).flatten()
}

/// `prelogon-up <file-id>` on its worker; `Connect` polls the status meanwhile.
pub fn start_up(file_id: &str, body: Zeroizing<Vec<u8>>, lang: Lang) -> Receiver<Result<Answer, ()>> {
    start(with_lang("prelogon-up", Some(file_id), lang), body)
}

/// `prelogon-respond`: `Ok` or the service's message (`Err(None)`: no answer).
pub fn respond(code: &str, lang: Lang) -> Result<(), Option<String>> {
    match call(with_lang("prelogon-respond", None, lang), wire::respond_body(code), STATUS_TIMEOUT) {
        Ok(a) if a.code == 0 => Ok(()),
        Ok(a) => Err(Some(a.stderr.trim().to_string())),
        Err(()) => Err(None),
    }
}

/// `prelogon-down`: whether the service took it down.
pub fn down(lang: Lang) -> bool {
    call(with_lang("prelogon-down", None, lang), Zeroizing::default(), DOWN_TIMEOUT).is_ok_and(|a| a.code == 0)
}
```

`crates/plap/src/com.rs` (model: the spike's `provider.rs`; the differences are the field set, the tiles from the list, the loading thread, the connect loop and no file log):

```rust
//! The COM side (Windows): the class factory, `ICredentialProvider` (`CPUS_PLAP` only), and one
//! `ICredentialProviderCredential` + `IConnectableCredentialProviderCredential` per tile. Every entry point runs in
//! [`guard`]: a panic becomes `E_FAIL` and never unwinds into LogonUI. Only `Connect` waits.

use crate::client;
use crate::texts::{Lang, Text, text};
use crate::tile::{Decision, Entry, Field, POLL, Tile, TilePhase, decide, info_tile_needed};
use crate::wire::{FieldKind, Listing};
use std::ffi::c_void;
use std::panic::{AssertUnwindSafe, catch_unwind};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};
use windows::Win32::Foundation::*;
use windows::Win32::Globalization::GetUserDefaultUILanguage;
use windows::Win32::Graphics::Gdi::HBITMAP;
use windows::Win32::System::Com::*;
use windows::Win32::UI::Shell::*;
use windows::core::*;
use zeroize::Zeroizing;

/// The provider's CLSID (plan R16; the MSI registers it). Never the spike's.
pub const CLSID_PROVIDER: GUID = GUID::from_u128(0x6b8e2f4a_3c1d_4e7b_9a52_0d4f8c1e7b36);

fn guard<T>(f: impl FnOnce() -> Result<T>) -> Result<T> {
    catch_unwind(AssertUnwindSafe(f)).unwrap_or_else(|_| Err(E_FAIL.into()))
}

/// A copy of `s` in CoTaskMem memory, as credential provider out-strings must be.
fn co_str(s: &str) -> Result<PWSTR> {
    // SAFETY: the HSTRING is NUL-terminated and lives across the call.
    unsafe { SHStrDupW(&HSTRING::from(s)) }
}

fn lang() -> Lang {
    // SAFETY: no arguments; reads the calling thread's display language.
    Lang::from_langid(unsafe { GetUserDefaultUILanguage() })
}

fn lock<T>(m: &Mutex<T>) -> Result<std::sync::MutexGuard<'_, T>> {
    m.lock().map_err(|_| Error::from(E_FAIL))
}

/// # Safety
/// COM contract: valid `rclsid`, `riid` and `ppv` pointers.
#[unsafe(no_mangle)]
pub unsafe extern "system" fn DllGetClassObject(rclsid: *const GUID, riid: *const GUID, ppv: *mut *mut c_void) -> HRESULT {
    let result = guard(|| {
        if rclsid.is_null() || riid.is_null() || ppv.is_null() {
            return Err(E_POINTER.into());
        }
        // SAFETY: checked non-null above; the caller passes valid pointers.
        unsafe {
            *ppv = std::ptr::null_mut();
            if *rclsid != CLSID_PROVIDER {
                return Err(CLASS_E_CLASSNOTAVAILABLE.into());
            }
            let factory: IClassFactory = Factory.into();
            factory.query(riid, ppv).ok()
        }
    });
    result.map_or_else(|e| e.code(), |()| S_OK)
}

/// Never unloads (plan R20): worker threads may still run when LogonUI asks.
#[unsafe(no_mangle)]
pub extern "system" fn DllCanUnloadNow() -> HRESULT {
    S_FALSE
}

#[implement(IClassFactory)]
struct Factory;

impl IClassFactory_Impl for Factory_Impl {
    fn CreateInstance(&self, outer: Ref<IUnknown>, riid: *const GUID, ppv: *mut *mut c_void) -> Result<()> {
        guard(|| {
            if riid.is_null() || ppv.is_null() {
                return Err(E_POINTER.into());
            }
            // SAFETY: checked non-null; the caller passes valid pointers.
            unsafe { *ppv = std::ptr::null_mut() };
            if !outer.is_null() {
                return Err(CLASS_E_NOAGGREGATION.into());
            }
            let provider: ICredentialProvider = Provider::default().into();
            // SAFETY: as above.
            unsafe { provider.query(riid, ppv) }.ok()
        })
    }

    fn LockServer(&self, _lock: BOOL) -> Result<()> {
        Ok(())
    }
}

/// What the loading thread found (`None` inside: the service could not be asked).
#[derive(Default)]
struct Loaded {
    listing: Option<Option<Listing>>,
}

/// Shared with the loading thread: plain data and the agile events reference only.
#[derive(Default)]
struct Shared {
    loaded: Mutex<Loaded>,
    events: Mutex<Option<(Arc<AgileReference<ICredentialProviderEvents>>, usize)>>,
}

#[implement(ICredentialProvider)]
#[derive(Default)]
struct Provider {
    shared: Arc<Shared>,
    /// The tiles LogonUI got (rebuilt when the list arrives).
    tiles: Mutex<Vec<ICredentialProviderCredential>>,
    /// Whether `tiles` is the loaded list's (not the "Loading…" tile).
    built_from_list: Mutex<bool>,
}

impl Provider_Impl {
    fn build_tiles(&self) -> Result<()> {
        let lang = lang();
        let loaded = lock(&self.shared.loaded)?.listing.clone();
        let mut tiles = lock(&self.tiles)?;
        let mut built = lock(&self.built_from_list)?;
        if *built && loaded.is_some() {
            return Ok(());
        }
        tiles.clear();
        match &loaded {
            None => tiles.push(Credential::info(lang, text(Text::Loading, lang)).into()),
            Some(listing) => {
                *built = true;
                match info_tile_needed(listing.as_ref()) {
                    Some(reason) => {
                        let reason = if reason.is_empty() { text(Text::ServiceUnavailable, lang).to_string() } else { reason };
                        tiles.push(Credential::info(lang, &reason).into());
                    }
                    None => {
                        if let Some(l) = listing {
                            for c in &l.configs {
                                tiles.push(Credential::config(lang, Tile::new(c.clone(), l.active.as_ref())).into());
                            }
                        }
                    }
                }
            }
        }
        Ok(())
    }
}

impl ICredentialProvider_Impl for Provider_Impl {
    fn SetUsageScenario(&self, cpus: CREDENTIAL_PROVIDER_USAGE_SCENARIO, _flags: u32) -> Result<()> {
        guard(|| {
            if cpus != CPUS_PLAP {
                return Err(E_NOTIMPL.into());
            }
            let shared = self.shared.clone();
            let lang = lang();
            std::thread::Builder::new()
                .name("winvpn-plap-list".into())
                .spawn(move || {
                    let _ = catch_unwind(AssertUnwindSafe(|| load(&shared, lang)));
                })
                .map_err(|_| Error::from(E_FAIL))?;
            Ok(())
        })
    }

    fn SetSerialization(&self, _pcpcs: *const CREDENTIAL_PROVIDER_CREDENTIAL_SERIALIZATION) -> Result<()> {
        guard(|| Err(E_NOTIMPL.into()))
    }

    fn Advise(&self, pcpe: Ref<ICredentialProviderEvents>, context: usize) -> Result<()> {
        guard(|| {
            let events = pcpe.ok()?;
            let agile = AgileReference::new(events)?;
            *lock(&self.shared.events)? = Some((Arc::new(agile), context));
            Ok(())
        })
    }

    fn UnAdvise(&self) -> Result<()> {
        guard(|| {
            *lock(&self.shared.events)? = None;
            Ok(())
        })
    }

    fn GetFieldDescriptorCount(&self) -> Result<u32> {
        guard(|| Ok(Field::ALL.len() as u32))
    }

    fn GetFieldDescriptorAt(&self, index: u32) -> Result<*mut CREDENTIAL_PROVIDER_FIELD_DESCRIPTOR> {
        guard(|| {
            let field = Field::from_id(index).ok_or_else(|| Error::from(E_INVALIDARG))?;
            let lang = lang();
            let cpft = match field {
                Field::Title => CPFT_LARGE_TEXT,
                Field::Status => CPFT_SMALL_TEXT,
                Field::User | Field::Code => CPFT_EDIT_TEXT,
                Field::Password | Field::KeyPass => CPFT_PASSWORD_TEXT,
                Field::Submit => CPFT_SUBMIT_BUTTON,
            };
            let label = field.label().map_or(text(Text::Title, lang), |t| text(t, lang));
            let label = co_str(label)?;
            // SAFETY: a CoTaskMem allocation of the descriptor's size, written whole; LogonUI frees both.
            unsafe {
                let p = CoTaskMemAlloc(size_of::<CREDENTIAL_PROVIDER_FIELD_DESCRIPTOR>())
                    .cast::<CREDENTIAL_PROVIDER_FIELD_DESCRIPTOR>();
                if p.is_null() {
                    CoTaskMemFree(Some(label.0.cast()));
                    return Err(E_OUTOFMEMORY.into());
                }
                p.write(CREDENTIAL_PROVIDER_FIELD_DESCRIPTOR {
                    dwFieldID: field.id(),
                    cpft,
                    pszLabel: label,
                    guidFieldType: GUID::zeroed(),
                });
                Ok(p)
            }
        })
    }

    fn GetCredentialCount(&self, count: *mut u32, default: *mut u32, auto_logon: *mut BOOL) -> Result<()> {
        guard(|| {
            if count.is_null() || default.is_null() || auto_logon.is_null() {
                return Err(E_POINTER.into());
            }
            self.build_tiles()?;
            let n = lock(&self.tiles)?.len() as u32;
            // SAFETY: checked non-null.
            unsafe {
                *count = n;
                *default = CREDENTIAL_PROVIDER_NO_DEFAULT;
                *auto_logon = FALSE;
            }
            Ok(())
        })
    }

    fn GetCredentialAt(&self, index: u32) -> Result<ICredentialProviderCredential> {
        guard(|| {
            let tiles = lock(&self.tiles)?;
            tiles.get(index as usize).cloned().ok_or_else(|| Error::from(E_INVALIDARG))
        })
    }
}

/// The loading thread: asks for the list, stores it, then tells LogonUI the tiles changed.
fn load(shared: &Shared, lang: Lang) {
    let listing = client::list(lang);
    if let Ok(mut l) = shared.loaded.lock() {
        l.listing = Some(listing);
    }
    // Not under the lock: LogonUI calls back into the provider (Advise, GetCredentialCount) from here.
    let events = shared.events.lock().ok().and_then(|e| e.as_ref().map(|(r, c)| (r.clone(), *c)));
    if let Some((agile, context)) = events
        && let Ok(events) = agile.resolve()
    {
        // SAFETY: a resolved interface of LogonUI's events object; the context it gave in Advise.
        let _ = unsafe { events.CredentialsChanged(context) };
    }
}

/// A tile: a config, or an info tile (loading, unavailable, unsafe folder).
enum Kind {
    Config(Tile),
    Info(String),
}

/// What the user typed (zeroed on drop and after every `Connect`).
#[derive(Default)]
struct Values {
    user: Zeroizing<String>,
    password: Zeroizing<String>,
    keypass: Zeroizing<String>,
    code: Zeroizing<String>,
}

#[implement(ICredentialProviderCredential, IConnectableCredentialProviderCredential)]
struct Credential {
    lang: Lang,
    kind: Mutex<Kind>,
    values: Mutex<Values>,
    events: Mutex<Option<ICredentialProviderCredentialEvents>>,
}

impl Credential {
    fn info(lang: Lang, message: &str) -> Credential {
        Credential { lang, kind: Mutex::new(Kind::Info(message.to_string())), values: Mutex::default(), events: Mutex::default() }
    }

    fn config(lang: Lang, tile: Tile) -> Credential {
        Credential { lang, kind: Mutex::new(Kind::Config(tile)), values: Mutex::default(), events: Mutex::default() }
    }
}

impl Credential_Impl {
    fn tile(&self) -> Result<Option<Tile>> {
        Ok(match &*lock(&self.kind)? {
            Kind::Config(t) => Some(t.clone()),
            Kind::Info(_) => None,
        })
    }

    fn shown(&self, field: Field) -> Result<bool> {
        Ok(match &*lock(&self.kind)? {
            Kind::Config(t) => t.shown(field),
            Kind::Info(_) => matches!(field, Field::Title | Field::Status),
        })
    }

    fn status_text(&self) -> Result<String> {
        Ok(match &*lock(&self.kind)? {
            Kind::Config(t) => t.status_text(self.lang),
            Kind::Info(m) => m.clone(),
        })
    }

    /// Pushes the status line, the field visibility and the cleared secret fields to LogonUI.
    fn push(&self) -> Result<()> {
        let Some(events) = lock(&self.events)?.clone() else { return Ok(()) };
        let me: ICredentialProviderCredential = self.to_interface();
        let status = HSTRING::from(self.status_text()?);
        let empty = HSTRING::new();
        // SAFETY: our own interface and NUL-terminated strings that outlive the calls.
        unsafe {
            events.SetFieldString(&me, Field::Status.id(), &status)?;
            for field in [Field::Password, Field::KeyPass, Field::Code] {
                events.SetFieldString(&me, field.id(), &empty)?;
            }
            for field in Field::ALL {
                let state = if self.shown(field)? { field_state(field) } else { CPFS_HIDDEN };
                events.SetFieldState(&me, field.id(), state)?;
            }
        }
        Ok(())
    }

    fn up_body(&self, tile: &Tile) -> Result<Zeroizing<Vec<u8>>> {
        let v = lock(&self.values)?;
        let values: Vec<(FieldKind, &str)> = tile
            .config
            .fields
            .iter()
            .map(|f| {
                let value: &str = match f {
                    FieldKind::User => &v.user,
                    FieldKind::Password => &v.password,
                    FieldKind::KeyPass => &v.keypass,
                    FieldKind::Code => &v.code,
                };
                (*f, value)
            })
            .collect();
        Ok(crate::wire::up_body(&values))
    }

    /// `Connect`: what the tile's phase says, then the status loop (plan R8, R11, R12, R18).
    fn connect(&self, q: Option<&IQueryContinueWithStatus>) -> Result<()> {
        let Some(mut tile) = self.tile()? else { return Ok(()) };
        let lang = self.lang;
        let say = |t: &str| {
            if let Some(q) = q {
                // SAFETY: a NUL-terminated string alive across the call.
                let _ = unsafe { q.SetStatusMessage(&HSTRING::from(t)) };
            }
        };
        say(text(Text::Connecting, lang));
        match tile.entry() {
            Entry::Down => {
                tile.phase = if client::down(lang) {
                    TilePhase::Disconnected
                } else {
                    TilePhase::Failed(text(Text::ServiceUnavailable, lang).to_string())
                };
            }
            Entry::Respond => {
                let code = Zeroizing::new(lock(&self.values)?.code.to_string());
                match client::respond(&code, lang) {
                    Ok(()) => run(&mut tile, None, q, lang),
                    Err(message) => {
                        tile.phase = TilePhase::Failed(message.unwrap_or_else(|| text(Text::ServiceUnavailable, lang).to_string()));
                    }
                }
            }
            Entry::Up => {
                tile.spent = Duration::ZERO;
                let up = client::start_up(&tile.config.file_id, self.up_body(&tile)?, lang);
                run(&mut tile, Some(up), q, lang);
            }
        }
        let user = lock(&self.values)?.user.clone();
        *lock(&self.values)? = Values { user, ..Values::default() };
        *lock(&self.kind)? = Kind::Config(tile);
        self.push()
    }
}

/// Whether LogonUI says go on (the raw call: the wrapper maps `S_FALSE`, "stop", to `Ok`).
fn query_continue(q: &IQueryContinueWithStatus) -> bool {
    // SAFETY: a live interface; QueryContinue takes no arguments.
    unsafe { (Interface::vtable(q).base__.QueryContinue)(Interface::as_raw(q)) == S_OK }
}

/// The status loop: every [`POLL`] the status, the up worker's answer and `QueryContinue`, until [`decide`] ends it.
fn run(tile: &mut Tile, up: Option<std::sync::mpsc::Receiver<std::result::Result<crate::wire::Answer, ()>>>, q: Option<&IQueryContinueWithStatus>, lang: Lang) {
    let mut last = Instant::now();
    loop {
        std::thread::sleep(POLL);
        tile.spent += last.elapsed();
        last = Instant::now();
        let cancelled = q.is_some_and(|q| !query_continue(q));
        let refused = match up.as_ref().map(|rx| rx.try_recv()) {
            Some(Ok(Ok(a))) if a.code != 0 => Some(a.stderr.trim().to_string()),
            Some(Ok(Err(()))) => Some(text(Text::ServiceUnavailable, lang).to_string()),
            _ => None,
        };
        let decision = match (refused, client::status(lang)) {
            (Some(reason), _) => Decision::TakeDown(TilePhase::Failed(reason)),
            (None, Some(status)) => decide(&status, tile.spent, cancelled),
            (None, None) => Decision::TakeDown(TilePhase::Failed(text(Text::ServiceUnavailable, lang).to_string())),
        };
        match decision {
            Decision::Wait => {}
            Decision::Finish(phase) => {
                tile.phase = phase;
                return;
            }
            Decision::TakeDown(phase) => {
                let _ = client::down(lang);
                tile.phase = phase;
                return;
            }
        }
    }
}

fn field_state(field: Field) -> CREDENTIAL_PROVIDER_FIELD_STATE {
    if field == Field::Title { CPFS_DISPLAY_IN_BOTH } else { CPFS_DISPLAY_IN_SELECTED_TILE }
}

impl ICredentialProviderCredential_Impl for Credential_Impl {
    fn Advise(&self, pcpce: Ref<ICredentialProviderCredentialEvents>) -> Result<()> {
        guard(|| {
            *lock(&self.events)? = pcpce.cloned();
            Ok(())
        })
    }

    fn UnAdvise(&self) -> Result<()> {
        guard(|| {
            *lock(&self.events)? = None;
            Ok(())
        })
    }

    fn SetSelected(&self) -> Result<BOOL> {
        guard(|| Ok(FALSE))
    }

    fn SetDeselected(&self) -> Result<()> {
        guard(|| {
            let user = lock(&self.values)?.user.clone();
            *lock(&self.values)? = Values { user, ..Values::default() };
            Ok(())
        })
    }

    fn GetFieldState(
        &self,
        id: u32,
        state: *mut CREDENTIAL_PROVIDER_FIELD_STATE,
        interactive: *mut CREDENTIAL_PROVIDER_FIELD_INTERACTIVE_STATE,
    ) -> Result<()> {
        guard(|| {
            let field = Field::from_id(id).ok_or_else(|| Error::from(E_INVALIDARG))?;
            if state.is_null() || interactive.is_null() {
                return Err(E_POINTER.into());
            }
            let shown = self.shown(field)?;
            // SAFETY: checked non-null.
            unsafe {
                *state = if shown { field_state(field) } else { CPFS_HIDDEN };
                *interactive = CPFIS_NONE;
            }
            Ok(())
        })
    }

    fn GetStringValue(&self, id: u32) -> Result<PWSTR> {
        guard(|| match Field::from_id(id) {
            Some(Field::Title) => match &*lock(&self.kind)? {
                Kind::Config(t) => co_str(&t.config.name),
                Kind::Info(_) => co_str(text(Text::Title, self.lang)),
            },
            Some(Field::Status) => co_str(&self.status_text()?),
            Some(Field::User) => co_str(&lock(&self.values)?.user),
            Some(Field::Password | Field::KeyPass | Field::Code) => co_str(""),
            _ => Err(E_INVALIDARG.into()),
        })
    }

    fn GetBitmapValue(&self, _id: u32) -> Result<HBITMAP> {
        guard(|| Err(E_NOTIMPL.into()))
    }

    fn GetCheckboxValue(&self, _id: u32, _checked: *mut BOOL, _label: *mut PWSTR) -> Result<()> {
        guard(|| Err(E_NOTIMPL.into()))
    }

    fn GetSubmitButtonValue(&self, id: u32) -> Result<u32> {
        guard(|| if id == Field::Submit.id() { Ok(Field::Status.id()) } else { Err(E_INVALIDARG.into()) })
    }

    fn GetComboBoxValueCount(&self, _id: u32, _items: *mut u32, _selected: *mut u32) -> Result<()> {
        guard(|| Err(E_NOTIMPL.into()))
    }

    fn GetComboBoxValueAt(&self, _id: u32, _item: u32) -> Result<PWSTR> {
        guard(|| Err(E_NOTIMPL.into()))
    }

    fn SetStringValue(&self, id: u32, psz: &PCWSTR) -> Result<()> {
        guard(|| {
            // SAFETY: LogonUI passes a NUL-terminated string alive across the call.
            let value = Zeroizing::new(unsafe { psz.to_string() }.map_err(|_| Error::from(E_INVALIDARG))?);
            let mut v = lock(&self.values)?;
            match Field::from_id(id) {
                Some(Field::User) => v.user = value,
                Some(Field::Password) => v.password = value,
                Some(Field::KeyPass) => v.keypass = value,
                Some(Field::Code) => v.code = value,
                _ => return Err(E_INVALIDARG.into()),
            }
            Ok(())
        })
    }

    fn SetCheckboxValue(&self, _id: u32, _checked: BOOL) -> Result<()> {
        guard(|| Err(E_NOTIMPL.into()))
    }

    fn SetComboBoxSelectedValue(&self, _id: u32, _item: u32) -> Result<()> {
        guard(|| Err(E_NOTIMPL.into()))
    }

    fn CommandLinkClicked(&self, _id: u32) -> Result<()> {
        guard(|| Err(E_NOTIMPL.into()))
    }

    /// No Windows credential, ever: "finished" once connected (LogonUI goes back to the sign-in tiles), otherwise
    /// the status text stays on this tile.
    fn GetSerialization(
        &self,
        response: *mut CREDENTIAL_PROVIDER_GET_SERIALIZATION_RESPONSE,
        _cs: *mut CREDENTIAL_PROVIDER_CREDENTIAL_SERIALIZATION,
        text_out: *mut PWSTR,
        icon: *mut CREDENTIAL_PROVIDER_STATUS_ICON,
    ) -> Result<()> {
        guard(|| {
            if response.is_null() {
                return Err(E_POINTER.into());
            }
            let tile = self.tile()?;
            let finished = tile.as_ref().is_some_and(Tile::finished);
            let status = self.status_text()?;
            let status_icon = match tile.map(|t| t.phase) {
                Some(TilePhase::Failed(_) | TilePhase::TimedOut) => CPSI_ERROR,
                Some(TilePhase::Cancelled | TilePhase::OtherRunning) => CPSI_WARNING,
                _ => CPSI_NONE,
            };
            // SAFETY: checked non-null; the optional out-parameters are checked one by one.
            unsafe {
                *response = if finished { CPGSR_NO_CREDENTIAL_FINISHED } else { CPGSR_NO_CREDENTIAL_NOT_FINISHED };
                if !text_out.is_null() {
                    *text_out = if finished { PWSTR::null() } else { co_str(&status)? };
                }
                if !icon.is_null() {
                    *icon = if finished { CPSI_NONE } else { status_icon };
                }
            }
            Ok(())
        })
    }

    fn ReportResult(
        &self,
        _status: NTSTATUS,
        _substatus: NTSTATUS,
        _text: *mut PWSTR,
        _icon: *mut CREDENTIAL_PROVIDER_STATUS_ICON,
    ) -> Result<()> {
        guard(|| Ok(()))
    }
}

impl IConnectableCredentialProviderCredential_Impl for Credential_Impl {
    fn Connect(&self, pqcws: Ref<IQueryContinueWithStatus>) -> Result<()> {
        // A failure shows on the tile; Connect itself always succeeds (plan R12).
        guard(|| {
            let _ = self.connect(pqcws.as_ref());
            Ok(())
        })
    }

    fn Disconnect(&self) -> Result<()> {
        guard(|| Ok(()))
    }
}
```

Implementation notes:
- `Values` keeps the user name after `Connect` (LogonUI shows it again); passwords and codes are cleared.
- `AgileReference::new(&events)` takes `&T` in windows-core 0.62.2; adjust the call to the signature the compiler names.
- After a `Disconnected` or failed attempt the tile stays; LogonUI re-reads `GetStringValue` on reselection.

- [ ] **Step 4: Run the tests (VM)**

```bash
scripts/check-windows.sh
scripts/win-remote.sh run 'cargo build -p macvpn-helper --bin mvpn && cargo test -p macvpn-plap --test com_host -- --test-threads=1'
scripts/win-remote.sh run 'cargo test -p macvpn-plap'
```
Expected: `com_host` 3 passed; the whole package passes (texts, wire, tile, com_host).

- [ ] **Step 5: Lint and commit**

```bash
cargo fmt && cargo clippy -p macvpn-plap --all-targets -- -D warnings
scripts/win-remote.sh run 'cargo clippy -p macvpn-plap --all-targets -- -D warnings'
git add crates/plap
git commit -m "plap: pipe client and the COM credential provider" -m "Co-Authored-By: Claude Opus 5.5 <noreply@anthropic.com>"
```

---

### Task 14: The pre-logon connection in the manager and the view model

**Files:**
- Modify: `crates/platform-api/src/helper.rs` (`may_report_prelogon`)
- Modify: `crates/app-core/src/manager.rs` (`PrelogonEntry`, `prelogon_entry`, `Inner.prelogon`, `ConnectionManager.started`, `refresh`, `snapshot`, `tunnels`, `prelogon`, `disconnect_prelogon`)
- Modify: `crates/app-core/src/view_model.rs` (`ViewModel.prelogon`, `RowView.prelogon`)
- Modify (`ManagerSnapshot` literals get `prelogon: None`): `crates/app-core/tests/view_model.rs`, `app/src-tauri/src/managed.rs`
- Modify: `crates/app-core/tests/common/mod.rs` (`MockHelper` can report pre-logon)
- Modify: `crates/core/l10n/strings.json` (`Pre-logon`)
- Test: `crates/app-core/tests/prelogon_row.rs` (new)

- [ ] **Step 1: Write the failing test**

```rust
//! The pre-logon connection (a connection started on the Windows sign-in screen, then handed to this user) as its
//! own row (spec 3.4, plan R15).

mod common;

use common::{Fixture, clock_at};
use macvpn_app_core::manager::{ConnectionState, PrelogonEntry, prelogon_entry};
use macvpn_app_core::view_model::ViewModel;
use macvpn_core::l10n::AppLanguage;
use macvpn_core::status::parse_status;
use std::collections::HashSet;

const ID: &str = "0F1E2D3C-4B5A-8978-8796-A5B4C3D2E1F0";

fn status(name: &str) -> String {
    format!(
        r#"[{{"id":"{ID}","kind":"openvpn","state":"connected","iface":"WinVPN0f1e2d3c","ip":"10.8.0.2","since":1765000000,"prelogon":"{name}"}}]"#
    )
}

#[test]
fn the_entry_is_the_marked_connection_the_app_does_not_store() {
    let root = parse_status(&status("Office")).unwrap();
    let entry: PrelogonEntry = prelogon_entry(&root, &HashSet::new()).unwrap();
    assert_eq!(entry.name, "Office");
    assert!(matches!(entry.state, ConnectionState::Connected { .. }));
    assert_eq!(entry.iface.as_deref(), Some("WinVPN0f1e2d3c"));
    let known: HashSet<uuid::Uuid> = [root[0].id].into_iter().collect();
    assert_eq!(prelogon_entry(&root, &known), None);
    let plain = parse_status(&status("x").replace(r#","prelogon":"x""#, "")).unwrap();
    assert_eq!(prelogon_entry(&plain, &HashSet::new()), None);
}

#[test]
fn the_manager_asks_for_the_status_for_two_minutes_after_start_without_connections() {
    let f = Fixture::new(AppLanguage::En);
    f.helper.report_prelogon(true);
    f.helper.respond("status", Ok(&status("Office")));
    let clock = clock_at(1_765_000_000.0);
    let m = f.manager_with_clock(clock.clone());
    m.refresh();
    let row = m.snapshot().prelogon.expect("the pre-logon row");
    assert_eq!(row.name, "Office");
    // While the row is shown the status is asked at every refresh, also after the start window.
    clock.advance(600.0);
    f.helper.respond("status", Ok("[]"));
    m.refresh();
    assert_eq!(m.snapshot().prelogon, None);
    let before = f.helper.lines().iter().filter(|l| *l == "status").count();
    m.refresh();
    assert_eq!(f.helper.lines().iter().filter(|l| *l == "status").count(), before, "no query after the window");
}

#[test]
fn a_helper_that_never_reports_prelogon_is_not_asked() {
    let f = Fixture::new(AppLanguage::En);
    f.helper.respond("status", Ok(&status("Office")));
    let m = f.manager();
    m.refresh();
    assert_eq!(m.snapshot().prelogon, None);
    assert!(!f.helper.lines().iter().any(|l| l == "status"));
}

#[test]
fn a_failed_status_query_keeps_the_row_and_shows_no_error() {
    let f = Fixture::new(AppLanguage::En);
    f.helper.report_prelogon(true);
    f.helper.respond("status", Ok(&status("Office")));
    let m = f.manager();
    m.refresh();
    f.helper.respond("status", Err("pipe busy"));
    for _ in 0..5 {
        m.refresh();
    }
    let snap = m.snapshot();
    assert!(snap.prelogon.is_some());
    assert_eq!(snap.status_error, None);
}

#[test]
fn disconnect_goes_to_the_helper_and_the_row_goes() {
    let f = Fixture::new(AppLanguage::En);
    f.helper.report_prelogon(true);
    f.helper.respond("status", Ok(&status("Office")));
    f.helper.respond(&format!("down openvpn {ID}"), Ok(""));
    let m = f.manager();
    m.refresh();
    f.helper.respond("status", Ok("[]"));
    m.disconnect_prelogon().unwrap();
    assert!(f.helper.lines().contains(&format!("down openvpn {ID}")));
    assert_eq!(m.snapshot().prelogon, None);
}

#[test]
fn the_view_model_shows_it_apart_from_the_rows() {
    let f = Fixture::new(AppLanguage::Hu);
    f.helper.report_prelogon(true);
    f.helper.respond("status", Ok(&status("Office")));
    let m = f.manager();
    m.refresh();
    let snap = m.snapshot();
    assert!(snap.has_active, "the tray shows the connection");
    let vm = ViewModel::build(&snap, "hu", |_| true, Vec::new(), true);
    let json = serde_json::to_value(&vm).unwrap();
    assert_eq!(json["prelogon"]["prelogon"], true);
    assert!(vm.rows.is_empty() && vm.tree.is_empty());
    let row = vm.prelogon.expect("row");
    assert!(row.prelogon);
    assert_eq!((row.id.as_str(), row.name.as_str(), row.type_label.as_str()), (ID, "Office", "Bejelentkezés előtti"));
    assert!(row.switch_on && row.switch_enabled);
}

#[test]
fn the_tunnel_list_has_it_for_traffic() {
    let f = Fixture::new(AppLanguage::En);
    f.helper.report_prelogon(true);
    f.helper.respond("status", Ok(&status("Office")));
    let m = f.manager();
    m.refresh();
    let tunnels = m.tunnels();
    assert_eq!(tunnels.len(), 1);
    assert_eq!(tunnels[0].key, ID);
}
```

(Verify against the code before running: `f.helper.lines()` records `status` as the line `status` (see `MockHelper::status`); `Fixture::manager()` already reloads; `ManualClock::advance` exists in `crates/app-core/src/deps.rs`; `Tunnel.key` is public — check `pub struct Tunnel`. Add `uuid` and `serde_json` imports only if the dev-dependencies list them, which `crates/app-core/Cargo.toml` does for the other tests.)

- [ ] **Step 2: Run it to see it fail**

Run: `cargo test -p macvpn-app-core --test prelogon_row`
Expected: compile error, `no PrelogonEntry in manager` / `no method report_prelogon`.

- [ ] **Step 3: Implement**

1. `platform-api/src/helper.rs`, in `HelperClient` after `dns_check`:

```rust
    /// Whether `status` can report a connection the app does not store: WinVPN's pre-logon connection (started on
    /// the sign-in screen, handed to this user at sign-in). The manager then asks for the status for a while after
    /// start even without its own root-backed connections. Default: no.
    fn may_report_prelogon(&self) -> bool {
        false
    }
```

2. `MockHelper` (tests/common/mod.rs): a field `prelogon: std::sync::atomic::AtomicBool`, `pub fn report_prelogon(&self, on: bool)`, and `fn may_report_prelogon(&self) -> bool { self.prelogon.load(Ordering::SeqCst) }` in its `impl HelperClient`.

3. `manager.rs`:

```rust
/// How long after start the manager asks for the status although it has no root-backed connection, so a
/// pre-logon connection handed over at sign-in appears (seconds).
const PRELOGON_WINDOW: f64 = 120.0;

/// WinVPN: the connection started on the Windows sign-in screen and handed to this user (spec
/// `2026-12-09-win-prelogon-design.md` 3.4). Not stored, not editable; shown as its own row.
#[derive(Debug, Clone, PartialEq)]
pub struct PrelogonEntry {
    pub id: Uuid,
    /// The config's name (the file name without its extension).
    pub name: String,
    pub state: ConnectionState,
    /// The tunnel's interface (live traffic).
    pub iface: Option<String>,
}

/// The pre-logon connection in a status answer: marked with its name, and not one of the app's own (`known`).
pub fn prelogon_entry(root: &[RootStatus], known: &HashSet<Uuid>) -> Option<PrelogonEntry> {
    root.iter().find(|s| s.prelogon.is_some() && !known.contains(&s.id)).map(|s| PrelogonEntry {
        id: s.id,
        name: s.prelogon.clone().unwrap_or_default(),
        state: s.connection_state(),
        iface: s.iface.clone(),
    })
}
```

`Inner` gains `prelogon: Option<PrelogonEntry>,`; `ConnectionManager` gains `started: Date,` set in `new` to `deps.clock.now()` (before `deps` moves into the struct: `let started = deps.clock.now();`).

`refresh` — the first block and the query:

```rust
        let (start, has_root, watch_prelogon) = {
            let mut i = self.lock();
            i.epoch += 1;
            let has_root = i.connections.iter().any(|c| !c.kind.is_native());
            let in_window = self.now().time_interval_since(self.started) < PRELOGON_WINDOW;
            let watch = self.deps.helper.may_report_prelogon() && (i.prelogon.is_some() || in_window);
            (i.epoch, has_root, watch)
        };
        let mut failure: Option<String> = None;
        let root = if has_root {
            match self.deps.helper.status() {
                Ok(root) => Some(root),
                Err(e) => {
                    failure = Some(e);
                    None
                }
            }
        } else if watch_prelogon {
            // Only for a pre-logon connection: a failed query is no status error (and keeps the row as it was).
            self.deps.helper.status().ok()
        } else {
            // No root-backed connection: no query (sudo), and no error.
            Some(Vec::new())
        };
```

and in the `mutate` closure, just before `i.states = next;`:

```rust
            if let Some(root) = &root {
                let known: HashSet<Uuid> = i.connections.iter().map(|c| c.id).collect();
                i.prelogon = prelogon_entry(root, &known);
            }
```

(Verify against the code before running: `root` is moved or borrowed before the `mutate` call; if the closure cannot borrow it, compute `let prelogon_now = root.as_ref().map(|r| …)` before `mutate` with the `known` ids read in a short `self.read`, and assign inside.)

`snapshot` gains `prelogon: i.prelogon.clone(),` and `has_active: i.has_active() || i.prelogon.as_ref().is_some_and(|p| p.state.is_active()),`; `ManagerSnapshot` gains

```rust
    /// WinVPN's pre-logon connection, when this user has one (not part of `items`).
    pub prelogon: Option<PrelogonEntry>,
```

`tunnels` appends, after the system services:

```rust
            if let Some(p) = &i.prelogon
                && let ConnectionState::Connected { ip, since } = &p.state
            {
                out.push(Tunnel {
                    key: uuid_string(&p.id),
                    source: TunnelSource::Helper {
                        id: p.id,
                        kind: VPNKind::Openvpn,
                        iface: p.iface.clone(),
                        ip: ip.clone(),
                        since: since.map(|d| d.time_interval_since_1970()),
                    },
                });
            }
```

New methods:

```rust
    /// WinVPN's pre-logon connection, if this user has one.
    pub fn prelogon(&self) -> Option<PrelogonEntry> {
        self.read(|i| i.prelogon.clone())
    }

    /// Takes the pre-logon connection down (the row's Disconnect), then refreshes.
    pub fn disconnect_prelogon(&self) -> Result<(), String> {
        let Some(id) = self.mutate(|i| {
            let p = i.prelogon.as_mut()?;
            p.state = ConnectionState::Disconnecting;
            Some(p.id)
        }) else {
            return Err("unknown connection".to_string());
        };
        let result = self.deps.helper.down(VPNKind::Openvpn, &id);
        self.refresh();
        result
    }
```

(`mutate` publishes the state change through the hooks like every other change; check that `mutate` is the method that notifies, else call the manager's existing "changed" hook after it.)

4. `view_model.rs`: in `RowView` after `dns_note`:

```rust
    /// WinVPN's pre-logon connection row (read-only: no edit, no ranking, no folders).
    #[serde(skip_serializing_if = "std::ops::Not::not")]
    pub prelogon: bool,
```

(`prelogon: false` in the one `RowView { … }` literal of `ViewModel::build`.) In `ViewModel`:

```rust
    /// WinVPN's pre-logon connection, shown first and apart from `rows` and `tree`. Absent from the JSON when
    /// `None`.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub prelogon: Option<RowView>,
```

built in `ViewModel::build`:

```rust
            prelogon: snapshot.prelogon.as_ref().map(|p| RowView {
                id: uuid_string(&p.id),
                name: p.name.clone(),
                type_label: l10n::tr("Pre-logon", &[]),
                server: None,
                managed: false,
                kind: Some(VPNKind::Openvpn.raw_value()),
                stored_secrets: false,
                pinned: false,
                available: true,
                unavailable_reason: None,
                setup_link: false,
                auto_reconnect: None,
                state: RowState::from(&p.state),
                switch_on: p.state.is_active(),
                switch_enabled: p.state != ConnectionState::Disconnecting,
                held_by: Vec::new(),
                catalog: None,
                published: Vec::new(),
                admin_action: None,
                certificate_warning: None,
                dns_note: None,
                prelogon: true,
            }),
```

`TrayIcon::from_snapshot` reads `has_active`; nothing else changes. `set_engine_missing_where` iterates `rows` only (the pre-logon row runs in the service, which is there).

5. `strings.json`: `"Pre-logon": { "hu": "Bejelentkezés előtti", "scope": "app", "only": ["windows"] }`.

- [ ] **Step 4: Run the tests**

Run: `cargo test -p macvpn-app-core --test prelogon_row --test view_model --test l10n_coverage`
Expected: all pass.
Run: `cargo test -p macvpn-app-core`
Expected: all pass (the manager's other tests: no `may_report_prelogon`, no change).

- [ ] **Step 5: Lint and commit**

```bash
cargo fmt && cargo clippy -p macvpn-app-core -p macvpn-platform-api --all-targets -- -D warnings
git add crates/platform-api crates/app-core app/src-tauri/src/managed.rs crates/core/l10n/strings.json
git commit -m "app-core: the pre-logon connection as its own row" -m "Co-Authored-By: Claude Opus 5.5 <noreply@anthropic.com>"
```

---

### Task 15: Windows helper clients and the Tauri commands

**Files:**
- Modify: `crates/platform-win/src/win/service_client.rs` (`may_report_prelogon` → `true`)
- Modify: `crates/platform-win/src/win/ras_engine.rs` (`RasHelper` delegates `may_report_prelogon` to its service client; near line 957)
- Modify: `app/src-tauri/src/commands.rs` (`disconnect`), `app/src-tauri/src/manage.rs` (`listed`, `log_connection`, `log_subscribe`, `log_clear`)
- Test: `crates/platform-win/tests/pure.rs` (append), `app/src-tauri/src/manage.rs` unit test

- [ ] **Step 1: Write the failing tests**

`crates/platform-win/tests/pure.rs` (Windows-only file section, as its other `ServiceClient` tests; read how they build a client, e.g. `grep -n "ServiceClient::" crates/platform-win/tests/pure.rs | head`):

```rust
#[cfg(windows)]
#[test]
fn the_windows_helpers_may_report_a_prelogon_connection() {
    use macvpn_platform_api::HelperClient;
    let client = macvpn_platform_win::win::service_client::ServiceClient::new();
    assert!(client.may_report_prelogon());
}
```

(Use the constructor the file's other tests use; if `RasHelper` is constructible in tests, assert it too.)

`app/src-tauri/src/manage.rs` `mod tests` (the module has unit tests; add):

```rust
    #[test]
    fn the_log_of_the_prelogon_row_is_a_synthetic_openvpn_connection() {
        let entry = macvpn_app_core::manager::PrelogonEntry {
            id: uuid::Uuid::from_u128(0x0f1e2d3c_4b5a_8978_8796_a5b4c3d2e1f0),
            name: "Office".into(),
            state: macvpn_core::models::ConnectionState::Disconnected,
            iface: None,
        };
        let c = prelogon_connection(&entry);
        assert_eq!((c.id, c.name.as_str(), c.kind), (entry.id, "Office", macvpn_core::models::VPNKind::Openvpn));
    }
```

(`ConnectionState`'s path: use the one `manager.rs` imports.)

- [ ] **Step 2: Run them to see them fail**

Run: `cargo test -p macvpn-app manage::tests::the_log_of_the_prelogon_row`
Expected: compile error, `cannot find function prelogon_connection`.
Run (VM): `scripts/win-remote.sh run 'cargo test -p macvpn-platform-win --test pure prelogon'`
Expected: compile error or failure (`may_report_prelogon` is `false`).

- [ ] **Step 3: Implement**

`service_client.rs`, in `impl HelperClient for ServiceClient`:

```rust
    /// The WinVPN Service hands a sign-in screen connection to the user who signs in (pre-logon VPN).
    fn may_report_prelogon(&self) -> bool {
        true
    }
```

`ras_engine.rs`, in `impl HelperClient for RasHelper`: `fn may_report_prelogon(&self) -> bool { self.service.may_report_prelogon() }`.

`commands.rs`, `disconnect`:

```rust
#[tauri::command]
pub async fn disconnect(state: Shared<'_>, id: String) -> Result<(), String> {
    validate_key(&id)?;
    let shared = state.inner().clone();
    if shared.manager.prelogon().is_some_and(|p| uuid_string(&p.id) == id) {
        tauri::async_runtime::spawn_blocking(move || {
            let _ = shared.manager.disconnect_prelogon();
        });
        return Ok(());
    }
    let item = item(&state, &id)?;
    match item {
        // … unchanged …
    }
    Ok(())
}
```

(`uuid_string` and `validate_key` are already used in this file or `manage.rs`; import from where `item()` gets them.)

`manage.rs`:

```rust
/// The pre-logon row's log: a connection value that only carries its id, name and kind (it is not stored).
pub(crate) fn prelogon_connection(p: &PrelogonEntry) -> Connection {
    Connection::with_id(p.id, p.name.clone(), VPNKind::Openvpn, Date::now())
}

/// The connection whose log is shown: a stored one, or the pre-logon row's.
fn log_connection(state: &AppState, id: &str) -> Result<Connection, String> {
    match managed(state, id) {
        Ok(c) => Ok(c),
        Err(e) => state
            .manager
            .prelogon()
            .filter(|p| uuid_string(&p.id).eq_ignore_ascii_case(id))
            .map(|p| prelogon_connection(&p))
            .ok_or(e),
    }
}

fn listed(state: &AppState, id: &str) -> Result<(), String> {
    validate_key(id)?;
    let prelogon = state.manager.prelogon().is_some_and(|p| uuid_string(&p.id).eq_ignore_ascii_case(id));
    if prelogon || state.manager.item(id).is_some() { Ok(()) } else { Err("unknown connection".into()) }
}
```

and `log_subscribe` / `log_clear` call `log_connection(&state, …)` instead of `managed(&state, …)`. `logs::clear_log(&c, …)` then reaches the helper's `clear-log <id>`, which the service allows the new owner (it owns the log since the handover).

- [ ] **Step 4: Run the tests**

```bash
cargo test -p macvpn-app manage::tests
scripts/win-remote.sh run 'cargo test -p macvpn-platform-win --test pure'
```
Expected: pass. CI's windows job builds the app for Windows (the app is not in `check-windows.sh`).

- [ ] **Step 5: Lint and commit**

```bash
cargo fmt && cargo clippy -p macvpn-app -p macvpn-platform-win --all-targets -- -D warnings
git add crates/platform-win app/src-tauri/src
git commit -m "app: disconnect and log of the pre-logon row" -m "Co-Authored-By: Claude Opus 5.5 <noreply@anthropic.com>"
```

---

### Task 16: The pre-logon row in the menu and the Connections window

**Files:**
- Create: `app/ui/src/lib/prelogon.ts`, `app/ui/src/lib/manage/PrelogonDetail.svelte`, `app/ui/src/lib/prelogon.test.ts`
- Modify: `app/ui/src/lib/api.ts` (`Row.prelogon`, `ViewModel.prelogon`), `app/ui/src/lib/Menu.svelte`, `app/ui/src/lib/manage/Sidebar.svelte`, `app/ui/src/lib/manage/Manage.svelte`
- Modify: `crates/core/l10n/strings.json` (the detail's texts)

The UI tests run with `node --test src/lib/` (`app/ui/package.json` `test`); they check the pure helper and the markup, as `menu.test.ts` does.

- [ ] **Step 1: Write the failing test**

`app/ui/src/lib/prelogon.test.ts`:

```ts
// node --test src/lib/ : WinVPN's pre-logon row (spec 2026-12-09-win-prelogon-design.md 3.4): shown first, apart
// from the folder tree, with a read-only detail.
import { test } from 'node:test';
import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import { rowsWithPrelogon } from './prelogon.ts';
import type { Row } from './api.ts';

const row = (id: string, extra: Partial<Row> = {}): Row =>
  ({
    id,
    name: id,
    typeLabel: 'OpenVPN',
    managed: true,
    kind: 'openvpn',
    storedSecrets: false,
    pinned: false,
    available: true,
    switchOn: false,
    switchEnabled: true,
    heldBy: [],
    state: 'disconnected',
    ...extra,
  }) as Row;

const source = (path: string) => readFileSync(new URL(path, import.meta.url), 'utf8');
const markup = (text: string) => text.slice(text.indexOf('</script>'), text.indexOf('<style>') >= 0 ? text.indexOf('<style>') : undefined);

test('the pre-logon row is looked up with the others, first', () => {
  const pre = row('P', { prelogon: true, managed: false, typeLabel: 'Pre-logon' });
  assert.deepEqual(rowsWithPrelogon([row('A')], pre).map((r) => r.id), ['P', 'A']);
  assert.deepEqual(rowsWithPrelogon([row('A')], undefined).map((r) => r.id), ['A']);
});

test('the menu shows the pre-logon row above the tree and counts it as content', () => {
  const m = markup(source('./Menu.svelte'));
  const pre = m.indexOf('row={vm.prelogon}');
  const tree = m.indexOf('{#each entries as entry');
  assert.ok(pre > 0 && pre < tree, 'the pre-logon row comes before the tree');
  assert.match(m, /vm && tree\.length === 0 && !vm\.prelogon/);
});

test('the sidebar lists it above the folder tree and selects it by id', () => {
  const s = markup(source('./manage/Sidebar.svelte'));
  const pre = s.indexOf('class="row prelogon"');
  assert.ok(pre > 0 && pre < s.indexOf('<FolderTree'));
  assert.match(s, /onclick=\{\(\) => onselect\(prelogon\.id\)\}/);
});

test('the detail branch comes before the managed and system ones, and is read-only', () => {
  const m = markup(source('./manage/Manage.svelte'));
  const pre = m.indexOf('row && row.prelogon');
  assert.ok(pre > 0 && pre < m.indexOf('row && row.managed && row.kind'));
  const d = source('./manage/PrelogonDetail.svelte');
  assert.match(d, /<LogPanel /);
  assert.doesNotMatch(d, /EditorHost|SecretField|CredentialSelector|api\.connect\(/);
  assert.match(d, /api\.disconnect\(row\.id\)/);
});
```

- [ ] **Step 2: Run it to see it fail**

Run: `cd app/ui && node --test src/lib/prelogon.test.ts`
Expected: FAIL, `Cannot find module './prelogon.ts'`.

- [ ] **Step 3: Implement**

`app/ui/src/lib/prelogon.ts`:

```ts
// WinVPN's pre-logon connection (started on the Windows sign-in screen, handed to this user at sign-in): a row of
// its own, never in the folder tree, ranking or the editors.
import type { Row } from './api';

/// The rows a selection is looked up in: the pre-logon row first, then the view model's rows.
export function rowsWithPrelogon(rows: Row[], prelogon: Row | undefined): Row[] {
  return prelogon ? [prelogon, ...rows] : rows;
}
```

`api.ts`: in `Row`, after `dnsNote` (or the last optional key):

```ts
  /// WinVPN's pre-logon connection row (started on the Windows sign-in screen): read-only, never in the tree.
  prelogon?: boolean;
```

and in `ViewModel`:

```ts
  /// WinVPN's pre-logon connection, shown first and apart from `rows`/`tree`. Absent when there is none.
  prelogon?: Row;
```

`Menu.svelte`, in the list, before `{#each entries as entry (entry.id)}`:

```svelte
      {#if vm?.prelogon}
        <MenuRow row={vm.prelogon} {now} onToggle={toggle} traffic={traffic[vm.prelogon.id] ?? null} />
      {/if}
```

and the empty state's condition becomes `{#if vm && tree.length === 0 && !vm.prelogon}`. `toggle` already sends `api.disconnect(row.id)` for a switched-on row; the pre-logon row's switch is only on while it runs (it leaves the list when it is down).

`Sidebar.svelte`: a new prop `prelogon = null` (`prelogon?: Row | null;` in the props type), and before `<FolderTree`:

```svelte
      {#if prelogon}
        <button class="row prelogon" class:selected={selected === prelogon.id} onclick={() => onselect(prelogon.id)}>
          <TypeIcon kind="openvpn" state={prelogon.state} />
          <span class="name">{prelogon.name}</span>
          <span class="badge">{prelogon.typeLabel}</span>
        </button>
      {/if}
```

(import `TypeIcon` if the file does not; give `.row.prelogon` the sidebar's row style: copy the `.row` rules of `FolderTree.svelte`'s item rows into a `.prelogon` block, with the `.badge` style of `TeamBadge.svelte`.)

`Manage.svelte`:
- pass `prelogon={vm?.prelogon ?? null}` to `<Sidebar … />`;
- `const listed = $derived(rowsWithPrelogon(vm?.rows ?? [], vm?.prelogon).find((r) => r.id === selected) ?? null);` and `shownRow(rowsWithPrelogon(vm?.rows ?? [], vm?.prelogon), selected, removed, lastRow)`;
- a branch before `{:else if row && row.managed && row.kind}`:

```svelte
    {:else if row && row.prelogon}
      {#key row.id}
        <PrelogonDetail {row} traffic={traffic[row.id] ?? null} filters={vm!.manage.logFilters} onnotice={showNotice} />
      {/key}
```

`app/ui/src/lib/manage/PrelogonDetail.svelte`:

```svelte
<script lang="ts">
  // WinVPN's pre-logon connection (spec 2026-12-09-win-prelogon-design.md 3.4): started on the Windows sign-in
  // screen and handed to this user at sign-in. Not stored and not editable: its state, traffic and log, and
  // Disconnect.
  import { api, type Row } from '../api';
  import type { Choice, LogFilter, Notice } from '../api';
  import { tr } from '../l10n.svelte';
  import TypeIcon from '../TypeIcon.svelte';
  import TrafficLine from '../TrafficLine.svelte';
  import type { TrafficView } from '../traffic';
  import LogPanel from './LogPanel.svelte';

  let {
    row,
    traffic = null,
    filters,
    onnotice,
  }: {
    row: Row;
    traffic?: TrafficView | null;
    filters: Choice<LogFilter>[];
    onnotice: (n: Notice) => void;
  } = $props();

  function disconnect() {
    api.disconnect(row.id).catch(console.error);
  }
</script>

<div class="prelogon-detail">
  <div class="intro">
    <div class="head">
      <TypeIcon kind="openvpn" state={row.state} size="lg" />
      <div class="title">
        <h1>{row.name}</h1>
        <p class="secondary">{row.typeLabel}</p>
        {#if traffic && row.state === 'connected'}<TrafficLine {traffic} size="md" />{/if}
      </div>
      <button onclick={disconnect} disabled={!row.switchEnabled}>{tr('Disconnect')}</button>
    </div>
    <p class="about">{tr('Started on the Windows sign-in screen. It cannot be edited here; you can disconnect it.')}</p>
    {#if row.state === 'failed'}<p class="error">{row.reason}</p>{/if}
  </div>
  <div class="log">
    <LogPanel id={row.id} name={row.name} {filters} {onnotice} />
  </div>
</div>

<style>
  .prelogon-detail {
    display: flex;
    flex-direction: column;
    height: 100%;
    min-height: 0;
  }
  .intro {
    padding: 20px 24px 12px;
  }
  .head {
    display: flex;
    align-items: center;
    gap: 12px;
  }
  .title {
    flex: 1;
    min-width: 0;
  }
  .about {
    color: var(--text-secondary);
  }
  .error {
    color: var(--danger);
  }
  .log {
    flex: 1;
    min-height: 0;
  }
</style>
```

(Verify against the code before running: the type names `Choice`, `LogFilter`, `Notice` and where `Detail.svelte` imports them from; the CSS variables `SystemDetail.svelte` uses for secondary and error text — reuse its names rather than these.)

`strings.json` (`"scope": "app", "only": ["windows"]`): `Started on the Windows sign-in screen. It cannot be edited here; you can disconnect it.` → `A Windows bejelentkezési képernyőjén indult. Itt nem szerkeszthető, de bonthatod.` (`Disconnect` exists.)

- [ ] **Step 4: Run the tests**

```bash
cd app/ui && node --test src/lib/ && npm run check && cd ../..
scripts/check-l10n.sh
```
Expected: all pass; `npm run check` (svelte-check) reports 0 errors (use the package's own check script name: `grep -n '"check"' app/ui/package.json`).

- [ ] **Step 5: Commit**

```bash
git add app/ui/src/lib crates/core/l10n/strings.json
git commit -m "ui: the pre-logon row and its read-only detail" -m "Co-Authored-By: Claude Opus 5.5 <noreply@anthropic.com>"
```

Smoke screenshots (memory rule "smoke only when needed": the UI changed): after Task 20's merge candidate builds, run the Windows smoke once on the VM with a status that carries a pre-logon row if the smoke harness can inject one; otherwise the manual checklist item covers the look.

---

### Task 17: MSI — the optional `PreLogon` feature

**Files:**
- Modify: `app/src-tauri/wix/service.wxs.in`
- Modify: `scripts/build-msi.sh` (build and gate the DLL, `@PLAP_DLL@`, the feature/registry checks, the extracted-file check)
- Modify: `scripts/test-build-msi.sh`
- Modify: `scripts/bundle-baseline/winvpn-msi-files.txt`
- Modify: `scripts/third-party-notices.mjs`

- [ ] **Step 1: Write the failing checks**

`scripts/test-build-msi.sh`, in the service fragment section (it calls `build-msi.sh --service-fragment TEMPLATE EXE DLL OUT`, which becomes `… EXE DLL PLAP OUT`):

```bash
PLAP_W='C:\Users\dev\work\target\winvpn-wix\x64\files\WinVPNPLAP.dll'
frag() { "$SCRIPT" --service-fragment "$1" "$2" "$3" "$PLAP_W" "$WORK/service.wxs" 2>&1; }
```

(replace the existing `frag` definition) and after `wireguard.dll is its source`:

```bash
check "the pre-logon DLL is its source" grep -qF "Source=\"$PLAP_W\"" "$WORK/service.wxs"
```

In the committed-template section, replace the placeholder and GUID checks:

```bash
check "  each placeholder once" test "$(grep -c '@SERVICE_EXE@' "$TEMPLATE"):$(grep -c '@WIREGUARD_DLL@' "$TEMPLATE"):$(grep -c '@PLAP_DLL@' "$TEMPLATE")" = 1:1:1
check "  four fixed component GUIDs" test "$(grep -cE 'Guid="\{[0-9A-F]{8}-[0-9A-F]{4}-[0-9A-F]{4}-[0-9A-F]{4}-[0-9A-F]{12}\}"' "$TEMPLATE")" = 4
check "  the PreLogon feature is off unless asked for" has "$uncommented" '<Feature Id="PreLogon" Title="Pre-logon VPN"'
check "  level 1000, on with PRELOGON=1" has "$uncommented" '<Condition Level="1">PRELOGON="1"</Condition>'
check "  the provider's CLSID" test "$(grep -c '{6B8E2F4A-3C1D-4E7B-9A52-0D4F8C1E7B36}' <<<"$uncommented")" = 2
check "  registered as a PLAP" has "$uncommented" 'Key="Software\Microsoft\Windows\CurrentVersion\Authentication\PLAP Providers\{6B8E2F4A-3C1D-4E7B-9A52-0D4F8C1E7B36}"'
```

(`uncommented` is set further down in the current script; move these lines below its definition.)

- [ ] **Step 2: Run them to see them fail**

Run: `bash scripts/test-build-msi.sh`
Expected: FAIL on "the fragment renders" (`--service-fragment` takes three paths) and on the template checks.

- [ ] **Step 3: Implement**

`service.wxs.in` — the header comment gains a paragraph:

```xml
     The pre-logon VPN (spec 2026-12-09-win-prelogon-design.md 3.5): WinVPNPLAP.dll, the sign-in screen's credential
     provider, in its own feature PreLogon, off by default (Level 1000; on with ADDLOCAL=ALL or PRELOGON=1).
     Its component writes the COM class (HKLM\Software\Classes\CLSID\{…}, InprocServer32 = the DLL, Apartment) and
     the PLAP Providers key; uninstalling the feature removes both. A DLL in use by LogonUI is replaced at the next
     restart (Windows Installer schedules it).
```

and, in the first `DirectoryRef Id="INSTALLDIR"` after the `WireGuardDll` component:

```xml
      <Component Id="WinVPNPLAPDll" Guid="{3F6A9C2E-7B41-4D58-8E13-5A0C9D7B2F64}">
        <File Id="WinVPNPLAPDll" Name="WinVPNPLAP.dll" Source="@PLAP_DLL@" KeyPath="yes" />
        <RegistryKey Root="HKLM" Key="Software\Classes\CLSID\{6B8E2F4A-3C1D-4E7B-9A52-0D4F8C1E7B36}">
          <RegistryValue Type="string" Value="WinVPN Pre-logon Provider" />
          <RegistryKey Key="InprocServer32">
            <RegistryValue Type="string" Value="[#WinVPNPLAPDll]" />
            <RegistryValue Name="ThreadingModel" Type="string" Value="Apartment" />
          </RegistryKey>
        </RegistryKey>
        <RegistryValue Root="HKLM"
                       Key="Software\Microsoft\Windows\CurrentVersion\Authentication\PLAP Providers\{6B8E2F4A-3C1D-4E7B-9A52-0D4F8C1E7B36}"
                       Type="string" Value="WinVPN" />
      </Component>
```

and after the `ComponentGroup`:

```xml
    <Feature Id="PreLogon" Title="Pre-logon VPN" Description="Connect a VPN on the Windows sign-in screen (configs in C:\ProgramData\WinVPN-Managed\prelogon)."
             Level="1000" AllowAdvertise="no" Absent="allow">
      <ComponentRef Id="WinVPNPLAPDll" />
      <Condition Level="1">PRELOGON="1"</Condition>
    </Feature>
```

`build-msi.sh`:

1. `render_service_wxs` takes `TEMPLATE SERVICE_EXE WIREGUARD_DLL PLAP_DLL OUT` (the path check loops over `"$2" "$3" "$4"`, a third `sed -e "s|@PLAP_DLL@|$esc_plap|g"`, the output is `"$5"`, and a third exactly-once check `"the pre-logon DLL's Source is not in $5 exactly once"`); the `--service-fragment` option passes four paths and prints the config JSON as before.

2. After `SERVICE_DEBUG_MARKERS`:

```bash
# The DLLs WinVPNPLAP.dll imports (pe-imports.mjs, lower case), exactly, for both architectures: pinned from the
# first build of the pre-logon plan's Task 17 (a new import is a review question). It runs inside LogonUI.exe:
# system DLLs only, nothing WinVPN ships.
PLAP_IMPORTS=(
  api-ms-win-core-synch-l1-2-0.dll
  api-ms-win-crt-heap-l1-1-0.dll
  api-ms-win-crt-runtime-l1-1-0.dll
  api-ms-win-crt-string-l1-1-0.dll
  advapi32.dll
  bcryptprimitives.dll
  combase.dll
  kernel32.dll
  ntdll.dll
  ole32.dll
  oleaut32.dll
  shlwapi.dll
)
# Debug-only strings: the test pipe switch.
PLAP_DEBUG_MARKERS=(WinVPN-test- use_test_pipe)

# The release gates on WinVPNPLAP.dll: its machine, the two COM exports, no debug-only code, exactly the pinned
# imports. Arguments: the DLL, the architecture.
gate_plap_dll() { # DLL, arch
  local arch="$2" MACHINE marker got want
  MACHINE="$(node scripts/pe-imports.mjs --machine "$1")"
  case "$arch:$MACHINE" in x64:8664|arm64:aa64) ;; *) die "$1 is not an $arch binary (machine 0x$MACHINE)" ;; esac
  for marker in DllGetClassObject DllCanUnloadNow; do
    LC_ALL=C grep -a -q -F -e "$marker" "$1" || die "$1 does not export $marker"
  done
  for marker in "${PLAP_DEBUG_MARKERS[@]}"; do
    if LC_ALL=C grep -a -q -F -e "$marker" "$1"; then die "the pre-logon DLL $1 contains '$marker' (debug-only)"; fi
  done
  got="$(node scripts/pe-imports.mjs "$1" | tr -d '\r')"
  [ -n "$got" ] || die "$1: the import table could not be read"
  want="$(printf '%s\n' "${PLAP_IMPORTS[@]}" | LC_ALL=C sort)"
  [ "$got" = "$want" ] || die "$1 imports $(tr '\n' ' ' <<<"$got"), pinned: $(tr '\n' ' ' <<<"$want")"
  echo "  WinVPNPLAP.dll ($arch): machine 0x$MACHINE, exports DllGetClassObject and DllCanUnloadNow, no debug-only code, imports: $(tr '\n' ' ' <<<"$got")"
}
```

**Pinning the imports:** the list above is the expected set; the first `scripts/win-remote.sh msi` run prints the real one in the `die` message if it differs. Review the difference (system DLLs only: no crypto, no SQLite, nothing from `Program Files`), replace the array with the printed list, and say in the commit message which DLLs changed from this plan's list. `pe-imports.mjs` prints the names sorted (check `grep -n sort scripts/pe-imports.mjs`; if it prints in table order, drop the `| LC_ALL=C sort` above and keep the array in the printed order).

3. In the per-architecture build, after the service lines:

```bash
  cargo build --release --locked -p macvpn-plap --lib --target "$TARGET"
  PLAP_DLL="target/$TARGET/release/WinVPNPLAP.dll"
  [ -f "$PLAP_DLL" ] || die "$PLAP_DLL is missing"
```

then `cp "$PLAP_DLL" "$FRAG_DIR/files/WinVPNPLAP.dll"`, `gate_plap_dll "$FRAG_DIR/files/WinVPNPLAP.dll" "$arch"`, and the `render_service_wxs` call gains `"$(cygpath -w "$PWD/$FRAG_DIR/files/WinVPNPLAP.dll")"` before the output path.

4. After the service component check (`WinVPNService.exe and wireguard.dll: INSTALLDIR…`):

```bash
  step "MSI: the pre-logon feature ($arch)"
  msi_expect "$MSI" "PreLogon feature" \
    "SELECT \`Feature\`, \`Feature_Parent\`, \`Title\`, \`Level\` FROM \`Feature\` WHERE \`Feature\`='PreLogon'" \
    "$(printf 'PreLogon\t\tPre-logon VPN\t1000')"
  msi_expect "$MSI" "PreLogon condition" \
    "SELECT \`Feature_\`, \`Level\`, \`Condition\` FROM \`Condition\`" \
    "$(printf 'PreLogon\t1\tPRELOGON="1"')"
  msi_expect "$MSI" "PreLogon components" \
    "SELECT \`Feature_\`, \`Component_\` FROM \`FeatureComponents\` WHERE \`Feature_\`='PreLogon'" \
    "$(printf 'PreLogon\tWinVPNPLAPDll')"
  clsid='{6B8E2F4A-3C1D-4E7B-9A52-0D4F8C1E7B36}'
  plap="$(awk -F'\t' -v c="$clsid" 'index($2, c) { print $1 "\t" $2 "\t" $3 "\t" $4 }' <<<"$REGISTRY" | LC_ALL=C sort)"
  [ "$plap" = "$(printf '2\tSoftware\\Classes\\CLSID\\%s\t\tWinVPN Pre-logon Provider\n2\tSoftware\\Classes\\CLSID\\%s\\InprocServer32\t\t[#WinVPNPLAPDll]\n2\tSoftware\\Classes\\CLSID\\%s\\InprocServer32\tThreadingModel\tApartment\n2\tSoftware\\Microsoft\\Windows\\CurrentVersion\\Authentication\\PLAP Providers\\%s\t\tWinVPN' "$clsid" "$clsid" "$clsid" "$clsid" | LC_ALL=C sort)" ] \
    || die "the MSI's pre-logon registry rows are '$plap'"
  echo "  PreLogon: off by default (1000), on with PRELOGON=1; WinVPNPLAP.dll registered as a PLAP"
```

(Verify against the code before running: `msi_expect`'s argument order and the `Feature` table's empty `Feature_Parent` rendering; WiX writes a `RegistryValue` without `Name` as an empty `Name`.)

5. The extracted-file check: next to the `wireguard.dll` lines, find `WinVPNPLAP.dll` in the file list, `gate_plap_dll` it again, and `cmp -s` it with the built `$PLAP_DLL`.

`scripts/bundle-baseline/winvpn-msi-files.txt` gains `PFiles/WinVPN/WinVPNPLAP.dll` (in sorted position).

`scripts/third-party-notices.mjs`: `const ROOT_PACKAGES = ['macvpn-app', 'macvpn-helper', 'macvpn-plap'];` and the Windows section title becomes "Rust crates (the WinVPN app, the WinVPN Service and the pre-logon provider)". Regenerate the notices the way the script's header says (it checks the committed file in CI; `grep -n "check" scripts/third-party-notices.mjs | head`).

- [ ] **Step 4: Run the checks**

```bash
bash scripts/test-build-msi.sh
scripts/win-remote.sh msi --arch x64
```
Expected: `test-build-msi.sh` ends with its OK line. The VM build ends with the gates' lines, including `WinVPNPLAP.dll (x64): … imports: …` and `PreLogon: off by default …` (after pinning the imports as described).

- [ ] **Step 5: Commit**

```bash
git add app/src-tauri/wix/service.wxs.in scripts/build-msi.sh scripts/test-build-msi.sh scripts/bundle-baseline/winvpn-msi-files.txt scripts/third-party-notices.mjs THIRD-PARTY-NOTICES*
git commit -m "msi: optional PreLogon feature with the WinVPN pre-logon provider" -m "Co-Authored-By: Claude Opus 5.5 <noreply@anthropic.com>"
```

---

### Task 18: CI's admin job — the registration and SYSTEM's pipe

**Files:**
- Create: `crates/plap/tests/registration_admin.rs` (Windows, `#[ignore]`: needs the installed MSI)
- Modify: `.github/workflows/ci.yml` (`windows-admin`: install with `PRELOGON=1`, run the new test)

- [ ] **Step 1: Write the test**

```rust
//! The installed pre-logon provider (CI windows-admin: the MSI installed with PRELOGON=1, run as an administrator).
//! The COM class and the PLAP key point at the installed DLL, and the provider loads from there.
#![cfg(windows)]
#![allow(non_snake_case)]

use std::process::Command;

const CLSID: &str = "{6B8E2F4A-3C1D-4E7B-9A52-0D4F8C1E7B36}";

fn reg_query(key: &str, value: Option<&str>) -> String {
    let mut c = Command::new(r"C:\Windows\System32\reg.exe");
    c.args(["query", key]);
    match value {
        Some(v) => c.args(["/v", v]),
        None => c.arg("/ve"),
    };
    let out = c.output().unwrap();
    assert!(out.status.success(), "{key} is not registered");
    String::from_utf8_lossy(&out.stdout).into_owned()
}

#[test]
#[ignore = "needs the MSI installed with PRELOGON=1 (CI windows-admin)"]
fn the_installed_provider_is_registered() {
    let server = reg_query(&format!(r"HKLM\SOFTWARE\Classes\CLSID\{CLSID}\InprocServer32"), None);
    assert!(server.contains(r"\WinVPN\WinVPNPLAP.dll"), "{server}");
    assert!(reg_query(&format!(r"HKLM\SOFTWARE\Classes\CLSID\{CLSID}\InprocServer32"), Some("ThreadingModel")).contains("Apartment"));
    let plap = reg_query(&format!(r"HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\Authentication\PLAP Providers\{CLSID}"), None);
    assert!(plap.contains("WinVPN"), "{plap}");
}

#[test]
#[ignore = "needs the MSI installed with PRELOGON=1 (CI windows-admin)"]
fn the_installed_provider_creates_an_instance() {
    use windows::Win32::System::Com::*;
    use windows::Win32::UI::Shell::ICredentialProvider;
    use windows::core::GUID;
    // SAFETY: once on this thread; the class is the installed in-process server.
    unsafe {
        CoInitializeEx(None, COINIT_APARTMENTTHREADED).ok().unwrap();
        let clsid = GUID::from_u128(0x6b8e2f4a_3c1d_4e7b_9a52_0d4f8c1e7b36);
        let provider: ICredentialProvider = CoCreateInstance(&clsid, None, CLSCTX_INPROC_SERVER).unwrap();
        // Not the sign-in screen: every other scenario is refused, the DLL stays quiet.
        assert!(provider.SetUsageScenario(windows::Win32::UI::Shell::CPUS_LOGON, 0).is_err());
    }
}

#[test]
#[ignore = "needs the installed WinVPN Service (CI windows-admin)"]
fn a_non_system_caller_gets_the_usage_error_from_the_real_service() {
    use macvpn_winsys::pipe::{self, ServerTrust};
    use std::io::{Read, Write};
    let mut s = pipe::connect_with(r"\\.\pipe\WinVPN", std::time::Duration::from_secs(5), ServerTrust::LocalSystem).unwrap();
    s.write_all(&WinVPNPLAP::wire::encode_request(&["prelogon-list"], b"")).unwrap();
    let mut out = Vec::new();
    let _ = s.read_to_end(&mut out);
    let answer = WinVPNPLAP::wire::parse_response(&out).unwrap();
    assert_eq!(answer.code, 2, "{}", answer.stderr);
}
```

(The CI runner's user is an administrator, not SYSTEM, so the real service refuses it: the SYSTEM-only rule, end to end. SYSTEM's own path is covered by the manual sign-in-screen checks.)

`ci.yml`, `windows-admin`:
- the install line: `msiexec.exe /i "$(cygpath -w "$MSI")" PRELOGON=1 /qn /norestart …`;
- after `sc.exe query WinVPN | grep -q RUNNING …`: `test -f "/c/Program Files/WinVPN/WinVPNPLAP.dll" || { echo "the pre-logon DLL is not installed"; exit 1; }`;
- the admin test set gains `cargo test --locked --target x86_64-pc-windows-msvc -p macvpn-plap --test registration_admin -- --ignored --test-threads=1`.

- [ ] **Step 2: Build it locally (it runs in CI only)**

```bash
scripts/check-windows.sh
scripts/win-remote.sh run 'cargo test -p macvpn-plap --test registration_admin'
```
Expected: compiles; on the VM the three tests are listed as ignored (`0 passed; 3 ignored`).

- [ ] **Step 3: Commit**

```bash
git add crates/plap/tests/registration_admin.rs .github/workflows/ci.yml
git commit -m "ci: install the pre-logon feature in the admin job and check its registration" -m "Co-Authored-By: Claude Opus 5.5 <noreply@anthropic.com>"
```

---

### Task 19: Docs — the admin guide (EN, HU), the architecture and the manual checklist

**Files:**
- Modify: `docs/winvpn-user-guide.en.md` (new section **18. Pre-logon VPN (for administrators)**, after 17)
- Modify: `docs/winvpn-user-guide.hu.md` (new section **18. VPN a bejelentkezés előtt (rendszergazdáknak)**, after 17)
- Modify: `docs/architecture.md` (a `#### Pre-logon VPN` part at the end of `### The WinVPN Service`, before `## Native VPNs on Windows (RAS)`)
- Modify: `docs/manual-test-checklist.md` (a new `## VPN a bejelentkezés előtt (WinVPN, 2026-12-09)` part, before `## Élő átjárók: UniFi, pfSense, OPNsense`)

Both WinVPN guides number the managed configs section 17 today (`grep -n '^## 17' docs/winvpn-user-guide.*.md`), so the new section is 18 in both. Add its line to each guide's table of contents the way 17 is listed there (`grep -n '17\. ' docs/winvpn-user-guide.en.md | head -3`).

- [ ] **Step 1: The English guide**

Insert after the last line of section 17 in `docs/winvpn-user-guide.en.md`:

````markdown
## 18. Pre-logon VPN (for administrators)

With the **pre-logon VPN** a user can connect a VPN on the Windows sign-in screen, before signing in to Windows. This is for PCs that need the company network to sign in: a domain account whose password changed, a first sign-in on a new PC, or Group Policy and logon scripts that must reach the domain controllers. The configs are delivered by an administrator into a folder only administrators can read; users cannot add or change them.

### 18.1 Turning it on

The pre-logon VPN is an optional part of the MSI, off by default. Turn it on at install time with either of these (as an administrator):

```powershell
msiexec.exe /i WinVPN-<version>-x64.msi PRELOGON=1
msiexec.exe /i WinVPN-<version>-x64.msi ADDLOCAL=ALL
```

On an installed PC, run the first line again with the same MSI, or use **Settings → Apps → WinVPN → Modify**. An update keeps the choice. To turn it off: `msiexec.exe /i WinVPN-<version>-x64.msi REMOVE=PreLogon`; uninstalling WinVPN removes it too.

The sign-in screen loads the provider only when it starts: the **WinVPN bejelentkezés előtti VPN** tile appears **after a restart** (or after every user has signed out). It does not appear on the lock screen or at **Switch user**.

### 18.2 The folder

The configs go into `C:\ProgramData\WinVPN-Managed\prelogon\`. The **WinVPN Service** creates it when it starts (if `WinVPN-Managed` itself is in order, see [17.1](#171-the-folder)): owned by SYSTEM, full control for SYSTEM and Administrators, **no access for Users** (the configs can hold the company's CA and TLS keys). A folder created by hand must have the same rights:

```powershell
icacls.exe C:\ProgramData\WinVPN-Managed\prelogon /inheritance:r /grant:r "*S-1-5-18:(OI)(CI)F" "*S-1-5-32-544:(OI)(CI)F"
icacls.exe C:\ProgramData\WinVPN-Managed\prelogon /setowner "*S-1-5-18" /T
```

If anyone else can read or write it, the tile says **The pre-logon folder has unsafe permissions** and lists nothing.

`prelogon` is a reserved name: a user called `prelogon` never gets it as their own managed folder ([17.1](#171-the-folder)), and its files are not imported into the **Managed** connections.

### 18.3 What can go in it

- **OpenVPN configs only** (`.ovpn`, or a `.conf` that is an OpenVPN config). WireGuard, strongSwan and SSTP files are listed in the tile's message as **Only OpenVPN configs can be used on the sign-in screen**.
- Files a config references (`ca`, `cert`, `key`, `tls-crypt`, …) must be in the same folder.
- No risky directive (`script-security`, `up`, `plugin`, …; see the importer's list in [the OpenVPN directives](openvpn-directives.md)): the service never accepts one on the sign-in screen. Such a config is left out with **Not allowed on the sign-in screen: <directive>**.
- `auth-user-pass creds.txt` lines are ignored: the user types the name and the password.
- **Web sign-in** (OpenVPN `WEB_AUTH`) is not available on the sign-in screen. A server that asks for it ends the attempt with **Web sign-in is not available on the sign-in screen**.

Every config is one choice on the tile, named after its file. The tile asks only what the config needs: user name and password (`auth-user-pass`), the key's password (an encrypted key), and a code when the config has a `static-challenge`. A server that asks for a one-time code during the connection (a dynamic challenge) gets a code field after the arrow is pressed.

### 18.4 Using it

1. On the sign-in screen click **Network sign-in** (the network icon at the bottom right), then the **WinVPN bejelentkezés előtti VPN** tile.
2. Choose the config, fill in the fields and press the arrow.
3. **Connected. You can sign in to Windows now.** Go back and sign in as usual.

One attempt lasts at most 60 seconds (the time spent typing a code does not count); **Cancel** stops it. Only one pre-logon connection runs at a time; while it runs, the tile says so and the arrow disconnects it.

### 18.5 After sign-in

The connection stays up and passes to the user who signs in first. In WinVPN it is shown as a separate **Pre-logon** row above the folders: its state, traffic and log can be seen and it can be disconnected, but not edited. It goes down when that user signs out, when it is disconnected, or when the service stops.

### 18.6 Limits

- A crash in a sign-in screen component would block sign-in: the provider is kept small, and it is off unless an administrator turns it on.
- Whether a **domain sign-in** works over the VPN depends on the network: the domain controllers and their DNS names must be reachable through the tunnel. Try it once on a test PC.
- The service log (`C:\ProgramData\WinVPN\service.log`) records why a config was left out.
````

- [ ] **Step 2: The Hungarian guide**

Insert after the last line of section 17 in `docs/winvpn-user-guide.hu.md`:

````markdown
## 18. VPN a bejelentkezés előtt (rendszergazdáknak)

A **bejelentkezés előtti VPN-nel** a felhasználó a Windows bejelentkezési képernyőjén, még a Windowsba való belépés előtt csatlakozhat egy VPN-hez. Olyan gépekhez való, amelyeknek a bejelentkezéshez kell a céges hálózat: megváltozott jelszavú tartományi fiók, első bejelentkezés egy új gépen, vagy csoportházirend és bejelentkezési szkript, amelynek el kell érnie a tartományvezérlőket. A konfigurációkat a rendszergazda teszi egy csak rendszergazdák által olvasható mappába; a felhasználók nem adhatnak hozzá és nem módosíthatnak semmit.

### 18.1 Bekapcsolás

A bejelentkezés előtti VPN az MSI választható része, alapból ki van kapcsolva. Telepítéskor az alábbiak egyikével kapcsold be (rendszergazdaként):

```powershell
msiexec.exe /i WinVPN-<verzió>-x64.msi PRELOGON=1
msiexec.exe /i WinVPN-<verzió>-x64.msi ADDLOCAL=ALL
```

Telepített gépen futtasd újra az első sort ugyanazzal az MSI-vel, vagy válaszd a **Gépház → Alkalmazások → WinVPN → Módosítás** pontot. Frissítéskor a beállítás megmarad. Kikapcsolás: `msiexec.exe /i WinVPN-<verzió>-x64.msi REMOVE=PreLogon`; a WinVPN eltávolítása is kikapcsolja.

A bejelentkezési képernyő csak induláskor tölti be a szolgáltatót: a **WinVPN bejelentkezés előtti VPN** csempe **újraindítás után** jelenik meg (vagy ha már minden felhasználó kijelentkezett). A zárolási képernyőn és a **Felhasználóváltásnál** nem látszik.

### 18.2 A mappa

A konfigurációk helye `C:\ProgramData\WinVPN-Managed\prelogon\`. A **WinVPN szolgáltatás** induláskor létrehozza (ha maga a `WinVPN-Managed` rendben van, lásd [17.1](#171-a-mappa)): a tulajdonosa SYSTEM, a SYSTEM és az Administrators teljes joggal, a **Users csoport semmilyen joggal** (a konfigurációkban a cég CA-ja és TLS-kulcsai is lehetnek). Kézzel létrehozott mappának ugyanezek a jogai legyenek:

```powershell
icacls.exe C:\ProgramData\WinVPN-Managed\prelogon /inheritance:r /grant:r "*S-1-5-18:(OI)(CI)F" "*S-1-5-32-544:(OI)(CI)F"
icacls.exe C:\ProgramData\WinVPN-Managed\prelogon /setowner "*S-1-5-18" /T
```

Ha más is olvashatja vagy írhatja, a csempén **A bejelentkezés előtti mappa jogosultságai nem biztonságosak** áll, és nem jelenik meg konfiguráció.

A `prelogon` foglalt név: a `prelogon` nevű felhasználó sem kapja meg saját felügyelt mappaként ([17.1](#171-a-mappa)), és a fájljai nem kerülnek a **Felügyelt** kapcsolatok közé.

### 18.3 Mi kerülhet bele

- **Csak OpenVPN-konfiguráció** (`.ovpn`, vagy OpenVPN-konfigurációt tartalmazó `.conf`). WireGuard-, strongSwan- és SSTP-fájlnál a csempe üzenete: **A bejelentkezési képernyőn csak OpenVPN-configok használhatók**.
- A konfiguráció által hivatkozott fájlok (`ca`, `cert`, `key`, `tls-crypt`, …) ugyanabban a mappában legyenek.
- Kockázatos direktíva (`script-security`, `up`, `plugin`, …; lásd az importáló listáját [az OpenVPN-direktívák](openvpn-directives.md) között) nem lehet benne: a szolgáltatás a bejelentkezési képernyőn soha nem fogad el ilyet. Az ilyen konfiguráció kimarad, az üzenet: **A bejelentkezési képernyőn nem engedélyezett: <direktíva>**.
- Az `auth-user-pass creds.txt` sorokat figyelmen kívül hagyja: a nevet és a jelszót a felhasználó írja be.
- **Webes bejelentkezés** (OpenVPN `WEB_AUTH`) a bejelentkezési képernyőn nem érhető el. Ha a szerver ezt kéri, a kísérlet ezzel ér véget: **Webes bejelentkezés nem érhető el a bejelentkezési képernyőn**.

Minden konfiguráció egy választási lehetőség a csempén, a fájl nevével. A csempe csak azt kérdezi, ami a konfigurációhoz kell: felhasználónév és jelszó (`auth-user-pass`), a kulcs jelszava (titkosított kulcsnál), és kód, ha a konfigurációban `static-challenge` van. Ha a szerver csatlakozás közben kér egyszer használatos kódot (dinamikus kihívás), a nyíl megnyomása után megjelenik a kódmező.

### 18.4 Használat

1. A bejelentkezési képernyőn kattints a **Hálózati bejelentkezés** gombra (a hálózat ikon jobbra lent), majd a **WinVPN bejelentkezés előtti VPN** csempére.
2. Válaszd ki a konfigurációt, töltsd ki a mezőket, és nyomd meg a nyilat.
3. **Csatlakozva. Most már bejelentkezhetsz a Windowsba.** Lépj vissza, és jelentkezz be a szokásos módon.

Egy kísérlet legfeljebb 60 másodpercig tart (a kód beírásának ideje nem számít bele); a **Mégse** leállítja. Egyszerre csak egy bejelentkezés előtti kapcsolat futhat; amíg fut, a csempe ezt jelzi, és a nyíl bontja.

### 18.5 Bejelentkezés után

A kapcsolat megmarad, és az elsőként bejelentkező felhasználóhoz kerül. A WinVPN-ben külön **Bejelentkezés előtti** sorként látszik a mappák fölött: az állapota, a forgalma és a naplója megnézhető, és bontható, de nem szerkeszthető. Akkor bomlik, ha ez a felhasználó kijelentkezik, ha valaki bontja, vagy ha a szolgáltatás leáll.

### 18.6 Korlátok

- Egy bejelentkezési képernyőn futó összetevő összeomlása megakasztaná a bejelentkezést: a szolgáltató ezért kicsi, és csak akkor fut, ha a rendszergazda bekapcsolja.
- Hogy a **tartományi bejelentkezés** működik-e a VPN-en át, a hálózaton múlik: a tartományvezérlőknek és a DNS-neveiknek elérhetőnek kell lenniük az alagúton át. Egy tesztgépen próbáld ki egyszer.
- A szolgáltatás naplója (`C:\ProgramData\WinVPN\service.log`) rögzíti, miért maradt ki egy konfiguráció.
````

Check every bold UI text against `strings.json` before committing (the texts are the English keys and Hungarian values the earlier tasks added; `grep -n "pre-logon folder\|sign-in screen\|You can sign in" crates/core/l10n/strings.json`). If a wording differs, the guide follows `strings.json`. The **Network sign-in** button (**Hálózati bejelentkezés**) is Windows' own text: check it on a sign-in screen in the manual round and correct both guides if Windows words it differently.

- [ ] **Step 3: The architecture**

Insert before `## Native VPNs on Windows (RAS)` in `docs/architecture.md`:

```markdown
#### Pre-logon VPN (2026-12-09)

Spec `docs/superpowers/specs/2026-12-09-win-prelogon-design.md`, plan `docs/superpowers/plans/2026-12-09-win-prelogon.md`.

- **`crates/plap` (`WinVPNPLAP.dll`)**: a PLAP credential provider (`CPUS_PLAP` only), loaded by LogonUI.exe as
  SYSTEM in the console session. Pure modules (`texts`, `wire`, `tile`) build and test on every OS; `client` and
  `com` are Windows-only. It links `windows` 0.62.2 and `macvpn-winsys`, never `macvpn-core`. Its texts are a static
  EN/HU table checked against `strings.json`. Every COM entry point is wrapped in `catch_unwind`; the UI thread
  never blocks on the pipe (the list loads on a worker, `CredentialsChanged` goes through an `AgileReference`;
  `Connect` polls `prelogon-status` every 500 ms, the only polling, and returns within 60 s of attempt time).
  `DllCanUnloadNow` answers `S_FALSE`.
- **The service's requests** (`crates/helper/src/windows/prelogon.rs`, pure; the host side in `windows/sys`):
  `prelogon-list|up|status|respond|down`, accepted only from `S-1-5-18` (`Host::prelogon`). The folder
  `WinVPN-Managed\prelogon` (`sys/prelogon_dir.rs`, admin-only, not `readable_by_others`) is scanned with the
  managed folder's scan (`core::managed`, now built without `vault`); only OpenVPN configs without a blocking issue
  or a risky directive are listed. Ids: file id = 16 hex digits of SHA-256 over the case-folded name, connection
  id = a v8 UUID over the file id.
- **One owner, the existing paths**: the connection runs through `up`/`status`/`respond`/`down` with the synthetic
  caller `prelogon` (`PRELOGON_OWNER`), so the engine, the log, DNS and the epoch rules are unchanged. At most one
  pre-logon connection; it counts against `MAX_TOTAL`. `owners()` leaves `prelogon` out; `shutdown` drops it.
- **Handover**: `Caller.session` comes from the pipe peer's pid. On `WTS_SESSION_LOGON` the service reads the
  session's user SID (`session::after_logon`: tries at 0, 2 and 5 s on that event's thread) and moves the
  connection and its log to that SID (`hand_over_prelogon`). From then on it is the user's connection: their logoff
  drops it.
- **The app**: `status` adds `"prelogon":"<name>"` to the handed-over entry (`RootStatus.prelogon`). The manager
  keeps it apart from the stored connections (`ManagerSnapshot.prelogon`, `ViewModel.prelogon`), queries `status`
  for 120 s after start when `HelperClient::may_report_prelogon` (Windows), and the UI shows a read-only row and
  detail (`PrelogonDetail.svelte`).
- **The MSI**: feature `PreLogon` (Level 1000, on with `PRELOGON=1` or `ADDLOCAL`), component `WinVPNPLAPDll`
  with the COM class and the `PLAP Providers` key; `build-msi.sh` gates the DLL (machine, exports, no test-pipe
  string, pinned imports).
- **Tests**: pure tests on every OS; `crates/helper/tests/prelogon_console.rs` (VM, console, `--prelogon-dir`
  test seam); `crates/plap/tests/com_host.rs` (VM: loads the DLL and drives it like LogonUI against a console
  service on a test pipe); `crates/plap/tests/registration_admin.rs` (CI `windows-admin`). The real sign-in screen
  is in the manual checklist.
```

- [ ] **Step 4: The manual checklist (Hungarian)**

Insert before `## Élő átjárók: UniFi, pfSense, OPNsense` in `docs/manual-test-checklist.md`:

```markdown
## VPN a bejelentkezés előtt (WinVPN, 2026-12-09)

A Windows bejelentkezési képernyőjén indított VPN (a terv: `docs/superpowers/plans/2026-12-09-win-prelogon.md`; a specifikáció: `docs/superpowers/specs/2026-12-09-win-prelogon-design.md`; az útmutató: [WinVPN 18.](winvpn-user-guide.hu.md#18-vpn-a-bejelentkezés-előtt-rendszergazdáknak)). Rendszergazdai lépések: telepítés, a mappa és a fájlok. A csempe **csak újraindítás után** (vagy mindenki kijelentkezése után) látszik a bejelentkezési képernyőn, ezért minden tételt újraindítás után kezdj, a gép konzolján (nem SSH-n, nem RDP-n). Kell egy „Office.ovpn” felhasználónévvel és jelszóval, egy „Mfa.ovpn” `static-challenge` sorral, és ha van, egy dinamikus kihívást kérő szerver (a labor). Valódi címet, tartomány- és felhasználónevet ne írj a jegyzetekbe.

### Telepítés és mappa
- [ ] `msiexec.exe /i WinVPN-<verzió>-x64.msi PRELOGON=1` → `reg.exe query "HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\Authentication\PLAP Providers\{6B8E2F4A-3C1D-4E7B-9A52-0D4F8C1E7B36}"` megvan; `C:\Program Files\WinVPN\WinVPNPLAP.dll` létezik
- [ ] A szolgáltatás újraindítása után `icacls.exe C:\ProgramData\WinVPN-Managed\prelogon` → csak `NT AUTHORITY\SYSTEM:(OI)(CI)(F)` és `BUILTIN\Administrators:(OI)(CI)(F)`, öröklés nélkül; Users nincs benne
- [ ] `PRELOGON=1` nélküli telepítésnél (vagy `REMOVE=PreLogon` után) a regisztráció és a DLL nincs meg; újraindítás után a bejelentkezési képernyőn nincs **WinVPN bejelentkezés előtti VPN** csempe
- [ ] Üres `prelogon` mappánál újraindítás után nincs csempe (a Windows elrejti a szolgáltatót)

### Csatlakozás a bejelentkezési képernyőn
- [ ] Az `Office.ovpn` a mappában, újraindítás → **Hálózati bejelentkezés** → **WinVPN bejelentkezés előtti VPN** csempe, az „Office” választható, felhasználónév- és jelszómező; jó adatokkal a nyíl → **Csatlakozva. Most már bejelentkezhetsz a Windowsba.**, a Windows visszaáll a bejelentkezési csempékhez
- [ ] Rossz jelszóval → hibaüzenet a csempén (az OpenVPN hitelesítési hibája), a mezők szerkeszthetők maradnak, újrapróbálható; a Windows nem fagy meg
- [ ] **MFA, statikus kihívás:** az „Mfa” kiválasztása → a kódmező a felirata a kihívás szövege; jó kóddal csatlakozik
- [ ] **MFA, dinamikus kihívás** (ha van ilyen szerver): a nyíl után megjelenik a kódmező és a szerver szövege; a kód beírása és a nyíl → csatlakozik; a várakozás a kódra nem számít bele a 60 mp-be
- [ ] **Mégse** egy lassan felépülő kapcsolat közben (nem válaszoló szerver) → a kísérlet leáll, a csempe újra használható; ha nem nyomod meg, 60 mp után **A csatlakozási kísérlet túllépte az időkorlátot**
- [ ] Futó kapcsolatnál a csempe jelzi, hogy fut, és **A nyílra kattintva bonthatod.**; a nyíl bontja
- [ ] A WinVPN szolgáltatás leállítva (`sc.exe stop WinVPN` rendszergazdaként, majd újraindítás nélkül kijelentkezés) → egyetlen információs csempe: **A WinVPN szolgáltatás nem érhető el**, a bejelentkezés jelszóval továbbra is működik

### Átadás bejelentkezéskor
- [ ] Csatlakozás után bejelentkezés → a WinVPN-ben a mappák fölött egy **Bejelentkezés előtti** sor „Office” névvel, **Csatlakozva**; a részleteiben forgalom és napló látszik, szerkesztés nincs; **Bontás** bontja
- [ ] Tartományba léptetett gépen (ha van): VPN nélkül elérhetetlen tartományvezérlővel a tartományi bejelentkezés a VPN felépítése után sikerül
- [ ] Átadás után kijelentkezés → a kapcsolat bomlik (`C:\ProgramData\WinVPN\service.log`); újra bejelentkezve nincs **Bejelentkezés előtti** sor
- [ ] Egy második felhasználó bejelentkezése (felhasználóváltással) nem kapja meg és nem látja a már átadott kapcsolatot

### Hibás mappa és konfiguráció
- [ ] A `prelogon` mappára `icacls.exe … /grant "*S-1-5-32-545:(OI)(CI)R"` (Users olvashatja), újraindítás → egyetlen információs csempe: **A bejelentkezés előtti mappa jogosultságai nem biztonságosak**, konfiguráció nincs; a jog visszavonása és újraindítás után az „Office” újra választható
- [ ] Egy WireGuard `.conf` és egy `script-security 2` sort tartalmazó `.ovpn` a mappában → egyik sem választható; a csempe üzenete és a `service.log` megnevezi az okot (**A bejelentkezési képernyőn csak OpenVPN-configok használhatók**, **A bejelentkezési képernyőn nem engedélyezett: script-security**)
- [ ] Egy `prelogon` nevű Windows-felhasználó bejelentkezve → a **Felügyelt** kapcsolatok között nincsenek a `prelogon` mappa fájljai

### Eltávolítás
- [ ] A WinVPN eltávolítása (vagy `REMOVE=PreLogon`) → a `CLSID\{6B8E2F4A-3C1D-4E7B-9A52-0D4F8C1E7B36}` és a `PLAP Providers` kulcs törölve; újraindítás után nincs csempe; ha a DLL használatban volt, a Windows újraindítást kér, utána a fájl sincs meg
```

Before committing, compare every bold Hungarian text here with `strings.json`'s Hungarian values; fix the checklist where they differ.

- [ ] **Step 5: Check and commit**

```bash
scripts/check-l10n.sh
grep -nE "$WINVPN_FORBIDDEN" docs/winvpn-user-guide.*.md docs/architecture.md docs/manual-test-checklist.md
```
Expected: `check-l10n.sh` passes; the grep prints nothing (exit 1). `WINVPN_FORBIDDEN` is the maintainer's private pattern list (private addresses, company names, e-mail addresses); it lives outside the repo and is never written into it.

```bash
git add docs/winvpn-user-guide.en.md docs/winvpn-user-guide.hu.md docs/architecture.md docs/manual-test-checklist.md
git commit -m "docs: pre-logon VPN admin guide, architecture and manual checklist" -m "Co-Authored-By: Claude Opus 5.5 <noreply@anthropic.com>"
```

---

### Task 20: Final verification, reviews and merge

No new code. Every step's output goes into the task's report.

- [ ] **Step 1: Full local gates (macOS)**

```bash
cargo fmt --all -- --check
cargo clippy --workspace --all-targets -- -D warnings
cargo test --workspace
(cd app/ui && npm test && npm run check)
scripts/check-l10n.sh
scripts/check-windows.sh
bash scripts/test-build-msi.sh
```
Expected: no formatting diff, no clippy warning, every test passes, `check-windows.sh` reports both Windows targets clean (it runs clippy for `x86_64-pc-windows-msvc` and `aarch64-pc-windows-msvc`).

- [ ] **Step 2: The helper VERSION rule**

```bash
git diff --stat develop...HEAD -- crates/helper | grep -v '/windows/' | grep -v 'tests/prelogon_console.rs\|tests/service_prelogon.rs'
git diff develop...HEAD -- crates/helper/VERSION
```
Expected: the first command lists only the summary line (or files whose changes are `#[cfg(windows)]`-only: check each listed file's diff by hand); the second prints nothing. If any code that macOS's root helper compiles changed, bump `crates/helper/VERSION` (21 → 22) in its own commit and note it in the report (memory rule "helper change ⇒ root bump").

- [ ] **Step 3: The VM**

```bash
WINVPN_REMOTE_DIR=winvpn-work-slot1 scripts/win-remote.sh sync
WINVPN_REMOTE_DIR=winvpn-work-slot1 scripts/win-remote.sh test
WINVPN_REMOTE_DIR=winvpn-work-slot1 scripts/win-remote.sh run 'cargo test -p macvpn-helper --test prelogon_console -- --test-threads=1'
WINVPN_REMOTE_DIR=winvpn-work-slot1 scripts/win-remote.sh run 'cargo build -p macvpn-helper --bin mvpn && cargo test -p macvpn-plap --test com_host -- --test-threads=1'
WINVPN_REMOTE_DIR=winvpn-work-slot1 scripts/win-remote.sh msi --arch x64
```
Expected: all pass (`registration_admin` shows 3 ignored); the MSI build prints the `WinVPNPLAP.dll` and `PreLogon` gate lines. `WINVPN_SSH` comes from the maintainer's environment; never write the machine's address anywhere in the repo.

- [ ] **Step 4: Energy review**

Check and record:
- the service: no new timer or thread that lives on (`grep -n "spawn\|sleep" crates/helper/src/windows/prelogon.rs crates/helper/src/windows/sys/*.rs` — only `session::after_logon`'s one-shot thread with its 2 s and 5 s waits);
- the DLL: the 500 ms poll only inside `Connect` and stopped on its return; the list worker ends after one answer; nothing runs while the tile is idle;
- the app: the extra `status` query only in the first 120 s after start and while the row is shown (`PRELOGON_WINDOW`); no new interval in the UI;
- release profile: `crates/plap` uses the workspace's `[profile.release]` (`lto`, `codegen-units = 1`, `opt-level`); the DLL's size printed by the MSI step is noted.
Fix anything found in its own commit.

- [ ] **Step 5: Code review and crit**

Run `/code-review` on `develop...feat/win-prelogon`, fix the findings in separate commits, then ask the user to review with `/crit` (the plan's R-points, the DLL, the service requests, the MSI). Address every crit comment; rerun Steps 1 and 3 for the touched crates.

- [ ] **Step 6: Merge**

After the user approves:

```bash
git checkout develop
git merge --no-ff feat/win-prelogon -m "Merge feat/win-prelogon: Windows pre-logon VPN"
cargo test --workspace
git worktree remove ../macvpn-prelogon
git branch -d feat/win-prelogon
```
Expected: the merge is clean (resolve conflicts with `develop`'s managed-folder work first if any), the tests pass. Do not push (memory rule: releases push only `public:main` and the tag, by the maintainer). The maintainer then updates the VM's installed WinVPN (it still answers protocol 1) and works through the checklist part "VPN a bejelentkezés előtt".
